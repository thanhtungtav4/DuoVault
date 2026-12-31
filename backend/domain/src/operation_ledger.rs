//! Sổ khử trùng lặp thao tác cấp tài khoản: aggregate
//! [`AccountOperationLedger`] là nơi duy nhất sở hữu nghĩa vụ khử
//! trùng lặp **vĩnh viễn** theo khóa `(account_id, operation UUID)`
//! cho các họ thao tác cấp tài khoản (chống A-B-A: một UUID đã tiêu
//! hao không bao giờ tái dùng cho thao tác khác, kể cả sau khi
//! aggregate nguồn đã quên thao tác cuối, đã purge dữ liệu của nó
//! hay tài khoản đã đóng). Một sổ cho đúng một tài khoản; mục bất
//! biến vĩnh viễn, không `close`/`delete`/`purge`/TTL/eviction và
//! không ghi đè: đầy trần là [`AccountOperationLedgerError::LedgerFull`]
//! fail-closed cho ghi mới, còn tra cứu/thử lại exact vẫn được.
//!
//! Đây **không** phải outbox/job: không claim/lease/worker/dispatch/
//! backoff/dead-letter/in-progress, không blob/PII/token. Sổ chỉ ghi
//! **sau** kết cục nguồn, trong cùng giao dịch/CAS với aggregate
//! nguồn + audit + outbox của thao tác đó; ghi sổ lỗi (kể cả đầy
//! trần) hủy toàn giao dịch nguồn, không để thao tác đã áp dụng mà
//! UUID chưa tiêu hao. Sổ không cấp grant, không thay cổng §4.4
//! ([`crate::sensitive_action`]) và không phát lại hiệu ứng nguồn/
//! audit/thông báo/quota/thu hồi/epoch/blob: hiệu ứng đóng duy nhất
//! của một lần ghi `Applied` là
//! [`AccountOperationLedgerEffect::OperationRecorded`].
//!
//! Module này **không** tuyên bố AC nào đạt. Sổ khử trùng lặp phía
//! space là [`crate::space_operation_ledger::SpaceOperationLedger`]
//! (lifecycle/item/upload/space-config/migration/membership rời hệ
//! thống/audit purge khóa `(space_id, operation UUID)`); thuật
//! toán fingerprint, schema DB, rate-limit, UI/HTTP và mật mã sản
//! phẩm đều ngoài phạm vi.
//!
//! # Họ, kind, đích, cặp nhạy cảm, kết cục đã ghi
//!
//! Mỗi mục mang đúng một họ đóng [`OperationFamily`], một kind đóng
//! [`OperationKind`] suy từ kind/kết cục của aggregate nguồn, một
//! đích đóng [`OperationTarget`] theo kind, `sensitive_action` tùy
//! chọn theo ma trận cặp dưới đây, fingerprint ý định mờ
//! [`OperationIntentFingerprint`], loại kết cục đã ghi đóng
//! [`OperationRecordedOutcome`] suy từ `RecordedOutcome` nguồn (bọc
//! nguyên enum nguồn nơi nguồn có), `resulting_generation` exact của
//! aggregate nguồn khi họ có generation, `sequence` và
//! `recorded_at`. Bảng đối chiếu (kind ghi được → kết cục đã ghi →
//! cặp nhạy cảm bắt buộc; ngoài bảng là từ chối ở cả `record` lẫn
//! `rehydrate`):
//!
//! - **AccountCreation** ([`crate::account_creation`]): `Create` →
//!   `Created`, không nhạy cảm, đích chính tài khoản của sổ, không
//!   `resulting_generation` (bundle nhiều aggregate). Chỉ mục
//!   genesis sequence 1 (xem mục Genesis). `backup_operation_id`
//!   genesis không mục riêng: nó là trục ý định trong fingerprint
//!   tạo tài khoản và thao tác cuối `Create` của sao lưu két; tầng
//!   gọi cấm tái dùng UUID đó cho thao tác khác (điểm chờ Smith ở
//!   cuối doc).
//! - **SpaceCreation** ([`crate::space_creation`]): `Create` →
//!   `Created`, không nhạy cảm, đích space mới, sổ của **chủ**
//!   (khóa `(owner, operation_id)`), không `resulting_generation`.
//!   `storage_operation_id`/`config_operation_id` thuộc sổ space,
//!   ràng buộc trong fingerprint ý định.
//! - **Device** ([`crate::device_registry`]): `Enroll` →
//!   [`crate::device_registry::DeviceRecordedOutcome::Enrolled`],
//!   `Revoke` → `Revoked` + cặp `RevokeDevice` đúng thiết bị đích,
//!   `Promote` → `Promoted`; đích thiết bị ứng viên/đích/máy chính
//!   mới; `resulting_generation` của sổ thiết bị.
//! - **EmailChange** ([`crate::email_change`]):
//!   `ApplyWithOldEmailAccess` → `Applied` + cặp `ChangeEmail`
//!   `WithOldEmailAccess`, `InitiateWithoutOldEmailAccess` →
//!   `PendingInitiated` + cặp `ChangeEmail`
//!   `WithoutOldEmailAccess` (cả hai đúng cặp danh tính
//!   từ/đến của đích), `CancelPending` → `PendingCancelled`,
//!   `CompletePending` → `PendingCompleted` (hai kind sau không
//!   nhạy cảm); đích cặp danh tính + `change_id` (`None` đúng ở
//!   `ApplyWithOldEmailAccess`, `Some` ở ba kind còn lại, từ khác
//!   đến); `resulting_generation` của vòng đời đổi email.
//! - **Membership** ([`crate::membership`], phía chủ thể thao tác):
//!   `Join` → `Joined` và `Leave` → `Left` ghi ở sổ của thành viên
//!   (đích thành viên = chính tài khoản của sổ), `Revoke` →
//!   `Revoked` + cặp `RevokeMember` đúng space/thành viên ghi ở sổ
//!   của chủ (thành viên khác chủ); đích space + thành viên;
//!   `resulting_generation` của aggregate tư cách thành viên.
//!   `SystemDeparture` khóa `(space_id, operation UUID)` thuộc sổ
//!   space, không ghi ở đây; kết cục
//!   [`crate::membership::MembershipRecordedOutcome::SystemDepartureRecorded`]
//!   bị từ chối.
//! - **CloudConnection** ([`crate::cloud_connection`]): `Create`,
//!   `Disconnect` (+ cặp `DisconnectCloud` đúng kết nối),
//!   `Reconnect` →
//!   [`crate::cloud_connection::CloudConnectionRecordedOutcome::Applied`];
//!   `Health` → `Applied` hoặc `NoChange` **có ghi bản ghi** phía
//!   nguồn (tăng `generation`, thành thao tác cuối) nên cả hai đều
//!   ghi sổ; đích kết nối cloud; `resulting_generation` của kết
//!   nối.
//! - **AccountClosure** ([`crate::account_closure`]):
//!   `ConfirmClosure` → `Applied` + cặp `DeleteAccount`,
//!   `ObserveOutcome`/`ObserveAuthorizationRevoked`/`ObserveTime`
//!   → `Applied` không nhạy cảm (quan sát mang
//!   `AccountClosureOperationId` riêng; `observe_time` kết cục
//!   `Applied` tầng gọi mint đúng một định danh đó cho giao dịch);
//!   đích `closure_id`; `resulting_generation` của đóng tài khoản.
//!   Lặp quan sát trên tác vụ terminal/`observe_time` trước hạn là
//!   `NoChange` không ghi phía nguồn: không ghi sổ.
//! - **VaultBackup** ([`crate::vault_backup`]): `Configure` →
//!   `Applied` hoặc `NoChange` **có ghi bản ghi** phía nguồn (cấu
//!   hình giống hệt khi đang `Enabled`) nên cả hai đều ghi sổ;
//!   `Disable` → `Applied` + cặp `DisableBackup`;
//!   `Start`/`Complete`/`Fail`/`Abort`/`ConfirmCleanup`/
//!   `BeginRestore`/`CompleteRestore`/`AbortRestore`/
//!   `ObserveTime` (chỉ khi pin hết hạn) → `Applied`; đích thiết
//!   bị/ảnh chụp theo kind (doc [`OperationTarget`]);
//!   `resulting_generation` của sao lưu két. `Create` là genesis
//!   (xem AccountCreation), không kind ghi riêng; `observe_time`
//!   không hết hạn là `NoChange` không ghi: không ghi sổ.
//! - **VaultTransfer** ([`crate::vault_transfer`]): `Create` →
//!   `Applied` + cặp `TransferVault` đúng máy đích;
//!   `InitiatePromotion` → `Applied` + cặp `PromoteVaultTransfer`
//!   đúng máy đích (ngoại lệ tiêu hao thứ bảy);
//!   `BeginTransfer`/`ReportProgress`/`MarkStored`/`BeginReceipt`/
//!   `CompletePromotion`/`Cancel`/`Fail`/
//!   `InvalidateDestinationRevoked`/`ObserveTime`/
//!   `ConfirmRelayCleanup` → `Applied`; `ConfirmReceipt` →
//!   `ReceiptVerified`; `EffectuatePromotion` → `PromoteReady`
//!   không nhạy cảm; đích `transfer_id` (+ máy đích đúng ở
//!   `Create`/`InitiatePromotion`); `resulting_generation` của
//!   chuyển két. `NoChange` (tiến trình bằng cũ, quan sát chưa hết
//!   hạn, lặp xác nhận dọn) không ghi phía nguồn: không ghi sổ.
//! - **AccountAudit** ([`crate::account_audit_log`]): chỉ `Purge`
//!   → `Applied`, không nhạy cảm, đích chính tài khoản;
//!   `resulting_generation` của sổ nhật ký. Append không mục riêng:
//!   UUID nguồn của append chính là UUID thao tác nguồn đã ghi ở họ
//!   của nó. Purge không entry hết hạn là `NoChange` không tiêu
//!   hao: không ghi sổ, trình lại đúng định danh cho purge sau được.
//! - **Quota** ([`crate::quota_ledger`], sổ của chủ quota):
//!   `Reserve`/`Convert`/`ReleaseItem` (đích item),
//!   `HoldMigration`/`ReleaseMigration` (đích migration),
//!   `ReleaseSpace` (đích space), `Transfer` (đích space, cặp chủ
//!   và hướng; ghi ở **cả hai** sổ chủ cũ/chủ mới cùng UUID, mỗi sổ
//!   một mục theo hướng của nó), `Purge`/`Close`/`Delete` (đích
//!   chính tài khoản) → `Applied`, không nhạy cảm;
//!   `resulting_generation` của sổ quota phía ghi. Purge không mục
//!   đủ tuổi là `NoChange` không tiêu hao: không ghi sổ.
//! - **Sensitive** đứng một mình ([`crate::sensitive_action`]):
//!   chỉ `DeleteSpace`/`DeleteItem`/`ChangeSpaceConfiguration`/
//!   `TransferOwnership`, `sensitive_action` bắt buộc đúng thao tác
//!   trên đúng đích của mục, kết cục `Applied` — riêng
//!   `ChangeSpaceConfiguration` còn `NoChangeRecorded` khi đề xuất
//!   bằng cấu hình hiện tại (ngoại lệ `NoChange` có ghi thứ ba, xem
//!   dưới; ba kind còn lại với `NoChangeRecorded` ngoài ma trận ở
//!   cả `record` lẫn `rehydrate`) — không `resulting_generation`
//!   kể cả `NoChangeRecorded` (generation của thao tác chính phía
//!   space thuộc sổ space; sổ này chỉ giữ nửa nhạy cảm). Thao tác
//!   chính phía space vẫn là nghĩa vụ tầng gọi/sổ space trong cùng
//!   giao dịch.
//!
//! Mặc định **không ghi**: chỉ ghi đúng các kind/kết cục trên, tức
//! kind nguồn ghi rõ tiêu hao UUID. `NoChange` không ghi phía nguồn
//! không tiêu hao, không ghi sổ (trình lại đúng UUID cho đúng kind
//! đó vẫn được phía nguồn; cấm tái dùng UUID đã trình cho kind/họ
//! khác là nghĩa vụ tầng gọi mà sổ không quan sát được — điểm chờ
//! Smith). Ba ngoại lệ `NoChange` **có ghi** (`Health` kết nối
//! cloud, `Configure` sao lưu giống hệt, và
//! `ChangeSpaceConfiguration` đề xuất bằng cấu hình hiện tại —
//! phía nguồn ghi thao tác cuối + tăng `generation` cấu hình, sổ
//! space ghi mục `Change`/`NoChangeRecorded` cùng UUID) tiêu hao
//! UUID và thành thao tác cuối phía nguồn nên bắt buộc ghi sổ,
//! nếu không UUID đó tái dùng chéo kind/họ được; riêng ngoại lệ
//! thứ ba ghi kết cục `NoChangeRecorded` (không ghi thành
//! `Applied`) và chỉ đúng kind `ChangeSpaceConfiguration`.
//!
//! Cặp UUID trùng có chủ đích của cùng một thao tác (UUID nhạy cảm
//! trùng UUID họ chính) là **một** mục duy nhất mang cả hai trục.
//! Tổ hợp cặp hợp lệ duy nhất: bảy ngoại lệ tiêu hao (đổi email,
//! thu hồi thiết bị, thu hồi thành viên, ngắt cloud, tắt sao lưu,
//! khởi tạo chuyển két, khởi tạo promote chuyển két) cộng
//! `DeleteAccount` cặp đóng tài khoản, và Sensitive đứng một
//! mình đúng bốn thao tác trên. Mọi tổ hợp khác — nhạy cảm trên
//! kind không cặp, thiếu cặp bắt buộc, đích cặp lệch đích mục,
//! `DeleteAccount`/`RevokeDevice`/`RevokeMember`/
//! `DisconnectCloud`/`TransferVault`/`PromoteVaultTransfer`/
//! `ChangeEmail`/`DisableBackup` đứng một mình — bị từ chối ở
//! `record` và `rehydrate`.
//!
//! Bảy ngoại lệ tiêu hao: thử lại exact còn là thao tác cuối phía
//! nguồn, trình grant tươi cùng UUID, đi đường ngoại lệ của
//! aggregate nguồn và nhận kết cục đã ghi, **không ghi lại, không
//! xung đột, không tiêu hao lại**. Phía sổ: tầng gọi tra
//! [`AccountOperationLedger::lookup`] trước, nhận `ExactRetry`,
//! rồi đi đường ngoại lệ nguồn; sổ không cấp grant và không thay
//! §4.4. Ghi lại exact cùng mọi trục (nếu tầng gọi lỡ gọi `record`)
//! là `AlreadyApplied` không hiệu ứng, không phải xung đột.
//!
//! # Fingerprint ý định mờ
//!
//! [`OperationIntentFingerprint`] là giá trị mờ cố định 32 byte,
//! chỉ so bằng: domain **không băm**, không chọn thuật toán (G2/
//! Smith chốt). Tầng gọi tính fingerprint ràng buộc **chỉ** các
//! trục ý định của thao tác (họ/kind/đích/cặp nhạy cảm và mọi trục
//! ý định phía nguồn như tham số thao tác của aggregate nguồn),
//! loại ảnh chụp nhất thời (chính sách, `now`, cửa sổ bằng chứng).
//! Kết cục đã ghi và `resulting_generation` là trục **kết quả**,
//! không phải ý định (chưa biết trước khi thao tác nguồn chạy, nên
//! không thể ràng buộc vào fingerprint trình ở tra cứu): chúng là
//! trục exact riêng của mục/tóm tắt — `record` ghi lại exact mọi
//! trục kể cả hai trục này mới là `AlreadyApplied`, lệch là xung
//! đột — còn [`AccountOperationLedger::lookup`] không trình/không
//! so hai trục này mà trả chúng trong tóm tắt của mục đã ghi ở
//! `ExactRetry`. Toàn 0 bị từ chối (giá trị rỗng/chưa khởi tạo).
//! `Debug` che. Fingerprint không thay các trục đóng của mục: lệch
//! trục đóng là xung đột kể cả fingerprint giống, và UUID trùng
//! chéo họ là xung đột kể cả fingerprint giống.
//!
//! `resulting_generation` của cùng một instance aggregate nguồn
//! tăng nghiêm ngặt theo thứ tự mục (generation nguồn không bao
//! giờ trùng/lùi; khoảng nhảy được phép vì thao tác genesis/ghi ở
//! sổ khác không để mục ở sổ này): mục mới (UUID mới) trùng hoặc
//! lùi generation so với mục trước của cùng instance bị từ chối ở
//! cả `record` lẫn `rehydrate`, instance khác cùng generation vẫn
//! hợp lệ. Instance suy theo họ/đích, khớp aggregate nguồn thật:
//! thiết bị/đổi email/sao lưu két/nhật ký/quota/đóng tài khoản là
//! aggregate duy nhất của tài khoản nên khóa theo họ (đóng tài
//! khoản **không** theo `closure_id`: đổi `closure_id` không tạo
//! instance mới để trùng/lùi generation); tư cách thành viên là
//! aggregate `SpaceMembership` của một space nên khóa theo
//! `space_id` duy nhất, **không** kèm member (thành viên luân
//! chuyển trong cùng aggregate, generation tăng xuyên các thành
//! viên: cùng space đổi member vẫn cùng instance); kết nối cloud
//! theo kết nối; chuyển két theo `transfer_id`; họ còn lại (không
//! `resulting_generation`) theo đích instance của chúng. Residual
//! đóng tài khoản: sổ không pin `closure_id` xuyên các mục — mục
//! đổi `closure_id` mà generation tăng nghiêm ngặt vẫn qua bước
//! generation của sổ; `closure_id` cố định là bất biến của
//! aggregate nguồn/tầng gọi trong cùng giao dịch, sổ không tuyên
//! bố hai mục cùng một `closure_id`.
//!
//! # Tra cứu và ghi
//!
//! [`AccountOperationLedger::lookup`] thuần, không mutate, không
//! ảnh hưởng đồng hồ/trần: chỉ gọi **sau** xác thực + kiểm scope
//! của tài khoản (sổ không phải oracle tồn tại thao tác cho người
//! chưa xác thực; tầng gọi rate-limit endpoint). Trả `Unseen` (UUID
//! chưa ghi, trục hợp lệ và không phải `AccountCreation`: tầng gọi
//! đi đường thường phía nguồn), `ExactRetry` kèm tóm tắt mục đã ghi
//! (mọi trục trình lại exact: tầng gọi trả kết cục đã ghi/đi đường
//! ngoại lệ nguồn, không ghi lại, không hiệu ứng), hoặc `Conflict`
//! (UUID đã ghi lệch bất kỳ trục ý định nào, trục trình lại ngoài
//! ma trận/UUID nil/fingerprint 0, hoặc `AccountCreation` không
//! exact mục genesis sequence 1 — kể cả UUID chưa ghi, vì genesis
//! đã là mục duy nhất của họ này: từ chối generic). Tra cứu không
//! so kết cục/`resulting_generation` (trục kết quả, xem mục
//! Fingerprint): tóm tắt `ExactRetry` trả hai trục đã ghi đó. Tra
//! cứu không cấp quyền, không chứng minh người trình là chủ tài
//! khoản.
//!
//! [`AccountOperationLedger::record`] chỉ nhận
//! [`VerifiedOperationRecordAssertion`] trường riêng tư, không
//! `Clone`/`Serialize`, tiêu hao theo giá trị kể cả khi bị từ chối,
//! mint duy nhất từ kết cục đã ghi của aggregate nguồn trong cùng
//! giao dịch mà thao tác đó tiêu hao đúng UUID này (khẳng định tự
//! thân không chứng minh kết cục nguồn thật tồn tại; Security kiểm
//! call-site khi nối thật). Thứ tự kiểm cố định, lỗi không mutate
//! dở: (1) cấu trúc — chính sách lưu kèm dương, UUID không nil,
//! fingerprint khác 0; (2) đồng hồ — `now` không lùi dưới
//! `recorded_at` mục cuối; (3) ma trận họ/kind/đích/cặp/kết cục/
//! `resulting_generation`/tài khoản khẳng định; (4) trùng UUID —
//! exact mọi trục là `AlreadyApplied` không hiệu ứng/không tăng
//! `generation`, lệch trục là xung đột; (5) generation nguồn —
//! UUID mới mà `resulting_generation` trùng/lùi so với mục trước
//! của cùng instance aggregate nguồn là xung đột (ghi lại exact ở
//! bước 4 không bị bước này chặn; không suy được instance cho
//! mục có `resulting_generation` là từ chối fail-closed, không
//! bỏ qua bước này); (6) trần — đầy là
//! `LedgerFull`; (7) mutate — append đúng một mục, `sequence` và
//! `generation` cùng tăng 1, đúng một hiệu ứng
//! `OperationRecorded { sequence }`.
//!
//! `sequence` từ 1 liên tục không tái dùng; `generation` =
//! `last_sequence + 1` exact (sổ genesis một mục `generation` 2).
//! `recorded_at` đơn điệu không lùi. Chính sách
//! [`AccountOperationLedgerPolicy::max_tracked_entries`] dương do
//! tầng gọi truyền tường minh, lưu cùng bản ghi, không
//! `Default`/hằng số: giá trị sản phẩm chờ Smith, trần cực lớn là
//! cấu hình sai (sổ phình không chặn), trần nhỏ là brick ghi mới
//! khi đầy (thao tác nguồn phải hủy cùng giao dịch) — tầng cấu hình
//! chịu trách nhiệm chặn trên/dưới khi Smith chốt số. Đổi chính
//! sách là di trú tường minh từng sổ: trần mới phải lớn hơn hoặc
//! bằng số mục hiện có, không evict/xóa mục để vừa trần; thu hẹp
//! dưới số mục hiện có thì sổ không dựng lại được
//! ([`AccountOperationLedger::rehydrate`] từ chối fail-closed),
//! không ghi đè hàng loạt theo cấu hình toàn cục.
//!
//! # Genesis
//!
//! [`crate::account_creation::plan_account_creation`] dựng sổ này
//! là aggregate thứ bảy của bundle genesis: mục sequence 1 chính
//! thao tác tạo tài khoản (`generation` 2), chính sách + fingerprint
//! ý định truyền tường minh trong yêu cầu, fingerprint không gồm
//! chính sách; chính sách/fingerprint hỏng ở bước cấu trúc thắng
//! gắn kết khẳng định. Thử lại tạo tài khoản sau commit: tầng gọi
//! tra sổ theo UUID thao tác tạo **trước** kế hoạch, exact trả tài
//! khoản đã tạo chỉ trong cùng phiên nghi thức genesis đã xác thực
//! phía server (điều kiện phiên genesis giữ nguyên), lệch trục là
//! xung đột generic.
//!
//! # Dựng lại, lỗi, Debug
//!
//! [`AccountOperationLedger::rehydrate`] đối chiếu hàng rào kỳ vọng
//! độc lập (tài khoản + chính sách + `generation` exact, suy từ
//! hàng CSDL không lấy từ chính bản ghi/request) và từ chối
//! fail-closed: sequence không liên tục từ 1, UUID trùng/nil,
//! `generation` lệch exact `last_sequence + 1`, `recorded_at` lùi,
//! họ/kind/đích/cặp/kết cục/`resulting_generation` ngoài ma trận,
//! `resulting_generation` trùng/lùi trong cùng instance aggregate
//! nguồn, fingerprint 0, mục đầu không phải genesis
//! `AccountCreation` sequence 1 đúng tài khoản, số mục vượt trần
//! `policy.max_tracked_entries` lưu kèm (kiểm sau khi hàng rào kỳ
//! vọng khớp exact; hàng rào lệch vẫn `SnapshotMismatch` trước).
//! Di trú trần mới phải lớn hơn hoặc bằng số mục hiện có, không
//! evict; thu hẹp dưới số mục của sổ thì không dựng lại được,
//! fail-closed. Aggregate/bản ghi/khẳng định/hiệu ứng/kết cục/
//! tóm tắt không `Clone`/`Copy`/`Default`/`Serialize`, không cache
//! qua request; trục giá trị không `Default`/`Serialize`. `Debug`
//! mọi kiểu công khai che toàn bộ (kể cả fingerprint/UUID/đích);
//! ra ngoài chỉ [`AccountOperationLedgerError::public_code`]
//! generic duy nhất `operation.ledger_not_available` cho mọi lý
//! do, cấm đưa `Display`/`Debug` nội bộ ra API hay log.
//!
//! # Hợp đồng tầng gọi / DB
//!
//! Một giao dịch duy nhất cho mỗi thao tác ghi: tra sổ (sau xác
//! thực + scope) → aggregate nguồn (CAS `generation`) + audit +
//! outbox + ghi sổ này (CAS `generation` của sổ) + ghi bản ghi mọi
//! aggregate đã đổi; lỗi bất kỳ bước nào rollback toàn bộ. Khóa
//! duy nhất vĩnh viễn `(account_id, operation UUID)` trong CSDL
//! là hàng rào cuối chống ghi đồng thời hai giao dịch cùng UUID
//! (domain thuần không tự nguyên tử được); xung đột khóa là từ
//! chối generic, không ghi đè. Không xóa mục kể cả sau đóng tài
//! khoản/xóa sổ quota/purge nhật ký: sổ này sống lâu hơn mọi
//! aggregate nguồn. Rate-limit endpoint tra/ghi thuộc tầng gọi.
//!
//! # Điểm chờ Smith, đóng fail-closed / tham số hóa
//!
//! Giá trị + chặn trên/dưới `max_tracked_entries` (tham số hóa,
//! không số tự đặt); thuật toán fingerprint + danh sách trục ý
//! định canonical từng họ khi nối thật (G2); `backup_operation_id`
//! genesis không mục riêng (UUID ràng buộc trong fingerprint tạo
//! tài khoản + thao tác cuối sao lưu, tầng gọi cấm tái dùng — nếu
//! Smith muốn mục riêng sequence 2 thì `generation` genesis đổi);
//! UUID đã trình cho `NoChange` không ghi không tái dùng chéo kind
//! (sổ không quan sát được, nghĩa vụ tầng gọi); thứ tự khóa nhiều
//! sổ khi chuyển hạch toán quota/chuyển chủ đã chốt ở doc
//! [`crate::space_operation_ledger`]; di trú sổ cho tài khoản tạo
//! trước module này; retention lưu trữ
//! vật lý của mục vĩnh viễn (nén/lưu trữ lạnh không được phá tra
//! cứu exact/conflict).
//!
//! # Tripwire visibility plan/commit record nội bộ
//!
//! `AccountOperationLedger::plan_record` (arity 2), `commit_record`
//! (arity 1) và kiểu kế hoạch `AccountOperationRecordPlan` là
//! `pub(crate)` opaque không `Clone`: chỉ composite nguyên tử nội bộ
//! crate lập kế hoạch mọi đích trước rồi commit tất cả; đường công
//! khai duy nhất vẫn là `record` nguyên khối. Disclaimer blindness
//! trung thực: doctest không phân biệt hàm vắng
//! mặt/private/`pub(crate)`/`cfg(test)` — mọi dạng không gọi được từ
//! ngoài đều xanh như nhau, không pin mức visibility nội bộ; tripwire
//! không chặn rename/tên khác, `From`/free function/trait
//! method/wrapper/re-export ở nơi khác, và không chứng minh không còn
//! đường forge/mint nào khác. Mức thu hẹp dựa vào visibility + review +
//! grep inventory, không dựa riêng doctest. Re-widen protocol: chỉ mở
//! lại `pub` khi adapter wiring thật có caller hợp lệ ngoài crate, ghi
//! rõ caller/lý do trong residual doc, gỡ/điều chỉnh tripwire tương ứng
//! trong cùng thay đổi và cross-review; không mở vì tiện test/fixture.
//!
//! ```compile_fail
//! use duovault_domain::operation_ledger::AccountOperationLedger;
//! fn call(ledger: &AccountOperationLedger) {
//!     let _ = ledger.plan_record(todo!(), todo!());
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_domain::operation_ledger::AccountOperationLedger;
//! fn call(mut ledger: AccountOperationLedger) {
//!     let _ = ledger.commit_record(todo!());
//! }
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::operation_ledger::AccountOperationRecordPlan;
//! ```
//!
//! ```compile_fail
//! use duovault_domain::operation_ledger::AccountOperationLedger;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<AccountOperationLedger>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::operation_ledger::AccountOperationLedger;
//! let _ledger = AccountOperationLedger::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::operation_ledger::AccountOperationLedger;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<AccountOperationLedger>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::operation_ledger::AccountOperationLedgerRecord;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<AccountOperationLedgerRecord>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::operation_ledger::VerifiedOperationRecordAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VerifiedOperationRecordAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::operation_ledger::VerifiedOperationRecordAssertion;
//! let _assertion = VerifiedOperationRecordAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::operation_ledger::AccountOperationLedgerEffect;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<AccountOperationLedgerEffect>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::operation_ledger::AccountOperationLedgerOutcome;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<AccountOperationLedgerOutcome>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::operation_ledger::OperationLookupOutcome;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<OperationLookupOutcome>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::operation_ledger::RecordedOperationSummary;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<RecordedOperationSummary>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::operation_ledger::AccountOperationLedgerPolicy;
//! let _policy = AccountOperationLedgerPolicy::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::operation_ledger::AccountOperationLedgerPolicy;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<AccountOperationLedgerPolicy>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::operation_ledger::OperationIntentFingerprint;
//! let _fingerprint = OperationIntentFingerprint::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::operation_ledger::OperationIntentFingerprint;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<OperationIntentFingerprint>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::operation_ledger::OperationFamily;
//! let _family = OperationFamily::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::operation_ledger::OperationKind;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<OperationKind>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::operation_ledger::OperationTarget;
//! let _target = OperationTarget::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::operation_ledger::OperationRecordedOutcome;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<OperationRecordedOutcome>();
//! ```

use std::collections::{HashMap, HashSet};
use std::fmt;

use thiserror::Error;
use uuid::Uuid;

use crate::account_closure::AccountClosureRecordedOutcome;
use crate::cloud_connection::CloudConnectionRecordedOutcome;
use crate::device_registry::DeviceRecordedOutcome;
use crate::email_change::EmailChangeRecordedOutcome;
use crate::ids::{
    AccountClosureId, AccountId, CloudConnectionId, DeviceId, EmailChangeId, EmailIdentityId,
    ItemId, SpaceId, VaultSnapshotId, VaultTransferId,
};
use crate::invite::UnixSeconds;
use crate::membership::MembershipRecordedOutcome;
use crate::quota_ledger::QuotaTransferDirection;
use crate::sensitive_action::{EmailChangeVariant, SensitiveAction};
use crate::vault_backup::VaultBackupRecordedOutcome;

const PUBLIC_CODE: &str = "operation.ledger_not_available";

macro_rules! redacted_debug {
    ($($name:ident),+ $(,)?) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    )+};
}

/// Chính sách sổ khử trùng lặp do tầng gọi truyền tường minh: trần
/// số mục theo dõi đã chốt ở
/// [`crate::cto_policy::ACCOUNT_OPERATION_LEDGER_MAX_ENTRIES`]
/// (CTO-LEDGER-01, constructor
/// [`AccountOperationLedgerPolicy::cto`]); không `Default`; trần
/// phải dương và không vượt hằng CTO, kiểm ở genesis, mọi lần ghi
/// và dựng lại. Sổ bất biến; làn khẩn cấp CTO dành
/// [`crate::cto_policy::LEDGER_EMERGENCY_LANE_TARGET_PERCENT`]% cuối
/// trần cho sáu kind khẩn cấp đóng (ghi thường dừng ở
/// `cap - reserve`, khẩn cấp ghi tới `cap`; cap < 20 reserve = 0).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct AccountOperationLedgerPolicy {
    pub max_tracked_entries: u64,
}

impl AccountOperationLedgerPolicy {
    pub(crate) fn validate(self) -> Result<(), AccountOperationLedgerError> {
        if !crate::cto_policy::ledger_cap_within_cto(
            self.max_tracked_entries,
            crate::cto_policy::ACCOUNT_OPERATION_LEDGER_MAX_ENTRIES,
        ) {
            return Err(AccountOperationLedgerError::InvalidPolicy);
        }
        Ok(())
    }
}

/// Fingerprint ý định mờ cố định 32 byte, chỉ so bằng: domain không
/// băm, không chọn thuật toán; tầng gọi tính ràng buộc chỉ các trục
/// ý định, không gồm kết cục đã ghi/`resulting_generation` (trục
/// kết quả exact riêng của mục/tóm tắt, doc module). Toàn 0 là giá
/// trị rỗng/chưa khởi tạo, bị từ
/// chối ở tra cứu/ghi/dựng lại. Không `Default`/`Serialize`,
/// `Debug` che; [`OperationIntentFingerprint::as_bytes`] chỉ cho
/// tầng gọi ghi/đọc hàng CSDL của chính sổ này.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct OperationIntentFingerprint([u8; 32]);

impl OperationIntentFingerprint {
    /// Bọc 32 byte fingerprint tầng gọi đã tính. Toàn 0 vẫn dựng
    /// được ở kiểu này để đường ghi/tra/dựng lại từ chối tường minh
    /// theo thứ tự kiểm đã đóng, không âm thầm sửa thành giá trị
    /// khác.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Byte fingerprint cho ánh xạ lưu trữ của sổ; cấm đưa ra API,
    /// log hay `Debug`.
    #[must_use]
    pub const fn as_bytes(self) -> [u8; 32] {
        self.0
    }

    pub(crate) const fn is_zero(self) -> bool {
        let mut index = 0;
        while index < self.0.len() {
            if self.0[index] != 0 {
                return false;
            }
            index += 1;
        }
        true
    }
}

/// Họ thao tác đóng của một mục sổ (bảng đối chiếu ở doc module).
/// Không `Default`/`Serialize`, `Debug` che.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationFamily {
    AccountCreation,
    SpaceCreation,
    Device,
    EmailChange,
    Membership,
    CloudConnection,
    AccountClosure,
    VaultBackup,
    VaultTransfer,
    AccountAudit,
    Quota,
    Sensitive,
}

/// Kind tạo tài khoản đóng: chỉ genesis.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountCreationOperationKind {
    Create,
}

/// Kind tạo space đóng (sổ của chủ).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpaceCreationOperationKind {
    Create,
}

/// Kind thiết bị đóng, suy từ fingerprint thao tác cuối của
/// [`crate::device_registry`].
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeviceOperationKind {
    Enroll,
    Revoke,
    Promote,
}

/// Kind đổi email đóng, suy từ fingerprint của
/// [`crate::email_change`].
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum EmailChangeOperationKind {
    ApplyWithOldEmailAccess,
    InitiateWithoutOldEmailAccess,
    CancelPending,
    CompletePending,
}

/// Kind tư cách thành viên đóng phía chủ thể thao tác; rời hệ thống
/// khóa space không thuộc sổ này (doc module).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum MembershipOperationKind {
    Join,
    Revoke,
    Leave,
}

/// Kind kết nối cloud đóng, suy từ fingerprint của
/// [`crate::cloud_connection`].
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum CloudConnectionOperationKind {
    Create,
    Health,
    Disconnect,
    Reconnect,
}

/// Kind đóng tài khoản đóng, suy từ fingerprint của
/// [`crate::account_closure`] cộng `ObserveTime` (định danh tầng
/// gọi mint cho giao dịch quan sát kết cục `Applied`, doc module).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountClosureOperationKind {
    ConfirmClosure,
    ObserveOutcome,
    ObserveAuthorizationRevoked,
    ObserveTime,
}

/// Kind sao lưu két đóng ghi được, suy từ
/// [`crate::vault_backup::VaultBackupFingerprintKind`] trừ `Create`
/// genesis (doc module).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum VaultBackupOperationKind {
    Configure,
    Disable,
    Start,
    Complete,
    Fail,
    Abort,
    ConfirmCleanup,
    BeginRestore,
    CompleteRestore,
    AbortRestore,
    ObserveTime,
}

/// Kind chuyển két đóng, suy từ
/// [`crate::vault_transfer::VaultTransferFingerprintKind`].
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum VaultTransferOperationKind {
    Create,
    BeginTransfer,
    ReportProgress,
    MarkStored,
    BeginReceipt,
    ConfirmReceipt,
    InitiatePromotion,
    EffectuatePromotion,
    CompletePromotion,
    Cancel,
    Fail,
    InvalidateDestinationRevoked,
    ObserveTime,
    ConfirmRelayCleanup,
}

/// Kind nhật ký cấp tài khoản đóng ghi được: chỉ purge (append
/// không mục riêng, doc module).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountAuditOperationKind {
    Purge,
}

/// Kind quota đóng, suy từ fingerprint của
/// [`crate::quota_ledger`].
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum QuotaOperationKind {
    Reserve,
    Convert,
    ReleaseItem,
    HoldMigration,
    ReleaseMigration,
    ReleaseSpace,
    Transfer,
    Purge,
    Close,
    Delete,
}

/// Kind nhạy cảm đứng một mình đóng: đúng bốn thao tác §4.4 không
/// cặp họ chính cấp tài khoản (doc module).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum SensitiveOperationKind {
    DeleteSpace,
    DeleteItem,
    ChangeSpaceConfiguration,
    TransferOwnership,
}

/// Kind đóng của một mục, bọc enum kind từng họ. Họ suy duy nhất từ
/// kind qua [`OperationKind::family`]; trình họ lệch kind là ngoài
/// ma trận. Không `Default`/`Serialize`, `Debug` che.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationKind {
    AccountCreation(AccountCreationOperationKind),
    SpaceCreation(SpaceCreationOperationKind),
    Device(DeviceOperationKind),
    EmailChange(EmailChangeOperationKind),
    Membership(MembershipOperationKind),
    CloudConnection(CloudConnectionOperationKind),
    AccountClosure(AccountClosureOperationKind),
    VaultBackup(VaultBackupOperationKind),
    VaultTransfer(VaultTransferOperationKind),
    AccountAudit(AccountAuditOperationKind),
    Quota(QuotaOperationKind),
    Sensitive(SensitiveOperationKind),
}

impl OperationKind {
    /// Họ duy nhất của kind này.
    #[must_use]
    pub const fn family(self) -> OperationFamily {
        match self {
            Self::AccountCreation(_) => OperationFamily::AccountCreation,
            Self::SpaceCreation(_) => OperationFamily::SpaceCreation,
            Self::Device(_) => OperationFamily::Device,
            Self::EmailChange(_) => OperationFamily::EmailChange,
            Self::Membership(_) => OperationFamily::Membership,
            Self::CloudConnection(_) => OperationFamily::CloudConnection,
            Self::AccountClosure(_) => OperationFamily::AccountClosure,
            Self::VaultBackup(_) => OperationFamily::VaultBackup,
            Self::VaultTransfer(_) => OperationFamily::VaultTransfer,
            Self::AccountAudit(_) => OperationFamily::AccountAudit,
            Self::Quota(_) => OperationFamily::Quota,
            Self::Sensitive(_) => OperationFamily::Sensitive,
        }
    }
}

/// Phân loại làn khẩn cấp đóng theo kind (CTO): đúng sáu kind
/// khẩn cấp, mọi kind còn lại là thường. `match` exhaustive không
/// wildcard để thêm kind mới buộc xét lại phân loại; tầng gọi không
/// truyền cờ emergency.
const fn is_emergency_kind(kind: OperationKind) -> bool {
    match kind {
        OperationKind::AccountCreation(AccountCreationOperationKind::Create) => false,
        OperationKind::SpaceCreation(SpaceCreationOperationKind::Create) => false,
        OperationKind::Device(DeviceOperationKind::Enroll) => false,
        OperationKind::Device(DeviceOperationKind::Revoke) => true,
        OperationKind::Device(DeviceOperationKind::Promote) => false,
        OperationKind::EmailChange(EmailChangeOperationKind::ApplyWithOldEmailAccess) => false,
        OperationKind::EmailChange(EmailChangeOperationKind::InitiateWithoutOldEmailAccess) => {
            false
        }
        OperationKind::EmailChange(EmailChangeOperationKind::CancelPending) => true,
        OperationKind::EmailChange(EmailChangeOperationKind::CompletePending) => false,
        OperationKind::Membership(MembershipOperationKind::Join) => false,
        OperationKind::Membership(MembershipOperationKind::Revoke) => true,
        OperationKind::Membership(MembershipOperationKind::Leave) => false,
        OperationKind::CloudConnection(CloudConnectionOperationKind::Create) => false,
        OperationKind::CloudConnection(CloudConnectionOperationKind::Health) => false,
        OperationKind::CloudConnection(CloudConnectionOperationKind::Disconnect) => false,
        OperationKind::CloudConnection(CloudConnectionOperationKind::Reconnect) => false,
        OperationKind::AccountClosure(AccountClosureOperationKind::ConfirmClosure) => true,
        OperationKind::AccountClosure(AccountClosureOperationKind::ObserveOutcome) => false,
        OperationKind::AccountClosure(AccountClosureOperationKind::ObserveAuthorizationRevoked) => {
            false
        }
        OperationKind::AccountClosure(AccountClosureOperationKind::ObserveTime) => false,
        OperationKind::VaultBackup(VaultBackupOperationKind::Configure) => false,
        OperationKind::VaultBackup(VaultBackupOperationKind::Disable) => false,
        OperationKind::VaultBackup(VaultBackupOperationKind::Start) => false,
        OperationKind::VaultBackup(VaultBackupOperationKind::Complete) => false,
        OperationKind::VaultBackup(VaultBackupOperationKind::Fail) => false,
        OperationKind::VaultBackup(VaultBackupOperationKind::Abort) => false,
        OperationKind::VaultBackup(VaultBackupOperationKind::ConfirmCleanup) => false,
        OperationKind::VaultBackup(VaultBackupOperationKind::BeginRestore) => false,
        OperationKind::VaultBackup(VaultBackupOperationKind::CompleteRestore) => false,
        OperationKind::VaultBackup(VaultBackupOperationKind::AbortRestore) => false,
        OperationKind::VaultBackup(VaultBackupOperationKind::ObserveTime) => false,
        OperationKind::VaultTransfer(VaultTransferOperationKind::Create) => false,
        OperationKind::VaultTransfer(VaultTransferOperationKind::BeginTransfer) => false,
        OperationKind::VaultTransfer(VaultTransferOperationKind::ReportProgress) => false,
        OperationKind::VaultTransfer(VaultTransferOperationKind::MarkStored) => false,
        OperationKind::VaultTransfer(VaultTransferOperationKind::BeginReceipt) => false,
        OperationKind::VaultTransfer(VaultTransferOperationKind::ConfirmReceipt) => false,
        OperationKind::VaultTransfer(VaultTransferOperationKind::InitiatePromotion) => false,
        OperationKind::VaultTransfer(VaultTransferOperationKind::EffectuatePromotion) => false,
        OperationKind::VaultTransfer(VaultTransferOperationKind::CompletePromotion) => false,
        OperationKind::VaultTransfer(VaultTransferOperationKind::Cancel) => false,
        OperationKind::VaultTransfer(VaultTransferOperationKind::Fail) => false,
        OperationKind::VaultTransfer(VaultTransferOperationKind::InvalidateDestinationRevoked) => {
            false
        }
        OperationKind::VaultTransfer(VaultTransferOperationKind::ObserveTime) => false,
        OperationKind::VaultTransfer(VaultTransferOperationKind::ConfirmRelayCleanup) => false,
        OperationKind::AccountAudit(AccountAuditOperationKind::Purge) => false,
        OperationKind::Quota(QuotaOperationKind::Reserve) => false,
        OperationKind::Quota(QuotaOperationKind::Convert) => false,
        OperationKind::Quota(QuotaOperationKind::ReleaseItem) => false,
        OperationKind::Quota(QuotaOperationKind::HoldMigration) => false,
        OperationKind::Quota(QuotaOperationKind::ReleaseMigration) => false,
        OperationKind::Quota(QuotaOperationKind::ReleaseSpace) => false,
        OperationKind::Quota(QuotaOperationKind::Transfer) => false,
        OperationKind::Quota(QuotaOperationKind::Purge) => false,
        OperationKind::Quota(QuotaOperationKind::Close) => false,
        OperationKind::Quota(QuotaOperationKind::Delete) => false,
        OperationKind::Sensitive(SensitiveOperationKind::DeleteSpace) => true,
        OperationKind::Sensitive(SensitiveOperationKind::DeleteItem) => true,
        OperationKind::Sensitive(SensitiveOperationKind::ChangeSpaceConfiguration) => false,
        OperationKind::Sensitive(SensitiveOperationKind::TransferOwnership) => false,
    }
}

/// Giới hạn ghi mới theo làn của sổ này: ủy quyền phép tính dùng
/// chung `crate::cto_policy::ledger_record_limit` (khẩn cấp tới
/// `cap`, thường tới `cap - reserve`).
const fn record_limit(policy: AccountOperationLedgerPolicy, kind: OperationKind) -> u64 {
    crate::cto_policy::ledger_record_limit(policy.max_tracked_entries, is_emergency_kind(kind))
}

/// Đích quota đóng theo kind quota (doc module).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum QuotaOperationTarget {
    Item {
        space_id: SpaceId,
        item_id: ItemId,
    },
    Migration {
        migration_id: crate::ids::SpaceCloudMigrationId,
        space_id: SpaceId,
    },
    Space(SpaceId),
    Account(AccountId),
    Transfer {
        space_id: SpaceId,
        from_owner: AccountId,
        to_owner: AccountId,
        direction: QuotaTransferDirection,
    },
}

/// Đích nhạy cảm đứng một mình đóng theo kind nhạy cảm.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum SensitiveOperationTarget {
    Space(SpaceId),
    Item {
        space_id: SpaceId,
        item_id: ItemId,
    },
    TransferOwnership {
        space_id: SpaceId,
        recipient: AccountId,
    },
}

/// Đích đóng của một mục theo họ/kind (bảng ở doc module). Chỉ định
/// danh, không PII/tên/metadata. Không `Default`/`Serialize`,
/// `Debug` che.
///
/// Sao lưu két: `Configure`/`Disable` mang thiết bị, không ảnh
/// chụp; `Start`/`Complete`/`Abort`/`BeginRestore`/
/// `CompleteRestore`/`AbortRestore` mang cả hai; `Fail`/
/// `ConfirmCleanup`/`ObserveTime` mang ảnh chụp, không thiết bị.
/// Chuyển két: máy đích `Some` đúng ở `Create`/`InitiatePromotion`
/// (hai kind cặp grant nhạy cảm đúng máy đích).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationTarget {
    Account(AccountId),
    Space(SpaceId),
    Device(DeviceId),
    EmailChange {
        from: EmailIdentityId,
        to: EmailIdentityId,
        change_id: Option<EmailChangeId>,
    },
    Membership {
        space_id: SpaceId,
        member: AccountId,
    },
    CloudConnection(CloudConnectionId),
    AccountClosure {
        closure_id: AccountClosureId,
    },
    VaultBackup {
        device_id: Option<DeviceId>,
        snapshot_id: Option<VaultSnapshotId>,
    },
    VaultTransfer {
        transfer_id: VaultTransferId,
        destination_device_id: Option<DeviceId>,
    },
    Quota(QuotaOperationTarget),
    Sensitive(SensitiveOperationTarget),
}

/// Kết cục đã ghi tạo tài khoản đóng.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountCreationRecordedOutcome {
    Created,
}

/// Kết cục đã ghi tạo space đóng.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpaceCreationRecordedOutcome {
    Created,
}

/// Kết cục đã ghi chuyển két đóng, suy từ kết cục ghi được của
/// [`crate::vault_transfer`] (`NoChange`/`AlreadyApplied` không
/// ghi sổ).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum VaultTransferRecordedOutcome {
    Applied,
    ReceiptVerified,
    PromoteReady,
}

/// Kết cục đã ghi purge nhật ký đóng (`NoChange`/`AlreadyApplied`
/// phía nguồn không ghi sổ).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountAuditRecordedOutcome {
    Applied,
}

/// Kết cục đã ghi quota đóng (`NoChange`/`AlreadyApplied` phía
/// nguồn không ghi sổ).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum QuotaRecordedOutcome {
    Applied,
}

/// Kết cục đã ghi nhạy cảm đứng một mình đóng: thao tác chính phía
/// space đã áp dụng trong cùng giao dịch (nghĩa vụ tầng gọi).
/// `NoChangeRecorded` chỉ cho `ChangeSpaceConfiguration` đề xuất
/// bằng cấu hình hiện tại (ngoại lệ `NoChange` có ghi thứ ba, doc
/// module), không bao giờ ghi thành `Applied`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum SensitiveRecordedOutcome {
    Applied,
    NoChangeRecorded,
}

/// Loại kết cục đã ghi đóng của một mục, bọc nguyên
/// `RecordedOutcome` nguồn nơi nguồn có. Không
/// `Default`/`Serialize`, `Debug` che.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationRecordedOutcome {
    AccountCreation(AccountCreationRecordedOutcome),
    SpaceCreation(SpaceCreationRecordedOutcome),
    Device(DeviceRecordedOutcome),
    EmailChange(EmailChangeRecordedOutcome),
    Membership(MembershipRecordedOutcome),
    CloudConnection(CloudConnectionRecordedOutcome),
    AccountClosure(AccountClosureRecordedOutcome),
    VaultBackup(VaultBackupRecordedOutcome),
    VaultTransfer(VaultTransferRecordedOutcome),
    AccountAudit(AccountAuditRecordedOutcome),
    Quota(QuotaRecordedOutcome),
    Sensitive(SensitiveRecordedOutcome),
}

/// Khẳng định ghi sổ đã được **server xác minh**: kết cục đã ghi của
/// aggregate nguồn trong cùng giao dịch tiêu hao đúng
/// `operation_uuid` này, mọi trục exact như mục sẽ ghi. Trường
/// riêng tư, không `Clone`/`Copy`/`Default`/`Serialize`, `Debug`
/// che, tiêu hao theo giá trị kể cả khi bị từ chối; đường dựng duy
/// nhất [`VerifiedOperationRecordAssertion::from_server_verification`].
/// Khẳng định tự thân không chứng minh kết cục nguồn thật tồn tại:
/// cấm mint từ cờ/bool máy khách hay kết cục chưa commit, Security
/// kiểm call-site khi nối thật.
pub struct VerifiedOperationRecordAssertion {
    account_id: AccountId,
    operation_uuid: Uuid,
    family: OperationFamily,
    kind: OperationKind,
    target: OperationTarget,
    sensitive_action: Option<SensitiveAction>,
    fingerprint: OperationIntentFingerprint,
    outcome: OperationRecordedOutcome,
    resulting_generation: Option<u64>,
}

impl VerifiedOperationRecordAssertion {
    /// Mint khẳng định sau khi tầng gọi đã kiểm kết cục đã ghi của
    /// aggregate nguồn trong cùng giao dịch (doc module).
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn from_server_verification(
        account_id: AccountId,
        operation_uuid: Uuid,
        family: OperationFamily,
        kind: OperationKind,
        target: OperationTarget,
        sensitive_action: Option<SensitiveAction>,
        fingerprint: OperationIntentFingerprint,
        outcome: OperationRecordedOutcome,
        resulting_generation: Option<u64>,
    ) -> Self {
        Self {
            account_id,
            operation_uuid,
            family,
            kind,
            target,
            sensitive_action,
            fingerprint,
            outcome,
            resulting_generation,
        }
    }

    /// Họ thao tác của khẳng định — trục duy nhất lộ ra, để kho
    /// chặn family genesis space ở đường ghi sổ trần trước mutex
    /// (mục `SpaceCreation` chỉ ghi qua genesis bound kèm bundle
    /// trong cùng critical section); không getter trục khác,
    /// khẳng định vẫn tiêu hao theo giá trị kể cả khi bị chặn.
    #[must_use]
    pub const fn family(&self) -> OperationFamily {
        self.family
    }
}

/// Tóm tắt mục đã ghi trả ở thử lại exact: mọi trục đã ghi để tầng
/// gọi trả kết cục đã ghi/đi đường ngoại lệ nguồn mà không ghi lại.
/// Không `Clone`/`Copy`/`Default`/`Serialize`, `Debug` che; chỉ
/// trả sau xác thực + scope (doc module), cấm đưa ra API/log.
#[derive(PartialEq, Eq)]
pub struct RecordedOperationSummary {
    sequence: u64,
    operation_uuid: Uuid,
    family: OperationFamily,
    kind: OperationKind,
    target: OperationTarget,
    sensitive_action: Option<SensitiveAction>,
    outcome: OperationRecordedOutcome,
    resulting_generation: Option<u64>,
    recorded_at: UnixSeconds,
}

impl RecordedOperationSummary {
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    #[must_use]
    pub const fn operation_uuid(&self) -> Uuid {
        self.operation_uuid
    }

    #[must_use]
    pub const fn family(&self) -> OperationFamily {
        self.family
    }

    #[must_use]
    pub const fn kind(&self) -> OperationKind {
        self.kind
    }

    #[must_use]
    pub const fn target(&self) -> OperationTarget {
        self.target
    }

    #[must_use]
    pub const fn sensitive_action(&self) -> Option<SensitiveAction> {
        self.sensitive_action
    }

    #[must_use]
    pub const fn outcome(&self) -> OperationRecordedOutcome {
        self.outcome
    }

    #[must_use]
    pub const fn resulting_generation(&self) -> Option<u64> {
        self.resulting_generation
    }

    #[must_use]
    pub const fn recorded_at(&self) -> UnixSeconds {
        self.recorded_at
    }
}

/// Kết quả tra cứu thuần (doc module). Không
/// `Clone`/`Copy`/`Default`/`Serialize`, `Debug` che.
#[derive(PartialEq, Eq)]
pub enum OperationLookupOutcome {
    /// UUID chưa ghi, trục trình lại hợp lệ và không phải
    /// `AccountCreation`: đi đường thường phía nguồn, ghi sổ sau
    /// kết cục trong cùng giao dịch.
    Unseen,
    /// Mọi trục trình lại exact mục đã ghi: trả kết cục đã ghi/đi
    /// đường ngoại lệ nguồn, không ghi lại, không hiệu ứng.
    ExactRetry(RecordedOperationSummary),
    /// UUID đã ghi lệch trục, trục trình lại ngoài ma trận, hoặc
    /// `AccountCreation` không exact genesis sequence 1 (kể cả UUID
    /// chưa ghi): từ chối generic, không phân biệt lý do ra ngoài.
    Conflict,
}

/// Hiệu ứng đóng duy nhất của một lần ghi `Applied`: mục đã ghi ở
/// sequence này, tiêu thụ tại chỗ trong giao dịch ghi bản ghi sổ,
/// không thực thi lần hai và không phát lại hiệu ứng nguồn. Không
/// `Clone`/`Copy`/`Default`/`Serialize`, `Debug` che.
#[derive(PartialEq, Eq)]
pub enum AccountOperationLedgerEffect {
    OperationRecorded { sequence: u64 },
}

/// Kết cục một lần ghi sổ. Không `Clone`/`Copy`/`Default`/
/// `Serialize`, `Debug` che.
#[derive(PartialEq, Eq)]
pub enum AccountOperationLedgerOutcome {
    /// Đã append đúng một mục, đúng một hiệu ứng.
    Applied {
        effects: Vec<AccountOperationLedgerEffect>,
    },
    /// Ghi lại exact mọi trục mục đã có: không hiệu ứng, không tăng
    /// `generation`, không ghi.
    AlreadyApplied,
}

/// Hàng rào kỳ vọng độc lập khi dựng lại từ bản ghi: tài khoản +
/// chính sách + `generation` exact suy từ hàng CSDL/khóa khử trùng
/// lặp, không lấy từ chính bản ghi hay request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExpectedAccountOperationLedgerBinding {
    pub account_id: AccountId,
    pub policy: AccountOperationLedgerPolicy,
    pub generation: u64,
}

/// Lỗi sổ khử trùng lặp phía server. Phân biệt lý do cho nội bộ;
/// ra ngoài chỉ [`AccountOperationLedgerError::public_code`]
/// generic duy nhất, `Display`/`Debug` che, cấm đưa ra API/log —
/// nhất là không lộ UUID/thao tác có tồn tại hay không.
#[derive(Clone, Copy, PartialEq, Eq, Error)]
pub enum AccountOperationLedgerError {
    #[error("operation ledger not available")]
    InvalidPolicy,
    #[error("operation ledger not available")]
    InvalidOperationId,
    #[error("operation ledger not available")]
    InvalidFingerprint,
    #[error("operation ledger not available")]
    ClockRollback,
    /// Họ/kind/đích/cặp nhạy cảm/kết cục/`resulting_generation`/
    /// tài khoản khẳng định ngoài ma trận đóng (doc module).
    #[error("operation ledger not available")]
    InvalidMatrix,
    #[error("operation ledger not available")]
    OperationConflict,
    #[error("operation ledger not available")]
    LedgerFull,
    #[error("operation ledger not available")]
    GenerationExhausted,
    #[error("operation ledger not available")]
    SnapshotMismatch,
    #[error("operation ledger not available")]
    InvalidRecord,
}

impl AccountOperationLedgerError {
    /// Mã lỗi công khai duy nhất được phép trả ra ngoài, giống nhau
    /// cho mọi biến thể.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        PUBLIC_CODE
    }
}

/// Một mục bản ghi sổ cho ánh xạ lưu trữ tầng gọi. Không
/// `Clone`/`Copy`/`Default`/`Serialize`, `Debug` che; dựng lại
/// kiểm mọi trục fail-closed.
pub struct AccountOperationLedgerEntryRecord {
    pub sequence: u64,
    pub operation_uuid: Uuid,
    pub family: OperationFamily,
    pub kind: OperationKind,
    pub target: OperationTarget,
    pub sensitive_action: Option<SensitiveAction>,
    pub fingerprint: OperationIntentFingerprint,
    pub outcome: OperationRecordedOutcome,
    pub resulting_generation: Option<u64>,
    pub recorded_at: UnixSeconds,
}

/// Bản ghi sổ cho ánh xạ lưu trữ tầng gọi. Không
/// `Clone`/`Copy`/`Default`/`Serialize`, `Debug` che.
pub struct AccountOperationLedgerRecord {
    pub account_id: AccountId,
    pub policy: AccountOperationLedgerPolicy,
    pub generation: u64,
    pub entries: Vec<AccountOperationLedgerEntryRecord>,
}

redacted_debug!(
    AccountOperationLedgerPolicy,
    OperationIntentFingerprint,
    OperationFamily,
    AccountCreationOperationKind,
    SpaceCreationOperationKind,
    DeviceOperationKind,
    EmailChangeOperationKind,
    MembershipOperationKind,
    CloudConnectionOperationKind,
    AccountClosureOperationKind,
    VaultBackupOperationKind,
    VaultTransferOperationKind,
    AccountAuditOperationKind,
    QuotaOperationKind,
    SensitiveOperationKind,
    OperationKind,
    QuotaOperationTarget,
    SensitiveOperationTarget,
    OperationTarget,
    AccountCreationRecordedOutcome,
    SpaceCreationRecordedOutcome,
    VaultTransferRecordedOutcome,
    AccountAuditRecordedOutcome,
    QuotaRecordedOutcome,
    SensitiveRecordedOutcome,
    OperationRecordedOutcome,
    VerifiedOperationRecordAssertion,
    RecordedOperationSummary,
    OperationLookupOutcome,
    AccountOperationLedgerEffect,
    AccountOperationLedgerOutcome,
    ExpectedAccountOperationLedgerBinding,
    AccountOperationLedgerError,
    AccountOperationLedgerEntryRecord,
    AccountOperationLedgerRecord,
);

/// Kiểm cấu trúc dùng chung genesis/ghi theo đúng thứ tự đã đóng:
/// chính sách dương, UUID không nil, fingerprint khác 0.
fn validate_structural(
    policy: AccountOperationLedgerPolicy,
    operation_uuid: Uuid,
    fingerprint: OperationIntentFingerprint,
) -> Result<(), AccountOperationLedgerError> {
    policy.validate()?;
    if operation_uuid.is_nil() {
        return Err(AccountOperationLedgerError::InvalidOperationId);
    }
    if fingerprint.is_zero() {
        return Err(AccountOperationLedgerError::InvalidFingerprint);
    }
    Ok(())
}

/// Ma trận trục họ/kind/đích/cặp nhạy cảm đóng (bảng ở doc module),
/// một định nghĩa duy nhất cho tra cứu, ghi và dựng lại. Không xét
/// kết cục/`resulting_generation` (xem [`outcome_matrix_valid`]).
fn axes_matrix_valid(
    account_id: AccountId,
    family: OperationFamily,
    kind: OperationKind,
    target: OperationTarget,
    sensitive_action: Option<SensitiveAction>,
) -> bool {
    if kind.family() != family {
        return false;
    }
    match (kind, target, sensitive_action) {
        (
            OperationKind::AccountCreation(AccountCreationOperationKind::Create),
            OperationTarget::Account(target_account),
            None,
        ) => target_account == account_id,
        (
            OperationKind::SpaceCreation(SpaceCreationOperationKind::Create),
            OperationTarget::Space(_),
            None,
        ) => true,
        (OperationKind::Device(device_kind), OperationTarget::Device(device_id), sensitive) => {
            match device_kind {
                DeviceOperationKind::Enroll | DeviceOperationKind::Promote => sensitive.is_none(),
                DeviceOperationKind::Revoke => {
                    sensitive
                        == Some(SensitiveAction::RevokeDevice {
                            target_device: device_id,
                        })
                }
            }
        }
        (
            OperationKind::EmailChange(email_kind),
            OperationTarget::EmailChange {
                from,
                to,
                change_id,
            },
            sensitive,
        ) => {
            if from == to {
                return false;
            }
            match email_kind {
                EmailChangeOperationKind::ApplyWithOldEmailAccess => {
                    change_id.is_none()
                        && sensitive
                            == Some(SensitiveAction::ChangeEmail {
                                variant: EmailChangeVariant::WithOldEmailAccess,
                                current_email: from,
                                new_email: to,
                            })
                }
                EmailChangeOperationKind::InitiateWithoutOldEmailAccess => {
                    change_id.is_some()
                        && sensitive
                            == Some(SensitiveAction::ChangeEmail {
                                variant: EmailChangeVariant::WithoutOldEmailAccess,
                                current_email: from,
                                new_email: to,
                            })
                }
                EmailChangeOperationKind::CancelPending
                | EmailChangeOperationKind::CompletePending => {
                    change_id.is_some() && sensitive.is_none()
                }
            }
        }
        (
            OperationKind::Membership(membership_kind),
            OperationTarget::Membership { space_id, member },
            sensitive,
        ) => match membership_kind {
            MembershipOperationKind::Join | MembershipOperationKind::Leave => {
                member == account_id && sensitive.is_none()
            }
            MembershipOperationKind::Revoke => {
                member != account_id
                    && sensitive
                        == Some(SensitiveAction::RevokeMember {
                            space: space_id,
                            member,
                        })
            }
        },
        (
            OperationKind::CloudConnection(cloud_kind),
            OperationTarget::CloudConnection(connection_id),
            sensitive,
        ) => match cloud_kind {
            CloudConnectionOperationKind::Disconnect => {
                sensitive
                    == Some(SensitiveAction::DisconnectCloud {
                        connection: connection_id,
                    })
            }
            CloudConnectionOperationKind::Create
            | CloudConnectionOperationKind::Health
            | CloudConnectionOperationKind::Reconnect => sensitive.is_none(),
        },
        (
            OperationKind::AccountClosure(closure_kind),
            OperationTarget::AccountClosure { .. },
            sensitive,
        ) => match closure_kind {
            AccountClosureOperationKind::ConfirmClosure => {
                sensitive == Some(SensitiveAction::DeleteAccount)
            }
            AccountClosureOperationKind::ObserveOutcome
            | AccountClosureOperationKind::ObserveAuthorizationRevoked
            | AccountClosureOperationKind::ObserveTime => sensitive.is_none(),
        },
        (
            OperationKind::VaultBackup(backup_kind),
            OperationTarget::VaultBackup {
                device_id,
                snapshot_id,
            },
            sensitive,
        ) => {
            let target_valid = match backup_kind {
                VaultBackupOperationKind::Configure | VaultBackupOperationKind::Disable => {
                    device_id.is_some() && snapshot_id.is_none()
                }
                VaultBackupOperationKind::Start
                | VaultBackupOperationKind::Complete
                | VaultBackupOperationKind::Abort
                | VaultBackupOperationKind::BeginRestore
                | VaultBackupOperationKind::CompleteRestore
                | VaultBackupOperationKind::AbortRestore => {
                    device_id.is_some() && snapshot_id.is_some()
                }
                VaultBackupOperationKind::Fail
                | VaultBackupOperationKind::ConfirmCleanup
                | VaultBackupOperationKind::ObserveTime => {
                    device_id.is_none() && snapshot_id.is_some()
                }
            };
            let sensitive_valid = match backup_kind {
                VaultBackupOperationKind::Disable => {
                    sensitive == Some(SensitiveAction::DisableBackup)
                }
                _ => sensitive.is_none(),
            };
            target_valid && sensitive_valid
        }
        (
            OperationKind::VaultTransfer(transfer_kind),
            OperationTarget::VaultTransfer {
                destination_device_id,
                ..
            },
            sensitive,
        ) => match transfer_kind {
            VaultTransferOperationKind::Create => {
                destination_device_id.is_some_and(|destination| {
                    sensitive
                        == Some(SensitiveAction::TransferVault {
                            destination_device: destination,
                        })
                })
            }
            VaultTransferOperationKind::InitiatePromotion => {
                destination_device_id.is_some_and(|destination| {
                    sensitive
                        == Some(SensitiveAction::PromoteVaultTransfer {
                            destination_device: destination,
                        })
                })
            }
            _ => destination_device_id.is_none() && sensitive.is_none(),
        },
        (
            OperationKind::AccountAudit(AccountAuditOperationKind::Purge),
            OperationTarget::Account(target_account),
            None,
        ) => target_account == account_id,
        (OperationKind::Quota(quota_kind), OperationTarget::Quota(quota_target), None) => {
            match (quota_kind, quota_target) {
                (
                    QuotaOperationKind::Reserve
                    | QuotaOperationKind::Convert
                    | QuotaOperationKind::ReleaseItem,
                    QuotaOperationTarget::Item { .. },
                )
                | (
                    QuotaOperationKind::HoldMigration | QuotaOperationKind::ReleaseMigration,
                    QuotaOperationTarget::Migration { .. },
                )
                | (QuotaOperationKind::ReleaseSpace, QuotaOperationTarget::Space(_)) => true,
                (
                    QuotaOperationKind::Transfer,
                    QuotaOperationTarget::Transfer {
                        from_owner,
                        to_owner,
                        direction,
                        ..
                    },
                ) => {
                    from_owner != to_owner
                        && match direction {
                            QuotaTransferDirection::Out => from_owner == account_id,
                            QuotaTransferDirection::In => to_owner == account_id,
                        }
                }
                (
                    QuotaOperationKind::Purge
                    | QuotaOperationKind::Close
                    | QuotaOperationKind::Delete,
                    QuotaOperationTarget::Account(target_account),
                ) => target_account == account_id,
                _ => false,
            }
        }
        (
            OperationKind::Sensitive(sensitive_kind),
            OperationTarget::Sensitive(sensitive_target),
            Some(action),
        ) => match (sensitive_kind, sensitive_target) {
            (SensitiveOperationKind::DeleteSpace, SensitiveOperationTarget::Space(space_id)) => {
                action == SensitiveAction::DeleteSpace { space: space_id }
            }
            (
                SensitiveOperationKind::DeleteItem,
                SensitiveOperationTarget::Item { space_id, item_id },
            ) => {
                action
                    == SensitiveAction::DeleteItem {
                        space: space_id,
                        item: item_id,
                    }
            }
            (
                SensitiveOperationKind::ChangeSpaceConfiguration,
                SensitiveOperationTarget::Space(space_id),
            ) => action == SensitiveAction::ChangeSpaceConfiguration { space: space_id },
            (
                SensitiveOperationKind::TransferOwnership,
                SensitiveOperationTarget::TransferOwnership {
                    space_id,
                    recipient,
                },
            ) => {
                recipient != account_id
                    && action
                        == SensitiveAction::TransferOwnership {
                            space: space_id,
                            recipient,
                        }
            }
            _ => false,
        },
        _ => false,
    }
}

/// Ma trận kind → kết cục đã ghi + hiện diện `resulting_generation`
/// đóng (bảng ở doc module), một định nghĩa duy nhất cho ghi và
/// dựng lại.
fn outcome_matrix_valid(
    kind: OperationKind,
    outcome: OperationRecordedOutcome,
    resulting_generation: Option<u64>,
) -> bool {
    let generation_valid = match kind.family() {
        OperationFamily::AccountCreation
        | OperationFamily::SpaceCreation
        | OperationFamily::Sensitive => resulting_generation.is_none(),
        OperationFamily::Device
        | OperationFamily::EmailChange
        | OperationFamily::Membership
        | OperationFamily::CloudConnection
        | OperationFamily::AccountClosure
        | OperationFamily::VaultBackup
        | OperationFamily::VaultTransfer
        | OperationFamily::AccountAudit
        | OperationFamily::Quota => resulting_generation.is_some_and(|generation| generation >= 1),
    };
    if !generation_valid {
        return false;
    }
    match (kind, outcome) {
        (
            OperationKind::AccountCreation(AccountCreationOperationKind::Create),
            OperationRecordedOutcome::AccountCreation(AccountCreationRecordedOutcome::Created),
        )
        | (
            OperationKind::SpaceCreation(SpaceCreationOperationKind::Create),
            OperationRecordedOutcome::SpaceCreation(SpaceCreationRecordedOutcome::Created),
        )
        | (
            OperationKind::AccountAudit(AccountAuditOperationKind::Purge),
            OperationRecordedOutcome::AccountAudit(AccountAuditRecordedOutcome::Applied),
        )
        | (
            OperationKind::Quota(_),
            OperationRecordedOutcome::Quota(QuotaRecordedOutcome::Applied),
        )
        | (
            OperationKind::Sensitive(SensitiveOperationKind::ChangeSpaceConfiguration),
            OperationRecordedOutcome::Sensitive(SensitiveRecordedOutcome::NoChangeRecorded),
        ) => true,
        (OperationKind::Sensitive(_), OperationRecordedOutcome::Sensitive(sensitive_outcome)) => {
            sensitive_outcome == SensitiveRecordedOutcome::Applied
        }
        (OperationKind::Device(device_kind), OperationRecordedOutcome::Device(device_outcome)) => {
            matches!(
                (device_kind, device_outcome),
                (DeviceOperationKind::Enroll, DeviceRecordedOutcome::Enrolled)
                    | (DeviceOperationKind::Revoke, DeviceRecordedOutcome::Revoked)
                    | (
                        DeviceOperationKind::Promote,
                        DeviceRecordedOutcome::Promoted
                    )
            )
        }
        (
            OperationKind::EmailChange(email_kind),
            OperationRecordedOutcome::EmailChange(email_outcome),
        ) => matches!(
            (email_kind, email_outcome),
            (
                EmailChangeOperationKind::ApplyWithOldEmailAccess,
                EmailChangeRecordedOutcome::Applied
            ) | (
                EmailChangeOperationKind::InitiateWithoutOldEmailAccess,
                EmailChangeRecordedOutcome::PendingInitiated
            ) | (
                EmailChangeOperationKind::CancelPending,
                EmailChangeRecordedOutcome::PendingCancelled
            ) | (
                EmailChangeOperationKind::CompletePending,
                EmailChangeRecordedOutcome::PendingCompleted
            )
        ),
        (
            OperationKind::Membership(membership_kind),
            OperationRecordedOutcome::Membership(membership_outcome),
        ) => matches!(
            (membership_kind, membership_outcome),
            (
                MembershipOperationKind::Join,
                MembershipRecordedOutcome::Joined
            ) | (
                MembershipOperationKind::Revoke,
                MembershipRecordedOutcome::Revoked
            ) | (
                MembershipOperationKind::Leave,
                MembershipRecordedOutcome::Left
            )
        ),
        (
            OperationKind::CloudConnection(cloud_kind),
            OperationRecordedOutcome::CloudConnection(cloud_outcome),
        ) => match cloud_kind {
            CloudConnectionOperationKind::Health => true,
            CloudConnectionOperationKind::Create
            | CloudConnectionOperationKind::Disconnect
            | CloudConnectionOperationKind::Reconnect => {
                cloud_outcome == CloudConnectionRecordedOutcome::Applied
            }
        },
        (
            OperationKind::AccountClosure(_),
            OperationRecordedOutcome::AccountClosure(AccountClosureRecordedOutcome::Applied),
        ) => true,
        (
            OperationKind::VaultBackup(backup_kind),
            OperationRecordedOutcome::VaultBackup(backup_outcome),
        ) => match backup_kind {
            VaultBackupOperationKind::Configure => true,
            _ => backup_outcome == VaultBackupRecordedOutcome::Applied,
        },
        (
            OperationKind::VaultTransfer(transfer_kind),
            OperationRecordedOutcome::VaultTransfer(transfer_outcome),
        ) => match transfer_kind {
            VaultTransferOperationKind::ConfirmReceipt => {
                transfer_outcome == VaultTransferRecordedOutcome::ReceiptVerified
            }
            VaultTransferOperationKind::EffectuatePromotion => {
                transfer_outcome == VaultTransferRecordedOutcome::PromoteReady
            }
            _ => transfer_outcome == VaultTransferRecordedOutcome::Applied,
        },
        _ => false,
    }
}

/// Instance aggregate nguồn của một mục, khóa cho bất biến
/// `resulting_generation` tăng nghiêm ngặt (doc module). Họ
/// aggregate duy nhất của tài khoản khóa theo họ (đích thay đổi
/// theo thao tác nhưng generation là của aggregate đó); họ nhiều
/// instance khóa theo đích instance; họ không
/// `resulting_generation` khóa theo đích instance hợp lý của
/// chúng để bất biến vẫn áp được nếu ma trận đổi.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum SourceAggregateInstance {
    AccountCreation(AccountId),
    SpaceCreation(SpaceId),
    Device,
    EmailChange,
    /// `SpaceMembership` của một space: khóa `space_id` duy nhất,
    /// không kèm member (doc module).
    Membership(SpaceId),
    CloudConnection(CloudConnectionId),
    /// Aggregate duy nhất của tài khoản: khóa theo họ, không theo
    /// `closure_id` (doc module, kèm residual không pin).
    AccountClosure,
    VaultBackup,
    VaultTransfer(VaultTransferId),
    AccountAudit,
    Quota,
    Sensitive(SensitiveOperationTarget),
}

/// Instance aggregate nguồn suy từ họ/đích của mục; `None` khi
/// đích không khớp họ (ngoài ma trận, đã bị
/// [`axes_matrix_valid`] từ chối trước khi xét generation).
fn source_aggregate_instance(
    family: OperationFamily,
    target: OperationTarget,
) -> Option<SourceAggregateInstance> {
    match (family, target) {
        (OperationFamily::AccountCreation, OperationTarget::Account(account_id)) => {
            Some(SourceAggregateInstance::AccountCreation(account_id))
        }
        (OperationFamily::SpaceCreation, OperationTarget::Space(space_id)) => {
            Some(SourceAggregateInstance::SpaceCreation(space_id))
        }
        (OperationFamily::Device, OperationTarget::Device(_)) => {
            Some(SourceAggregateInstance::Device)
        }
        (OperationFamily::EmailChange, OperationTarget::EmailChange { .. }) => {
            Some(SourceAggregateInstance::EmailChange)
        }
        (OperationFamily::Membership, OperationTarget::Membership { space_id, .. }) => {
            Some(SourceAggregateInstance::Membership(space_id))
        }
        (OperationFamily::CloudConnection, OperationTarget::CloudConnection(connection_id)) => {
            Some(SourceAggregateInstance::CloudConnection(connection_id))
        }
        (OperationFamily::AccountClosure, OperationTarget::AccountClosure { .. }) => {
            Some(SourceAggregateInstance::AccountClosure)
        }
        (OperationFamily::VaultBackup, OperationTarget::VaultBackup { .. }) => {
            Some(SourceAggregateInstance::VaultBackup)
        }
        (OperationFamily::VaultTransfer, OperationTarget::VaultTransfer { transfer_id, .. }) => {
            Some(SourceAggregateInstance::VaultTransfer(transfer_id))
        }
        (OperationFamily::AccountAudit, OperationTarget::Account(_)) => {
            Some(SourceAggregateInstance::AccountAudit)
        }
        (OperationFamily::Quota, OperationTarget::Quota(_)) => Some(SourceAggregateInstance::Quota),
        (OperationFamily::Sensitive, OperationTarget::Sensitive(sensitive_target)) => {
            Some(SourceAggregateInstance::Sensitive(sensitive_target))
        }
        _ => None,
    }
}

/// Một mục đã ghi trong aggregate. Trường riêng tư; tầng gọi ghi
/// bản ghi qua [`AccountOperationLedger::to_record`].
struct LedgerEntry {
    sequence: u64,
    operation_uuid: Uuid,
    family: OperationFamily,
    kind: OperationKind,
    target: OperationTarget,
    sensitive_action: Option<SensitiveAction>,
    fingerprint: OperationIntentFingerprint,
    outcome: OperationRecordedOutcome,
    resulting_generation: Option<u64>,
    recorded_at: UnixSeconds,
}

impl LedgerEntry {
    /// Trục ý định trình lại khớp exact mục đã ghi (họ/kind/đích/
    /// fingerprint/cặp nhạy cảm); một định nghĩa duy nhất cho tra
    /// cứu và ghi lại. Không xét kết cục/`resulting_generation`
    /// (trục kết quả, doc module).
    fn matches_intent_axes(
        &self,
        family: OperationFamily,
        kind: OperationKind,
        target: OperationTarget,
        fingerprint: OperationIntentFingerprint,
        sensitive_action: Option<SensitiveAction>,
    ) -> bool {
        self.family == family
            && self.kind == kind
            && self.target == target
            && self.fingerprint == fingerprint
            && self.sensitive_action == sensitive_action
    }

    fn to_entry_record(&self) -> AccountOperationLedgerEntryRecord {
        AccountOperationLedgerEntryRecord {
            sequence: self.sequence,
            operation_uuid: self.operation_uuid,
            family: self.family,
            kind: self.kind,
            target: self.target,
            sensitive_action: self.sensitive_action,
            fingerprint: self.fingerprint,
            outcome: self.outcome,
            resulting_generation: self.resulting_generation,
            recorded_at: self.recorded_at,
        }
    }

    fn from_entry_record(record: AccountOperationLedgerEntryRecord) -> Self {
        Self {
            sequence: record.sequence,
            operation_uuid: record.operation_uuid,
            family: record.family,
            kind: record.kind,
            target: record.target,
            sensitive_action: record.sensitive_action,
            fingerprint: record.fingerprint,
            outcome: record.outcome,
            resulting_generation: record.resulting_generation,
            recorded_at: record.recorded_at,
        }
    }

    fn summary(&self) -> RecordedOperationSummary {
        RecordedOperationSummary {
            sequence: self.sequence,
            operation_uuid: self.operation_uuid,
            family: self.family,
            kind: self.kind,
            target: self.target,
            sensitive_action: self.sensitive_action,
            outcome: self.outcome,
            resulting_generation: self.resulting_generation,
            recorded_at: self.recorded_at,
        }
    }
}

/// Kế hoạch ghi sổ đã qua **mọi** kiểm tra của
/// [`AccountOperationLedger::record`] mà chưa mutate sổ: composite
/// nội bộ crate (đổi cấu hình nguyên tử năm aggregate) lập kế hoạch
/// cho mọi đích trước, rồi mới commit tất cả vô điều kiện, nên lỗi ở
/// bất kỳ đích nào (kể cả đầy trần làn thường) cũng không để lại
/// mutation dở và không reclassify/purge/evict để lách trần. Chỉ nội
/// bộ crate dựng/giữ (`pub(crate)`, trường riêng tư, không `Clone`,
/// `Debug` che); commit qua `AccountOperationLedger::commit_record`
/// không trả `Result`, không panic vì sequence/`generation` checked
/// đã tính sẵn và caller giữ `&mut` sổ suốt khoảng giữa.
pub(crate) struct AccountOperationRecordPlan {
    kind: AccountOperationRecordPlanKind,
}

enum AccountOperationRecordPlanKind {
    /// Ghi tươi: mục sẽ ghi ở `sequence` này, `generation` sổ sau
    /// ghi là giá trị này.
    Fresh { entry: LedgerEntry, generation: u64 },
    /// Ghi lại exact mọi trục mục đã có: commit không ghi gì, trả
    /// `AlreadyApplied` như `record` hiện hữu.
    AlreadyApplied,
}

impl AccountOperationRecordPlan {
    /// Sequence mục sẽ ghi khi commit; `None` ở ghi lại exact
    /// (không mục mới).
    pub(crate) const fn sequence(&self) -> Option<u64> {
        match &self.kind {
            AccountOperationRecordPlanKind::Fresh { entry, .. } => Some(entry.sequence),
            AccountOperationRecordPlanKind::AlreadyApplied => None,
        }
    }
}

impl fmt::Debug for AccountOperationRecordPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccountOperationRecordPlan(..)")
    }
}

/// Aggregate sổ khử trùng lặp thao tác của một tài khoản. Trường
/// riêng tư, không `Clone`/`Copy`/`Default`/`Serialize`, không
/// cache qua request, `Debug` che; dựng genesis qua
/// [`AccountOperationLedger::create_genesis`] (kế hoạch tạo tài
/// khoản) hoặc [`AccountOperationLedger::rehydrate`] từ bản ghi
/// CSDL trong giao dịch của thao tác. Không pha đóng/xóa: mục bất
/// biến vĩnh viễn kể cả sau đóng tài khoản.
pub struct AccountOperationLedger {
    account_id: AccountId,
    policy: AccountOperationLedgerPolicy,
    generation: u64,
    entries: Vec<LedgerEntry>,
}

impl fmt::Debug for AccountOperationLedger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccountOperationLedger(..)")
    }
}

impl AccountOperationLedger {
    /// Genesis sổ với mục sequence 1 chính thao tác tạo tài khoản
    /// (`generation` 2), trả đúng một hiệu ứng
    /// `OperationRecorded { sequence: 1 }` tiêu thụ tại chỗ trong
    /// bundle genesis. Kế hoạch
    /// [`crate::account_creation::plan_account_creation`] là đường
    /// dựng genesis sản phẩm; hàm này tự thân không cấp quyền tạo
    /// tài khoản.
    ///
    /// # Errors
    ///
    /// [`AccountOperationLedgerError::InvalidPolicy`] chính sách
    /// không dương, `InvalidOperationId` UUID nil,
    /// `InvalidFingerprint` fingerprint toàn 0 — theo đúng thứ tự
    /// cấu trúc đó.
    pub fn create_genesis(
        account_id: AccountId,
        policy: AccountOperationLedgerPolicy,
        operation_uuid: Uuid,
        fingerprint: OperationIntentFingerprint,
        now: UnixSeconds,
    ) -> Result<(Self, AccountOperationLedgerEffect), AccountOperationLedgerError> {
        validate_structural(policy, operation_uuid, fingerprint)?;
        let ledger = Self {
            account_id,
            policy,
            generation: 2,
            entries: vec![LedgerEntry {
                sequence: 1,
                operation_uuid,
                family: OperationFamily::AccountCreation,
                kind: OperationKind::AccountCreation(AccountCreationOperationKind::Create),
                target: OperationTarget::Account(account_id),
                sensitive_action: None,
                fingerprint,
                outcome: OperationRecordedOutcome::AccountCreation(
                    AccountCreationRecordedOutcome::Created,
                ),
                resulting_generation: None,
                recorded_at: now,
            }],
        };
        Ok((
            ledger,
            AccountOperationLedgerEffect::OperationRecorded { sequence: 1 },
        ))
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn policy(&self) -> AccountOperationLedgerPolicy {
        self.policy
    }

    /// Phiên bản bản ghi cho CAS: `last_sequence + 1` exact.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub fn last_sequence(&self) -> u64 {
        self.entries.last().map_or(0, |entry| entry.sequence)
    }

    #[must_use]
    pub fn entry_count(&self) -> u64 {
        u64::try_from(self.entries.len()).unwrap_or(u64::MAX)
    }

    #[must_use]
    pub fn last_recorded_at(&self) -> Option<UnixSeconds> {
        self.entries.last().map(|entry| entry.recorded_at)
    }

    /// Tra cứu thuần một UUID trình lại (doc module): không mutate,
    /// không xét đồng hồ/trần, chỉ sau xác thực + scope phía tầng
    /// gọi. Trục ngoài ma trận/UUID nil/fingerprint 0 là
    /// `Conflict` fail-closed, không `Unseen`; `AccountCreation`
    /// chỉ exact genesis sequence 1 mới `ExactRetry`, còn lại
    /// `Conflict` kể cả UUID chưa ghi. Không so kết cục/
    /// `resulting_generation` (trục kết quả): `ExactRetry` trả hai
    /// trục đã ghi trong tóm tắt.
    #[must_use]
    pub fn lookup(
        &self,
        operation_uuid: Uuid,
        family: OperationFamily,
        kind: OperationKind,
        target: OperationTarget,
        fingerprint: OperationIntentFingerprint,
        sensitive_action: Option<SensitiveAction>,
    ) -> OperationLookupOutcome {
        if operation_uuid.is_nil()
            || fingerprint.is_zero()
            || !axes_matrix_valid(self.account_id, family, kind, target, sensitive_action)
        {
            return OperationLookupOutcome::Conflict;
        }
        // Genesis là mục AccountCreation duy nhất: không exact mục
        // sequence 1 là Conflict, không bao giờ Unseen cho UUID mới.
        if family == OperationFamily::AccountCreation {
            return match self.entries.first() {
                Some(entry)
                    if entry.sequence == 1
                        && entry.operation_uuid == operation_uuid
                        && entry.matches_intent_axes(
                            family,
                            kind,
                            target,
                            fingerprint,
                            sensitive_action,
                        ) =>
                {
                    OperationLookupOutcome::ExactRetry(entry.summary())
                }
                _ => OperationLookupOutcome::Conflict,
            };
        }
        match self
            .entries
            .iter()
            .find(|entry| entry.operation_uuid == operation_uuid)
        {
            None => OperationLookupOutcome::Unseen,
            Some(entry)
                if entry.matches_intent_axes(
                    family,
                    kind,
                    target,
                    fingerprint,
                    sensitive_action,
                ) =>
            {
                OperationLookupOutcome::ExactRetry(entry.summary())
            }
            Some(_) => OperationLookupOutcome::Conflict,
        }
    }

    /// Ghi một thao tác đã tiêu hao UUID phía nguồn vào sổ, theo
    /// thứ tự kiểm cố định ở doc module. Khẳng định tiêu hao theo
    /// giá trị kể cả khi bị từ chối; lỗi không mutate dở. Ghi lại
    /// exact là `AlreadyApplied` không hiệu ứng (kể cả khi sổ đầy);
    /// ghi mới khi đầy là `LedgerFull` và giao dịch nguồn phải hủy
    /// cùng lúc phía tầng gọi.
    ///
    /// # Errors
    ///
    /// [`AccountOperationLedgerError`] phân biệt lý do nội bộ theo
    /// thứ tự: cấu trúc, đồng hồ, ma trận, xung đột UUID,
    /// `resulting_generation` trùng/lùi cùng instance aggregate
    /// nguồn, trần, tràn `generation`; ra ngoài chỉ `public_code`.
    pub fn record(
        &mut self,
        assertion: VerifiedOperationRecordAssertion,
        now: UnixSeconds,
    ) -> Result<AccountOperationLedgerOutcome, AccountOperationLedgerError> {
        let plan = self.plan_record(assertion, now)?;
        Ok(self.commit_record(plan))
    }

    /// Lập kế hoạch ghi sổ: **toàn bộ** kiểm tra của
    /// [`AccountOperationLedger::record`] (cùng thứ tự cố định, cùng
    /// lỗi, gồm trần làn thường/khẩn cấp theo kind đóng) mà không
    /// mutate sổ; khẳng định vẫn tiêu hao theo giá trị kể cả khi bị
    /// từ chối. Kế hoạch tươi mang mục + sequence/`generation` đã
    /// checked; ghi lại exact là kế hoạch không ghi. Chỉ nội bộ
    /// crate: composite nguyên tử lập kế hoạch mọi đích trước rồi
    /// commit tất cả, `record` công khai giữ nguyên hành vi qua
    /// đúng cặp plan/commit này.
    ///
    /// # Errors
    ///
    /// Như [`AccountOperationLedger::record`]; sổ không đổi khi lỗi.
    pub(crate) fn plan_record(
        &self,
        assertion: VerifiedOperationRecordAssertion,
        now: UnixSeconds,
    ) -> Result<AccountOperationRecordPlan, AccountOperationLedgerError> {
        // 1. Cấu trúc: chính sách lưu kèm, UUID nil, fingerprint 0.
        validate_structural(self.policy, assertion.operation_uuid, assertion.fingerprint)?;
        // 2. Đồng hồ: không lùi dưới mục cuối, kể cả ghi lại exact.
        if let Some(last_recorded_at) = self.last_recorded_at()
            && now < last_recorded_at
        {
            return Err(AccountOperationLedgerError::ClockRollback);
        }
        // 3. Ma trận họ/kind/đích/cặp/kết cục/generation/tài khoản.
        if assertion.account_id != self.account_id
            || !axes_matrix_valid(
                self.account_id,
                assertion.family,
                assertion.kind,
                assertion.target,
                assertion.sensitive_action,
            )
            || !outcome_matrix_valid(
                assertion.kind,
                assertion.outcome,
                assertion.resulting_generation,
            )
        {
            return Err(AccountOperationLedgerError::InvalidMatrix);
        }
        // 4. Trùng UUID toàn sổ bất kể họ: exact mọi trục là
        // AlreadyApplied, lệch trục là xung đột kể cả fingerprint
        // giống.
        if let Some(entry) = self
            .entries
            .iter()
            .find(|entry| entry.operation_uuid == assertion.operation_uuid)
        {
            if entry.matches_intent_axes(
                assertion.family,
                assertion.kind,
                assertion.target,
                assertion.fingerprint,
                assertion.sensitive_action,
            ) && entry.outcome == assertion.outcome
                && entry.resulting_generation == assertion.resulting_generation
            {
                return Ok(AccountOperationRecordPlan {
                    kind: AccountOperationRecordPlanKind::AlreadyApplied,
                });
            }
            return Err(AccountOperationLedgerError::OperationConflict);
        }
        // Genesis chỉ sequence 1: tạo tài khoản mới trên sổ đã có
        // mục genesis là ngoài ma trận (exact genesis đã trả
        // AlreadyApplied ở bước trùng UUID trên).
        if assertion.family == OperationFamily::AccountCreation {
            return Err(AccountOperationLedgerError::InvalidMatrix);
        }
        // 5. Generation nguồn tăng nghiêm ngặt theo instance
        // aggregate nguồn: UUID mới trùng/lùi generation so với
        // mục trước cùng instance là lịch sử không thể xảy ra.
        // Ghi lại exact đã trả AlreadyApplied ở bước 4 nên không
        // bị bước này chặn; instance khác cùng generation hợp lệ.
        // Không suy được instance cho mục có generation là
        // fail-closed (không bỏ qua bước này), dù ma trận bước 3
        // đã chặn họ/đích lệch nhau trước đó.
        if let Some(resulting_generation) = assertion.resulting_generation {
            let Some(instance) = source_aggregate_instance(assertion.family, assertion.target)
            else {
                return Err(AccountOperationLedgerError::InvalidMatrix);
            };
            if self.entries.iter().any(|entry| {
                source_aggregate_instance(entry.family, entry.target) == Some(instance)
                    && entry
                        .resulting_generation
                        .is_some_and(|previous| resulting_generation <= previous)
            }) {
                return Err(AccountOperationLedgerError::OperationConflict);
            }
        }
        // 6. Trần + làn khẩn cấp CTO: ghi thường dừng ở
        // cap - reserve, kind khẩn cấp (phân loại đóng theo kind,
        // không cờ từ tầng gọi) ghi tới cap. Dedupe/xung đột bước 4
        // đã xét trước nên retry khi đầy vẫn AlreadyApplied/xung đột.
        // cap < 20 thì reserve = 0 (floor), hành vi như cũ.
        if self.entry_count() >= record_limit(self.policy, assertion.kind) {
            return Err(AccountOperationLedgerError::LedgerFull);
        }
        // 7. Sequence/generation cùng tăng 1 checked trước mọi ghi;
        // mutation thật nằm ở commit, kế hoạch chỉ mang giá trị đã
        // checked.
        let sequence = self
            .last_sequence()
            .checked_add(1)
            .ok_or(AccountOperationLedgerError::GenerationExhausted)?;
        let generation = self
            .generation
            .checked_add(1)
            .ok_or(AccountOperationLedgerError::GenerationExhausted)?;
        Ok(AccountOperationRecordPlan {
            kind: AccountOperationRecordPlanKind::Fresh {
                entry: LedgerEntry {
                    sequence,
                    operation_uuid: assertion.operation_uuid,
                    family: assertion.family,
                    kind: assertion.kind,
                    target: assertion.target,
                    sensitive_action: assertion.sensitive_action,
                    fingerprint: assertion.fingerprint,
                    outcome: assertion.outcome,
                    resulting_generation: assertion.resulting_generation,
                    recorded_at: now,
                },
                generation,
            },
        })
    }

    /// Commit kế hoạch ghi sổ đã tiền kiểm: ghi đúng một mục (hoặc
    /// không ghi gì ở ghi lại exact) và trả kết cục như `record`.
    /// Vô điều kiện, không `Result`, không panic: mọi điều kiện khả
    /// thi đã kiểm ở `plan_record` và caller giữ `&mut` sổ suốt
    /// khoảng giữa nên kế hoạch không stale. Chỉ nội bộ crate.
    pub(crate) fn commit_record(
        &mut self,
        plan: AccountOperationRecordPlan,
    ) -> AccountOperationLedgerOutcome {
        match plan.kind {
            AccountOperationRecordPlanKind::AlreadyApplied => {
                AccountOperationLedgerOutcome::AlreadyApplied
            }
            AccountOperationRecordPlanKind::Fresh { entry, generation } => {
                let sequence = entry.sequence;
                self.entries.push(entry);
                self.generation = generation;
                AccountOperationLedgerOutcome::Applied {
                    effects: vec![AccountOperationLedgerEffect::OperationRecorded { sequence }],
                }
            }
        }
    }

    /// Bản ghi hiện tại cho tầng gọi ghi trong cùng giao dịch/CAS
    /// `generation` với aggregate nguồn.
    #[must_use]
    pub fn to_record(&self) -> AccountOperationLedgerRecord {
        AccountOperationLedgerRecord {
            account_id: self.account_id,
            policy: self.policy,
            generation: self.generation,
            entries: self
                .entries
                .iter()
                .map(LedgerEntry::to_entry_record)
                .collect(),
        }
    }

    /// Dựng lại từ bản ghi CSDL đối chiếu hàng rào kỳ vọng độc lập
    /// exact, fail-closed mọi điều kiện ở doc module. Số mục vượt
    /// `policy.max_tracked_entries` lưu kèm bị từ chối
    /// `InvalidRecord` sau khi hàng rào khớp exact: di trú trần mới
    /// phải lớn hơn hoặc bằng số mục hiện có, không evict, thu hẹp
    /// dưới số mục của sổ thì không dựng lại được.
    ///
    /// # Errors
    ///
    /// `SnapshotMismatch` khi hàng rào lệch tài khoản/chính
    /// sách/`generation`; `InvalidPolicy` chính sách không dương;
    /// `InvalidRecord` mọi bất nhất quán nội tại của bản ghi.
    pub fn rehydrate(
        record: AccountOperationLedgerRecord,
        expected: ExpectedAccountOperationLedgerBinding,
    ) -> Result<Self, AccountOperationLedgerError> {
        record.policy.validate()?;
        if record.account_id != expected.account_id
            || record.policy != expected.policy
            || record.generation != expected.generation
        {
            return Err(AccountOperationLedgerError::SnapshotMismatch);
        }
        let entry_count = u64::try_from(record.entries.len())
            .map_err(|_| AccountOperationLedgerError::InvalidRecord)?;
        // Sau binding exact: vượt trần lưu kèm là InvalidRecord
        // (thu hẹp dưới số mục hiện có không dựng lại được).
        if entry_count > record.policy.max_tracked_entries {
            return Err(AccountOperationLedgerError::InvalidRecord);
        }
        // generation = last_sequence + 1 exact; sequence liên tục
        // từ 1 kiểm dưới đây nên last_sequence = số mục.
        if entry_count == 0 || entry_count.checked_add(1) != Some(record.generation) {
            return Err(AccountOperationLedgerError::InvalidRecord);
        }
        let mut seen_uuids: HashSet<Uuid> = HashSet::new();
        let mut last_recorded_at: Option<UnixSeconds> = None;
        // Generation nguồn cuối theo instance aggregate nguồn:
        // mục sau cùng instance phải tăng nghiêm ngặt.
        let mut last_resulting_generation: HashMap<SourceAggregateInstance, u64> = HashMap::new();
        for (index, entry) in record.entries.iter().enumerate() {
            let expected_sequence =
                u64::try_from(index + 1).map_err(|_| AccountOperationLedgerError::InvalidRecord)?;
            if entry.sequence != expected_sequence
                || entry.operation_uuid.is_nil()
                || !seen_uuids.insert(entry.operation_uuid)
                || entry.fingerprint.is_zero()
                || last_recorded_at.is_some_and(|last| entry.recorded_at < last)
                || !axes_matrix_valid(
                    record.account_id,
                    entry.family,
                    entry.kind,
                    entry.target,
                    entry.sensitive_action,
                )
                || !outcome_matrix_valid(entry.kind, entry.outcome, entry.resulting_generation)
            {
                return Err(AccountOperationLedgerError::InvalidRecord);
            }
            // Genesis đúng sequence 1, không mục tạo tài khoản nào
            // khác trong sổ.
            let is_genesis = entry.family == OperationFamily::AccountCreation;
            if is_genesis != (entry.sequence == 1) {
                return Err(AccountOperationLedgerError::InvalidRecord);
            }
            // `resulting_generation` tăng nghiêm ngặt trong cùng
            // instance aggregate nguồn; trùng/lùi là lịch sử không
            // thể xảy ra, instance khác cùng generation hợp lệ.
            if let Some(resulting_generation) = entry.resulting_generation {
                let Some(instance) = source_aggregate_instance(entry.family, entry.target) else {
                    return Err(AccountOperationLedgerError::InvalidRecord);
                };
                if last_resulting_generation
                    .get(&instance)
                    .is_some_and(|previous| resulting_generation <= *previous)
                {
                    return Err(AccountOperationLedgerError::InvalidRecord);
                }
                last_resulting_generation.insert(instance, resulting_generation);
            }
            last_recorded_at = Some(entry.recorded_at);
        }
        Ok(Self {
            account_id: record.account_id,
            policy: record.policy,
            generation: record.generation,
            entries: record
                .entries
                .into_iter()
                .map(LedgerEntry::from_entry_record)
                .collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::ids::{
        AccountClosureId, CloudConnectionId, DeviceId, EmailChangeId, EmailIdentityId, ItemId,
        SpaceCloudMigrationId, SpaceId, VaultSnapshotId, VaultTransferId,
    };

    fn uuid(value: u128) -> Uuid {
        Uuid::from_u128(value)
    }

    fn account() -> AccountId {
        AccountId::from_uuid(uuid(1_000)).unwrap()
    }

    fn other_account() -> AccountId {
        AccountId::from_uuid(uuid(1_001)).unwrap()
    }

    fn fp(seed: u32) -> OperationIntentFingerprint {
        let mut bytes = [0_u8; 32];
        bytes[..4].copy_from_slice(&seed.to_be_bytes());
        bytes[4] = 0xA5;
        OperationIntentFingerprint::from_bytes(bytes)
    }

    fn at(secs: i64) -> UnixSeconds {
        UnixSeconds::new(secs)
    }

    fn fixture(cap: u64) -> AccountOperationLedger {
        let (ledger, effect) = AccountOperationLedger::create_genesis(
            account(),
            AccountOperationLedgerPolicy {
                max_tracked_entries: cap,
            },
            uuid(1),
            fp(1),
            at(100),
        )
        .unwrap();
        assert_eq!(
            effect,
            AccountOperationLedgerEffect::OperationRecorded { sequence: 1 }
        );
        ledger
    }

    #[derive(Clone, Copy)]
    struct Case {
        family: OperationFamily,
        kind: OperationKind,
        target: OperationTarget,
        sensitive: Option<SensitiveAction>,
        outcome: OperationRecordedOutcome,
        resulting: Option<u64>,
    }

    fn make_case(
        kind: OperationKind,
        target: OperationTarget,
        sensitive: Option<SensitiveAction>,
        outcome: OperationRecordedOutcome,
        resulting: Option<u64>,
    ) -> Case {
        Case {
            family: kind.family(),
            kind,
            target,
            sensitive,
            outcome,
            resulting,
        }
    }

    /// Mọi tổ hợp họ/kind/cặp/kết cục hợp lệ ghi được sau genesis,
    /// đúng bảng doc module.
    fn valid_cases() -> Vec<Case> {
        let space = SpaceId::from_uuid(uuid(2_000)).unwrap();
        let device = DeviceId::from_uuid(uuid(2_001)).unwrap();
        let from = EmailIdentityId::from_uuid(uuid(2_002)).unwrap();
        let to = EmailIdentityId::from_uuid(uuid(2_003)).unwrap();
        let change = EmailChangeId::from_uuid(uuid(2_004)).unwrap();
        let connection = CloudConnectionId::from_uuid(uuid(2_005)).unwrap();
        let closure = AccountClosureId::from_uuid(uuid(2_006)).unwrap();
        let snapshot = VaultSnapshotId::from_uuid(uuid(2_007)).unwrap();
        let transfer = VaultTransferId::from_uuid(uuid(2_008)).unwrap();
        let item = ItemId::from_uuid(uuid(2_009)).unwrap();
        let migration = SpaceCloudMigrationId::from_uuid(uuid(2_010)).unwrap();
        let resulting_gen = Some(7);
        let mut cases = vec![
            make_case(
                OperationKind::SpaceCreation(SpaceCreationOperationKind::Create),
                OperationTarget::Space(space),
                None,
                OperationRecordedOutcome::SpaceCreation(SpaceCreationRecordedOutcome::Created),
                None,
            ),
            make_case(
                OperationKind::Device(DeviceOperationKind::Enroll),
                OperationTarget::Device(device),
                None,
                OperationRecordedOutcome::Device(DeviceRecordedOutcome::Enrolled),
                resulting_gen,
            ),
            make_case(
                OperationKind::Device(DeviceOperationKind::Revoke),
                OperationTarget::Device(device),
                Some(SensitiveAction::RevokeDevice {
                    target_device: device,
                }),
                OperationRecordedOutcome::Device(DeviceRecordedOutcome::Revoked),
                resulting_gen,
            ),
            make_case(
                OperationKind::Device(DeviceOperationKind::Promote),
                OperationTarget::Device(device),
                None,
                OperationRecordedOutcome::Device(DeviceRecordedOutcome::Promoted),
                resulting_gen,
            ),
            make_case(
                OperationKind::EmailChange(EmailChangeOperationKind::ApplyWithOldEmailAccess),
                OperationTarget::EmailChange {
                    from,
                    to,
                    change_id: None,
                },
                Some(SensitiveAction::ChangeEmail {
                    variant: EmailChangeVariant::WithOldEmailAccess,
                    current_email: from,
                    new_email: to,
                }),
                OperationRecordedOutcome::EmailChange(EmailChangeRecordedOutcome::Applied),
                resulting_gen,
            ),
            make_case(
                OperationKind::EmailChange(EmailChangeOperationKind::InitiateWithoutOldEmailAccess),
                OperationTarget::EmailChange {
                    from,
                    to,
                    change_id: Some(change),
                },
                Some(SensitiveAction::ChangeEmail {
                    variant: EmailChangeVariant::WithoutOldEmailAccess,
                    current_email: from,
                    new_email: to,
                }),
                OperationRecordedOutcome::EmailChange(EmailChangeRecordedOutcome::PendingInitiated),
                resulting_gen,
            ),
            make_case(
                OperationKind::EmailChange(EmailChangeOperationKind::CancelPending),
                OperationTarget::EmailChange {
                    from,
                    to,
                    change_id: Some(change),
                },
                None,
                OperationRecordedOutcome::EmailChange(EmailChangeRecordedOutcome::PendingCancelled),
                resulting_gen,
            ),
            make_case(
                OperationKind::EmailChange(EmailChangeOperationKind::CompletePending),
                OperationTarget::EmailChange {
                    from,
                    to,
                    change_id: Some(change),
                },
                None,
                OperationRecordedOutcome::EmailChange(EmailChangeRecordedOutcome::PendingCompleted),
                resulting_gen,
            ),
            make_case(
                OperationKind::Membership(MembershipOperationKind::Join),
                OperationTarget::Membership {
                    space_id: space,
                    member: account(),
                },
                None,
                OperationRecordedOutcome::Membership(MembershipRecordedOutcome::Joined),
                resulting_gen,
            ),
            make_case(
                OperationKind::Membership(MembershipOperationKind::Revoke),
                OperationTarget::Membership {
                    space_id: space,
                    member: other_account(),
                },
                Some(SensitiveAction::RevokeMember {
                    space,
                    member: other_account(),
                }),
                OperationRecordedOutcome::Membership(MembershipRecordedOutcome::Revoked),
                resulting_gen,
            ),
            make_case(
                OperationKind::Membership(MembershipOperationKind::Leave),
                OperationTarget::Membership {
                    space_id: space,
                    member: account(),
                },
                None,
                OperationRecordedOutcome::Membership(MembershipRecordedOutcome::Left),
                resulting_gen,
            ),
        ];
        for (kind, outcome, sensitive) in [
            (
                CloudConnectionOperationKind::Create,
                CloudConnectionRecordedOutcome::Applied,
                None,
            ),
            (
                CloudConnectionOperationKind::Health,
                CloudConnectionRecordedOutcome::Applied,
                None,
            ),
            (
                CloudConnectionOperationKind::Health,
                CloudConnectionRecordedOutcome::NoChange,
                None,
            ),
            (
                CloudConnectionOperationKind::Disconnect,
                CloudConnectionRecordedOutcome::Applied,
                Some(SensitiveAction::DisconnectCloud { connection }),
            ),
            (
                CloudConnectionOperationKind::Reconnect,
                CloudConnectionRecordedOutcome::Applied,
                None,
            ),
        ] {
            cases.push(make_case(
                OperationKind::CloudConnection(kind),
                OperationTarget::CloudConnection(connection),
                sensitive,
                OperationRecordedOutcome::CloudConnection(outcome),
                resulting_gen,
            ));
        }
        for (kind, sensitive) in [
            (
                AccountClosureOperationKind::ConfirmClosure,
                Some(SensitiveAction::DeleteAccount),
            ),
            (AccountClosureOperationKind::ObserveOutcome, None),
            (
                AccountClosureOperationKind::ObserveAuthorizationRevoked,
                None,
            ),
            (AccountClosureOperationKind::ObserveTime, None),
        ] {
            cases.push(make_case(
                OperationKind::AccountClosure(kind),
                OperationTarget::AccountClosure {
                    closure_id: closure,
                },
                sensitive,
                OperationRecordedOutcome::AccountClosure(AccountClosureRecordedOutcome::Applied),
                resulting_gen,
            ));
        }
        for (kind, device_id, snapshot_id, sensitive, outcome) in [
            (
                VaultBackupOperationKind::Configure,
                Some(device),
                None,
                None,
                VaultBackupRecordedOutcome::Applied,
            ),
            (
                VaultBackupOperationKind::Configure,
                Some(device),
                None,
                None,
                VaultBackupRecordedOutcome::NoChange,
            ),
            (
                VaultBackupOperationKind::Disable,
                Some(device),
                None,
                Some(SensitiveAction::DisableBackup),
                VaultBackupRecordedOutcome::Applied,
            ),
            (
                VaultBackupOperationKind::Start,
                Some(device),
                Some(snapshot),
                None,
                VaultBackupRecordedOutcome::Applied,
            ),
            (
                VaultBackupOperationKind::Complete,
                Some(device),
                Some(snapshot),
                None,
                VaultBackupRecordedOutcome::Applied,
            ),
            (
                VaultBackupOperationKind::Fail,
                None,
                Some(snapshot),
                None,
                VaultBackupRecordedOutcome::Applied,
            ),
            (
                VaultBackupOperationKind::Abort,
                Some(device),
                Some(snapshot),
                None,
                VaultBackupRecordedOutcome::Applied,
            ),
            (
                VaultBackupOperationKind::ConfirmCleanup,
                None,
                Some(snapshot),
                None,
                VaultBackupRecordedOutcome::Applied,
            ),
            (
                VaultBackupOperationKind::BeginRestore,
                Some(device),
                Some(snapshot),
                None,
                VaultBackupRecordedOutcome::Applied,
            ),
            (
                VaultBackupOperationKind::CompleteRestore,
                Some(device),
                Some(snapshot),
                None,
                VaultBackupRecordedOutcome::Applied,
            ),
            (
                VaultBackupOperationKind::AbortRestore,
                Some(device),
                Some(snapshot),
                None,
                VaultBackupRecordedOutcome::Applied,
            ),
            (
                VaultBackupOperationKind::ObserveTime,
                None,
                Some(snapshot),
                None,
                VaultBackupRecordedOutcome::Applied,
            ),
        ] {
            cases.push(make_case(
                OperationKind::VaultBackup(kind),
                OperationTarget::VaultBackup {
                    device_id,
                    snapshot_id,
                },
                sensitive,
                OperationRecordedOutcome::VaultBackup(outcome),
                resulting_gen,
            ));
        }
        for kind in [
            VaultTransferOperationKind::Create,
            VaultTransferOperationKind::BeginTransfer,
            VaultTransferOperationKind::ReportProgress,
            VaultTransferOperationKind::MarkStored,
            VaultTransferOperationKind::BeginReceipt,
            VaultTransferOperationKind::ConfirmReceipt,
            VaultTransferOperationKind::InitiatePromotion,
            VaultTransferOperationKind::EffectuatePromotion,
            VaultTransferOperationKind::CompletePromotion,
            VaultTransferOperationKind::Cancel,
            VaultTransferOperationKind::Fail,
            VaultTransferOperationKind::InvalidateDestinationRevoked,
            VaultTransferOperationKind::ObserveTime,
            VaultTransferOperationKind::ConfirmRelayCleanup,
        ] {
            let (destination, sensitive, outcome) = if kind == VaultTransferOperationKind::Create {
                (
                    Some(device),
                    Some(SensitiveAction::TransferVault {
                        destination_device: device,
                    }),
                    VaultTransferRecordedOutcome::Applied,
                )
            } else if kind == VaultTransferOperationKind::ConfirmReceipt {
                (None, None, VaultTransferRecordedOutcome::ReceiptVerified)
            } else if kind == VaultTransferOperationKind::InitiatePromotion {
                (
                    Some(device),
                    Some(SensitiveAction::PromoteVaultTransfer {
                        destination_device: device,
                    }),
                    VaultTransferRecordedOutcome::Applied,
                )
            } else if kind == VaultTransferOperationKind::EffectuatePromotion {
                (None, None, VaultTransferRecordedOutcome::PromoteReady)
            } else {
                (None, None, VaultTransferRecordedOutcome::Applied)
            };
            cases.push(make_case(
                OperationKind::VaultTransfer(kind),
                OperationTarget::VaultTransfer {
                    transfer_id: transfer,
                    destination_device_id: destination,
                },
                sensitive,
                OperationRecordedOutcome::VaultTransfer(outcome),
                resulting_gen,
            ));
        }
        cases.push(make_case(
            OperationKind::AccountAudit(AccountAuditOperationKind::Purge),
            OperationTarget::Account(account()),
            None,
            OperationRecordedOutcome::AccountAudit(AccountAuditRecordedOutcome::Applied),
            resulting_gen,
        ));
        for (kind, target) in [
            (
                QuotaOperationKind::Reserve,
                QuotaOperationTarget::Item {
                    space_id: space,
                    item_id: item,
                },
            ),
            (
                QuotaOperationKind::Convert,
                QuotaOperationTarget::Item {
                    space_id: space,
                    item_id: item,
                },
            ),
            (
                QuotaOperationKind::ReleaseItem,
                QuotaOperationTarget::Item {
                    space_id: space,
                    item_id: item,
                },
            ),
            (
                QuotaOperationKind::HoldMigration,
                QuotaOperationTarget::Migration {
                    migration_id: migration,
                    space_id: space,
                },
            ),
            (
                QuotaOperationKind::ReleaseMigration,
                QuotaOperationTarget::Migration {
                    migration_id: migration,
                    space_id: space,
                },
            ),
            (
                QuotaOperationKind::ReleaseSpace,
                QuotaOperationTarget::Space(space),
            ),
            (
                QuotaOperationKind::Transfer,
                QuotaOperationTarget::Transfer {
                    space_id: space,
                    from_owner: account(),
                    to_owner: other_account(),
                    direction: QuotaTransferDirection::Out,
                },
            ),
            (
                QuotaOperationKind::Purge,
                QuotaOperationTarget::Account(account()),
            ),
            (
                QuotaOperationKind::Close,
                QuotaOperationTarget::Account(account()),
            ),
            (
                QuotaOperationKind::Delete,
                QuotaOperationTarget::Account(account()),
            ),
        ] {
            cases.push(make_case(
                OperationKind::Quota(kind),
                OperationTarget::Quota(target),
                None,
                OperationRecordedOutcome::Quota(QuotaRecordedOutcome::Applied),
                resulting_gen,
            ));
        }
        for (kind, target, action) in [
            (
                SensitiveOperationKind::DeleteSpace,
                SensitiveOperationTarget::Space(space),
                SensitiveAction::DeleteSpace { space },
            ),
            (
                SensitiveOperationKind::DeleteItem,
                SensitiveOperationTarget::Item {
                    space_id: space,
                    item_id: item,
                },
                SensitiveAction::DeleteItem { space, item },
            ),
            (
                SensitiveOperationKind::ChangeSpaceConfiguration,
                SensitiveOperationTarget::Space(space),
                SensitiveAction::ChangeSpaceConfiguration { space },
            ),
            (
                SensitiveOperationKind::TransferOwnership,
                SensitiveOperationTarget::TransferOwnership {
                    space_id: space,
                    recipient: other_account(),
                },
                SensitiveAction::TransferOwnership {
                    space,
                    recipient: other_account(),
                },
            ),
        ] {
            cases.push(make_case(
                OperationKind::Sensitive(kind),
                OperationTarget::Sensitive(target),
                Some(action),
                OperationRecordedOutcome::Sensitive(SensitiveRecordedOutcome::Applied),
                None,
            ));
        }
        cases
    }

    fn assertion(
        case: Case,
        operation_uuid: Uuid,
        fingerprint: OperationIntentFingerprint,
    ) -> VerifiedOperationRecordAssertion {
        VerifiedOperationRecordAssertion::from_server_verification(
            account(),
            operation_uuid,
            case.family,
            case.kind,
            case.target,
            case.sensitive,
            fingerprint,
            case.outcome,
            case.resulting,
        )
    }

    fn assert_applied(outcome: AccountOperationLedgerOutcome, sequence: u64) {
        assert_eq!(
            outcome,
            AccountOperationLedgerOutcome::Applied {
                effects: vec![AccountOperationLedgerEffect::OperationRecorded { sequence }],
            }
        );
    }

    #[test]
    fn genesis_sequence_one_generation_two_and_structural_order() {
        let ledger = fixture(10);
        assert_eq!(ledger.account_id(), account());
        assert_eq!(ledger.generation(), 2);
        assert_eq!(ledger.last_sequence(), 1);
        assert_eq!(ledger.entry_count(), 1);
        assert_eq!(ledger.last_recorded_at(), Some(at(100)));
        assert!(matches!(
            ledger.lookup(
                uuid(1),
                OperationFamily::AccountCreation,
                OperationKind::AccountCreation(AccountCreationOperationKind::Create),
                OperationTarget::Account(account()),
                fp(1),
                None,
            ),
            OperationLookupOutcome::ExactRetry(summary)
                if summary.sequence() == 1
                    && summary.outcome()
                        == OperationRecordedOutcome::AccountCreation(
                            AccountCreationRecordedOutcome::Created
                        )
                    && summary.resulting_generation().is_none()
        ));
        // Chính sách hỏng thắng UUID nil/fingerprint 0.
        assert_eq!(
            AccountOperationLedger::create_genesis(
                account(),
                AccountOperationLedgerPolicy {
                    max_tracked_entries: 0,
                },
                Uuid::nil(),
                OperationIntentFingerprint::from_bytes([0; 32]),
                at(0),
            )
            .map(|_| ()),
            Err(AccountOperationLedgerError::InvalidPolicy)
        );
        assert_eq!(
            AccountOperationLedger::create_genesis(
                account(),
                AccountOperationLedgerPolicy {
                    max_tracked_entries: 1,
                },
                Uuid::nil(),
                OperationIntentFingerprint::from_bytes([0; 32]),
                at(0),
            )
            .map(|_| ()),
            Err(AccountOperationLedgerError::InvalidOperationId)
        );
        assert_eq!(
            AccountOperationLedger::create_genesis(
                account(),
                AccountOperationLedgerPolicy {
                    max_tracked_entries: 1,
                },
                uuid(9),
                OperationIntentFingerprint::from_bytes([0; 32]),
                at(0),
            )
            .map(|_| ()),
            Err(AccountOperationLedgerError::InvalidFingerprint)
        );
    }

    #[test]
    fn cto_policy_bound_entries_cap_plus_minus_one_extreme() {
        for (cap, ok) in [
            (199_999_u64, true),
            (200_000, true),
            (200_001, false),
            (u64::MAX, false),
        ] {
            let result = AccountOperationLedger::create_genesis(
                account(),
                AccountOperationLedgerPolicy {
                    max_tracked_entries: cap,
                },
                uuid(1),
                fp(1),
                at(100),
            );
            assert_eq!(result.is_ok(), ok, "cap={cap}");
            if !ok {
                assert_eq!(
                    result.map(|_| ()),
                    Err(AccountOperationLedgerError::InvalidPolicy)
                );
            }
        }
    }

    /// QA độc lập: record sửa policy vượt trần CTO bị rehydrate
    /// từ chối `InvalidPolicy` kể cả khi binding kỳ vọng cũng bị
    /// sửa khớp (validate chạy trước đối chiếu binding); đúng trần
    /// dựng lại được.
    #[test]
    fn qa_rehydrate_record_policy_above_cto_cap_rejected_even_if_binding_matches() {
        let ledger = fixture(10);
        for cap in [200_001_u64, u64::MAX] {
            let mut record = ledger.to_record();
            record.policy.max_tracked_entries = cap;
            assert_eq!(
                AccountOperationLedger::rehydrate(
                    record,
                    ExpectedAccountOperationLedgerBinding {
                        account_id: account(),
                        policy: AccountOperationLedgerPolicy {
                            max_tracked_entries: cap,
                        },
                        generation: ledger.generation(),
                    },
                )
                .map(|_| ()),
                Err(AccountOperationLedgerError::InvalidPolicy),
                "cap={cap}"
            );
        }
        let mut record = ledger.to_record();
        record.policy.max_tracked_entries = 200_000;
        assert!(
            AccountOperationLedger::rehydrate(
                record,
                ExpectedAccountOperationLedgerBinding {
                    account_id: account(),
                    policy: AccountOperationLedgerPolicy {
                        max_tracked_entries: 200_000,
                    },
                    generation: ledger.generation(),
                },
            )
            .is_ok()
        );
    }

    #[test]
    fn every_valid_matrix_case_records_and_looks_up_exact() {
        let cases = valid_cases();
        assert_eq!(cases.len(), 61);
        for (index, case) in cases.into_iter().enumerate() {
            let mut ledger = fixture(10);
            let operation_uuid = uuid(10_000 + index as u128);
            assert_eq!(
                ledger.lookup(
                    operation_uuid,
                    case.family,
                    case.kind,
                    case.target,
                    fp(50),
                    case.sensitive,
                ),
                OperationLookupOutcome::Unseen,
                "case {index}"
            );
            assert_applied(
                ledger
                    .record(assertion(case, operation_uuid, fp(50)), at(100))
                    .unwrap(),
                2,
            );
            assert_eq!(ledger.generation(), 3, "case {index}");
            assert!(matches!(
                ledger.lookup(
                    operation_uuid,
                    case.family,
                    case.kind,
                    case.target,
                    fp(50),
                    case.sensitive,
                ),
                OperationLookupOutcome::ExactRetry(summary)
                    if summary.sequence() == 2
                        && summary.family() == case.family
                        && summary.kind() == case.kind
                        && summary.target() == case.target
                        && summary.sensitive_action() == case.sensitive
                        && summary.outcome() == case.outcome
                        && summary.resulting_generation() == case.resulting
                        && summary.recorded_at() == at(100)
            ));
            // Ghi lại exact: AlreadyApplied, không hiệu ứng/mutate.
            assert_eq!(
                ledger
                    .record(assertion(case, operation_uuid, fp(50)), at(101))
                    .unwrap(),
                AccountOperationLedgerOutcome::AlreadyApplied,
                "case {index}"
            );
            assert_eq!(ledger.entry_count(), 2, "case {index}");
            assert_eq!(ledger.generation(), 3, "case {index}");
        }
    }

    #[test]
    fn invalid_matrix_cases_rejected_without_mutation() {
        let cases = valid_cases();
        let device_enroll = cases[1];
        let device_revoke = cases[2];
        let email_apply = cases[4];
        let email_cancel = cases[6];
        let membership_join = cases[8];
        let cloud_health = cases[12];
        let closure_confirm = cases[16];
        let backup_configure = cases[20];
        let transfer_create = cases[32];
        let quota_transfer = cases[53];
        let sensitive_delete_space = cases[57];
        let mut invalid: Vec<Case> = Vec::new();
        // Họ lệch kind.
        let mut c = device_enroll;
        c.family = OperationFamily::EmailChange;
        invalid.push(c);
        // Thiếu cặp bắt buộc / cặp thừa / cặp lệch đích.
        let mut c = device_revoke;
        c.sensitive = None;
        invalid.push(c);
        let mut c = device_enroll;
        c.sensitive = Some(SensitiveAction::DisableBackup);
        invalid.push(c);
        let mut c = device_revoke;
        c.sensitive = Some(SensitiveAction::RevokeDevice {
            target_device: DeviceId::from_uuid(uuid(3_001)).unwrap(),
        });
        invalid.push(c);
        // Nhạy cảm đứng một mình ngoài bốn kind: DeleteAccount trên
        // họ Sensitive, và cặp đóng tài khoản thiếu/thừa.
        let mut c = sensitive_delete_space;
        c.sensitive = Some(SensitiveAction::DeleteAccount);
        invalid.push(c);
        let mut c = closure_confirm;
        c.sensitive = None;
        invalid.push(c);
        let mut c = email_cancel;
        c.sensitive = email_apply.sensitive;
        invalid.push(c);
        // Đích sai họ / trục đích theo kind.
        let mut c = device_enroll;
        c.target = OperationTarget::Space(SpaceId::from_uuid(uuid(3_002)).unwrap());
        invalid.push(c);
        let mut c = email_apply;
        if let OperationTarget::EmailChange { change_id, .. } = &mut c.target {
            *change_id = Some(EmailChangeId::from_uuid(uuid(3_003)).unwrap());
        }
        invalid.push(c);
        let mut c = membership_join;
        c.target = OperationTarget::Membership {
            space_id: SpaceId::from_uuid(uuid(3_004)).unwrap(),
            member: other_account(),
        };
        invalid.push(c);
        let mut c = transfer_create;
        if let OperationTarget::VaultTransfer {
            destination_device_id,
            ..
        } = &mut c.target
        {
            *destination_device_id = None;
        }
        invalid.push(c);
        let mut c = quota_transfer;
        if let OperationTarget::Quota(QuotaOperationTarget::Transfer { direction, .. }) =
            &mut c.target
        {
            *direction = QuotaTransferDirection::In;
        }
        invalid.push(c);
        // Kết cục lệch kind, gồm SystemDepartureRecorded và NoChange
        // ngoài hai ngoại lệ có ghi.
        let mut c = device_enroll;
        c.outcome = OperationRecordedOutcome::Device(DeviceRecordedOutcome::Revoked);
        invalid.push(c);
        let mut c = membership_join;
        c.outcome = OperationRecordedOutcome::Membership(
            MembershipRecordedOutcome::SystemDepartureRecorded,
        );
        invalid.push(c);
        let mut c = cases[11]; // Cloud Create
        c.outcome =
            OperationRecordedOutcome::CloudConnection(CloudConnectionRecordedOutcome::NoChange);
        invalid.push(c);
        let mut c = cases[22]; // Backup Disable
        c.outcome = OperationRecordedOutcome::VaultBackup(VaultBackupRecordedOutcome::NoChange);
        invalid.push(c);
        let mut c = cases[46]; // AccountAudit Purge, kết cục họ khác
        c.outcome = OperationRecordedOutcome::Quota(QuotaRecordedOutcome::Applied);
        invalid.push(c);
        // resulting_generation: thiếu/thừa/0.
        let mut c = cloud_health;
        c.resulting = None;
        invalid.push(c);
        let mut c = backup_configure;
        c.resulting = Some(0);
        invalid.push(c);
        let mut c = sensitive_delete_space;
        c.resulting = Some(7);
        invalid.push(c);
        let mut c = cases[0]; // SpaceCreation thừa generation
        c.resulting = Some(1);
        invalid.push(c);

        for (index, case) in invalid.into_iter().enumerate() {
            let mut ledger = fixture(10);
            assert_eq!(
                ledger.record(
                    assertion(case, uuid(20_000 + index as u128), fp(60)),
                    at(100)
                ),
                Err(AccountOperationLedgerError::InvalidMatrix),
                "invalid case {index}"
            );
            assert_eq!(ledger.entry_count(), 1, "invalid case {index}");
            assert_eq!(ledger.generation(), 2, "invalid case {index}");
        }
        // Tạo tài khoản mới sau genesis (UUID mới) ngoài ma trận.
        let mut ledger = fixture(10);
        let genesis_case = make_case(
            OperationKind::AccountCreation(AccountCreationOperationKind::Create),
            OperationTarget::Account(account()),
            None,
            OperationRecordedOutcome::AccountCreation(AccountCreationRecordedOutcome::Created),
            None,
        );
        assert_eq!(
            ledger.record(assertion(genesis_case, uuid(21_000), fp(61)), at(100)),
            Err(AccountOperationLedgerError::InvalidMatrix)
        );
        // Khẳng định tài khoản khác.
        let mut ledger = fixture(10);
        let wrong_account = VerifiedOperationRecordAssertion::from_server_verification(
            other_account(),
            uuid(21_001),
            device_enroll.family,
            device_enroll.kind,
            device_enroll.target,
            device_enroll.sensitive,
            fp(62),
            device_enroll.outcome,
            device_enroll.resulting,
        );
        assert_eq!(
            ledger.record(wrong_account, at(100)),
            Err(AccountOperationLedgerError::InvalidMatrix)
        );
    }

    #[test]
    fn invalid_matrix_reviewer_negative_cases_rejected_without_mutation() {
        let cases = valid_cases();
        let space = SpaceId::from_uuid(uuid(3_200)).unwrap();
        let other_space = SpaceId::from_uuid(uuid(3_201)).unwrap();
        let device = DeviceId::from_uuid(uuid(3_202)).unwrap();
        let connection = CloudConnectionId::from_uuid(uuid(3_203)).unwrap();
        let other_connection = CloudConnectionId::from_uuid(uuid(3_204)).unwrap();
        let item = ItemId::from_uuid(uuid(3_205)).unwrap();
        let other_item = ItemId::from_uuid(uuid(3_206)).unwrap();
        let snapshot = VaultSnapshotId::from_uuid(uuid(3_207)).unwrap();
        let from = EmailIdentityId::from_uuid(uuid(3_208)).unwrap();
        let to = EmailIdentityId::from_uuid(uuid(3_209)).unwrap();
        let third_account = AccountId::from_uuid(uuid(1_002)).unwrap();
        let mut invalid: Vec<Case> = Vec::new();

        // Email từ == đến ở mọi kind đổi email, cặp nhạy cảm cũng
        // trình đúng cặp suy biến đó.
        for case in &cases[4..=7] {
            let mut c = *case;
            let from_id = match c.target {
                OperationTarget::EmailChange { from, .. } => from,
                _ => unreachable!(),
            };
            if let OperationTarget::EmailChange { to, .. } = &mut c.target {
                *to = from_id;
            }
            if let Some(SensitiveAction::ChangeEmail { new_email, .. }) = &mut c.sensitive {
                *new_email = from_id;
            }
            invalid.push(c);
        }
        // Membership Revoke thành viên là chính chủ sổ, cặp exact đích.
        let mut c = cases[9];
        let space_id = match c.target {
            OperationTarget::Membership { space_id, .. } => space_id,
            _ => unreachable!(),
        };
        c.target = OperationTarget::Membership {
            space_id,
            member: account(),
        };
        c.sensitive = Some(SensitiveAction::RevokeMember {
            space: space_id,
            member: account(),
        });
        invalid.push(c);
        // Cloud Disconnect thiếu cặp / cặp lệch kết nối đích.
        let mut c = cases[14];
        c.sensitive = None;
        invalid.push(c);
        let mut c = cases[14];
        c.sensitive = Some(SensitiveAction::DisconnectCloud {
            connection: other_connection,
        });
        invalid.push(c);
        // Đích sao lưu sai dạng theo từng kind: thiết bị-không-ảnh
        // chụp thành cả hai, cả hai thành thiếu ảnh chụp, ảnh
        // chụp-không-thiết bị thành cả hai.
        for index in [20_usize, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31] {
            let mut c = cases[index];
            if let OperationTarget::VaultBackup {
                device_id,
                snapshot_id,
            } = &mut c.target
            {
                match (*device_id, *snapshot_id) {
                    (Some(_), None) => *snapshot_id = Some(snapshot),
                    (Some(_), Some(_)) => *snapshot_id = None,
                    (None, Some(_)) => *device_id = Some(device),
                    (None, None) => unreachable!(),
                }
            }
            invalid.push(c);
        }
        // Chuyển két kind không cặp mang máy đích Some đều hỏng
        // (Create/InitiatePromotion là hai kind cặp đúng máy đích).
        for case in cases[33..=45].iter().filter(|case| {
            case.kind != OperationKind::VaultTransfer(VaultTransferOperationKind::InitiatePromotion)
        }) {
            let mut c = *case;
            if let OperationTarget::VaultTransfer {
                destination_device_id,
                ..
            } = &mut c.target
            {
                *destination_device_id = Some(device);
            }
            invalid.push(c);
        }
        // Đích quota lệch dạng theo từng kind quota.
        for case in &cases[47..=56] {
            let mut c = *case;
            c.target = OperationTarget::Quota(match c.kind {
                OperationKind::Quota(
                    QuotaOperationKind::HoldMigration | QuotaOperationKind::ReleaseMigration,
                ) => QuotaOperationTarget::Item {
                    space_id: space,
                    item_id: item,
                },
                OperationKind::Quota(QuotaOperationKind::ReleaseSpace) => {
                    QuotaOperationTarget::Account(account())
                }
                _ => QuotaOperationTarget::Space(space),
            });
            invalid.push(c);
        }
        // Nhạy cảm đứng một mình: action lệch đích mục ở cả bốn kind.
        let mut c = cases[59];
        c.sensitive = Some(SensitiveAction::DeleteSpace { space: other_space });
        invalid.push(c);
        let mut c = cases[60];
        c.sensitive = Some(SensitiveAction::DeleteItem {
            space: other_space,
            item: other_item,
        });
        invalid.push(c);
        let mut c = cases[59];
        c.sensitive = Some(SensitiveAction::ChangeSpaceConfiguration { space: other_space });
        invalid.push(c);
        let mut c = cases[60];
        let space_id = match c.target {
            OperationTarget::Sensitive(SensitiveOperationTarget::TransferOwnership {
                space_id,
                ..
            }) => space_id,
            _ => unreachable!(),
        };
        c.sensitive = Some(SensitiveAction::TransferOwnership {
            space: space_id,
            recipient: third_account,
        });
        invalid.push(c);
        // Nhạy cảm đứng một mình: dạng đích sai theo kind.
        let mut c = cases[59];
        c.target = OperationTarget::Sensitive(SensitiveOperationTarget::Item {
            space_id: space,
            item_id: item,
        });
        c.sensitive = Some(SensitiveAction::DeleteItem { space, item });
        invalid.push(c);
        let mut c = cases[60];
        c.target = OperationTarget::Sensitive(SensitiveOperationTarget::Space(space));
        c.sensitive = Some(SensitiveAction::DeleteSpace { space });
        invalid.push(c);
        let mut c = cases[59];
        c.target = OperationTarget::Sensitive(SensitiveOperationTarget::Item {
            space_id: space,
            item_id: item,
        });
        c.sensitive = Some(SensitiveAction::DeleteItem { space, item });
        invalid.push(c);
        let mut c = cases[60];
        c.target = OperationTarget::Sensitive(SensitiveOperationTarget::Space(space));
        c.sensitive = Some(SensitiveAction::DeleteSpace { space });
        invalid.push(c);
        // TransferOwnership người nhận là chính chủ sổ, cặp exact đích.
        let mut c = cases[60];
        let space_id = match c.target {
            OperationTarget::Sensitive(SensitiveOperationTarget::TransferOwnership {
                space_id,
                ..
            }) => space_id,
            _ => unreachable!(),
        };
        c.target = OperationTarget::Sensitive(SensitiveOperationTarget::TransferOwnership {
            space_id,
            recipient: account(),
        });
        c.sensitive = Some(SensitiveAction::TransferOwnership {
            space: space_id,
            recipient: account(),
        });
        invalid.push(c);
        // Nhạy cảm đứng một mình ngoài bốn kind hợp lệ: tám action
        // còn lại trên kind DeleteSpace đều bị từ chối.
        for action in [
            SensitiveAction::DeleteAccount,
            SensitiveAction::RevokeMember {
                space,
                member: other_account(),
            },
            SensitiveAction::RevokeDevice {
                target_device: device,
            },
            SensitiveAction::DisconnectCloud { connection },
            SensitiveAction::TransferVault {
                destination_device: device,
            },
            SensitiveAction::PromoteVaultTransfer {
                destination_device: device,
            },
            SensitiveAction::ChangeEmail {
                variant: EmailChangeVariant::WithOldEmailAccess,
                current_email: from,
                new_email: to,
            },
            SensitiveAction::DisableBackup,
        ] {
            let mut c = cases[59];
            c.sensitive = Some(action);
            invalid.push(c);
        }

        assert_eq!(invalid.len(), 57);
        for (index, case) in invalid.into_iter().enumerate() {
            let mut ledger = fixture(10);
            let operation_uuid = uuid(22_000 + index as u128);
            assert_eq!(
                ledger.lookup(
                    operation_uuid,
                    case.family,
                    case.kind,
                    case.target,
                    fp(63),
                    case.sensitive,
                ),
                OperationLookupOutcome::Conflict,
                "reviewer invalid case {index}"
            );
            assert_eq!(
                ledger.record(assertion(case, operation_uuid, fp(63)), at(100)),
                Err(AccountOperationLedgerError::InvalidMatrix),
                "reviewer invalid case {index}"
            );
            assert_eq!(ledger.entry_count(), 1, "reviewer invalid case {index}");
            assert_eq!(ledger.generation(), 2, "reviewer invalid case {index}");
        }
    }

    #[test]
    fn lookup_and_record_conflict_on_every_axis() {
        let cases = valid_cases();
        let base = cases[2]; // Device Revoke + cặp nhạy cảm
        let mut ledger = fixture(100);
        assert_applied(
            ledger
                .record(assertion(base, uuid(30_000), fp(70)), at(100))
                .unwrap(),
            2,
        );
        // Lookup lệch từng trục trình lại.
        let other_device = DeviceId::from_uuid(uuid(3_100)).unwrap();
        for (family, kind, target, fingerprint, sensitive) in [
            (
                OperationFamily::EmailChange,
                base.kind,
                base.target,
                fp(70),
                base.sensitive,
            ),
            (
                OperationFamily::Device,
                OperationKind::Device(DeviceOperationKind::Enroll),
                base.target,
                fp(70),
                None,
            ),
            (
                base.family,
                base.kind,
                OperationTarget::Device(other_device),
                fp(70),
                Some(SensitiveAction::RevokeDevice {
                    target_device: other_device,
                }),
            ),
            (base.family, base.kind, base.target, fp(71), base.sensitive),
            (base.family, base.kind, base.target, fp(70), None),
        ] {
            assert_eq!(
                ledger.lookup(uuid(30_000), family, kind, target, fingerprint, sensitive),
                OperationLookupOutcome::Conflict
            );
        }
        // Lookup trục hỏng/UUID nil/fingerprint 0: Conflict, không Unseen.
        assert_eq!(
            ledger.lookup(
                Uuid::nil(),
                base.family,
                base.kind,
                base.target,
                fp(70),
                base.sensitive
            ),
            OperationLookupOutcome::Conflict
        );
        assert_eq!(
            ledger.lookup(
                uuid(30_001),
                base.family,
                base.kind,
                base.target,
                OperationIntentFingerprint::from_bytes([0; 32]),
                base.sensitive
            ),
            OperationLookupOutcome::Conflict
        );
        // Record lệch kết cục/resulting_generation cùng UUID.
        let mut c = base;
        c.resulting = Some(8);
        assert_eq!(
            ledger.record(assertion(c, uuid(30_000), fp(70)), at(100)),
            Err(AccountOperationLedgerError::OperationConflict)
        );
        // UUID chéo họ xung đột kể cả fingerprint giống.
        let cross_family = cases[4]; // EmailChange Apply
        assert_eq!(
            ledger.record(assertion(cross_family, uuid(30_000), fp(70)), at(100)),
            Err(AccountOperationLedgerError::OperationConflict)
        );
        assert_eq!(ledger.entry_count(), 2);
        assert_eq!(ledger.generation(), 3);
    }

    #[test]
    fn lookup_account_creation_non_exact_genesis_is_conflict_not_unseen() {
        let cases = valid_cases();
        let mut ledger = fixture(10);
        // Exact genesis sequence 1 vẫn ExactRetry, kể cả sau khi sổ
        // đã có thêm mục khác.
        assert_applied(
            ledger
                .record(assertion(cases[1], uuid(31_000), fp(72)), at(100))
                .unwrap(),
            2,
        );
        assert!(matches!(
            ledger.lookup(
                uuid(1),
                OperationFamily::AccountCreation,
                OperationKind::AccountCreation(AccountCreationOperationKind::Create),
                OperationTarget::Account(account()),
                fp(1),
                None,
            ),
            OperationLookupOutcome::ExactRetry(summary) if summary.sequence() == 1
        ));
        // Mọi trình lại AccountCreation không exact genesis là
        // Conflict, không Unseen: UUID chưa ghi, fingerprint lệch,
        // đích tài khoản khác, cặp nhạy cảm thừa.
        for (operation_uuid, target, fingerprint, sensitive) in [
            (
                uuid(31_001),
                OperationTarget::Account(account()),
                fp(1),
                None,
            ),
            (
                uuid(31_001),
                OperationTarget::Account(account()),
                fp(73),
                None,
            ),
            (uuid(1), OperationTarget::Account(account()), fp(73), None),
            (
                uuid(31_001),
                OperationTarget::Account(other_account()),
                fp(1),
                None,
            ),
            (
                uuid(1),
                OperationTarget::Account(account()),
                fp(1),
                Some(SensitiveAction::DisableBackup),
            ),
        ] {
            assert_eq!(
                ledger.lookup(
                    operation_uuid,
                    OperationFamily::AccountCreation,
                    OperationKind::AccountCreation(AccountCreationOperationKind::Create),
                    target,
                    fingerprint,
                    sensitive,
                ),
                OperationLookupOutcome::Conflict
            );
        }
    }

    #[test]
    fn seven_consumption_exceptions_and_delete_account_pair_never_rerecord() {
        let cases = valid_cases();
        // Đổi email, thu hồi thiết bị, thu hồi thành viên, ngắt
        // cloud, tắt sao lưu, khởi tạo chuyển két + cặp DeleteAccount.
        for index in [4_usize, 2, 9, 14, 22, 32, 38, 16] {
            let case = cases[index];
            let mut ledger = fixture(10);
            let operation_uuid = uuid(40_000 + index as u128);
            assert_applied(
                ledger
                    .record(assertion(case, operation_uuid, fp(80)), at(100))
                    .unwrap(),
                2,
            );
            // Thử lại exact trình grant tươi: lookup ExactRetry,
            // tầng gọi đi đường ngoại lệ nguồn, không ghi lại.
            assert!(matches!(
                ledger.lookup(
                    operation_uuid,
                    case.family,
                    case.kind,
                    case.target,
                    fp(80),
                    case.sensitive,
                ),
                OperationLookupOutcome::ExactRetry(_)
            ));
            assert_eq!(
                ledger
                    .record(assertion(case, operation_uuid, fp(80)), at(100))
                    .unwrap(),
                AccountOperationLedgerOutcome::AlreadyApplied
            );
            assert_eq!(ledger.entry_count(), 2);
            assert_eq!(ledger.generation(), 3);
        }
    }

    #[test]
    fn nochange_without_source_record_is_not_recorded() {
        // Purge nhật ký/quota, quan sát đóng tài khoản, tiến trình
        // chuyển két NoChange không có kết cục đã ghi tương ứng
        // trong enum đóng: không ghi sổ, lookup vẫn Unseen cho đúng
        // kind đó (trình lại được phía nguồn).
        let cases = valid_cases();
        let ledger = fixture(10);
        for index in [44_usize, 52, 19, 34] {
            let case = cases[index];
            assert_eq!(
                ledger.lookup(
                    uuid(50_000),
                    case.family,
                    case.kind,
                    case.target,
                    fp(90),
                    case.sensitive
                ),
                OperationLookupOutcome::Unseen
            );
        }
        assert!(!outcome_matrix_valid(
            OperationKind::VaultTransfer(VaultTransferOperationKind::ReportProgress),
            OperationRecordedOutcome::VaultTransfer(VaultTransferRecordedOutcome::ReceiptVerified),
            Some(7),
        ));
        // Hai NoChange có ghi phía nguồn thì ghi sổ (ma trận hợp lệ
        // đã phủ ở every_valid_matrix_case...): Health + Configure;
        // ngoại lệ thứ ba ChangeSpaceConfiguration/NoChangeRecorded
        // phủ ở sensitive_no_change_recorded_matrix... dưới đây.
        assert!(outcome_matrix_valid(
            OperationKind::CloudConnection(CloudConnectionOperationKind::Health),
            OperationRecordedOutcome::CloudConnection(CloudConnectionRecordedOutcome::NoChange),
            Some(7),
        ));
        assert!(outcome_matrix_valid(
            OperationKind::VaultBackup(VaultBackupOperationKind::Configure),
            OperationRecordedOutcome::VaultBackup(VaultBackupRecordedOutcome::NoChange),
            Some(7),
        ));
    }

    #[test]
    fn cap_one_full_blocks_new_but_lookup_and_exact_still_work() {
        let cases = valid_cases();
        let mut ledger = fixture(1);
        // Lookup exact genesis + unseen hợp lệ khi đầy.
        assert!(matches!(
            ledger.lookup(
                uuid(1),
                OperationFamily::AccountCreation,
                OperationKind::AccountCreation(AccountCreationOperationKind::Create),
                OperationTarget::Account(account()),
                fp(1),
                None,
            ),
            OperationLookupOutcome::ExactRetry(_)
        ));
        let case = cases[1];
        assert_eq!(
            ledger.lookup(
                uuid(60_000),
                case.family,
                case.kind,
                case.target,
                fp(91),
                case.sensitive
            ),
            OperationLookupOutcome::Unseen
        );
        // Ghi mới đầy: LedgerFull, không mutate.
        assert_eq!(
            ledger.record(assertion(case, uuid(60_000), fp(91)), at(100)),
            Err(AccountOperationLedgerError::LedgerFull)
        );
        assert_eq!(ledger.entry_count(), 1);
        // Exact genesis khi đầy: AlreadyApplied thắng trần.
        let genesis_case = make_case(
            OperationKind::AccountCreation(AccountCreationOperationKind::Create),
            OperationTarget::Account(account()),
            None,
            OperationRecordedOutcome::AccountCreation(AccountCreationRecordedOutcome::Created),
            None,
        );
        assert_eq!(
            ledger
                .record(assertion(genesis_case, uuid(1), fp(1)), at(100))
                .unwrap(),
            AccountOperationLedgerOutcome::AlreadyApplied
        );
        // Xung đột khi đầy vẫn xung đột, không LedgerFull.
        assert_eq!(
            ledger.record(assertion(case, uuid(1), fp(91)), at(100)),
            Err(AccountOperationLedgerError::OperationConflict)
        );
    }

    #[test]
    fn clock_rollback_rejected_boundary_allowed_lookup_unaffected() {
        let cases = valid_cases();
        let mut ledger = fixture(10);
        assert_applied(
            ledger
                .record(assertion(cases[1], uuid(70_000), fp(92)), at(200))
                .unwrap(),
            2,
        );
        assert_eq!(
            ledger.record(assertion(cases[3], uuid(70_001), fp(93)), at(199)),
            Err(AccountOperationLedgerError::ClockRollback)
        );
        assert_eq!(ledger.entry_count(), 2);
        // Biên bằng mốc cuối được phép (generation nguồn tăng
        // nghiêm ngặt cùng sổ thiết bị: 7 → 8).
        let mut promote = cases[3];
        promote.resulting = Some(8);
        assert_applied(
            ledger
                .record(assertion(promote, uuid(70_001), fp(93)), at(200))
                .unwrap(),
            3,
        );
        // Đồng hồ thắng ma trận và thắng ghi lại exact (thứ tự đã đóng).
        let mut invalid = cases[1];
        invalid.sensitive = Some(SensitiveAction::DisableBackup);
        assert_eq!(
            ledger.record(assertion(invalid, uuid(70_002), fp(94)), at(150)),
            Err(AccountOperationLedgerError::ClockRollback)
        );
        assert_eq!(
            ledger.record(assertion(cases[1], uuid(70_000), fp(92)), at(150)),
            Err(AccountOperationLedgerError::ClockRollback)
        );
        // Lookup thuần không đồng hồ: exact vẫn trả.
        assert!(matches!(
            ledger.lookup(
                uuid(70_000),
                cases[1].family,
                cases[1].kind,
                cases[1].target,
                fp(92),
                cases[1].sensitive,
            ),
            OperationLookupOutcome::ExactRetry(_)
        ));
    }

    #[test]
    fn structural_order_policy_uuid_fingerprint() {
        let cases = valid_cases();
        let mut ledger = fixture(10);
        assert_eq!(
            ledger.record(
                assertion(
                    cases[1],
                    Uuid::nil(),
                    OperationIntentFingerprint::from_bytes([0; 32])
                ),
                at(100),
            ),
            Err(AccountOperationLedgerError::InvalidOperationId)
        );
        assert_eq!(
            ledger.record(
                assertion(
                    cases[1],
                    uuid(71_000),
                    OperationIntentFingerprint::from_bytes([0; 32])
                ),
                at(100),
            ),
            Err(AccountOperationLedgerError::InvalidFingerprint)
        );
        // Chính sách lưu kèm hỏng (chế nội bộ) thắng mọi cấu trúc khác.
        ledger.policy = AccountOperationLedgerPolicy {
            max_tracked_entries: 0,
        };
        assert_eq!(
            ledger.record(assertion(cases[1], Uuid::nil(), fp(95)), at(100)),
            Err(AccountOperationLedgerError::InvalidPolicy)
        );
    }

    fn binding(ledger: &AccountOperationLedger) -> ExpectedAccountOperationLedgerBinding {
        ExpectedAccountOperationLedgerBinding {
            account_id: ledger.account_id(),
            policy: ledger.policy(),
            generation: ledger.generation(),
        }
    }

    fn ledger_with_two_entries() -> AccountOperationLedger {
        let cases = valid_cases();
        let mut ledger = fixture(10);
        assert_applied(
            ledger
                .record(assertion(cases[1], uuid(80_000), fp(96)), at(110))
                .unwrap(),
            2,
        );
        ledger
    }

    #[test]
    fn rehydrate_round_trip() {
        let ledger = ledger_with_two_entries();
        let expected = binding(&ledger);
        let rebuilt = AccountOperationLedger::rehydrate(ledger.to_record(), expected).unwrap();
        assert_eq!(rebuilt.account_id(), account());
        assert_eq!(rebuilt.generation(), 3);
        assert_eq!(rebuilt.last_sequence(), 2);
        assert_eq!(rebuilt.entry_count(), 2);
        assert_eq!(rebuilt.last_recorded_at(), Some(at(110)));
        let cases = valid_cases();
        assert!(matches!(
            rebuilt.lookup(
                uuid(80_000),
                cases[1].family,
                cases[1].kind,
                cases[1].target,
                fp(96),
                cases[1].sensitive,
            ),
            OperationLookupOutcome::ExactRetry(_)
        ));
    }

    #[test]
    fn rehydrate_rejects_each_crafted_condition() {
        // Hàng rào lệch từng trục.
        for mutate in [
            |expected: &mut ExpectedAccountOperationLedgerBinding| {
                expected.account_id = other_account();
            },
            |expected: &mut ExpectedAccountOperationLedgerBinding| {
                expected.policy.max_tracked_entries = 11;
            },
            |expected: &mut ExpectedAccountOperationLedgerBinding| {
                expected.generation = 4;
            },
        ] {
            let ledger = ledger_with_two_entries();
            let mut expected = binding(&ledger);
            mutate(&mut expected);
            assert_eq!(
                AccountOperationLedger::rehydrate(ledger.to_record(), expected).map(|_| ()),
                Err(AccountOperationLedgerError::SnapshotMismatch)
            );
        }
        // Bản ghi chế từng điều kiện nội tại.
        let crafted: Vec<fn(&mut AccountOperationLedgerRecord)> = vec![
            |record| record.entries.clear(),
            |record| record.generation = 4,
            |record| record.entries[1].sequence = 3,
            |record| record.entries[1].operation_uuid = record.entries[0].operation_uuid,
            |record| record.entries[1].operation_uuid = Uuid::nil(),
            |record| {
                record.entries[1].fingerprint = OperationIntentFingerprint::from_bytes([0; 32]);
            },
            |record| record.entries[1].recorded_at = at(99),
            |record| record.entries[1].sensitive_action = Some(SensitiveAction::DisableBackup),
            |record| {
                record.entries[1].outcome =
                    OperationRecordedOutcome::Device(DeviceRecordedOutcome::Revoked);
            },
            |record| record.entries[1].resulting_generation = None,
            |record| {
                // Genesis không ở sequence 1.
                record.entries[0].family = OperationFamily::SpaceCreation;
                record.entries[0].kind =
                    OperationKind::SpaceCreation(SpaceCreationOperationKind::Create);
                record.entries[0].target =
                    OperationTarget::Space(SpaceId::from_uuid(uuid(3_200)).unwrap());
                record.entries[0].outcome =
                    OperationRecordedOutcome::SpaceCreation(SpaceCreationRecordedOutcome::Created);
            },
            |record| {
                // Tạo tài khoản thứ hai ở sequence 2.
                record.entries[1].family = OperationFamily::AccountCreation;
                record.entries[1].kind =
                    OperationKind::AccountCreation(AccountCreationOperationKind::Create);
                record.entries[1].target = OperationTarget::Account(account());
                record.entries[1].outcome = OperationRecordedOutcome::AccountCreation(
                    AccountCreationRecordedOutcome::Created,
                );
                record.entries[1].resulting_generation = None;
            },
        ];
        for (index, mutate) in crafted.into_iter().enumerate() {
            let ledger = ledger_with_two_entries();
            let expected = binding(&ledger);
            let mut record = ledger.to_record();
            mutate(&mut record);
            // Generation bản ghi chế lệch hàng rào là SnapshotMismatch
            // khi chính generation bị chế; còn lại InvalidRecord.
            let expected_error = if index == 1 {
                AccountOperationLedgerError::SnapshotMismatch
            } else {
                AccountOperationLedgerError::InvalidRecord
            };
            assert_eq!(
                AccountOperationLedger::rehydrate(record, expected).map(|_| ()),
                Err(expected_error),
                "crafted {index}"
            );
        }
        // Chính sách không dương.
        let ledger = ledger_with_two_entries();
        let mut expected = binding(&ledger);
        expected.policy.max_tracked_entries = 0;
        let mut record = ledger.to_record();
        record.policy.max_tracked_entries = 0;
        assert_eq!(
            AccountOperationLedger::rehydrate(record, expected).map(|_| ()),
            Err(AccountOperationLedgerError::InvalidPolicy)
        );
    }

    #[test]
    fn rehydrate_over_cap_after_narrowing_rejected_invalid_record() {
        // Thu hẹp trần dưới số mục hiện có (2 mục, trần 1): binding
        // lệch vẫn SnapshotMismatch trước; binding exact thì
        // InvalidRecord fail-closed, không evict để vừa trần.
        let ledger = ledger_with_two_entries();
        let mut record = ledger.to_record();
        record.policy.max_tracked_entries = 1;
        assert_eq!(
            AccountOperationLedger::rehydrate(record, binding(&ledger)).map(|_| ()),
            Err(AccountOperationLedgerError::SnapshotMismatch)
        );
        let ledger = ledger_with_two_entries();
        let mut record = ledger.to_record();
        record.policy.max_tracked_entries = 1;
        let expected = ExpectedAccountOperationLedgerBinding {
            account_id: account(),
            policy: record.policy,
            generation: 3,
        };
        assert_eq!(
            AccountOperationLedger::rehydrate(record, expected).map(|_| ()),
            Err(AccountOperationLedgerError::InvalidRecord)
        );
        // Biên di trú hợp lệ: trần mới bằng đúng số mục hiện có
        // dựng lại được (ghi mới sau đó đầy chặn ở record).
        let ledger = ledger_with_two_entries();
        let mut record = ledger.to_record();
        record.policy.max_tracked_entries = 2;
        let expected = ExpectedAccountOperationLedgerBinding {
            account_id: account(),
            policy: record.policy,
            generation: 3,
        };
        let rebuilt = AccountOperationLedger::rehydrate(record, expected).unwrap();
        assert_eq!(rebuilt.entry_count(), 2);
        assert_eq!(rebuilt.policy().max_tracked_entries, 2);
    }

    #[test]
    fn generation_extreme_checked_without_mutation() {
        let cases = valid_cases();
        for (sequence, generation) in [(u64::MAX - 1, u64::MAX), (u64::MAX, u64::MAX)] {
            let mut ledger = AccountOperationLedger {
                account_id: account(),
                policy: AccountOperationLedgerPolicy {
                    max_tracked_entries: 200_000,
                },
                generation,
                entries: vec![LedgerEntry {
                    sequence,
                    operation_uuid: uuid(1),
                    family: OperationFamily::AccountCreation,
                    kind: OperationKind::AccountCreation(AccountCreationOperationKind::Create),
                    target: OperationTarget::Account(account()),
                    sensitive_action: None,
                    fingerprint: fp(1),
                    outcome: OperationRecordedOutcome::AccountCreation(
                        AccountCreationRecordedOutcome::Created,
                    ),
                    resulting_generation: None,
                    recorded_at: at(100),
                }],
            };
            assert_eq!(
                ledger.record(assertion(cases[1], uuid(90_000), fp(98)), at(100)),
                Err(AccountOperationLedgerError::GenerationExhausted)
            );
            assert_eq!(ledger.entry_count(), 1);
            assert_eq!(ledger.generation(), generation);
        }
    }

    #[test]
    fn quota_transfer_records_in_both_owner_ledgers_same_uuid() {
        let cases = valid_cases();
        let out_case = cases[53];
        let mut from_ledger = fixture(10);
        assert_applied(
            from_ledger
                .record(assertion(out_case, uuid(95_000), fp(99)), at(100))
                .unwrap(),
            2,
        );
        // Sổ chủ mới: genesis riêng, mục Transfer hướng In cùng UUID.
        let (mut to_ledger, _) = AccountOperationLedger::create_genesis(
            other_account(),
            AccountOperationLedgerPolicy {
                max_tracked_entries: 10,
            },
            uuid(2),
            fp(2),
            at(100),
        )
        .unwrap();
        let mut in_case = out_case;
        if let OperationTarget::Quota(QuotaOperationTarget::Transfer { direction, .. }) =
            &mut in_case.target
        {
            *direction = QuotaTransferDirection::In;
        }
        let in_assertion = VerifiedOperationRecordAssertion::from_server_verification(
            other_account(),
            uuid(95_000),
            in_case.family,
            in_case.kind,
            in_case.target,
            in_case.sensitive,
            fp(99),
            in_case.outcome,
            in_case.resulting,
        );
        assert_applied(to_ledger.record(in_assertion, at(100)).unwrap(), 2);
        // Hướng Out ghi vào sổ chủ mới là ngoài ma trận.
        assert_eq!(
            to_ledger.record(
                VerifiedOperationRecordAssertion::from_server_verification(
                    other_account(),
                    uuid(95_001),
                    out_case.family,
                    out_case.kind,
                    out_case.target,
                    out_case.sensitive,
                    fp(99),
                    out_case.outcome,
                    out_case.resulting,
                ),
                at(100),
            ),
            Err(AccountOperationLedgerError::InvalidMatrix)
        );
    }

    #[test]
    fn debug_redacted_and_public_code_unique() {
        let ledger = ledger_with_two_entries();
        let cases = valid_cases();
        let debugs = [
            format!("{ledger:?}"),
            format!("{:?}", ledger.to_record()),
            format!("{:?}", assertion(cases[1], uuid(96_000), fp(100))),
            format!("{:?}", cases[1].kind),
            format!("{:?}", cases[1].target),
            format!("{:?}", fp(100)),
            format!(
                "{:?}",
                AccountOperationLedgerEffect::OperationRecorded { sequence: 2 }
            ),
            format!("{:?}", AccountOperationLedgerOutcome::AlreadyApplied),
            format!("{:?}", OperationLookupOutcome::Conflict),
            format!("{:?}", AccountOperationLedgerError::LedgerFull),
        ];
        for debug in debugs {
            assert!(!debug.contains(&uuid(80_000).to_string()), "{debug}");
            assert!(!debug.contains(&uuid(1_000).to_string()), "{debug}");
            assert!(debug.ends_with("(..)"), "{debug}");
        }
        for error in [
            AccountOperationLedgerError::InvalidPolicy,
            AccountOperationLedgerError::InvalidOperationId,
            AccountOperationLedgerError::InvalidFingerprint,
            AccountOperationLedgerError::ClockRollback,
            AccountOperationLedgerError::InvalidMatrix,
            AccountOperationLedgerError::OperationConflict,
            AccountOperationLedgerError::LedgerFull,
            AccountOperationLedgerError::GenerationExhausted,
            AccountOperationLedgerError::SnapshotMismatch,
            AccountOperationLedgerError::InvalidRecord,
        ] {
            assert_eq!(error.public_code(), "operation.ledger_not_available");
            assert_eq!(error.to_string(), "operation ledger not available");
        }
    }

    #[test]
    fn mixed_family_sequence_matches_independent_model() {
        let cases = valid_cases();
        let mut ledger = fixture(10_000);
        // Model độc lập: UUID -> (case, fingerprint, sequence).
        let mut model: HashMap<Uuid, (Case, OperationIntentFingerprint, u64)> = HashMap::new();
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next_random = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for step in 0..300_u64 {
            let mut case = cases[(next_random() % cases.len() as u64) as usize];
            // Generation nguồn tăng nghiêm ngặt theo instance nên
            // không dùng hằng 7 của `valid_cases` cho chuỗi dài:
            // tăng toàn cục theo step thì mọi instance đều tăng.
            if case.resulting.is_some() {
                case.resulting = Some(7 + step);
            }
            let operation_uuid = uuid(100_000 + u128::from(step));
            let fingerprint = fp(1_000 + u32::try_from(step).unwrap());
            let now = at(100 + i64::try_from(step).unwrap());
            assert_eq!(
                ledger.lookup(
                    operation_uuid,
                    case.family,
                    case.kind,
                    case.target,
                    fingerprint,
                    case.sensitive,
                ),
                OperationLookupOutcome::Unseen
            );
            assert_applied(
                ledger
                    .record(assertion(case, operation_uuid, fingerprint), now)
                    .unwrap(),
                step + 2,
            );
            model.insert(operation_uuid, (case, fingerprint, step + 2));
            // Bất biến sequence/generation/UUID duy nhất theo model.
            assert_eq!(ledger.last_sequence(), step + 2);
            assert_eq!(ledger.generation(), step + 3);
            assert_eq!(ledger.entry_count(), step + 2);
            assert_eq!(model.len() as u64, step + 1);
            // Tra lại một mục cũ bất kỳ: exact; lệch fingerprint: xung đột.
            let probe_uuid = uuid(100_000 + u128::from(next_random() % (step + 1)));
            let (probe_case, probe_fp, probe_sequence) = model[&probe_uuid];
            assert!(matches!(
                ledger.lookup(
                    probe_uuid,
                    probe_case.family,
                    probe_case.kind,
                    probe_case.target,
                    probe_fp,
                    probe_case.sensitive,
                ),
                OperationLookupOutcome::ExactRetry(summary)
                    if summary.sequence() == probe_sequence
            ));
            assert_eq!(
                ledger.lookup(
                    probe_uuid,
                    probe_case.family,
                    probe_case.kind,
                    probe_case.target,
                    fp(999_999),
                    probe_case.sensitive,
                ),
                OperationLookupOutcome::Conflict
            );
        }
        // Dựng lại toàn bộ chuỗi trộn họ vẫn exact.
        let expected = binding(&ledger);
        let rebuilt = AccountOperationLedger::rehydrate(ledger.to_record(), expected).unwrap();
        assert_eq!(rebuilt.entry_count(), 301);
        assert_eq!(rebuilt.generation(), 302);
    }

    /// PoC Security: `resulting_generation` của cùng một aggregate
    /// nguồn tăng nghiêm ngặt mỗi thao tác đã ghi, nên mục thứ hai
    /// của cùng aggregate với generation trùng hoặc lùi là lịch sử
    /// không thể xảy ra và phải bị từ chối ở cả `record` lẫn
    /// `rehydrate` (không mutate). Aggregate khác instance (kết nối
    /// cloud khác, space khác) cùng generation vẫn hợp lệ.
    #[test]
    fn security_poc_resulting_generation_duplicate_or_regression_rejected() {
        let cases = valid_cases();
        let mut ledger = fixture(10);
        assert_applied(
            ledger
                .record(assertion(cases[1], uuid(200_100), fp(201)), at(100))
                .unwrap(),
            2,
        );
        // Trùng generation 7 với Enroll trước đó (cùng sổ thiết bị).
        let duplicate = cases[2];
        assert_eq!(duplicate.resulting, Some(7));
        assert!(
            ledger
                .record(assertion(duplicate, uuid(200_101), fp(202)), at(101))
                .is_err(),
            "duplicate resulting_generation for same source aggregate must be rejected"
        );
        assert_eq!(ledger.entry_count(), 2);
        assert_eq!(ledger.generation(), 3);
        assert_eq!(
            ledger.lookup(
                uuid(200_101),
                duplicate.family,
                duplicate.kind,
                duplicate.target,
                fp(202),
                duplicate.sensitive,
            ),
            OperationLookupOutcome::Unseen
        );
        // Lùi generation.
        let mut regression = cases[3];
        regression.resulting = Some(3);
        assert!(
            ledger
                .record(assertion(regression, uuid(200_102), fp(203)), at(101))
                .is_err(),
            "regressing resulting_generation for same source aggregate must be rejected"
        );
        assert_eq!(ledger.entry_count(), 2);
        // Tăng nghiêm ngặt vẫn ghi được (đối chứng).
        let mut increasing = cases[2];
        increasing.resulting = Some(8);
        assert_applied(
            ledger
                .record(assertion(increasing, uuid(200_101), fp(202)), at(101))
                .unwrap(),
            3,
        );
        // Dựng lại bản ghi chế trùng/lùi generation cùng aggregate.
        for crafted_generation in [7_u64, 3] {
            let expected = binding(&ledger);
            let mut record = ledger.to_record();
            record.entries[2].resulting_generation = Some(crafted_generation);
            assert!(
                AccountOperationLedger::rehydrate(record, expected).is_err(),
                "rehydrate must reject resulting_generation {crafted_generation} after 7"
            );
        }
        // Aggregate khác instance cùng generation là hợp lệ.
        let mut ledger = fixture(10);
        assert_applied(
            ledger
                .record(assertion(cases[11], uuid(200_110), fp(204)), at(100))
                .unwrap(),
            2,
        );
        let mut other_connection = cases[11];
        other_connection.target =
            OperationTarget::CloudConnection(CloudConnectionId::from_uuid(uuid(3_300)).unwrap());
        assert_applied(
            ledger
                .record(assertion(other_connection, uuid(200_111), fp(205)), at(100))
                .unwrap(),
            3,
        );
        assert_applied(
            ledger
                .record(assertion(cases[8], uuid(200_112), fp(206)), at(100))
                .unwrap(),
            4,
        );
        let mut other_space_join = cases[8];
        other_space_join.target = OperationTarget::Membership {
            space_id: SpaceId::from_uuid(uuid(3_301)).unwrap(),
            member: account(),
        };
        assert_applied(
            ledger
                .record(assertion(other_space_join, uuid(200_113), fp(207)), at(100))
                .unwrap(),
            5,
        );
    }

    /// Khóa instance generation nguồn: họ aggregate duy nhất của
    /// tài khoản (đổi email/sao lưu/quota/nhật ký/đóng tài khoản)
    /// trùng generation bị từ chối kể cả đích thao tác khác —
    /// đóng tài khoản khóa theo họ, đổi `closure_id` không phải
    /// instance mới (generation tăng thì qua, residual không pin
    /// `closure_id` ở doc module); họ nhiều instance (chuyển két
    /// theo `transfer_id`, tư cách thành viên theo `space_id` duy
    /// nhất không kèm member) instance khác cùng generation hợp
    /// lệ, cùng instance trùng bị từ chối.
    #[test]
    fn resulting_generation_instance_keys_by_family_and_target() {
        let cases = valid_cases();
        // Theo họ: đích/change_id/snapshot/target khác vẫn cùng
        // aggregate nguồn.
        for (first, second) in [(4_usize, 5_usize), (20, 23), (47, 53), (46, 46)] {
            let mut ledger = fixture(10);
            assert_applied(
                ledger
                    .record(assertion(cases[first], uuid(210_000), fp(301)), at(100))
                    .unwrap(),
                2,
            );
            assert_eq!(
                ledger.record(assertion(cases[second], uuid(210_001), fp(302)), at(100)),
                Err(AccountOperationLedgerError::OperationConflict),
                "case {first} -> {second} same family aggregate"
            );
            let mut increasing = cases[second];
            increasing.resulting = Some(8);
            assert_applied(
                ledger
                    .record(assertion(increasing, uuid(210_001), fp(302)), at(100))
                    .unwrap(),
                3,
            );
        }
        // Đóng tài khoản khóa theo họ: closure_id khác cùng
        // generation 7 vẫn xung đột; generation tăng nghiêm ngặt
        // thì qua (sổ không pin closure_id, residual doc module).
        let mut ledger = fixture(10);
        assert_applied(
            ledger
                .record(assertion(cases[16], uuid(210_010), fp(303)), at(100))
                .unwrap(),
            2,
        );
        let mut other_closure = cases[16];
        other_closure.target = OperationTarget::AccountClosure {
            closure_id: AccountClosureId::from_uuid(uuid(3_400)).unwrap(),
        };
        assert_eq!(
            ledger.record(assertion(other_closure, uuid(210_011), fp(304)), at(100)),
            Err(AccountOperationLedgerError::OperationConflict),
            "different closure_id, same generation, same family instance"
        );
        other_closure.resulting = Some(8);
        assert_applied(
            ledger
                .record(assertion(other_closure, uuid(210_011), fp(304)), at(100))
                .unwrap(),
            3,
        );
        assert_eq!(
            ledger.record(assertion(cases[17], uuid(210_012), fp(305)), at(100)),
            Err(AccountOperationLedgerError::OperationConflict)
        );
        assert_applied(
            ledger
                .record(assertion(cases[32], uuid(210_013), fp(306)), at(100))
                .unwrap(),
            4,
        );
        let mut other_transfer = cases[32];
        if let OperationTarget::VaultTransfer {
            destination_device_id,
            ..
        } = other_transfer.target
        {
            other_transfer.target = OperationTarget::VaultTransfer {
                transfer_id: VaultTransferId::from_uuid(uuid(3_401)).unwrap(),
                destination_device_id,
            };
        }
        assert_applied(
            ledger
                .record(assertion(other_transfer, uuid(210_014), fp(307)), at(100))
                .unwrap(),
            5,
        );
        assert_applied(
            ledger
                .record(assertion(cases[8], uuid(210_015), fp(308)), at(100))
                .unwrap(),
            6,
        );
        // Cùng space, member khác (Revoke phía chủ): instance
        // khóa space_id duy nhất nên cùng generation xung đột;
        // generation tăng nghiêm ngặt qua đổi member thì hợp lệ.
        assert_eq!(
            ledger.record(assertion(cases[9], uuid(210_016), fp(309)), at(100)),
            Err(AccountOperationLedgerError::OperationConflict),
            "same space, different member, same generation"
        );
        let mut revoke_next_generation = cases[9];
        revoke_next_generation.resulting = Some(8);
        assert_applied(
            ledger
                .record(
                    assertion(revoke_next_generation, uuid(210_016), fp(309)),
                    at(100),
                )
                .unwrap(),
            7,
        );
        // Dựng lại chuỗi nhiều instance cùng generation vẫn exact.
        let expected = binding(&ledger);
        let rebuilt = AccountOperationLedger::rehydrate(ledger.to_record(), expected).unwrap();
        assert_eq!(rebuilt.entry_count(), 7);
    }

    /// PoC Security (xanh): A-B-A không tái dùng được, genesis không
    /// cấy sang tài khoản khác, và mọi trình lại hỏng/xung đột đều
    /// là `Conflict` không phân biệt được với nhau.
    #[test]
    fn security_poc_aba_genesis_transplant_and_lookup_oracle() {
        let cases = valid_cases();
        let mut ledger = fixture(10);
        assert_applied(
            ledger
                .record(assertion(cases[1], uuid(200_200), fp(211)), at(100))
                .unwrap(),
            2,
        );
        let mut revoke = cases[2];
        revoke.resulting = Some(8);
        assert_applied(
            ledger
                .record(assertion(revoke, uuid(200_201), fp(212)), at(101))
                .unwrap(),
            3,
        );
        // A exact sau B: AlreadyApplied, không áp dụng lại.
        assert_eq!(
            ledger
                .record(assertion(cases[1], uuid(200_200), fp(211)), at(102))
                .unwrap(),
            AccountOperationLedgerOutcome::AlreadyApplied
        );
        // A đổi kind/cặp/họ: xung đột kể cả fingerprint giữ nguyên.
        let mut promote = cases[3];
        promote.resulting = Some(9);
        assert_eq!(
            ledger.record(assertion(promote, uuid(200_200), fp(211)), at(102)),
            Err(AccountOperationLedgerError::OperationConflict)
        );
        assert_eq!(
            ledger.record(assertion(cases[4], uuid(200_200), fp(211)), at(102)),
            Err(AccountOperationLedgerError::OperationConflict)
        );
        assert_eq!(ledger.entry_count(), 3);
        assert_eq!(ledger.generation(), 4);

        // Genesis cấy sang sổ tài khoản khác: lookup/record/rehydrate
        // đều từ chối, không Unseen.
        let (mut other_ledger, _) = AccountOperationLedger::create_genesis(
            other_account(),
            AccountOperationLedgerPolicy {
                max_tracked_entries: 10,
            },
            uuid(2),
            fp(2),
            at(100),
        )
        .unwrap();
        for target in [
            OperationTarget::Account(other_account()),
            OperationTarget::Account(account()),
        ] {
            assert_eq!(
                other_ledger.lookup(
                    uuid(1),
                    OperationFamily::AccountCreation,
                    OperationKind::AccountCreation(AccountCreationOperationKind::Create),
                    target,
                    fp(1),
                    None,
                ),
                OperationLookupOutcome::Conflict
            );
        }
        assert_eq!(
            other_ledger.record(
                VerifiedOperationRecordAssertion::from_server_verification(
                    other_account(),
                    uuid(1),
                    OperationFamily::AccountCreation,
                    OperationKind::AccountCreation(AccountCreationOperationKind::Create),
                    OperationTarget::Account(other_account()),
                    None,
                    fp(1),
                    OperationRecordedOutcome::AccountCreation(
                        AccountCreationRecordedOutcome::Created,
                    ),
                    None,
                ),
                at(100),
            ),
            Err(AccountOperationLedgerError::InvalidMatrix)
        );
        let mut transplanted = fixture(10).to_record();
        transplanted.account_id = other_account();
        let transplant_binding = ExpectedAccountOperationLedgerBinding {
            account_id: other_account(),
            policy: transplanted.policy,
            generation: transplanted.generation,
        };
        assert!(AccountOperationLedger::rehydrate(transplanted, transplant_binding).is_err());

        // Oracle: unseen-hỏng, seen-xung-đột, nil, fingerprint 0 và
        // AccountCreation unseen đều đúng một `Conflict`.
        let mut invalid = cases[1];
        invalid.sensitive = Some(SensitiveAction::DisableBackup);
        for outcome in [
            ledger.lookup(
                uuid(200_299),
                invalid.family,
                invalid.kind,
                invalid.target,
                fp(213),
                invalid.sensitive,
            ),
            ledger.lookup(
                uuid(200_200),
                cases[1].family,
                cases[1].kind,
                cases[1].target,
                fp(214),
                cases[1].sensitive,
            ),
            ledger.lookup(
                Uuid::nil(),
                cases[1].family,
                cases[1].kind,
                cases[1].target,
                fp(211),
                cases[1].sensitive,
            ),
            ledger.lookup(
                uuid(200_298),
                cases[1].family,
                cases[1].kind,
                cases[1].target,
                OperationIntentFingerprint::from_bytes([0; 32]),
                cases[1].sensitive,
            ),
            ledger.lookup(
                uuid(200_297),
                OperationFamily::AccountCreation,
                OperationKind::AccountCreation(AccountCreationOperationKind::Create),
                OperationTarget::Account(account()),
                fp(215),
                None,
            ),
        ] {
            assert_eq!(outcome, OperationLookupOutcome::Conflict);
        }
    }

    /// PoC Security (xanh): bảy ngoại lệ + cặp DeleteAccount không
    /// tiêu hao lại và không đứng một mình được; hai `NoChange` có
    /// ghi vẫn tiêu hao UUID; UUID append nhật ký trùng UUID nguồn
    /// xung đột; đầy sổ không evict và thứ tự lỗi giữ nguyên; Debug
    /// mọi kiểu công khai che.
    #[test]
    fn security_poc_exceptions_nochange_full_ledger_and_debug() {
        let cases = valid_cases();
        for index in [4_usize, 2, 9, 14, 22, 32, 16] {
            let case = cases[index];
            let mut ledger = fixture(10);
            let operation_uuid = uuid(200_300 + index as u128);
            assert_applied(
                ledger
                    .record(assertion(case, operation_uuid, fp(221)), at(100))
                    .unwrap(),
                2,
            );
            assert_eq!(
                ledger
                    .record(assertion(case, operation_uuid, fp(221)), at(100))
                    .unwrap(),
                AccountOperationLedgerOutcome::AlreadyApplied
            );
            // Hành động cặp đứng một mình trên kind nhạy cảm: Conflict.
            assert_eq!(
                ledger.lookup(
                    operation_uuid,
                    OperationFamily::Sensitive,
                    cases[57].kind,
                    cases[57].target,
                    fp(221),
                    case.sensitive,
                ),
                OperationLookupOutcome::Conflict,
                "paired action standalone, case {index}"
            );
            // Cùng UUID trình thành nhạy cảm đứng một mình hợp lệ:
            // xung đột, không mục thứ hai.
            assert_eq!(
                ledger.record(assertion(cases[57], operation_uuid, fp(221)), at(100)),
                Err(AccountOperationLedgerError::OperationConflict),
                "standalone reuse, case {index}"
            );
            assert_eq!(ledger.entry_count(), 2, "case {index}");
        }

        // NoChange có ghi (Health/Configure) tiêu hao UUID chéo kind.
        let mut ledger = fixture(10);
        assert_applied(
            ledger
                .record(assertion(cases[13], uuid(200_400), fp(222)), at(100))
                .unwrap(),
            2,
        );
        let mut disconnect = cases[14];
        disconnect.resulting = Some(8);
        assert_eq!(
            ledger.record(assertion(disconnect, uuid(200_400), fp(222)), at(100)),
            Err(AccountOperationLedgerError::OperationConflict)
        );
        let mut ledger = fixture(10);
        assert_applied(
            ledger
                .record(assertion(cases[21], uuid(200_401), fp(223)), at(100))
                .unwrap(),
            2,
        );
        let mut disable = cases[22];
        disable.resulting = Some(8);
        assert_eq!(
            ledger.record(assertion(disable, uuid(200_401), fp(223)), at(100)),
            Err(AccountOperationLedgerError::OperationConflict)
        );

        // UUID append nhật ký chính là UUID thao tác nguồn đã ghi.
        let mut ledger = fixture(10);
        assert_applied(
            ledger
                .record(assertion(cases[1], uuid(200_402), fp(224)), at(100))
                .unwrap(),
            2,
        );
        assert_eq!(
            ledger.lookup(
                uuid(200_402),
                cases[46].family,
                cases[46].kind,
                cases[46].target,
                fp(224),
                cases[46].sensitive,
            ),
            OperationLookupOutcome::Conflict
        );

        // Đầy sổ: không evict, lỗi cấu trúc/đồng hồ/ma trận vẫn
        // thắng LedgerFull, lookup exact/unseen/conflict vẫn đúng.
        let mut ledger = fixture(1);
        let mut invalid = cases[1];
        invalid.sensitive = Some(SensitiveAction::DisableBackup);
        assert_eq!(
            ledger.record(assertion(invalid, uuid(200_500), fp(225)), at(100)),
            Err(AccountOperationLedgerError::InvalidMatrix)
        );
        assert_eq!(
            ledger.record(assertion(cases[1], uuid(200_500), fp(225)), at(99)),
            Err(AccountOperationLedgerError::ClockRollback)
        );
        assert_eq!(
            ledger.record(assertion(cases[1], uuid(200_500), fp(225)), at(100)),
            Err(AccountOperationLedgerError::LedgerFull)
        );
        assert!(matches!(
            ledger.lookup(
                uuid(1),
                OperationFamily::AccountCreation,
                OperationKind::AccountCreation(AccountCreationOperationKind::Create),
                OperationTarget::Account(account()),
                fp(1),
                None,
            ),
            OperationLookupOutcome::ExactRetry(_)
        ));
        assert_eq!(ledger.entry_count(), 1);
        assert_eq!(ledger.generation(), 2);

        // Debug che mọi kiểu công khai còn lại.
        let ledger = ledger_with_two_entries();
        let summary = match ledger.lookup(
            uuid(80_000),
            cases[1].family,
            cases[1].kind,
            cases[1].target,
            fp(96),
            cases[1].sensitive,
        ) {
            OperationLookupOutcome::ExactRetry(summary) => summary,
            _ => unreachable!(),
        };
        let record = ledger.to_record();
        for debug in [
            format!("{summary:?}"),
            format!("{:?}", binding(&ledger)),
            format!("{:?}", record.entries[0]),
            format!("{:?}", ledger.policy()),
            format!("{:?}", cases[1].family),
            format!("{:?}", cases[1].outcome),
        ] {
            assert!(debug.ends_with("(..)"), "{debug}");
            assert!(!debug.contains(&uuid(80_000).to_string()), "{debug}");
            assert!(!debug.contains(&uuid(1_000).to_string()), "{debug}");
        }
        // Generation bản ghi cực trị chế với binding exact: từ chối.
        let mut record = ledger.to_record();
        record.generation = u64::MAX;
        let expected = ExpectedAccountOperationLedgerBinding {
            account_id: account(),
            policy: record.policy,
            generation: u64::MAX,
        };
        assert!(AccountOperationLedger::rehydrate(record, expected).is_err());
    }

    /// PoC Security recheck F1 (xanh): khóa instance phải khớp
    /// aggregate nguồn thật. `SpaceMembership` là aggregate của
    /// một space (thành viên hiện tại luân chuyển trong cùng
    /// aggregate, `generation` tăng xuyên các thành viên), nên
    /// cùng space đổi member vẫn là cùng instance: trùng/lùi
    /// `resulting_generation` với UUID mới phải bị từ chối ở cả
    /// `record` lẫn `rehydrate`. Tương tự `AccountClosure` là
    /// aggregate duy nhất của tài khoản (`closure_id` cố định khi
    /// xác nhận, đóng terminal một lần), nên đổi `closure_id`
    /// không tạo instance mới để trùng/lùi generation.
    #[test]
    fn security_poc_recheck_membership_and_closure_instance_keys() {
        let cases = valid_cases();
        let space = SpaceId::from_uuid(uuid(2_000)).unwrap();
        let third_member = AccountId::from_uuid(uuid(1_002)).unwrap();

        // Chủ thu hồi thành viên A ở generation 7, rồi trình thu
        // hồi thành viên B cùng space (UUID mới) trùng/lùi
        // generation: cùng SpaceMembership nên phải xung đột.
        let mut ledger = fixture(10);
        assert_applied(
            ledger
                .record(assertion(cases[9], uuid(220_000), fp(401)), at(100))
                .unwrap(),
            2,
        );
        for (index, generation) in [(0_u128, 7_u64), (1, 3)] {
            let mut revoke_other_member = cases[9];
            revoke_other_member.target = OperationTarget::Membership {
                space_id: space,
                member: third_member,
            };
            revoke_other_member.sensitive = Some(SensitiveAction::RevokeMember {
                space,
                member: third_member,
            });
            revoke_other_member.resulting = Some(generation);
            assert_eq!(
                ledger.record(
                    assertion(revoke_other_member, uuid(220_001 + index), fp(402)),
                    at(100),
                ),
                Err(AccountOperationLedgerError::OperationConflict),
                "same space, different member, generation {generation}"
            );
        }
        // Join của chính chủ sổ cùng space trùng generation cũng
        // cùng aggregate SpaceMembership đó.
        assert_eq!(
            ledger.record(assertion(cases[8], uuid(220_003), fp(403)), at(100)),
            Err(AccountOperationLedgerError::OperationConflict),
            "same space join after revoke at same generation"
        );
        assert_eq!(ledger.entry_count(), 2);
        // Đối chứng: tăng nghiêm ngặt qua đổi member vẫn hợp lệ.
        let mut revoke_next = cases[9];
        revoke_next.target = OperationTarget::Membership {
            space_id: space,
            member: third_member,
        };
        revoke_next.sensitive = Some(SensitiveAction::RevokeMember {
            space,
            member: third_member,
        });
        revoke_next.resulting = Some(8);
        assert_applied(
            ledger
                .record(assertion(revoke_next, uuid(220_001), fp(402)), at(100))
                .unwrap(),
            3,
        );
        // Dựng lại bản ghi chế mục đổi member trùng/lùi generation.
        for crafted_generation in [7_u64, 3] {
            let expected = binding(&ledger);
            let mut record = ledger.to_record();
            record.entries[2].resulting_generation = Some(crafted_generation);
            assert!(
                AccountOperationLedger::rehydrate(record, expected).is_err(),
                "rehydrate same space different member generation {crafted_generation}"
            );
        }
    }

    /// PoC Security recheck F1 (xanh, phần đóng tài khoản của
    /// [`security_poc_recheck_membership_and_closure_instance_keys`]
    /// tách riêng để hai lỗ không che nhau): đổi `closure_id`
    /// không phải instance mới.
    #[test]
    fn security_poc_recheck_closure_instance_key() {
        let cases = valid_cases();
        let mut ledger = fixture(10);
        assert_applied(
            ledger
                .record(assertion(cases[16], uuid(220_010), fp(404)), at(100))
                .unwrap(),
            2,
        );
        for (index, generation) in [(0_u128, 7_u64), (1, 3)] {
            let mut observe_other_closure = cases[17];
            observe_other_closure.target = OperationTarget::AccountClosure {
                closure_id: AccountClosureId::from_uuid(uuid(3_500)).unwrap(),
            };
            observe_other_closure.resulting = Some(generation);
            assert_eq!(
                ledger.record(
                    assertion(observe_other_closure, uuid(220_011 + index), fp(405)),
                    at(100),
                ),
                Err(AccountOperationLedgerError::OperationConflict),
                "different closure_id, generation {generation}"
            );
        }
        assert_eq!(ledger.entry_count(), 2);
        // Dựng lại: mục quan sát cùng closure_id generation 8 chế
        // thành closure_id khác trùng generation 7 phải bị từ chối.
        let mut observe = cases[17];
        observe.resulting = Some(8);
        assert_applied(
            ledger
                .record(assertion(observe, uuid(220_013), fp(406)), at(100))
                .unwrap(),
            3,
        );
        let expected = binding(&ledger);
        let mut record = ledger.to_record();
        record.entries[2].target = OperationTarget::AccountClosure {
            closure_id: AccountClosureId::from_uuid(uuid(3_500)).unwrap(),
        };
        record.entries[2].resulting_generation = Some(7);
        assert!(
            AccountOperationLedger::rehydrate(record, expected).is_err(),
            "rehydrate different closure_id duplicate generation"
        );
    }

    /// PoC Security recheck F1 (xanh): biến thể lách còn lại —
    /// xen kẽ instance khác giữa hai mục trùng generation, đổi
    /// kind cùng instance, generation cực trị, ghi lại exact sau
    /// mục generation cao hơn/khi sổ đầy, chéo họ cùng generation
    /// và khoảng nhảy generation.
    #[test]
    fn security_poc_recheck_generation_bypass_variants() {
        let cases = valid_cases();

        // Xen kẽ kết nối B giữa hai mục kết nối A trùng generation
        // không reset được mốc của A, ở cả record lẫn rehydrate.
        let mut ledger = fixture(10);
        assert_applied(
            ledger
                .record(assertion(cases[11], uuid(220_100), fp(411)), at(100))
                .unwrap(),
            2,
        );
        let mut other_connection = cases[11];
        other_connection.target =
            OperationTarget::CloudConnection(CloudConnectionId::from_uuid(uuid(3_600)).unwrap());
        assert_applied(
            ledger
                .record(assertion(other_connection, uuid(220_101), fp(412)), at(100))
                .unwrap(),
            3,
        );
        // Đổi kind (Create -> Health) cùng kết nối, trùng generation.
        assert_eq!(
            ledger.record(assertion(cases[12], uuid(220_102), fp(413)), at(100)),
            Err(AccountOperationLedgerError::OperationConflict)
        );
        // Khoảng nhảy generation cùng instance hợp lệ.
        let mut jumped = cases[12];
        jumped.resulting = Some(100);
        assert_applied(
            ledger
                .record(assertion(jumped, uuid(220_102), fp(413)), at(100))
                .unwrap(),
            4,
        );
        // Ghi lại exact mục generation 7 sau mục generation 100
        // cùng instance: AlreadyApplied, không bị bước generation
        // chặn, không mutate.
        assert_eq!(
            ledger
                .record(assertion(cases[11], uuid(220_100), fp(411)), at(100))
                .unwrap(),
            AccountOperationLedgerOutcome::AlreadyApplied
        );
        assert_eq!(ledger.entry_count(), 4);
        for crafted_generation in [7_u64, 6] {
            let expected = binding(&ledger);
            let mut record = ledger.to_record();
            record.entries[3].resulting_generation = Some(crafted_generation);
            assert!(
                AccountOperationLedger::rehydrate(record, expected).is_err(),
                "rehydrate interleaved duplicate/regression {crafted_generation}"
            );
        }

        // Generation cực trị: trùng tại u64::MAX bị từ chối, exact
        // vẫn AlreadyApplied không tràn.
        let mut ledger = fixture(10);
        let mut at_max = cases[1];
        at_max.resulting = Some(u64::MAX);
        assert_applied(
            ledger
                .record(assertion(at_max, uuid(220_110), fp(414)), at(100))
                .unwrap(),
            2,
        );
        assert_eq!(
            ledger.record(assertion(cases[3], uuid(220_111), fp(415)), at(100)),
            Err(AccountOperationLedgerError::OperationConflict),
            "regression below u64::MAX"
        );
        let mut duplicate_max = cases[3];
        duplicate_max.resulting = Some(u64::MAX);
        assert_eq!(
            ledger.record(assertion(duplicate_max, uuid(220_111), fp(415)), at(100)),
            Err(AccountOperationLedgerError::OperationConflict),
            "duplicate u64::MAX"
        );
        assert_eq!(
            ledger
                .record(assertion(at_max, uuid(220_110), fp(414)), at(100))
                .unwrap(),
            AccountOperationLedgerOutcome::AlreadyApplied
        );

        // Chéo họ (aggregate khác nhau) cùng generation hợp lệ.
        let mut ledger = fixture(10);
        for (index, case_index) in [1_usize, 46, 47].into_iter().enumerate() {
            assert_applied(
                ledger
                    .record(
                        assertion(
                            cases[case_index],
                            uuid(220_120 + index as u128),
                            fp(416 + u32::try_from(index).unwrap()),
                        ),
                        at(100),
                    )
                    .unwrap(),
                u64::try_from(index).unwrap() + 2,
            );
        }

        // Sổ đầy: exact vẫn AlreadyApplied; UUID mới trùng
        // generation là xung đột (trước trần), tăng generation là
        // LedgerFull; không mutate ở cả ba.
        let mut ledger = fixture(2);
        assert_applied(
            ledger
                .record(assertion(cases[1], uuid(220_130), fp(420)), at(100))
                .unwrap(),
            2,
        );
        assert_eq!(
            ledger
                .record(assertion(cases[1], uuid(220_130), fp(420)), at(100))
                .unwrap(),
            AccountOperationLedgerOutcome::AlreadyApplied
        );
        assert_eq!(
            ledger.record(assertion(cases[2], uuid(220_131), fp(421)), at(100)),
            Err(AccountOperationLedgerError::OperationConflict)
        );
        let mut increasing = cases[2];
        increasing.resulting = Some(8);
        assert_eq!(
            ledger.record(assertion(increasing, uuid(220_131), fp(421)), at(100)),
            Err(AccountOperationLedgerError::LedgerFull)
        );
        assert_eq!(ledger.entry_count(), 2);
        assert_eq!(ledger.generation(), 3);
    }
    /// PoC Security Bug Hunter: `record_limit` tính
    /// `cap * 5 / 100` trực tiếp — cap cực trị tràn `u64` (panic
    /// debug/wrap release) nếu hằng trần CTO đổi hoặc đường gọi
    /// tương lai quên validate trước. Công thức phải an toàn với
    /// mọi cap, không dựa vào thứ tự validate ở caller.
    #[test]
    fn security_poc_record_limit_extreme_cap_no_overflow() {
        let ordinary = OperationKind::SpaceCreation(SpaceCreationOperationKind::Create);
        for cap in [0_u64, 19, 20, 99, 100, 101, 200_000, u64::MAX - 1, u64::MAX] {
            let expected = cap - u64::try_from(u128::from(cap) * 5 / 100).unwrap();
            assert_eq!(
                record_limit(
                    AccountOperationLedgerPolicy {
                        max_tracked_entries: cap,
                    },
                    ordinary,
                ),
                expected,
                "cap={cap}"
            );
        }
    }

    #[test]
    fn emergency_lane_cap100_ordinary95_emergency100_retry_conflict_and_small_cap() {
        let cases = valid_cases();
        let find = |kind: OperationKind| *cases.iter().find(|case| case.kind == kind).unwrap();
        let ordinary = find(OperationKind::SpaceCreation(
            SpaceCreationOperationKind::Create,
        ));
        let emergency_kinds = [
            OperationKind::Device(DeviceOperationKind::Revoke),
            OperationKind::Membership(MembershipOperationKind::Revoke),
            OperationKind::EmailChange(EmailChangeOperationKind::CancelPending),
            OperationKind::AccountClosure(AccountClosureOperationKind::ConfirmClosure),
            OperationKind::Sensitive(SensitiveOperationKind::DeleteSpace),
        ];
        let fill_to = |ledger: &mut AccountOperationLedger, target: u64, base: u128| {
            while ledger.entry_count() < target {
                let n = ledger.entry_count();
                ledger
                    .record(
                        assertion(ordinary, uuid(base + u128::from(n)), fp(10_000 + n as u32)),
                        at(100),
                    )
                    .unwrap();
            }
        };
        // Cap 100: thường dừng 95, khẩn cấp ghi tới 100, mục 101
        // LedgerFull không mutate; retry/xung đột khi đầy xét trước.
        let mut ledger = fixture(100);
        fill_to(&mut ledger, 95, 500_000);
        assert_eq!(
            ledger.record(assertion(ordinary, uuid(600_000), fp(20_000)), at(100)),
            Err(AccountOperationLedgerError::LedgerFull)
        );
        assert_eq!(ledger.entry_count(), 95);
        let mut last_emergency = None;
        for (index, kind) in emergency_kinds.into_iter().enumerate() {
            let case = find(kind);
            let operation_uuid = uuid(601_000 + index as u128);
            let fingerprint = fp(21_000 + index as u32);
            ledger
                .record(assertion(case, operation_uuid, fingerprint), at(100))
                .unwrap();
            last_emergency = Some((case, operation_uuid, fingerprint));
        }
        assert_eq!(ledger.entry_count(), 100);
        let generation = ledger.generation();
        let delete_item = find(OperationKind::Sensitive(SensitiveOperationKind::DeleteItem));
        assert_eq!(
            ledger.record(assertion(delete_item, uuid(602_000), fp(22_000)), at(100)),
            Err(AccountOperationLedgerError::LedgerFull)
        );
        assert_eq!(ledger.entry_count(), 100);
        assert_eq!(ledger.generation(), generation);
        let (case, operation_uuid, fingerprint) = last_emergency.unwrap();
        assert_eq!(
            ledger.record(assertion(case, operation_uuid, fingerprint), at(100)),
            Ok(AccountOperationLedgerOutcome::AlreadyApplied)
        );
        assert_eq!(
            ledger.record(assertion(case, operation_uuid, fp(99_999)), at(100)),
            Err(AccountOperationLedgerError::OperationConflict)
        );
        // Kind thường gần khẩn cấp đều bị chặn ở 95 trong khi khẩn
        // cấp vẫn ghi được (phân loại đúng sáu kind).
        for kind in [
            OperationKind::Device(DeviceOperationKind::Enroll),
            OperationKind::Device(DeviceOperationKind::Promote),
            OperationKind::EmailChange(EmailChangeOperationKind::ApplyWithOldEmailAccess),
            OperationKind::EmailChange(EmailChangeOperationKind::InitiateWithoutOldEmailAccess),
            OperationKind::EmailChange(EmailChangeOperationKind::CompletePending),
            OperationKind::Membership(MembershipOperationKind::Join),
            OperationKind::Membership(MembershipOperationKind::Leave),
            OperationKind::AccountClosure(AccountClosureOperationKind::ObserveOutcome),
            OperationKind::Sensitive(SensitiveOperationKind::ChangeSpaceConfiguration),
            OperationKind::Sensitive(SensitiveOperationKind::TransferOwnership),
        ] {
            let mut ledger = fixture(100);
            fill_to(&mut ledger, 95, 510_000);
            assert_eq!(
                ledger.record(assertion(find(kind), uuid(603_000), fp(23_000)), at(100)),
                Err(AccountOperationLedgerError::LedgerFull),
                "{kind:?} phải là thường"
            );
            ledger
                .record(
                    assertion(find(emergency_kinds[0]), uuid(603_001), fp(23_001)),
                    at(100),
                )
                .unwrap();
            assert_eq!(ledger.entry_count(), 96);
        }
        // DeleteItem cũng khẩn cấp ở 95.
        let mut ledger = fixture(100);
        fill_to(&mut ledger, 95, 520_000);
        ledger
            .record(assertion(delete_item, uuid(604_000), fp(24_000)), at(100))
            .unwrap();
        // Cap 19: reserve 0, thường/khẩn cấp cùng dừng ở 19.
        let mut ledger = fixture(19);
        fill_to(&mut ledger, 19, 530_000);
        assert_eq!(
            ledger.record(assertion(ordinary, uuid(605_000), fp(25_000)), at(100)),
            Err(AccountOperationLedgerError::LedgerFull)
        );
        assert_eq!(
            ledger.record(
                assertion(find(emergency_kinds[0]), uuid(605_001), fp(25_001)),
                at(100)
            ),
            Err(AccountOperationLedgerError::LedgerFull)
        );
        // Cap 20: reserve 1, thường dừng 19, khẩn cấp tới 20.
        let mut ledger = fixture(20);
        fill_to(&mut ledger, 19, 540_000);
        assert_eq!(
            ledger.record(assertion(ordinary, uuid(606_000), fp(26_000)), at(100)),
            Err(AccountOperationLedgerError::LedgerFull)
        );
        ledger
            .record(
                assertion(find(emergency_kinds[0]), uuid(606_001), fp(26_001)),
                at(100),
            )
            .unwrap();
        assert_eq!(ledger.entry_count(), 20);
    }

    /// QA độc lập: ma trận cap quanh ngưỡng reserve qua `record`
    /// thật (không chỉ `record_limit`): thường dừng đúng
    /// `cap - floor(5% cap)`, khẩn cấp lấp đúng phần reserve tới
    /// `cap`, đầy hẳn thì cả hai làn `LedgerFull` không mutate,
    /// exact-retry/xung đột vẫn xét trước trần.
    #[test]
    fn qa_emergency_lane_cap_matrix_19_20_21_99_100_101_entry_point() {
        let cases = valid_cases();
        let find = |kind: OperationKind| *cases.iter().find(|case| case.kind == kind).unwrap();
        let ordinary = find(OperationKind::SpaceCreation(
            SpaceCreationOperationKind::Create,
        ));
        let emergency = find(OperationKind::Sensitive(SensitiveOperationKind::DeleteItem));
        let entries = |ledger: &AccountOperationLedger| {
            ledger
                .to_record()
                .entries
                .into_iter()
                .map(|e| {
                    (
                        e.sequence,
                        e.operation_uuid,
                        e.family,
                        e.kind,
                        e.target,
                        e.sensitive_action,
                        e.fingerprint,
                        e.outcome,
                        e.resulting_generation,
                        e.recorded_at,
                    )
                })
                .collect::<Vec<_>>()
        };
        for (cap, ordinary_limit) in [
            (19_u64, 19_u64),
            (20, 19),
            (21, 20),
            (99, 95),
            (100, 95),
            (101, 96),
        ] {
            let base = 900_000_u128 + u128::from(cap) * 10_000;
            let mut ledger = fixture(cap);
            while ledger.entry_count() < ordinary_limit {
                let n = ledger.entry_count();
                ledger
                    .record(
                        assertion(ordinary, uuid(base + u128::from(n)), fp(30_000 + n as u32)),
                        at(100),
                    )
                    .unwrap();
            }
            let snapshot = entries(&ledger);
            ledger =
                AccountOperationLedger::rehydrate(ledger.to_record(), binding(&ledger)).unwrap();
            let generation = ledger.generation();
            assert_eq!(
                ledger.record(assertion(ordinary, uuid(base + 500), fp(31_000)), at(100)),
                Err(AccountOperationLedgerError::LedgerFull),
                "cap={cap} thường phải dừng ở {ordinary_limit}"
            );
            assert_eq!(ledger.entry_count(), ordinary_limit, "cap={cap}");
            assert_eq!(ledger.generation(), generation, "cap={cap}");
            assert_eq!(entries(&ledger), snapshot);
            // Khẩn cấp lấp đúng reserve (0 ở cap 19) tới cap.
            let mut last = None;
            while ledger.entry_count() < cap {
                let n = ledger.entry_count();
                let operation_uuid = uuid(base + 600 + u128::from(n));
                let fingerprint = fp(32_000 + n as u32);
                ledger
                    .record(assertion(emergency, operation_uuid, fingerprint), at(100))
                    .unwrap();
                last = Some((operation_uuid, fingerprint));
            }
            assert_eq!(ledger.entry_count(), cap, "cap={cap}");
            let snapshot = entries(&ledger);
            ledger =
                AccountOperationLedger::rehydrate(ledger.to_record(), binding(&ledger)).unwrap();
            let generation = ledger.generation();
            for (index, case) in [ordinary, emergency].into_iter().enumerate() {
                assert_eq!(
                    ledger.record(
                        assertion(case, uuid(base + 900 + index as u128), fp(33_000)),
                        at(100)
                    ),
                    Err(AccountOperationLedgerError::LedgerFull),
                    "cap={cap} đầy hẳn"
                );
            }
            assert_eq!(ledger.entry_count(), cap, "cap={cap}");
            assert_eq!(ledger.generation(), generation, "cap={cap}");
            if let Some((operation_uuid, fingerprint)) = last {
                assert_eq!(
                    ledger.record(assertion(emergency, operation_uuid, fingerprint), at(100)),
                    Ok(AccountOperationLedgerOutcome::AlreadyApplied),
                    "cap={cap} retry khi đầy"
                );
                assert_eq!(
                    ledger.record(assertion(emergency, operation_uuid, fp(34_000)), at(100)),
                    Err(AccountOperationLedgerError::OperationConflict),
                    "cap={cap} xung đột khi đầy"
                );
            }
            assert_eq!(entries(&ledger), snapshot);
        }
    }

    #[test]
    fn qa_cap_exact_fill_full_precedence_and_failed_uuid_reusable_after_migration() {
        let cases = valid_cases();
        // Trần 2: genesis + đúng 1 mục = đầy exact.
        let mut ledger = fixture(2);
        assert_applied(
            ledger
                .record(assertion(cases[1], uuid(300_000), fp(501)), at(100))
                .unwrap(),
            2,
        );
        assert_eq!(ledger.entry_count(), 2);
        assert_eq!(ledger.generation(), 3);
        // Mọi ghi mới hợp lệ đều LedgerFull, không mutate, UUID
        // thất bại không bị tiêu hao (lookup vẫn Unseen).
        let mut next = cases[3];
        next.resulting = Some(8);
        assert_eq!(
            ledger.record(assertion(next, uuid(300_001), fp(502)), at(100)),
            Err(AccountOperationLedgerError::LedgerFull)
        );
        assert_eq!(
            ledger.lookup(
                uuid(300_001),
                next.family,
                next.kind,
                next.target,
                fp(502),
                next.sensitive
            ),
            OperationLookupOutcome::Unseen
        );
        // Thứ tự lỗi khi đầy: cấu trúc > đồng hồ > ma trận >
        // xung đột/trùng exact > generation nguồn > trần.
        assert_eq!(
            ledger.record(assertion(next, Uuid::nil(), fp(502)), at(99)),
            Err(AccountOperationLedgerError::InvalidOperationId)
        );
        assert_eq!(
            ledger.record(
                assertion(
                    next,
                    uuid(300_001),
                    OperationIntentFingerprint::from_bytes([0; 32])
                ),
                at(99)
            ),
            Err(AccountOperationLedgerError::InvalidFingerprint)
        );
        assert_eq!(
            ledger.record(assertion(next, uuid(300_001), fp(502)), at(99)),
            Err(AccountOperationLedgerError::ClockRollback)
        );
        let mut invalid = next;
        invalid.sensitive = Some(SensitiveAction::DisableBackup);
        assert_eq!(
            ledger.record(assertion(invalid, uuid(300_001), fp(502)), at(100)),
            Err(AccountOperationLedgerError::InvalidMatrix)
        );
        // AccountCreation UUID mới khi đầy: InvalidMatrix, không LedgerFull.
        let genesis_case = make_case(
            OperationKind::AccountCreation(AccountCreationOperationKind::Create),
            OperationTarget::Account(account()),
            None,
            OperationRecordedOutcome::AccountCreation(AccountCreationRecordedOutcome::Created),
            None,
        );
        assert_eq!(
            ledger.record(assertion(genesis_case, uuid(300_002), fp(503)), at(100)),
            Err(AccountOperationLedgerError::InvalidMatrix)
        );
        // Exact cả hai mục khi đầy vẫn AlreadyApplied.
        assert_eq!(
            ledger
                .record(assertion(genesis_case, uuid(1), fp(1)), at(101))
                .unwrap(),
            AccountOperationLedgerOutcome::AlreadyApplied
        );
        assert_eq!(
            ledger
                .record(assertion(cases[1], uuid(300_000), fp(501)), at(101))
                .unwrap(),
            AccountOperationLedgerOutcome::AlreadyApplied
        );
        assert_eq!(ledger.entry_count(), 2);
        assert_eq!(ledger.generation(), 3);
        // Di trú trần rộng hơn qua rehydrate: UUID từng LedgerFull
        // ghi được ở sequence kế tiếp, không bị coi đã tiêu hao.
        let mut record = ledger.to_record();
        record.policy.max_tracked_entries = 3;
        let expected = ExpectedAccountOperationLedgerBinding {
            account_id: account(),
            policy: record.policy,
            generation: 3,
        };
        let mut migrated = AccountOperationLedger::rehydrate(record, expected).unwrap();
        assert_applied(
            migrated
                .record(assertion(next, uuid(300_001), fp(502)), at(100))
                .unwrap(),
            3,
        );
        assert_eq!(migrated.generation(), 4);
        // Trần đúng trần CTO không tràn ở genesis/ghi thường.
        let mut huge = fixture(200_000);
        assert_applied(
            huge.record(assertion(cases[1], uuid(300_003), fp(504)), at(100))
                .unwrap(),
            2,
        );
        assert_eq!(huge.policy().max_tracked_entries, 200_000);
    }

    #[test]
    fn qa_recorded_at_extremes_equal_and_rollback_precedence() {
        let cases = valid_cases();
        // Genesis ở i64::MIN: bằng mốc được, nhảy tới i64::MAX được,
        // lùi 1 giây từ MAX bị chặn kể cả exact/conflict/ghi mới.
        let (mut ledger, _) = AccountOperationLedger::create_genesis(
            account(),
            AccountOperationLedgerPolicy {
                max_tracked_entries: 10,
            },
            uuid(1),
            fp(1),
            at(i64::MIN),
        )
        .unwrap();
        assert_applied(
            ledger
                .record(assertion(cases[1], uuid(310_000), fp(511)), at(i64::MIN))
                .unwrap(),
            2,
        );
        let mut promote = cases[3];
        promote.resulting = Some(8);
        assert_applied(
            ledger
                .record(assertion(promote, uuid(310_001), fp(512)), at(i64::MAX))
                .unwrap(),
            3,
        );
        assert_eq!(ledger.last_recorded_at(), Some(at(i64::MAX)));
        // Exact ở đúng MAX được; exact cũ ở MAX-1 vẫn ClockRollback
        // (so với mục cuối, không so với recorded_at của chính nó).
        assert_eq!(
            ledger
                .record(assertion(promote, uuid(310_001), fp(512)), at(i64::MAX))
                .unwrap(),
            AccountOperationLedgerOutcome::AlreadyApplied
        );
        assert_eq!(
            ledger.record(
                assertion(cases[1], uuid(310_000), fp(511)),
                at(i64::MAX - 1)
            ),
            Err(AccountOperationLedgerError::ClockRollback)
        );
        assert_eq!(
            ledger.record(
                assertion(cases[1], uuid(310_000), fp(999)),
                at(i64::MAX - 1)
            ),
            Err(AccountOperationLedgerError::ClockRollback),
            "clock wins over conflict"
        );
        // Cấu trúc thắng đồng hồ; lookup không đồng hồ.
        assert_eq!(
            ledger.record(assertion(cases[1], Uuid::nil(), fp(511)), at(i64::MIN)),
            Err(AccountOperationLedgerError::InvalidOperationId)
        );
        assert!(matches!(
            ledger.lookup(
                uuid(310_000),
                cases[1].family,
                cases[1].kind,
                cases[1].target,
                fp(511),
                cases[1].sensitive
            ),
            OperationLookupOutcome::ExactRetry(summary)
                if summary.recorded_at() == at(i64::MIN)
        ));
        assert_eq!(ledger.entry_count(), 3);
        // Genesis ở i64::MAX (trần 1): exact lookup/record ở MAX
        // được, record exact ở MAX-1 ClockRollback thắng AlreadyApplied.
        let (mut full, _) = AccountOperationLedger::create_genesis(
            account(),
            AccountOperationLedgerPolicy {
                max_tracked_entries: 1,
            },
            uuid(1),
            fp(1),
            at(i64::MAX),
        )
        .unwrap();
        let genesis_case = make_case(
            OperationKind::AccountCreation(AccountCreationOperationKind::Create),
            OperationTarget::Account(account()),
            None,
            OperationRecordedOutcome::AccountCreation(AccountCreationRecordedOutcome::Created),
            None,
        );
        assert_eq!(
            full.record(assertion(genesis_case, uuid(1), fp(1)), at(i64::MAX - 1)),
            Err(AccountOperationLedgerError::ClockRollback)
        );
        assert_eq!(
            full.record(assertion(genesis_case, uuid(1), fp(1)), at(i64::MAX))
                .unwrap(),
            AccountOperationLedgerOutcome::AlreadyApplied
        );
        // Rehydrate chuỗi MIN -> MAX -> MAX hợp lệ; chế mục cuối
        // lùi xuống MIN bị InvalidRecord.
        let expected = binding(&ledger);
        let rebuilt = AccountOperationLedger::rehydrate(ledger.to_record(), expected).unwrap();
        assert_eq!(rebuilt.last_recorded_at(), Some(at(i64::MAX)));
        let mut record = ledger.to_record();
        record.entries[1].recorded_at = at(i64::MAX);
        record.entries[2].recorded_at = at(i64::MAX - 1);
        assert_eq!(
            AccountOperationLedger::rehydrate(record, expected).map(|_| ()),
            Err(AccountOperationLedgerError::InvalidRecord)
        );
    }

    #[test]
    fn qa_matrix_every_valid_case_axis_toggles_rejected() {
        let cases = valid_cases();
        assert_eq!(cases.len(), 61);
        let families = [
            OperationFamily::AccountCreation,
            OperationFamily::SpaceCreation,
            OperationFamily::Device,
            OperationFamily::EmailChange,
            OperationFamily::Membership,
            OperationFamily::CloudConnection,
            OperationFamily::AccountClosure,
            OperationFamily::VaultBackup,
            OperationFamily::VaultTransfer,
            OperationFamily::AccountAudit,
            OperationFamily::Quota,
            OperationFamily::Sensitive,
        ];
        for (index, case) in cases.iter().enumerate() {
            // Họ lệch kind (mọi họ khác) -> lookup Conflict + record InvalidMatrix.
            for family in families {
                if family == case.family {
                    continue;
                }
                let mut ledger = fixture(10);
                let operation_uuid = uuid(320_000 + index as u128);
                assert_eq!(
                    ledger.lookup(
                        operation_uuid,
                        family,
                        case.kind,
                        case.target,
                        fp(521),
                        case.sensitive
                    ),
                    OperationLookupOutcome::Conflict,
                    "case {index} wrong family"
                );
                let mut wrong = *case;
                wrong.family = family;
                assert_eq!(
                    ledger.record(assertion(wrong, operation_uuid, fp(521)), at(100)),
                    Err(AccountOperationLedgerError::InvalidMatrix),
                    "case {index} wrong family"
                );
                assert_eq!(ledger.entry_count(), 1);
            }
            // Cặp nhạy cảm: thiếu cặp bắt buộc / thừa cặp đều hỏng.
            let mut toggled = *case;
            toggled.sensitive = match case.sensitive {
                Some(_) => None,
                None => Some(SensitiveAction::DisableBackup),
            };
            // Ngoại lệ duy nhất: DisableBackup chính là cặp đúng của
            // VaultBackup Disable (đã Some nên toggle thành None ở trên).
            let mut ledger = fixture(10);
            assert_eq!(
                ledger.lookup(
                    uuid(321_000 + index as u128),
                    toggled.family,
                    toggled.kind,
                    toggled.target,
                    fp(522),
                    toggled.sensitive
                ),
                OperationLookupOutcome::Conflict,
                "case {index} sensitive toggle lookup"
            );
            assert_eq!(
                ledger.record(
                    assertion(toggled, uuid(321_000 + index as u128), fp(522)),
                    at(100)
                ),
                Err(AccountOperationLedgerError::InvalidMatrix),
                "case {index} sensitive toggle record"
            );
            // resulting_generation: thiếu/0/thừa đều hỏng.
            for resulting in [None, Some(0), Some(7)] {
                if resulting == case.resulting {
                    continue;
                }
                // Some(7) là giá trị đúng của họ có generation; chỉ
                // xét khi nó khác giá trị đúng (họ không generation).
                let mut wrong = *case;
                wrong.resulting = resulting;
                let mut ledger = fixture(10);
                assert_eq!(
                    ledger.record(
                        assertion(wrong, uuid(322_000 + index as u128), fp(523)),
                        at(100)
                    ),
                    Err(AccountOperationLedgerError::InvalidMatrix),
                    "case {index} resulting {resulting:?}"
                );
                assert_eq!(ledger.entry_count(), 1);
            }
            // Kết cục họ khác luôn hỏng.
            let mut wrong = *case;
            wrong.outcome = if case.family == OperationFamily::Quota {
                OperationRecordedOutcome::AccountAudit(AccountAuditRecordedOutcome::Applied)
            } else {
                OperationRecordedOutcome::Quota(QuotaRecordedOutcome::Applied)
            };
            let mut ledger = fixture(10);
            assert_eq!(
                ledger.record(
                    assertion(wrong, uuid(323_000 + index as u128), fp(524)),
                    at(100)
                ),
                Err(AccountOperationLedgerError::InvalidMatrix),
                "case {index} cross-family outcome"
            );
            // Kết cục cùng họ nhưng sai kind (trừ Health/Configure
            // nhận cả Applied lẫn NoChange) luôn hỏng.
            for other in &cases {
                if other.family != case.family || other.outcome == case.outcome {
                    continue;
                }
                if matches!(
                    case.kind,
                    OperationKind::CloudConnection(CloudConnectionOperationKind::Health)
                        | OperationKind::VaultBackup(VaultBackupOperationKind::Configure)
                ) {
                    continue;
                }
                let mut wrong = *case;
                wrong.outcome = other.outcome;
                let mut ledger = fixture(10);
                assert_eq!(
                    ledger.record(
                        assertion(wrong, uuid(324_000 + index as u128), fp(525)),
                        at(100)
                    ),
                    Err(AccountOperationLedgerError::InvalidMatrix),
                    "case {index} same-family wrong outcome"
                );
            }
        }
    }
    #[test]
    fn qa_matrix_target_pair_specific_boundaries() {
        let cases = valid_cases();
        let third = AccountId::from_uuid(uuid(1_002)).unwrap();
        let space = SpaceId::from_uuid(uuid(3_700)).unwrap();
        let device = DeviceId::from_uuid(uuid(3_701)).unwrap();
        let other_device = DeviceId::from_uuid(uuid(3_702)).unwrap();
        let mut invalid: Vec<Case> = Vec::new();
        // Email: change_id None ở ba kind pending, Some ở Apply
        // (Apply đã phủ ở test cũ, giữ ở đây cho đủ ma trận 2x4).
        for index in [4_usize, 5, 6, 7] {
            let mut c = cases[index];
            if let OperationTarget::EmailChange { change_id, .. } = &mut c.target {
                *change_id = if change_id.is_some() {
                    None
                } else {
                    Some(EmailChangeId::from_uuid(uuid(3_703)).unwrap())
                };
            }
            invalid.push(c);
        }
        // Email: cặp nhạy cảm lệch biến thể / lệch một đầu danh tính.
        let mut c = cases[4];
        if let Some(SensitiveAction::ChangeEmail { variant, .. }) = &mut c.sensitive {
            *variant = EmailChangeVariant::WithoutOldEmailAccess;
        }
        invalid.push(c);
        let mut c = cases[5];
        if let Some(SensitiveAction::ChangeEmail { variant, .. }) = &mut c.sensitive {
            *variant = EmailChangeVariant::WithOldEmailAccess;
        }
        invalid.push(c);
        // VaultBackup: đích None/None ở mọi kind.
        for case in &cases[20..=31] {
            let mut c = *case;
            c.target = OperationTarget::VaultBackup {
                device_id: None,
                snapshot_id: None,
            };
            invalid.push(c);
        }
        // VaultTransfer Create/InitiatePromotion: đích Some nhưng
        // thiếu cặp / cặp lệch máy đích / cặp sai action; kind
        // không cặp mang cặp thừa.
        let mut c = cases[32];
        c.sensitive = None;
        invalid.push(c);
        let mut c = cases[32];
        c.sensitive = Some(SensitiveAction::TransferVault {
            destination_device: other_device,
        });
        invalid.push(c);
        let mut c = cases[38]; // InitiatePromotion thiếu cặp
        c.sensitive = None;
        invalid.push(c);
        let mut c = cases[38];
        c.sensitive = Some(SensitiveAction::PromoteVaultTransfer {
            destination_device: other_device,
        });
        invalid.push(c);
        let mut c = cases[38];
        c.sensitive = Some(SensitiveAction::TransferVault {
            destination_device: device,
        });
        invalid.push(c);
        let mut c = cases[38];
        if let OperationTarget::VaultTransfer {
            destination_device_id,
            ..
        } = &mut c.target
        {
            *destination_device_id = None;
        }
        invalid.push(c);
        for case in cases[33..=45].iter().filter(|case| {
            case.kind != OperationKind::VaultTransfer(VaultTransferOperationKind::InitiatePromotion)
        }) {
            let mut c = *case;
            c.sensitive = Some(SensitiveAction::TransferVault {
                destination_device: device,
            });
            invalid.push(c);
        }
        // Quota Transfer: tự chuyển cả hai hướng, hướng lệch chủ sổ.
        for (from_owner, to_owner, direction) in [
            (account(), account(), QuotaTransferDirection::Out),
            (account(), account(), QuotaTransferDirection::In),
            (other_account(), third, QuotaTransferDirection::In),
            (other_account(), third, QuotaTransferDirection::Out),
            (third, other_account(), QuotaTransferDirection::Out),
            (third, other_account(), QuotaTransferDirection::In),
        ] {
            let mut c = cases[53];
            c.target = OperationTarget::Quota(QuotaOperationTarget::Transfer {
                space_id: space,
                from_owner,
                to_owner,
                direction,
            });
            invalid.push(c);
        }
        // Đích gắn tài khoản sổ: audit/quota-account/membership
        // join-leave trình tài khoản khác đều hỏng.
        for index in [46_usize, 54, 55, 56] {
            let mut c = cases[index];
            c.target = match c.target {
                OperationTarget::Account(_) => OperationTarget::Account(other_account()),
                OperationTarget::Quota(_) => {
                    OperationTarget::Quota(QuotaOperationTarget::Account(other_account()))
                }
                _ => unreachable!(),
            };
            invalid.push(c);
        }
        for index in [8_usize, 10] {
            let mut c = cases[index];
            if let OperationTarget::Membership { member, .. } = &mut c.target {
                *member = other_account();
            }
            invalid.push(c);
        }
        for (index, case) in invalid.into_iter().enumerate() {
            let mut ledger = fixture(10);
            let operation_uuid = uuid(330_000 + index as u128);
            assert_eq!(
                ledger.lookup(
                    operation_uuid,
                    case.family,
                    case.kind,
                    case.target,
                    fp(531),
                    case.sensitive
                ),
                OperationLookupOutcome::Conflict,
                "specific invalid {index} lookup"
            );
            assert_eq!(
                ledger.record(assertion(case, operation_uuid, fp(531)), at(100)),
                Err(AccountOperationLedgerError::InvalidMatrix),
                "specific invalid {index} record"
            );
            assert_eq!(ledger.entry_count(), 1, "specific invalid {index}");
            assert_eq!(ledger.generation(), 2, "specific invalid {index}");
        }
        // Đối chứng hợp lệ biên: quota In từ người thứ ba vào chủ
        // sổ, Out từ chủ sổ tới người thứ ba, email đảo chiều
        // from/to kèm cặp đảo tương ứng đều là ý định hợp lệ.
        let mut ledger = fixture(10);
        let mut quota_in = cases[53];
        quota_in.target = OperationTarget::Quota(QuotaOperationTarget::Transfer {
            space_id: space,
            from_owner: third,
            to_owner: account(),
            direction: QuotaTransferDirection::In,
        });
        assert_eq!(
            ledger.lookup(
                uuid(331_000),
                quota_in.family,
                quota_in.kind,
                quota_in.target,
                fp(532),
                None
            ),
            OperationLookupOutcome::Unseen
        );
        assert_applied(
            ledger
                .record(assertion(quota_in, uuid(331_000), fp(532)), at(100))
                .unwrap(),
            2,
        );
        let mut email_reversed = cases[4];
        if let OperationTarget::EmailChange { from, to, .. } = &mut email_reversed.target {
            std::mem::swap(from, to);
        }
        if let Some(SensitiveAction::ChangeEmail {
            current_email,
            new_email,
            ..
        }) = &mut email_reversed.sensitive
        {
            std::mem::swap(current_email, new_email);
        }
        assert_applied(
            ledger
                .record(assertion(email_reversed, uuid(331_001), fp(533)), at(100))
                .unwrap(),
            3,
        );
    }

    #[test]
    fn qa_lookup_record_retry_conflict_each_axis_and_failure_nonconsumption() {
        let cases = valid_cases();
        let base = cases[2]; // Device Revoke + cặp
        let mut ledger = fixture(100);
        // Thất bại ma trận/đồng hồ không tiêu hao UUID: cùng UUID
        // ghi đúng sau đó vẫn Applied.
        let mut invalid = base;
        invalid.sensitive = None;
        assert_eq!(
            ledger.record(assertion(invalid, uuid(340_000), fp(541)), at(100)),
            Err(AccountOperationLedgerError::InvalidMatrix)
        );
        assert_eq!(
            ledger.record(assertion(base, uuid(340_000), fp(541)), at(99)),
            Err(AccountOperationLedgerError::ClockRollback)
        );
        assert_eq!(
            ledger.lookup(
                uuid(340_000),
                base.family,
                base.kind,
                base.target,
                fp(541),
                base.sensitive
            ),
            OperationLookupOutcome::Unseen
        );
        assert_applied(
            ledger
                .record(assertion(base, uuid(340_000), fp(541)), at(100))
                .unwrap(),
            2,
        );
        // Lookup exact: tóm tắt đủ mọi trục; lookup lặp không mutate.
        for _ in 0..3 {
            assert!(matches!(
                ledger.lookup(
                    uuid(340_000),
                    base.family,
                    base.kind,
                    base.target,
                    fp(541),
                    base.sensitive
                ),
                OperationLookupOutcome::ExactRetry(summary)
                    if summary.sequence() == 2
                        && summary.operation_uuid() == uuid(340_000)
                        && summary.family() == base.family
                        && summary.kind() == base.kind
                        && summary.target() == base.target
                        && summary.sensitive_action() == base.sensitive
                        && summary.outcome() == base.outcome
                        && summary.resulting_generation() == base.resulting
                        && summary.recorded_at() == at(100)
            ));
        }
        assert_eq!(ledger.entry_count(), 2);
        assert_eq!(ledger.generation(), 3);
        assert_eq!(ledger.last_recorded_at(), Some(at(100)));
        // Fingerprint lệch 1 bit ở byte cuối: lookup Conflict,
        // record OperationConflict; fingerprint 0/nil cũng Conflict.
        let mut flipped = fp(541).as_bytes();
        flipped[31] ^= 1;
        let flipped = OperationIntentFingerprint::from_bytes(flipped);
        assert_eq!(
            ledger.lookup(
                uuid(340_000),
                base.family,
                base.kind,
                base.target,
                flipped,
                base.sensitive
            ),
            OperationLookupOutcome::Conflict
        );
        assert_eq!(
            ledger.record(assertion(base, uuid(340_000), flipped), at(100)),
            Err(AccountOperationLedgerError::OperationConflict)
        );
        // Record lệch từng trục: trục hợp lệ-ma-trận là xung đột,
        // trục ngoài ma trận là InvalidMatrix (ma trận trước trùng UUID).
        let other_device = DeviceId::from_uuid(uuid(3_800)).unwrap();
        let mut conflict_cases: Vec<Case> = Vec::new();
        let mut c = base;
        c.target = OperationTarget::Device(other_device);
        c.sensitive = Some(SensitiveAction::RevokeDevice {
            target_device: other_device,
        });
        conflict_cases.push(c);
        let mut c = cases[3]; // Promote cùng đích, không cặp
        c.resulting = Some(8);
        conflict_cases.push(c);
        let mut c = base;
        c.resulting = Some(8);
        conflict_cases.push(c);
        conflict_cases.push(cases[0]); // chéo họ SpaceCreation
        for (index, case) in conflict_cases.into_iter().enumerate() {
            // Lookup không trình outcome/resulting_generation:
            // lệch riêng resulting_generation (axis 2) vẫn
            // ExactRetry, record mới xung đột ở dưới.
            if index == 2 {
                assert!(matches!(
                    ledger.lookup(
                        uuid(340_000),
                        case.family,
                        case.kind,
                        case.target,
                        fp(541),
                        case.sensitive
                    ),
                    OperationLookupOutcome::ExactRetry(_)
                ));
            } else {
                assert_eq!(
                    ledger.lookup(
                        uuid(340_000),
                        case.family,
                        case.kind,
                        case.target,
                        fp(541),
                        case.sensitive
                    ),
                    OperationLookupOutcome::Conflict,
                    "conflict axis {index} lookup"
                );
            }
            assert_eq!(
                ledger.record(assertion(case, uuid(340_000), fp(541)), at(100)),
                Err(AccountOperationLedgerError::OperationConflict),
                "conflict axis {index} record"
            );
        }
        let mut matrix_cases: Vec<Case> = Vec::new();
        let mut c = base;
        c.sensitive = None;
        matrix_cases.push(c);
        let mut c = base;
        c.outcome = OperationRecordedOutcome::Device(DeviceRecordedOutcome::Enrolled);
        matrix_cases.push(c);
        let mut c = base;
        c.resulting = None;
        matrix_cases.push(c);
        let mut c = base;
        c.resulting = Some(0);
        matrix_cases.push(c);
        let mut c = base;
        c.family = OperationFamily::Quota;
        matrix_cases.push(c);
        for (index, case) in matrix_cases.into_iter().enumerate() {
            assert_eq!(
                ledger.record(assertion(case, uuid(340_000), fp(541)), at(100)),
                Err(AccountOperationLedgerError::InvalidMatrix),
                "matrix-before-duplicate {index}"
            );
        }
        // Khẳng định tài khoản khác kể cả exact UUID: InvalidMatrix.
        assert_eq!(
            ledger.record(
                VerifiedOperationRecordAssertion::from_server_verification(
                    other_account(),
                    uuid(340_000),
                    base.family,
                    base.kind,
                    base.target,
                    base.sensitive,
                    fp(541),
                    base.outcome,
                    base.resulting,
                ),
                at(100),
            ),
            Err(AccountOperationLedgerError::InvalidMatrix)
        );
        // Sau mọi xung đột/thất bại: exact vẫn AlreadyApplied,
        // không mutate; UUID mới hợp lệ vẫn ghi được (A-B-A).
        assert_eq!(
            ledger
                .record(assertion(base, uuid(340_000), fp(541)), at(105))
                .unwrap(),
            AccountOperationLedgerOutcome::AlreadyApplied
        );
        assert_eq!(ledger.entry_count(), 2);
        assert_eq!(ledger.generation(), 3);
        assert_eq!(ledger.last_recorded_at(), Some(at(100)));
        let mut promote = cases[3];
        promote.resulting = Some(8);
        assert_applied(
            ledger
                .record(assertion(promote, uuid(340_001), fp(542)), at(100))
                .unwrap(),
            3,
        );
        assert_eq!(
            ledger
                .record(assertion(base, uuid(340_000), fp(541)), at(100))
                .unwrap(),
            AccountOperationLedgerOutcome::AlreadyApplied
        );
    }

    #[test]
    fn qa_genesis_retry_every_axis_after_growth_and_rehydrate() {
        let cases = valid_cases();
        let mut ledger = fixture(3);
        assert_applied(
            ledger
                .record(assertion(cases[1], uuid(350_000), fp(551)), at(110))
                .unwrap(),
            2,
        );
        let mut promote = cases[3];
        promote.resulting = Some(8);
        assert_applied(
            ledger
                .record(assertion(promote, uuid(350_001), fp(552)), at(120))
                .unwrap(),
            3,
        );
        // Sổ đầy (3/3), genesis exact vẫn lookup ExactRetry +
        // record AlreadyApplied ở mốc cuối; lùi đồng hồ thì
        // ClockRollback thắng.
        let genesis_case = make_case(
            OperationKind::AccountCreation(AccountCreationOperationKind::Create),
            OperationTarget::Account(account()),
            None,
            OperationRecordedOutcome::AccountCreation(AccountCreationRecordedOutcome::Created),
            None,
        );
        assert!(matches!(
            ledger.lookup(
                uuid(1),
                OperationFamily::AccountCreation,
                genesis_case.kind,
                genesis_case.target,
                fp(1),
                None
            ),
            OperationLookupOutcome::ExactRetry(summary) if summary.sequence() == 1
        ));
        assert_eq!(
            ledger.record(assertion(genesis_case, uuid(1), fp(1)), at(119)),
            Err(AccountOperationLedgerError::ClockRollback)
        );
        assert_eq!(
            ledger
                .record(assertion(genesis_case, uuid(1), fp(1)), at(120))
                .unwrap(),
            AccountOperationLedgerOutcome::AlreadyApplied
        );
        // Lệch từng trục genesis: fingerprint -> xung đột;
        // UUID mới/đích khác/cặp thừa/kết cục sai/generation thừa
        // -> lookup Conflict, record InvalidMatrix.
        assert_eq!(
            ledger.lookup(
                uuid(1),
                OperationFamily::AccountCreation,
                genesis_case.kind,
                genesis_case.target,
                fp(999),
                None
            ),
            OperationLookupOutcome::Conflict
        );
        assert_eq!(
            ledger.record(assertion(genesis_case, uuid(1), fp(999)), at(120)),
            Err(AccountOperationLedgerError::OperationConflict)
        );
        let mut variants: Vec<(Uuid, Case)> = vec![(uuid(350_002), genesis_case)];
        let mut c = genesis_case;
        c.target = OperationTarget::Account(other_account());
        variants.push((uuid(1), c));
        variants.push((uuid(350_003), c));
        let mut c = genesis_case;
        c.sensitive = Some(SensitiveAction::DeleteAccount);
        variants.push((uuid(1), c));
        let mut c = genesis_case;
        c.outcome = OperationRecordedOutcome::SpaceCreation(SpaceCreationRecordedOutcome::Created);
        variants.push((uuid(1), c));
        let mut c = genesis_case;
        c.resulting = Some(1);
        variants.push((uuid(1), c));
        for (index, (operation_uuid, case)) in variants.into_iter().enumerate() {
            // Variant 4/5 chỉ lệch outcome/resulting_generation
            // (trục kết quả lookup không trình): lookup ExactRetry,
            // record InvalidMatrix ở dưới.
            if index >= 4 {
                assert!(matches!(
                    ledger.lookup(
                        operation_uuid,
                        case.family,
                        case.kind,
                        case.target,
                        fp(1),
                        case.sensitive
                    ),
                    OperationLookupOutcome::ExactRetry(_)
                ));
            } else {
                assert_eq!(
                    ledger.lookup(
                        operation_uuid,
                        case.family,
                        case.kind,
                        case.target,
                        fp(1),
                        case.sensitive
                    ),
                    OperationLookupOutcome::Conflict,
                    "genesis variant {index} lookup"
                );
            }
            assert_eq!(
                ledger.record(assertion(case, operation_uuid, fp(1)), at(120)),
                Err(AccountOperationLedgerError::InvalidMatrix),
                "genesis variant {index} record"
            );
        }
        // UUID genesis tái dùng cho họ khác hợp lệ: xung đột.
        assert_eq!(
            ledger.record(assertion(cases[0], uuid(1), fp(1)), at(120)),
            Err(AccountOperationLedgerError::OperationConflict)
        );
        assert_eq!(ledger.entry_count(), 3);
        assert_eq!(ledger.generation(), 4);
        // Sau rehydrate genesis exact vẫn giữ, đầy vẫn chặn ghi mới.
        let expected = binding(&ledger);
        let mut rebuilt = AccountOperationLedger::rehydrate(ledger.to_record(), expected).unwrap();
        assert_eq!(
            rebuilt
                .record(assertion(genesis_case, uuid(1), fp(1)), at(120))
                .unwrap(),
            AccountOperationLedgerOutcome::AlreadyApplied
        );
        let mut next = cases[1];
        next.resulting = Some(9);
        assert_eq!(
            rebuilt.record(assertion(next, uuid(350_004), fp(553)), at(120)),
            Err(AccountOperationLedgerError::LedgerFull)
        );
    }
    #[test]
    fn qa_rehydrate_crafted_every_condition_and_continuation() {
        let cases = valid_cases();
        // Sổ 3 mục: genesis + Device Enroll gen7 + Cloud Create gen7
        // (instance khác cùng generation hợp lệ).
        let build = || {
            let mut ledger = fixture(10);
            assert_applied(
                ledger
                    .record(assertion(cases[1], uuid(360_000), fp(561)), at(110))
                    .unwrap(),
                2,
            );
            assert_applied(
                ledger
                    .record(assertion(cases[11], uuid(360_001), fp(562)), at(110))
                    .unwrap(),
                3,
            );
            ledger
        };
        // Hàng rào lệch từng trục thắng cả bản ghi nội tại hỏng.
        for mutate_binding in [
            |expected: &mut ExpectedAccountOperationLedgerBinding| {
                expected.account_id = other_account();
            },
            |expected: &mut ExpectedAccountOperationLedgerBinding| {
                expected.policy.max_tracked_entries = 9;
            },
            |expected: &mut ExpectedAccountOperationLedgerBinding| {
                expected.generation = 5;
            },
            |expected: &mut ExpectedAccountOperationLedgerBinding| {
                expected.generation = 0;
            },
        ] {
            let ledger = build();
            let mut expected = binding(&ledger);
            mutate_binding(&mut expected);
            let mut record = ledger.to_record();
            record.entries[1].sequence = 99;
            assert_eq!(
                AccountOperationLedger::rehydrate(record, expected).map(|_| ()),
                Err(AccountOperationLedgerError::SnapshotMismatch)
            );
        }
        // Bản ghi chế từng điều kiện, hàng rào exact theo bản ghi chế.
        let crafted: Vec<fn(&mut AccountOperationLedgerRecord)> = vec![
            |record| record.entries.clear(),
            |record| record.entries.truncate(1),
            |record| record.entries[0].sequence = 0,
            |record| record.entries[1].sequence = 1,
            |record| record.entries[2].sequence = 2,
            |record| record.entries[2].sequence = 4,
            |record| record.entries.swap(1, 2),
            |record| record.entries[2].operation_uuid = record.entries[0].operation_uuid,
            |record| record.entries[0].operation_uuid = Uuid::nil(),
            |record| {
                record.entries[0].fingerprint = OperationIntentFingerprint::from_bytes([0; 32]);
            },
            |record| record.entries[1].recorded_at = at(99),
            |record| record.entries[2].recorded_at = at(109),
            |record| record.entries[0].target = OperationTarget::Account(other_account()),
            |record| record.entries[0].sensitive_action = Some(SensitiveAction::DeleteAccount),
            |record| {
                record.entries[0].outcome =
                    OperationRecordedOutcome::SpaceCreation(SpaceCreationRecordedOutcome::Created);
            },
            |record| record.entries[0].resulting_generation = Some(1),
            |record| record.entries[1].resulting_generation = Some(0),
            |record| record.entries[1].resulting_generation = None,
            |record| {
                record.entries[1].outcome =
                    OperationRecordedOutcome::Device(DeviceRecordedOutcome::Revoked);
            },
            |record| {
                // Mục 3 đổi thành Device cùng instance trùng gen7.
                record.entries[2].family = OperationFamily::Device;
                record.entries[2].kind = OperationKind::Device(DeviceOperationKind::Promote);
                record.entries[2].target =
                    OperationTarget::Device(DeviceId::from_uuid(uuid(2_001)).unwrap());
                record.entries[2].outcome =
                    OperationRecordedOutcome::Device(DeviceRecordedOutcome::Promoted);
            },
            |record| {
                // Genesis dời xuống sequence 2, mục 1 thành SpaceCreation.
                record.entries[0].family = OperationFamily::SpaceCreation;
                record.entries[0].kind =
                    OperationKind::SpaceCreation(SpaceCreationOperationKind::Create);
                record.entries[0].target =
                    OperationTarget::Space(SpaceId::from_uuid(uuid(3_900)).unwrap());
                record.entries[0].outcome =
                    OperationRecordedOutcome::SpaceCreation(SpaceCreationRecordedOutcome::Created);
                record.entries[1].family = OperationFamily::AccountCreation;
                record.entries[1].kind =
                    OperationKind::AccountCreation(AccountCreationOperationKind::Create);
                record.entries[1].target = OperationTarget::Account(account());
                record.entries[1].outcome = OperationRecordedOutcome::AccountCreation(
                    AccountCreationRecordedOutcome::Created,
                );
                record.entries[1].resulting_generation = None;
            },
        ];
        for (index, mutate) in crafted.into_iter().enumerate() {
            let ledger = build();
            let mut record = ledger.to_record();
            mutate(&mut record);
            // Hàng rào exact theo chính bản ghi chế (kể cả khi số
            // mục/generation chế lệch nhau): vẫn InvalidRecord.
            let expected = ExpectedAccountOperationLedgerBinding {
                account_id: record.account_id,
                policy: record.policy,
                generation: record.generation,
            };
            assert_eq!(
                AccountOperationLedger::rehydrate(record, expected).map(|_| ()),
                Err(AccountOperationLedgerError::InvalidRecord),
                "crafted {index}"
            );
        }
        // Generation bản ghi chế mọi giá trị sai với binding exact
        // theo giá trị chế: InvalidRecord (không tràn/wrap).
        for generation in [0_u64, 1, 2, 3, 5, u64::MAX - 1, u64::MAX] {
            let ledger = build();
            let mut record = ledger.to_record();
            record.generation = generation;
            let expected = ExpectedAccountOperationLedgerBinding {
                account_id: account(),
                policy: record.policy,
                generation,
            };
            assert_eq!(
                AccountOperationLedger::rehydrate(record, expected).map(|_| ()),
                Err(AccountOperationLedgerError::InvalidRecord),
                "generation {generation}"
            );
        }
        // Trần chế: bằng số mục ok, dưới số mục InvalidRecord,
        // rộng hơn ok (di trú lên), 0 InvalidPolicy khi binding exact.
        for (cap, ok) in [
            (3_u64, true),
            (2, false),
            (1, false),
            (4, true),
            (200_000, true),
            (200_001, false),
        ] {
            let ledger = build();
            let mut record = ledger.to_record();
            record.policy.max_tracked_entries = cap;
            let expected = ExpectedAccountOperationLedgerBinding {
                account_id: account(),
                policy: record.policy,
                generation: 4,
            };
            assert_eq!(
                AccountOperationLedger::rehydrate(record, expected).is_ok(),
                ok,
                "cap {cap}"
            );
        }
        let ledger = build();
        let mut record = ledger.to_record();
        record.policy.max_tracked_entries = 0;
        let expected = ExpectedAccountOperationLedgerBinding {
            account_id: account(),
            policy: record.policy,
            generation: 4,
        };
        assert_eq!(
            AccountOperationLedger::rehydrate(record, expected).map(|_| ()),
            Err(AccountOperationLedgerError::InvalidPolicy)
        );
        // Chỉ genesis: generation 2/trần 1 dựng lại được.
        let genesis_only = fixture(1);
        let expected = binding(&genesis_only);
        let rebuilt =
            AccountOperationLedger::rehydrate(genesis_only.to_record(), expected).unwrap();
        assert_eq!(rebuilt.entry_count(), 1);
        assert_eq!(rebuilt.generation(), 2);
        // Tiếp tục sau rehydrate: sequence/generation/đồng hồ/
        // generation-instance/exact/conflict đều nối đúng mốc cũ.
        let ledger = build();
        let expected = binding(&ledger);
        let mut rebuilt = AccountOperationLedger::rehydrate(ledger.to_record(), expected).unwrap();
        assert_eq!(
            rebuilt
                .record(assertion(cases[1], uuid(360_000), fp(561)), at(110))
                .unwrap(),
            AccountOperationLedgerOutcome::AlreadyApplied
        );
        assert_eq!(
            rebuilt.record(assertion(cases[3], uuid(360_002), fp(563)), at(110)),
            Err(AccountOperationLedgerError::OperationConflict),
            "device generation 7 duplicate after rehydrate"
        );
        let mut promote = cases[3];
        promote.resulting = Some(8);
        assert_eq!(
            rebuilt.record(assertion(promote, uuid(360_002), fp(563)), at(109)),
            Err(AccountOperationLedgerError::ClockRollback)
        );
        assert_applied(
            rebuilt
                .record(assertion(promote, uuid(360_002), fp(563)), at(110))
                .unwrap(),
            4,
        );
        assert_eq!(rebuilt.generation(), 5);
        assert_eq!(rebuilt.last_sequence(), 4);
    }

    #[test]
    fn qa_sequence_generation_resulting_extremes_no_wrap_no_mutation() {
        let cases = valid_cases();
        // Crafted nội bộ cực trị: exact/conflict/lookup vẫn đúng,
        // ghi mới GenerationExhausted (hoặc LedgerFull khi trần 1
        // thắng bước tràn), không mutate/wrap.
        for (sequence, generation, cap, expected_error) in [
            (
                u64::MAX - 1,
                u64::MAX,
                200_000,
                AccountOperationLedgerError::GenerationExhausted,
            ),
            (
                u64::MAX,
                u64::MAX,
                200_000,
                AccountOperationLedgerError::GenerationExhausted,
            ),
            (
                1,
                u64::MAX,
                200_000,
                AccountOperationLedgerError::GenerationExhausted,
            ),
            (
                u64::MAX,
                2,
                200_000,
                AccountOperationLedgerError::GenerationExhausted,
            ),
            (
                u64::MAX - 1,
                u64::MAX,
                1,
                AccountOperationLedgerError::LedgerFull,
            ),
        ] {
            let mut ledger = AccountOperationLedger {
                account_id: account(),
                policy: AccountOperationLedgerPolicy {
                    max_tracked_entries: cap,
                },
                generation,
                entries: vec![LedgerEntry {
                    sequence,
                    operation_uuid: uuid(1),
                    family: OperationFamily::AccountCreation,
                    kind: OperationKind::AccountCreation(AccountCreationOperationKind::Create),
                    target: OperationTarget::Account(account()),
                    sensitive_action: None,
                    fingerprint: fp(1),
                    outcome: OperationRecordedOutcome::AccountCreation(
                        AccountCreationRecordedOutcome::Created,
                    ),
                    resulting_generation: None,
                    recorded_at: at(100),
                }],
            };
            let genesis_case = make_case(
                OperationKind::AccountCreation(AccountCreationOperationKind::Create),
                OperationTarget::Account(account()),
                None,
                OperationRecordedOutcome::AccountCreation(AccountCreationRecordedOutcome::Created),
                None,
            );
            // Lookup genesis exact chỉ khi sequence đúng 1; các
            // crafted sequence cực trị là Conflict fail-closed.
            if sequence == 1 {
                assert!(matches!(
                    ledger.lookup(
                        uuid(1),
                        OperationFamily::AccountCreation,
                        genesis_case.kind,
                        genesis_case.target,
                        fp(1),
                        None
                    ),
                    OperationLookupOutcome::ExactRetry(_)
                ));
            } else {
                assert_eq!(
                    ledger.lookup(
                        uuid(1),
                        OperationFamily::AccountCreation,
                        genesis_case.kind,
                        genesis_case.target,
                        fp(1),
                        None
                    ),
                    OperationLookupOutcome::Conflict
                );
            }
            assert_eq!(
                ledger
                    .record(assertion(genesis_case, uuid(1), fp(1)), at(100))
                    .unwrap(),
                AccountOperationLedgerOutcome::AlreadyApplied
            );
            assert_eq!(
                ledger.record(assertion(genesis_case, uuid(1), fp(999)), at(100)),
                Err(AccountOperationLedgerError::OperationConflict)
            );
            assert_eq!(
                ledger.record(assertion(cases[1], uuid(370_000), fp(571)), at(100)),
                Err(expected_error),
                "sequence {sequence} generation {generation} cap {cap}"
            );
            assert_eq!(ledger.entry_count(), 1);
            assert_eq!(ledger.generation(), generation);
            assert_eq!(ledger.last_sequence(), sequence);
        }
        // resulting_generation biên 1 và u64::MAX.
        let mut ledger = fixture(10);
        let mut first = cases[1];
        first.resulting = Some(1);
        assert_applied(
            ledger
                .record(assertion(first, uuid(370_001), fp(572)), at(100))
                .unwrap(),
            2,
        );
        let mut at_max = cases[3];
        at_max.resulting = Some(u64::MAX);
        assert_applied(
            ledger
                .record(assertion(at_max, uuid(370_002), fp(573)), at(100))
                .unwrap(),
            3,
        );
        // Instance khác ở u64::MAX vẫn hợp lệ; cùng instance mọi
        // giá trị sau MAX đều xung đột; exact MAX AlreadyApplied.
        let mut cloud_max = cases[11];
        cloud_max.resulting = Some(u64::MAX);
        assert_applied(
            ledger
                .record(assertion(cloud_max, uuid(370_003), fp(574)), at(100))
                .unwrap(),
            4,
        );
        assert_eq!(
            ledger.record(assertion(cases[2], uuid(370_004), fp(575)), at(100)),
            Err(AccountOperationLedgerError::OperationConflict)
        );
        assert_eq!(
            ledger
                .record(assertion(at_max, uuid(370_002), fp(573)), at(100))
                .unwrap(),
            AccountOperationLedgerOutcome::AlreadyApplied
        );
        // Rehydrate chuỗi resulting 1 -> MAX -> MAX(instance khác) ok.
        let expected = binding(&ledger);
        let rebuilt = AccountOperationLedger::rehydrate(ledger.to_record(), expected).unwrap();
        assert_eq!(rebuilt.entry_count(), 4);
    }
    #[test]
    fn qa_mixed_model_failures_retries_rehydrate_checkpoints_to_exact_cap() {
        let cases = valid_cases();
        let steps = 94_u64;
        // Cap 100, reserve 5: genesis + steps = 95 đúng giới hạn
        // ghi thường của làn khẩn cấp.
        let mut ledger = fixture(100);
        let mut model: HashMap<Uuid, (Case, OperationIntentFingerprint, u64)> = HashMap::new();
        let mut state: u64 = 0x1234_5678_9ABC_DEF1;
        let mut next_random = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for step in 0..steps {
            let mut case = cases[(next_random() % cases.len() as u64) as usize];
            if case.resulting.is_some() {
                // Tăng toàn cục: mọi instance đều tăng nghiêm ngặt,
                // kể cả khi cùng instance quay lại sau nhiều họ khác.
                case.resulting = Some(1_000 + step);
            }
            let operation_uuid = uuid(380_000 + u128::from(step));
            let fingerprint = fp(2_000 + u32::try_from(step).unwrap());
            // recorded_at bằng nhau nhiều bước rồi nhảy: đơn điệu
            // không lùi, biên bằng mốc cuối luôn được phép.
            let now = at(100 + i64::try_from(step / 3).unwrap());
            assert_eq!(
                ledger.lookup(
                    operation_uuid,
                    case.family,
                    case.kind,
                    case.target,
                    fingerprint,
                    case.sensitive
                ),
                OperationLookupOutcome::Unseen,
                "step {step} unseen"
            );
            // Xen thất bại không tiêu hao: ma trận hỏng cùng UUID,
            // đồng hồ lùi cùng UUID, rồi ghi đúng vẫn Applied.
            if step % 17 == 0 {
                let mut invalid = case;
                invalid.sensitive = match case.sensitive {
                    Some(_) => None,
                    None => Some(SensitiveAction::DisableBackup),
                };
                assert_eq!(
                    ledger.record(assertion(invalid, operation_uuid, fingerprint), now),
                    Err(AccountOperationLedgerError::InvalidMatrix),
                    "step {step} invalid first"
                );
            }
            if step % 23 == 0 && step > 0 {
                assert_eq!(
                    ledger.record(assertion(case, operation_uuid, fingerprint), at(99)),
                    Err(AccountOperationLedgerError::ClockRollback),
                    "step {step} rollback first"
                );
            }
            assert_applied(
                ledger
                    .record(assertion(case, operation_uuid, fingerprint), now)
                    .unwrap(),
                step + 2,
            );
            model.insert(operation_uuid, (case, fingerprint, step + 2));
            assert_eq!(ledger.entry_count(), step + 2);
            assert_eq!(ledger.generation(), step + 3);
            assert_eq!(ledger.last_sequence(), step + 2);
            // Retry exact một mục cũ + xung đột fingerprint mục cũ:
            // không mutate theo model.
            if step % 11 == 0 {
                let probe_uuid = uuid(380_000 + u128::from(next_random() % (step + 1)));
                let (probe_case, probe_fp, probe_sequence) = model[&probe_uuid];
                assert!(matches!(
                    ledger.lookup(
                        probe_uuid,
                        probe_case.family,
                        probe_case.kind,
                        probe_case.target,
                        probe_fp,
                        probe_case.sensitive
                    ),
                    OperationLookupOutcome::ExactRetry(summary)
                        if summary.sequence() == probe_sequence
                ));
                assert_eq!(
                    ledger
                        .record(assertion(probe_case, probe_uuid, probe_fp), now)
                        .unwrap(),
                    AccountOperationLedgerOutcome::AlreadyApplied
                );
                assert_eq!(
                    ledger.record(assertion(probe_case, probe_uuid, fp(999_999)), now),
                    Err(AccountOperationLedgerError::OperationConflict)
                );
                assert_eq!(ledger.entry_count(), step + 2);
                assert_eq!(ledger.generation(), step + 3);
            }
            // Checkpoint rehydrate giữa chuỗi rồi ghi tiếp.
            if step % 45 == 44 {
                let expected = binding(&ledger);
                ledger = AccountOperationLedger::rehydrate(ledger.to_record(), expected).unwrap();
                assert_eq!(ledger.entry_count(), step + 2);
                assert_eq!(ledger.generation(), step + 3);
            }
        }
        // Đầy giới hạn thường: ghi thường mới LedgerFull,
        // exact/conflict/lookup vẫn đúng, genesis exact sequence 1.
        assert_eq!(ledger.entry_count(), steps + 1);
        let mut extra = cases[1];
        extra.resulting = Some(10_000);
        assert_eq!(
            ledger.record(assertion(extra, uuid(390_000), fp(3_000)), at(10_000)),
            Err(AccountOperationLedgerError::LedgerFull)
        );
        assert!(matches!(
            ledger.lookup(
                uuid(1),
                OperationFamily::AccountCreation,
                OperationKind::AccountCreation(AccountCreationOperationKind::Create),
                OperationTarget::Account(account()),
                fp(1),
                None
            ),
            OperationLookupOutcome::ExactRetry(summary) if summary.sequence() == 1
        ));
        let expected = binding(&ledger);
        let rebuilt = AccountOperationLedger::rehydrate(ledger.to_record(), expected).unwrap();
        assert_eq!(rebuilt.entry_count(), steps + 1);
        assert_eq!(rebuilt.generation(), steps + 2);
        assert_eq!(rebuilt.last_sequence(), steps + 1);
    }

    #[test]
    fn qa_debug_redacted_every_public_type_and_public_code() {
        let cases = valid_cases();
        let ledger = ledger_with_two_entries();
        let record = ledger.to_record();
        let summary = match ledger.lookup(
            uuid(80_000),
            cases[1].family,
            cases[1].kind,
            cases[1].target,
            fp(96),
            cases[1].sensitive,
        ) {
            OperationLookupOutcome::ExactRetry(summary) => summary,
            _ => unreachable!(),
        };
        let mut debugs: Vec<String> = vec![
            format!("{ledger:?}"),
            format!("{record:?}"),
            format!("{:?}", record.entries[0]),
            format!("{:?}", record.entries[1]),
            format!("{:?}", binding(&ledger)),
            format!("{:?}", ledger.policy()),
            format!("{:?}", OperationIntentFingerprint::from_bytes([0xAB; 32])),
            format!("{:?}", assertion(cases[2], uuid(400_000), fp(601))),
            format!("{summary:?}"),
            format!("{:?}", OperationLookupOutcome::Unseen),
            format!("{:?}", OperationLookupOutcome::Conflict),
            format!(
                "{:?}",
                AccountOperationLedgerEffect::OperationRecorded { sequence: u64::MAX }
            ),
            format!(
                "{:?}",
                AccountOperationLedgerOutcome::Applied {
                    effects: vec![AccountOperationLedgerEffect::OperationRecorded { sequence: 2 }]
                }
            ),
            format!("{:?}", AccountOperationLedgerOutcome::AlreadyApplied),
            format!("{:?}", SensitiveAction::DeleteAccount),
            format!("{:?}", cases[2].sensitive.unwrap()),
            format!("{:?}", QuotaTransferDirection::Out),
            format!("{:?}", QuotaTransferDirection::In),
        ];
        // Mọi họ/kind/đích/kết cục của 61 case hợp lệ + genesis.
        for case in &cases {
            debugs.push(format!("{:?}", case.family));
            debugs.push(format!("{:?}", case.kind));
            debugs.push(format!("{:?}", case.target));
            debugs.push(format!("{:?}", case.outcome));
            if let Some(action) = case.sensitive {
                debugs.push(format!("{action:?}"));
            }
        }
        debugs.push(format!("{:?}", OperationFamily::AccountCreation));
        debugs.push(format!(
            "{:?}",
            OperationKind::AccountCreation(AccountCreationOperationKind::Create)
        ));
        debugs.push(format!("{:?}", OperationTarget::Account(account())));
        debugs.push(format!(
            "{:?}",
            OperationRecordedOutcome::AccountCreation(AccountCreationRecordedOutcome::Created)
        ));
        // Enum con từng họ.
        debugs.push(format!("{:?}", AccountCreationOperationKind::Create));
        debugs.push(format!("{:?}", SpaceCreationOperationKind::Create));
        debugs.push(format!("{:?}", DeviceOperationKind::Revoke));
        debugs.push(format!(
            "{:?}",
            EmailChangeOperationKind::InitiateWithoutOldEmailAccess
        ));
        debugs.push(format!("{:?}", MembershipOperationKind::Revoke));
        debugs.push(format!("{:?}", CloudConnectionOperationKind::Disconnect));
        debugs.push(format!("{:?}", AccountClosureOperationKind::ConfirmClosure));
        debugs.push(format!("{:?}", VaultBackupOperationKind::Disable));
        debugs.push(format!("{:?}", VaultTransferOperationKind::Create));
        debugs.push(format!("{:?}", AccountAuditOperationKind::Purge));
        debugs.push(format!("{:?}", QuotaOperationKind::Transfer));
        debugs.push(format!("{:?}", SensitiveOperationKind::TransferOwnership));
        debugs.push(format!("{:?}", AccountCreationRecordedOutcome::Created));
        debugs.push(format!("{:?}", SpaceCreationRecordedOutcome::Created));
        debugs.push(format!(
            "{:?}",
            VaultTransferRecordedOutcome::ReceiptVerified
        ));
        debugs.push(format!("{:?}", AccountAuditRecordedOutcome::Applied));
        debugs.push(format!("{:?}", QuotaRecordedOutcome::Applied));
        debugs.push(format!("{:?}", SensitiveRecordedOutcome::Applied));
        for debug in &debugs {
            assert!(debug.ends_with("(..)"), "{debug}");
            assert!(!debug.contains(&uuid(80_000).to_string()), "{debug}");
            assert!(!debug.contains(&uuid(1_000).to_string()), "{debug}");
            assert!(!debug.contains(&uuid(400_000).to_string()), "{debug}");
            assert!(!debug.contains("171"), "{debug}");
            assert!(!debug.contains("MAX"), "{debug}");
        }
        // Mọi lỗi: Debug che, Display generic, public_code duy nhất.
        for error in [
            AccountOperationLedgerError::InvalidPolicy,
            AccountOperationLedgerError::InvalidOperationId,
            AccountOperationLedgerError::InvalidFingerprint,
            AccountOperationLedgerError::ClockRollback,
            AccountOperationLedgerError::InvalidMatrix,
            AccountOperationLedgerError::OperationConflict,
            AccountOperationLedgerError::LedgerFull,
            AccountOperationLedgerError::GenerationExhausted,
            AccountOperationLedgerError::SnapshotMismatch,
            AccountOperationLedgerError::InvalidRecord,
        ] {
            assert_eq!(format!("{error:?}"), "AccountOperationLedgerError(..)");
            assert_eq!(error.to_string(), "operation ledger not available");
            assert_eq!(error.public_code(), "operation.ledger_not_available");
        }
        // Fingerprint as_bytes round-trip exact (đường lưu trữ),
        // lệch 1 bit là giá trị khác.
        let bytes = [0x5A_u8; 32];
        assert_eq!(
            OperationIntentFingerprint::from_bytes(bytes).as_bytes(),
            bytes
        );
    }
    fn sensitive_case(kind: SensitiveOperationKind, outcome: SensitiveRecordedOutcome) -> Case {
        let space = SpaceId::from_uuid(uuid(2_000)).unwrap();
        let item = ItemId::from_uuid(uuid(2_009)).unwrap();
        let (target, action) = match kind {
            SensitiveOperationKind::DeleteSpace => (
                SensitiveOperationTarget::Space(space),
                SensitiveAction::DeleteSpace { space },
            ),
            SensitiveOperationKind::DeleteItem => (
                SensitiveOperationTarget::Item {
                    space_id: space,
                    item_id: item,
                },
                SensitiveAction::DeleteItem { space, item },
            ),
            SensitiveOperationKind::ChangeSpaceConfiguration => (
                SensitiveOperationTarget::Space(space),
                SensitiveAction::ChangeSpaceConfiguration { space },
            ),
            SensitiveOperationKind::TransferOwnership => (
                SensitiveOperationTarget::TransferOwnership {
                    space_id: space,
                    recipient: other_account(),
                },
                SensitiveAction::TransferOwnership {
                    space,
                    recipient: other_account(),
                },
            ),
        };
        make_case(
            OperationKind::Sensitive(kind),
            OperationTarget::Sensitive(target),
            Some(action),
            OperationRecordedOutcome::Sensitive(outcome),
            None,
        )
    }

    #[test]
    fn plan_commit_preserves_record_order_clock_rollback_and_full_exact_retry() {
        let case = sensitive_case(
            SensitiveOperationKind::ChangeSpaceConfiguration,
            SensitiveRecordedOutcome::Applied,
        );
        // Kế hoạch tươi không mutate; commit ghi đúng một mục.
        let mut ledger = fixture(2);
        let plan = ledger
            .plan_record(assertion(case, uuid(300_001), fp(301)), at(110))
            .unwrap();
        assert_eq!(plan.sequence(), Some(2));
        assert_eq!(format!("{plan:?}"), "AccountOperationRecordPlan(..)");
        assert_eq!(ledger.entry_count(), 1);
        assert_eq!(ledger.generation(), 2);
        assert_applied(ledger.commit_record(plan), 2);
        assert_eq!(ledger.entry_count(), 2);
        assert_eq!(ledger.generation(), 3);
        // Sổ đầy làn thường (cap 2): ghi tươi mới LedgerFull, nhưng
        // ghi lại exact vẫn AlreadyApplied qua plan sequence None.
        assert_eq!(
            ledger
                .plan_record(assertion(case, uuid(300_002), fp(301)), at(120))
                .map(|_| ()),
            Err(AccountOperationLedgerError::LedgerFull)
        );
        let plan = ledger
            .plan_record(assertion(case, uuid(300_001), fp(301)), at(120))
            .unwrap();
        assert_eq!(plan.sequence(), None);
        assert_eq!(
            ledger.commit_record(plan),
            AccountOperationLedgerOutcome::AlreadyApplied
        );
        assert_eq!(ledger.entry_count(), 2);
        // Đồng hồ lùi chặn cả ghi lại exact, qua plan lẫn record.
        assert_eq!(
            ledger
                .plan_record(assertion(case, uuid(300_001), fp(301)), at(109))
                .map(|_| ()),
            Err(AccountOperationLedgerError::ClockRollback)
        );
        assert_eq!(
            ledger.record(assertion(case, uuid(300_001), fp(301)), at(109)),
            Err(AccountOperationLedgerError::ClockRollback)
        );
        // Thứ tự lỗi cố định: cấu trúc (fingerprint 0) thắng đồng
        // hồ; đồng hồ thắng ma trận; ma trận thắng trùng UUID;
        // trùng UUID lệch trục thắng đầy trần.
        assert_eq!(
            ledger
                .plan_record(
                    assertion(
                        case,
                        uuid(300_001),
                        OperationIntentFingerprint::from_bytes([0; 32])
                    ),
                    at(109),
                )
                .map(|_| ()),
            Err(AccountOperationLedgerError::InvalidFingerprint)
        );
        let mut invalid_matrix = case;
        invalid_matrix.resulting = Some(2);
        assert_eq!(
            ledger
                .plan_record(assertion(invalid_matrix, uuid(300_001), fp(301)), at(109))
                .map(|_| ()),
            Err(AccountOperationLedgerError::ClockRollback)
        );
        assert_eq!(
            ledger
                .plan_record(assertion(invalid_matrix, uuid(300_001), fp(301)), at(120))
                .map(|_| ()),
            Err(AccountOperationLedgerError::InvalidMatrix)
        );
        assert_eq!(
            ledger
                .plan_record(assertion(case, uuid(300_001), fp(302)), at(120))
                .map(|_| ()),
            Err(AccountOperationLedgerError::OperationConflict)
        );
        assert_eq!(ledger.entry_count(), 2);
        assert_eq!(ledger.generation(), 3);
        // Generation instance trùng/lùi thắng đầy trần: thiết bị
        // resulting 7 đã ghi, UUID mới cùng instance resulting 7
        // xung đột dù sổ đã đầy.
        let device_case = valid_cases()
            .into_iter()
            .find(|c| c.kind == OperationKind::Device(DeviceOperationKind::Enroll))
            .unwrap();
        let mut ledger = fixture(2);
        assert_applied(
            ledger
                .record(assertion(device_case, uuid(300_010), fp(303)), at(110))
                .unwrap(),
            2,
        );
        assert_eq!(
            ledger
                .plan_record(assertion(device_case, uuid(300_011), fp(303)), at(120))
                .map(|_| ()),
            Err(AccountOperationLedgerError::OperationConflict)
        );
        assert_eq!(ledger.entry_count(), 2);
    }

    #[test]
    fn sensitive_no_change_recorded_matrix_only_change_space_configuration() {
        let kinds = [
            SensitiveOperationKind::DeleteSpace,
            SensitiveOperationKind::DeleteItem,
            SensitiveOperationKind::ChangeSpaceConfiguration,
            SensitiveOperationKind::TransferOwnership,
        ];
        for kind in kinds {
            assert!(outcome_matrix_valid(
                OperationKind::Sensitive(kind),
                OperationRecordedOutcome::Sensitive(SensitiveRecordedOutcome::Applied),
                None,
            ));
            assert_eq!(
                outcome_matrix_valid(
                    OperationKind::Sensitive(kind),
                    OperationRecordedOutcome::Sensitive(SensitiveRecordedOutcome::NoChangeRecorded),
                    None,
                ),
                kind == SensitiveOperationKind::ChangeSpaceConfiguration,
                "{kind:?}"
            );
            // resulting_generation họ Sensitive vẫn None kể cả
            // NoChangeRecorded.
            for outcome in [
                SensitiveRecordedOutcome::Applied,
                SensitiveRecordedOutcome::NoChangeRecorded,
            ] {
                assert!(!outcome_matrix_valid(
                    OperationKind::Sensitive(kind),
                    OperationRecordedOutcome::Sensitive(outcome),
                    Some(2),
                ));
            }
        }
        // Ba kind còn lại với NoChangeRecorded bị chối ở record,
        // nguyên trạng.
        for kind in kinds {
            if kind == SensitiveOperationKind::ChangeSpaceConfiguration {
                continue;
            }
            let mut ledger = fixture(10);
            let case = sensitive_case(kind, SensitiveRecordedOutcome::NoChangeRecorded);
            assert_eq!(
                ledger.record(assertion(case, uuid(300_100), fp(311)), at(110)),
                Err(AccountOperationLedgerError::InvalidMatrix),
                "{kind:?}"
            );
            assert_eq!(ledger.entry_count(), 1);
            assert_eq!(ledger.generation(), 2);
        }
        // ChangeSpaceConfiguration/NoChangeRecorded ghi được, tra
        // cứu exact trả đúng kết cục + resulting_generation None,
        // ghi lại exact AlreadyApplied, lệch kết cục Applied cùng
        // UUID xung đột (không ghi NoChange thành Applied).
        let mut ledger = fixture(10);
        let case = sensitive_case(
            SensitiveOperationKind::ChangeSpaceConfiguration,
            SensitiveRecordedOutcome::NoChangeRecorded,
        );
        assert_applied(
            ledger
                .record(assertion(case, uuid(300_101), fp(312)), at(110))
                .unwrap(),
            2,
        );
        match ledger.lookup(
            uuid(300_101),
            case.family,
            case.kind,
            case.target,
            fp(312),
            case.sensitive,
        ) {
            OperationLookupOutcome::ExactRetry(summary) => {
                assert_eq!(summary.sequence(), 2);
                assert_eq!(
                    summary.outcome(),
                    OperationRecordedOutcome::Sensitive(SensitiveRecordedOutcome::NoChangeRecorded)
                );
                assert_eq!(summary.resulting_generation(), None);
                assert_eq!(summary.recorded_at(), at(110));
            }
            other => panic!("expected ExactRetry, got {other:?}"),
        }
        assert_eq!(
            ledger.record(assertion(case, uuid(300_101), fp(312)), at(120)),
            Ok(AccountOperationLedgerOutcome::AlreadyApplied)
        );
        let applied_case = sensitive_case(
            SensitiveOperationKind::ChangeSpaceConfiguration,
            SensitiveRecordedOutcome::Applied,
        );
        assert_eq!(
            ledger.record(assertion(applied_case, uuid(300_101), fp(312)), at(120)),
            Err(AccountOperationLedgerError::OperationConflict)
        );
        // resulting_generation Some bị chối ở record.
        let mut with_generation = case;
        with_generation.resulting = Some(2);
        assert_eq!(
            ledger.record(assertion(with_generation, uuid(300_102), fp(312)), at(120)),
            Err(AccountOperationLedgerError::InvalidMatrix)
        );
        assert_eq!(ledger.entry_count(), 2);
        // Rehydrate: mục NoChangeRecorded hợp lệ dựng lại được; đổi
        // kind sang ba kind còn lại (đích/cặp khớp kind mới) hoặc
        // gắn resulting_generation đều InvalidRecord.
        let space = SpaceId::from_uuid(uuid(2_000)).unwrap();
        let item = ItemId::from_uuid(uuid(2_009)).unwrap();
        let expected = ExpectedAccountOperationLedgerBinding {
            account_id: ledger.account_id(),
            policy: ledger.policy(),
            generation: ledger.generation(),
        };
        let rehydrated = AccountOperationLedger::rehydrate(ledger.to_record(), expected).unwrap();
        assert_eq!(rehydrated.entry_count(), 2);
        for (kind, target, action) in [
            (
                SensitiveOperationKind::DeleteSpace,
                SensitiveOperationTarget::Space(space),
                SensitiveAction::DeleteSpace { space },
            ),
            (
                SensitiveOperationKind::DeleteItem,
                SensitiveOperationTarget::Item {
                    space_id: space,
                    item_id: item,
                },
                SensitiveAction::DeleteItem { space, item },
            ),
            (
                SensitiveOperationKind::TransferOwnership,
                SensitiveOperationTarget::TransferOwnership {
                    space_id: space,
                    recipient: other_account(),
                },
                SensitiveAction::TransferOwnership {
                    space,
                    recipient: other_account(),
                },
            ),
        ] {
            let mut record = ledger.to_record();
            record.entries[1].kind = OperationKind::Sensitive(kind);
            record.entries[1].target = OperationTarget::Sensitive(target);
            record.entries[1].sensitive_action = Some(action);
            assert_eq!(
                AccountOperationLedger::rehydrate(record, expected).map(|_| ()),
                Err(AccountOperationLedgerError::InvalidRecord),
                "{kind:?}"
            );
        }
        let mut record = ledger.to_record();
        record.entries[1].resulting_generation = Some(2);
        assert_eq!(
            AccountOperationLedger::rehydrate(record, expected).map(|_| ()),
            Err(AccountOperationLedgerError::InvalidRecord)
        );
    }
}
