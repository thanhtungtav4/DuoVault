//! Sao lưu két của tài khoản (FR-13): aggregate [`AccountVaultBackup`]
//! sở hữu đúng một câu hỏi — két của tài khoản có đang được sao lưu
//! không, tới đích mờ nào, những ảnh chụp nào còn được giữ và bản nào
//! đang được ghim cho khôi phục — và phát hiệu ứng đóng cho tầng gọi
//! thực thi cùng giao dịch. Module này **không** tuyên bố AC nào đạt
//! và không tick traceability; AC-59 chỉ là kịch bản chu kỳ mà test
//! phủ, không phải tuyên bố đạt.
//!
//! Domain **cấm** nhận token, email, tên tài khoản provider, đường
//! dẫn provider, khóa, mật khẩu két/khóa khôi phục, tên tệp, manifest
//! hay vật liệu mật mã nào vào aggregate, bản ghi, khẳng định, hiệu
//! ứng, lỗi hay log: đích sao lưu chỉ là [`BackupDestinationId`] mờ
//! phía server + loại đóng, ảnh chụp chỉ là [`VaultSnapshotId`] +
//! sequence + kích thước ciphertext/format version do khẳng định
//! server đã xác minh mang tới. Định dạng gói sao lưu, manifest,
//! mật mã, scheduler thật và provider thật đều ngoài phạm vi (không
//! mật mã sản phẩm trước G2). Aggregate cũng **không** suy
//! [`crate::account_closure::BackupDisposition`]: disposition khi
//! đóng tài khoản là khai tường minh của người dùng/tầng gọi trong kế
//! hoạch đóng, không suy từ trạng thái sao lưu ở đây.
//!
//! # Trạng thái, cấu hình, đích bất biến
//!
//! Trạng thái đóng: `NotConfigured` (genesis), `Disabled { since }`,
//! `Enabled { since }`. Cấu hình đóng [`BackupSettings`]: chế độ
//! `Manual`|`Automatic`, mạng `WifiOnly`|`CellularAllowed`, đích
//! [`BackupDestinationId`], loại đích `GoogleDrive`|`OneDrive`|
//! `ICloudDeviceOnly` (`Unknown` bị từ chối fail-closed). Cấu hình có
//! từ lần bật đầu tiên và giữ nguyên khi tắt (tắt không xóa cấu
//! hình/đích/ảnh chụp). Đích + loại đích **bất biến một khi đã có bất
//! kỳ ảnh chụp nào** (kể cả đã dọn/prune hết, suy từ sequence/watermark);
//! đổi đích chỉ được trước ảnh chụp đầu tiên, qua `configure`.
//! `configure` chỉ máy chính tin cậy + tài khoản `Active`; cấu hình
//! giống hệt khi đang `Enabled` là `NoChange` **có ghi bản ghi**,
//! không hiệu ứng. Chờ đổi email mất email cũ chặn `configure`/`start`/
//! `begin_restore` fail-closed; tắt trong chờ kiểm trục khởi tạo
//! lúc tiêu thụ grant (phía khởi tạo chặn, thiết bị chính khác qua).
//!
//! # Ảnh chụp, sequence, retention/prune
//!
//! Mỗi ảnh chụp có [`VaultSnapshotId`], `sequence` u64 do aggregate
//! cấp đơn điệu checked, không tái dùng kể cả sau dọn/prune, và
//! watermark `pruned_through_sequence`: **tiền tố liên tục đã rời
//! tập theo dõi** — mọi sequence `<=` watermark đều đã rời tập theo
//! dõi và không entry nào còn mang sequence `<=` watermark.
//! Watermark chỉ tiến tại một prune-confirm, và chỉ tiến qua các
//! sequence liên tục `watermark + 1, watermark + 2, ...` đã rời tập
//! theo dõi: prune-confirm một bản bị ghim-bỏ-qua (pin giữ bản cũ
//! hơn) hay có bản `Failed` cũ hơn xen giữa **không** nhảy watermark
//! qua entry còn lại đó — watermark đứng yên cho tới khi entry chặn
//! rời tập và một prune-confirm sau đó tiến qua tiền tố đã trống.
//! Hệ quả phải ghi rõ: watermark có thể **chậm** hơn thực tế (một
//! sequence `>` watermark có thể đã prune-confirm/dọn xong; tiền tố
//! `<=` watermark có thể gồm bản `Failed` đã dọn, không khẳng định
//! mọi sequence trong tiền tố đều prune-confirm), và tầng gọi không
//! được suy "sequence `>` watermark còn tồn tại" hay ngược lại từ
//! watermark đơn độc — binding/fingerprint chỉ đối chiếu exact giá
//! trị watermark của hàng. Chống hồi sinh không dựa vào watermark:
//! sequence mới chỉ từ `next_sequence` đơn điệu, entry đã rời tập
//! không khôi phục/dọn lại được (không còn entry), và định danh ảnh
//! chụp đã dùng bị tầng gọi khử trùng lặp vĩnh viễn (xem dưới). Xác
//! nhận xóa bản prune theo đúng thứ tự sequence tăng của các bản
//! `PrunePending` đang chờ. Trạng thái ảnh chụp đóng: `Writing { device_id }`,
//! `Complete { completed_at, ciphertext_bytes, format_version }`
//! (bytes/format dương), `Failed { failed_at, cause }` (nguyên nhân
//! đóng),
//! `PrunePending { .., marked_at }` (giữ số liệu bản hoàn tất). Tối
//! đa một `Writing` và nó mang sequence cao nhất. `PrunePending` vẫn
//! tính vào retention tới khi xác nhận xóa, nhưng không khôi phục
//! được. `Failed`/`PrunePending` chỉ rời tập theo dõi khi khẳng định
//! dọn dẹp đúng loại xác nhận; `Complete` chỉ rời qua prune. Hoàn
//! tất một bản mới prune các bản cũ nhất vượt sàn retention
//! `min_retained_complete` (chính sách truyền tường minh, sàn cứng
//! ít nhất 2, không `Default`/hằng số): đánh dấu `PrunePending` theo
//! sequence tăng, không bao giờ bản mới nhất, không bản đang ghim
//! khôi phục. Trần theo dõi ít nhất `min + 1` chặn bắt đầu bản mới
//! khi tập theo dõi đã đầy, với đúng một **đường thoát trần hạ
//! bounded**: khi tập theo dõi chạm/vượt trần hiện hành, không bản
//! `Writing`, **mọi** entry đều là `Complete` và số `Complete` vượt
//! sàn retention hiện hành, `start` được thêm đúng một `Writing`
//! vượt trần — vì `Complete` thuần không có đường dọn nào khác,
//! chặn ở đây sẽ brick sao lưu vĩnh viễn sau khi server hạ
//! sàn/trần, còn hoàn tất bản thoát đó prune xuống đúng sàn (kể cả
//! khi bản ghim bị bỏ qua: sàn cứng `>= 2` bảo đảm đủ ứng viên
//! không-mới-nhất/không-ghim), rồi xác nhận xóa các `PrunePending`
//! đưa tập theo dõi xuống `<=` trần. Entry `Failed`/`PrunePending`
//! còn tồn tại thì không thoát: chúng phải dọn trước (đường dọn
//! luôn có: `Failed` bất kỳ, `PrunePending` cũ nhất), và dọn hết
//! mà vẫn đầy thì tập còn lại là `Complete` thuần trên sàn nên
//! đường thoát mở — không trạng thái đầy nào brick. Bound chống
//! DoS: bắt đầu thường kết thúc ở `<=` trần, bắt đầu thoát kết
//! thúc ở đúng số `Complete` lịch sử `+ 1` với một `Writing` duy
//! nhất; bản thoát thất bại/hủy/tắt-hủy thành `Failed` nên lần
//! bắt đầu kế bị chặn tới khi dọn nó (không tích lũy `Failed` qua
//! đường thoát), bản thoát hoàn tất để lại `Complete` đúng sàn +
//! `PrunePending` nên cũng bị chặn tới khi dọn prune; số
//! `Complete` dưới chính sách cố định không bao giờ vượt
//! `max(lịch sử, sàn)` vì mỗi lần hoàn tất prune xuống sàn. Điều
//! kiện thoát tính từ chính sách hiện hành phía server + entry
//! đang theo dõi trong cùng giao dịch, không từ request, và không
//! nới bất kỳ cổng thẩm quyền/mạng/định danh/grant/khẳng định nào
//! khác của `start`. Chính sách là chính sách **hiện hành
//! cho thao tác mới**: đổi `min_retained_complete`/
//! `max_tracked_snapshots` phía server (§14.2) không hồi tố phán
//! lịch sử — bản ghi giữ nhiều `Complete` hơn sàn mới hạ, ít hơn sàn
//! mới nâng, hay nhiều entry theo dõi hơn trần mới hạ đều là lịch
//! sử hợp lệ; sàn/trần mới chỉ governing lần `complete`/`start`
//! tiếp theo (gồm điều kiện đường thoát trần hạ trên). Bất biến
//! retention suy từ lịch sử, không từ chính
//! sách hiện hành: đã từng đánh dấu prune (còn `PrunePending`,
//! watermark dương, hay thao tác cuối là prune-confirm) thì số bản
//! `Complete` chưa đánh dấu luôn `>= 2` (sàn cứng lịch sử) và bản
//! hoàn tất mới nhất trong `Complete`/`PrunePending` không bao giờ
//! là `PrunePending`; tối đa một bản `Complete` cũ hơn bản
//! `PrunePending` trẻ nhất (bản từng được ghim bỏ qua khi đánh dấu,
//! kể cả sau khi pin đã gỡ).
//!
//! # Tắt sao lưu qua grant §4.4 và ngoại lệ tiêu hao thứ năm
//!
//! `disable` chỉ từ `Enabled`, chỉ qua grant §4.4 `DisableBackup`
//! exact: đúng tài khoản, đúng thiết bị máy chính trong ảnh chụp,
//! phương thức mật khẩu két/sinh trắc tập hiện tại, nghĩa vụ rỗng,
//! cờ thử lại đổi email `false`, UUID grant trùng thao tác, cửa sổ
//! chứa `now` không vượt trần nhỏ hơn trong hai trần chính sách
//! ([`VaultBackupPolicy`] và
//! [`crate::sensitive_action::SensitiveActionPolicy`]). Bản `Writing`
//! đang dở thành `Failed { CancelledByDisable }` kèm hiệu ứng dọn;
//! bản hoàn tất/cấu hình/đích không bị đụng. Thử lại exact còn là
//! thao tác cuối trình grant tươi cùng UUID nhận `AlreadyApplied`
//! không tiêu hao lại [`crate::ids::SensitiveOperationId`] — **ngoại
//! lệ tiêu hao thứ năm** (bản đầy đủ ở [`crate::ids`]/
//! [`crate::sensitive_action`]).
//!
//! # Bắt đầu/hoàn tất/thất bại/dọn dẹp
//!
//! `start` chỉ khi `Enabled`, máy chính tin cậy, `Active`, không bản
//! `Writing` khác, chưa chạm trần theo dõi hoặc đủ điều kiện đường
//! thoát trần hạ bounded (mọi entry `Complete` trên sàn retention,
//! xem mục retention), mạng quan sát khớp cấu
//! hình (`WifiOnly` đòi `Wifi`, quan sát `Unknown` bị từ chối),
//! định danh ảnh chụp chưa từng dùng trong tập theo dõi/thao tác cuối
//! (tầng gọi khử trùng lặp vĩnh viễn phần còn lại). `complete` chỉ
//! `Writing -> Complete` qua [`VerifiedBackupCompletionAssertion`]
//! gắn exact tài khoản/thiết bị/ảnh chụp/sequence/bytes/format/thao
//! tác/`expected_generation`; format thấp hơn bản hoàn tất mới nhất
//! bị từ chối. `fail` là đường hệ thống nội bộ (tài khoản
//! `Active`|`Inactive`, cấm endpoint người dùng); `abort` là máy
//! chính `Active` hủy bản đang ghi. `confirm_cleanup` qua
//! [`BackupCleanupAssertion`] phân biệt `IncompleteCleanup` (bản
//! `Failed`) với `PrunedSnapshotDeletion` (bản `PrunePending`, đúng
//! bản cũ nhất đang chờ prune).
//!
//! # Khôi phục có ghim (pin), cổng máy chính, chống rollback
//!
//! Luồng mất máy chính (CTO D1–D3): máy phụ sẵn có hoặc enroll bằng
//! khóa khôi phục → thu hồi máy chính cũ → `begin_restore` →
//! `complete_restore` vào vùng cách ly (quarantine) trên máy đích →
//! promote `BackupRestore` ở [`crate::device_registry`] → chỉ sau
//! promote mới kích hoạt két trên máy đích. `begin_restore` mới chỉ
//! cho đích `TrustedPrimary`, hoặc đích `TrustedSecondary` khi thiết
//! bị tại con trỏ máy chính đã `Revoked`
//! ([`VaultBackupSnapshot::primary_trust`], suy từ sổ thiết bị cùng
//! giao dịch); máy phụ + máy chính cũ còn hoạt động bị
//! `RestorePrimaryStillActive`, không ghim. `complete_restore` kiểm
//! lại cổng đó sau exact-retry/TTL (chối thì pin giữ, không ghi);
//! `abort_restore` không bị cổng máy chính. Ảnh chụp thẩm quyền phải
//! nhất quán: presenter máy chính đòi `primary_trust`
//! `TrustedPrimary`, presenter máy phụ chỉ nhận `TrustedPrimary`
//! hoặc `Revoked`, lệch là `SnapshotMismatch`; đường hệ thống bỏ qua
//! trục máy chính. Exact-retry begin/complete không bị cổng mới
//! chặn ngược, kể cả sau khi máy đích đã promote thành máy chính.
//! Mật khẩu két chỉ khôi phục được trên máy đích đã tin cậy
//! (chính, hoặc phụ khi máy chính cũ `Revoked`); máy chưa tin cậy/
//! lạ và ca mất máy duy nhất chỉ-có-mật-khẩu đều fail-closed, không
//! enroll/revoke/promote bằng mật khẩu trên máy chưa tin cậy.
//!
//! `begin_restore` chỉ từ bản `Complete`, format không vượt trần ứng
//! dụng tầng gọi truyền, một pin duy nhất, tài khoản `Active`, thiết
//! bị đích có mặt và tin cậy, **không** đòi `Enabled` (khôi phục
//! được khi `Disabled`), chờ đổi email mất email cũ chặn. Chống
//! rollback (CTO D4): chỉ bản `Complete` sequence cao nhất, hoặc bản
//! mà mọi `Complete` cao hơn đã marker không dùng được
//! ([`AccountVaultBackup::restore_unusable_sequences`], tăng nghiêm
//! ngặt, chỉ sequence `Complete` đang theo dõi) do hoàn tất khôi
//! phục `MissingData`/`IntegrityMismatch` đã ghi; ngoài ra
//! `RestoreSnapshotSuperseded`, không ghim. Bản đã marker begin lại
//! được nếu là mới nhất hoặc mọi bản cao hơn đều marker.
//! `KeyUnavailable`/`Unknown`, abort, pin hết TTL và format vượt
//! trần **không** mở fallback. Backup mới complete đóng fallback cũ
//! (xóa mọi marker trong cùng mutation); bản marker bị prune sang
//! `PrunePending`/cleanup xác nhận thì marker mất cùng entry.
//! `begin_restore` vẫn được khi đang có bản `Writing` (bản đang ghi
//! chưa phải bằng chứng rollback), nhưng `complete_restore` kiểm
//! lại điều kiện chống rollback sau exact-retry/TTL/cổng máy chính
//! và **trước kết luận**: bản `Writing` đã complete giữa
//! begin–complete thành `Complete` sequence cao hơn pin chưa marker
//! thì `RestoreSnapshotSuperseded`, pin giữ, không ghi — kể cả kết
//! luận `MissingData`/`IntegrityMismatch` của bản cũ cũng không ghi
//! marker. Promote sao lưu kiểm lại độ tươi cùng giao dịch promote
//! (trục freshness ở [`crate::device_registry`]): tầng gọi mint ba
//! trục từ [`AccountVaultBackup::restore_promotion_freshness`] trên
//! chính aggregate này trong cùng giao dịch promote, chỉ mint khi
//! helper trả Ok (chính sequence không có marker), không chép từ
//! request/biên nhận cũ; còn bản `Writing` hoặc bản `Complete` mới
//! hơn chưa marker thì promote bị chặn, fallback hợp lệ (mọi bản
//! mới hơn đã marker, không `Writing`) vẫn promote được.
//! Khẳng định khóa khôi phục [`VerifiedRestoreKeyAssertion`] loại
//! đóng `VaultPassword`|`RecoveryKey` gắn exact tài khoản/thiết bị
//! đích/ảnh chụp/sequence/thao tác/`expected_generation`; domain
//! không giữ mật khẩu/khóa nào. Pin là pin **một lần thử** TTL chính
//! sách ≤30 ngày (CTO D7), không phải retention pin và không gia hạn:
//! giữ thao tác/thiết bị đích/loại khóa/mốc bắt đầu, hết hạn chỉ qua
//! `observe_time` (kèm hiệu ứng audit) với elapsed
//! `now - started_at >= TTL` tính bằng `i128` (đúng mốc hết hạn là
//! đã hết), cùng ngữ nghĩa cho hoàn tất/hủy, không tràn `i64` ở mốc
//! cực trị. Tầng gọi **không cấp ciphertext/manifest tải về trước
//! khi pin `Applied`** đã ghi cùng giao dịch.
//!
//! `complete_restore` đòi khẳng định kết luận
//! [`RestoreCompletionAssertion`] gắn exact pin/entry (thao tác bắt
//! đầu, loại khóa của pin, bytes/format entry `Complete`, digest
//! manifest mờ khác 0 — thuật toán manifest/digest là G2) trong cửa
//! sổ trần chính sách. `Verified` gỡ pin và **xóa marker của chính
//! sequence đó** nếu bản từng bị marker rồi khôi phục lại thành
//! công (marker cũ không sống qua lần `Verified`: bản cũ hơn lại bị
//! bản này chặn rollback), phát
//! `Audit(RestoreCompleted)` + `VaultRestoreVerified` mang chuỗi
//! exact ảnh chụp/sequence/thiết bị đích/loại khóa/thao tác
//! begin/thao tác complete/digest manifest cho promote đối chiếu
//! (CTO D5). `MissingData`/`IntegrityMismatch` là thao tác **ghi**:
//! gỡ pin, marker sequence, `generation` tăng, chỉ
//! `Audit(RestoreFailed)`, không `VaultRestoreVerified`; fingerprint
//! ghi conclusion nên exact-retry phải trùng conclusion, khác là
//! xung đột. `KeyUnavailable` bị từ chối phân biệt nội bộ và
//! `Unknown` fail-closed như khẳng định lệch; cả hai giữ pin, không
//! ghi, không marker. Ra ngoài mọi lỗi vẫn `public_code` generic.
//! `abort_restore` đúng thiết bị đích gỡ pin không khẳng định kết
//! luận. Máy đích bị thu hồi giữa chừng không brick pin tới hết
//! TTL: `cancel_restore_pin_revoked_device` cho presenter tin cậy
//! (chính/phụ) **khác** máy pin gỡ pin khi trục `pin_device_trust`
//! tường minh — suy từ sổ thiết bị cùng giao dịch, cấm chép từ
//! request — là `Revoked`; presenter là chính máy pin hoặc trục đó
//! không phải `Revoked` đều bị chối, và đường này **không** mở
//! abort thường cho máy phụ khi pin còn sống. Tầng gọi gọi đường
//! hủy này cùng giao dịch thu hồi máy pin hoặc sau đó; audit vẫn
//! `RestoreAborted`, fingerprint riêng ghi presenter/máy pin để
//! exact-retry/xung đột/rehydrate nhất quán. Bản
//! dở/`Failed`/`PrunePending` không khôi phục được; không
//! khẳng định khóa thì không khôi phục. Bản ghi pin/fingerprint cũ
//! thiếu loại khóa/trục kết luận/marker không migration ở domain
//! thuần — schema draft đồng bộ khi G1 chốt lưu trữ.
//!
//! `VaultRestoreVerified` **không phải bằng chứng chuyển máy chính**
//! và không tự nó cấp quyền kích hoạt bản két đã khôi phục: không
//! dời con trỏ máy chính, không thu hồi máy chính cũ, không cấp
//! khóa két, không thay thế bằng chứng promote của
//! [`crate::device_registry`] (FR-02a). Nghĩa vụ tầng gọi, đóng
//! fail-closed: bản khôi phục nằm **quarantine** trên máy đích, chỉ
//! kích hoạt sau promote `BackupRestore` thành công với khẳng định
//! tươi đúng loại khóa đã khôi phục + biên nhận exact chuỗi D5 trong
//! hạn 30 ngày nửa mở từ mốc hoàn tất khôi phục; không promote
//! được/không dự định promote/hết hạn thì **xóa bản khôi phục
//! quarantine/thử** và không kích hoạt, chống hai két song song.
//! Nghi lộ vật liệu theo H5 vẫn áp dòng chặt nhất (mất máy mặc định
//! coi DEK/VMK-wrap có thể đã mở trừ chứng minh ngược kiểm chứng
//! được ở G2; xoay epoch/DEK + mã hóa lại/purge hoặc giữ `Locked`,
//! purge thắng pin): khôi phục/promote không tự mở khóa nghi lộ và
//! không khóa thuật toán crypto trước G2.
//!
//! # Hiệu ứng đóng, thứ tự cố định, đúng một lần
//!
//! Audit luôn đầu. `configure` bật/đổi: `Audit(Configured)`.
//! `disable`: `Audit(Disabled)`, `CancelScheduledBackup`,
//! `CleanupIncompleteSnapshot` (nếu có bản dở bị hủy),
//! `NotifyOwnerSecurityEvent(BackupDisabled)`. `start`:
//! `Audit(SnapshotStarted)`. `complete`: `Audit(SnapshotCompleted)`,
//! `DeletePrunedSnapshot` theo sequence tăng,
//! `NotifyOwner(BackupCompleted)`. `fail`/`abort`:
//! `Audit(SnapshotFailed)`, `CleanupIncompleteSnapshot`,
//! `NotifyOwner(BackupFailed)`. `confirm_cleanup`:
//! `Audit(CleanupConfirmed)`. `begin_restore`:
//! `Audit(RestoreStarted)`. `complete_restore` `Verified`:
//! `Audit(RestoreCompleted)`, `VaultRestoreVerified`; kết luận
//! `MissingData`/`IntegrityMismatch` đã ghi: chỉ
//! `Audit(RestoreFailed)`.
//! `abort_restore`/`cancel_restore_pin_revoked_device`:
//! `Audit(RestoreAborted)`. `observe_time` hết hạn
//! pin: `Audit(RestorePinExpired)` có ghi bản ghi; không pin/chưa
//! hết hạn là `NoChange` **không ghi**: không đổi `generation`, mốc
//! sự kiện cuối hay thao tác cuối, không hiệu ứng — quan sát chen
//! giữa không giết khẳng định/grant đang bay (cửa sổ/`expected_
//! generation` của chúng không đổi) và không phá thử lại exact của
//! thao tác cuối trước đó (kể cả ngoại lệ tiêu hao thứ năm của
//! `disable`). `NoChange`/`AlreadyApplied` không hiệu ứng; riêng
//! `configure` giống hệt là `NoChange` có ghi như trên.
//!
//! # Thứ tự kiểm cố định
//!
//! Mọi mutation kiểm đúng thứ tự: chính sách hợp lệ → đồng hồ đơn
//! điệu (`now` không trước mốc sự kiện cuối, kể cả thử lại) → ảnh
//! chụp khớp aggregate → thẩm quyền đường (tài khoản/hạn chế/thiết
//! bị; `Unknown` fail-closed; đường hệ thống hoàn tất/thất bại/dọn
//! dẹp/quan sát chấp nhận `Active`|`Inactive`) → nhận diện thử
//! lại/xung đột → gắn kết exact grant/khẳng định **trước** cửa sổ →
//! độ dài cửa sổ checked không vượt trần → `observed_at <= now <
//! valid_until` và không quan sát trước mốc sự kiện cuối → pha trạng
//! thái. `generation`/sequence/độ dài cửa sổ đều checked, tràn
//! fail-closed. [`VaultBackupPolicy`] truyền tường minh, không
//! `Default`: trần cửa sổ khẳng định thuộc `1..=300`
//! ([`crate::cto_policy::AUTH_ASSERTION_WINDOW_SECS`], CTO bổ sung),
//! `min_retained_complete >= 2`, `max_tracked_snapshots >= min + 1`,
//! TTL pin dương; sàn bản/trần snapshot/TTL pin đã chốt CTO-BACKUP-01
//! (hằng ở [`crate::cto_policy`], `validate` thực thi mọi trần ở mọi
//! mutation + rehydrate, trước hàng rào rehydrate).
//!
//! # Idempotency
//!
//! Mọi mutation mang [`VaultBackupOperationId`]; aggregate nhớ một
//! thao tác cuối + fingerprint đóng mọi trục (loại, thiết bị/phương
//! thức/cấu hình/ảnh chụp/sequence/bytes/format/mạng/nguyên nhân/
//! loại dọn/loại khóa/conclusion hoàn tất khôi phục/trần format ứng dụng/tập prune/digest
//! manifest, trạng thái +
//! cấu hình + sequence kế + watermark kết quả, `generation` nền/kết
//! quả). Thử lại exact còn là thao tác cuối nhận kết cục đã ghi
//! (`AlreadyApplied`, hoặc `NoChange` nếu lần đầu là `NoChange`),
//! không hiệu ứng, chỉ sau ảnh chụp hiện tại + grant/khẳng định tươi
//! đúng mọi trục (`expected_generation` bằng `generation` hiện tại);
//! khác trục là xung đột. Tầng gọi khử trùng lặp vĩnh viễn
//! `(account_id, operation UUID)` chặn A-B-A và không tái dùng UUID
//! giữa các không gian định danh thao tác cùng tài khoản. Khẳng
//! định/grant trình là cháy kể cả khi bị từ chối; bị từ chối không
//! tiêu hao định danh thao tác, thử lại tươi cùng UUID được. Ngoại
//! lệ ghi duy nhất là `observe_time` không hết hạn: `NoChange`
//! không ghi nên không thành thao tác cuối và không tiêu hao định
//! danh trong aggregate — tầng gọi không ghi CAS/audit/outbox/khử
//! trùng lặp tiêu hao cho lượt `NoChange` đó; trình lại đúng UUID
//! đó cho `observe_time` vẫn `NoChange` khi pin chưa hết hạn và sẽ
//! ghi hết hạn đúng một lần khi TTL đã qua (thử lại exact sau khi đã
//! ghi hết hạn nhận `AlreadyApplied`), nhưng UUID đã trình cho quan
//! sát không bao giờ tái dùng cho loại thao tác/không gian định
//! danh khác. Fingerprint `ObserveTime` trong bản ghi vì vậy luôn
//! mang pin đã hết hạn; bản ghi khai quan sát `NoChange` là bất khả
//! thi.
//!
//! # Dựng lại từ bản ghi
//!
//! [`AccountVaultBackup::to_record`]/`AccountVaultBackup::rehydrate`
//! đối chiếu hàng rào kỳ vọng độc lập
//! [`ExpectedVaultBackupBinding`] (tài khoản, đích + loại đích,
//! `generation`, sequence kế, watermark) suy từ hàng sao lưu trong
//! CSDL, không chép từ bản ghi/request, kèm chính sách + `now`.
//! Chính sách trình khi dựng lại chỉ được kiểm hợp lệ nội tại (sàn
//! cứng/trần/dương): giá trị `min_retained_complete`/
//! `max_tracked_snapshots`/TTL/trần cửa sổ hiện hành **không** phán
//! lịch sử, nên cùng một bản ghi thật dựng lại được dưới sàn/trần
//! đã nâng hay đã hạ phía server (§14.2); sàn retention/trần theo
//! dõi của lịch sử suy từ bằng chứng trong bản ghi (entry, sequence
//! kế, watermark, fingerprint), không chốt policy bất biến vào
//! binding. Bản ghi bất khả thi fail-closed: `generation` 0,
//! fingerprint `resulting_generation` khác exact `generation` bản
//! ghi, dưới sàn `generation` tính từ bằng chứng (genesis + cấu
//! hình + mỗi sequence đã cấp một lần bắt đầu + mỗi entry đã kết
//! thúc/mất tích một lần kết thúc, entry mất tích thêm một lần xác
//! nhận dọn, pin/chu kỳ khôi phục/bản `Complete` bị ghim-bỏ-qua,
//! tắt/bật lại suy từ trạng thái/nguyên nhân), sequence trùng/
//! không sắp xếp/vượt sequence kế/`<=` watermark còn entry, hơn
//! một `Writing`/`Writing` không phải sequence đã cấp cao nhất,
//! `Complete` bytes/format 0 hoặc hoàn tất trước bắt đầu, retention
//! lịch sử vỡ (có `PrunePending`/watermark dương/prune-confirm mà
//! `Complete` chưa đánh dấu `< 2`, bản hoàn tất mới nhất là
//! `PrunePending`, hơn một `Complete` cũ hơn `PrunePending` trẻ
//! nhất), pin không trỏ bản `Complete` tồn tại, fingerprint trục
//! kết quả lệch state/entry (cấu hình của `Configure`, thiết bị của
//! `Start`, ảnh chụp tồn tại/trạng thái của `ConfirmCleanup`/
//! `CompleteRestore`/`AbortRestore`/quan sát hết hạn, kết cục
//! `NoChange` ngoài `Configure`), trạng thái/cấu hình/ảnh chụp mâu
//! thuẫn, mốc sự kiện cuối trước tạo/sau `now`. Marker không dùng
//! được phải tăng nghiêm ngặt, khác 0, chỉ trỏ `Complete` đang theo
//! dõi (không vào [`ExpectedVaultBackupBinding`]); fingerprint
//! complete-restore conclusion `KeyUnavailable`/`Unknown` bất khả
//! thi, conclusion failure đòi pin rỗng + marker chứa sequence,
//! conclusion `Verified` đòi marker **không** chứa sequence đó
//! (Verified đã xóa marker của chính nó), fingerprint hủy pin máy
//! thu hồi đòi pin rỗng + presenter khác máy pin, thao tác cuối
//! begin sequence `S` đòi mọi `Complete` cao hơn `S`
//! đã marker, thao tác cuối backup complete đòi marker rỗng (backup
//! mới đóng fallback), và sàn `generation` tính mỗi marker một chu
//! kỳ begin+complete-failure không đếm trùng marker của failure
//! cuối/bản ghim-bỏ-qua, không bao giờ dưới sàn cũ. Sàn chỉ chứng minh
//! số lần ghi tối thiểu, không toàn bộ lịch sử.
//!
//! Đích tiêu thụ khử trùng lặp: sổ
//! [`crate::operation_ledger::AccountOperationLedger`] của tài
//! khoản, họ `VaultBackup` (tắt cặp `DisableBackup`; hủy pin máy
//! thu hồi dùng kind `AbortRestore`; cấu hình
//! giống hệt `NoChange` có ghi bản ghi cũng ghi sổ; quan sát không
//! hết hạn `NoChange` không ghi sổ; `Create` genesis không mục
//! riêng) — tra trước thao tác, ghi sau kết cục đã ghi trong cùng
//! giao dịch; ngoại lệ tắt exact trình grant tươi nhận
//! `ExactRetry` từ sổ, không ghi lại. Module này không đổi hành
//! vi/API vì đích đó.
//!
//! # Bất biến phía tầng gọi
//!
//! Mọi giá trị thẩm quyền (ảnh chụp, độ tin cậy thiết bị chỉ qua
//! [`crate::device_registry::AccountDeviceRegistry::trust_state`] là
//! nguồn duy nhất, hạn chế, mạng quan sát, `now`, hàng rào kỳ vọng,
//! chính sách sao lưu/nhạy cảm, trần format ứng dụng)
//! suy từ CSDL/cấu hình server cùng giao dịch, không từ
//! request/đồng hồ khách;
//! phiên chỉ-OTP không bao giờ thành máy chính/thiết bị tin cậy. Chỉ
//! mint khẳng định sau server xác minh thật (hoàn tất ghi ciphertext
//! xong ở đích, dọn dẹp đã xóa thật, khóa khôi phục/mật khẩu két đã
//! thẩm định, hoàn tất khôi phục đã tải đủ/kiểm toàn vẹn/mở khóa
//! trên thiết bị đích — cơ chế G2), `observed_at` là giờ server xác
//! minh.
//! Ghi CAS `generation` + audit + outbox hiệu ứng đúng một lần trong
//! một giao dịch; người nhận thông báo chốt lúc sự kiện, khử trùng
//! lặp thông báo theo (tài khoản, thao tác, loại); scheduler chỉ bắt
//! đầu khi [`AccountVaultBackup::backup_due`] đúng và vẫn qua
//! `start` (domain không tự chạy lịch, không suy disposition đóng
//! tài khoản). Aggregate/bản ghi/khẳng định/fingerprint/hiệu ứng/kết
//! cục không `Clone`/`Copy`/`Default`/`Serialize`/cache qua request;
//! `Debug` đã che mọi định danh/giá trị, ra ngoài chỉ `public_code`
//! generic duy nhất `vault.backup_not_available`, rate-limit endpoint
//! sao lưu/khôi phục/nộp khẳng định. `VaultRestoreVerified` không
//! phải bằng chứng chuyển máy chính: promote máy phụ chỉ qua
//! [`crate::device_registry`] khi máy chính cũ đã `Revoked`, khẳng
//! định tươi đúng loại khóa khôi phục (mật khẩu két chỉ trên máy
//! phụ tin cậy; máy chưa tin cậy fail-closed) + biên nhận exact
//! chuỗi D5 trong hạn promote; chưa promote thì bản khôi phục ở
//! quarantine, không kích hoạt, không promote thì xóa bản
//! quarantine/thử chống hai két (mục Khôi phục). Điểm chờ Smith
//! đóng fail-closed còn lại: khoảng sao lưu tự động, người
//! nhận/nội dung thông báo, iCloud chỉ-thiết-bị và disposition đóng
//! tài khoản tương ứng, format/manifest/mật mã G2; cổng máy
//! phụ/mật khẩu promote/rollback D1–D7 đã chốt CTO, không còn chờ
//! Smith.
//!
//! ```compile_fail
//! use duovault_domain::vault_backup::VaultBackupPolicy;
//! let _policy = VaultBackupPolicy::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::vault_backup::AccountVaultBackup;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<AccountVaultBackup>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::vault_backup::VerifiedRestoreKeyAssertion;
//! let _assertion = VerifiedRestoreKeyAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::vault_backup::AccountVaultBackupRecord;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<AccountVaultBackupRecord>();
//! ```
//!
//! # Tripwire visibility `rehydrate`/`from_storage` đã thu hẹp
//!
//! `VaultSnapshotRecordEntry::from_storage` (arity 11),
//! `AccountVaultBackupRecord::from_storage` (arity 13),
//! `AccountVaultBackup::rehydrate` (arity 4)
//! đã thu xuống `pub(crate)` (cặp record/aggregate
//! cùng mức khi có cặp): caller hợp lệ ngoài crate hiện
//! không có. Mỗi block `compile_fail` dưới đây gọi đúng
//! tên + arity đó từ crate ngoài bằng `todo!()`; nó chỉ đỏ
//! (doctest fail) khi đúng tên/arity/receiver đó tái xuất
//! hiện gọi được từ ngoài crate. Disclaimer trung thực:
//! doctest từ crate ngoài không phân biệt hàm vắng
//! mặt/private/`pub(crate)`/`cfg(test)` — mọi dạng đều
//! không gọi được từ ngoài nên xanh như nhau, không pin mức
//! visibility nội bộ; tripwire không chặn rename/tên khác,
//! arity khác, `From`/free function/trait method/impl,
//! receiver khác hay wrapper ở nơi khác, và không chứng
//! minh không còn đường forge nào khác. Mức thu hẹp dựa vào
//! visibility + review + grep inventory, không dựa riêng
//! doctest. Re-widen protocol: chỉ mở lại `pub` khi có
//! caller hợp lệ ngoài crate do adapter wiring thật, ghi rõ
//! caller/lý do trong residual doc, gỡ/điều chỉnh tripwire
//! tương ứng trong cùng thay đổi, giữ cặp record/aggregate
//! cùng mức và review lại; không mở vì tiện test/fixture.
//!
//! ```compile_fail
//! use duovault_domain::vault_backup::VaultSnapshotRecordEntry;
//! let _ = VaultSnapshotRecordEntry::from_storage(
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(),
//! );
//! ```
//!
//! ```compile_fail
//! use duovault_domain::vault_backup::AccountVaultBackupRecord;
//! let _ = AccountVaultBackupRecord::from_storage(
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(),
//! );
//! ```
//!
//! ```compile_fail
//! use duovault_domain::vault_backup::AccountVaultBackup;
//! let _ = AccountVaultBackup::rehydrate(
//!     todo!(), todo!(), todo!(), todo!(),
//! );
//! ```
//!
//! # Tripwire visibility mint đã thu hẹp (đợt narrow 48 hàm, Tier A/B)
//!
//! `AccountVaultBackup::create`, `VaultBackupSnapshot::new`,
//! `VerifiedBackupCompletionAssertion::from_server_verification`,
//! `BackupCleanupAssertion::from_server_verification`,
//! `VerifiedRestoreKeyAssertion::from_server_verification`,
//! `RestoreCompletionAssertion::from_server_verification` đã thu xuống
//! `pub(crate)`: caller hợp lệ ngoài crate hiện không có; chỉ nội bộ
//! domain (gồm domain test) gọi. Không blanket-seal, không
//! feature/re-export mở lại. Mỗi block `compile_fail` dưới đây là một
//! path-expression đúng tên hàm đó từ crate ngoài (doctest là external
//! crate nên bắt visibility): nếu mutation mở lại `pub`, path resolve
//! được và block biên dịch thành công, doctest `compile_fail` sẽ đỏ.
//! Disclaimer blindness trung thực: doctest không phân biệt hàm vắng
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
//! Residual: khẳng định sao lưu/chuyển két ở module khác vẫn theo
//! inventory residual ở doc lib; đợt này chỉ thu các hàm liệt kê trên.
//!
//! ```compile_fail
//! let _ = duovault_domain::vault_backup::AccountVaultBackup::create;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::vault_backup::VaultBackupSnapshot::new;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::vault_backup::VerifiedBackupCompletionAssertion::from_server_verification;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::vault_backup::BackupCleanupAssertion::from_server_verification;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::vault_backup::VerifiedRestoreKeyAssertion::from_server_verification;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::vault_backup::RestoreCompletionAssertion::from_server_verification;
//! ```

use std::fmt;

use thiserror::Error;

use crate::ids::{
    AccountId, BackupDestinationId, DeviceId, VaultBackupOperationId, VaultSnapshotId,
};
use crate::invite::UnixSeconds;
use crate::lease::AccountState;
use crate::sensitive_action::{
    AccountRestriction, DeviceTrustState, GrantSessionBinding, ReauthenticationMethod,
    SensitiveAction, SensitiveActionDenial, SensitiveActionGrant, SensitiveActionPolicy,
    check_restriction_at_consume,
};

const PUBLIC_CODE: &str = "vault.backup_not_available";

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

/// Chính sách sao lưu két do tầng gọi truyền tường minh. Sàn bản
/// hoàn chỉnh, trần snapshot theo dõi (cấu hình tối đa
/// [`crate::cto_policy::BACKUP_MAX_CONFIGURED_COPIES`] bản hoàn
/// chỉnh + 1 bản đang ghi), TTL pin tối đa
/// [`crate::cto_policy::BACKUP_PIN_MAX_SECS`] và trần cửa sổ khẳng
/// định [`crate::cto_policy::AUTH_ASSERTION_WINDOW_SECS`] 300 giây
/// đã chốt (CTO-BACKUP-01/CTO-AUTH-01, CTO bổ sung; constructor
/// [`VaultBackupPolicy::cto_with`] chỉ nhận snapshot/pin, điền trần
/// khẳng định 300); không `Default`; mọi mutation kiểm hợp lệ đầu
/// tiên: trần cửa sổ khẳng định thuộc `1..=300`, sàn
/// retention `min_retained_complete >= 2` (sàn cứng: một bản duy nhất
/// không bao giờ đủ để prune an toàn), trần theo dõi
/// `max_tracked_snapshots >= min_retained_complete + 1` (còn chỗ ghi
/// bản mới trước khi prune ở trạng thái thường; lịch sử `Complete`
/// thuần trên sàn sau khi hạ trần dùng đường thoát bounded ở doc
/// module), `min_retained_complete` không vượt trần bản cấu hình
/// CTO, `max_tracked_snapshots` không vượt trần đó + 1, TTL pin
/// dương và không vượt trần CTO — `validate` thực thi ở mọi
/// mutation và rehydrate (trước hàng rào), phủ struct-literal/gán
/// lại trường `pub`/thử lại exact.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct VaultBackupPolicy {
    pub max_assertion_window_seconds: i64,
    pub min_retained_complete: u32,
    pub max_tracked_snapshots: u32,
    pub restore_pin_ttl_seconds: i64,
}

impl VaultBackupPolicy {
    fn validate(self) -> Result<(), VaultBackupError> {
        if self.max_assertion_window_seconds <= 0
            || self.max_assertion_window_seconds > crate::cto_policy::AUTH_ASSERTION_WINDOW_SECS
            || self.min_retained_complete < crate::cto_policy::BACKUP_MIN_COMPLETE_COPIES
            || self.min_retained_complete > crate::cto_policy::BACKUP_MAX_CONFIGURED_COPIES
            || self
                .min_retained_complete
                .checked_add(1)
                .is_none_or(|floor| self.max_tracked_snapshots < floor)
            || self.max_tracked_snapshots > crate::cto_policy::BACKUP_MAX_CONFIGURED_COPIES + 1
            || self.restore_pin_ttl_seconds <= 0
            || self.restore_pin_ttl_seconds > crate::cto_policy::BACKUP_PIN_MAX_SECS
        {
            return Err(VaultBackupError::InvalidPolicy);
        }
        Ok(())
    }
}

/// Chế độ sao lưu đóng.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum BackupMode {
    Manual,
    Automatic,
}

/// Chính sách mạng khi ghi sao lưu, đóng.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum BackupNetworkPolicy {
    WifiOnly,
    CellularAllowed,
}

/// Loại đích sao lưu đóng. `Unknown` là đầu vào không khẳng định
/// được và luôn bị từ chối fail-closed.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum BackupDestinationKind {
    GoogleDrive,
    OneDrive,
    /// iCloud chỉ thiết bị truy cập được: server không xóa hộ được
    /// (disposition đóng tài khoản tương ứng chờ Smith, domain không
    /// suy disposition từ loại này).
    ICloudDeviceOnly,
    Unknown,
}

/// Mạng quan sát được tại thời điểm bắt đầu ghi, do server/thiết bị
/// tin cậy khẳng định qua tầng gọi. `Unknown` bị từ chối fail-closed.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum BackupNetworkObservation {
    Wifi,
    Cellular,
    Unknown,
}

/// Cấu hình sao lưu đóng. Đích chỉ là định danh mờ phía server +
/// loại đóng: không email/tên tài khoản/đường dẫn provider/token.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct BackupSettings {
    pub mode: BackupMode,
    pub network: BackupNetworkPolicy,
    pub destination: BackupDestinationId,
    pub destination_kind: BackupDestinationKind,
}

/// Trạng thái sao lưu đóng, không terminal. `since` là mốc vào trạng
/// thái hiện tại phía server.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum VaultBackupState {
    NotConfigured,
    Disabled { since: UnixSeconds },
    Enabled { since: UnixSeconds },
}

/// Loại trạng thái phẳng cho bản ghi lưu trữ: tách `since` thành
/// trường riêng để bản ghi hỏng biểu diễn được và bị dựng lại từ
/// chối.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum VaultBackupStateKind {
    NotConfigured,
    Disabled,
    Enabled,
}

/// Nguyên nhân đóng của một bản sao lưu thất bại.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum SnapshotFailureCause {
    UploadInterrupted,
    ProviderUnavailable,
    /// Bản đang ghi bị hủy bởi tắt sao lưu qua grant §4.4.
    CancelledByDisable,
    /// Máy chính chủ động hủy bản đang ghi.
    AbortedByOwner,
    /// Không phân loại được. Fail-closed: trình qua `fail` bị từ
    /// chối, không ghi vào bản ghi.
    Unknown,
}

/// Trạng thái đóng của một ảnh chụp két. Không manifest/khóa/tên
/// tệp/đường dẫn: chỉ mốc thời gian, kích thước ciphertext và
/// format version do khẳng định server mang tới.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum VaultSnapshotState {
    Writing {
        device_id: DeviceId,
    },
    Complete {
        completed_at: UnixSeconds,
        ciphertext_bytes: u64,
        format_version: u32,
    },
    Failed {
        failed_at: UnixSeconds,
        cause: SnapshotFailureCause,
    },
    /// Đã đánh dấu prune, chờ xác nhận xóa ở đích: vẫn tính
    /// retention, không khôi phục được, giữ số liệu bản hoàn tất.
    PrunePending {
        completed_at: UnixSeconds,
        ciphertext_bytes: u64,
        format_version: u32,
        marked_at: UnixSeconds,
    },
}

/// Loại trạng thái ảnh chụp phẳng cho bản ghi lưu trữ.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum VaultSnapshotStateKind {
    Writing,
    Complete,
    Failed,
    PrunePending,
}

/// Một ảnh chụp két đang được theo dõi. Trường riêng tư, `Debug` đã
/// che; chỉ aggregate tạo/sửa.
pub struct VaultSnapshotEntry {
    id: VaultSnapshotId,
    sequence: u64,
    started_at: UnixSeconds,
    state: VaultSnapshotState,
}

impl VaultSnapshotEntry {
    #[must_use]
    pub const fn id(&self) -> VaultSnapshotId {
        self.id
    }

    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    #[must_use]
    pub const fn started_at(&self) -> UnixSeconds {
        self.started_at
    }

    #[must_use]
    pub const fn state(&self) -> VaultSnapshotState {
        self.state
    }

    const fn is_complete(&self) -> bool {
        matches!(self.state, VaultSnapshotState::Complete { .. })
    }

    /// Entry `Complete` khớp exact bytes/format đã khẳng định/ghi
    /// (hoàn tất khôi phục AC-26 và đối chiếu fingerprint khi
    /// rehydrate dùng chung một định nghĩa).
    const fn is_complete_with(&self, ciphertext_bytes: u64, format_version: u32) -> bool {
        matches!(
            self.state,
            VaultSnapshotState::Complete {
                ciphertext_bytes: bytes,
                format_version: format,
                ..
            } if bytes == ciphertext_bytes && format == format_version
        )
    }

    const fn format_version(&self) -> Option<u32> {
        match self.state {
            VaultSnapshotState::Complete { format_version, .. }
            | VaultSnapshotState::PrunePending { format_version, .. } => Some(format_version),
            VaultSnapshotState::Writing { .. } | VaultSnapshotState::Failed { .. } => None,
        }
    }

    const fn completed_at(&self) -> Option<UnixSeconds> {
        match self.state {
            VaultSnapshotState::Complete { completed_at, .. }
            | VaultSnapshotState::PrunePending { completed_at, .. } => Some(completed_at),
            VaultSnapshotState::Writing { .. } | VaultSnapshotState::Failed { .. } => None,
        }
    }
}

/// Pin khôi phục: đúng một bản `Complete` đang được giữ cho một lần
/// khôi phục trên đúng một thiết bị đích. Trường riêng tư, `Debug`
/// đã che.
pub struct VaultRestorePin {
    snapshot_id: VaultSnapshotId,
    sequence: u64,
    device_id: DeviceId,
    operation_id: VaultBackupOperationId,
    key_kind: RestoreKeyKind,
    started_at: UnixSeconds,
}

impl VaultRestorePin {
    #[must_use]
    pub const fn snapshot_id(&self) -> VaultSnapshotId {
        self.snapshot_id
    }

    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    #[must_use]
    pub const fn operation_id(&self) -> VaultBackupOperationId {
        self.operation_id
    }

    /// Loại khóa đã mở khôi phục này; hoàn tất phải trình khẳng
    /// định kết luận cùng loại khóa.
    #[must_use]
    pub const fn key_kind(&self) -> RestoreKeyKind {
        self.key_kind
    }

    #[must_use]
    pub const fn started_at(&self) -> UnixSeconds {
        self.started_at
    }
}

/// Độ tươi chống rollback của một sequence khôi phục tại thời điểm
/// xét, suy thuần từ [`AccountVaultBackup`] qua
/// [`AccountVaultBackup::restore_promotion_freshness`]: tầng gọi
/// mint ba trục này vào khẳng định/biên nhận promote sao lưu của
/// [`crate::device_registry`] **trong cùng giao dịch promote**,
/// chỉ mint từ kết quả Ok (chính sequence không còn marker),
/// không tự chế và không chép từ request/biên nhận cũ — bản
/// `Writing` complete sau `complete_restore` nhưng trước promote
/// đổi `latest_complete_sequence`/`writing_present` và chặn
/// promote bản cũ. `newer_complete_all_unusable` đúng khi mọi bản
/// `Complete` sequence cao hơn đã marker không dùng được (rỗng
/// đúng: sequence là bản mới nhất hoặc cao hơn mọi bản `Complete`
/// thì trục này đúng theo rỗng, promote vẫn đòi
/// `latest_complete_sequence >= sequence > 0`).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct RestorePromotionFreshness {
    latest_complete_sequence: u64,
    writing_present: bool,
    newer_complete_all_unusable: bool,
}

impl RestorePromotionFreshness {
    #[must_use]
    pub const fn latest_complete_sequence(&self) -> u64 {
        self.latest_complete_sequence
    }

    #[must_use]
    pub const fn writing_present(&self) -> bool {
        self.writing_present
    }

    #[must_use]
    pub const fn newer_complete_all_unusable(&self) -> bool {
        self.newer_complete_all_unusable
    }

    /// Sequence này còn đủ tươi để promote không: không bản đang
    /// ghi, sequence dương không vượt bản `Complete` mới nhất, và
    /// là bản mới nhất hoặc fallback qua mọi bản mới hơn đã marker.
    /// Cùng điều kiện cổng promote sao lưu ở
    /// [`crate::device_registry`] áp trên ba trục đã mint.
    #[must_use]
    pub const fn allows_promotion_of(&self, sequence: u64) -> bool {
        !self.writing_present
            && sequence > 0
            && self.latest_complete_sequence >= sequence
            && (sequence == self.latest_complete_sequence || self.newer_complete_all_unusable)
    }
}

/// Ảnh chụp thẩm quyền tại thời điểm xét, do server suy độc lập từ
/// hàng tài khoản/sổ thiết bị/hạn chế trong cùng giao dịch; không
/// trường nào lấy từ request hay chép từ bản ghi sao lưu. Trường
/// riêng tư, không `Default`/`Clone`: `device_trust` chỉ suy qua
/// [`crate::device_registry::AccountDeviceRegistry::trust_state`],
/// phiên chỉ-OTP là `Untrusted` với `device_id` có thể `None`, không
/// bao giờ ánh xạ thành máy chính/thiết bị tin cậy.
pub struct VaultBackupSnapshot {
    account_id: AccountId,
    account_state: AccountState,
    device_id: Option<DeviceId>,
    device_trust: DeviceTrustState,
    /// Độ tin cậy của thiết bị tại con trỏ máy chính hiện tại, suy
    /// qua [`crate::device_registry::AccountDeviceRegistry::trust_state`]
    /// trên đúng con trỏ đó trong cùng giao dịch (CTO D3): máy
    /// trình là máy chính thì trục này phải `TrustedPrimary`, máy
    /// trình là máy phụ thì trục này chỉ `TrustedPrimary` (máy
    /// chính cũ còn hoạt động) hoặc `Revoked` (đã thu hồi); lệch
    /// là ảnh chụp hỏng `SnapshotMismatch`. Đường hệ thống bỏ qua
    /// trục này.
    primary_trust: DeviceTrustState,
    restriction: AccountRestriction,
}

impl VaultBackupSnapshot {
    #[must_use]
    pub(crate) const fn new(
        account_id: AccountId,
        account_state: AccountState,
        device_id: Option<DeviceId>,
        device_trust: DeviceTrustState,
        primary_trust: DeviceTrustState,
        restriction: AccountRestriction,
    ) -> Self {
        Self {
            account_id,
            account_state,
            device_id,
            device_trust,
            primary_trust,
            restriction,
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
    pub const fn device_id(&self) -> Option<DeviceId> {
        self.device_id
    }

    #[must_use]
    pub const fn device_trust(&self) -> DeviceTrustState {
        self.device_trust
    }

    /// Độ tin cậy của thiết bị tại con trỏ máy chính hiện tại
    /// (CTO D3, xem trường `primary_trust`).
    #[must_use]
    pub const fn primary_trust(&self) -> DeviceTrustState {
        self.primary_trust
    }

    #[must_use]
    pub const fn restriction(&self) -> AccountRestriction {
        self.restriction
    }
}

/// Khẳng định hoàn tất sao lưu đã được **server xác minh**: ciphertext
/// của đúng ảnh chụp/sequence đã ghi xong ở đích, gắn chặt tài
/// khoản/thiết bị ghi/ảnh chụp/sequence/kích thước/format/thao
/// tác/`expected_generation` trong cửa sổ `observed_at <= now <
/// valid_until`. Trường riêng tư, không `Clone`/`Copy`/`Serialize`,
/// `Debug` đã che, đường dựng duy nhất
/// `VerifiedBackupCompletionAssertion::from_server_verification`.
/// Không chứa token/đường dẫn/tên tệp/khóa/manifest. Tiêu hao theo
/// giá trị khi trình, kể cả khi bị từ chối.
pub struct VerifiedBackupCompletionAssertion {
    account_id: AccountId,
    device_id: DeviceId,
    snapshot_id: VaultSnapshotId,
    sequence: u64,
    ciphertext_bytes: u64,
    format_version: u32,
    operation_id: VaultBackupOperationId,
    expected_generation: u64,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedBackupCompletionAssertion {
    /// Dựng khẳng định từ kết quả **server đã xác minh** ghi xong ở
    /// đích. Đây là khẳng định của tầng gọi, không phải kiểm chứng
    /// của domain: chỉ gọi sau xác minh thật ở server/đích, với
    /// `observed_at` là giờ server xác minh, không bao giờ từ
    /// cờ/bool máy khách. Rủi ro tồn dư: domain không tự thẩm định
    /// được ciphertext/format (G2); tầng gọi mint sai là bản hoàn
    /// tất giả — aggregate chỉ kiểm gắn kết exact, thẩm quyền, cửa
    /// sổ, pha và format không tụt.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        account_id: AccountId,
        device_id: DeviceId,
        snapshot_id: VaultSnapshotId,
        sequence: u64,
        ciphertext_bytes: u64,
        format_version: u32,
        operation_id: VaultBackupOperationId,
        expected_generation: u64,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            account_id,
            device_id,
            snapshot_id,
            sequence,
            ciphertext_bytes,
            format_version,
            operation_id,
            expected_generation,
            observed_at,
            valid_until,
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn snapshot_id(&self) -> VaultSnapshotId {
        self.snapshot_id
    }

    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    #[must_use]
    pub const fn operation_id(&self) -> VaultBackupOperationId {
        self.operation_id
    }

    #[must_use]
    pub const fn expected_generation(&self) -> u64 {
        self.expected_generation
    }
}

/// Loại dọn dẹp đóng mà [`BackupCleanupAssertion`] xác nhận: hai
/// loại không thay thế nhau được.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum BackupCleanupKind {
    /// Dọn bản dở/thất bại (`Failed`) ở đích.
    IncompleteCleanup,
    /// Xóa bản hoàn tất đã đánh dấu prune (`PrunePending`) ở đích.
    PrunedSnapshotDeletion,
}

/// Khẳng định dọn dẹp đã được **server xác minh**: đúng ảnh
/// chụp/sequence đã bị xóa thật ở đích theo đúng loại dọn, gắn chặt
/// tài khoản/ảnh chụp/sequence/loại/thao tác/`expected_generation`
/// trong cửa sổ. Trường riêng tư, không `Clone`/`Copy`/`Serialize`,
/// `Debug` đã che, tiêu hao theo giá trị kể cả khi bị từ chối.
/// Không chứa token/đường dẫn/tên tệp.
pub struct BackupCleanupAssertion {
    account_id: AccountId,
    snapshot_id: VaultSnapshotId,
    sequence: u64,
    kind: BackupCleanupKind,
    operation_id: VaultBackupOperationId,
    expected_generation: u64,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl BackupCleanupAssertion {
    /// Dựng khẳng định từ kết quả **server đã xác minh** xóa thật ở
    /// đích. Chỉ gọi sau xác minh thật; rủi ro tồn dư như khẳng định
    /// hoàn tất: aggregate chỉ kiểm gắn kết/cửa sổ/pha/thứ tự prune.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        account_id: AccountId,
        snapshot_id: VaultSnapshotId,
        sequence: u64,
        kind: BackupCleanupKind,
        operation_id: VaultBackupOperationId,
        expected_generation: u64,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            account_id,
            snapshot_id,
            sequence,
            kind,
            operation_id,
            expected_generation,
            observed_at,
            valid_until,
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn snapshot_id(&self) -> VaultSnapshotId {
        self.snapshot_id
    }

    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    #[must_use]
    pub const fn kind(&self) -> BackupCleanupKind {
        self.kind
    }

    #[must_use]
    pub const fn operation_id(&self) -> VaultBackupOperationId {
        self.operation_id
    }

    #[must_use]
    pub const fn expected_generation(&self) -> u64 {
        self.expected_generation
    }
}

/// Loại khóa mở két cho khôi phục, đóng. Domain chỉ giữ loại, không
/// mật khẩu/khóa khôi phục nào.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum RestoreKeyKind {
    VaultPassword,
    RecoveryKey,
}

/// Khẳng định khóa khôi phục đã được **server/thiết bị xác minh**:
/// mật khẩu két hoặc khóa khôi phục đúng cho đúng tài khoản/thiết bị
/// đích/ảnh chụp/sequence/thao tác/`expected_generation` trong cửa
/// sổ. Trường riêng tư, không `Clone`/`Copy`/`Serialize`, `Debug`
/// đã che, tiêu hao theo giá trị kể cả khi bị từ chối. Không chứa
/// mật khẩu/khóa/token nào; cơ chế thẩm định là G2.
pub struct VerifiedRestoreKeyAssertion {
    account_id: AccountId,
    device_id: DeviceId,
    snapshot_id: VaultSnapshotId,
    sequence: u64,
    key_kind: RestoreKeyKind,
    operation_id: VaultBackupOperationId,
    expected_generation: u64,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedRestoreKeyAssertion {
    /// Dựng khẳng định từ kết quả **đã xác minh** khóa mở két. Chỉ
    /// gọi sau thẩm định thật (G2), `observed_at` là giờ server xác
    /// minh, không bao giờ từ cờ máy khách/OTP/passkey. Rủi ro tồn
    /// dư: domain không tự thẩm định được khóa; tầng gọi mint sai là
    /// khôi phục giả — aggregate chỉ kiểm gắn kết/cửa sổ/pha/pin.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        account_id: AccountId,
        device_id: DeviceId,
        snapshot_id: VaultSnapshotId,
        sequence: u64,
        key_kind: RestoreKeyKind,
        operation_id: VaultBackupOperationId,
        expected_generation: u64,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            account_id,
            device_id,
            snapshot_id,
            sequence,
            key_kind,
            operation_id,
            expected_generation,
            observed_at,
            valid_until,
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
    pub const fn snapshot_id(&self) -> VaultSnapshotId {
        self.snapshot_id
    }

    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    #[must_use]
    pub const fn key_kind(&self) -> RestoreKeyKind {
        self.key_kind
    }

    #[must_use]
    pub const fn operation_id(&self) -> VaultBackupOperationId {
        self.operation_id
    }

    #[must_use]
    pub const fn expected_generation(&self) -> u64 {
        self.expected_generation
    }
}

/// Kết luận đóng của thẩm định hoàn tất khôi phục trên thiết bị
/// đích: dữ liệu đã tải đủ, toàn vẹn và mở được bằng đúng loại khóa
/// của pin, hay lý do phân biệt được ở mức nội bộ. `Unknown` là
/// thẩm định không kết luận được — fail-closed như khẳng định lệch.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum RestoreVerificationConclusion {
    Verified,
    MissingData,
    IntegrityMismatch,
    KeyUnavailable,
    Unknown,
}

/// Khẳng định kết luận hoàn tất khôi phục đã được **server/thiết bị
/// xác minh**: trên đúng thiết bị đích, bản ghim đã tải đủ và kiểm
/// toàn vẹn/mở khóa theo `conclusion`, gắn exact tài khoản/thiết
/// bị/ảnh chụp/sequence/loại khóa/thao tác bắt đầu/thao tác hoàn
/// tất/`expected_generation`/bytes/format của entry `Complete` và
/// digest manifest mờ khác 0 (domain không chọn thuật toán digest/
/// manifest — G2) trong cửa sổ. Trường riêng tư, không
/// `Clone`/`Copy`/`Serialize`, `Debug` đã che, tiêu hao theo giá
/// trị kể cả khi bị từ chối. Không chứa khóa/mật khẩu/nội dung
/// manifest nào.
pub struct RestoreCompletionAssertion {
    account_id: AccountId,
    device_id: DeviceId,
    snapshot_id: VaultSnapshotId,
    sequence: u64,
    key_kind: RestoreKeyKind,
    begin_operation_id: VaultBackupOperationId,
    operation_id: VaultBackupOperationId,
    expected_generation: u64,
    ciphertext_bytes: u64,
    format_version: u32,
    manifest_digest: [u8; 32],
    conclusion: RestoreVerificationConclusion,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl RestoreCompletionAssertion {
    /// Dựng khẳng định từ kết quả **đã thẩm định** hoàn tất khôi
    /// phục trên thiết bị đích. Chỉ gọi sau kiểm tải đủ/toàn vẹn/mở
    /// khóa thật (G2), `observed_at` là giờ server ghi nhận kết
    /// luận, không bao giờ từ cờ máy khách/OTP/passkey. Rủi ro tồn
    /// dư: domain không tự thẩm định được dữ liệu/khóa; tầng gọi
    /// mint `Verified` sai là khôi phục giả — aggregate chỉ kiểm
    /// gắn kết exact với pin/entry, cửa sổ, pha pin và kết luận.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        account_id: AccountId,
        device_id: DeviceId,
        snapshot_id: VaultSnapshotId,
        sequence: u64,
        key_kind: RestoreKeyKind,
        begin_operation_id: VaultBackupOperationId,
        operation_id: VaultBackupOperationId,
        expected_generation: u64,
        ciphertext_bytes: u64,
        format_version: u32,
        manifest_digest: [u8; 32],
        conclusion: RestoreVerificationConclusion,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            account_id,
            device_id,
            snapshot_id,
            sequence,
            key_kind,
            begin_operation_id,
            operation_id,
            expected_generation,
            ciphertext_bytes,
            format_version,
            manifest_digest,
            conclusion,
            observed_at,
            valid_until,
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
    pub const fn snapshot_id(&self) -> VaultSnapshotId {
        self.snapshot_id
    }

    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    #[must_use]
    pub const fn key_kind(&self) -> RestoreKeyKind {
        self.key_kind
    }

    #[must_use]
    pub const fn begin_operation_id(&self) -> VaultBackupOperationId {
        self.begin_operation_id
    }

    #[must_use]
    pub const fn operation_id(&self) -> VaultBackupOperationId {
        self.operation_id
    }

    #[must_use]
    pub const fn expected_generation(&self) -> u64 {
        self.expected_generation
    }

    #[must_use]
    pub const fn ciphertext_bytes(&self) -> u64 {
        self.ciphertext_bytes
    }

    #[must_use]
    pub const fn format_version(&self) -> u32 {
        self.format_version
    }

    #[must_use]
    pub const fn manifest_digest(&self) -> [u8; 32] {
        self.manifest_digest
    }

    #[must_use]
    pub const fn conclusion(&self) -> RestoreVerificationConclusion {
        self.conclusion
    }
}

/// Loại sự kiện audit của sao lưu két. Không mang token/email/tên
/// tài khoản/đường dẫn/tên tệp.
/// Đích tiêu thụ là sổ nhật ký bảo mật cấp tài khoản
/// [`crate::account_audit_log::AccountAuditLog`]: tầng gọi mint khẳng
/// định append từ kết cục `Applied` phát hiệu ứng audit này trong
/// cùng giao dịch, actor/chủ thể/mốc của chính thao tác nguồn.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum VaultBackupAuditKind {
    Configured,
    Disabled,
    SnapshotStarted,
    SnapshotCompleted,
    SnapshotFailed,
    CleanupConfirmed,
    RestoreStarted,
    RestoreCompleted,
    /// Hoàn tất khôi phục kết luận thiếu dữ liệu/lệch toàn vẹn đã
    /// ghi: pin gỡ, sequence đánh dấu không dùng được cho fallback
    /// chống rollback (CTO D4), không `VaultRestoreVerified`.
    RestoreFailed,
    RestoreAborted,
    RestorePinExpired,
}

/// Loại thông báo cho chủ tài khoản. Người nhận/nội dung cụ thể do
/// outbox tầng gọi chốt lúc sự kiện; tập người nhận chờ Smith. Đích
/// tiêu thụ giao push/email là sổ
/// [`crate::notification_delivery::NotificationDelivery`], mỗi
/// người nhận × kênh một bản ghi giao.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum VaultBackupNotificationKind {
    BackupCompleted,
    BackupFailed,
    BackupDisabled,
}

/// Hiệu ứng tầng gọi phải thực thi đúng một lần, cùng giao dịch/CAS
/// `generation`, theo đúng thứ tự phát ra (thứ tự đóng ở doc module,
/// audit đầu). Enum đóng, không token/email/tên tài khoản/đường
/// dẫn/tên tệp/khóa. Phi-hiệu-ứng tường minh: không biến thể nào xóa
/// bản hoàn tất ngoài prune đã xác nhận, suy disposition đóng tài
/// khoản, hay đụng kết nối cloud/lời mời/thiết bị/passkey/gói.
#[derive(PartialEq, Eq)]
pub enum VaultBackupEffect {
    Audit(VaultBackupAuditKind),
    NotifyOwner(VaultBackupNotificationKind),
    /// Cảnh báo sự kiện bảo mật cho chủ (tắt sao lưu, AC-51).
    NotifyOwnerSecurityEvent(VaultBackupNotificationKind),
    /// Nghĩa vụ tầng gọi hủy lịch sao lưu tự động đã hẹn của tài
    /// khoản này; domain không giữ scheduler nào.
    CancelScheduledBackup,
    /// Nghĩa vụ dọn bản dở/thất bại này ở đích; bản chỉ rời tập theo
    /// dõi khi khẳng định dọn đúng loại xác nhận.
    CleanupIncompleteSnapshot {
        snapshot_id: VaultSnapshotId,
        sequence: u64,
    },
    /// Nghĩa vụ xóa bản đã đánh dấu prune này ở đích, phát theo
    /// sequence tăng; bản chỉ rời tập theo dõi khi khẳng định dọn
    /// đúng loại xác nhận theo thứ tự sequence.
    DeletePrunedSnapshot {
        snapshot_id: VaultSnapshotId,
        sequence: u64,
    },
    /// Khôi phục từ bản ghim này trên thiết bị đích đã hoàn tất xác
    /// minh phía tầng gọi; không mang khóa/nội dung két. **Không
    /// phải bằng chứng chuyển máy chính** (FR-02a): không dời con
    /// trỏ máy chính, không thu hồi máy cũ, không cấp khóa két,
    /// không thay thế khẳng định khóa khôi phục riêng/biên nhận
    /// nhận két của [`crate::device_registry`]. Bản khôi phục ở
    /// quarantine tới khi promote riêng qua sổ thiết bị thành công
    /// (máy chính cũ đã `Revoked`, khẳng định tươi đúng loại khóa,
    /// biên nhận exact chuỗi, trong hạn 30 ngày nửa mở); không
    /// promote thì tầng gọi xóa bản quarantine/thử, chống hai két
    /// song song (doc module, mục Khôi phục).
    VaultRestoreVerified {
        snapshot_id: VaultSnapshotId,
        sequence: u64,
        device_id: DeviceId,
        /// Loại khóa của pin đã hoàn tất: promote BackupRestore
        /// phải trình tươi đúng loại khóa này (CTO D5).
        key_kind: RestoreKeyKind,
        /// Thao tác `begin_restore` đã ghim bản này.
        begin_operation_id: VaultBackupOperationId,
        /// Thao tác `complete_restore` đã xác minh bản này.
        complete_operation_id: VaultBackupOperationId,
        /// Digest manifest mờ khác 0 của khẳng định kết luận;
        /// chuỗi ràng promote đối chiếu exact digest này.
        manifest_digest: [u8; 32],
    },
}

/// Kết cục một thao tác sao lưu két. `NoChange` của `configure`
/// giống hệt lần đầu vẫn ghi bản ghi (tăng `generation`); thử lại
/// exact của nó cũng trả `NoChange` nhưng không tăng
/// `generation`/không hiệu ứng. `NoChange` của `observe_time`
/// không hết hạn **không ghi ngay lần đầu**: không đổi
/// `generation`, mốc sự kiện cuối hay thao tác cuối. Tầng gọi phân
/// biệt bằng delta `generation` quanh lời gọi và chỉ ghi/thực thi
/// khi `generation` tiến. `AlreadyApplied` là thử lại exact thao
/// tác cuối: không hiệu ứng, không tăng `generation`.
#[derive(PartialEq, Eq)]
pub enum VaultBackupOutcome {
    Applied { effects: Vec<VaultBackupEffect> },
    NoChange,
    AlreadyApplied,
}

/// Trục riêng của từng loại thao tác trong fingerprint thao tác
/// cuối: mọi trục trình bày của thao tác (thiết bị/phương
/// thức/cấu hình/ảnh chụp/sequence/bytes/format/mạng/nguyên
/// nhân/loại dọn/loại khóa/trần format/tập prune) để thử lại khác
/// bất kỳ trục nào là xung đột.
#[derive(PartialEq, Eq)]
pub enum VaultBackupFingerprintKind {
    Create {
        device_id: DeviceId,
    },
    Configure {
        device_id: DeviceId,
        settings: BackupSettings,
    },
    Disable {
        device_id: DeviceId,
        method: ReauthenticationMethod,
    },
    Start {
        device_id: DeviceId,
        snapshot_id: VaultSnapshotId,
        sequence: u64,
        network: BackupNetworkObservation,
    },
    Complete {
        device_id: DeviceId,
        snapshot_id: VaultSnapshotId,
        sequence: u64,
        ciphertext_bytes: u64,
        format_version: u32,
        /// Tập bản bị đánh dấu prune bởi lần hoàn tất này, sequence
        /// tăng.
        pruned: Vec<(VaultSnapshotId, u64)>,
    },
    Fail {
        snapshot_id: VaultSnapshotId,
        sequence: u64,
        cause: SnapshotFailureCause,
    },
    Abort {
        device_id: DeviceId,
        snapshot_id: VaultSnapshotId,
        sequence: u64,
    },
    ConfirmCleanup {
        snapshot_id: VaultSnapshotId,
        sequence: u64,
        kind: BackupCleanupKind,
    },
    BeginRestore {
        device_id: DeviceId,
        snapshot_id: VaultSnapshotId,
        sequence: u64,
        key_kind: RestoreKeyKind,
        app_max_format_version: u32,
    },
    CompleteRestore {
        device_id: DeviceId,
        snapshot_id: VaultSnapshotId,
        sequence: u64,
        key_kind: RestoreKeyKind,
        begin_operation_id: VaultBackupOperationId,
        ciphertext_bytes: u64,
        format_version: u32,
        manifest_digest: [u8; 32],
        /// Kết luận đã ghi: `Verified` hoặc thất bại ghi được
        /// `MissingData`/`IntegrityMismatch` (CTO D4).
        /// `KeyUnavailable`/`Unknown` không ghi nên không bao giờ
        /// thành fingerprint hợp lệ.
        conclusion: RestoreVerificationConclusion,
    },
    AbortRestore {
        device_id: DeviceId,
        snapshot_id: VaultSnapshotId,
        sequence: u64,
    },
    /// Hủy pin vì máy pin đã bị thu hồi: presenter tin cậy khác
    /// máy pin gỡ pin (audit `RestoreAborted` như abort thường).
    /// `pin_device_id` là máy đích của pin đã gỡ, luôn khác
    /// `device_id` presenter; trục độ tin cậy `Revoked` của máy
    /// pin là điều kiện trình tươi, không lưu (máy đã thu hồi
    /// không hồi sinh nên exact-retry trình lại đúng trục đó).
    CancelRestorePinRevokedDevice {
        device_id: DeviceId,
        snapshot_id: VaultSnapshotId,
        sequence: u64,
        pin_device_id: DeviceId,
    },
    ObserveTime {
        /// Pin đã hết hạn bởi lần quan sát này. Quan sát không hết
        /// hạn là `NoChange` không ghi nên không bao giờ thành thao
        /// tác cuối: fingerprint quan sát trong bản ghi luôn mang
        /// pin đã hết hạn này.
        expired_pin: (VaultSnapshotId, u64),
    },
}

/// Fingerprint đóng của thao tác cuối đã ghi, cho thử lại/xung đột
/// và đối chiếu khi dựng lại: trục riêng của loại thao tác cộng
/// trạng thái/cấu hình/sequence kế/watermark kết quả và
/// `generation` nền/kết quả (kết quả = nền + 1 checked). Cửa sổ
/// khẳng định/grant không nằm trong fingerprint: thử lại trình
/// bằng chứng tươi mang `expected_generation` bằng `generation`
/// hiện tại.
#[derive(PartialEq, Eq)]
pub struct VaultBackupOperationFingerprint {
    pub kind: VaultBackupFingerprintKind,
    pub base_generation: u64,
    pub resulting_generation: u64,
    pub resulting_state: VaultBackupState,
    pub resulting_settings: Option<BackupSettings>,
    pub resulting_next_sequence: u64,
    pub resulting_pruned_through_sequence: u64,
}

/// Kết cục đã ghi của thao tác cuối, phải khớp loại fingerprint:
/// `NoChange` chỉ cho `Configure` giống hệt (quan sát không hết
/// hạn không ghi nên không có kết cục đã ghi).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum VaultBackupRecordedOutcome {
    Applied,
    NoChange,
}

/// Thao tác cuối đã ghi, cho idempotency thử lại ngay sau nó. Tầng
/// gọi vẫn khử trùng lặp định danh vĩnh viễn (A-B-A) theo khóa ở doc
/// module.
#[derive(PartialEq, Eq)]
pub struct VaultBackupLastOperation {
    pub id: VaultBackupOperationId,
    pub fingerprint: VaultBackupOperationFingerprint,
    pub outcome: VaultBackupRecordedOutcome,
    pub recorded_at: UnixSeconds,
}

/// Lỗi sao lưu két phía server. Phân biệt lý do cho nội bộ; ra ngoài
/// chỉ [`VaultBackupError::public_code`] generic duy nhất và
/// `Display`/`Debug` đã che, cấm đưa ra API hay log — nhất là không
/// lộ tài khoản/đích/ảnh chụp/trạng thái có tồn tại hay không.
#[derive(Clone, Copy, PartialEq, Eq, Error)]
pub enum VaultBackupError {
    #[error("vault backup not available")]
    InvalidPolicy,
    #[error("vault backup not available")]
    ClockRollback,
    #[error("vault backup not available")]
    SnapshotMismatch,
    #[error("vault backup not available")]
    AccountNotActive,
    #[error("vault backup not available")]
    AccountStateUnknown,
    #[error("vault backup not available")]
    AccountRestricted,
    #[error("vault backup not available")]
    RestrictionUnknown,
    #[error("vault backup not available")]
    DeviceNotPrimary,
    #[error("vault backup not available")]
    DeviceNotTrusted,
    #[error("vault backup not available")]
    DeviceUnavailable,
    #[error("vault backup not available")]
    DeviceUnknown,
    #[error("vault backup not available")]
    OperationConflict,
    #[error("vault backup not available")]
    GrantMismatch,
    #[error("vault backup not available")]
    ObligationsMismatch,
    #[error("vault backup not available")]
    GrantMethodNotAllowed,
    #[error("vault backup not available")]
    GrantWindowTooLong,
    #[error("vault backup not available")]
    GrantOutsideValidityWindow,
    #[error("vault backup not available")]
    AssertionMismatch,
    #[error("vault backup not available")]
    AssertionWindowTooLong,
    #[error("vault backup not available")]
    AssertionOutsideValidityWindow,
    #[error("vault backup not available")]
    UnsupportedDestinationKind,
    #[error("vault backup not available")]
    DestinationImmutable,
    #[error("vault backup not available")]
    InvalidPhase,
    #[error("vault backup not available")]
    SnapshotIdReused,
    #[error("vault backup not available")]
    WritingInProgress,
    #[error("vault backup not available")]
    TrackedSnapshotLimit,
    #[error("vault backup not available")]
    NetworkNotAllowed,
    #[error("vault backup not available")]
    FormatDowngrade,
    #[error("vault backup not available")]
    FormatUnsupported,
    #[error("vault backup not available")]
    RestorePinActive,
    /// Máy phụ khôi phục/hoàn tất khôi phục khi máy chính cũ còn
    /// hoạt động: đóng fail-closed (CTO D3, chống hai két song
    /// song); pin không ghim/giữ nguyên.
    #[error("vault backup not available")]
    RestorePrimaryStillActive,
    /// Bản khôi phục không phải bản `Complete` mới nhất và còn bản
    /// `Complete` mới hơn chưa đánh dấu không dùng được: chống
    /// rollback (CTO D4), pin không ghim.
    #[error("vault backup not available")]
    RestoreSnapshotSuperseded,
    /// Chính sequence định promote còn marker không dùng được.
    #[error("vault backup not available")]
    RestoreSnapshotUnusable,
    #[error("vault backup not available")]
    RestoreDataMissing,
    #[error("vault backup not available")]
    RestoreIntegrityMismatch,
    #[error("vault backup not available")]
    RestoreKeyUnavailable,
    #[error("vault backup not available")]
    Overflow,
    #[error("vault backup not available")]
    InvalidRecord,
}

impl VaultBackupError {
    /// Mã lỗi công khai duy nhất được phép trả ra ngoài, giống nhau
    /// cho mọi lý do.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        PUBLIC_CODE
    }
}

redacted_debug!(
    VaultBackupPolicy,
    BackupMode,
    BackupNetworkPolicy,
    BackupDestinationKind,
    BackupNetworkObservation,
    BackupSettings,
    VaultBackupState,
    VaultBackupStateKind,
    SnapshotFailureCause,
    VaultSnapshotState,
    VaultSnapshotStateKind,
    VaultSnapshotEntry,
    VaultRestorePin,
    RestorePromotionFreshness,
    VaultBackupSnapshot,
    VerifiedBackupCompletionAssertion,
    BackupCleanupKind,
    BackupCleanupAssertion,
    RestoreKeyKind,
    VerifiedRestoreKeyAssertion,
    RestoreVerificationConclusion,
    RestoreCompletionAssertion,
    VaultBackupAuditKind,
    VaultBackupNotificationKind,
    VaultBackupEffect,
    VaultBackupOutcome,
    VaultBackupFingerprintKind,
    VaultBackupOperationFingerprint,
    VaultBackupRecordedOutcome,
    VaultBackupLastOperation,
    VaultBackupError,
    ExpectedVaultBackupBinding,
    VaultSnapshotRecordEntry,
    VaultRestorePinRecord,
    AccountVaultBackupRecord,
);

/// Aggregate sao lưu két của một tài khoản. Không `Clone`, không
/// `Default`: genesis qua `AccountVaultBackup::create`, hoặc
/// `AccountVaultBackup::rehydrate` từ bản ghi CSDL trong giao dịch
/// của thao tác. Không chứa token/email/tên tài khoản/đường
/// dẫn/khóa/mật khẩu/tên tệp/manifest. `Debug` chỉ tên kiểu +
/// `generation`.
pub struct AccountVaultBackup {
    account_id: AccountId,
    state: VaultBackupState,
    settings: Option<BackupSettings>,
    snapshots: Vec<VaultSnapshotEntry>,
    next_sequence: u64,
    pruned_through_sequence: u64,
    restore_pin: Option<VaultRestorePin>,
    /// Sequence các bản `Complete` đang theo dõi đã kết luận
    /// thiếu dữ liệu/lệch toàn vẹn khi hoàn tất khôi phục (CTO
    /// D4): sắp xếp tăng nghiêm ngặt, duy nhất, chỉ sequence của
    /// entry `Complete` còn theo dõi. Marker là bằng chứng mở
    /// fallback qua bản đó, không phải cấm vĩnh viễn: bản marker
    /// begin lại được khi là mới nhất/mọi bản mới hơn cũng marker.
    restore_unusable_sequences: Vec<u64>,
    created_at: UnixSeconds,
    generation: u64,
    last_event_at: UnixSeconds,
    last_operation: VaultBackupLastOperation,
}

impl fmt::Debug for AccountVaultBackup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AccountVaultBackup(generation={})", self.generation)
    }
}

/// Hàng rào kỳ vọng độc lập khi dựng lại từ bản ghi, suy từ hàng sao
/// lưu trong CSDL (không chép từ bản ghi hay request): tài khoản,
/// đích + loại đích hiện hành (`None` khi chưa cấu hình),
/// `generation`, sequence kế và watermark tiền tố liên tục đã rời
/// tập theo dõi hiện tại của hàng (chỉ đối chiếu exact; watermark
/// có thể chậm hơn các sequence đã dọn/prune-confirm phía trên nó,
/// xem doc module).
#[derive(PartialEq, Eq)]
pub struct ExpectedVaultBackupBinding {
    pub account_id: AccountId,
    pub destination: Option<BackupDestinationId>,
    pub destination_kind: Option<BackupDestinationKind>,
    pub generation: u64,
    pub next_sequence: u64,
    pub pruned_through_sequence: u64,
}

/// Đường thẩm quyền của một mutation.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AuthorityPath {
    /// Máy chính tin cậy + `Active`; chờ đổi email mất email cũ chặn
    /// (cấu hình/bắt đầu).
    PrimaryBlockPending,
    /// Máy chính tin cậy + `Active`; chờ đổi email không chặn thô
    /// (tắt theo §4.4 kiểm trục khởi tạo lúc tiêu thụ grant, hủy bản
    /// đang ghi không đổi).
    PrimaryAllowPending,
    /// Hệ thống nội bộ: `Active`|`Inactive`, không xét thiết bị
    /// (hoàn tất/thất bại/dọn dẹp/quan sát).
    System,
    /// Thiết bị đích tin cậy (chính hoặc phụ) có mặt + `Active`; chờ
    /// đổi email chặn khi bắt đầu khôi phục, không chặn khi kết thúc
    /// lần khôi phục đang ghim.
    RestoreDevice { block_pending: bool },
}

fn disable_method_allowed(method: ReauthenticationMethod) -> bool {
    matches!(
        method,
        ReauthenticationMethod::VaultPassword | ReauthenticationMethod::BiometricCurrentSet
    )
}

/// Mạng quan sát có khớp chính sách mạng đã cấu hình không — ngữ
/// nghĩa duy nhất dùng chung cho `start` và đối chiếu fingerprint
/// `Start` khi dựng lại: `WifiOnly` chỉ Wifi, `CellularAllowed`
/// Wifi/Cellular, `Unknown` luôn bị từ chối fail-closed.
fn network_allowed(policy: BackupNetworkPolicy, observed: BackupNetworkObservation) -> bool {
    matches!(
        (policy, observed),
        (
            BackupNetworkPolicy::WifiOnly,
            BackupNetworkObservation::Wifi
        ) | (
            BackupNetworkPolicy::CellularAllowed,
            BackupNetworkObservation::Wifi | BackupNetworkObservation::Cellular,
        )
    )
}

/// Cửa sổ khẳng định/grant dùng chung: độ dài checked không vượt
/// trần (đúng trần được chấp nhận), chứa `now`, không quan sát
/// trước mốc sự kiện cuối đã ghi (`floor`, `None` ở genesis). Chỉ
/// biến thể lỗi khác nhau theo loại bằng chứng.
fn check_window(
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
    cap_secs: i64,
    now: UnixSeconds,
    floor: Option<UnixSeconds>,
    too_long: VaultBackupError,
    outside: VaultBackupError,
) -> Result<(), VaultBackupError> {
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

/// Pin khôi phục đã hết TTL chưa — ngữ nghĩa duy nhất dùng chung cho
/// `finish_restore` (hoàn tất/hủy) và `observe_time`: hết hạn khi
/// thời gian đã trôi `now - started_at >= ttl_seconds` (đúng mốc
/// hết hạn là đã hết, trước đó một giây là chưa). Tính elapsed bằng
/// `i128` thay vì cộng `started_at + ttl_seconds` trong `i64`: mốc
/// bắt đầu/TTL cực trị (âm sâu, `i64::MIN`/`i64::MAX`) không tràn,
/// và pin bắt đầu gần `i64::MAX` với expiry toán học vượt
/// `i64::MAX` là chưa hết hạn ở mọi `now` biểu diễn được — hoàn tất
/// gỡ được ở mọi `now < i64::MAX` còn trong cửa sổ khẳng định kết
/// luận, tại `now = i64::MAX` chỉ hủy (không khẳng định) gỡ được pin
/// chưa hết TTL, `observe_time` giữ `NoChange` không ghi — thay vì
/// hai đường phán ngược nhau làm pin brick. TTL đã
/// được kiểm dương ở chính sách trước khi tới đây; `now` trước mốc
/// bắt đầu cho elapsed âm nên chưa hết hạn.
fn pin_expired(started_at: UnixSeconds, now: UnixSeconds, ttl_seconds: i64) -> bool {
    i128::from(now.get()) - i128::from(started_at.get()) >= i128::from(ttl_seconds)
}

impl AccountVaultBackup {
    /// Genesis `NotConfigured`, `generation` 1, chưa cấu hình/ảnh
    /// chụp/pin, sequence kế 1, watermark 0. Chỉ máy chính tin cậy +
    /// tài khoản `Active` (sổ thiết bị + két đã sinh nguyên tử phía
    /// tầng gọi qua kế hoạch genesis
    /// [`crate::account_creation::plan_account_creation`], ảnh chụp
    /// thẩm quyền suy từ bundle genesis đó); chờ đổi email mất email
    /// cũ chặn fail-closed. Tầng gọi chặn thử lại genesis trước khi
    /// gọi (sổ khử trùng lặp + ràng buộc duy nhất một hàng sao lưu
    /// mỗi tài khoản) và audit genesis cùng giao dịch; domain không
    /// phát hiệu ứng genesis.
    ///
    /// # Errors
    ///
    /// [`VaultBackupError`] phân biệt lý do cho phía server theo thứ
    /// tự kiểm ở doc module; ra ngoài chỉ trả `public_code` generic.
    pub(crate) fn create(
        operation_id: VaultBackupOperationId,
        snapshot: &VaultBackupSnapshot,
        policy: VaultBackupPolicy,
        now: UnixSeconds,
    ) -> Result<Self, VaultBackupError> {
        policy.validate()?;
        Self::check_authority(snapshot, AuthorityPath::PrimaryBlockPending)?;
        let device_id = snapshot.device_id.expect("primary checked");
        Ok(Self {
            account_id: snapshot.account_id,
            state: VaultBackupState::NotConfigured,
            settings: None,
            snapshots: Vec::new(),
            next_sequence: 1,
            pruned_through_sequence: 0,
            restore_pin: None,
            restore_unusable_sequences: Vec::new(),
            created_at: now,
            generation: 1,
            last_event_at: now,
            last_operation: VaultBackupLastOperation {
                id: operation_id,
                fingerprint: VaultBackupOperationFingerprint {
                    kind: VaultBackupFingerprintKind::Create { device_id },
                    base_generation: 0,
                    resulting_generation: 1,
                    resulting_state: VaultBackupState::NotConfigured,
                    resulting_settings: None,
                    resulting_next_sequence: 1,
                    resulting_pruned_through_sequence: 0,
                },
                outcome: VaultBackupRecordedOutcome::Applied,
                recorded_at: now,
            },
        })
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn state(&self) -> VaultBackupState {
        self.state
    }

    #[must_use]
    pub const fn settings(&self) -> Option<BackupSettings> {
        self.settings
    }

    #[must_use]
    pub const fn created_at(&self) -> UnixSeconds {
        self.created_at
    }

    /// Phiên bản bản ghi cho CAS: genesis 1, tăng checked mỗi lần
    /// ghi (kể cả `NoChange` lần đầu).
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub const fn last_event_at(&self) -> UnixSeconds {
        self.last_event_at
    }

    #[must_use]
    pub const fn last_operation(&self) -> &VaultBackupLastOperation {
        &self.last_operation
    }

    #[must_use]
    pub const fn next_sequence(&self) -> u64 {
        self.next_sequence
    }

    /// Watermark tiền tố liên tục đã rời tập theo dõi: mọi sequence
    /// `<=` giá trị này đã rời tập và không entry nào còn mang
    /// sequence đó; sequence lớn hơn vẫn có thể đã rời tập
    /// (watermark chỉ tiến tại prune-confirm qua tiền tố đã trống).
    #[must_use]
    pub const fn pruned_through_sequence(&self) -> u64 {
        self.pruned_through_sequence
    }

    /// Mọi ảnh chụp đang theo dõi, sequence tăng.
    #[must_use]
    pub fn snapshots(&self) -> &[VaultSnapshotEntry] {
        &self.snapshots
    }

    /// Bản hoàn tất mới nhất còn khôi phục được (`Complete`, sequence
    /// cao nhất), `None` khi chưa có.
    #[must_use]
    pub fn latest_complete(&self) -> Option<&VaultSnapshotEntry> {
        self.snapshots
            .iter()
            .rev()
            .find(|entry| entry.is_complete())
    }

    /// Mốc hoàn tất thành công gần nhất trong các bản còn giữ
    /// (`Complete`/`PrunePending`), `None` khi chưa từng hoàn tất
    /// bản nào còn giữ.
    #[must_use]
    pub fn last_success_at(&self) -> Option<UnixSeconds> {
        self.snapshots
            .iter()
            .filter_map(VaultSnapshotEntry::completed_at)
            .max()
    }

    /// Số bản `Complete` còn khôi phục được.
    #[must_use]
    pub fn complete_count(&self) -> usize {
        self.snapshots
            .iter()
            .filter(|entry| entry.is_complete())
            .count()
    }

    /// Bản đang ghi duy nhất, nếu có.
    #[must_use]
    pub fn writing(&self) -> Option<&VaultSnapshotEntry> {
        self.snapshots
            .iter()
            .find(|entry| matches!(entry.state, VaultSnapshotState::Writing { .. }))
    }

    #[must_use]
    pub const fn restore_pin(&self) -> Option<&VaultRestorePin> {
        self.restore_pin.as_ref()
    }

    /// Sequence các bản `Complete` đang theo dõi đã đánh dấu
    /// không dùng được do hoàn tất khôi phục thiếu dữ liệu/lệch
    /// toàn vẹn (CTO D4), tăng nghiêm ngặt.
    #[must_use]
    pub fn restore_unusable_sequences(&self) -> &[u64] {
        &self.restore_unusable_sequences
    }

    /// Độ tươi chống rollback của `sequence` tại trạng thái hiện
    /// tại, cho tầng gọi mint trục freshness của promote sao lưu
    /// trong cùng giao dịch promote (doc
    /// [`RestorePromotionFreshness`]): sequence bản `Complete` mới
    /// nhất (0 khi chưa có), còn bản `Writing` không, và mọi bản
    /// `Complete` cao hơn `sequence` đã marker không dùng được
    /// chưa. Không mint được nếu chính sequence còn marker, dù nó
    /// là bản mới nhất. Không thay nghĩa ba trục lưu trữ.
    /// Helper không kiểm sequence có tồn tại hay là bản Complete;
    /// cổng promote đòi thêm latest >= sequence > 0 và chuỗi D5.
    ///
    /// # Errors
    ///
    /// [`VaultBackupError::RestoreSnapshotUnusable`] nếu chính
    /// sequence còn marker; caller phải từ chối promote, không
    /// tự điền trục hoặc dùng lại snapshot freshness cũ.
    pub fn restore_promotion_freshness(
        &self,
        sequence: u64,
    ) -> Result<RestorePromotionFreshness, VaultBackupError> {
        if self
            .restore_unusable_sequences
            .binary_search(&sequence)
            .is_ok()
        {
            return Err(VaultBackupError::RestoreSnapshotUnusable);
        }
        Ok(RestorePromotionFreshness {
            latest_complete_sequence: self.latest_complete().map_or(0, |entry| entry.sequence),
            writing_present: self.has_writing(),
            newer_complete_all_unusable: self.newer_complete_all_unusable(sequence),
        })
    }

    // CTO D4: independent of a marker on the candidate itself.
    // begin/complete_restore must still allow re-verifying that candidate.
    fn newer_complete_all_unusable(&self, sequence: u64) -> bool {
        self.snapshots.iter().all(|candidate| {
            !candidate.is_complete()
                || candidate.sequence <= sequence
                || self
                    .restore_unusable_sequences
                    .contains(&candidate.sequence)
        })
    }

    /// Đã từng có bất kỳ ảnh chụp nào chưa (kể cả đã dọn/prune hết):
    /// đích bất biến từ mốc này.
    #[must_use]
    pub const fn has_any_snapshot(&self) -> bool {
        self.next_sequence > 1
    }

    #[must_use]
    pub fn has_complete(&self) -> bool {
        self.latest_complete().is_some()
    }

    #[must_use]
    pub fn has_writing(&self) -> bool {
        self.writing().is_some()
    }

    /// Sao lưu tự động đã tới hạn chưa, theo khoảng tầng gọi truyền
    /// (domain không giữ hằng số khoảng): chỉ khi `Enabled` +
    /// `Automatic`, không bản đang ghi, và mốc thành công gần nhất
    /// (hoặc mốc bật khi chưa từng thành công) + khoảng `<= now`.
    /// Khoảng không dương là `false` fail-closed. Đúng hạn không tự
    /// bắt đầu: tầng gọi vẫn qua `start` với mạng quan sát thật.
    #[must_use]
    pub fn backup_due(&self, now: UnixSeconds, interval_seconds: i64) -> bool {
        let VaultBackupState::Enabled { since } = self.state else {
            return false;
        };
        let Some(settings) = self.settings else {
            return false;
        };
        if settings.mode != BackupMode::Automatic || interval_seconds <= 0 || self.has_writing() {
            return false;
        }
        let base = self.last_success_at().unwrap_or(since);
        base.get()
            .checked_add(interval_seconds)
            .is_some_and(|due_at| due_at <= now.get())
    }

    fn check_preamble(
        &self,
        snapshot: &VaultBackupSnapshot,
        policy: VaultBackupPolicy,
        now: UnixSeconds,
    ) -> Result<(), VaultBackupError> {
        policy.validate()?;
        self.check_clock_and_snapshot(snapshot, now)
    }

    /// Tiền lệ dùng chung của bốn thao tác khôi phục
    /// (`begin`/`complete`/`abort`/`cancel_restore_pin_revoked_device`):
    /// đúng thứ tự `check_preamble` → thẩm quyền `RestoreDevice`
    /// (`block_pending` chỉ khi bắt đầu) → định danh thiết bị đích
    /// đã được thẩm quyền bảo đảm có mặt.
    fn check_restore_preamble(
        &self,
        snapshot: &VaultBackupSnapshot,
        policy: VaultBackupPolicy,
        now: UnixSeconds,
        block_pending: bool,
    ) -> Result<DeviceId, VaultBackupError> {
        self.check_preamble(snapshot, policy, now)?;
        Self::check_authority(snapshot, AuthorityPath::RestoreDevice { block_pending })?;
        Ok(snapshot.device_id.expect("restore device checked"))
    }

    /// Cổng máy chính (CTO D3) dùng chung `begin_restore`/
    /// `complete_restore`: máy phụ chỉ khôi phục khi máy chính cũ
    /// đã `Revoked`; máy chính tự khôi phục luôn qua (nhất quán
    /// `TrustedPrimary` đã kiểm ở thẩm quyền). Vị trí gọi giữ
    /// nguyên thứ tự kiểm riêng của từng đường.
    fn check_restore_primary_gate(snapshot: &VaultBackupSnapshot) -> Result<(), VaultBackupError> {
        if snapshot.device_trust == DeviceTrustState::TrustedSecondary
            && snapshot.primary_trust == DeviceTrustState::TrustedPrimary
        {
            return Err(VaultBackupError::RestorePrimaryStillActive);
        }
        Ok(())
    }

    /// Chống rollback (CTO D4) dùng chung `begin_restore`/
    /// `complete_restore`: chỉ bản `Complete` mới nhất, hoặc bản mà
    /// mọi `Complete` mới hơn đã marker không dùng được. Vị trí
    /// gọi giữ nguyên thứ tự kiểm riêng của từng đường.
    fn check_restore_freshness(&self, sequence: u64) -> Result<(), VaultBackupError> {
        if !self.newer_complete_all_unusable(sequence) {
            return Err(VaultBackupError::RestoreSnapshotSuperseded);
        }
        Ok(())
    }

    /// Pin khôi phục còn trong TTL chính sách, dùng chung
    /// `complete_restore`/`abort_restore`/
    /// `cancel_restore_pin_revoked_device`: quá TTL là
    /// `InvalidPhase` fail-closed (gỡ qua `observe_time`). Vị trí
    /// gọi giữ nguyên thứ tự kiểm gắn kết riêng của từng đường.
    fn check_restore_pin_live(
        pin: &VaultRestorePin,
        policy: VaultBackupPolicy,
        now: UnixSeconds,
    ) -> Result<(), VaultBackupError> {
        if pin_expired(pin.started_at, now, policy.restore_pin_ttl_seconds) {
            return Err(VaultBackupError::InvalidPhase);
        }
        Ok(())
    }

    fn check_clock_and_snapshot(
        &self,
        snapshot: &VaultBackupSnapshot,
        now: UnixSeconds,
    ) -> Result<(), VaultBackupError> {
        if now < self.last_event_at {
            return Err(VaultBackupError::ClockRollback);
        }
        if snapshot.account_id != self.account_id {
            return Err(VaultBackupError::SnapshotMismatch);
        }
        Ok(())
    }

    /// Thẩm quyền đường: tài khoản, hạn chế, thiết bị — đúng thứ tự
    /// con này. `Unknown` ở mọi trục fail-closed.
    fn check_authority(
        snapshot: &VaultBackupSnapshot,
        path: AuthorityPath,
    ) -> Result<(), VaultBackupError> {
        match (path, snapshot.account_state) {
            (_, AccountState::Unknown) => return Err(VaultBackupError::AccountStateUnknown),
            (AuthorityPath::System, AccountState::Active | AccountState::Inactive) => {}
            (_, AccountState::Active) => {}
            (_, AccountState::Inactive) => return Err(VaultBackupError::AccountNotActive),
        }
        let block_pending = matches!(
            path,
            AuthorityPath::PrimaryBlockPending
                | AuthorityPath::RestoreDevice {
                    block_pending: true
                }
        );
        match snapshot.restriction {
            AccountRestriction::Unknown => return Err(VaultBackupError::RestrictionUnknown),
            AccountRestriction::PendingEmailChangeWithoutOldEmail { .. } if block_pending => {
                return Err(VaultBackupError::AccountRestricted);
            }
            // Đang khóa phòng thủ: khôi phục/promote trên máy đích
            // đi được khi không đồng thời chờ đổi email (đích vẫn
            // bị chặn khi máy chính cũ còn Active ở bước sau);
            // đồng thời chờ thì bắt đầu khôi phục bị chặn toàn
            // tài khoản, kết thúc lần khôi phục đang ghim đi tiếp
            // như luật chờ hiện có. Đường máy chính (cấu hình/
            // bắt đầu/tắt/hủy bản đang ghi) bị chặn; hệ thống
            // hoàn tất/dọn đi tiếp.
            AccountRestriction::Locked {
                pending_email_change_initiator,
            } => {
                let restore_path = matches!(path, AuthorityPath::RestoreDevice { .. });
                if !restore_path && !matches!(path, AuthorityPath::System) {
                    return Err(VaultBackupError::AccountRestricted);
                }
                if pending_email_change_initiator.is_some() && block_pending {
                    return Err(VaultBackupError::AccountRestricted);
                }
            }
            AccountRestriction::None
            | AccountRestriction::PendingEmailChangeWithoutOldEmail { .. } => {}
        }
        // Nhất quán trục máy chính (CTO D3), đường hệ thống bỏ qua:
        // máy trình là máy chính thì con trỏ máy chính phải đang
        // tin cậy chính; máy trình là máy phụ thì con trỏ chỉ còn
        // hoạt động hoặc đã thu hồi. Lệch là ảnh chụp hỏng, không
        // lấy phía thấp hơn.
        if !matches!(path, AuthorityPath::System) {
            match snapshot.device_trust {
                DeviceTrustState::TrustedPrimary
                    if snapshot.primary_trust != DeviceTrustState::TrustedPrimary =>
                {
                    return Err(VaultBackupError::SnapshotMismatch);
                }
                DeviceTrustState::TrustedSecondary
                    if !matches!(
                        snapshot.primary_trust,
                        DeviceTrustState::TrustedPrimary | DeviceTrustState::Revoked
                    ) =>
                {
                    return Err(VaultBackupError::SnapshotMismatch);
                }
                _ => {}
            }
        }
        match path {
            AuthorityPath::System => Ok(()),
            AuthorityPath::PrimaryBlockPending
            | AuthorityPath::PrimaryAllowPending
            | AuthorityPath::RestoreDevice { .. } => {
                // Thiết bị tin cậy được chấp nhận phải có mặt định
                // danh; tin cậy mà không định danh là ảnh chụp hỏng.
                let require_device_id = || {
                    if snapshot.device_id.is_none() {
                        Err(VaultBackupError::SnapshotMismatch)
                    } else {
                        Ok(())
                    }
                };
                match snapshot.device_trust {
                    DeviceTrustState::TrustedPrimary => require_device_id(),
                    DeviceTrustState::TrustedSecondary
                        if matches!(path, AuthorityPath::RestoreDevice { .. }) =>
                    {
                        require_device_id()
                    }
                    DeviceTrustState::TrustedSecondary => Err(VaultBackupError::DeviceNotPrimary),
                    DeviceTrustState::Untrusted => Err(VaultBackupError::DeviceNotTrusted),
                    DeviceTrustState::Revoked => Err(VaultBackupError::DeviceUnavailable),
                    DeviceTrustState::Unknown => Err(VaultBackupError::DeviceUnknown),
                }
            }
        }
    }

    fn next_generation(&self) -> Result<u64, VaultBackupError> {
        self.generation
            .checked_add(1)
            .ok_or(VaultBackupError::Overflow)
    }

    fn is_last_operation(&self, operation_id: VaultBackupOperationId) -> bool {
        self.last_operation.id == operation_id
    }

    /// Nhận diện thử lại thao tác cuối dùng chung cho mọi mutation:
    /// `exact` chỉ được xét khi `operation_id` đúng thao tác cuối
    /// (khác trục là `OperationConflict` trước mọi kiểm tra pha/
    /// bằng chứng tiếp theo của từng thao tác); không phải thao tác
    /// cuối thì không xét `exact` và trả `false`.
    fn check_retry(
        &self,
        operation_id: VaultBackupOperationId,
        exact: impl FnOnce(&VaultBackupFingerprintKind) -> bool,
    ) -> Result<bool, VaultBackupError> {
        if !self.is_last_operation(operation_id) {
            return Ok(false);
        }
        if !exact(&self.last_operation.fingerprint.kind) {
            return Err(VaultBackupError::OperationConflict);
        }
        Ok(true)
    }

    /// Kết cục thử lại exact thao tác cuối sau khi gắn kết/cửa sổ
    /// tươi đã qua: trạng thái/cấu hình/sequence/watermark hiện tại
    /// phải đúng kết quả đã ghi.
    fn retry_outcome(&self) -> Result<VaultBackupOutcome, VaultBackupError> {
        let fingerprint = &self.last_operation.fingerprint;
        if self.state != fingerprint.resulting_state
            || self.settings != fingerprint.resulting_settings
            || self.next_sequence != fingerprint.resulting_next_sequence
            || self.pruned_through_sequence != fingerprint.resulting_pruned_through_sequence
            || self.generation != fingerprint.resulting_generation
        {
            return Err(VaultBackupError::SnapshotMismatch);
        }
        Ok(match self.last_operation.outcome {
            VaultBackupRecordedOutcome::Applied => VaultBackupOutcome::AlreadyApplied,
            VaultBackupRecordedOutcome::NoChange => VaultBackupOutcome::NoChange,
        })
    }

    /// Ghi kết cục một thao tác đã qua mọi cổng và đã áp chuyển trạng
    /// thái lên `self`: fingerprint kết quả suy từ trạng thái hiện
    /// tại sau chuyển. Chỉ gọi sau khi mọi kiểm tra/overflow đã xong
    /// để từ chối không đổi trạng thái.
    fn commit(
        &mut self,
        operation_id: VaultBackupOperationId,
        kind: VaultBackupFingerprintKind,
        recorded: VaultBackupRecordedOutcome,
        generation: u64,
        now: UnixSeconds,
    ) {
        let fingerprint = VaultBackupOperationFingerprint {
            kind,
            base_generation: self.generation,
            resulting_generation: generation,
            resulting_state: self.state,
            resulting_settings: self.settings,
            resulting_next_sequence: self.next_sequence,
            resulting_pruned_through_sequence: self.pruned_through_sequence,
        };
        self.generation = generation;
        self.last_event_at = now;
        self.last_operation = VaultBackupLastOperation {
            id: operation_id,
            fingerprint,
            outcome: recorded,
            recorded_at: now,
        };
    }

    fn entry(&self, snapshot_id: VaultSnapshotId) -> Option<&VaultSnapshotEntry> {
        self.snapshots.iter().find(|entry| entry.id == snapshot_id)
    }

    /// Cấu hình/bật sao lưu: từ `NotConfigured`/`Disabled` vào
    /// `Enabled { since: now }` với cấu hình trình bày; đang
    /// `Enabled` đổi chế độ/mạng (đích chỉ đổi được trước ảnh chụp
    /// đầu tiên) giữ nguyên `since`; giống hệt khi đang `Enabled` là
    /// `NoChange` có ghi bản ghi, không hiệu ứng. Chỉ máy chính tin
    /// cậy + `Active`; loại đích `Unknown` bị từ chối ở bước pha sau
    /// nhận diện thử lại/xung đột.
    ///
    /// # Errors
    ///
    /// [`VaultBackupError`] theo thứ tự kiểm ở doc module; ra ngoài
    /// chỉ trả `public_code` generic.
    pub fn configure(
        &mut self,
        operation_id: VaultBackupOperationId,
        snapshot: &VaultBackupSnapshot,
        settings: BackupSettings,
        policy: VaultBackupPolicy,
        now: UnixSeconds,
    ) -> Result<VaultBackupOutcome, VaultBackupError> {
        self.check_preamble(snapshot, policy, now)?;
        Self::check_authority(snapshot, AuthorityPath::PrimaryBlockPending)?;
        let device_id = snapshot.device_id.expect("primary checked");
        let is_retry = self.check_retry(operation_id, |kind| match kind {
            VaultBackupFingerprintKind::Configure {
                device_id: recorded_device,
                settings: recorded_settings,
            } => *recorded_device == device_id && *recorded_settings == settings,
            _ => false,
        })?;
        if is_retry {
            return self.retry_outcome();
        }
        if settings.destination_kind == BackupDestinationKind::Unknown {
            return Err(VaultBackupError::UnsupportedDestinationKind);
        }
        if self.has_any_snapshot()
            && let Some(current) = self.settings
            && (current.destination != settings.destination
                || current.destination_kind != settings.destination_kind)
        {
            return Err(VaultBackupError::DestinationImmutable);
        }
        let generation = self.next_generation()?;
        let recorded = if matches!(self.state, VaultBackupState::Enabled { .. })
            && self.settings == Some(settings)
        {
            VaultBackupRecordedOutcome::NoChange
        } else {
            if !matches!(self.state, VaultBackupState::Enabled { .. }) {
                self.state = VaultBackupState::Enabled { since: now };
            }
            self.settings = Some(settings);
            VaultBackupRecordedOutcome::Applied
        };
        self.commit(
            operation_id,
            VaultBackupFingerprintKind::Configure {
                device_id,
                settings,
            },
            recorded,
            generation,
            now,
        );
        Ok(match recorded {
            VaultBackupRecordedOutcome::Applied => VaultBackupOutcome::Applied {
                effects: vec![VaultBackupEffect::Audit(VaultBackupAuditKind::Configured)],
            },
            VaultBackupRecordedOutcome::NoChange => VaultBackupOutcome::NoChange,
        })
    }

    /// Tắt sao lưu từ `Enabled` qua grant §4.4 `DisableBackup`
    /// exact (xem doc module; ngoại lệ tiêu hao thứ năm cho thử lại
    /// exact grant tươi cùng UUID). Chờ đổi email kiểm lại trục khởi
    /// tạo lúc tiêu thụ: phía khởi tạo (kể cả initiator `Unknown`)
    /// bị `AccountRestricted` kể cả grant mint trước hạn chế và thử
    /// lại exact, thiết bị chính khác tắt được; khóa phòng thủ chặn
    /// tắt mọi presenter. Bản đang ghi thành `Failed {
    /// CancelledByDisable }` kèm hiệu ứng dọn; bản hoàn tất/cấu
    /// hình/đích/pin không bị đụng. Grant tiêu hao theo giá trị kể
    /// cả khi bị từ chối. `expected_session_binding` bắt buộc do
    /// server suy từ phiên presenter đang sống, không lấy từ grant;
    /// grant cũ không bind hoặc sai phiên đều chối, kể cả exact retry.
    ///
    /// # Errors
    ///
    /// [`VaultBackupError`] theo thứ tự kiểm ở doc module; ra ngoài
    /// chỉ trả `public_code` generic.
    // Keep the independent presenter session and both policies explicit.
    #[allow(clippy::too_many_arguments)]
    pub fn disable(
        &mut self,
        operation_id: VaultBackupOperationId,
        snapshot: &VaultBackupSnapshot,
        grant: SensitiveActionGrant,
        expected_session_binding: GrantSessionBinding,
        policy: VaultBackupPolicy,
        sensitive_policy: SensitiveActionPolicy,
        now: UnixSeconds,
    ) -> Result<VaultBackupOutcome, VaultBackupError> {
        policy.validate()?;
        sensitive_policy
            .validate()
            .map_err(|_| VaultBackupError::InvalidPolicy)?;
        self.check_clock_and_snapshot(snapshot, now)?;
        Self::check_authority(snapshot, AuthorityPath::PrimaryAllowPending)?;
        // Kiểm lại trục hạn chế/khởi tạo lúc tiêu thụ (Part A):
        // grant mint trước khi chờ đổi email xuất hiện không lách
        // được phía khởi tạo, kể cả thử lại exact; presenter là
        // thiết bị trình grant. Trước nhận diện thử lại/gắn kết/
        // cửa sổ và mọi mutate nên từ chối không đổi trạng thái/
        // generation/mốc sự kiện, không tiêu hao định danh. Cấu
        // hình/bắt đầu không đổi: chờ vẫn chặn thô ở
        // `PrimaryBlockPending`, khóa vẫn chặn tắt ở thẩm quyền.
        check_restriction_at_consume(
            snapshot.restriction,
            SensitiveAction::DisableBackup,
            grant.device_id(),
        )
        .map_err(|denial| match denial {
            SensitiveActionDenial::RestrictionUnknown => VaultBackupError::RestrictionUnknown,
            _ => VaultBackupError::AccountRestricted,
        })?;
        let device_id = snapshot.device_id.expect("primary checked");
        let is_retry = self.check_retry(operation_id, |kind| match kind {
            VaultBackupFingerprintKind::Disable {
                device_id: recorded_device,
                method,
            } => {
                grant.operation_id().as_uuid() == operation_id.as_uuid()
                    && grant.account_id() == self.account_id
                    && *recorded_device == device_id
                    && grant.device_id() == Some(device_id)
                    && grant.method() == *method
                    && grant.action() == SensitiveAction::DisableBackup
            }
            _ => false,
        })?;
        if grant.action() != SensitiveAction::DisableBackup
            || grant.account_id() != self.account_id
            || grant.device_id() != Some(device_id)
            || grant.operation_id().as_uuid() != operation_id.as_uuid()
            || grant.is_pending_email_change_retry()
            || !grant.is_bound_to_session(expected_session_binding)
        {
            return Err(VaultBackupError::GrantMismatch);
        }
        if !grant.obligations().is_empty() {
            return Err(VaultBackupError::ObligationsMismatch);
        }
        if !disable_method_allowed(grant.method()) {
            return Err(VaultBackupError::GrantMethodNotAllowed);
        }
        let cap = policy
            .max_assertion_window_seconds
            .min(sensitive_policy.max_reauthentication_window_secs);
        check_window(
            grant.observed_at(),
            grant.valid_until(),
            cap,
            now,
            Some(self.last_event_at),
            VaultBackupError::GrantWindowTooLong,
            VaultBackupError::GrantOutsideValidityWindow,
        )?;
        if is_retry {
            return self.retry_outcome();
        }
        if !matches!(self.state, VaultBackupState::Enabled { .. }) {
            return Err(VaultBackupError::InvalidPhase);
        }
        let generation = self.next_generation()?;
        let mut effects = vec![
            VaultBackupEffect::Audit(VaultBackupAuditKind::Disabled),
            VaultBackupEffect::CancelScheduledBackup,
        ];
        if let Some(entry) = self
            .snapshots
            .iter_mut()
            .find(|entry| matches!(entry.state, VaultSnapshotState::Writing { .. }))
        {
            entry.state = VaultSnapshotState::Failed {
                failed_at: now,
                cause: SnapshotFailureCause::CancelledByDisable,
            };
            effects.push(VaultBackupEffect::CleanupIncompleteSnapshot {
                snapshot_id: entry.id,
                sequence: entry.sequence,
            });
        }
        effects.push(VaultBackupEffect::NotifyOwnerSecurityEvent(
            VaultBackupNotificationKind::BackupDisabled,
        ));
        self.state = VaultBackupState::Disabled { since: now };
        self.commit(
            operation_id,
            VaultBackupFingerprintKind::Disable {
                device_id,
                method: grant.method(),
            },
            VaultBackupRecordedOutcome::Applied,
            generation,
            now,
        );
        Ok(VaultBackupOutcome::Applied { effects })
    }

    /// Đường thoát trần hạ bounded (doc module, mục retention):
    /// mọi entry đang theo dõi đều là `Complete` và số `Complete`
    /// vượt sàn retention của chính sách hiện hành. Chỉ xét khi
    /// tập theo dõi đã chạm/vượt trần và không bản `Writing` (cổng
    /// `Writing` kiểm trước): `Complete` thuần không dọn được nên
    /// chặn `start` ở đây brick sao lưu, trong khi hoàn tất bản
    /// thoát prune xuống đúng sàn. Còn `Failed`/`PrunePending`
    /// thì không thoát — chúng có đường dọn và phải dọn trước,
    /// nên đường thoát không tích lũy entry qua chu kỳ
    /// thất bại/hoàn tất chưa dọn.
    fn lowered_cap_escape_available(&self, policy: VaultBackupPolicy) -> bool {
        self.complete_count() > policy.min_retained_complete as usize
            && self.snapshots.iter().all(VaultSnapshotEntry::is_complete)
    }

    /// Bắt đầu ghi một ảnh chụp mới: sequence do aggregate cấp
    /// (`next_sequence`, checked, không tái dùng). Chỉ `Enabled` +
    /// máy chính tin cậy + `Active`, không bản đang ghi khác, chưa
    /// chạm trần theo dõi hoặc đủ điều kiện đường thoát trần hạ
    /// bounded (mọi entry `Complete` trên sàn retention — đúng một
    /// `Writing` vượt trần, mọi cổng còn lại nguyên vẹn), mạng
    /// quan sát khớp cấu hình, định danh ảnh chụp chưa dùng trong
    /// tập theo dõi/thao tác cuối.
    ///
    /// # Errors
    ///
    /// [`VaultBackupError`] theo thứ tự kiểm ở doc module; ra ngoài
    /// chỉ trả `public_code` generic.
    pub fn start(
        &mut self,
        operation_id: VaultBackupOperationId,
        snapshot: &VaultBackupSnapshot,
        snapshot_id: VaultSnapshotId,
        network: BackupNetworkObservation,
        policy: VaultBackupPolicy,
        now: UnixSeconds,
    ) -> Result<VaultBackupOutcome, VaultBackupError> {
        self.check_preamble(snapshot, policy, now)?;
        Self::check_authority(snapshot, AuthorityPath::PrimaryBlockPending)?;
        let device_id = snapshot.device_id.expect("primary checked");
        let is_retry = self.check_retry(operation_id, |kind| match kind {
            VaultBackupFingerprintKind::Start {
                device_id: recorded_device,
                snapshot_id: recorded_snapshot,
                network: recorded_network,
                ..
            } => {
                *recorded_device == device_id
                    && *recorded_snapshot == snapshot_id
                    && *recorded_network == network
            }
            _ => false,
        })?;
        if is_retry {
            return self.retry_outcome();
        }
        let settings = match (self.state, self.settings) {
            (VaultBackupState::Enabled { .. }, Some(settings)) => settings,
            _ => return Err(VaultBackupError::InvalidPhase),
        };
        if self.has_writing() {
            return Err(VaultBackupError::WritingInProgress);
        }
        if self.snapshots.len() >= policy.max_tracked_snapshots as usize
            && !self.lowered_cap_escape_available(policy)
        {
            return Err(VaultBackupError::TrackedSnapshotLimit);
        }
        if !network_allowed(settings.network, network) {
            return Err(VaultBackupError::NetworkNotAllowed);
        }
        if self.entry(snapshot_id).is_some()
            || self.last_operation_snapshot_id() == Some(snapshot_id)
        {
            return Err(VaultBackupError::SnapshotIdReused);
        }
        let sequence = self.next_sequence;
        let next_sequence = sequence.checked_add(1).ok_or(VaultBackupError::Overflow)?;
        let generation = self.next_generation()?;
        self.snapshots.push(VaultSnapshotEntry {
            id: snapshot_id,
            sequence,
            started_at: now,
            state: VaultSnapshotState::Writing { device_id },
        });
        self.next_sequence = next_sequence;
        self.commit(
            operation_id,
            VaultBackupFingerprintKind::Start {
                device_id,
                snapshot_id,
                sequence,
                network,
            },
            VaultBackupRecordedOutcome::Applied,
            generation,
            now,
        );
        Ok(VaultBackupOutcome::Applied {
            effects: vec![VaultBackupEffect::Audit(
                VaultBackupAuditKind::SnapshotStarted,
            )],
        })
    }

    fn last_operation_snapshot_id(&self) -> Option<VaultSnapshotId> {
        match &self.last_operation.fingerprint.kind {
            VaultBackupFingerprintKind::Start { snapshot_id, .. }
            | VaultBackupFingerprintKind::Complete { snapshot_id, .. }
            | VaultBackupFingerprintKind::Fail { snapshot_id, .. }
            | VaultBackupFingerprintKind::Abort { snapshot_id, .. }
            | VaultBackupFingerprintKind::ConfirmCleanup { snapshot_id, .. }
            | VaultBackupFingerprintKind::BeginRestore { snapshot_id, .. }
            | VaultBackupFingerprintKind::CompleteRestore { snapshot_id, .. }
            | VaultBackupFingerprintKind::AbortRestore { snapshot_id, .. }
            | VaultBackupFingerprintKind::CancelRestorePinRevokedDevice { snapshot_id, .. } => {
                Some(*snapshot_id)
            }
            VaultBackupFingerprintKind::Create { .. }
            | VaultBackupFingerprintKind::Configure { .. }
            | VaultBackupFingerprintKind::Disable { .. }
            | VaultBackupFingerprintKind::ObserveTime { .. } => None,
        }
    }

    /// Hoàn tất bản đang ghi qua khẳng định server đã xác minh
    /// (đường hệ thống nội bộ, `Active`|`Inactive`): `Writing ->
    /// Complete`, rồi prune các bản cũ nhất vượt sàn retention
    /// (không bản mới nhất, không bản ghim) thành `PrunePending`
    /// kèm hiệu ứng xóa theo sequence tăng — gồm bản `Writing` của
    /// đường thoát trần hạ: prune xuống đúng sàn kể cả khi bản ghim
    /// bị bỏ qua, `PrunePending` vẫn tính retention tới khi xác
    /// nhận xóa. Format thấp hơn bản
    /// hoàn tất mới nhất còn giữ bị từ chối; bytes/format 0 bị từ
    /// chối ở bước pha. Khẳng định tiêu hao theo giá trị kể cả khi
    /// bị từ chối.
    ///
    /// # Errors
    ///
    /// [`VaultBackupError`] theo thứ tự kiểm ở doc module; ra ngoài
    /// chỉ trả `public_code` generic.
    pub fn complete(
        &mut self,
        operation_id: VaultBackupOperationId,
        snapshot: &VaultBackupSnapshot,
        assertion: VerifiedBackupCompletionAssertion,
        policy: VaultBackupPolicy,
        now: UnixSeconds,
    ) -> Result<VaultBackupOutcome, VaultBackupError> {
        self.check_preamble(snapshot, policy, now)?;
        Self::check_authority(snapshot, AuthorityPath::System)?;
        let is_retry = self.check_retry(operation_id, |kind| match kind {
            VaultBackupFingerprintKind::Complete {
                device_id,
                snapshot_id,
                sequence,
                ciphertext_bytes,
                format_version,
                ..
            } => {
                assertion.operation_id == operation_id
                    && assertion.account_id == self.account_id
                    && assertion.device_id == *device_id
                    && assertion.snapshot_id == *snapshot_id
                    && assertion.sequence == *sequence
                    && assertion.ciphertext_bytes == *ciphertext_bytes
                    && assertion.format_version == *format_version
            }
            _ => false,
        })?;
        if assertion.operation_id != operation_id || assertion.account_id != self.account_id {
            return Err(VaultBackupError::AssertionMismatch);
        }
        if assertion.expected_generation != self.generation {
            return Err(VaultBackupError::SnapshotMismatch);
        }
        if !is_retry && let Some(writing) = self.writing() {
            let writing_device = match writing.state {
                VaultSnapshotState::Writing { device_id } => device_id,
                _ => unreachable!("writing checked"),
            };
            if assertion.snapshot_id != writing.id
                || assertion.sequence != writing.sequence
                || assertion.device_id != writing_device
            {
                return Err(VaultBackupError::AssertionMismatch);
            }
        }
        check_window(
            assertion.observed_at,
            assertion.valid_until,
            policy.max_assertion_window_seconds,
            now,
            Some(self.last_event_at),
            VaultBackupError::AssertionWindowTooLong,
            VaultBackupError::AssertionOutsideValidityWindow,
        )?;
        if is_retry {
            return self.retry_outcome();
        }
        if !self.has_writing() {
            return Err(VaultBackupError::InvalidPhase);
        }
        if assertion.ciphertext_bytes == 0 || assertion.format_version == 0 {
            return Err(VaultBackupError::InvalidPhase);
        }
        let latest_format = self
            .snapshots
            .iter()
            .rev()
            .find_map(|entry| entry.format_version());
        if latest_format.is_some_and(|latest| assertion.format_version < latest) {
            return Err(VaultBackupError::FormatDowngrade);
        }
        let generation = self.next_generation()?;
        let snapshot_id = assertion.snapshot_id;
        let sequence = assertion.sequence;
        for entry in &mut self.snapshots {
            if entry.id == snapshot_id {
                entry.state = VaultSnapshotState::Complete {
                    completed_at: now,
                    ciphertext_bytes: assertion.ciphertext_bytes,
                    format_version: assertion.format_version,
                };
            }
        }
        // Prune vượt sàn: đánh dấu bản Complete cũ nhất (không mới
        // nhất, không ghim) tới khi số Complete chưa đánh dấu bằng
        // sàn. PrunePending vẫn tính retention tới khi xác nhận xóa.
        let mut pruned: Vec<(VaultSnapshotId, u64)> = Vec::new();
        loop {
            let unmarked = self.complete_count();
            if unmarked <= policy.min_retained_complete as usize {
                break;
            }
            let latest_sequence = self
                .snapshots
                .iter()
                .rev()
                .find(|entry| entry.is_complete())
                .map(|entry| entry.sequence);
            let pinned = self.restore_pin.as_ref().map(|pin| pin.snapshot_id);
            let candidate = self.snapshots.iter().position(|entry| {
                entry.is_complete()
                    && Some(entry.sequence) != latest_sequence
                    && Some(entry.id) != pinned
            });
            let Some(index) = candidate else { break };
            let entry = &mut self.snapshots[index];
            if let VaultSnapshotState::Complete {
                completed_at,
                ciphertext_bytes,
                format_version,
            } = entry.state
            {
                entry.state = VaultSnapshotState::PrunePending {
                    completed_at,
                    ciphertext_bytes,
                    format_version,
                    marked_at: now,
                };
                pruned.push((entry.id, entry.sequence));
            }
        }
        // Marker chỉ sống trên entry Complete: bản vừa đánh dấu
        // prune mất marker cùng mutation; bản sao lưu mới hoàn tất
        // đóng fallback cũ — mọi marker còn lại bị xóa, fallback
        // qua bản mới nhất mới phải chứng minh lại bằng kết luận
        // thiếu dữ liệu/lệch toàn vẹn trên chính bản mới (CTO D4).
        self.restore_unusable_sequences.clear();
        let mut effects = vec![VaultBackupEffect::Audit(
            VaultBackupAuditKind::SnapshotCompleted,
        )];
        for (pruned_id, pruned_sequence) in &pruned {
            effects.push(VaultBackupEffect::DeletePrunedSnapshot {
                snapshot_id: *pruned_id,
                sequence: *pruned_sequence,
            });
        }
        effects.push(VaultBackupEffect::NotifyOwner(
            VaultBackupNotificationKind::BackupCompleted,
        ));
        self.commit(
            operation_id,
            VaultBackupFingerprintKind::Complete {
                device_id: assertion.device_id,
                snapshot_id,
                sequence,
                ciphertext_bytes: assertion.ciphertext_bytes,
                format_version: assertion.format_version,
                pruned,
            },
            VaultBackupRecordedOutcome::Applied,
            generation,
            now,
        );
        Ok(VaultBackupOutcome::Applied { effects })
    }

    /// Ghi nhận bản đang ghi thất bại (đường hệ thống nội bộ,
    /// `Active`|`Inactive`, cấm endpoint người dùng): `Writing ->
    /// Failed` nguyên nhân đóng trình bày; nguyên nhân `Unknown`/
    /// `CancelledByDisable`/`AbortedByOwner` trình qua đường này bị
    /// từ chối ở bước pha (hai nguyên nhân sau chỉ do `disable`/
    /// `abort` ghi). Bản chỉ rời tập theo dõi khi dọn dẹp xác nhận.
    ///
    /// # Errors
    ///
    /// [`VaultBackupError`] theo thứ tự kiểm ở doc module; ra ngoài
    /// chỉ trả `public_code` generic.
    pub fn fail(
        &mut self,
        operation_id: VaultBackupOperationId,
        snapshot: &VaultBackupSnapshot,
        snapshot_id: VaultSnapshotId,
        cause: SnapshotFailureCause,
        policy: VaultBackupPolicy,
        now: UnixSeconds,
    ) -> Result<VaultBackupOutcome, VaultBackupError> {
        self.check_preamble(snapshot, policy, now)?;
        Self::check_authority(snapshot, AuthorityPath::System)?;
        let is_retry = self.check_retry(operation_id, |kind| match kind {
            VaultBackupFingerprintKind::Fail {
                snapshot_id: recorded_snapshot,
                cause: recorded_cause,
                ..
            } => *recorded_snapshot == snapshot_id && *recorded_cause == cause,
            _ => false,
        })?;
        if is_retry {
            return self.retry_outcome();
        }
        if !matches!(
            cause,
            SnapshotFailureCause::UploadInterrupted | SnapshotFailureCause::ProviderUnavailable
        ) {
            return Err(VaultBackupError::InvalidPhase);
        }
        let generation = self.next_generation()?;
        let sequence = self.fail_writing(snapshot_id, cause, now)?;
        self.commit(
            operation_id,
            VaultBackupFingerprintKind::Fail {
                snapshot_id,
                sequence,
                cause,
            },
            VaultBackupRecordedOutcome::Applied,
            generation,
            now,
        );
        Ok(VaultBackupOutcome::Applied {
            effects: vec![
                VaultBackupEffect::Audit(VaultBackupAuditKind::SnapshotFailed),
                VaultBackupEffect::CleanupIncompleteSnapshot {
                    snapshot_id,
                    sequence,
                },
                VaultBackupEffect::NotifyOwner(VaultBackupNotificationKind::BackupFailed),
            ],
        })
    }

    /// Máy chính `Active` hủy bản đang ghi: `Writing -> Failed {
    /// AbortedByOwner }`. Thiết bị phụ/chỉ-OTP bị từ chối ở thẩm
    /// quyền.
    ///
    /// # Errors
    ///
    /// [`VaultBackupError`] theo thứ tự kiểm ở doc module; ra ngoài
    /// chỉ trả `public_code` generic.
    pub fn abort(
        &mut self,
        operation_id: VaultBackupOperationId,
        snapshot: &VaultBackupSnapshot,
        snapshot_id: VaultSnapshotId,
        policy: VaultBackupPolicy,
        now: UnixSeconds,
    ) -> Result<VaultBackupOutcome, VaultBackupError> {
        self.check_preamble(snapshot, policy, now)?;
        Self::check_authority(snapshot, AuthorityPath::PrimaryAllowPending)?;
        let device_id = snapshot.device_id.expect("primary checked");
        let is_retry = self.check_retry(operation_id, |kind| match kind {
            VaultBackupFingerprintKind::Abort {
                device_id: recorded_device,
                snapshot_id: recorded_snapshot,
                ..
            } => *recorded_device == device_id && *recorded_snapshot == snapshot_id,
            _ => false,
        })?;
        if is_retry {
            return self.retry_outcome();
        }
        let generation = self.next_generation()?;
        let sequence = self.fail_writing(snapshot_id, SnapshotFailureCause::AbortedByOwner, now)?;
        self.commit(
            operation_id,
            VaultBackupFingerprintKind::Abort {
                device_id,
                snapshot_id,
                sequence,
            },
            VaultBackupRecordedOutcome::Applied,
            generation,
            now,
        );
        Ok(VaultBackupOutcome::Applied {
            effects: vec![
                VaultBackupEffect::Audit(VaultBackupAuditKind::SnapshotFailed),
                VaultBackupEffect::CleanupIncompleteSnapshot {
                    snapshot_id,
                    sequence,
                },
                VaultBackupEffect::NotifyOwner(VaultBackupNotificationKind::BackupFailed),
            ],
        })
    }

    fn fail_writing(
        &mut self,
        snapshot_id: VaultSnapshotId,
        cause: SnapshotFailureCause,
        now: UnixSeconds,
    ) -> Result<u64, VaultBackupError> {
        let entry = self
            .snapshots
            .iter_mut()
            .find(|entry| entry.id == snapshot_id)
            .ok_or(VaultBackupError::InvalidPhase)?;
        if !matches!(entry.state, VaultSnapshotState::Writing { .. }) {
            return Err(VaultBackupError::InvalidPhase);
        }
        entry.state = VaultSnapshotState::Failed {
            failed_at: now,
            cause,
        };
        Ok(entry.sequence)
    }

    /// Xác nhận dọn dẹp đã xóa thật ở đích qua khẳng định server
    /// (đường hệ thống nội bộ): `IncompleteCleanup` chỉ cho bản
    /// `Failed`, `PrunedSnapshotDeletion` chỉ cho bản `PrunePending`
    /// cũ nhất đang chờ (thứ tự sequence). Watermark là tiền tố liên
    /// tục đã rời tập theo dõi và chỉ tiến tại prune-confirm qua các
    /// sequence liên tục đã trống: prune-confirm bản bị ghim-bỏ-qua
    /// hay có bản `Failed` cũ hơn xen giữa không nhảy watermark qua
    /// entry còn lại (watermark đứng yên, có thể chậm hơn thực tế;
    /// xem doc module). `IncompleteCleanup` không tiến watermark.
    /// Hai loại không thay thế nhau; bản `Complete`/`Writing` không
    /// dọn qua đường này. Khẳng định tiêu hao theo giá trị kể cả khi
    /// bị từ chối.
    ///
    /// # Errors
    ///
    /// [`VaultBackupError`] theo thứ tự kiểm ở doc module; ra ngoài
    /// chỉ trả `public_code` generic.
    pub fn confirm_cleanup(
        &mut self,
        operation_id: VaultBackupOperationId,
        snapshot: &VaultBackupSnapshot,
        assertion: BackupCleanupAssertion,
        policy: VaultBackupPolicy,
        now: UnixSeconds,
    ) -> Result<VaultBackupOutcome, VaultBackupError> {
        self.check_preamble(snapshot, policy, now)?;
        Self::check_authority(snapshot, AuthorityPath::System)?;
        let is_retry = self.check_retry(operation_id, |kind| match kind {
            VaultBackupFingerprintKind::ConfirmCleanup {
                snapshot_id,
                sequence,
                kind,
            } => {
                assertion.operation_id == operation_id
                    && assertion.account_id == self.account_id
                    && assertion.snapshot_id == *snapshot_id
                    && assertion.sequence == *sequence
                    && assertion.kind == *kind
            }
            _ => false,
        })?;
        if assertion.operation_id != operation_id || assertion.account_id != self.account_id {
            return Err(VaultBackupError::AssertionMismatch);
        }
        if assertion.expected_generation != self.generation {
            return Err(VaultBackupError::SnapshotMismatch);
        }
        if !is_retry
            && let Some(entry) = self.entry(assertion.snapshot_id)
            && entry.sequence != assertion.sequence
        {
            return Err(VaultBackupError::AssertionMismatch);
        }
        check_window(
            assertion.observed_at,
            assertion.valid_until,
            policy.max_assertion_window_seconds,
            now,
            Some(self.last_event_at),
            VaultBackupError::AssertionWindowTooLong,
            VaultBackupError::AssertionOutsideValidityWindow,
        )?;
        if is_retry {
            return self.retry_outcome();
        }
        let index = self
            .snapshots
            .iter()
            .position(|entry| entry.id == assertion.snapshot_id)
            .ok_or(VaultBackupError::InvalidPhase)?;
        let entry = &self.snapshots[index];
        match (assertion.kind, entry.state) {
            (BackupCleanupKind::IncompleteCleanup, VaultSnapshotState::Failed { .. }) => {}
            (
                BackupCleanupKind::PrunedSnapshotDeletion,
                VaultSnapshotState::PrunePending { .. },
            ) => {
                let oldest_pending = self
                    .snapshots
                    .iter()
                    .find(|candidate| {
                        matches!(candidate.state, VaultSnapshotState::PrunePending { .. })
                    })
                    .map(|candidate| candidate.sequence);
                if oldest_pending != Some(assertion.sequence) {
                    return Err(VaultBackupError::InvalidPhase);
                }
            }
            _ => return Err(VaultBackupError::InvalidPhase),
        }
        let generation = self.next_generation()?;
        let snapshot_id = assertion.snapshot_id;
        let sequence = assertion.sequence;
        let kind = assertion.kind;
        self.snapshots.remove(index);
        self.restore_unusable_sequences
            .retain(|marked| *marked != sequence);
        if kind == BackupCleanupKind::PrunedSnapshotDeletion {
            // Watermark tiền tố liên tục: chỉ tiến qua sequence
            // `watermark + 1` đã rời tập theo dõi, không nhảy qua
            // entry còn lại (bản ghim/`Failed` cũ hơn xen giữa).
            while let Some(next) = self.pruned_through_sequence.checked_add(1) {
                if next >= self.next_sequence
                    || self.snapshots.iter().any(|entry| entry.sequence == next)
                {
                    break;
                }
                self.pruned_through_sequence = next;
            }
        }
        self.commit(
            operation_id,
            VaultBackupFingerprintKind::ConfirmCleanup {
                snapshot_id,
                sequence,
                kind,
            },
            VaultBackupRecordedOutcome::Applied,
            generation,
            now,
        );
        Ok(VaultBackupOutcome::Applied {
            effects: vec![VaultBackupEffect::Audit(
                VaultBackupAuditKind::CleanupConfirmed,
            )],
        })
    }

    /// Bắt đầu khôi phục từ một bản `Complete` với pin duy nhất qua
    /// khẳng định khóa đã xác minh: tài khoản `Active`, thiết bị
    /// đích tin cậy có mặt và đúng thiết bị trong khẳng định, format
    /// bản không vượt trần ứng dụng trình bày, không pin khác đang
    /// giữ (pin hết TTL vẫn chặn tới khi `observe_time` gỡ), không
    /// đòi `Enabled`, chờ đổi email mất email cũ chặn. Cổng máy
    /// chính D3 và chống rollback D4 kiểm sau exact-retry (doc
    /// module): máy phụ chỉ ghim khi máy chính cũ `Revoked`, chỉ
    /// bản mới nhất hoặc fallback qua marker; bản `Writing` đang
    /// tồn tại không chặn begin (complete kiểm lại nếu nó complete
    /// giữa begin–complete). Ghim không có nghĩa là
    /// chuyển máy chính và tầng gọi không cấp ciphertext trước khi
    /// pin `Applied`; promote riêng qua [`crate::device_registry`]
    /// FR-02a, không promote thì xóa bản quarantine/thử. Khẳng định
    /// tiêu hao theo giá trị kể cả khi bị từ chối.
    ///
    /// # Errors
    ///
    /// [`VaultBackupError`] theo thứ tự kiểm ở doc module; ra ngoài
    /// chỉ trả `public_code` generic.
    pub fn begin_restore(
        &mut self,
        operation_id: VaultBackupOperationId,
        snapshot: &VaultBackupSnapshot,
        assertion: VerifiedRestoreKeyAssertion,
        app_max_format_version: u32,
        policy: VaultBackupPolicy,
        now: UnixSeconds,
    ) -> Result<VaultBackupOutcome, VaultBackupError> {
        let device_id = self.check_restore_preamble(snapshot, policy, now, true)?;
        let is_retry = self.check_retry(operation_id, |kind| match kind {
            VaultBackupFingerprintKind::BeginRestore {
                device_id: recorded_device,
                snapshot_id,
                sequence,
                key_kind,
                app_max_format_version: recorded_max,
            } => {
                assertion.operation_id == operation_id
                    && assertion.account_id == self.account_id
                    && assertion.device_id == *recorded_device
                    && *recorded_device == device_id
                    && assertion.snapshot_id == *snapshot_id
                    && assertion.sequence == *sequence
                    && assertion.key_kind == *key_kind
                    && app_max_format_version == *recorded_max
            }
            _ => false,
        })?;
        if assertion.operation_id != operation_id
            || assertion.account_id != self.account_id
            || assertion.device_id != device_id
        {
            return Err(VaultBackupError::AssertionMismatch);
        }
        if assertion.expected_generation != self.generation {
            return Err(VaultBackupError::SnapshotMismatch);
        }
        if !is_retry
            && let Some(entry) = self.entry(assertion.snapshot_id)
            && entry.sequence != assertion.sequence
        {
            return Err(VaultBackupError::AssertionMismatch);
        }
        check_window(
            assertion.observed_at,
            assertion.valid_until,
            policy.max_assertion_window_seconds,
            now,
            Some(self.last_event_at),
            VaultBackupError::AssertionWindowTooLong,
            VaultBackupError::AssertionOutsideValidityWindow,
        )?;
        if is_retry {
            return self.retry_outcome();
        }
        if self.restore_pin.is_some() {
            return Err(VaultBackupError::RestorePinActive);
        }
        let entry = self
            .entry(assertion.snapshot_id)
            .ok_or(VaultBackupError::InvalidPhase)?;
        let format_version = match entry.state {
            VaultSnapshotState::Complete { format_version, .. } => format_version,
            _ => return Err(VaultBackupError::InvalidPhase),
        };
        if app_max_format_version == 0 || format_version > app_max_format_version {
            return Err(VaultBackupError::FormatUnsupported);
        }
        // Cổng máy chính (CTO D3), sau exact-retry/format.
        Self::check_restore_primary_gate(snapshot)?;
        // Chống rollback (CTO D4). Bản Writing đang tồn tại không
        // chặn begin: nó chưa phải bản Complete mới hơn;
        // complete_restore kiểm lại nếu nó complete giữa
        // begin–complete.
        let sequence = assertion.sequence;
        self.check_restore_freshness(sequence)?;
        let generation = self.next_generation()?;
        let snapshot_id = assertion.snapshot_id;
        self.restore_pin = Some(VaultRestorePin {
            snapshot_id,
            sequence,
            device_id,
            operation_id,
            key_kind: assertion.key_kind,
            started_at: now,
        });
        self.commit(
            operation_id,
            VaultBackupFingerprintKind::BeginRestore {
                device_id,
                snapshot_id,
                sequence,
                key_kind: assertion.key_kind,
                app_max_format_version,
            },
            VaultBackupRecordedOutcome::Applied,
            generation,
            now,
        );
        Ok(VaultBackupOutcome::Applied {
            effects: vec![VaultBackupEffect::Audit(
                VaultBackupAuditKind::RestoreStarted,
            )],
        })
    }

    /// Hoàn tất khôi phục đang ghim trên đúng thiết bị đích qua
    /// khẳng định kết luận đã thẩm định, gắn exact pin/entry (loại
    /// khóa, thao tác bắt đầu, bytes/format, digest manifest khác
    /// 0). Cổng máy chính D3 kiểm lại sau exact-retry/TTL: máy phụ
    /// khi máy chính cũ còn hoạt động bị chối, pin giữ, không ghi.
    /// Chống rollback kiểm lại sau cổng máy chính, trước kết luận:
    /// bản `Complete` mới hơn pin chưa marker (kể cả bản `Writing`
    /// vừa complete giữa begin–complete) là
    /// `RestoreSnapshotSuperseded`, pin giữ, không ghi marker kể cả
    /// kết luận thiếu dữ liệu/lệch toàn vẹn của bản cũ. `Verified`
    /// gỡ pin, xóa marker của chính sequence đó và phát
    /// `VaultRestoreVerified` mang chuỗi
    /// exact cho promote — không phải bằng chứng chuyển máy chính,
    /// bản khôi phục ở quarantine tới khi promote riêng qua
    /// [`crate::device_registry`] thành công, không promote thì xóa
    /// bản quarantine/thử chống hai két (doc module).
    /// `MissingData`/`IntegrityMismatch` là thao tác ghi marker +
    /// `Audit(RestoreFailed)`, không hiệu ứng verified;
    /// `KeyUnavailable`/`Unknown` bị từ chối, pin giữ, không ghi.
    /// Pin đã quá TTL bị từ chối fail-closed (gỡ qua `observe_time`
    /// trước). Khẳng định tiêu hao theo giá trị kể cả khi bị từ chối.
    ///
    /// # Errors
    ///
    /// [`VaultBackupError`] theo thứ tự kiểm ở doc module; ra ngoài
    /// chỉ trả `public_code` generic.
    pub fn complete_restore(
        &mut self,
        operation_id: VaultBackupOperationId,
        snapshot: &VaultBackupSnapshot,
        assertion: RestoreCompletionAssertion,
        policy: VaultBackupPolicy,
        now: UnixSeconds,
    ) -> Result<VaultBackupOutcome, VaultBackupError> {
        let device_id = self.check_restore_preamble(snapshot, policy, now, false)?;
        let is_retry = self.check_retry(operation_id, |kind| match kind {
            VaultBackupFingerprintKind::CompleteRestore {
                device_id: recorded_device,
                snapshot_id,
                sequence,
                key_kind,
                begin_operation_id,
                ciphertext_bytes,
                format_version,
                manifest_digest,
                conclusion,
            } => {
                assertion.operation_id == operation_id
                    && assertion.account_id == self.account_id
                    && assertion.device_id == *recorded_device
                    && *recorded_device == device_id
                    && assertion.snapshot_id == *snapshot_id
                    && assertion.sequence == *sequence
                    && assertion.key_kind == *key_kind
                    && assertion.begin_operation_id == *begin_operation_id
                    && assertion.ciphertext_bytes == *ciphertext_bytes
                    && assertion.format_version == *format_version
                    && assertion.manifest_digest == *manifest_digest
                    && assertion.conclusion == *conclusion
            }
            _ => false,
        })?;
        if assertion.operation_id != operation_id
            || assertion.account_id != self.account_id
            || assertion.device_id != device_id
            || assertion.manifest_digest == [0; 32]
        {
            return Err(VaultBackupError::AssertionMismatch);
        }
        if assertion.expected_generation != self.generation {
            return Err(VaultBackupError::SnapshotMismatch);
        }
        if !is_retry && let Some(pin) = &self.restore_pin {
            let entry_matches = self.entry(assertion.snapshot_id).is_some_and(|entry| {
                entry.is_complete_with(assertion.ciphertext_bytes, assertion.format_version)
            });
            if assertion.snapshot_id != pin.snapshot_id
                || assertion.sequence != pin.sequence
                || assertion.device_id != pin.device_id
                || assertion.key_kind != pin.key_kind
                || assertion.begin_operation_id != pin.operation_id
                || !entry_matches
            {
                return Err(VaultBackupError::AssertionMismatch);
            }
        }
        check_window(
            assertion.observed_at,
            assertion.valid_until,
            policy.max_assertion_window_seconds,
            now,
            Some(self.last_event_at),
            VaultBackupError::AssertionWindowTooLong,
            VaultBackupError::AssertionOutsideValidityWindow,
        )?;
        if is_retry {
            return self.retry_outcome();
        }
        let pin = self
            .restore_pin
            .as_ref()
            .ok_or(VaultBackupError::InvalidPhase)?;
        Self::check_restore_pin_live(pin, policy, now)?;
        // Cổng máy chính kiểm lại (CTO D3), sau exact-retry/TTL,
        // trước kết luận: máy phụ hoàn tất khi máy chính cũ còn
        // hoạt động bị chối, pin giữ nguyên, không ghi marker.
        Self::check_restore_primary_gate(snapshot)?;
        // Chống rollback kiểm lại (race bản Writing complete giữa
        // begin–complete), sau pin/TTL/cổng máy chính và trước kết
        // luận: còn bản Complete mới hơn pin chưa marker thì bản
        // ghim đã bị vượt — chối mọi kết luận, pin giữ, không ghi
        // (kể cả marker của kết luận failure bản cũ).
        self.check_restore_freshness(pin.sequence)?;
        match assertion.conclusion {
            RestoreVerificationConclusion::Verified
            | RestoreVerificationConclusion::MissingData
            | RestoreVerificationConclusion::IntegrityMismatch => {}
            RestoreVerificationConclusion::KeyUnavailable => {
                return Err(VaultBackupError::RestoreKeyUnavailable);
            }
            RestoreVerificationConclusion::Unknown => {
                return Err(VaultBackupError::AssertionMismatch);
            }
        }
        let sequence = pin.sequence;
        let snapshot_id = pin.snapshot_id;
        let generation = self.next_generation()?;
        self.restore_pin = None;
        let conclusion = assertion.conclusion;
        let verified = conclusion == RestoreVerificationConclusion::Verified;
        if verified {
            // Verified xóa marker của chính sequence đó: bản từng
            // marker rồi khôi phục lại thành công không còn mở
            // fallback qua nó cho bản cũ hơn.
            self.restore_unusable_sequences
                .retain(|marked| *marked != sequence);
        } else {
            // Thiếu dữ liệu/lệch toàn vẹn là thao tác ghi (CTO
            // D4): gỡ pin, marker sequence mở fallback, audit
            // RestoreFailed, không VaultRestoreVerified.
            if let Err(index) = self.restore_unusable_sequences.binary_search(&sequence) {
                self.restore_unusable_sequences.insert(index, sequence);
            }
        }
        self.commit(
            operation_id,
            VaultBackupFingerprintKind::CompleteRestore {
                device_id,
                snapshot_id,
                sequence,
                key_kind: assertion.key_kind,
                begin_operation_id: assertion.begin_operation_id,
                ciphertext_bytes: assertion.ciphertext_bytes,
                format_version: assertion.format_version,
                manifest_digest: assertion.manifest_digest,
                conclusion,
            },
            VaultBackupRecordedOutcome::Applied,
            generation,
            now,
        );
        Ok(VaultBackupOutcome::Applied {
            effects: if verified {
                vec![
                    VaultBackupEffect::Audit(VaultBackupAuditKind::RestoreCompleted),
                    VaultBackupEffect::VaultRestoreVerified {
                        snapshot_id,
                        sequence,
                        device_id,
                        key_kind: assertion.key_kind,
                        begin_operation_id: assertion.begin_operation_id,
                        complete_operation_id: operation_id,
                        manifest_digest: assertion.manifest_digest,
                    },
                ]
            } else {
                vec![VaultBackupEffect::Audit(
                    VaultBackupAuditKind::RestoreFailed,
                )]
            },
        })
    }

    /// Hủy khôi phục đang ghim trên đúng thiết bị đích: gỡ pin,
    /// không hiệu ứng xác minh.
    ///
    /// # Errors
    ///
    /// [`VaultBackupError`] theo thứ tự kiểm ở doc module; ra ngoài
    /// chỉ trả `public_code` generic.
    pub fn abort_restore(
        &mut self,
        operation_id: VaultBackupOperationId,
        snapshot: &VaultBackupSnapshot,
        snapshot_id: VaultSnapshotId,
        policy: VaultBackupPolicy,
        now: UnixSeconds,
    ) -> Result<VaultBackupOutcome, VaultBackupError> {
        let device_id = self.check_restore_preamble(snapshot, policy, now, false)?;
        let is_retry = self.check_retry(operation_id, |kind| match kind {
            VaultBackupFingerprintKind::AbortRestore {
                device_id: recorded_device,
                snapshot_id: recorded_snapshot,
                ..
            } => *recorded_device == device_id && *recorded_snapshot == snapshot_id,
            _ => false,
        })?;
        if is_retry {
            return self.retry_outcome();
        }
        let pin = self
            .restore_pin
            .as_ref()
            .ok_or(VaultBackupError::InvalidPhase)?;
        if pin.snapshot_id != snapshot_id || pin.device_id != device_id {
            return Err(VaultBackupError::InvalidPhase);
        }
        Self::check_restore_pin_live(pin, policy, now)?;
        let sequence = pin.sequence;
        let generation = self.next_generation()?;
        self.restore_pin = None;
        self.commit(
            operation_id,
            VaultBackupFingerprintKind::AbortRestore {
                device_id,
                snapshot_id,
                sequence,
            },
            VaultBackupRecordedOutcome::Applied,
            generation,
            now,
        );
        Ok(VaultBackupOutcome::Applied {
            effects: vec![VaultBackupEffect::Audit(
                VaultBackupAuditKind::RestoreAborted,
            )],
        })
    }

    /// Hủy pin khôi phục mà máy đích của pin đã bị thu hồi: gỡ pin
    /// không khẳng định kết luận, audit `RestoreAborted` như
    /// `abort_restore`, để pin không brick tới hết TTL khi máy pin
    /// không còn trình được. Presenter phải là thiết bị tin cậy
    /// (chính hoặc phụ) **khác** máy pin, tài khoản `Active`; trục
    /// `pin_device_trust` tường minh — suy từ
    /// [`crate::device_registry::AccountDeviceRegistry::trust_state`]
    /// trên đúng máy pin trong cùng giao dịch, cấm chép từ
    /// request — phải là `Revoked`. Presenter là chính máy pin,
    /// trục đó không phải `Revoked` (máy pin còn sống/không rõ),
    /// không pin, snapshot lệch pin hay pin đã quá TTL đều bị chối
    /// không ghi: đường này không mở abort thường cho máy phụ khi
    /// pin còn sống, pin hết TTL vẫn gỡ qua `observe_time`. Nghĩa
    /// vụ tầng gọi: gọi cùng giao dịch thu hồi máy pin hoặc sau
    /// đó, và xóa bản quarantine/thử trên máy pin đã thu hồi theo
    /// hiệu ứng thu hồi của sổ thiết bị. Exact-retry trình lại
    /// đúng presenter/snapshot/trục `Revoked` tươi nhận
    /// `AlreadyApplied` như pattern abort; lệch trục là xung đột.
    /// Khử trùng lặp tầng gọi dùng kind `AbortRestore` của họ
    /// `VaultBackup` như abort thường.
    ///
    /// # Errors
    ///
    /// [`VaultBackupError`] theo thứ tự kiểm ở doc module; ra ngoài
    /// chỉ trả `public_code` generic.
    #[allow(clippy::too_many_arguments)]
    pub fn cancel_restore_pin_revoked_device(
        &mut self,
        operation_id: VaultBackupOperationId,
        snapshot: &VaultBackupSnapshot,
        snapshot_id: VaultSnapshotId,
        pin_device_trust: DeviceTrustState,
        policy: VaultBackupPolicy,
        now: UnixSeconds,
    ) -> Result<VaultBackupOutcome, VaultBackupError> {
        let device_id = self.check_restore_preamble(snapshot, policy, now, false)?;
        let is_retry = self.check_retry(operation_id, |kind| match kind {
            VaultBackupFingerprintKind::CancelRestorePinRevokedDevice {
                device_id: recorded_device,
                snapshot_id: recorded_snapshot,
                pin_device_id,
                ..
            } => {
                *recorded_device == device_id
                    && *recorded_snapshot == snapshot_id
                    && *pin_device_id != device_id
                    && pin_device_trust == DeviceTrustState::Revoked
            }
            _ => false,
        })?;
        if is_retry {
            return self.retry_outcome();
        }
        let pin = self
            .restore_pin
            .as_ref()
            .ok_or(VaultBackupError::InvalidPhase)?;
        if pin.snapshot_id != snapshot_id
            || pin.device_id == device_id
            || pin_device_trust != DeviceTrustState::Revoked
        {
            return Err(VaultBackupError::InvalidPhase);
        }
        Self::check_restore_pin_live(pin, policy, now)?;
        let sequence = pin.sequence;
        let pin_device_id = pin.device_id;
        let generation = self.next_generation()?;
        self.restore_pin = None;
        self.commit(
            operation_id,
            VaultBackupFingerprintKind::CancelRestorePinRevokedDevice {
                device_id,
                snapshot_id,
                sequence,
                pin_device_id,
            },
            VaultBackupRecordedOutcome::Applied,
            generation,
            now,
        );
        Ok(VaultBackupOutcome::Applied {
            effects: vec![VaultBackupEffect::Audit(
                VaultBackupAuditKind::RestoreAborted,
            )],
        })
    }

    /// Quan sát thời gian (đường hệ thống nội bộ): chỉ gỡ pin khôi
    /// phục đã hết TTL chính sách, kèm hiệu ứng audit và ghi bản
    /// ghi. Không pin/chưa hết hạn là `NoChange` **không ghi**:
    /// không đổi `generation`, mốc sự kiện cuối hay thao tác cuối,
    /// không hiệu ứng, không tiêu hao định danh trong aggregate —
    /// quan sát chen giữa không giết khẳng định/grant đang bay
    /// (`expected_generation`/sàn cửa sổ không đổi) và không phá
    /// thử lại exact của thao tác cuối trước đó, kể cả ngoại lệ
    /// tiêu hao thứ năm của `disable`. Trình lại đúng UUID quan sát
    /// `NoChange` vẫn `NoChange` khi pin chưa hết hạn, và ghi hết
    /// hạn đúng một lần khi TTL đã qua; thử lại exact sau khi đã
    /// ghi hết hạn nhận `AlreadyApplied`; UUID đã trình cho quan
    /// sát không tái dùng cho loại thao tác khác (tầng gọi không ghi
    /// CAS/audit/outbox/khử trùng lặp tiêu hao cho lượt `NoChange`,
    /// xem doc module). Không tự bắt đầu sao lưu, không prune,
    /// không đổi trạng thái sao lưu.
    ///
    /// # Errors
    ///
    /// [`VaultBackupError`] theo thứ tự kiểm ở doc module; ra ngoài
    /// chỉ trả `public_code` generic.
    pub fn observe_time(
        &mut self,
        operation_id: VaultBackupOperationId,
        snapshot: &VaultBackupSnapshot,
        policy: VaultBackupPolicy,
        now: UnixSeconds,
    ) -> Result<VaultBackupOutcome, VaultBackupError> {
        self.check_preamble(snapshot, policy, now)?;
        Self::check_authority(snapshot, AuthorityPath::System)?;
        if self.check_retry(operation_id, |kind| {
            matches!(kind, VaultBackupFingerprintKind::ObserveTime { .. })
        })? {
            return self.retry_outcome();
        }
        let expired = self.restore_pin.as_ref().and_then(|pin| {
            pin_expired(pin.started_at, now, policy.restore_pin_ttl_seconds)
                .then_some((pin.snapshot_id, pin.sequence))
        });
        let Some(expired_pin) = expired else {
            // NoChange không ghi: giữ nguyên generation/mốc sự kiện
            // cuối/thao tác cuối cho khẳng định đang bay và thử lại
            // exact của thao tác trước.
            return Ok(VaultBackupOutcome::NoChange);
        };
        let generation = self.next_generation()?;
        self.restore_pin = None;
        self.commit(
            operation_id,
            VaultBackupFingerprintKind::ObserveTime { expired_pin },
            VaultBackupRecordedOutcome::Applied,
            generation,
            now,
        );
        Ok(VaultBackupOutcome::Applied {
            effects: vec![VaultBackupEffect::Audit(
                VaultBackupAuditKind::RestorePinExpired,
            )],
        })
    }
}

/// Một ảnh chụp trong bản ghi lưu trữ, phẳng để bản ghi hỏng biểu
/// diễn được và bị dựng lại từ chối. Không `Clone`.
pub struct VaultSnapshotRecordEntry {
    id: VaultSnapshotId,
    sequence: u64,
    started_at: UnixSeconds,
    state_kind: VaultSnapshotStateKind,
    device_id: Option<DeviceId>,
    completed_at: Option<UnixSeconds>,
    ciphertext_bytes: Option<u64>,
    format_version: Option<u32>,
    failed_at: Option<UnixSeconds>,
    failure_cause: Option<SnapshotFailureCause>,
    marked_at: Option<UnixSeconds>,
}

impl VaultSnapshotRecordEntry {
    /// Dựng entry bản ghi từ một hàng CSDL. Tính nhất quán kiểm ở
    /// `AccountVaultBackup::rehydrate`, không ở đây.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_storage(
        id: VaultSnapshotId,
        sequence: u64,
        started_at: UnixSeconds,
        state_kind: VaultSnapshotStateKind,
        device_id: Option<DeviceId>,
        completed_at: Option<UnixSeconds>,
        ciphertext_bytes: Option<u64>,
        format_version: Option<u32>,
        failed_at: Option<UnixSeconds>,
        failure_cause: Option<SnapshotFailureCause>,
        marked_at: Option<UnixSeconds>,
    ) -> Self {
        Self {
            id,
            sequence,
            started_at,
            state_kind,
            device_id,
            completed_at,
            ciphertext_bytes,
            format_version,
            failed_at,
            failure_cause,
            marked_at,
        }
    }

    #[must_use]
    pub const fn id(&self) -> VaultSnapshotId {
        self.id
    }

    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    #[must_use]
    pub const fn started_at(&self) -> UnixSeconds {
        self.started_at
    }

    #[must_use]
    pub const fn state_kind(&self) -> VaultSnapshotStateKind {
        self.state_kind
    }
}

/// Pin khôi phục trong bản ghi lưu trữ.
#[derive(PartialEq, Eq)]
pub struct VaultRestorePinRecord {
    pub snapshot_id: VaultSnapshotId,
    pub sequence: u64,
    pub device_id: DeviceId,
    pub operation_id: VaultBackupOperationId,
    pub key_kind: RestoreKeyKind,
    pub started_at: UnixSeconds,
}

/// Bản ghi lưu trữ của aggregate sao lưu két. Không `Clone`: một bản
/// sao trong bộ nhớ là một aggregate song song sau khi bản gốc đã
/// đổi. Chỉ đến từ CSDL, không bao giờ nhận từ request, không chứa
/// token/email/tên tài khoản/đường dẫn/khóa/mật khẩu/tên tệp.
/// Trạng thái/entry phẳng để bản ghi hỏng biểu diễn được và bị dựng
/// lại từ chối.
pub struct AccountVaultBackupRecord {
    account_id: AccountId,
    state_kind: VaultBackupStateKind,
    state_since: Option<UnixSeconds>,
    settings: Option<BackupSettings>,
    snapshots: Vec<VaultSnapshotRecordEntry>,
    next_sequence: u64,
    pruned_through_sequence: u64,
    restore_pin: Option<VaultRestorePinRecord>,
    /// Marker chống rollback (CTO D4), cùng ngữ nghĩa aggregate;
    /// không vào hàng rào kỳ vọng.
    restore_unusable_sequences: Vec<u64>,
    created_at: UnixSeconds,
    generation: u64,
    last_event_at: UnixSeconds,
    last_operation: Option<VaultBackupLastOperation>,
}

impl AccountVaultBackupRecord {
    /// Dựng bản ghi từ một hàng CSDL. Tính nhất quán kiểm ở
    /// `AccountVaultBackup::rehydrate`, không ở đây.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_storage(
        account_id: AccountId,
        state_kind: VaultBackupStateKind,
        state_since: Option<UnixSeconds>,
        settings: Option<BackupSettings>,
        snapshots: Vec<VaultSnapshotRecordEntry>,
        next_sequence: u64,
        pruned_through_sequence: u64,
        restore_pin: Option<VaultRestorePinRecord>,
        restore_unusable_sequences: Vec<u64>,
        created_at: UnixSeconds,
        generation: u64,
        last_event_at: UnixSeconds,
        last_operation: Option<VaultBackupLastOperation>,
    ) -> Self {
        Self {
            account_id,
            state_kind,
            state_since,
            settings,
            snapshots,
            next_sequence,
            pruned_through_sequence,
            restore_pin,
            restore_unusable_sequences,
            created_at,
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
    pub const fn state_kind(&self) -> VaultBackupStateKind {
        self.state_kind
    }

    #[must_use]
    pub const fn settings(&self) -> Option<BackupSettings> {
        self.settings
    }

    #[must_use]
    pub fn snapshots(&self) -> &[VaultSnapshotRecordEntry] {
        &self.snapshots
    }

    #[must_use]
    pub const fn next_sequence(&self) -> u64 {
        self.next_sequence
    }

    #[must_use]
    pub const fn pruned_through_sequence(&self) -> u64 {
        self.pruned_through_sequence
    }

    /// Marker chống rollback của bản ghi (CTO D4).
    #[must_use]
    pub fn restore_unusable_sequences(&self) -> &[u64] {
        &self.restore_unusable_sequences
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
    pub const fn last_operation(&self) -> Option<&VaultBackupLastOperation> {
        self.last_operation.as_ref()
    }
}

fn copy_fingerprint_kind(kind: &VaultBackupFingerprintKind) -> VaultBackupFingerprintKind {
    match kind {
        VaultBackupFingerprintKind::Create { device_id } => VaultBackupFingerprintKind::Create {
            device_id: *device_id,
        },
        VaultBackupFingerprintKind::Configure {
            device_id,
            settings,
        } => VaultBackupFingerprintKind::Configure {
            device_id: *device_id,
            settings: *settings,
        },
        VaultBackupFingerprintKind::Disable { device_id, method } => {
            VaultBackupFingerprintKind::Disable {
                device_id: *device_id,
                method: *method,
            }
        }
        VaultBackupFingerprintKind::Start {
            device_id,
            snapshot_id,
            sequence,
            network,
        } => VaultBackupFingerprintKind::Start {
            device_id: *device_id,
            snapshot_id: *snapshot_id,
            sequence: *sequence,
            network: *network,
        },
        VaultBackupFingerprintKind::Complete {
            device_id,
            snapshot_id,
            sequence,
            ciphertext_bytes,
            format_version,
            pruned,
        } => VaultBackupFingerprintKind::Complete {
            device_id: *device_id,
            snapshot_id: *snapshot_id,
            sequence: *sequence,
            ciphertext_bytes: *ciphertext_bytes,
            format_version: *format_version,
            pruned: pruned.clone(),
        },
        VaultBackupFingerprintKind::Fail {
            snapshot_id,
            sequence,
            cause,
        } => VaultBackupFingerprintKind::Fail {
            snapshot_id: *snapshot_id,
            sequence: *sequence,
            cause: *cause,
        },
        VaultBackupFingerprintKind::Abort {
            device_id,
            snapshot_id,
            sequence,
        } => VaultBackupFingerprintKind::Abort {
            device_id: *device_id,
            snapshot_id: *snapshot_id,
            sequence: *sequence,
        },
        VaultBackupFingerprintKind::ConfirmCleanup {
            snapshot_id,
            sequence,
            kind,
        } => VaultBackupFingerprintKind::ConfirmCleanup {
            snapshot_id: *snapshot_id,
            sequence: *sequence,
            kind: *kind,
        },
        VaultBackupFingerprintKind::BeginRestore {
            device_id,
            snapshot_id,
            sequence,
            key_kind,
            app_max_format_version,
        } => VaultBackupFingerprintKind::BeginRestore {
            device_id: *device_id,
            snapshot_id: *snapshot_id,
            sequence: *sequence,
            key_kind: *key_kind,
            app_max_format_version: *app_max_format_version,
        },
        VaultBackupFingerprintKind::CompleteRestore {
            device_id,
            snapshot_id,
            sequence,
            key_kind,
            begin_operation_id,
            ciphertext_bytes,
            format_version,
            manifest_digest,
            conclusion,
        } => VaultBackupFingerprintKind::CompleteRestore {
            device_id: *device_id,
            snapshot_id: *snapshot_id,
            sequence: *sequence,
            key_kind: *key_kind,
            begin_operation_id: *begin_operation_id,
            ciphertext_bytes: *ciphertext_bytes,
            format_version: *format_version,
            manifest_digest: *manifest_digest,
            conclusion: *conclusion,
        },
        VaultBackupFingerprintKind::AbortRestore {
            device_id,
            snapshot_id,
            sequence,
        } => VaultBackupFingerprintKind::AbortRestore {
            device_id: *device_id,
            snapshot_id: *snapshot_id,
            sequence: *sequence,
        },
        VaultBackupFingerprintKind::CancelRestorePinRevokedDevice {
            device_id,
            snapshot_id,
            sequence,
            pin_device_id,
        } => VaultBackupFingerprintKind::CancelRestorePinRevokedDevice {
            device_id: *device_id,
            snapshot_id: *snapshot_id,
            sequence: *sequence,
            pin_device_id: *pin_device_id,
        },
        VaultBackupFingerprintKind::ObserveTime { expired_pin } => {
            VaultBackupFingerprintKind::ObserveTime {
                expired_pin: *expired_pin,
            }
        }
    }
}

fn copy_last_operation(last: &VaultBackupLastOperation) -> VaultBackupLastOperation {
    VaultBackupLastOperation {
        id: last.id,
        fingerprint: VaultBackupOperationFingerprint {
            kind: copy_fingerprint_kind(&last.fingerprint.kind),
            base_generation: last.fingerprint.base_generation,
            resulting_generation: last.fingerprint.resulting_generation,
            resulting_state: last.fingerprint.resulting_state,
            resulting_settings: last.fingerprint.resulting_settings,
            resulting_next_sequence: last.fingerprint.resulting_next_sequence,
            resulting_pruned_through_sequence: last.fingerprint.resulting_pruned_through_sequence,
        },
        outcome: last.outcome,
        recorded_at: last.recorded_at,
    }
}

impl AccountVaultBackup {
    /// Bản ghi để tầng lưu trữ ghi CSDL trong cùng giao dịch/CAS
    /// `generation` với hiệu ứng đã phát. Không dùng để sao
    /// chép/cache aggregate qua request.
    #[must_use]
    pub fn to_record(&self) -> AccountVaultBackupRecord {
        let (state_kind, state_since) = match self.state {
            VaultBackupState::NotConfigured => (VaultBackupStateKind::NotConfigured, None),
            VaultBackupState::Disabled { since } => (VaultBackupStateKind::Disabled, Some(since)),
            VaultBackupState::Enabled { since } => (VaultBackupStateKind::Enabled, Some(since)),
        };
        let snapshots = self
            .snapshots
            .iter()
            .map(|entry| {
                let mut record = VaultSnapshotRecordEntry {
                    id: entry.id,
                    sequence: entry.sequence,
                    started_at: entry.started_at,
                    state_kind: VaultSnapshotStateKind::Writing,
                    device_id: None,
                    completed_at: None,
                    ciphertext_bytes: None,
                    format_version: None,
                    failed_at: None,
                    failure_cause: None,
                    marked_at: None,
                };
                match entry.state {
                    VaultSnapshotState::Writing { device_id } => {
                        record.state_kind = VaultSnapshotStateKind::Writing;
                        record.device_id = Some(device_id);
                    }
                    VaultSnapshotState::Complete {
                        completed_at,
                        ciphertext_bytes,
                        format_version,
                    } => {
                        record.state_kind = VaultSnapshotStateKind::Complete;
                        record.completed_at = Some(completed_at);
                        record.ciphertext_bytes = Some(ciphertext_bytes);
                        record.format_version = Some(format_version);
                    }
                    VaultSnapshotState::Failed { failed_at, cause } => {
                        record.state_kind = VaultSnapshotStateKind::Failed;
                        record.failed_at = Some(failed_at);
                        record.failure_cause = Some(cause);
                    }
                    VaultSnapshotState::PrunePending {
                        completed_at,
                        ciphertext_bytes,
                        format_version,
                        marked_at,
                    } => {
                        record.state_kind = VaultSnapshotStateKind::PrunePending;
                        record.completed_at = Some(completed_at);
                        record.ciphertext_bytes = Some(ciphertext_bytes);
                        record.format_version = Some(format_version);
                        record.marked_at = Some(marked_at);
                    }
                }
                record
            })
            .collect();
        AccountVaultBackupRecord {
            account_id: self.account_id,
            state_kind,
            state_since,
            settings: self.settings,
            snapshots,
            next_sequence: self.next_sequence,
            pruned_through_sequence: self.pruned_through_sequence,
            restore_pin: self.restore_pin.as_ref().map(|pin| VaultRestorePinRecord {
                snapshot_id: pin.snapshot_id,
                sequence: pin.sequence,
                device_id: pin.device_id,
                operation_id: pin.operation_id,
                key_kind: pin.key_kind,
                started_at: pin.started_at,
            }),
            restore_unusable_sequences: self.restore_unusable_sequences.clone(),
            created_at: self.created_at,
            generation: self.generation,
            last_event_at: self.last_event_at,
            last_operation: Some(copy_last_operation(&self.last_operation)),
        }
    }

    /// Dựng lại aggregate từ bản ghi CSDL, đối chiếu hàng rào kỳ
    /// vọng độc lập + `now`, kiểm bản ghi bất khả thi fail-closed
    /// (danh sách đầy đủ ở doc module). Chính sách trình chỉ kiểm
    /// hợp lệ nội tại: sàn retention/trần theo dõi/TTL/trần cửa sổ
    /// hiện hành không phán lịch sử, nên bản ghi thật dựng lại được
    /// dưới chính sách đã nâng/hạ phía server (§14.2); chính sách
    /// mới chỉ governing thao tác tiếp theo.
    ///
    /// # Errors
    ///
    /// [`VaultBackupError::SnapshotMismatch`] khi hàng rào kỳ vọng
    /// lệch; [`VaultBackupError::InvalidPolicy`] khi chính sách
    /// không hợp lệ; [`VaultBackupError::InvalidRecord`] khi bất
    /// biến bản ghi vỡ.
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) fn rehydrate(
        record: AccountVaultBackupRecord,
        expected: &ExpectedVaultBackupBinding,
        policy: VaultBackupPolicy,
        now: UnixSeconds,
    ) -> Result<Self, VaultBackupError> {
        policy.validate()?;
        let settings_destination = record.settings.map(|settings| settings.destination);
        let settings_kind = record.settings.map(|settings| settings.destination_kind);
        if record.account_id != expected.account_id
            || settings_destination != expected.destination
            || settings_kind != expected.destination_kind
            || record.generation != expected.generation
            || record.next_sequence != expected.next_sequence
            || record.pruned_through_sequence != expected.pruned_through_sequence
        {
            return Err(VaultBackupError::SnapshotMismatch);
        }
        let invalid = VaultBackupError::InvalidRecord;
        // Không kiểm số entry theo trần theo dõi hiện hành hay số
        // Complete theo sàn hiện hành: đó là chính sách cho thao
        // tác mới, không phải phán quyết lịch sử (§14.2).
        if record.generation == 0
            || record.created_at > record.last_event_at
            || record.last_event_at > now
            || record.next_sequence == 0
            || record.pruned_through_sequence >= record.next_sequence
        {
            return Err(invalid);
        }
        let state = match (record.state_kind, record.state_since) {
            (VaultBackupStateKind::NotConfigured, None) => VaultBackupState::NotConfigured,
            (VaultBackupStateKind::Disabled, Some(since)) => VaultBackupState::Disabled { since },
            (VaultBackupStateKind::Enabled, Some(since)) => VaultBackupState::Enabled { since },
            _ => return Err(invalid),
        };
        if let Some(since) = record.state_since
            && (since < record.created_at || since > record.last_event_at)
        {
            return Err(invalid);
        }
        // Trạng thái/cấu hình nhất quán: chưa cấu hình thì không cấu
        // hình/ảnh chụp/pin/sequence; đã cấu hình thì cấu hình đóng
        // hợp lệ.
        match state {
            VaultBackupState::NotConfigured => {
                if record.settings.is_some()
                    || !record.snapshots.is_empty()
                    || record.restore_pin.is_some()
                    || !record.restore_unusable_sequences.is_empty()
                    || record.next_sequence != 1
                    || record.pruned_through_sequence != 0
                {
                    return Err(invalid);
                }
            }
            VaultBackupState::Disabled { .. } | VaultBackupState::Enabled { .. } => {
                match record.settings {
                    Some(settings)
                        if settings.destination_kind != BackupDestinationKind::Unknown => {}
                    _ => return Err(invalid),
                }
            }
        }
        // Entry: sequence sắp xếp tăng nghiêm ngặt, duy nhất định
        // danh, trên watermark tiền tố (không entry nào còn mang
        // sequence <= watermark), dưới sequence kế; hình dạng phẳng
        // nhất quán; mốc thời gian trong [created, last_event];
        // bắt đầu không giảm theo sequence và bản trước kết thúc
        // (hoàn tất/thất bại) không sau khi bản kế bắt đầu, vì tối
        // đa một bản Writing tại một thời điểm.
        let mut snapshots: Vec<VaultSnapshotEntry> = Vec::with_capacity(record.snapshots.len());
        let mut previous_sequence = 0_u64;
        let mut previous_started_at: Option<UnixSeconds> = None;
        let mut previous_terminal_at: Option<UnixSeconds> = None;
        for entry in &record.snapshots {
            if entry.sequence <= previous_sequence
                || entry.sequence <= record.pruned_through_sequence
                || entry.sequence >= record.next_sequence
            {
                return Err(invalid);
            }
            previous_sequence = entry.sequence;
            if entry.started_at < record.created_at
                || entry.started_at > record.last_event_at
                || previous_started_at.is_some_and(|started| entry.started_at < started)
                || previous_terminal_at.is_some_and(|terminal| terminal > entry.started_at)
            {
                return Err(invalid);
            }
            previous_started_at = Some(entry.started_at);
            if snapshots.iter().any(|seen| seen.id == entry.id) {
                return Err(invalid);
            }
            let entry_state = match entry.state_kind {
                VaultSnapshotStateKind::Writing => {
                    let Some(device_id) = entry.device_id else {
                        return Err(invalid);
                    };
                    if entry.completed_at.is_some()
                        || entry.ciphertext_bytes.is_some()
                        || entry.format_version.is_some()
                        || entry.failed_at.is_some()
                        || entry.failure_cause.is_some()
                        || entry.marked_at.is_some()
                    {
                        return Err(invalid);
                    }
                    VaultSnapshotState::Writing { device_id }
                }
                VaultSnapshotStateKind::Complete | VaultSnapshotStateKind::PrunePending => {
                    let (Some(completed_at), Some(ciphertext_bytes), Some(format_version)) = (
                        entry.completed_at,
                        entry.ciphertext_bytes,
                        entry.format_version,
                    ) else {
                        return Err(invalid);
                    };
                    if ciphertext_bytes == 0
                        || format_version == 0
                        || completed_at < entry.started_at
                        || completed_at > record.last_event_at
                        || entry.device_id.is_some()
                        || entry.failed_at.is_some()
                        || entry.failure_cause.is_some()
                    {
                        return Err(invalid);
                    }
                    if entry.state_kind == VaultSnapshotStateKind::Complete {
                        if entry.marked_at.is_some() {
                            return Err(invalid);
                        }
                        VaultSnapshotState::Complete {
                            completed_at,
                            ciphertext_bytes,
                            format_version,
                        }
                    } else {
                        let Some(marked_at) = entry.marked_at else {
                            return Err(invalid);
                        };
                        if marked_at < completed_at || marked_at > record.last_event_at {
                            return Err(invalid);
                        }
                        VaultSnapshotState::PrunePending {
                            completed_at,
                            ciphertext_bytes,
                            format_version,
                            marked_at,
                        }
                    }
                }
                VaultSnapshotStateKind::Failed => {
                    let (Some(failed_at), Some(cause)) = (entry.failed_at, entry.failure_cause)
                    else {
                        return Err(invalid);
                    };
                    if cause == SnapshotFailureCause::Unknown
                        || failed_at < entry.started_at
                        || failed_at > record.last_event_at
                        || entry.device_id.is_some()
                        || entry.completed_at.is_some()
                        || entry.ciphertext_bytes.is_some()
                        || entry.format_version.is_some()
                        || entry.marked_at.is_some()
                    {
                        return Err(invalid);
                    }
                    VaultSnapshotState::Failed { failed_at, cause }
                }
            };
            previous_terminal_at = match entry_state {
                VaultSnapshotState::Complete { completed_at, .. }
                | VaultSnapshotState::PrunePending { completed_at, .. } => Some(completed_at),
                VaultSnapshotState::Failed { failed_at, .. } => Some(failed_at),
                VaultSnapshotState::Writing { .. } => None,
            };
            snapshots.push(VaultSnapshotEntry {
                id: entry.id,
                sequence: entry.sequence,
                started_at: entry.started_at,
                state: entry_state,
            });
        }
        // Tối đa một Writing, là sequence đã cấp cao nhất
        // (next_sequence - 1), chỉ khi Enabled từ không sau khi bản
        // đó bắt đầu (tắt giữa chừng đã hủy nó thành Failed). Khi
        // Disabled, mọi bản đã bắt đầu không sau mốc tắt (bắt đầu
        // chỉ khi Enabled; bật lại đổi trạng thái).
        let writing: Vec<&VaultSnapshotEntry> = snapshots
            .iter()
            .filter(|entry| matches!(entry.state, VaultSnapshotState::Writing { .. }))
            .collect();
        if writing.len() > 1
            || writing.first().is_some_and(|entry| {
                entry.sequence != previous_sequence
                    || entry.sequence.checked_add(1) != Some(record.next_sequence)
            })
        {
            return Err(invalid);
        }
        match state {
            VaultBackupState::Enabled { since } => {
                if writing
                    .first()
                    .is_some_and(|entry| since > entry.started_at)
                {
                    return Err(invalid);
                }
            }
            VaultBackupState::Disabled { since } => {
                if !writing.is_empty() || snapshots.iter().any(|entry| entry.started_at > since) {
                    return Err(invalid);
                }
            }
            VaultBackupState::NotConfigured => {}
        }
        // Pin trỏ đúng bản Complete tồn tại.
        let restore_pin = match &record.restore_pin {
            None => None,
            Some(pin) => {
                let target = snapshots
                    .iter()
                    .find(|entry| entry.id == pin.snapshot_id && entry.sequence == pin.sequence);
                let completed_at = match target {
                    Some(entry) => match entry.state {
                        VaultSnapshotState::Complete { completed_at, .. } => completed_at,
                        _ => return Err(invalid),
                    },
                    None => return Err(invalid),
                };
                if pin.started_at < record.created_at
                    || pin.started_at > record.last_event_at
                    || pin.started_at < completed_at
                {
                    return Err(invalid);
                }
                Some(VaultRestorePin {
                    snapshot_id: pin.snapshot_id,
                    sequence: pin.sequence,
                    device_id: pin.device_id,
                    operation_id: pin.operation_id,
                    key_kind: pin.key_kind,
                    started_at: pin.started_at,
                })
            }
        };
        // Marker chống rollback (CTO D4): tăng nghiêm ngặt (sắp
        // xếp + duy nhất), khác 0, chỉ sequence của entry Complete
        // đang theo dõi.
        if record
            .restore_unusable_sequences
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
            || record.restore_unusable_sequences.iter().any(|sequence| {
                *sequence == 0
                    || !snapshots
                        .iter()
                        .any(|entry| entry.sequence == *sequence && entry.is_complete())
            })
        {
            return Err(invalid);
        }
        // Retention lịch sử, không theo sàn/trần chính sách hiện
        // hành: đã từng đánh dấu prune (còn PrunePending hoặc
        // watermark dương; prune-confirm là thao tác cuối xét ở
        // recorded_floor) thì Complete chưa đánh dấu >= 2 và bản
        // hoàn tất mới nhất trong Complete/PrunePending không phải
        // PrunePending. Số Complete/entry vượt sàn/trần hiện hành
        // là lịch sử hợp lệ khi chính sách đã đổi (§14.2).
        let complete_count = snapshots.iter().filter(|entry| entry.is_complete()).count();
        let has_prune_pending = snapshots
            .iter()
            .any(|entry| matches!(entry.state, VaultSnapshotState::PrunePending { .. }));
        if (has_prune_pending || record.pruned_through_sequence > 0) && complete_count < 2 {
            return Err(invalid);
        }
        if has_prune_pending
            && snapshots
                .iter()
                .rev()
                .find(|entry| {
                    matches!(
                        entry.state,
                        VaultSnapshotState::Complete { .. }
                            | VaultSnapshotState::PrunePending { .. }
                    )
                })
                .is_some_and(|entry| !entry.is_complete())
        {
            return Err(invalid);
        }
        // Format không tụt theo sequence trong các bản còn giữ.
        let mut highest_format = 0_u32;
        for entry in &snapshots {
            if let Some(format_version) = entry.format_version() {
                if format_version < highest_format {
                    return Err(invalid);
                }
                highest_format = format_version;
            }
        }
        // Thao tác cuối: tồn tại, mốc khớp, fingerprint kết quả bằng
        // exact bản ghi, sàn generation lịch sử.
        let Some(last) = record.last_operation else {
            return Err(invalid);
        };
        if last.recorded_at != record.last_event_at || last.recorded_at < record.created_at {
            return Err(invalid);
        }
        let fingerprint = &last.fingerprint;
        if fingerprint.base_generation.checked_add(1) != Some(fingerprint.resulting_generation)
            || fingerprint.resulting_generation != record.generation
            || fingerprint.resulting_state != state
            || fingerprint.resulting_settings != record.settings
            || fingerprint.resulting_next_sequence != record.next_sequence
            || fingerprint.resulting_pruned_through_sequence != record.pruned_through_sequence
        {
            return Err(invalid);
        }
        let floor = recorded_floor(
            &last,
            state,
            record.settings,
            &snapshots,
            restore_pin.as_ref(),
            &record.restore_unusable_sequences,
            record.next_sequence,
            record.pruned_through_sequence,
            record.created_at,
        )
        .ok_or(invalid)?;
        if u128::from(record.generation) < floor {
            return Err(invalid);
        }
        Ok(Self {
            account_id: record.account_id,
            state,
            settings: record.settings,
            snapshots,
            next_sequence: record.next_sequence,
            pruned_through_sequence: record.pruned_through_sequence,
            restore_pin,
            restore_unusable_sequences: record.restore_unusable_sequences,
            created_at: record.created_at,
            generation: record.generation,
            last_event_at: record.last_event_at,
            last_operation: last,
        })
    }
}

/// Sàn `generation` tính từ bằng chứng trong bản ghi + tính đạt
/// được của cặp (loại thao tác cuối, kết cục ghi, trạng thái/
/// entry/pin hiện tại): `None` là cặp không đạt được. Không dùng
/// chính sách hiện hành: sàn retention/trần theo dõi của lịch sử
/// suy từ entry/sequence kế/watermark/fingerprint, nên đổi chính
/// sách phía server (§14.2) không brick bản ghi thật.
///
/// Sàn là số lần ghi tối thiểu của lịch sử ngắn nhất tới đúng bằng
/// chứng đó (genesis tính 1): cấu hình đầu tiên nếu đã cấu hình,
/// mỗi sequence đã cấp (`next_sequence - 1`) một lần bắt đầu, mỗi
/// entry còn giữ đã kết thúc một lần kết thúc, mỗi sequence mất
/// tích (đã rời tập theo dõi) một lần kết thúc + một lần xác nhận
/// dọn, cộng chu kỳ tắt/bật lại suy từ bản `Failed
/// { CancelledByDisable }`/trạng thái, `Configure` `NoChange` một
/// lần ghi thêm, và chu kỳ khôi phục suy từ pin hiện tại/bản
/// `Complete` bị ghim-bỏ-qua/thao tác cuối kết thúc khôi phục.
/// Caller đã đòi `generation` kết quả của fingerprint bằng exact
/// `generation` bản ghi nên sàn xét đúng `generation` của thao tác
/// cuối, không lách bằng bản ghi khai cao hơn. Sàn vẫn không chứng
/// minh toàn bộ lịch sử.
#[allow(clippy::too_many_arguments)]
fn recorded_floor(
    last: &VaultBackupLastOperation,
    state: VaultBackupState,
    settings: Option<BackupSettings>,
    snapshots: &[VaultSnapshotEntry],
    restore_pin: Option<&VaultRestorePin>,
    restore_unusable_sequences: &[u64],
    next_sequence: u64,
    pruned_through_sequence: u64,
    created_at: UnixSeconds,
) -> Option<u128> {
    use VaultBackupFingerprintKind as Kind;
    use VaultBackupRecordedOutcome as Recorded;
    let recorded_at = last.recorded_at;
    let entry_of = |snapshot_id: VaultSnapshotId, sequence: u64| {
        snapshots
            .iter()
            .find(|entry| entry.id == snapshot_id && entry.sequence == sequence)
    };
    let complete_entry = |snapshot_id: VaultSnapshotId, sequence: u64| {
        entry_of(snapshot_id, sequence).filter(|entry| entry.is_complete())
    };
    // Đối chiếu fingerprint trục kết quả với state/entry hiện tại.
    // Kết cục NoChange chỉ đạt được ở Configure giống hệt; quan sát
    // không hết hạn không ghi nên không thành thao tác cuối.
    let mut configure_nochange = false;
    let mut confirm_prune_sequence: Option<u64> = None;
    let mut finish_restore_snapshot: Option<VaultSnapshotId> = None;
    let mut finish_restore_sequence: Option<u64> = None;
    let mut last_restore_failure_sequence: Option<u64> = None;
    match &last.fingerprint.kind {
        Kind::Create { .. } => {
            if last.outcome != Recorded::Applied
                || last.fingerprint.base_generation != 0
                || state != VaultBackupState::NotConfigured
                || settings.is_some()
                || !snapshots.is_empty()
                || restore_pin.is_some()
                || next_sequence != 1
                || pruned_through_sequence != 0
                || recorded_at != created_at
            {
                return None;
            }
        }
        Kind::Configure {
            settings: fingerprint_settings,
            ..
        } => {
            if fingerprint_settings.destination_kind == BackupDestinationKind::Unknown
                || settings != Some(*fingerprint_settings)
                || !matches!(state, VaultBackupState::Enabled { .. })
            {
                return None;
            }
            configure_nochange = last.outcome == Recorded::NoChange;
        }
        Kind::Disable { method, .. } => {
            if last.outcome != Recorded::Applied
                || !disable_method_allowed(*method)
                || state != (VaultBackupState::Disabled { since: recorded_at })
                || settings.is_none()
            {
                return None;
            }
        }
        Kind::Start {
            device_id,
            snapshot_id,
            sequence,
            network,
        } => {
            let entry = entry_of(*snapshot_id, *sequence)?;
            let network_ok =
                settings.is_some_and(|settings| network_allowed(settings.network, *network));
            if last.outcome != Recorded::Applied
                || !matches!(state, VaultBackupState::Enabled { .. })
                || !network_ok
                || entry.started_at != recorded_at
                || next_sequence != sequence.checked_add(1)?
                || !matches!(
                    entry.state,
                    VaultSnapshotState::Writing {
                        device_id: writing_device
                    } if writing_device == *device_id
                )
            {
                return None;
            }
        }
        Kind::Complete {
            snapshot_id,
            sequence,
            ciphertext_bytes,
            format_version,
            pruned,
            ..
        } => {
            let entry = entry_of(*snapshot_id, *sequence)?;
            let entry_ok = matches!(
                entry.state,
                VaultSnapshotState::Complete {
                    completed_at,
                    ciphertext_bytes: bytes,
                    format_version: format,
                } if completed_at == recorded_at
                    && bytes == *ciphertext_bytes
                    && format == *format_version
            );
            let pruned_ok = pruned.windows(2).all(|pair| pair[0].1 < pair[1].1)
                && pruned.iter().all(|(pruned_id, pruned_sequence)| {
                    *pruned_id != *snapshot_id
                        && *pruned_sequence < *sequence
                        && entry_of(*pruned_id, *pruned_sequence).is_some_and(|pruned_entry| {
                            matches!(
                                pruned_entry.state,
                                VaultSnapshotState::PrunePending { marked_at, .. }
                                    if marked_at == recorded_at
                            )
                        })
                });
            if last.outcome != Recorded::Applied
                || !matches!(state, VaultBackupState::Enabled { .. })
                || !entry_ok
                || !pruned_ok
                || !restore_unusable_sequences.is_empty()
            {
                return None;
            }
        }
        Kind::Fail {
            snapshot_id,
            sequence,
            cause,
        } => {
            let entry = entry_of(*snapshot_id, *sequence)?;
            if last.outcome != Recorded::Applied
                || !matches!(state, VaultBackupState::Enabled { .. })
                || !matches!(
                    cause,
                    SnapshotFailureCause::UploadInterrupted
                        | SnapshotFailureCause::ProviderUnavailable
                )
                || !matches!(
                    entry.state,
                    VaultSnapshotState::Failed { failed_at, cause: recorded }
                        if failed_at == recorded_at && recorded == *cause
                )
            {
                return None;
            }
        }
        Kind::Abort {
            snapshot_id,
            sequence,
            ..
        } => {
            let entry = entry_of(*snapshot_id, *sequence)?;
            if last.outcome != Recorded::Applied
                || !matches!(state, VaultBackupState::Enabled { .. })
                || !matches!(
                    entry.state,
                    VaultSnapshotState::Failed {
                        failed_at,
                        cause: SnapshotFailureCause::AbortedByOwner,
                    } if failed_at == recorded_at
                )
            {
                return None;
            }
        }
        Kind::ConfirmCleanup {
            snapshot_id,
            sequence,
            kind,
        } => {
            if last.outcome != Recorded::Applied
                || matches!(state, VaultBackupState::NotConfigured)
                || *sequence == 0
                || *sequence >= next_sequence
                || entry_of(*snapshot_id, *sequence).is_some()
                || snapshots.iter().any(|entry| entry.id == *snapshot_id)
            {
                return None;
            }
            match kind {
                BackupCleanupKind::IncompleteCleanup => {
                    // Watermark không tiến ở dọn bản Failed và entry
                    // đó khi còn giữ mang sequence trên watermark.
                    if pruned_through_sequence >= *sequence {
                        return None;
                    }
                }
                BackupCleanupKind::PrunedSnapshotDeletion => {
                    confirm_prune_sequence = Some(*sequence);
                    // Watermark tiền tố chỉ tiến qua sequence đã
                    // trống tại prune-confirm này: hoặc đã tiến tới/
                    // qua sequence này, hoặc còn entry chặn trong
                    // (watermark, sequence). Bản PrunePending còn
                    // giữ phải trẻ hơn bản vừa xác nhận (xác nhận
                    // đúng bản cũ nhất đang chờ).
                    let blocked = snapshots.iter().any(|entry| {
                        entry.sequence > pruned_through_sequence && entry.sequence < *sequence
                    });
                    let younger_pending = snapshots.iter().all(|entry| {
                        !matches!(entry.state, VaultSnapshotState::PrunePending { .. })
                            || entry.sequence > *sequence
                    });
                    if (pruned_through_sequence < *sequence && !blocked) || !younger_pending {
                        return None;
                    }
                }
            }
        }
        Kind::BeginRestore {
            device_id,
            snapshot_id,
            sequence,
            key_kind,
            app_max_format_version,
        } => {
            let pin = restore_pin?;
            let entry = complete_entry(*snapshot_id, *sequence)?;
            // Chống rollback tại begin cuối (CTO D4): mọi Complete
            // mới hơn bản ghim đã marker tại thời điểm ghim và
            // marker chỉ mất qua prune/cleanup/complete mới — cả
            // ba đều ghi đè thao tác cuối, nên còn nguyên ở đây.
            let higher_all_marked = snapshots.iter().all(|candidate| {
                !candidate.is_complete()
                    || candidate.sequence <= *sequence
                    || restore_unusable_sequences.contains(&candidate.sequence)
            });
            if last.outcome != Recorded::Applied
                || matches!(state, VaultBackupState::NotConfigured)
                || pin.snapshot_id != *snapshot_id
                || pin.sequence != *sequence
                || pin.device_id != *device_id
                || pin.operation_id != last.id
                || pin.key_kind != *key_kind
                || pin.started_at != recorded_at
                || *app_max_format_version == 0
                || entry
                    .format_version()
                    .is_none_or(|format| format > *app_max_format_version)
                || !higher_all_marked
            {
                return None;
            }
        }
        Kind::CompleteRestore {
            snapshot_id,
            sequence,
            begin_operation_id,
            ciphertext_bytes,
            format_version,
            manifest_digest,
            conclusion,
            ..
        } => {
            let entry = complete_entry(*snapshot_id, *sequence)?;
            let entry_matches = entry.is_complete_with(*ciphertext_bytes, *format_version);
            // KeyUnavailable/Unknown không ghi (CTO D4) nên
            // fingerprint mang hai kết luận đó là bất khả thi;
            // Missing/Integrity đã ghi thì pin rỗng và marker chứa
            // đúng sequence đó; Verified xóa marker của chính
            // sequence đó nên marker còn chứa nó là bản ghi giả.
            let conclusion_ok = match conclusion {
                RestoreVerificationConclusion::Verified => {
                    !restore_unusable_sequences.contains(sequence)
                }
                RestoreVerificationConclusion::MissingData
                | RestoreVerificationConclusion::IntegrityMismatch => {
                    restore_unusable_sequences.contains(sequence)
                }
                RestoreVerificationConclusion::KeyUnavailable
                | RestoreVerificationConclusion::Unknown => false,
            };
            if last.outcome != Recorded::Applied
                || matches!(state, VaultBackupState::NotConfigured)
                || restore_pin.is_some()
                || !entry_matches
                || *manifest_digest == [0; 32]
                || *begin_operation_id == last.id
                || !conclusion_ok
            {
                return None;
            }
            finish_restore_snapshot = Some(*snapshot_id);
            finish_restore_sequence = Some(*sequence);
            if matches!(
                conclusion,
                RestoreVerificationConclusion::MissingData
                    | RestoreVerificationConclusion::IntegrityMismatch
            ) {
                last_restore_failure_sequence = Some(*sequence);
            }
        }
        Kind::AbortRestore {
            snapshot_id,
            sequence,
            ..
        } => {
            complete_entry(*snapshot_id, *sequence)?;
            if last.outcome != Recorded::Applied
                || matches!(state, VaultBackupState::NotConfigured)
                || restore_pin.is_some()
            {
                return None;
            }
            finish_restore_snapshot = Some(*snapshot_id);
            finish_restore_sequence = Some(*sequence);
        }
        Kind::CancelRestorePinRevokedDevice {
            device_id,
            snapshot_id,
            sequence,
            pin_device_id,
        } => {
            // Hủy pin máy thu hồi: pin rỗng, bản ghim còn Complete,
            // presenter luôn khác máy pin đã gỡ.
            complete_entry(*snapshot_id, *sequence)?;
            if last.outcome != Recorded::Applied
                || matches!(state, VaultBackupState::NotConfigured)
                || restore_pin.is_some()
                || device_id == pin_device_id
            {
                return None;
            }
            finish_restore_snapshot = Some(*snapshot_id);
            finish_restore_sequence = Some(*sequence);
        }
        Kind::ObserveTime { expired_pin } => {
            complete_entry(expired_pin.0, expired_pin.1)?;
            if last.outcome != Recorded::Applied
                || matches!(state, VaultBackupState::NotConfigured)
                || restore_pin.is_some()
            {
                return None;
            }
            finish_restore_snapshot = Some(expired_pin.0);
            finish_restore_sequence = Some(expired_pin.1);
        }
    }
    // Pin hiện tại chỉ sinh bởi thao tác cuối BeginRestore đó; mọi
    // thao tác ghi sau đó mang định danh khác.
    if let Some(pin) = restore_pin {
        let is_begin = matches!(last.fingerprint.kind, Kind::BeginRestore { .. });
        if (pin.operation_id == last.id) != is_begin {
            return None;
        }
    }
    // Bằng chứng entry/sequence/watermark.
    let issued = u128::from(next_sequence.checked_sub(1)?);
    let present = snapshots.len() as u128;
    if present > issued {
        return None;
    }
    let missing = issued - present;
    let count = |predicate: fn(&VaultSnapshotState) -> bool| {
        snapshots
            .iter()
            .filter(|entry| predicate(&entry.state))
            .count() as u128
    };
    let writing = count(|state| matches!(state, VaultSnapshotState::Writing { .. }));
    let complete = count(|state| matches!(state, VaultSnapshotState::Complete { .. }));
    let prune_pending = count(|state| matches!(state, VaultSnapshotState::PrunePending { .. }));
    let cancelled_by_disable = snapshots
        .iter()
        .filter(|entry| {
            matches!(
                entry.state,
                VaultSnapshotState::Failed {
                    cause: SnapshotFailureCause::CancelledByDisable,
                    ..
                }
            )
        })
        .count() as u128;
    // Retention lịch sử: đã từng đánh dấu prune thì Complete chưa
    // đánh dấu >= 2 (sàn cứng), bất kể sàn chính sách hiện hành.
    if (prune_pending > 0 || pruned_through_sequence > 0 || confirm_prune_sequence.is_some())
        && complete < 2
    {
        return None;
    }
    // Tối đa một Complete cũ hơn bản PrunePending trẻ nhất/bản vừa
    // prune-confirm: bản đó từng là bản ghim bị bỏ qua khi đánh
    // dấu; Complete cũ hơn nữa đủ điều kiện đã bị đánh dấu trước.
    let prune_threshold = snapshots
        .iter()
        .filter(|entry| matches!(entry.state, VaultSnapshotState::PrunePending { .. }))
        .map(|entry| entry.sequence)
        .max()
        .unwrap_or(0)
        .max(confirm_prune_sequence.unwrap_or(0));
    let skipped_complete: Vec<&VaultSnapshotEntry> = snapshots
        .iter()
        .filter(|entry| entry.is_complete() && entry.sequence < prune_threshold)
        .collect();
    if skipped_complete.len() > 1 {
        return None;
    }
    // Sàn ghi tối thiểu từ bằng chứng.
    let configured = u128::from(settings.is_some());
    let mut floor = 1 + configured + issued + (present - writing) + 2 * missing;
    match state {
        VaultBackupState::Disabled { .. } => {
            if cancelled_by_disable > 0 {
                // Bật lại giữa các lần tắt hủy bản đang ghi.
                floor += cancelled_by_disable - 1;
            } else if missing == 0 {
                // Lần tắt hiện tại không trùng lần kết thúc nào còn
                // bằng chứng (bản mất tích có thể là bản bị tắt hủy
                // rồi dọn khi đang tắt).
                floor += 1;
            }
        }
        VaultBackupState::Enabled { .. } => {
            // Mỗi bản bị tắt hủy đòi một lần bật lại sau đó.
            floor += cancelled_by_disable;
        }
        VaultBackupState::NotConfigured => {}
    }
    if matches!(last.fingerprint.kind, Kind::Disable { .. }) {
        let cancelled_at_recorded = snapshots.iter().any(|entry| {
            matches!(
                entry.state,
                VaultSnapshotState::Failed {
                    failed_at,
                    cause: SnapshotFailureCause::CancelledByDisable,
                } if failed_at == recorded_at
            )
        });
        if !(cancelled_at_recorded || (cancelled_by_disable == 0 && missing == 0)) {
            // Lần tắt cuối không hủy bản nào còn giữ và chưa được
            // tính ở nhánh Disabled trên.
            floor += 1;
        }
    }
    if configure_nochange {
        floor += 1;
    }
    // Chu kỳ khôi phục: pin hiện tại một lần bắt đầu; bản Complete
    // bị ghim-bỏ-qua không còn ghim hay thao tác cuối kết thúc/hết
    // hạn khôi phục đòi trọn chu kỳ bắt đầu + kết thúc, trừ khi
    // cùng một chu kỳ giải thích cả hai bằng chứng.
    let skipped = skipped_complete.first();
    floor += match (restore_pin, skipped, finish_restore_snapshot) {
        (Some(pin), Some(entry), _) if entry.id != pin.snapshot_id => 3,
        (Some(_), _, _) => 1,
        (None, Some(entry), Some(finished)) if entry.id != finished => 4,
        (None, Some(_), _) | (None, None, Some(_)) => 2,
        (None, None, None) => 0,
    };
    // Mỗi marker đòi một chu kỳ begin + complete-failure riêng
    // (2 lần ghi, CTO D4), trừ chu kỳ đã tính ở trên: marker của
    // chính lần failure cuối và marker của bản Complete bị
    // ghim-bỏ-qua (chu kỳ ghim đó có thể là chính lần failure đã
    // marker nó) không đếm trùng. Verified xóa marker của chính
    // sequence đó nên chu kỳ failure từng marker bản vừa Verified
    // không còn bằng chứng trong bản ghi: sàn chỉ tính chu kỳ kết
    // thúc Verified đã neo ở trên cho sequence đó, không cộng
    // marker đã mất (sàn là số ghi tối thiểu của bằng chứng còn
    // lại, không phải toàn bộ lịch sử). Sàn cuối là sàn cũ cộng
    // phần marker chưa tính, nên không bao giờ dưới sàn cũ.
    let skipped_sequence = skipped.map(|entry| entry.sequence);
    let marker_cycles = restore_unusable_sequences
        .iter()
        .filter(|sequence| {
            Some(**sequence) != skipped_sequence
                && Some(**sequence) != last_restore_failure_sequence
        })
        .count() as u128;
    // finish_restore_sequence chỉ neo chu kỳ kết thúc ở trên;
    // marker trùng sequence kết thúc nhưng không phải failure
    // cuối là chu kỳ failure riêng nên vẫn tính.
    let _ = finish_restore_sequence;
    floor += 2 * marker_cycles;
    Some(floor)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::SensitiveOperationId;
    use crate::sensitive_action::{
        RestrictionInitiator, SensitiveActionContext, SessionAuthentication,
        VerifiedReauthentication, authorize_sensitive_action,
    };
    use uuid::Uuid;

    fn id<T>(raw: u128, from: fn(Uuid) -> Option<T>) -> T {
        from(Uuid::from_u128(raw)).unwrap()
    }
    fn account() -> AccountId {
        id(1, AccountId::from_uuid)
    }
    fn other_account() -> AccountId {
        id(2, AccountId::from_uuid)
    }
    fn primary() -> DeviceId {
        id(3, DeviceId::from_uuid)
    }
    fn secondary() -> DeviceId {
        id(4, DeviceId::from_uuid)
    }
    fn destination() -> BackupDestinationId {
        id(5, BackupDestinationId::from_uuid)
    }
    fn other_destination() -> BackupDestinationId {
        id(6, BackupDestinationId::from_uuid)
    }
    fn op(raw: u128) -> VaultBackupOperationId {
        id(raw + 1000, VaultBackupOperationId::from_uuid)
    }
    fn snap(raw: u128) -> VaultSnapshotId {
        id(raw + 2000, VaultSnapshotId::from_uuid)
    }
    fn at(secs: i64) -> UnixSeconds {
        UnixSeconds::new(secs)
    }
    fn policy() -> VaultBackupPolicy {
        VaultBackupPolicy {
            max_assertion_window_seconds: 300,
            min_retained_complete: 2,
            max_tracked_snapshots: 6,
            restore_pin_ttl_seconds: 100,
        }
    }
    fn sensitive_policy() -> SensitiveActionPolicy {
        SensitiveActionPolicy {
            max_reauthentication_window_secs: 300,
        }
    }
    fn settings() -> BackupSettings {
        BackupSettings {
            mode: BackupMode::Automatic,
            network: BackupNetworkPolicy::WifiOnly,
            destination: destination(),
            destination_kind: BackupDestinationKind::GoogleDrive,
        }
    }
    fn snapshot_with(
        account_state: AccountState,
        device_id: Option<DeviceId>,
        device_trust: DeviceTrustState,
        restriction: AccountRestriction,
    ) -> VaultBackupSnapshot {
        // Mặc định nhất quán CTO D3: máy chính trình thì con trỏ
        // TrustedPrimary; máy phụ trình thì máy chính cũ đã
        // Revoked (đường khôi phục hợp lệ); presenter khác con trỏ
        // còn hoạt động.
        let primary_trust = match device_trust {
            DeviceTrustState::TrustedSecondary => DeviceTrustState::Revoked,
            _ => DeviceTrustState::TrustedPrimary,
        };
        VaultBackupSnapshot::new(
            account(),
            account_state,
            device_id,
            device_trust,
            primary_trust,
            restriction,
        )
    }
    fn snapshot_with_primary_trust(
        account_state: AccountState,
        device_id: Option<DeviceId>,
        device_trust: DeviceTrustState,
        primary_trust: DeviceTrustState,
        restriction: AccountRestriction,
    ) -> VaultBackupSnapshot {
        VaultBackupSnapshot::new(
            account(),
            account_state,
            device_id,
            device_trust,
            primary_trust,
            restriction,
        )
    }
    /// Máy phụ trình khi máy chính cũ còn hoạt động (CTO D3).
    fn secondary_active_primary_snapshot() -> VaultBackupSnapshot {
        snapshot_with_primary_trust(
            AccountState::Active,
            Some(secondary()),
            DeviceTrustState::TrustedSecondary,
            DeviceTrustState::TrustedPrimary,
            AccountRestriction::None,
        )
    }
    fn primary_snapshot() -> VaultBackupSnapshot {
        snapshot_with(
            AccountState::Active,
            Some(primary()),
            DeviceTrustState::TrustedPrimary,
            AccountRestriction::None,
        )
    }
    fn secondary_snapshot() -> VaultBackupSnapshot {
        snapshot_with(
            AccountState::Active,
            Some(secondary()),
            DeviceTrustState::TrustedSecondary,
            AccountRestriction::None,
        )
    }
    fn system_snapshot() -> VaultBackupSnapshot {
        snapshot_with(
            AccountState::Active,
            None,
            DeviceTrustState::Untrusted,
            AccountRestriction::None,
        )
    }
    fn created() -> AccountVaultBackup {
        AccountVaultBackup::create(op(1), &primary_snapshot(), policy(), at(1000)).unwrap()
    }
    fn enabled() -> AccountVaultBackup {
        let mut backup = created();
        backup
            .configure(op(2), &primary_snapshot(), settings(), policy(), at(1010))
            .unwrap();
        backup
    }
    fn presenter_session_binding() -> GrantSessionBinding {
        GrantSessionBinding::from_server_session(uuid::Uuid::from_u128(0x5052_4553_454e_5431))
            .unwrap()
    }

    #[allow(clippy::too_many_arguments)]
    fn grant_axes(
        operation: VaultBackupOperationId,
        grant_account: AccountId,
        device: DeviceId,
        action: SensitiveAction,
        method: ReauthenticationMethod,
        observed: i64,
        valid_until: i64,
        now: i64,
    ) -> SensitiveActionGrant {
        grant_axes_in_session(
            operation,
            grant_account,
            device,
            action,
            method,
            observed,
            valid_until,
            now,
            Some(presenter_session_binding()),
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn grant_axes_in_session(
        operation: VaultBackupOperationId,
        grant_account: AccountId,
        device: DeviceId,
        action: SensitiveAction,
        method: ReauthenticationMethod,
        observed: i64,
        valid_until: i64,
        now: i64,
        session_binding: Option<GrantSessionBinding>,
    ) -> SensitiveActionGrant {
        let context = SensitiveActionContext {
            account_id: grant_account,
            account_state: AccountState::Active,
            device_id: Some(device),
            device_trust: DeviceTrustState::TrustedPrimary,
            session_authentication: SessionAuthentication::TrustedDevice,
            restriction: AccountRestriction::None,
        };
        let binding = crate::sensitive_action::SensitiveGrantBinding {
            param_digest: [1; 32],
            fence_digest: [2; 32],
            audience_digest: [3; 32],
            digest_version: 1,
        };
        let evidence = match session_binding {
            Some(session) => {
                VerifiedReauthentication::from_server_verification_with_binding_and_session(
                    grant_account,
                    Some(device),
                    id(
                        operation.as_uuid().as_u128(),
                        SensitiveOperationId::from_uuid,
                    ),
                    action,
                    method,
                    at(observed),
                    at(valid_until),
                    binding,
                    session,
                )
            }
            None => VerifiedReauthentication::from_server_verification_with_binding(
                grant_account,
                Some(device),
                id(
                    operation.as_uuid().as_u128(),
                    SensitiveOperationId::from_uuid,
                ),
                action,
                method,
                at(observed),
                at(valid_until),
                binding,
            ),
        };
        authorize_sensitive_action(context, action, Some(evidence), sensitive_policy(), at(now))
            .unwrap()
    }
    fn disable_grant(operation: VaultBackupOperationId, now: i64) -> SensitiveActionGrant {
        grant_axes(
            operation,
            account(),
            primary(),
            SensitiveAction::DisableBackup,
            ReauthenticationMethod::VaultPassword,
            now,
            now + 100,
            now,
        )
    }
    #[test]
    fn disable_backup_requires_presenter_session_binding() {
        let mut backup = enabled();
        let make_grant = |session_binding| {
            grant_axes_in_session(
                op(3),
                account(),
                primary(),
                SensitiveAction::DisableBackup,
                ReauthenticationMethod::VaultPassword,
                1020,
                1120,
                1020,
                session_binding,
            )
        };
        let before = (
            backup.state(),
            backup.generation(),
            backup.last_event_at(),
            backup.last_operation().id,
        );
        for session in [
            None,
            Some(GrantSessionBinding::from_server_session(uuid::Uuid::from_u128(99)).unwrap()),
        ] {
            assert_eq!(
                backup
                    .disable(
                        op(3),
                        &primary_snapshot(),
                        make_grant(session),
                        presenter_session_binding(),
                        policy(),
                        sensitive_policy(),
                        at(1020)
                    )
                    .unwrap_err(),
                VaultBackupError::GrantMismatch
            );
            assert_eq!(
                (
                    backup.state(),
                    backup.generation(),
                    backup.last_event_at(),
                    backup.last_operation().id
                ),
                before
            );
        }
        backup
            .disable(
                op(3),
                &primary_snapshot(),
                disable_grant(op(3), 1020),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            )
            .unwrap();
        let after = (
            backup.state(),
            backup.generation(),
            backup.last_event_at(),
            backup.last_operation().id,
        );
        assert_eq!(
            backup
                .disable(
                    op(3),
                    &primary_snapshot(),
                    make_grant(None),
                    presenter_session_binding(),
                    policy(),
                    sensitive_policy(),
                    at(1021)
                )
                .unwrap_err(),
            VaultBackupError::GrantMismatch
        );
        assert_eq!(
            (
                backup.state(),
                backup.generation(),
                backup.last_event_at(),
                backup.last_operation().id
            ),
            after
        );
        assert_eq!(
            backup
                .disable(
                    op(3),
                    &primary_snapshot(),
                    disable_grant(op(3), 1021),
                    presenter_session_binding(),
                    policy(),
                    sensitive_policy(),
                    at(1021)
                )
                .unwrap(),
            VaultBackupOutcome::AlreadyApplied
        );
    }

    fn completion_assertion(
        backup: &AccountVaultBackup,
        operation: VaultBackupOperationId,
        snapshot_id: VaultSnapshotId,
        sequence: u64,
        format_version: u32,
        now: i64,
    ) -> VerifiedBackupCompletionAssertion {
        VerifiedBackupCompletionAssertion::from_server_verification(
            account(),
            primary(),
            snapshot_id,
            sequence,
            4096,
            format_version,
            operation,
            backup.generation(),
            at(now),
            at(now + 100),
        )
    }
    /// Bắt đầu + hoàn tất một bản tại `start_at`/`start_at + 10`.
    fn complete_one(
        backup: &mut AccountVaultBackup,
        start_op: u128,
        snapshot_raw: u128,
        start_at: i64,
        format_version: u32,
    ) -> VaultBackupOutcome {
        complete_one_with_policy(
            backup,
            start_op,
            snapshot_raw,
            start_at,
            format_version,
            policy(),
        )
    }

    fn complete_one_with_policy(
        backup: &mut AccountVaultBackup,
        start_op: u128,
        snapshot_raw: u128,
        start_at: i64,
        format_version: u32,
        policy: VaultBackupPolicy,
    ) -> VaultBackupOutcome {
        backup
            .start(
                op(start_op),
                &primary_snapshot(),
                snap(snapshot_raw),
                BackupNetworkObservation::Wifi,
                policy,
                at(start_at),
            )
            .unwrap();
        let sequence = backup.writing().unwrap().sequence();
        let assertion = completion_assertion(
            backup,
            op(start_op + 1),
            snap(snapshot_raw),
            sequence,
            format_version,
            start_at + 10,
        );
        backup
            .complete(
                op(start_op + 1),
                &system_snapshot(),
                assertion,
                policy,
                at(start_at + 10),
            )
            .unwrap()
    }
    /// Lịch sử thật `count` bản `Complete` thuần (sequence
    /// `1..=count`) dưới chính sách lịch sử cho trước; dùng dựng
    /// trạng thái trước khi server hạ sàn/trần.
    fn complete_history(count: u128, history_policy: VaultBackupPolicy) -> AccountVaultBackup {
        let mut backup = enabled();
        for raw in 1..=count {
            complete_one_with_policy(
                &mut backup,
                10 + raw * 2,
                raw,
                1000 + (raw as i64) * 20,
                1,
                history_policy,
            );
        }
        assert_eq!(backup.complete_count(), count as usize);
        assert_eq!(backup.snapshots().len(), count as usize);
        backup
    }
    fn failed_count(backup: &AccountVaultBackup) -> usize {
        backup
            .snapshots()
            .iter()
            .filter(|entry| matches!(entry.state(), VaultSnapshotState::Failed { .. }))
            .count()
    }
    fn prune_pending_count(backup: &AccountVaultBackup) -> usize {
        backup
            .snapshots()
            .iter()
            .filter(|entry| matches!(entry.state(), VaultSnapshotState::PrunePending { .. }))
            .count()
    }
    /// Xác nhận xóa mọi `PrunePending` theo đúng thứ tự sequence
    /// tăng, thao tác bắt đầu từ `first_op`, mốc đầu `first_at`
    /// cách nhau 10 giây. Trả mốc sau lần dọn cuối.
    fn cleanup_all_prune_pending(
        backup: &mut AccountVaultBackup,
        first_op: u128,
        first_at: i64,
        policy: VaultBackupPolicy,
    ) -> i64 {
        let mut operation = first_op;
        let mut now = first_at;
        while let Some((snapshot_id, sequence)) = backup
            .snapshots()
            .iter()
            .find(|entry| matches!(entry.state(), VaultSnapshotState::PrunePending { .. }))
            .map(|entry| (entry.id(), entry.sequence()))
        {
            let assertion = cleanup_assertion(
                backup,
                op(operation),
                snapshot_id,
                sequence,
                BackupCleanupKind::PrunedSnapshotDeletion,
                now,
            );
            backup
                .confirm_cleanup(
                    op(operation),
                    &system_snapshot(),
                    assertion,
                    policy,
                    at(now),
                )
                .unwrap();
            operation += 1;
            now += 10;
        }
        now
    }
    fn cleanup_assertion(
        backup: &AccountVaultBackup,
        operation: VaultBackupOperationId,
        snapshot_id: VaultSnapshotId,
        sequence: u64,
        kind: BackupCleanupKind,
        now: i64,
    ) -> BackupCleanupAssertion {
        BackupCleanupAssertion::from_server_verification(
            account(),
            snapshot_id,
            sequence,
            kind,
            operation,
            backup.generation(),
            at(now),
            at(now + 100),
        )
    }
    fn restore_assertion(
        backup: &AccountVaultBackup,
        operation: VaultBackupOperationId,
        device: DeviceId,
        snapshot_id: VaultSnapshotId,
        sequence: u64,
        key_kind: RestoreKeyKind,
        now: i64,
    ) -> VerifiedRestoreKeyAssertion {
        VerifiedRestoreKeyAssertion::from_server_verification(
            account(),
            device,
            snapshot_id,
            sequence,
            key_kind,
            operation,
            backup.generation(),
            at(now),
            at(now + 100),
        )
    }

    /// Khẳng định kết luận hoàn tất suy từ pin/entry hiện tại (hoặc
    /// fingerprint CompleteRestore cuối khi thử lại sau khi pin đã
    /// gỡ), kết luận/digest cho trước; cửa sổ [now, now+100).
    fn restore_completion_with(
        backup: &AccountVaultBackup,
        operation: VaultBackupOperationId,
        device: DeviceId,
        snapshot_id: VaultSnapshotId,
        now: i64,
        conclusion: RestoreVerificationConclusion,
        manifest_digest: [u8; 32],
    ) -> RestoreCompletionAssertion {
        let (sequence, key_kind, begin_operation_id, ciphertext_bytes, format_version) =
            if let Some(pin) = backup.restore_pin() {
                let (bytes, format) = match backup.entry(snapshot_id).map(|entry| entry.state) {
                    Some(VaultSnapshotState::Complete {
                        ciphertext_bytes,
                        format_version,
                        ..
                    }) => (ciphertext_bytes, format_version),
                    _ => (4096, 1),
                };
                (
                    pin.sequence(),
                    pin.key_kind(),
                    pin.operation_id(),
                    bytes,
                    format,
                )
            } else if let VaultBackupFingerprintKind::CompleteRestore {
                sequence,
                key_kind,
                begin_operation_id,
                ciphertext_bytes,
                format_version,
                ..
            } = backup.last_operation.fingerprint.kind
            {
                (
                    sequence,
                    key_kind,
                    begin_operation_id,
                    ciphertext_bytes,
                    format_version,
                )
            } else {
                (1, RestoreKeyKind::VaultPassword, op(999), 4096, 1)
            };
        RestoreCompletionAssertion::from_server_verification(
            account(),
            device,
            snapshot_id,
            sequence,
            key_kind,
            begin_operation_id,
            operation,
            backup.generation(),
            ciphertext_bytes,
            format_version,
            manifest_digest,
            conclusion,
            at(now),
            at(now.saturating_add(100)),
        )
    }
    fn restore_completion(
        backup: &AccountVaultBackup,
        operation: VaultBackupOperationId,
        device: DeviceId,
        snapshot_id: VaultSnapshotId,
        now: i64,
    ) -> RestoreCompletionAssertion {
        restore_completion_with(
            backup,
            operation,
            device,
            snapshot_id,
            now,
            RestoreVerificationConclusion::Verified,
            [7; 32],
        )
    }
    fn effects_of(outcome: VaultBackupOutcome) -> Vec<VaultBackupEffect> {
        match outcome {
            VaultBackupOutcome::Applied { effects } => effects,
            _ => panic!("expected Applied"),
        }
    }

    #[test]
    fn cto_window_cap_matrix_entry_boundaries_and_rehydrate() {
        // Ma trận trần CTO 300 qua entry thật create: 299/300 qua,
        // 301/0/-1/i64::MAX InvalidPolicy; struct-literal và gán
        // lại trường pub đều bị chặn.
        for cap in [299, 300] {
            assert!(
                AccountVaultBackup::create(
                    op(1),
                    &primary_snapshot(),
                    VaultBackupPolicy {
                        max_assertion_window_seconds: cap,
                        ..policy()
                    },
                    at(1000),
                )
                .is_ok(),
                "cap={cap}"
            );
        }
        let mut pub_policy = VaultBackupPolicy::cto_with(6, 100).unwrap();
        pub_policy.max_assertion_window_seconds = 301;
        for policy_value in [
            VaultBackupPolicy {
                max_assertion_window_seconds: 301,
                ..policy()
            },
            VaultBackupPolicy {
                max_assertion_window_seconds: 0,
                ..policy()
            },
            VaultBackupPolicy {
                max_assertion_window_seconds: -1,
                ..policy()
            },
            VaultBackupPolicy {
                max_assertion_window_seconds: i64::MAX,
                ..policy()
            },
            pub_policy,
        ] {
            assert_eq!(
                AccountVaultBackup::create(op(1), &primary_snapshot(), policy_value, at(1000))
                    .map(|_| ()),
                Err(VaultBackupError::InvalidPolicy)
            );
        }
        // Biên cửa sổ khẳng định hoàn tất: độ dài đúng trần 300
        // qua, 301 quá dài, now = valid-1 qua, now = valid và
        // observed > now ngoài cửa sổ, tràn MIN..MAX không panic.
        let complete_with = |observed: i64, valid: i64, now: i64| {
            let mut backup = enabled();
            backup
                .start(
                    op(5),
                    &primary_snapshot(),
                    snap(1),
                    BackupNetworkObservation::Wifi,
                    policy(),
                    at(1020),
                )
                .unwrap();
            let sequence = backup.writing().unwrap().sequence();
            let assertion = VerifiedBackupCompletionAssertion::from_server_verification(
                account(),
                primary(),
                snap(1),
                sequence,
                4096,
                1,
                op(6),
                backup.generation(),
                UnixSeconds::new(observed),
                UnixSeconds::new(valid),
            );
            let generation = backup.generation();
            let result = backup.complete(
                op(6),
                &system_snapshot(),
                assertion,
                policy(),
                UnixSeconds::new(now),
            );
            (result.map(|_| ()), backup.generation(), generation)
        };
        assert!(complete_with(1030, 1330, 1030).0.is_ok());
        let (result, generation, before) = complete_with(1030, 1331, 1030);
        assert_eq!(result, Err(VaultBackupError::AssertionWindowTooLong));
        assert_eq!(generation, before);
        assert!(complete_with(1030, 1130, 1129).0.is_ok());
        for (observed, valid, now) in [(1030, 1130, 1130), (1031, 1130, 1030)] {
            assert_eq!(
                complete_with(observed, valid, now).0,
                Err(VaultBackupError::AssertionOutsideValidityWindow)
            );
        }
        assert_eq!(
            complete_with(i64::MIN, i64::MAX, 1030).0,
            Err(VaultBackupError::AssertionWindowTooLong)
        );
        // Rehydrate: chính sách 301 là InvalidPolicy ở đầu, thắng
        // cả hàng rào lệch.
        let backup = created();
        let record = backup.to_record();
        let mut expected = expected_of(&record);
        expected.generation += 1;
        assert_eq!(
            AccountVaultBackup::rehydrate(
                record,
                &expected,
                VaultBackupPolicy {
                    max_assertion_window_seconds: 301,
                    ..policy()
                },
                at(2000),
            )
            .map(|_| ()),
            Err(VaultBackupError::InvalidPolicy)
        );
    }

    #[test]
    fn cto_policy_bounds_min_max_pin_plus_minus_one_extremes() {
        for (min, max, pin, ok) in [
            (1_u32, 6_u32, 2_592_000_i64, false),
            (2, 6, 2_592_000, true),
            (5, 6, 2_592_000, true),
            (6, 7, 2_592_000, false),
            (2, 7, 2_592_000, false),
            (2, u32::MAX, 2_592_000, false),
            (2, 6, 2_591_999, true),
            (2, 6, 2_592_001, false),
            (2, 6, i64::MAX, false),
        ] {
            let result = AccountVaultBackup::create(
                op(1),
                &primary_snapshot(),
                VaultBackupPolicy {
                    min_retained_complete: min,
                    max_tracked_snapshots: max,
                    restore_pin_ttl_seconds: pin,
                    ..policy()
                },
                at(1000),
            );
            assert_eq!(result.is_ok(), ok, "min={min} max={max} pin={pin}");
            if !ok {
                assert_eq!(result.map(|_| ()), Err(VaultBackupError::InvalidPolicy));
            }
        }
    }

    /// QA độc lập: policy truyền vào rehydrate vượt trần/sàn CTO
    /// ở từng trục bị từ chối `InvalidPolicy` trước khi xét record;
    /// policy đúng mọi biên qua.
    #[test]
    fn qa_rehydrate_policy_above_cto_caps_rejected() {
        let backup = created();
        let record = backup.to_record();
        let expected = expected_of(&record);
        for bad in [
            VaultBackupPolicy {
                min_retained_complete: 1,
                ..policy()
            },
            VaultBackupPolicy {
                min_retained_complete: 6,
                ..policy()
            },
            VaultBackupPolicy {
                min_retained_complete: u32::MAX,
                max_tracked_snapshots: u32::MAX,
                ..policy()
            },
            VaultBackupPolicy {
                max_tracked_snapshots: 7,
                ..policy()
            },
            VaultBackupPolicy {
                restore_pin_ttl_seconds: 2_592_001,
                ..policy()
            },
            VaultBackupPolicy {
                restore_pin_ttl_seconds: i64::MAX,
                ..policy()
            },
        ] {
            assert_eq!(
                AccountVaultBackup::rehydrate(backup.to_record(), &expected, bad, at(2000),)
                    .map(|_| ()),
                Err(VaultBackupError::InvalidPolicy),
                "policy={bad:?}"
            );
        }
        let at_caps = VaultBackupPolicy {
            min_retained_complete: 5,
            max_tracked_snapshots: 6,
            restore_pin_ttl_seconds: 2_592_000,
            ..policy()
        };
        assert!(
            AccountVaultBackup::rehydrate(backup.to_record(), &expected, at_caps, at(2000)).is_ok()
        );
    }

    #[test]
    fn policy_rejects_every_invalid_axis() {
        let base = policy();
        for bad in [
            VaultBackupPolicy {
                max_assertion_window_seconds: 0,
                ..base
            },
            VaultBackupPolicy {
                max_assertion_window_seconds: -5,
                ..base
            },
            VaultBackupPolicy {
                min_retained_complete: 0,
                ..base
            },
            VaultBackupPolicy {
                min_retained_complete: 1,
                ..base
            },
            VaultBackupPolicy {
                max_tracked_snapshots: 2,
                ..base
            },
            VaultBackupPolicy {
                min_retained_complete: u32::MAX,
                max_tracked_snapshots: u32::MAX,
                ..base
            },
            VaultBackupPolicy {
                restore_pin_ttl_seconds: 0,
                ..base
            },
        ] {
            let mut backup = created();
            assert_eq!(
                backup.configure(op(9), &primary_snapshot(), settings(), bad, at(1010)),
                Err(VaultBackupError::InvalidPolicy)
            );
            assert_eq!(backup.generation(), 1);
        }
        // Biên hợp lệ: min 2, trần đúng min + 1.
        let edge = VaultBackupPolicy {
            max_tracked_snapshots: 3,
            ..base
        };
        let mut backup = created();
        assert!(
            backup
                .configure(op(2), &primary_snapshot(), settings(), edge, at(1010))
                .is_ok()
        );
    }

    #[test]
    fn create_genesis_and_authority_matrix() {
        let backup = created();
        assert_eq!(backup.state(), VaultBackupState::NotConfigured);
        assert_eq!(backup.settings(), None);
        assert_eq!(backup.generation(), 1);
        assert_eq!(backup.next_sequence(), 1);
        assert_eq!(backup.pruned_through_sequence(), 0);
        assert!(!backup.has_any_snapshot());
        assert!(!backup.has_complete());
        assert!(!backup.has_writing());
        assert!(backup.latest_complete().is_none());
        assert_eq!(backup.last_success_at(), None);
        assert_eq!(backup.complete_count(), 0);
        assert!(backup.restore_pin().is_none());
        assert!(!backup.backup_due(at(99999), 60));

        for (snapshot, expected) in [
            (secondary_snapshot(), VaultBackupError::DeviceNotPrimary),
            (
                snapshot_with(
                    AccountState::Active,
                    None,
                    DeviceTrustState::Untrusted,
                    AccountRestriction::None,
                ),
                VaultBackupError::DeviceNotTrusted,
            ),
            (
                snapshot_with(
                    AccountState::Active,
                    Some(primary()),
                    DeviceTrustState::Revoked,
                    AccountRestriction::None,
                ),
                VaultBackupError::DeviceUnavailable,
            ),
            (
                snapshot_with(
                    AccountState::Active,
                    Some(primary()),
                    DeviceTrustState::Unknown,
                    AccountRestriction::None,
                ),
                VaultBackupError::DeviceUnknown,
            ),
            (
                snapshot_with(
                    AccountState::Inactive,
                    Some(primary()),
                    DeviceTrustState::TrustedPrimary,
                    AccountRestriction::None,
                ),
                VaultBackupError::AccountNotActive,
            ),
            (
                snapshot_with(
                    AccountState::Unknown,
                    Some(primary()),
                    DeviceTrustState::TrustedPrimary,
                    AccountRestriction::None,
                ),
                VaultBackupError::AccountStateUnknown,
            ),
            (
                snapshot_with(
                    AccountState::Active,
                    Some(primary()),
                    DeviceTrustState::TrustedPrimary,
                    AccountRestriction::Unknown,
                ),
                VaultBackupError::RestrictionUnknown,
            ),
            (
                snapshot_with(
                    AccountState::Active,
                    Some(primary()),
                    DeviceTrustState::TrustedPrimary,
                    AccountRestriction::PendingEmailChangeWithoutOldEmail {
                        initiator: RestrictionInitiator::Unknown,
                    },
                ),
                VaultBackupError::AccountRestricted,
            ),
            (
                snapshot_with(
                    AccountState::Active,
                    None,
                    DeviceTrustState::TrustedPrimary,
                    AccountRestriction::None,
                ),
                VaultBackupError::SnapshotMismatch,
            ),
        ] {
            assert_eq!(
                AccountVaultBackup::create(op(1), &snapshot, policy(), at(1000)).map(|_| ()),
                Err(expected)
            );
        }
    }

    #[test]
    fn configure_enable_nochange_change_and_destination_rules() {
        let mut backup = created();
        let outcome = backup
            .configure(op(2), &primary_snapshot(), settings(), policy(), at(1010))
            .unwrap();
        assert_eq!(
            effects_of(outcome),
            vec![VaultBackupEffect::Audit(VaultBackupAuditKind::Configured)]
        );
        assert_eq!(
            backup.state(),
            VaultBackupState::Enabled { since: at(1010) }
        );
        // Giống hệt: NoChange có ghi bản ghi, không hiệu ứng.
        let outcome = backup
            .configure(op(3), &primary_snapshot(), settings(), policy(), at(1020))
            .unwrap();
        assert_eq!(outcome, VaultBackupOutcome::NoChange);
        assert_eq!(backup.generation(), 3);
        // Thử lại exact NoChange: NoChange, không tăng generation.
        let outcome = backup
            .configure(op(3), &primary_snapshot(), settings(), policy(), at(1030))
            .unwrap();
        assert_eq!(outcome, VaultBackupOutcome::NoChange);
        assert_eq!(backup.generation(), 3);
        // Khác trục cùng operation id: xung đột.
        let mut changed = settings();
        changed.mode = BackupMode::Manual;
        assert_eq!(
            backup.configure(op(3), &primary_snapshot(), changed, policy(), at(1030)),
            Err(VaultBackupError::OperationConflict)
        );
        // Đổi đích trước ảnh chụp đầu tiên được phép.
        let mut moved = settings();
        moved.destination = other_destination();
        moved.destination_kind = BackupDestinationKind::OneDrive;
        backup
            .configure(op(4), &primary_snapshot(), moved, policy(), at(1040))
            .unwrap();
        assert_eq!(backup.settings(), Some(moved));
        assert_eq!(
            backup.state(),
            VaultBackupState::Enabled { since: at(1010) }
        );
        // Sau ảnh chụp đầu tiên đích bất biến (cả id lẫn loại).
        complete_one(&mut backup, 10, 1, 1050, 1);
        let mut back = moved;
        back.destination = destination();
        assert_eq!(
            backup.configure(op(20), &primary_snapshot(), back, policy(), at(1100)),
            Err(VaultBackupError::DestinationImmutable)
        );
        let mut kind_changed = moved;
        kind_changed.destination_kind = BackupDestinationKind::ICloudDeviceOnly;
        assert_eq!(
            backup.configure(
                op(21),
                &primary_snapshot(),
                kind_changed,
                policy(),
                at(1100)
            ),
            Err(VaultBackupError::DestinationImmutable)
        );
        // Đổi chế độ/mạng vẫn được, giữ since.
        let mut mode_changed = moved;
        mode_changed.mode = BackupMode::Manual;
        mode_changed.network = BackupNetworkPolicy::CellularAllowed;
        backup
            .configure(
                op(22),
                &primary_snapshot(),
                mode_changed,
                policy(),
                at(1110),
            )
            .unwrap();
        assert_eq!(
            backup.state(),
            VaultBackupState::Enabled { since: at(1010) }
        );
    }

    #[test]
    fn configure_rejects_unknown_kind_secondary_and_pending() {
        let mut backup = created();
        let mut unknown = settings();
        unknown.destination_kind = BackupDestinationKind::Unknown;
        assert_eq!(
            backup.configure(op(2), &primary_snapshot(), unknown, policy(), at(1010)),
            Err(VaultBackupError::UnsupportedDestinationKind)
        );
        assert_eq!(
            backup.configure(op(2), &secondary_snapshot(), settings(), policy(), at(1010)),
            Err(VaultBackupError::DeviceNotPrimary)
        );
        let pending = snapshot_with(
            AccountState::Active,
            Some(primary()),
            DeviceTrustState::TrustedPrimary,
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Unknown,
            },
        );
        assert_eq!(
            backup.configure(op(2), &pending, settings(), policy(), at(1010)),
            Err(VaultBackupError::AccountRestricted)
        );
        // Từ chối không tiêu hao operation id: dùng lại op(2) được.
        backup
            .configure(op(2), &primary_snapshot(), settings(), policy(), at(1010))
            .unwrap();
    }

    #[test]
    fn disable_cancels_writing_keeps_complete_settings_and_effect_order() {
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 1);
        backup
            .start(
                op(20),
                &primary_snapshot(),
                snap(2),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1050),
            )
            .unwrap();
        let outcome = backup
            .disable(
                op(21),
                &primary_snapshot(),
                disable_grant(op(21), 1060),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1060),
            )
            .unwrap();
        assert_eq!(
            effects_of(outcome),
            vec![
                VaultBackupEffect::Audit(VaultBackupAuditKind::Disabled),
                VaultBackupEffect::CancelScheduledBackup,
                VaultBackupEffect::CleanupIncompleteSnapshot {
                    snapshot_id: snap(2),
                    sequence: 2,
                },
                VaultBackupEffect::NotifyOwnerSecurityEvent(
                    VaultBackupNotificationKind::BackupDisabled
                ),
            ]
        );
        assert_eq!(
            backup.state(),
            VaultBackupState::Disabled { since: at(1060) }
        );
        assert_eq!(backup.settings(), Some(settings()));
        assert!(backup.has_complete());
        assert!(!backup.has_writing());
        assert_eq!(
            backup.snapshots()[1].state(),
            VaultSnapshotState::Failed {
                failed_at: at(1060),
                cause: SnapshotFailureCause::CancelledByDisable,
            }
        );
        // Tắt lần hai sai pha; bật lại qua configure.
        assert_eq!(
            backup.disable(
                op(22),
                &primary_snapshot(),
                disable_grant(op(22), 1070),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1070),
            ),
            Err(VaultBackupError::InvalidPhase)
        );
        backup
            .configure(op(23), &primary_snapshot(), settings(), policy(), at(1080))
            .unwrap();
        assert_eq!(
            backup.state(),
            VaultBackupState::Enabled { since: at(1080) }
        );
    }

    #[test]
    fn disable_grant_every_axis_and_window_cap() {
        // Grant lệch từng trục + cửa sổ đã hết: gắn kết thắng cửa sổ.
        let bad = vec![
            grant_axes(
                op(5),
                other_account(),
                primary(),
                SensitiveAction::DisableBackup,
                ReauthenticationMethod::VaultPassword,
                900,
                950,
                940,
            ),
            grant_axes(
                op(5),
                account(),
                secondary(),
                SensitiveAction::DisableBackup,
                ReauthenticationMethod::VaultPassword,
                900,
                950,
                940,
            ),
            grant_axes(
                op(6),
                account(),
                primary(),
                SensitiveAction::DisableBackup,
                ReauthenticationMethod::VaultPassword,
                900,
                950,
                940,
            ),
        ];
        for grant in bad {
            let mut backup = enabled();
            assert_eq!(
                backup.disable(
                    op(5),
                    &primary_snapshot(),
                    grant,
                    presenter_session_binding(),
                    policy(),
                    sensitive_policy(),
                    at(1020),
                ),
                Err(VaultBackupError::GrantMismatch)
            );
        }
        // Action khác (ngắt cloud) không tắt sao lưu được.
        let mut backup = enabled();
        let cloud_grant = grant_axes(
            op(5),
            account(),
            primary(),
            SensitiveAction::DisconnectCloud {
                connection: id(77, crate::ids::CloudConnectionId::from_uuid),
            },
            ReauthenticationMethod::VaultPassword,
            1020,
            1120,
            1020,
        );
        assert_eq!(
            backup.disable(
                op(5),
                &primary_snapshot(),
                cloud_grant,
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            ),
            Err(VaultBackupError::GrantMismatch)
        );
        // Sinh trắc tập hiện tại được phép.
        let biometric = grant_axes(
            op(5),
            account(),
            primary(),
            SensitiveAction::DisableBackup,
            ReauthenticationMethod::BiometricCurrentSet,
            1020,
            1120,
            1020,
        );
        backup
            .disable(
                op(5),
                &primary_snapshot(),
                biometric,
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            )
            .unwrap();
        // Cửa sổ dài hơn trần nhỏ hơn (sensitive 50 < policy 300).
        let mut backup = enabled();
        let tight = SensitiveActionPolicy {
            max_reauthentication_window_secs: 50,
        };
        assert_eq!(
            backup.disable(
                op(5),
                &primary_snapshot(),
                disable_grant(op(5), 1020),
                presenter_session_binding(),
                policy(),
                tight,
                at(1020),
            ),
            Err(VaultBackupError::GrantWindowTooLong)
        );
        // Cửa sổ không chứa now / quan sát trước mốc cuối.
        let stale = grant_axes(
            op(5),
            account(),
            primary(),
            SensitiveAction::DisableBackup,
            ReauthenticationMethod::VaultPassword,
            1000,
            1100,
            1000,
        );
        assert_eq!(
            backup.disable(
                op(5),
                &primary_snapshot(),
                stale,
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            ),
            Err(VaultBackupError::GrantOutsideValidityWindow)
        );
        // Chính sách sensitive không dương.
        assert_eq!(
            backup.disable(
                op(5),
                &primary_snapshot(),
                disable_grant(op(5), 1020),
                presenter_session_binding(),
                policy(),
                SensitiveActionPolicy {
                    max_reauthentication_window_secs: 0
                },
                at(1020),
            ),
            Err(VaultBackupError::InvalidPolicy)
        );
        // Thiết bị phụ không tắt được dù grant gắn máy chính.
        assert_eq!(
            backup.disable(
                op(5),
                &secondary_snapshot(),
                disable_grant(op(5), 1020),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            ),
            Err(VaultBackupError::DeviceNotPrimary)
        );
    }

    #[test]
    fn disable_exact_retry_fifth_exception_and_conflict() {
        let mut backup = enabled();
        backup
            .disable(
                op(5),
                &primary_snapshot(),
                disable_grant(op(5), 1020),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            )
            .unwrap();
        let generation = backup.generation();
        // Grant tươi cùng UUID: AlreadyApplied, không hiệu ứng/generation.
        let outcome = backup
            .disable(
                op(5),
                &primary_snapshot(),
                disable_grant(op(5), 1030),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1030),
            )
            .unwrap();
        assert_eq!(outcome, VaultBackupOutcome::AlreadyApplied);
        assert_eq!(backup.generation(), generation);
        // Khác phương thức cùng UUID: xung đột.
        let other_method = grant_axes(
            op(5),
            account(),
            primary(),
            SensitiveAction::DisableBackup,
            ReauthenticationMethod::BiometricCurrentSet,
            1040,
            1140,
            1040,
        );
        assert_eq!(
            backup.disable(
                op(5),
                &primary_snapshot(),
                other_method,
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1040),
            ),
            Err(VaultBackupError::OperationConflict)
        );
        // Grant cũ (quan sát trước mốc cuối) ở thử lại: lỗi cửa sổ.
        let stale = grant_axes(
            op(5),
            account(),
            primary(),
            SensitiveAction::DisableBackup,
            ReauthenticationMethod::VaultPassword,
            1000,
            1200,
            1000,
        );
        assert_eq!(
            backup.disable(
                op(5),
                &primary_snapshot(),
                stale,
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1050),
            ),
            Err(VaultBackupError::GrantOutsideValidityWindow)
        );
    }

    #[test]
    fn start_phase_network_trust_and_id_rules() {
        // Chưa cấu hình / Disabled: sai pha.
        let mut backup = created();
        assert_eq!(
            backup.start(
                op(5),
                &primary_snapshot(),
                snap(1),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1010),
            ),
            Err(VaultBackupError::InvalidPhase)
        );
        let mut backup = enabled();
        // WifiOnly + Cellular/Unknown bị từ chối.
        for network in [
            BackupNetworkObservation::Cellular,
            BackupNetworkObservation::Unknown,
        ] {
            assert_eq!(
                backup.start(
                    op(5),
                    &primary_snapshot(),
                    snap(1),
                    network,
                    policy(),
                    at(1020),
                ),
                Err(VaultBackupError::NetworkNotAllowed)
            );
        }
        // Thiết bị phụ / chờ đổi email / inactive chặn bắt đầu.
        assert_eq!(
            backup.start(
                op(5),
                &secondary_snapshot(),
                snap(1),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1020),
            ),
            Err(VaultBackupError::DeviceNotPrimary)
        );
        let pending = snapshot_with(
            AccountState::Active,
            Some(primary()),
            DeviceTrustState::TrustedPrimary,
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Unknown,
            },
        );
        assert_eq!(
            backup.start(
                op(5),
                &pending,
                snap(1),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1020),
            ),
            Err(VaultBackupError::AccountRestricted)
        );
        let inactive = snapshot_with(
            AccountState::Inactive,
            Some(primary()),
            DeviceTrustState::TrustedPrimary,
            AccountRestriction::None,
        );
        assert_eq!(
            backup.start(
                op(5),
                &inactive,
                snap(1),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1020),
            ),
            Err(VaultBackupError::AccountNotActive)
        );
        // Bắt đầu thật: sequence 1, Writing máy chính.
        let outcome = backup
            .start(
                op(5),
                &primary_snapshot(),
                snap(1),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1020),
            )
            .unwrap();
        assert_eq!(
            effects_of(outcome),
            vec![VaultBackupEffect::Audit(
                VaultBackupAuditKind::SnapshotStarted
            )]
        );
        assert_eq!(backup.writing().unwrap().sequence(), 1);
        assert_eq!(backup.next_sequence(), 2);
        // Bản đang ghi thứ hai bị chặn; thử lại exact start được.
        assert_eq!(
            backup.start(
                op(6),
                &primary_snapshot(),
                snap(2),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1030),
            ),
            Err(VaultBackupError::WritingInProgress)
        );
        assert_eq!(
            backup
                .start(
                    op(5),
                    &primary_snapshot(),
                    snap(1),
                    BackupNetworkObservation::Wifi,
                    policy(),
                    at(1030),
                )
                .unwrap(),
            VaultBackupOutcome::AlreadyApplied
        );
        assert_eq!(
            backup.start(
                op(5),
                &primary_snapshot(),
                snap(9),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1030),
            ),
            Err(VaultBackupError::OperationConflict)
        );
        // CellularAllowed nhận Cellular, vẫn từ chối Unknown.
        let mut cellular = enabled();
        let mut cellular_settings = settings();
        cellular_settings.network = BackupNetworkPolicy::CellularAllowed;
        cellular
            .configure(
                op(3),
                &primary_snapshot(),
                cellular_settings,
                policy(),
                at(1020),
            )
            .unwrap();
        cellular
            .start(
                op(4),
                &primary_snapshot(),
                snap(1),
                BackupNetworkObservation::Cellular,
                policy(),
                at(1030),
            )
            .unwrap();
    }

    #[test]
    fn start_tracked_cap_and_snapshot_id_reuse() {
        let small = VaultBackupPolicy {
            max_tracked_snapshots: 3,
            ..policy()
        };
        let mut backup = created();
        backup
            .configure(op(2), &primary_snapshot(), settings(), small, at(1010))
            .unwrap();
        // Ba bản thất bại chưa dọn lấp trần theo dõi.
        for index in 0..3_u128 {
            let start_at = 1020 + (index as i64) * 20;
            backup
                .start(
                    op(10 + index * 2),
                    &primary_snapshot(),
                    snap(1 + index),
                    BackupNetworkObservation::Wifi,
                    small,
                    at(start_at),
                )
                .unwrap();
            backup
                .fail(
                    op(11 + index * 2),
                    &system_snapshot(),
                    snap(1 + index),
                    SnapshotFailureCause::UploadInterrupted,
                    small,
                    at(start_at + 10),
                )
                .unwrap();
        }
        assert_eq!(
            backup.start(
                op(30),
                &primary_snapshot(),
                snap(9),
                BackupNetworkObservation::Wifi,
                small,
                at(1100),
            ),
            Err(VaultBackupError::TrackedSnapshotLimit)
        );
        // Dọn một bản mở chỗ; định danh đã dùng trong tập bị từ chối.
        let assertion = cleanup_assertion(
            &backup,
            op(31),
            snap(1),
            1,
            BackupCleanupKind::IncompleteCleanup,
            1110,
        );
        backup
            .confirm_cleanup(op(31), &system_snapshot(), assertion, small, at(1110))
            .unwrap();
        assert_eq!(
            backup.start(
                op(32),
                &primary_snapshot(),
                snap(2),
                BackupNetworkObservation::Wifi,
                small,
                at(1120),
            ),
            Err(VaultBackupError::SnapshotIdReused)
        );
        backup
            .start(
                op(32),
                &primary_snapshot(),
                snap(9),
                BackupNetworkObservation::Wifi,
                small,
                at(1120),
            )
            .unwrap();
        assert_eq!(backup.writing().unwrap().sequence(), 4);
    }

    #[test]
    fn complete_assertion_axes_window_format_and_bytes() {
        let mut backup = enabled();
        backup
            .start(
                op(5),
                &primary_snapshot(),
                snap(1),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1020),
            )
            .unwrap();
        // Lệch từng trục gắn kết.
        let wrong_device = VerifiedBackupCompletionAssertion::from_server_verification(
            account(),
            secondary(),
            snap(1),
            1,
            4096,
            1,
            op(6),
            backup.generation(),
            at(1030),
            at(1130),
        );
        assert_eq!(
            backup.complete(op(6), &system_snapshot(), wrong_device, policy(), at(1030)),
            Err(VaultBackupError::AssertionMismatch)
        );
        let wrong_sequence = VerifiedBackupCompletionAssertion::from_server_verification(
            account(),
            primary(),
            snap(1),
            2,
            4096,
            1,
            op(6),
            backup.generation(),
            at(1030),
            at(1130),
        );
        assert_eq!(
            backup.complete(
                op(6),
                &system_snapshot(),
                wrong_sequence,
                policy(),
                at(1030)
            ),
            Err(VaultBackupError::AssertionMismatch)
        );
        // expected_generation lệch: SnapshotMismatch trước cửa sổ.
        let wrong_generation = VerifiedBackupCompletionAssertion::from_server_verification(
            account(),
            primary(),
            snap(1),
            1,
            4096,
            1,
            op(6),
            backup.generation() + 1,
            at(900),
            at(950),
        );
        assert_eq!(
            backup.complete(
                op(6),
                &system_snapshot(),
                wrong_generation,
                policy(),
                at(1030)
            ),
            Err(VaultBackupError::SnapshotMismatch)
        );
        // Cửa sổ quá dài / không chứa now.
        let long_window = VerifiedBackupCompletionAssertion::from_server_verification(
            account(),
            primary(),
            snap(1),
            1,
            4096,
            1,
            op(6),
            backup.generation(),
            at(1030),
            at(1030 + 301),
        );
        assert_eq!(
            backup.complete(op(6), &system_snapshot(), long_window, policy(), at(1030)),
            Err(VaultBackupError::AssertionWindowTooLong)
        );
        let stale = VerifiedBackupCompletionAssertion::from_server_verification(
            account(),
            primary(),
            snap(1),
            1,
            4096,
            1,
            op(6),
            backup.generation(),
            at(1000),
            at(1100),
        );
        assert_eq!(
            backup.complete(op(6), &system_snapshot(), stale, policy(), at(1030)),
            Err(VaultBackupError::AssertionOutsideValidityWindow)
        );
        // Bytes/format 0.
        for (bytes, format) in [(0_u64, 1_u32), (4096, 0)] {
            let assertion = VerifiedBackupCompletionAssertion::from_server_verification(
                account(),
                primary(),
                snap(1),
                1,
                bytes,
                format,
                op(6),
                backup.generation(),
                at(1030),
                at(1130),
            );
            assert_eq!(
                backup.complete(op(6), &system_snapshot(), assertion, policy(), at(1030)),
                Err(VaultBackupError::InvalidPhase)
            );
        }
        // Hoàn tất thật ở tài khoản Inactive (đường hệ thống).
        let inactive_system = snapshot_with(
            AccountState::Inactive,
            None,
            DeviceTrustState::Untrusted,
            AccountRestriction::None,
        );
        let assertion = completion_assertion(&backup, op(6), snap(1), 1, 2, 1030);
        let outcome = backup
            .complete(op(6), &inactive_system, assertion, policy(), at(1030))
            .unwrap();
        assert_eq!(
            effects_of(outcome),
            vec![
                VaultBackupEffect::Audit(VaultBackupAuditKind::SnapshotCompleted),
                VaultBackupEffect::NotifyOwner(VaultBackupNotificationKind::BackupCompleted),
            ]
        );
        assert_eq!(backup.complete_count(), 1);
        assert_eq!(backup.last_success_at(), Some(at(1030)));
        // Format tụt so với bản mới nhất bị từ chối; bằng/cao hơn được.
        backup
            .start(
                op(7),
                &primary_snapshot(),
                snap(2),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1040),
            )
            .unwrap();
        let downgrade = completion_assertion(&backup, op(8), snap(2), 2, 1, 1050);
        assert_eq!(
            backup.complete(op(8), &system_snapshot(), downgrade, policy(), at(1050)),
            Err(VaultBackupError::FormatDowngrade)
        );
        let equal = completion_assertion(&backup, op(8), snap(2), 2, 2, 1050);
        backup
            .complete(op(8), &system_snapshot(), equal, policy(), at(1050))
            .unwrap();
        // Hoàn tất khi không bản đang ghi: sai pha (thử lại exact vẫn được).
        let retry = completion_assertion(&backup, op(8), snap(2), 2, 2, 1060);
        assert_eq!(
            backup
                .complete(op(8), &system_snapshot(), retry, policy(), at(1060))
                .unwrap(),
            VaultBackupOutcome::AlreadyApplied
        );
        let fresh = completion_assertion(&backup, op(9), snap(2), 2, 2, 1060);
        assert_eq!(
            backup.complete(op(9), &system_snapshot(), fresh, policy(), at(1060)),
            Err(VaultBackupError::InvalidPhase)
        );
    }

    #[test]
    fn retention_prune_cycles_many_rounds() {
        // AC-59 kịch bản nhiều chu kỳ: sàn 2, hoàn tất liên tiếp,
        // prune cũ nhất, xác nhận xóa theo thứ tự, watermark tiến.
        let mut backup = enabled();
        let mut time = 1020_i64;
        for round in 1..=6_u128 {
            let outcome = complete_one(&mut backup, 10 + round * 2, round, time, 1);
            time += 20;
            if round <= 2 {
                assert_eq!(backup.complete_count(), round as usize);
            } else {
                // Bản cũ nhất bị đánh dấu prune, sàn 2 bản Complete.
                assert_eq!(backup.complete_count(), 2);
                let effects = effects_of(outcome);
                assert!(effects.contains(&VaultBackupEffect::DeletePrunedSnapshot {
                    snapshot_id: snap(round - 2),
                    sequence: (round - 2) as u64,
                }));
                // Xác nhận xóa bản prune, watermark tiến.
                let assertion = cleanup_assertion(
                    &backup,
                    op(100 + round),
                    snap(round - 2),
                    (round - 2) as u64,
                    BackupCleanupKind::PrunedSnapshotDeletion,
                    time,
                );
                backup
                    .confirm_cleanup(
                        op(100 + round),
                        &system_snapshot(),
                        assertion,
                        policy(),
                        at(time),
                    )
                    .unwrap();
                time += 10;
                assert_eq!(backup.pruned_through_sequence(), (round - 2) as u64);
            }
            assert_eq!(backup.latest_complete().unwrap().sequence(), round as u64);
            assert!(backup.complete_count() >= 2 || round < 2);
        }
        assert_eq!(backup.next_sequence(), 7);
        assert_eq!(backup.snapshots().len(), 2);
    }

    #[test]
    fn prune_skips_pinned_and_latest_and_pending_counts_retention() {
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 1);
        // Ghim bản mới nhất (CTO D4 chống rollback); bản ghim thành
        // cũ nhất khi bản 2/3 hoàn tất sau đó.
        let assertion = restore_assertion(
            &backup,
            op(20),
            secondary(),
            snap(1),
            1,
            RestoreKeyKind::RecoveryKey,
            1040,
        );
        backup
            .begin_restore(
                op(20),
                &secondary_snapshot(),
                assertion,
                1,
                policy(),
                at(1040),
            )
            .unwrap();
        complete_one(&mut backup, 12, 2, 1050, 1);
        // Hoàn tất bản 3: prune bỏ qua bản ghim (1) và mới nhất (3),
        // đánh dấu bản 2.
        let outcome = complete_one(&mut backup, 22, 3, 1070, 1);
        assert!(
            effects_of(outcome).contains(&VaultBackupEffect::DeletePrunedSnapshot {
                snapshot_id: snap(2),
                sequence: 2,
            })
        );
        assert_eq!(backup.complete_count(), 2);
        // PrunePending không khôi phục được, vẫn tính retention.
        assert!(matches!(
            backup.snapshots()[1].state(),
            VaultSnapshotState::PrunePending { .. }
        ));
        // Bản 3 complete sau pin làm bản ghim 1 bị vượt: complete
        // khôi phục bị chặn rollback, gỡ pin bằng abort rồi hoàn
        // tất bản 4: bản 1 (cũ nhất chưa đánh dấu) bị prune.
        assert_eq!(
            backup.complete_restore(
                op(30),
                &secondary_snapshot(),
                restore_completion(&backup, op(30), secondary(), snap(1), 1090),
                policy(),
                at(1090),
            ),
            Err(VaultBackupError::RestoreSnapshotSuperseded)
        );
        assert!(backup.restore_pin().is_some());
        backup
            .abort_restore(op(30), &secondary_snapshot(), snap(1), policy(), at(1090))
            .unwrap();
        let outcome = complete_one(&mut backup, 32, 4, 1100, 1);
        assert!(
            effects_of(outcome).contains(&VaultBackupEffect::DeletePrunedSnapshot {
                snapshot_id: snap(1),
                sequence: 1,
            })
        );
    }

    #[test]
    fn fail_abort_and_cleanup_kind_separation() {
        let mut backup = enabled();
        backup
            .start(
                op(5),
                &primary_snapshot(),
                snap(1),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1020),
            )
            .unwrap();
        // Nguyên nhân không thuộc đường fail bị từ chối.
        for cause in [
            SnapshotFailureCause::Unknown,
            SnapshotFailureCause::CancelledByDisable,
            SnapshotFailureCause::AbortedByOwner,
        ] {
            assert_eq!(
                backup.fail(
                    op(6),
                    &system_snapshot(),
                    snap(1),
                    cause,
                    policy(),
                    at(1030)
                ),
                Err(VaultBackupError::InvalidPhase)
            );
        }
        let outcome = backup
            .fail(
                op(6),
                &system_snapshot(),
                snap(1),
                SnapshotFailureCause::ProviderUnavailable,
                policy(),
                at(1030),
            )
            .unwrap();
        assert_eq!(
            effects_of(outcome),
            vec![
                VaultBackupEffect::Audit(VaultBackupAuditKind::SnapshotFailed),
                VaultBackupEffect::CleanupIncompleteSnapshot {
                    snapshot_id: snap(1),
                    sequence: 1,
                },
                VaultBackupEffect::NotifyOwner(VaultBackupNotificationKind::BackupFailed),
            ]
        );
        // Dọn sai loại bị từ chối; đúng loại rời tập theo dõi.
        let wrong_kind = cleanup_assertion(
            &backup,
            op(7),
            snap(1),
            1,
            BackupCleanupKind::PrunedSnapshotDeletion,
            1040,
        );
        assert_eq!(
            backup.confirm_cleanup(op(7), &system_snapshot(), wrong_kind, policy(), at(1040)),
            Err(VaultBackupError::InvalidPhase)
        );
        let right = cleanup_assertion(
            &backup,
            op(7),
            snap(1),
            1,
            BackupCleanupKind::IncompleteCleanup,
            1040,
        );
        backup
            .confirm_cleanup(op(7), &system_snapshot(), right, policy(), at(1040))
            .unwrap();
        assert!(backup.snapshots().is_empty());
        assert_eq!(backup.pruned_through_sequence(), 0);
        // Abort: chỉ máy chính.
        backup
            .start(
                op(8),
                &primary_snapshot(),
                snap(2),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1050),
            )
            .unwrap();
        assert_eq!(
            backup.abort(op(9), &secondary_snapshot(), snap(2), policy(), at(1060)),
            Err(VaultBackupError::DeviceNotPrimary)
        );
        backup
            .abort(op(9), &primary_snapshot(), snap(2), policy(), at(1060))
            .unwrap();
        assert_eq!(
            backup.snapshots()[0].state(),
            VaultSnapshotState::Failed {
                failed_at: at(1060),
                cause: SnapshotFailureCause::AbortedByOwner,
            }
        );
        // Fail bản đã Failed: sai pha.
        assert_eq!(
            backup.fail(
                op(10),
                &system_snapshot(),
                snap(2),
                SnapshotFailureCause::UploadInterrupted,
                policy(),
                at(1070),
            ),
            Err(VaultBackupError::InvalidPhase)
        );
    }

    #[test]
    fn pruned_cleanup_order_and_watermark() {
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 1);
        complete_one(&mut backup, 12, 2, 1040, 1);
        complete_one(&mut backup, 14, 3, 1060, 1);
        complete_one(&mut backup, 16, 4, 1080, 1);
        // Hai bản PrunePending: 1, 2. Xác nhận bản 2 trước bị từ chối.
        let out_of_order = cleanup_assertion(
            &backup,
            op(30),
            snap(2),
            2,
            BackupCleanupKind::PrunedSnapshotDeletion,
            1100,
        );
        assert_eq!(
            backup.confirm_cleanup(op(30), &system_snapshot(), out_of_order, policy(), at(1100)),
            Err(VaultBackupError::InvalidPhase)
        );
        for (operation, raw, sequence, time) in
            [(31_u128, 1_u128, 1_u64, 1110_i64), (32, 2, 2, 1120)]
        {
            let assertion = cleanup_assertion(
                &backup,
                op(operation),
                snap(raw),
                sequence,
                BackupCleanupKind::PrunedSnapshotDeletion,
                time,
            );
            backup
                .confirm_cleanup(
                    op(operation),
                    &system_snapshot(),
                    assertion,
                    policy(),
                    at(time),
                )
                .unwrap();
            assert_eq!(backup.pruned_through_sequence(), sequence);
        }
        // Bản Complete không dọn qua đường nào.
        let complete_cleanup = cleanup_assertion(
            &backup,
            op(33),
            snap(4),
            4,
            BackupCleanupKind::IncompleteCleanup,
            1130,
        );
        assert_eq!(
            backup.confirm_cleanup(
                op(33),
                &system_snapshot(),
                complete_cleanup,
                policy(),
                at(1130)
            ),
            Err(VaultBackupError::InvalidPhase)
        );
    }

    #[test]
    fn restore_full_cycle_both_key_kinds_and_disabled() {
        for key_kind in [RestoreKeyKind::VaultPassword, RestoreKeyKind::RecoveryKey] {
            let mut backup = enabled();
            complete_one(&mut backup, 10, 1, 1020, 1);
            let assertion =
                restore_assertion(&backup, op(20), secondary(), snap(1), 1, key_kind, 1040);
            let outcome = backup
                .begin_restore(
                    op(20),
                    &secondary_snapshot(),
                    assertion,
                    1,
                    policy(),
                    at(1040),
                )
                .unwrap();
            assert_eq!(
                effects_of(outcome),
                vec![VaultBackupEffect::Audit(
                    VaultBackupAuditKind::RestoreStarted
                )]
            );
            let pin = backup.restore_pin().unwrap();
            assert_eq!(pin.snapshot_id(), snap(1));
            assert_eq!(pin.device_id(), secondary());
            assert_eq!(pin.operation_id(), op(20));
            assert_eq!(pin.started_at(), at(1040));
            // Pin thứ hai bị chặn.
            let second = restore_assertion(&backup, op(21), primary(), snap(1), 1, key_kind, 1050);
            assert_eq!(
                backup.begin_restore(op(21), &primary_snapshot(), second, 1, policy(), at(1050)),
                Err(VaultBackupError::RestorePinActive)
            );
            // Hoàn tất sai thiết bị bị từ chối; đúng thiết bị gỡ pin.
            assert_eq!(
                backup.complete_restore(
                    op(22),
                    &primary_snapshot(),
                    restore_completion(&backup, op(22), primary(), snap(1), 1060),
                    policy(),
                    at(1060)
                ),
                Err(VaultBackupError::AssertionMismatch)
            );
            let outcome = backup
                .complete_restore(
                    op(22),
                    &secondary_snapshot(),
                    restore_completion(&backup, op(22), secondary(), snap(1), 1060),
                    policy(),
                    at(1060),
                )
                .unwrap();
            assert_eq!(
                effects_of(outcome),
                vec![
                    VaultBackupEffect::Audit(VaultBackupAuditKind::RestoreCompleted),
                    VaultBackupEffect::VaultRestoreVerified {
                        snapshot_id: snap(1),
                        sequence: 1,
                        device_id: secondary(),
                        key_kind,
                        begin_operation_id: op(20),
                        complete_operation_id: op(22),
                        manifest_digest: [7; 32],
                    },
                ]
            );
            assert!(backup.restore_pin().is_none());
        }
        // Khôi phục khi Disabled được phép; hủy khôi phục gỡ pin.
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 1);
        backup
            .disable(
                op(20),
                &primary_snapshot(),
                disable_grant(op(20), 1040),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1040),
            )
            .unwrap();
        let assertion = restore_assertion(
            &backup,
            op(21),
            primary(),
            snap(1),
            1,
            RestoreKeyKind::VaultPassword,
            1050,
        );
        backup
            .begin_restore(
                op(21),
                &primary_snapshot(),
                assertion,
                1,
                policy(),
                at(1050),
            )
            .unwrap();
        let outcome = backup
            .abort_restore(op(22), &primary_snapshot(), snap(1), policy(), at(1060))
            .unwrap();
        assert_eq!(
            effects_of(outcome),
            vec![VaultBackupEffect::Audit(
                VaultBackupAuditKind::RestoreAborted
            )]
        );
        assert!(backup.restore_pin().is_none());
    }

    #[test]
    fn restore_rejects_incomplete_format_restriction_and_untrusted() {
        let mut backup = enabled();
        // Bản đang ghi / thất bại không khôi phục được.
        backup
            .start(
                op(5),
                &primary_snapshot(),
                snap(1),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1020),
            )
            .unwrap();
        let writing = restore_assertion(
            &backup,
            op(6),
            primary(),
            snap(1),
            1,
            RestoreKeyKind::VaultPassword,
            1030,
        );
        assert_eq!(
            backup.begin_restore(op(6), &primary_snapshot(), writing, 1, policy(), at(1030)),
            Err(VaultBackupError::InvalidPhase)
        );
        backup
            .fail(
                op(7),
                &system_snapshot(),
                snap(1),
                SnapshotFailureCause::UploadInterrupted,
                policy(),
                at(1040),
            )
            .unwrap();
        let failed = restore_assertion(
            &backup,
            op(8),
            primary(),
            snap(1),
            1,
            RestoreKeyKind::VaultPassword,
            1050,
        );
        assert_eq!(
            backup.begin_restore(op(8), &primary_snapshot(), failed, 1, policy(), at(1050)),
            Err(VaultBackupError::InvalidPhase)
        );
        complete_one(&mut backup, 10, 2, 1060, 3);
        // Format vượt trần ứng dụng / trần 0.
        for app_max in [0_u32, 2] {
            let assertion = restore_assertion(
                &backup,
                op(20),
                primary(),
                snap(2),
                2,
                RestoreKeyKind::VaultPassword,
                1080,
            );
            assert_eq!(
                backup.begin_restore(
                    op(20),
                    &primary_snapshot(),
                    assertion,
                    app_max,
                    policy(),
                    at(1080)
                ),
                Err(VaultBackupError::FormatUnsupported)
            );
        }
        // Chờ đổi email mất email cũ chặn khôi phục.
        let pending = snapshot_with(
            AccountState::Active,
            Some(primary()),
            DeviceTrustState::TrustedPrimary,
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Unknown,
            },
        );
        let assertion = restore_assertion(
            &backup,
            op(20),
            primary(),
            snap(2),
            2,
            RestoreKeyKind::VaultPassword,
            1080,
        );
        assert_eq!(
            backup.begin_restore(op(20), &pending, assertion, 3, policy(), at(1080)),
            Err(VaultBackupError::AccountRestricted)
        );
        // Thiết bị không tin cậy / thu hồi / không rõ / thiếu thiết bị.
        for (snapshot, expected) in [
            (
                snapshot_with(
                    AccountState::Active,
                    None,
                    DeviceTrustState::Untrusted,
                    AccountRestriction::None,
                ),
                VaultBackupError::DeviceNotTrusted,
            ),
            (
                snapshot_with(
                    AccountState::Active,
                    Some(secondary()),
                    DeviceTrustState::Revoked,
                    AccountRestriction::None,
                ),
                VaultBackupError::DeviceUnavailable,
            ),
            (
                snapshot_with(
                    AccountState::Active,
                    Some(secondary()),
                    DeviceTrustState::Unknown,
                    AccountRestriction::None,
                ),
                VaultBackupError::DeviceUnknown,
            ),
            (
                snapshot_with(
                    AccountState::Inactive,
                    Some(primary()),
                    DeviceTrustState::TrustedPrimary,
                    AccountRestriction::None,
                ),
                VaultBackupError::AccountNotActive,
            ),
        ] {
            let assertion = restore_assertion(
                &backup,
                op(20),
                primary(),
                snap(2),
                2,
                RestoreKeyKind::VaultPassword,
                1080,
            );
            assert_eq!(
                backup.begin_restore(op(20), &snapshot, assertion, 3, policy(), at(1080)),
                Err(expected)
            );
        }
        // Khẳng định lệch thiết bị đích / sequence.
        let wrong_device = restore_assertion(
            &backup,
            op(20),
            secondary(),
            snap(2),
            2,
            RestoreKeyKind::VaultPassword,
            1080,
        );
        assert_eq!(
            backup.begin_restore(
                op(20),
                &primary_snapshot(),
                wrong_device,
                3,
                policy(),
                at(1080)
            ),
            Err(VaultBackupError::AssertionMismatch)
        );
        let wrong_sequence = restore_assertion(
            &backup,
            op(20),
            primary(),
            snap(2),
            9,
            RestoreKeyKind::VaultPassword,
            1080,
        );
        assert_eq!(
            backup.begin_restore(
                op(20),
                &primary_snapshot(),
                wrong_sequence,
                3,
                policy(),
                at(1080)
            ),
            Err(VaultBackupError::AssertionMismatch)
        );
    }

    #[test]
    fn restore_pin_ttl_observe_time() {
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 1);
        let assertion = restore_assertion(
            &backup,
            op(20),
            primary(),
            snap(1),
            1,
            RestoreKeyKind::VaultPassword,
            1040,
        );
        backup
            .begin_restore(
                op(20),
                &primary_snapshot(),
                assertion,
                1,
                policy(),
                at(1040),
            )
            .unwrap();
        // Chưa hết TTL (100): observe NoChange không ghi, pin còn,
        // generation/mốc sự kiện cuối/thao tác cuối nguyên vẹn.
        let generation = backup.generation();
        let last_event_at = backup.last_event_at();
        let outcome = backup
            .observe_time(op(21), &system_snapshot(), policy(), at(1139))
            .unwrap();
        assert_eq!(outcome, VaultBackupOutcome::NoChange);
        assert!(backup.restore_pin().is_some());
        assert_eq!(backup.generation(), generation);
        assert_eq!(backup.last_event_at(), last_event_at);
        assert_eq!(backup.last_operation().id, op(20));
        // Trình lại đúng UUID quan sát NoChange vẫn NoChange không
        // ghi; UUID đó trùng thao tác cuối khác loại là xung đột.
        assert_eq!(
            backup
                .observe_time(op(21), &system_snapshot(), policy(), at(1139))
                .unwrap(),
            VaultBackupOutcome::NoChange
        );
        assert_eq!(backup.generation(), generation);
        assert_eq!(
            backup.observe_time(op(20), &system_snapshot(), policy(), at(1139)),
            Err(VaultBackupError::OperationConflict)
        );
        // Hoàn tất sau TTL bị từ chối fail-closed.
        assert_eq!(
            backup.complete_restore(
                op(22),
                &primary_snapshot(),
                restore_completion(&backup, op(22), primary(), snap(1), 1140),
                policy(),
                at(1140)
            ),
            Err(VaultBackupError::InvalidPhase)
        );
        // Đúng mốc hết hạn: trình lại đúng UUID quan sát NoChange
        // trước đó ghi hết hạn đúng một lần, gỡ pin + audit.
        let outcome = backup
            .observe_time(op(21), &system_snapshot(), policy(), at(1140))
            .unwrap();
        assert_eq!(
            effects_of(outcome),
            vec![VaultBackupEffect::Audit(
                VaultBackupAuditKind::RestorePinExpired
            )]
        );
        assert!(backup.restore_pin().is_none());
        // Thử lại exact observe hết hạn: AlreadyApplied.
        assert_eq!(
            backup
                .observe_time(op(21), &system_snapshot(), policy(), at(1150))
                .unwrap(),
            VaultBackupOutcome::AlreadyApplied
        );
        // Observe không pin: NoChange không ghi; trình lại đúng
        // UUID vẫn NoChange, generation/mốc/thao tác cuối nguyên.
        let generation = backup.generation();
        let last_event_at = backup.last_event_at();
        assert_eq!(
            backup
                .observe_time(op(24), &system_snapshot(), policy(), at(1160))
                .unwrap(),
            VaultBackupOutcome::NoChange
        );
        assert_eq!(
            backup
                .observe_time(op(24), &system_snapshot(), policy(), at(1170))
                .unwrap(),
            VaultBackupOutcome::NoChange
        );
        assert_eq!(backup.generation(), generation);
        assert_eq!(backup.last_event_at(), last_event_at);
        assert_eq!(backup.last_operation().id, op(21));
    }

    #[test]
    fn backup_due_rules() {
        let mut backup = enabled();
        // Chưa thành công: mốc bật 1010 + khoảng.
        assert!(!backup.backup_due(at(1069), 60));
        assert!(backup.backup_due(at(1070), 60));
        assert!(!backup.backup_due(at(99999), 0));
        assert!(!backup.backup_due(at(99999), -1));
        complete_one(&mut backup, 10, 1, 1020, 1);
        // Thành công 1030 + 60.
        assert!(!backup.backup_due(at(1089), 60));
        assert!(backup.backup_due(at(1090), 60));
        // Đang ghi: chưa due.
        backup
            .start(
                op(20),
                &primary_snapshot(),
                snap(2),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1100),
            )
            .unwrap();
        assert!(!backup.backup_due(at(99999), 60));
        // Manual / Disabled: không due.
        let mut manual = enabled();
        let mut manual_settings = settings();
        manual_settings.mode = BackupMode::Manual;
        manual
            .configure(
                op(3),
                &primary_snapshot(),
                manual_settings,
                policy(),
                at(1020),
            )
            .unwrap();
        assert!(!manual.backup_due(at(99999), 60));
        let mut disabled = enabled();
        disabled
            .disable(
                op(5),
                &primary_snapshot(),
                disable_grant(op(5), 1020),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            )
            .unwrap();
        assert!(!disabled.backup_due(at(99999), 60));
    }

    #[test]
    fn check_order_policy_clock_snapshot_authority() {
        let mut backup = enabled();
        let bad_policy = VaultBackupPolicy {
            min_retained_complete: 1,
            ..policy()
        };
        // Chính sách thắng đồng hồ lùi.
        assert_eq!(
            backup.configure(op(9), &primary_snapshot(), settings(), bad_policy, at(500)),
            Err(VaultBackupError::InvalidPolicy)
        );
        // Đồng hồ lùi thắng ảnh chụp lệch tài khoản.
        let wrong_account = VaultBackupSnapshot::new(
            other_account(),
            AccountState::Active,
            Some(primary()),
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedPrimary,
            AccountRestriction::None,
        );
        assert_eq!(
            backup.configure(op(9), &wrong_account, settings(), policy(), at(500)),
            Err(VaultBackupError::ClockRollback)
        );
        assert_eq!(
            backup.configure(op(9), &wrong_account, settings(), policy(), at(1020)),
            Err(VaultBackupError::SnapshotMismatch)
        );
        // Thẩm quyền thắng xung đột thử lại: op(2) là configure đã
        // ghi, trình bằng thiết bị phụ + cấu hình khác vẫn lỗi thiết bị.
        let mut changed = settings();
        changed.mode = BackupMode::Manual;
        assert_eq!(
            backup.configure(op(2), &secondary_snapshot(), changed, policy(), at(1020)),
            Err(VaultBackupError::DeviceNotPrimary)
        );
    }

    #[test]
    fn idempotency_every_mutation_retry_and_conflict() {
        // configure/start/complete/fail/confirm/begin/complete_restore
        // /abort_restore/observe/disable đã phủ riêng; ở đây phủ các
        // đường còn lại trong một chuỗi.
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 1);
        // begin_restore retry exact + conflict khác loại khóa.
        let assertion = restore_assertion(
            &backup,
            op(20),
            primary(),
            snap(1),
            1,
            RestoreKeyKind::VaultPassword,
            1040,
        );
        backup
            .begin_restore(
                op(20),
                &primary_snapshot(),
                assertion,
                1,
                policy(),
                at(1040),
            )
            .unwrap();
        let retry = restore_assertion(
            &backup,
            op(20),
            primary(),
            snap(1),
            1,
            RestoreKeyKind::VaultPassword,
            1050,
        );
        assert_eq!(
            backup
                .begin_restore(op(20), &primary_snapshot(), retry, 1, policy(), at(1050))
                .unwrap(),
            VaultBackupOutcome::AlreadyApplied
        );
        let conflict = restore_assertion(
            &backup,
            op(20),
            primary(),
            snap(1),
            1,
            RestoreKeyKind::RecoveryKey,
            1050,
        );
        assert_eq!(
            backup.begin_restore(op(20), &primary_snapshot(), conflict, 1, policy(), at(1050)),
            Err(VaultBackupError::OperationConflict)
        );
        // abort_restore retry + complete_restore cùng id là xung đột.
        backup
            .abort_restore(op(21), &primary_snapshot(), snap(1), policy(), at(1060))
            .unwrap();
        assert_eq!(
            backup
                .abort_restore(op(21), &primary_snapshot(), snap(1), policy(), at(1070))
                .unwrap(),
            VaultBackupOutcome::AlreadyApplied
        );
        assert_eq!(
            backup.complete_restore(
                op(21),
                &primary_snapshot(),
                restore_completion(&backup, op(21), primary(), snap(1), 1070),
                policy(),
                at(1070)
            ),
            Err(VaultBackupError::OperationConflict)
        );
        // fail + confirm retry/conflict.
        backup
            .start(
                op(30),
                &primary_snapshot(),
                snap(2),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1080),
            )
            .unwrap();
        backup
            .fail(
                op(31),
                &system_snapshot(),
                snap(2),
                SnapshotFailureCause::UploadInterrupted,
                policy(),
                at(1090),
            )
            .unwrap();
        assert_eq!(
            backup
                .fail(
                    op(31),
                    &system_snapshot(),
                    snap(2),
                    SnapshotFailureCause::UploadInterrupted,
                    policy(),
                    at(1100),
                )
                .unwrap(),
            VaultBackupOutcome::AlreadyApplied
        );
        assert_eq!(
            backup.fail(
                op(31),
                &system_snapshot(),
                snap(2),
                SnapshotFailureCause::ProviderUnavailable,
                policy(),
                at(1100),
            ),
            Err(VaultBackupError::OperationConflict)
        );
        let assertion = cleanup_assertion(
            &backup,
            op(32),
            snap(2),
            2,
            BackupCleanupKind::IncompleteCleanup,
            1110,
        );
        backup
            .confirm_cleanup(op(32), &system_snapshot(), assertion, policy(), at(1110))
            .unwrap();
        let retry = cleanup_assertion(
            &backup,
            op(32),
            snap(2),
            2,
            BackupCleanupKind::IncompleteCleanup,
            1120,
        );
        assert_eq!(
            backup
                .confirm_cleanup(op(32), &system_snapshot(), retry, policy(), at(1120))
                .unwrap(),
            VaultBackupOutcome::AlreadyApplied
        );
        let conflict = cleanup_assertion(
            &backup,
            op(32),
            snap(2),
            2,
            BackupCleanupKind::PrunedSnapshotDeletion,
            1120,
        );
        assert_eq!(
            backup.confirm_cleanup(op(32), &system_snapshot(), conflict, policy(), at(1120)),
            Err(VaultBackupError::OperationConflict)
        );
        // abort retry.
        backup
            .start(
                op(40),
                &primary_snapshot(),
                snap(3),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1130),
            )
            .unwrap();
        backup
            .abort(op(41), &primary_snapshot(), snap(3), policy(), at(1140))
            .unwrap();
        assert_eq!(
            backup
                .abort(op(41), &primary_snapshot(), snap(3), policy(), at(1150))
                .unwrap(),
            VaultBackupOutcome::AlreadyApplied
        );
    }

    #[test]
    fn debug_redacted_and_public_code_unique() {
        let backup = enabled();
        let debug = format!("{backup:?}");
        assert!(debug.starts_with("AccountVaultBackup(generation="));
        assert!(!debug.contains(&account().to_string()));
        for text in [
            format!("{:?}", policy()),
            format!("{:?}", settings()),
            format!("{:?}", backup.state()),
            format!("{:?}", backup.to_record()),
            format!("{:?}", backup.last_operation()),
            format!("{:?}", VaultBackupError::InvalidPhase),
        ] {
            assert!(!text.contains(&account().to_string()));
            assert!(!text.contains(&destination().to_string()));
        }
        for error in [
            VaultBackupError::InvalidPolicy,
            VaultBackupError::ClockRollback,
            VaultBackupError::SnapshotMismatch,
            VaultBackupError::OperationConflict,
            VaultBackupError::GrantMismatch,
            VaultBackupError::AssertionMismatch,
            VaultBackupError::DestinationImmutable,
            VaultBackupError::InvalidPhase,
            VaultBackupError::RestorePinActive,
            VaultBackupError::RestorePrimaryStillActive,
            VaultBackupError::RestoreSnapshotSuperseded,
            VaultBackupError::RestoreSnapshotUnusable,
            VaultBackupError::RestoreDataMissing,
            VaultBackupError::RestoreIntegrityMismatch,
            VaultBackupError::RestoreKeyUnavailable,
            VaultBackupError::Overflow,
            VaultBackupError::InvalidRecord,
        ] {
            assert_eq!(error.public_code(), "vault.backup_not_available");
            assert_eq!(error.to_string(), "vault backup not available");
        }
    }

    fn expected_of(record: &AccountVaultBackupRecord) -> ExpectedVaultBackupBinding {
        ExpectedVaultBackupBinding {
            account_id: record.account_id,
            destination: record.settings.map(|settings| settings.destination),
            destination_kind: record.settings.map(|settings| settings.destination_kind),
            generation: record.generation,
            next_sequence: record.next_sequence,
            pruned_through_sequence: record.pruned_through_sequence,
        }
    }

    fn rehydrate_ok(backup: &AccountVaultBackup, policy: VaultBackupPolicy) -> AccountVaultBackup {
        let record = backup.to_record();
        let expected = expected_of(&record);
        AccountVaultBackup::rehydrate(record, &expected, policy, at(5000)).unwrap()
    }

    fn rich_backup() -> AccountVaultBackup {
        // Enabled, 2 Complete + 1 PrunePending + pin trên bản mới nhất.
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 1);
        complete_one(&mut backup, 12, 2, 1040, 1);
        complete_one(&mut backup, 14, 3, 1060, 1);
        let assertion = restore_assertion(
            &backup,
            op(20),
            primary(),
            snap(3),
            3,
            RestoreKeyKind::VaultPassword,
            1080,
        );
        backup
            .begin_restore(
                op(20),
                &primary_snapshot(),
                assertion,
                1,
                policy(),
                at(1080),
            )
            .unwrap();
        backup
    }

    #[test]
    fn rehydrate_genuine_records_round_trip() {
        for backup in [created(), enabled(), rich_backup()] {
            let record = backup.to_record();
            let expected = expected_of(&record);
            let restored =
                AccountVaultBackup::rehydrate(record, &expected, policy(), at(2000)).unwrap();
            assert_eq!(restored.generation(), backup.generation());
            assert_eq!(restored.state(), backup.state());
            assert_eq!(restored.settings(), backup.settings());
            assert_eq!(restored.next_sequence(), backup.next_sequence());
            assert_eq!(
                restored.pruned_through_sequence(),
                backup.pruned_through_sequence()
            );
            assert_eq!(restored.snapshots().len(), backup.snapshots().len());
            assert_eq!(restored.complete_count(), backup.complete_count());
        }
        // Disabled + Failed chờ dọn cũng dựng lại được.
        let mut backup = enabled();
        backup
            .start(
                op(5),
                &primary_snapshot(),
                snap(1),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1020),
            )
            .unwrap();
        backup
            .disable(
                op(6),
                &primary_snapshot(),
                disable_grant(op(6), 1030),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1030),
            )
            .unwrap();
        let record = backup.to_record();
        let expected = expected_of(&record);
        AccountVaultBackup::rehydrate(record, &expected, policy(), at(2000)).unwrap();
    }

    #[test]
    fn rehydrate_binding_mismatch_each_axis() {
        let backup = rich_backup();
        let base = backup.to_record();
        let base_expected = expected_of(&base);
        for expected in [
            ExpectedVaultBackupBinding {
                account_id: other_account(),
                ..expected_of(&base)
            },
            ExpectedVaultBackupBinding {
                destination: Some(other_destination()),
                ..expected_of(&base)
            },
            ExpectedVaultBackupBinding {
                destination: None,
                ..expected_of(&base)
            },
            ExpectedVaultBackupBinding {
                destination_kind: Some(BackupDestinationKind::OneDrive),
                ..expected_of(&base)
            },
            ExpectedVaultBackupBinding {
                generation: base_expected.generation + 1,
                ..expected_of(&base)
            },
            ExpectedVaultBackupBinding {
                next_sequence: base_expected.next_sequence + 1,
                ..expected_of(&base)
            },
            ExpectedVaultBackupBinding {
                pruned_through_sequence: 1,
                ..expected_of(&base)
            },
        ] {
            let record = backup.to_record();
            assert_eq!(
                AccountVaultBackup::rehydrate(record, &expected, policy(), at(2000)).map(|_| ()),
                Err(VaultBackupError::SnapshotMismatch)
            );
        }
        // Chính sách không hợp lệ thắng hàng rào.
        let record = backup.to_record();
        assert_eq!(
            AccountVaultBackup::rehydrate(
                record,
                &base_expected,
                VaultBackupPolicy {
                    min_retained_complete: 1,
                    ..policy()
                },
                at(2000),
            )
            .map(|_| ()),
            Err(VaultBackupError::InvalidPolicy)
        );
    }

    #[test]
    fn rehydrate_corrupt_record_fields() {
        let backup = rich_backup();
        // Mỗi closure sửa một trường của bản ghi thật; hàng rào suy
        // lại từ bản ghi đã sửa để lỗi là InvalidRecord, không phải
        // lệch hàng rào.
        let corruptions: Vec<fn(&mut AccountVaultBackupRecord)> = vec![
            |record| record.generation = 0,
            |record| record.created_at = at(99999),
            |record| record.last_event_at = at(500),
            |record| record.next_sequence = 0,
            |record| record.pruned_through_sequence = record.next_sequence,
            |record| record.state_since = None,
            |record| record.state_since = Some(at(500)),
            |record| record.settings = None,
            |record| {
                if let Some(settings) = &mut record.settings {
                    settings.destination_kind = BackupDestinationKind::Unknown;
                }
            },
            |record| record.last_operation = None,
            |record| {
                if let Some(last) = &mut record.last_operation {
                    last.recorded_at = at(500);
                }
            },
            |record| {
                if let Some(last) = &mut record.last_operation {
                    last.fingerprint.resulting_generation += 1;
                }
            },
            |record| {
                if let Some(last) = &mut record.last_operation {
                    last.fingerprint.base_generation = last.fingerprint.resulting_generation;
                }
            },
            |record| {
                if let Some(last) = &mut record.last_operation {
                    last.fingerprint.resulting_next_sequence += 1;
                }
            },
            |record| {
                if let Some(last) = &mut record.last_operation {
                    last.fingerprint.resulting_state = VaultBackupState::NotConfigured;
                }
            },
            |record| record.snapshots.swap(0, 1),
            |record| record.snapshots[1].sequence = record.snapshots[0].sequence,
            |record| record.snapshots[0].sequence = record.next_sequence,
            |record| record.snapshots[0].id = record.snapshots[1].id,
            |record| record.snapshots[0].started_at = at(500),
            |record| record.snapshots[1].ciphertext_bytes = Some(0),
            |record| record.snapshots[1].format_version = Some(0),
            |record| record.snapshots[1].completed_at = Some(at(500)),
            |record| record.snapshots[1].marked_at = Some(at(1090)),
            |record| record.snapshots[0].marked_at = None,
            |record| record.snapshots[0].device_id = Some(primary()),
            |record| {
                if let Some(pin) = &mut record.restore_pin {
                    pin.snapshot_id = snap(99);
                }
            },
            |record| {
                if let Some(pin) = &mut record.restore_pin {
                    pin.sequence = 99;
                }
            },
            |record| {
                if let Some(pin) = &mut record.restore_pin {
                    pin.started_at = at(500);
                }
            },
        ];
        for corrupt in corruptions {
            let mut record = backup.to_record();
            corrupt(&mut record);
            let expected = expected_of(&record);
            assert_eq!(
                AccountVaultBackup::rehydrate(record, &expected, policy(), at(2000)).map(|_| ()),
                Err(VaultBackupError::InvalidRecord)
            );
        }
        // last_event sau now.
        let record = backup.to_record();
        let expected = expected_of(&record);
        assert_eq!(
            AccountVaultBackup::rehydrate(record, &expected, policy(), at(1070)).map(|_| ()),
            Err(VaultBackupError::InvalidRecord)
        );
    }

    #[test]
    fn rehydrate_corrupt_phase_inconsistencies() {
        // Writing không cao nhất / hai Writing / Writing khi Disabled.
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 1);
        backup
            .start(
                op(20),
                &primary_snapshot(),
                snap(2),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1040),
            )
            .unwrap();
        let mut record = backup.to_record();
        record.snapshots[0].state_kind = VaultSnapshotStateKind::Writing;
        record.snapshots[0].device_id = Some(primary());
        record.snapshots[0].completed_at = None;
        record.snapshots[0].ciphertext_bytes = None;
        record.snapshots[0].format_version = None;
        let expected = expected_of(&record);
        assert_eq!(
            AccountVaultBackup::rehydrate(record, &expected, policy(), at(2000)).map(|_| ()),
            Err(VaultBackupError::InvalidRecord)
        );
        // Pin trỏ bản PrunePending.
        let backup = rich_backup();
        let mut record = backup.to_record();
        if let Some(pin) = &mut record.restore_pin {
            pin.snapshot_id = snap(1);
            pin.sequence = 1;
        }
        let expected = expected_of(&record);
        assert_eq!(
            AccountVaultBackup::rehydrate(record, &expected, policy(), at(2000)).map(|_| ()),
            Err(VaultBackupError::InvalidRecord)
        );
        // Complete cũ hơn PrunePending mà không có chu kỳ ghim nào
        // trong sàn generation giải thích (hoán đổi trạng thái bản
        // 1 thành Complete, bản 2 thành PrunePending; pin đang ở
        // bản 3, generation không đủ cho chu kỳ ghim bản 1 đã gỡ).
        let mut record = backup.to_record();
        record.snapshots[0].state_kind = VaultSnapshotStateKind::Complete;
        record.snapshots[0].marked_at = None;
        record.snapshots[1].state_kind = VaultSnapshotStateKind::PrunePending;
        record.snapshots[1].marked_at = Some(at(1070));
        let expected = expected_of(&record);
        assert_eq!(
            AccountVaultBackup::rehydrate(record, &expected, policy(), at(2000)).map(|_| ()),
            Err(VaultBackupError::InvalidRecord)
        );
        // 3 Complete không prune dưới sàn hiện hành 2 là lịch sử
        // hợp lệ của sàn cũ cao hơn đã hạ (§14.2): rehydrate không
        // phán lịch sử bằng chính sách hiện hành.
        let mut record = backup.to_record();
        record.snapshots[0].state_kind = VaultSnapshotStateKind::Complete;
        record.snapshots[0].marked_at = None;
        let expected = expected_of(&record);
        AccountVaultBackup::rehydrate(record, &expected, policy(), at(2000)).unwrap();
        // Entry dưới watermark còn tồn tại.
        let mut record = backup.to_record();
        record.pruned_through_sequence = 1;
        if let Some(last) = &mut record.last_operation {
            last.fingerprint.resulting_pruned_through_sequence = 1;
        }
        let expected = expected_of(&record);
        assert_eq!(
            AccountVaultBackup::rehydrate(record, &expected, policy(), at(2000)).map(|_| ()),
            Err(VaultBackupError::InvalidRecord)
        );
        // Sàn generation: fingerprint Configure NoChange ở generation 2.
        let mut backup = enabled();
        backup
            .configure(op(3), &primary_snapshot(), settings(), policy(), at(1020))
            .unwrap();
        let mut record = backup.to_record();
        record.generation = 2;
        if let Some(last) = &mut record.last_operation {
            last.fingerprint.base_generation = 1;
            last.fingerprint.resulting_generation = 2;
        }
        let expected = expected_of(&record);
        assert_eq!(
            AccountVaultBackup::rehydrate(record, &expected, policy(), at(2000)).map(|_| ()),
            Err(VaultBackupError::InvalidRecord)
        );
        // NotConfigured mang cấu hình.
        let backup = created();
        let mut record = backup.to_record();
        record.settings = Some(settings());
        let expected = expected_of(&record);
        assert_eq!(
            AccountVaultBackup::rehydrate(record, &expected, policy(), at(2000)).map(|_| ()),
            Err(VaultBackupError::InvalidRecord)
        );
    }

    #[test]
    fn watermark_pin_skip_and_failed_interleave_round_trip() {
        // Pin giữ bản 1, hoàn tất bản 3 đánh dấu prune bản 2,
        // prune-confirm bản 2: watermark tiền tố không nhảy qua
        // bản ghim còn lại, bản ghi dựng lại được (không brick).
        fn pin_skip_pending() -> AccountVaultBackup {
            let mut backup = enabled();
            complete_one(&mut backup, 10, 1, 1020, 1);
            // Ghim bản mới nhất rồi hoàn tất 2/3: bản ghim thành
            // bản cũ bị prune bỏ qua (CTO D4).
            let assertion = restore_assertion(
                &backup,
                op(20),
                secondary(),
                snap(1),
                1,
                RestoreKeyKind::RecoveryKey,
                1040,
            );
            backup
                .begin_restore(
                    op(20),
                    &secondary_snapshot(),
                    assertion,
                    1,
                    policy(),
                    at(1040),
                )
                .unwrap();
            complete_one(&mut backup, 12, 2, 1050, 1);
            complete_one(&mut backup, 22, 3, 1070, 1);
            backup
        }
        let mut backup = pin_skip_pending();
        let assertion = cleanup_assertion(
            &backup,
            op(30),
            snap(2),
            2,
            BackupCleanupKind::PrunedSnapshotDeletion,
            1090,
        );
        backup
            .confirm_cleanup(op(30), &system_snapshot(), assertion, policy(), at(1090))
            .unwrap();
        assert_eq!(backup.pruned_through_sequence(), 0);
        assert_eq!(
            backup
                .snapshots()
                .iter()
                .map(|entry| entry.sequence())
                .collect::<Vec<_>>(),
            vec![1, 3]
        );
        let restored = rehydrate_ok(&backup, policy());
        assert_eq!(restored.pruned_through_sequence(), 0);
        assert_eq!(restored.complete_count(), 2);
        assert!(restored.restore_pin().is_some());

        // Gỡ pin trước prune-confirm: Complete cũ hơn PrunePending
        // không còn ghim vẫn là lịch sử hợp lệ; sau khi bản 1 bị
        // prune-confirm, watermark tiến qua tiền tố 1..=2 đã trống.
        let mut backup = pin_skip_pending();
        // Pin bản 1 đã bị bản 3 complete vượt: gỡ bằng abort.
        backup
            .abort_restore(op(30), &secondary_snapshot(), snap(1), policy(), at(1090))
            .unwrap();
        rehydrate_ok(&backup, policy());
        let assertion = cleanup_assertion(
            &backup,
            op(31),
            snap(2),
            2,
            BackupCleanupKind::PrunedSnapshotDeletion,
            1100,
        );
        backup
            .confirm_cleanup(op(31), &system_snapshot(), assertion, policy(), at(1100))
            .unwrap();
        assert_eq!(backup.pruned_through_sequence(), 0);
        rehydrate_ok(&backup, policy());
        complete_one(&mut backup, 32, 4, 1110, 1);
        let assertion = cleanup_assertion(
            &backup,
            op(40),
            snap(1),
            1,
            BackupCleanupKind::PrunedSnapshotDeletion,
            1130,
        );
        backup
            .confirm_cleanup(op(40), &system_snapshot(), assertion, policy(), at(1130))
            .unwrap();
        assert_eq!(backup.pruned_through_sequence(), 2);
        rehydrate_ok(&backup, policy());

        // Failed cũ xen giữa: bản 1 Failed, prune-confirm bản 2
        // không nhảy watermark qua bản Failed còn lại.
        let mut backup = enabled();
        backup
            .start(
                op(5),
                &primary_snapshot(),
                snap(1),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1020),
            )
            .unwrap();
        backup
            .fail(
                op(6),
                &system_snapshot(),
                snap(1),
                SnapshotFailureCause::ProviderUnavailable,
                policy(),
                at(1030),
            )
            .unwrap();
        complete_one(&mut backup, 10, 2, 1040, 1);
        complete_one(&mut backup, 12, 3, 1060, 1);
        complete_one(&mut backup, 14, 4, 1080, 1);
        let assertion = cleanup_assertion(
            &backup,
            op(20),
            snap(2),
            2,
            BackupCleanupKind::PrunedSnapshotDeletion,
            1100,
        );
        backup
            .confirm_cleanup(op(20), &system_snapshot(), assertion, policy(), at(1100))
            .unwrap();
        assert_eq!(backup.pruned_through_sequence(), 0);
        assert_eq!(
            backup
                .snapshots()
                .iter()
                .map(|entry| entry.sequence())
                .collect::<Vec<_>>(),
            vec![1, 3, 4]
        );
        rehydrate_ok(&backup, policy());
        // Dọn bản Failed không tự tiến watermark; prune-confirm kế
        // tiếp tiến qua toàn bộ tiền tố đã trống 1..=3.
        let assertion = cleanup_assertion(
            &backup,
            op(21),
            snap(1),
            1,
            BackupCleanupKind::IncompleteCleanup,
            1110,
        );
        backup
            .confirm_cleanup(op(21), &system_snapshot(), assertion, policy(), at(1110))
            .unwrap();
        assert_eq!(backup.pruned_through_sequence(), 0);
        rehydrate_ok(&backup, policy());
        complete_one(&mut backup, 22, 5, 1120, 1);
        let assertion = cleanup_assertion(
            &backup,
            op(30),
            snap(3),
            3,
            BackupCleanupKind::PrunedSnapshotDeletion,
            1140,
        );
        backup
            .confirm_cleanup(op(30), &system_snapshot(), assertion, policy(), at(1140))
            .unwrap();
        assert_eq!(backup.pruned_through_sequence(), 3);
        rehydrate_ok(&backup, policy());
    }

    #[test]
    fn rehydrate_same_record_under_changed_min_and_cap() {
        // Lịch sử sàn 2 tới prune-confirm ở generation 9 dựng lại
        // được dưới sàn nâng 5, sàn hạ/trần hạ và trần nâng: chính
        // sách hiện hành không phán lịch sử (§14.2).
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 1);
        complete_one(&mut backup, 12, 2, 1040, 1);
        complete_one(&mut backup, 14, 3, 1060, 1);
        let assertion = cleanup_assertion(
            &backup,
            op(20),
            snap(1),
            1,
            BackupCleanupKind::PrunedSnapshotDeletion,
            1080,
        );
        backup
            .confirm_cleanup(op(20), &system_snapshot(), assertion, policy(), at(1080))
            .unwrap();
        assert_eq!(backup.generation(), 9);
        for changed in [
            VaultBackupPolicy {
                min_retained_complete: 5,
                max_tracked_snapshots: 6,
                ..policy()
            },
            VaultBackupPolicy {
                min_retained_complete: 5,
                max_tracked_snapshots: 6,
                ..policy()
            },
            VaultBackupPolicy {
                min_retained_complete: 2,
                max_tracked_snapshots: 3,
                ..policy()
            },
            VaultBackupPolicy {
                min_retained_complete: 3,
                max_tracked_snapshots: 4,
                ..policy()
            },
        ] {
            let restored = rehydrate_ok(&backup, changed);
            assert_eq!(restored.generation(), 9);
            assert_eq!(restored.complete_count(), 2);
        }
        // Sàn mới nâng governing lần hoàn tất tiếp theo: 3 Complete
        // chưa vượt sàn 5 nên không prune.
        let min5 = VaultBackupPolicy {
            min_retained_complete: 5,
            max_tracked_snapshots: 6,
            ..policy()
        };
        let mut restored = rehydrate_ok(&backup, min5);
        complete_one_with_policy(&mut restored, 30, 4, 1100, 1, min5);
        assert_eq!(restored.complete_count(), 3);
        rehydrate_ok(&restored, policy());

        // Lịch sử sàn 5 giữ 3 Complete dựng lại dưới sàn hạ 2/trần
        // hạ 3: bắt đầu bản mới qua đường thoát trần hạ (Complete
        // thuần trên sàn) ngay dưới trần hạ, hoàn tất prune xuống 2.
        let mut backup = enabled();
        complete_one_with_policy(&mut backup, 10, 1, 1020, 1, min5);
        complete_one_with_policy(&mut backup, 12, 2, 1040, 1, min5);
        complete_one_with_policy(&mut backup, 14, 3, 1060, 1, min5);
        assert_eq!(backup.complete_count(), 3);
        let cap3 = VaultBackupPolicy {
            min_retained_complete: 2,
            max_tracked_snapshots: 3,
            ..policy()
        };
        let mut restored = rehydrate_ok(&backup, cap3);
        complete_one_with_policy(&mut restored, 20, 4, 1080, 1, cap3);
        assert_eq!(restored.complete_count(), 2);
        rehydrate_ok(&restored, min5);

        // Trần theo dõi hạ dưới số entry đang giữ không brick:
        // entry Failed thừa chặn bắt đầu tới khi dọn trước, dọn
        // xong bắt đầu thường lại được dưới trần hạ.
        let mut backup = enabled();
        for raw in 1..=4_u128 {
            let start_at = 1000 + (raw as i64) * 20;
            backup
                .start(
                    op(10 + raw * 2),
                    &primary_snapshot(),
                    snap(raw),
                    BackupNetworkObservation::Wifi,
                    policy(),
                    at(start_at),
                )
                .unwrap();
            backup
                .fail(
                    op(11 + raw * 2),
                    &system_snapshot(),
                    snap(raw),
                    SnapshotFailureCause::UploadInterrupted,
                    policy(),
                    at(start_at + 10),
                )
                .unwrap();
        }
        complete_one(&mut backup, 20, 5, 1100, 1);
        complete_one(&mut backup, 22, 6, 1120, 1);
        assert_eq!(backup.snapshots().len(), 6);
        let mut restored = rehydrate_ok(&backup, cap3);
        assert_eq!(
            restored.start(
                op(30),
                &primary_snapshot(),
                snap(7),
                BackupNetworkObservation::Wifi,
                cap3,
                at(1140)
            ),
            Err(VaultBackupError::TrackedSnapshotLimit)
        );
        // Dọn hết 4 Failed: còn 2 Complete đúng sàn, dưới trần 3,
        // bắt đầu thường qua ngay dưới chính sách đã hạ.
        for raw in 1..=4_u128 {
            let cleanup_at = 1150 + (raw as i64) * 10;
            let assertion = cleanup_assertion(
                &restored,
                op(30 + raw),
                snap(raw),
                raw as u64,
                BackupCleanupKind::IncompleteCleanup,
                cleanup_at,
            );
            restored
                .confirm_cleanup(
                    op(30 + raw),
                    &system_snapshot(),
                    assertion,
                    cap3,
                    at(cleanup_at),
                )
                .unwrap();
        }
        assert_eq!(restored.snapshots().len(), 2);
        restored
            .start(
                op(40),
                &primary_snapshot(),
                snap(7),
                BackupNetworkObservation::Wifi,
                cap3,
                at(1210),
            )
            .unwrap();
        rehydrate_ok(&restored, cap3);
    }

    #[test]
    fn observe_nochange_preserves_disable_retry_and_completion_assertion() {
        // Observe chen giữa disable và thử lại exact: ngoại lệ tiêu
        // hao thứ năm còn nguyên, grant tươi quan sát trước observe
        // vẫn trong sàn cửa sổ.
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 1);
        backup
            .disable(
                op(20),
                &primary_snapshot(),
                disable_grant(op(20), 1040),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1040),
            )
            .unwrap();
        let generation = backup.generation();
        assert_eq!(
            backup
                .observe_time(op(21), &system_snapshot(), policy(), at(1100))
                .unwrap(),
            VaultBackupOutcome::NoChange
        );
        assert_eq!(backup.generation(), generation);
        assert_eq!(backup.last_event_at(), at(1040));
        assert_eq!(backup.last_operation().id, op(20));
        let fresh_grant = grant_axes(
            op(20),
            account(),
            primary(),
            SensitiveAction::DisableBackup,
            ReauthenticationMethod::VaultPassword,
            1050,
            1350,
            1200,
        );
        assert_eq!(
            backup
                .disable(
                    op(20),
                    &primary_snapshot(),
                    fresh_grant,
                    presenter_session_binding(),
                    policy(),
                    sensitive_policy(),
                    at(1200)
                )
                .unwrap(),
            VaultBackupOutcome::AlreadyApplied
        );
        assert_eq!(backup.generation(), generation);

        // Observe chen giữa khẳng định hoàn tất đang bay: expected
        // generation/sàn cửa sổ không đổi, hoàn tất vẫn qua.
        let mut backup = enabled();
        backup
            .start(
                op(5),
                &primary_snapshot(),
                snap(1),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1020),
            )
            .unwrap();
        let assertion = completion_assertion(&backup, op(6), snap(1), 1, 1, 1030);
        assert_eq!(
            backup
                .observe_time(op(7), &system_snapshot(), policy(), at(1090))
                .unwrap(),
            VaultBackupOutcome::NoChange
        );
        let outcome = backup
            .complete(op(6), &system_snapshot(), assertion, policy(), at(1100))
            .unwrap();
        assert!(matches!(outcome, VaultBackupOutcome::Applied { .. }));
        assert_eq!(backup.complete_count(), 1);
    }

    #[test]
    fn secondary_restore_verified_is_not_promotion() {
        // Phi-hiệu-ứng khóa bằng test: hoàn tất khôi phục trên
        // thiết bị phụ chỉ phát audit + VaultRestoreVerified, không
        // đổi trạng thái/cấu hình/sequence/watermark/entry nào của
        // aggregate; promote máy chính là nghĩa vụ riêng qua sổ
        // thiết bị FR-02a (doc module/lib).
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 1);
        let assertion = restore_assertion(
            &backup,
            op(20),
            secondary(),
            snap(1),
            1,
            RestoreKeyKind::RecoveryKey,
            1040,
        );
        backup
            .begin_restore(
                op(20),
                &secondary_snapshot(),
                assertion,
                1,
                policy(),
                at(1040),
            )
            .unwrap();
        let state = backup.state();
        let settings = backup.settings();
        let next_sequence = backup.next_sequence();
        let watermark = backup.pruned_through_sequence();
        let generation = backup.generation();
        let outcome = backup
            .complete_restore(
                op(21),
                &secondary_snapshot(),
                restore_completion(&backup, op(21), secondary(), snap(1), 1060),
                policy(),
                at(1060),
            )
            .unwrap();
        assert_eq!(
            effects_of(outcome),
            vec![
                VaultBackupEffect::Audit(VaultBackupAuditKind::RestoreCompleted),
                VaultBackupEffect::VaultRestoreVerified {
                    snapshot_id: snap(1),
                    sequence: 1,
                    device_id: secondary(),
                    key_kind: RestoreKeyKind::RecoveryKey,
                    begin_operation_id: op(20),
                    complete_operation_id: op(21),
                    manifest_digest: [7; 32],
                },
            ]
        );
        assert_eq!(backup.state(), state);
        assert_eq!(backup.settings(), settings);
        assert_eq!(backup.next_sequence(), next_sequence);
        assert_eq!(backup.pruned_through_sequence(), watermark);
        assert_eq!(backup.generation(), generation + 1);
        assert_eq!(backup.snapshots().len(), 1);
        assert!(backup.restore_pin().is_none());
        rehydrate_ok(&backup, policy());
    }

    #[test]
    fn rehydrate_corrupt_retention_fingerprint_and_floor_evidence() {
        fn invalid(record: AccountVaultBackupRecord) {
            let expected = expected_of(&record);
            assert_eq!(
                AccountVaultBackup::rehydrate(record, &expected, policy(), at(5000)).map(|_| ()),
                Err(VaultBackupError::InvalidRecord)
            );
        }
        // Đối chứng bản ghi thật.
        rehydrate_ok(&rich_backup(), policy());

        // Enabled chỉ 2 PrunePending, 0 Complete, Observe gen 10.
        let mut record = rich_backup().to_record();
        record.snapshots.truncate(2);
        record.snapshots[1].state_kind = VaultSnapshotStateKind::PrunePending;
        record.snapshots[1].marked_at = Some(at(1070));
        record.restore_pin = None;
        record.next_sequence = 3;
        record.generation = 10;
        if let Some(last) = &mut record.last_operation {
            last.id = op(50);
            last.fingerprint.kind = VaultBackupFingerprintKind::ObserveTime {
                expired_pin: (snap(2), 2),
            };
            last.fingerprint.base_generation = 9;
            last.fingerprint.resulting_generation = 10;
            last.fingerprint.resulting_next_sequence = 3;
            last.outcome = VaultBackupRecordedOutcome::Applied;
        }
        invalid(record);

        // PrunePending mà Complete chưa đánh dấu chỉ 1.
        let mut record = rich_backup().to_record();
        record.snapshots.truncate(2);
        record.restore_pin = None;
        record.next_sequence = 3;
        if let Some(last) = &mut record.last_operation {
            last.fingerprint.kind = VaultBackupFingerprintKind::CompleteRestore {
                device_id: primary(),
                snapshot_id: snap(2),
                sequence: 2,
                key_kind: RestoreKeyKind::VaultPassword,
                begin_operation_id: op(97),
                ciphertext_bytes: 4096,
                format_version: 1,
                manifest_digest: [7; 32],
                conclusion: RestoreVerificationConclusion::Verified,
            };
            last.fingerprint.resulting_next_sequence = 3;
        }
        invalid(record);

        // Bản hoàn tất mới nhất là PrunePending.
        let mut record = rich_backup().to_record();
        record.snapshots[0].state_kind = VaultSnapshotStateKind::Complete;
        record.snapshots[0].marked_at = None;
        record.snapshots[2].state_kind = VaultSnapshotStateKind::PrunePending;
        record.snapshots[2].marked_at = Some(at(1080));
        record.restore_pin = None;
        record.generation = 10;
        if let Some(last) = &mut record.last_operation {
            last.fingerprint.kind = VaultBackupFingerprintKind::CompleteRestore {
                device_id: primary(),
                snapshot_id: snap(2),
                sequence: 2,
                key_kind: RestoreKeyKind::VaultPassword,
                begin_operation_id: op(97),
                ciphertext_bytes: 4096,
                format_version: 1,
                manifest_digest: [7; 32],
                conclusion: RestoreVerificationConclusion::Verified,
            };
            last.fingerprint.base_generation = 9;
            last.fingerprint.resulting_generation = 10;
        }
        invalid(record);

        // Watermark dương mà Complete chưa đánh dấu chỉ 1.
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 1);
        complete_one(&mut backup, 12, 2, 1040, 1);
        complete_one(&mut backup, 14, 3, 1060, 1);
        let assertion = cleanup_assertion(
            &backup,
            op(20),
            snap(1),
            1,
            BackupCleanupKind::PrunedSnapshotDeletion,
            1080,
        );
        backup
            .confirm_cleanup(op(20), &system_snapshot(), assertion, policy(), at(1080))
            .unwrap();
        rehydrate_ok(&backup, policy());
        let mut record = backup.to_record();
        record.snapshots.remove(0);
        invalid(record);
        // Prune-confirm mà watermark không tiến dù tiền tố đã trống
        // và không entry chặn.
        let mut record = backup.to_record();
        record.pruned_through_sequence = 0;
        if let Some(last) = &mut record.last_operation {
            last.fingerprint.resulting_pruned_through_sequence = 0;
        }
        invalid(record);
        // ConfirmCleanup trỏ ảnh chụp còn tồn tại.
        let mut record = rich_backup().to_record();
        if let Some(last) = &mut record.last_operation {
            last.fingerprint.kind = VaultBackupFingerprintKind::ConfirmCleanup {
                snapshot_id: snap(1),
                sequence: 1,
                kind: BackupCleanupKind::PrunedSnapshotDeletion,
            };
        }
        invalid(record);

        // Fingerprint Configure lệch cấu hình bản ghi.
        let mut record = enabled().to_record();
        if let Some(last) = &mut record.last_operation
            && let VaultBackupFingerprintKind::Configure { settings, .. } =
                &mut last.fingerprint.kind
        {
            settings.mode = BackupMode::Manual;
        }
        invalid(record);

        // Fingerprint Start lệch thiết bị Writing.
        let mut backup = enabled();
        backup
            .start(
                op(5),
                &primary_snapshot(),
                snap(1),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1020),
            )
            .unwrap();
        rehydrate_ok(&backup, policy());
        let mut record = backup.to_record();
        if let Some(last) = &mut record.last_operation
            && let VaultBackupFingerprintKind::Start { device_id, .. } = &mut last.fingerprint.kind
        {
            *device_id = secondary();
        }
        invalid(record);

        // CompleteRestore/AbortRestore/Observe trỏ ảnh chụp không
        // tồn tại hoặc không Complete; Observe kết cục NoChange.
        for kind in [
            VaultBackupFingerprintKind::CompleteRestore {
                device_id: primary(),
                snapshot_id: snap(99),
                sequence: 99,
                key_kind: RestoreKeyKind::VaultPassword,
                begin_operation_id: op(97),
                ciphertext_bytes: 4096,
                format_version: 1,
                manifest_digest: [7; 32],
                conclusion: RestoreVerificationConclusion::Verified,
            },
            VaultBackupFingerprintKind::AbortRestore {
                device_id: primary(),
                snapshot_id: snap(1),
                sequence: 1,
            },
            VaultBackupFingerprintKind::ObserveTime {
                expired_pin: (snap(99), 99),
            },
        ] {
            let mut record = rich_backup().to_record();
            record.restore_pin = None;
            record.generation = 10;
            if let Some(last) = &mut record.last_operation {
                last.fingerprint.kind = kind;
                last.fingerprint.base_generation = 9;
                last.fingerprint.resulting_generation = 10;
                last.outcome = VaultBackupRecordedOutcome::Applied;
            }
            invalid(record);
        }
        let mut record = rich_backup().to_record();
        record.restore_pin = None;
        record.generation = 10;
        if let Some(last) = &mut record.last_operation {
            last.fingerprint.kind = VaultBackupFingerprintKind::ObserveTime {
                expired_pin: (snap(3), 3),
            };
            last.fingerprint.base_generation = 9;
            last.fingerprint.resulting_generation = 10;
            last.outcome = VaultBackupRecordedOutcome::NoChange;
        }
        invalid(record);

        // Sàn generation từ bằng chứng sequence kế/entry: khai
        // next_sequence lớn hay generation thấp hơn số lần ghi tối
        // thiểu đều bất khả thi.
        let mut record = enabled().to_record();
        record.next_sequence = 50;
        if let Some(last) = &mut record.last_operation {
            last.fingerprint.resulting_next_sequence = 50;
        }
        invalid(record);
        let mut record = rich_backup().to_record();
        record.generation = 5;
        if let Some(last) = &mut record.last_operation {
            last.fingerprint.base_generation = 4;
            last.fingerprint.resulting_generation = 5;
        }
        invalid(record);

        // Hai Complete cũ hơn PrunePending trẻ nhất.
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 1);
        complete_one(&mut backup, 12, 2, 1040, 1);
        complete_one(&mut backup, 14, 3, 1060, 1);
        complete_one(&mut backup, 16, 4, 1080, 1);
        rehydrate_ok(&backup, policy());
        let mut record = backup.to_record();
        record.snapshots[0].state_kind = VaultSnapshotStateKind::Complete;
        record.snapshots[0].marked_at = None;
        record.snapshots[1].state_kind = VaultSnapshotStateKind::Complete;
        record.snapshots[1].marked_at = None;
        record.snapshots[2].state_kind = VaultSnapshotStateKind::PrunePending;
        record.snapshots[2].marked_at = Some(at(1090));
        if let Some(last) = &mut record.last_operation
            && let VaultBackupFingerprintKind::Complete { pruned, .. } = &mut last.fingerprint.kind
        {
            *pruned = vec![(snap(3), 3)];
        }
        invalid(record);

        // Pin mang định danh thao tác không phải BeginRestore cuối;
        // tập prune của Complete lệch entry PrunePending.
        let mut record = rich_backup().to_record();
        if let Some(pin) = &mut record.restore_pin {
            pin.operation_id = op(99);
        }
        invalid(record);
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 1);
        complete_one(&mut backup, 12, 2, 1040, 1);
        complete_one(&mut backup, 14, 3, 1060, 1);
        rehydrate_ok(&backup, policy());
        let mut record = backup.to_record();
        if let Some(last) = &mut record.last_operation
            && let VaultBackupFingerprintKind::Complete { pruned, .. } = &mut last.fingerprint.kind
        {
            *pruned = vec![(snap(2), 2)];
        }
        invalid(record);
    }

    #[test]
    fn genuine_random_history_rehydrates_under_any_valid_policy() {
        // Lịch sử thật ngẫu nhiên xác định (đổi chính sách giữa
        // chừng, pin/prune/disable/cleanup/observe chen nhau):
        // sau mỗi thao tác, bản ghi dựng lại được dưới chính sách
        // hợp lệ bất kỳ — sàn generation/retention suy từ bằng
        // chứng không brick lịch sử thật.
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next_rand = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let random_policy = |rand: u64| {
            let min = 2 + (rand % 4) as u32;
            VaultBackupPolicy {
                max_assertion_window_seconds: 300,
                min_retained_complete: min,
                max_tracked_snapshots: min + 1 + ((rand >> 8) % u64::from(6 - min)) as u32,
                restore_pin_ttl_seconds: 100,
            }
        };
        let mut backup = created();
        let mut now = 1010_i64;
        let mut operation = 10_u128;
        let mut snapshot_raw = 0_u128;
        let mut manual = false;
        for _step in 0..300 {
            now += 7;
            operation += 1;
            let policy = random_policy(next_rand());
            let choice = next_rand() % 10;
            let writing = backup.writing().map(|entry| (entry.id(), entry.sequence()));
            let pin = backup
                .restore_pin()
                .map(|pin| (pin.snapshot_id(), pin.device_id(), pin.started_at()));
            let failed = backup
                .snapshots()
                .iter()
                .find(|entry| matches!(entry.state(), VaultSnapshotState::Failed { .. }))
                .map(|entry| (entry.id(), entry.sequence()));
            let prune_pending = backup
                .snapshots()
                .iter()
                .find(|entry| matches!(entry.state(), VaultSnapshotState::PrunePending { .. }))
                .map(|entry| (entry.id(), entry.sequence()));
            let complete = backup
                .latest_complete()
                .map(|entry| (entry.id(), entry.sequence()));
            let enabled = matches!(backup.state(), VaultBackupState::Enabled { .. });
            let observe = |backup: &mut AccountVaultBackup| {
                backup
                    .observe_time(op(operation), &system_snapshot(), policy, at(now))
                    .unwrap();
            };
            if !enabled && (backup.settings().is_none() || choice < 4) {
                let mut settings = settings();
                if manual {
                    settings.mode = BackupMode::Manual;
                }
                backup
                    .configure(
                        op(operation),
                        &primary_snapshot(),
                        settings,
                        policy,
                        at(now),
                    )
                    .unwrap();
            } else if let Some((pin_snapshot, pin_device, pin_started)) = pin
                && (choice < 3 || now >= pin_started.get() + 100)
            {
                if now >= pin_started.get() + 100 {
                    observe(&mut backup);
                } else if choice == 0 {
                    let snapshot = if pin_device == primary() {
                        primary_snapshot()
                    } else {
                        secondary_snapshot()
                    };
                    // Bản Writing complete sau pin có thể làm pin
                    // bị vượt: complete bị chặn rollback thì abort
                    // cùng định danh (từ chối không tiêu hao).
                    match backup.complete_restore(
                        op(operation),
                        &snapshot,
                        restore_completion(&backup, op(operation), pin_device, pin_snapshot, now),
                        policy,
                        at(now),
                    ) {
                        Ok(_) => {}
                        Err(VaultBackupError::RestoreSnapshotSuperseded) => {
                            backup
                                .abort_restore(
                                    op(operation),
                                    &snapshot,
                                    pin_snapshot,
                                    policy,
                                    at(now),
                                )
                                .unwrap();
                        }
                        Err(error) => panic!("complete_restore: {error:?}"),
                    }
                } else {
                    let snapshot = if pin_device == primary() {
                        primary_snapshot()
                    } else {
                        secondary_snapshot()
                    };
                    backup
                        .abort_restore(op(operation), &snapshot, pin_snapshot, policy, at(now))
                        .unwrap();
                }
            } else if let Some((writing_id, writing_sequence)) = writing {
                match choice {
                    0..=5 => {
                        let assertion = completion_assertion(
                            &backup,
                            op(operation),
                            writing_id,
                            writing_sequence,
                            1,
                            now,
                        );
                        backup
                            .complete(
                                op(operation),
                                &system_snapshot(),
                                assertion,
                                policy,
                                at(now),
                            )
                            .unwrap();
                    }
                    6..=7 => {
                        backup
                            .fail(
                                op(operation),
                                &system_snapshot(),
                                writing_id,
                                SnapshotFailureCause::UploadInterrupted,
                                policy,
                                at(now),
                            )
                            .unwrap();
                    }
                    8 => {
                        backup
                            .abort(
                                op(operation),
                                &primary_snapshot(),
                                writing_id,
                                policy,
                                at(now),
                            )
                            .unwrap();
                    }
                    _ => {
                        backup
                            .disable(
                                op(operation),
                                &primary_snapshot(),
                                disable_grant(op(operation), now),
                                presenter_session_binding(),
                                policy,
                                sensitive_policy(),
                                at(now),
                            )
                            .unwrap();
                    }
                }
            } else {
                match choice {
                    0..=3
                        if enabled
                            && backup.snapshots().len() < policy.max_tracked_snapshots as usize =>
                    {
                        snapshot_raw += 1;
                        backup
                            .start(
                                op(operation),
                                &primary_snapshot(),
                                snap(snapshot_raw),
                                BackupNetworkObservation::Wifi,
                                policy,
                                at(now),
                            )
                            .unwrap();
                    }
                    4 if failed.is_some() || prune_pending.is_some() => {
                        let (target, sequence, kind) = match (failed, prune_pending) {
                            (Some((id, sequence)), _) if choice == 4 && next_rand() % 2 == 0 => {
                                (id, sequence, BackupCleanupKind::IncompleteCleanup)
                            }
                            (_, Some((id, sequence))) => {
                                (id, sequence, BackupCleanupKind::PrunedSnapshotDeletion)
                            }
                            (Some((id, sequence)), None) => {
                                (id, sequence, BackupCleanupKind::IncompleteCleanup)
                            }
                            _ => unreachable!(),
                        };
                        let assertion =
                            cleanup_assertion(&backup, op(operation), target, sequence, kind, now);
                        backup
                            .confirm_cleanup(
                                op(operation),
                                &system_snapshot(),
                                assertion,
                                policy,
                                at(now),
                            )
                            .unwrap();
                    }
                    5 if complete.is_some() && pin.is_none() => {
                        let (target, sequence) = complete.unwrap();
                        let device = if next_rand() % 2 == 0 {
                            primary()
                        } else {
                            secondary()
                        };
                        let assertion = restore_assertion(
                            &backup,
                            op(operation),
                            device,
                            target,
                            sequence,
                            RestoreKeyKind::RecoveryKey,
                            now,
                        );
                        let snapshot = if device == primary() {
                            primary_snapshot()
                        } else {
                            secondary_snapshot()
                        };
                        backup
                            .begin_restore(op(operation), &snapshot, assertion, 1, policy, at(now))
                            .unwrap();
                    }
                    6 if enabled => {
                        manual = !manual;
                        let mut settings = settings();
                        if manual {
                            settings.mode = BackupMode::Manual;
                        }
                        backup
                            .configure(
                                op(operation),
                                &primary_snapshot(),
                                settings,
                                policy,
                                at(now),
                            )
                            .unwrap();
                    }
                    7 if enabled => {
                        backup
                            .disable(
                                op(operation),
                                &primary_snapshot(),
                                disable_grant(op(operation), now),
                                presenter_session_binding(),
                                policy,
                                sensitive_policy(),
                                at(now),
                            )
                            .unwrap();
                    }
                    _ => observe(&mut backup),
                }
            }
            rehydrate_ok(&backup, random_policy(next_rand()));
        }
    }

    #[test]
    fn matrix_phase_trust_account_restriction_sweep() {
        // Quét ma trận pha × độ tin cậy × tài khoản × hạn chế cho
        // configure/start: chỉ (Enabled cho start, máy chính, Active,
        // không hạn chế) mới qua thẩm quyền; mọi Unknown fail-closed.
        let trusts = [
            (Some(primary()), DeviceTrustState::TrustedPrimary),
            (Some(secondary()), DeviceTrustState::TrustedSecondary),
            (None, DeviceTrustState::Untrusted),
            (Some(primary()), DeviceTrustState::Revoked),
            (Some(primary()), DeviceTrustState::Unknown),
        ];
        let accounts = [
            AccountState::Active,
            AccountState::Inactive,
            AccountState::Unknown,
        ];
        let restrictions = [
            AccountRestriction::None,
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Unknown,
            },
            AccountRestriction::Unknown,
        ];
        for (device_id, trust) in trusts {
            for account_state in accounts {
                for restriction in restrictions {
                    let snapshot = snapshot_with(account_state, device_id, trust, restriction);
                    let allowed = trust == DeviceTrustState::TrustedPrimary
                        && account_state == AccountState::Active
                        && restriction == AccountRestriction::None;
                    let mut backup = enabled();
                    let result = backup.start(
                        op(50),
                        &snapshot,
                        snap(1),
                        BackupNetworkObservation::Wifi,
                        policy(),
                        at(1020),
                    );
                    assert_eq!(
                        result.is_ok(),
                        allowed,
                        "{trust:?} {account_state:?} {restriction:?}"
                    );
                    let mut backup = created();
                    let result =
                        backup.configure(op(50), &snapshot, settings(), policy(), at(1010));
                    assert_eq!(
                        result.is_ok(),
                        allowed,
                        "{trust:?} {account_state:?} {restriction:?}"
                    );
                }
            }
        }
        // Đường hệ thống: Active|Inactive qua, Unknown chặn, hạn chế
        // chờ đổi email không chặn, Unknown chặn.
        for account_state in accounts {
            for restriction in restrictions {
                let snapshot = snapshot_with(
                    account_state,
                    None,
                    DeviceTrustState::Untrusted,
                    restriction,
                );
                let mut backup = enabled();
                let result = backup.observe_time(op(50), &snapshot, policy(), at(1020));
                let allowed = account_state != AccountState::Unknown
                    && restriction != AccountRestriction::Unknown;
                assert_eq!(result.is_ok(), allowed, "{account_state:?} {restriction:?}");
            }
        }
    }

    #[test]
    fn security_poc_policy_cap_lowered_below_complete_count_must_not_brick_backup() {
        // Lịch sử thật dưới sàn 5: 3 Complete, không entry nào dọn
        // được (Complete chỉ rời qua prune khi hoàn tất bản mới).
        // Server hạ chính sách hợp lệ xuống sàn 2/trần 3 (§14.2):
        // bản ghi dựng lại được nhưng nếu bắt đầu bản mới bị trần
        // chặn, mà prune chỉ chạy khi hoàn tất bản mới, sao lưu
        // brick vĩnh viễn dưới chính sách mới. Đường thoát trần hạ
        // bounded cho start qua (đúng +1 Writing, Complete thuần
        // trên sàn) để complete prune xuống sàn 2.
        let min5 = VaultBackupPolicy {
            min_retained_complete: 5,
            max_tracked_snapshots: 6,
            ..policy()
        };
        let mut backup = enabled();
        complete_one_with_policy(&mut backup, 10, 1, 1020, 1, min5);
        complete_one_with_policy(&mut backup, 12, 2, 1040, 1, min5);
        complete_one_with_policy(&mut backup, 14, 3, 1060, 1, min5);
        assert_eq!(backup.complete_count(), 3);
        assert_eq!(backup.snapshots().len(), 3);
        let lowered = VaultBackupPolicy {
            min_retained_complete: 2,
            max_tracked_snapshots: 3,
            ..policy()
        };
        let mut backup = rehydrate_ok(&backup, lowered);
        // Không đường dọn nào cho Complete thuần.
        let assertion = cleanup_assertion(
            &backup,
            op(19),
            snap(1),
            1,
            BackupCleanupKind::PrunedSnapshotDeletion,
            1080,
        );
        assert_eq!(
            backup.confirm_cleanup(op(19), &system_snapshot(), assertion, lowered, at(1080)),
            Err(VaultBackupError::InvalidPhase)
        );
        assert!(
            matches!(
                backup.start(
                    op(20),
                    &primary_snapshot(),
                    snap(4),
                    BackupNetworkObservation::Wifi,
                    lowered,
                    at(1090)
                ),
                Ok(VaultBackupOutcome::Applied { .. })
            ),
            "cap lowered below complete count bricks all future backups"
        );
    }

    #[test]
    fn lowered_cap_escape_complete_prunes_to_floor_and_returns_under_cap() {
        // Biên sàn/trần + lịch sử vượt trần xa: (sàn hạ, trần hạ,
        // số Complete lịch sử). Trần hạ luôn đúng sàn + 1 (biên
        // chặt nhất) trừ ca cuối trần rộng hơn sàn nhưng vẫn dưới
        // số Complete lịch sử.
        for (floor, cap, history_complete) in [
            (2_u32, 3_u32, 3_u128),
            (2, 3, 5),
            (3, 4, 4),
            (3, 4, 5),
            (4, 5, 5),
        ] {
            let history_policy = VaultBackupPolicy {
                min_retained_complete: history_complete as u32,
                max_tracked_snapshots: 6,
                ..policy()
            };
            let lowered = VaultBackupPolicy {
                min_retained_complete: floor,
                max_tracked_snapshots: cap,
                ..policy()
            };
            let backup = complete_history(history_complete, history_policy);
            let mut backup = rehydrate_ok(&backup, lowered);
            assert!(backup.snapshots().len() >= cap as usize);
            // Đường thoát: đúng một Writing vượt trần, sequence kế
            // đơn điệu; Writing thứ hai bị chặn; thử lại exact
            // thao tác thoát nhận AlreadyApplied không đổi trạng
            // thái, khác snapshot cùng thao tác là xung đột.
            let start_op = 100_u128;
            let new_raw = history_complete + 1;
            backup
                .start(
                    op(start_op),
                    &primary_snapshot(),
                    snap(new_raw),
                    BackupNetworkObservation::Wifi,
                    lowered,
                    at(2000),
                )
                .unwrap();
            assert_eq!(backup.snapshots().len(), history_complete as usize + 1);
            assert_eq!(backup.writing().unwrap().sequence(), new_raw as u64);
            let generation = backup.generation();
            assert_eq!(
                backup
                    .start(
                        op(start_op),
                        &primary_snapshot(),
                        snap(new_raw),
                        BackupNetworkObservation::Wifi,
                        lowered,
                        at(2010)
                    )
                    .unwrap(),
                VaultBackupOutcome::AlreadyApplied
            );
            assert_eq!(
                backup.start(
                    op(start_op),
                    &primary_snapshot(),
                    snap(new_raw + 50),
                    BackupNetworkObservation::Wifi,
                    lowered,
                    at(2010)
                ),
                Err(VaultBackupError::OperationConflict)
            );
            assert_eq!(
                backup.start(
                    op(start_op + 1),
                    &primary_snapshot(),
                    snap(new_raw + 50),
                    BackupNetworkObservation::Wifi,
                    lowered,
                    at(2010)
                ),
                Err(VaultBackupError::WritingInProgress)
            );
            assert_eq!(backup.generation(), generation);
            assert_eq!(backup.snapshots().len(), history_complete as usize + 1);
            // Bản ghi Writing vượt trần dựng lại được dưới chính
            // sách đã hạ lẫn chính sách lịch sử.
            rehydrate_ok(&backup, lowered);
            rehydrate_ok(&backup, history_policy);
            // Hoàn tất bản thoát prune đúng các bản cũ nhất xuống
            // sàn, không bản mới nhất; PrunePending tính retention.
            let assertion = completion_assertion(
                &backup,
                op(start_op + 2),
                snap(new_raw),
                new_raw as u64,
                1,
                2020,
            );
            let outcome = backup
                .complete(
                    op(start_op + 2),
                    &system_snapshot(),
                    assertion,
                    lowered,
                    at(2020),
                )
                .unwrap();
            let pruned_count = history_complete as usize + 1 - floor as usize;
            let effects = effects_of(outcome);
            assert_eq!(effects.len(), pruned_count + 2);
            for index in 0..pruned_count {
                let raw = index as u128 + 1;
                assert_eq!(
                    effects[index + 1],
                    VaultBackupEffect::DeletePrunedSnapshot {
                        snapshot_id: snap(raw),
                        sequence: raw as u64,
                    }
                );
            }
            assert_eq!(backup.complete_count(), floor as usize);
            assert!(backup.complete_count() >= 2);
            assert_eq!(prune_pending_count(&backup), pruned_count);
            assert_eq!(
                backup.complete_count() + prune_pending_count(&backup),
                history_complete as usize + 1
            );
            assert_eq!(backup.latest_complete().unwrap().sequence(), new_raw as u64);
            rehydrate_ok(&backup, lowered);
            // Chưa dọn prune thì bắt đầu kế bị chặn (Complete đúng
            // sàn + PrunePending thừa phải dọn trước), không thoát
            // lần hai chồng lên prune chưa xác nhận.
            assert_eq!(
                backup.start(
                    op(start_op + 3),
                    &primary_snapshot(),
                    snap(new_raw + 1),
                    BackupNetworkObservation::Wifi,
                    lowered,
                    at(2030)
                ),
                Err(VaultBackupError::TrackedSnapshotLimit)
            );
            // Dọn prune theo thứ tự đưa tập theo dõi xuống đúng
            // sàn (< trần); chu kỳ thường tiếp theo ở lại <= trần.
            let after_cleanup =
                cleanup_all_prune_pending(&mut backup, start_op + 10, 2040, lowered);
            assert_eq!(backup.snapshots().len(), floor as usize);
            assert!(backup.snapshots().len() < cap as usize);
            rehydrate_ok(&backup, lowered);
            complete_one_with_policy(
                &mut backup,
                start_op + 40,
                new_raw + 1,
                after_cleanup,
                1,
                lowered,
            );
            assert_eq!(backup.complete_count(), floor as usize);
            assert!(backup.snapshots().len() <= cap as usize);
            cleanup_all_prune_pending(&mut backup, start_op + 50, after_cleanup + 20, lowered);
            assert_eq!(backup.snapshots().len(), floor as usize);
            rehydrate_ok(&backup, lowered);
        }
    }

    #[test]
    fn lowered_cap_escape_requires_failed_and_prune_pending_cleanup_first() {
        let lowered = VaultBackupPolicy {
            min_retained_complete: 2,
            max_tracked_snapshots: 3,
            ..policy()
        };
        let min5 = VaultBackupPolicy {
            min_retained_complete: 5,
            max_tracked_snapshots: 6,
            ..policy()
        };

        // 3 Complete trên sàn + 1 Failed: không thoát, dọn Failed
        // trước mới thoát. Bản thoát thất bại thành Failed nên
        // không bắt đầu chồng được — chu kỳ thoát/thất bại không
        // tích lũy entry vượt lịch sử + 1.
        let mut backup = complete_history(3, min5);
        backup
            .start(
                op(20),
                &primary_snapshot(),
                snap(4),
                BackupNetworkObservation::Wifi,
                min5,
                at(1100),
            )
            .unwrap();
        backup
            .fail(
                op(21),
                &system_snapshot(),
                snap(4),
                SnapshotFailureCause::UploadInterrupted,
                min5,
                at(1110),
            )
            .unwrap();
        let mut backup = rehydrate_ok(&backup, lowered);
        assert_eq!(backup.snapshots().len(), 4);
        assert_eq!(
            backup.start(
                op(22),
                &primary_snapshot(),
                snap(5),
                BackupNetworkObservation::Wifi,
                lowered,
                at(1120)
            ),
            Err(VaultBackupError::TrackedSnapshotLimit)
        );
        let assertion = cleanup_assertion(
            &backup,
            op(23),
            snap(4),
            4,
            BackupCleanupKind::IncompleteCleanup,
            1130,
        );
        backup
            .confirm_cleanup(op(23), &system_snapshot(), assertion, lowered, at(1130))
            .unwrap();
        for cycle in 0..3_u128 {
            let base_at = 1140 + (cycle as i64) * 40;
            let raw = 5 + cycle;
            backup
                .start(
                    op(30 + cycle * 4),
                    &primary_snapshot(),
                    snap(raw),
                    BackupNetworkObservation::Wifi,
                    lowered,
                    at(base_at),
                )
                .unwrap();
            assert_eq!(backup.snapshots().len(), 4);
            backup
                .fail(
                    op(31 + cycle * 4),
                    &system_snapshot(),
                    snap(raw),
                    SnapshotFailureCause::ProviderUnavailable,
                    lowered,
                    at(base_at + 10),
                )
                .unwrap();
            assert_eq!(failed_count(&backup), 1);
            assert_eq!(
                backup.start(
                    op(32 + cycle * 4),
                    &primary_snapshot(),
                    snap(raw + 50),
                    BackupNetworkObservation::Wifi,
                    lowered,
                    at(base_at + 20)
                ),
                Err(VaultBackupError::TrackedSnapshotLimit)
            );
            assert_eq!(backup.snapshots().len(), 4);
            let assertion = cleanup_assertion(
                &backup,
                op(33 + cycle * 4),
                snap(raw),
                backup.snapshots().last().unwrap().sequence(),
                BackupCleanupKind::IncompleteCleanup,
                base_at + 30,
            );
            backup
                .confirm_cleanup(
                    op(33 + cycle * 4),
                    &system_snapshot(),
                    assertion,
                    lowered,
                    at(base_at + 30),
                )
                .unwrap();
            assert_eq!(backup.snapshots().len(), 3);
            assert_eq!(backup.complete_count(), 3);
        }
        // Sau các chu kỳ thất bại, thoát + hoàn tất vẫn prune
        // xuống sàn và trở lại dưới trần.
        complete_one_with_policy(&mut backup, 50, 10, 1300, 1, lowered);
        assert_eq!(backup.complete_count(), 2);
        cleanup_all_prune_pending(&mut backup, 60, 1330, lowered);
        assert_eq!(backup.snapshots().len(), 2);
        rehydrate_ok(&backup, lowered);

        // 3 Complete trên sàn + 2 PrunePending (retention tính cả
        // PrunePending): không thoát, dọn prune theo thứ tự trước
        // (xác nhận sai thứ tự bị chặn), rồi mới thoát.
        let mut backup = complete_history(4, min5);
        let min3 = VaultBackupPolicy {
            min_retained_complete: 3,
            max_tracked_snapshots: 6,
            ..policy()
        };
        complete_one_with_policy(&mut backup, 20, 5, 1100, 1, min3);
        assert_eq!(backup.complete_count(), 3);
        assert_eq!(prune_pending_count(&backup), 2);
        let mut backup = rehydrate_ok(&backup, lowered);
        assert_eq!(
            backup.start(
                op(22),
                &primary_snapshot(),
                snap(6),
                BackupNetworkObservation::Wifi,
                lowered,
                at(1130)
            ),
            Err(VaultBackupError::TrackedSnapshotLimit)
        );
        let out_of_order = cleanup_assertion(
            &backup,
            op(23),
            snap(2),
            2,
            BackupCleanupKind::PrunedSnapshotDeletion,
            1140,
        );
        assert_eq!(
            backup.confirm_cleanup(op(23), &system_snapshot(), out_of_order, lowered, at(1140)),
            Err(VaultBackupError::InvalidPhase)
        );
        cleanup_all_prune_pending(&mut backup, 24, 1150, lowered);
        assert_eq!(backup.snapshots().len(), 3);
        assert_eq!(backup.complete_count(), 3);
        complete_one_with_policy(&mut backup, 30, 6, 1180, 1, lowered);
        assert_eq!(backup.complete_count(), 2);
        cleanup_all_prune_pending(&mut backup, 40, 1210, lowered);
        assert_eq!(backup.snapshots().len(), 2);
        rehydrate_ok(&backup, lowered);

        // Complete đúng sàn (không trên sàn) + PrunePending lấp
        // trần: không thoát; dọn prune mở bắt đầu thường.
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 1);
        complete_one(&mut backup, 12, 2, 1040, 1);
        complete_one(&mut backup, 14, 3, 1060, 1);
        assert_eq!(backup.complete_count(), 2);
        assert_eq!(prune_pending_count(&backup), 1);
        let mut backup = rehydrate_ok(&backup, lowered);
        assert_eq!(
            backup.start(
                op(20),
                &primary_snapshot(),
                snap(4),
                BackupNetworkObservation::Wifi,
                lowered,
                at(1100)
            ),
            Err(VaultBackupError::TrackedSnapshotLimit)
        );
        cleanup_all_prune_pending(&mut backup, 21, 1110, lowered);
        backup
            .start(
                op(22),
                &primary_snapshot(),
                snap(4),
                BackupNetworkObservation::Wifi,
                lowered,
                at(1130),
            )
            .unwrap();

        // Complete trên sàn nhưng chưa chạm trần riêng nó, Failed
        // lấp đầy trần rộng hơn: vẫn dọn Failed trước, không dùng
        // đường thoát để vượt trần khi dọn là đủ.
        let wide = VaultBackupPolicy {
            min_retained_complete: 2,
            max_tracked_snapshots: 6,
            ..policy()
        };
        let mut backup = complete_history(3, min5);
        for raw in 4..=6_u128 {
            let start_at = 1100 + (raw as i64) * 20;
            backup
                .start(
                    op(20 + raw * 2),
                    &primary_snapshot(),
                    snap(raw),
                    BackupNetworkObservation::Wifi,
                    min5,
                    at(start_at),
                )
                .unwrap();
            backup
                .fail(
                    op(21 + raw * 2),
                    &system_snapshot(),
                    snap(raw),
                    SnapshotFailureCause::UploadInterrupted,
                    min5,
                    at(start_at + 10),
                )
                .unwrap();
        }
        let mut backup = rehydrate_ok(&backup, wide);
        assert_eq!(backup.snapshots().len(), 6);
        assert_eq!(
            backup.start(
                op(40),
                &primary_snapshot(),
                snap(7),
                BackupNetworkObservation::Wifi,
                wide,
                at(1300)
            ),
            Err(VaultBackupError::TrackedSnapshotLimit)
        );
        let assertion = cleanup_assertion(
            &backup,
            op(41),
            snap(4),
            4,
            BackupCleanupKind::IncompleteCleanup,
            1310,
        );
        backup
            .confirm_cleanup(op(41), &system_snapshot(), assertion, wide, at(1310))
            .unwrap();
        backup
            .start(
                op(42),
                &primary_snapshot(),
                snap(7),
                BackupNetworkObservation::Wifi,
                wide,
                at(1320),
            )
            .unwrap();
        assert_eq!(backup.snapshots().len(), 6);
    }

    #[test]
    fn lowered_cap_escape_preserves_pinned_and_latest_complete() {
        let lowered = VaultBackupPolicy {
            min_retained_complete: 2,
            max_tracked_snapshots: 3,
            restore_pin_ttl_seconds: 1000,
            ..policy()
        };
        let min5 = VaultBackupPolicy {
            min_retained_complete: 5,
            max_tracked_snapshots: 6,
            restore_pin_ttl_seconds: 1000,
            ..policy()
        };
        // Ghim bản thành cũ nhất (bị prune bỏ qua) và ghim bản mới
        // nhất lịch sử: hoàn tất bản thoát vẫn prune xuống đúng
        // sàn 2, không prune bản ghim/bản mới nhất, pin giữ nguyên.
        // Bản 1 chỉ ghim được khi nó còn là mới nhất (CTO D4), nên
        // ghim trước khi bản 2/3 hoàn tất dưới sàn lịch sử min5.
        for (pinned_raw, expected_pruned) in [(1_u128, [2_u128, 3]), (3, [1, 2])] {
            let mut backup = if pinned_raw == 1 {
                let mut backup = enabled();
                complete_one_with_policy(&mut backup, 10, 1, 1020, 1, min5);
                let assertion = restore_assertion(
                    &backup,
                    op(20),
                    secondary(),
                    snap(1),
                    1,
                    RestoreKeyKind::RecoveryKey,
                    1040,
                );
                backup
                    .begin_restore(
                        op(20),
                        &secondary_snapshot(),
                        assertion,
                        1,
                        lowered,
                        at(1040),
                    )
                    .unwrap();
                complete_one_with_policy(&mut backup, 12, 2, 1050, 1, min5);
                complete_one_with_policy(&mut backup, 14, 3, 1070, 1, min5);
                rehydrate_ok(&backup, lowered)
            } else {
                let backup = complete_history(3, min5);
                let mut backup = rehydrate_ok(&backup, lowered);
                let assertion = restore_assertion(
                    &backup,
                    op(20),
                    secondary(),
                    snap(pinned_raw),
                    pinned_raw as u64,
                    RestoreKeyKind::RecoveryKey,
                    1100,
                );
                backup
                    .begin_restore(
                        op(20),
                        &secondary_snapshot(),
                        assertion,
                        1,
                        lowered,
                        at(1100),
                    )
                    .unwrap();
                backup
            };
            backup
                .start(
                    op(21),
                    &primary_snapshot(),
                    snap(4),
                    BackupNetworkObservation::Wifi,
                    lowered,
                    at(1110),
                )
                .unwrap();
            let assertion = completion_assertion(&backup, op(22), snap(4), 4, 1, 1120);
            let outcome = backup
                .complete(op(22), &system_snapshot(), assertion, lowered, at(1120))
                .unwrap();
            let effects = effects_of(outcome);
            for (index, raw) in expected_pruned.iter().enumerate() {
                assert_eq!(
                    effects[index + 1],
                    VaultBackupEffect::DeletePrunedSnapshot {
                        snapshot_id: snap(*raw),
                        sequence: *raw as u64,
                    }
                );
            }
            assert_eq!(backup.complete_count(), 2);
            assert_eq!(prune_pending_count(&backup), 2);
            assert_eq!(backup.latest_complete().unwrap().sequence(), 4);
            assert_eq!(
                backup.restore_pin().unwrap().snapshot_id(),
                snap(pinned_raw)
            );
            assert!(matches!(
                backup.entry(snap(pinned_raw)).unwrap().state(),
                VaultSnapshotState::Complete { .. }
            ));
            // PrunePending không khôi phục được và vẫn tính
            // retention (2 Complete + 2 PrunePending) tới khi dọn.
            assert_eq!(backup.complete_count() + prune_pending_count(&backup), 4);
            rehydrate_ok(&backup, lowered);
            cleanup_all_prune_pending(&mut backup, 30, 1130, lowered);
            assert_eq!(backup.snapshots().len(), 2);
            assert_eq!(
                backup.restore_pin().unwrap().snapshot_id(),
                snap(pinned_raw)
            );
            rehydrate_ok(&backup, lowered);
            // Bản 4 complete sau pin: bản ghim bị vượt, gỡ bằng abort.
            backup
                .abort_restore(
                    op(40),
                    &secondary_snapshot(),
                    snap(pinned_raw),
                    lowered,
                    at(1160),
                )
                .unwrap();
            assert!(backup.restore_pin().is_none());
            // Trở lại chu kỳ thường dưới trần đã hạ.
            complete_one_with_policy(&mut backup, 41, 5, 1170, 1, lowered);
            assert_eq!(backup.complete_count(), 2);
            assert!(backup.snapshots().len() <= 3);
            rehydrate_ok(&backup, lowered);
        }
    }

    #[test]
    fn lowered_cap_escape_does_not_relax_other_start_gates() {
        let lowered = VaultBackupPolicy {
            min_retained_complete: 2,
            max_tracked_snapshots: 3,
            ..policy()
        };
        let min5 = VaultBackupPolicy {
            min_retained_complete: 5,
            max_tracked_snapshots: 6,
            ..policy()
        };
        let backup = complete_history(3, min5);
        let mut backup = rehydrate_ok(&backup, lowered);
        let generation = backup.generation();
        // Thẩm quyền/hạn chế/mạng/định danh nguyên vẹn ở trạng
        // thái đủ điều kiện thoát; bị từ chối không đổi trạng thái
        // và không tiêu hao định danh thao tác.
        for (snapshot, network, snapshot_raw, expected) in [
            (
                secondary_snapshot(),
                BackupNetworkObservation::Wifi,
                4_u128,
                VaultBackupError::DeviceNotPrimary,
            ),
            (
                snapshot_with(
                    AccountState::Active,
                    Some(primary()),
                    DeviceTrustState::TrustedPrimary,
                    AccountRestriction::PendingEmailChangeWithoutOldEmail {
                        initiator: RestrictionInitiator::Unknown,
                    },
                ),
                BackupNetworkObservation::Wifi,
                4,
                VaultBackupError::AccountRestricted,
            ),
            (
                snapshot_with(
                    AccountState::Inactive,
                    Some(primary()),
                    DeviceTrustState::TrustedPrimary,
                    AccountRestriction::None,
                ),
                BackupNetworkObservation::Wifi,
                4,
                VaultBackupError::AccountNotActive,
            ),
            (
                primary_snapshot(),
                BackupNetworkObservation::Cellular,
                4,
                VaultBackupError::NetworkNotAllowed,
            ),
            (
                primary_snapshot(),
                BackupNetworkObservation::Unknown,
                4,
                VaultBackupError::NetworkNotAllowed,
            ),
            (
                primary_snapshot(),
                BackupNetworkObservation::Wifi,
                1,
                VaultBackupError::SnapshotIdReused,
            ),
        ] {
            assert_eq!(
                backup.start(
                    op(20),
                    &snapshot,
                    snap(snapshot_raw),
                    network,
                    lowered,
                    at(1100)
                ),
                Err(expected)
            );
            assert_eq!(backup.generation(), generation);
            assert_eq!(backup.snapshots().len(), 3);
            assert!(!backup.has_writing());
        }
        // Chính sách biên không hợp lệ không được đường thoát cứu:
        // sàn dưới sàn cứng 2, trần không trên sàn, sàn tràn.
        for invalid in [
            VaultBackupPolicy {
                min_retained_complete: 1,
                max_tracked_snapshots: 3,
                ..policy()
            },
            VaultBackupPolicy {
                min_retained_complete: 2,
                max_tracked_snapshots: 2,
                ..policy()
            },
            VaultBackupPolicy {
                min_retained_complete: 3,
                max_tracked_snapshots: 3,
                ..policy()
            },
            VaultBackupPolicy {
                min_retained_complete: u32::MAX,
                max_tracked_snapshots: u32::MAX,
                ..policy()
            },
        ] {
            assert_eq!(
                backup.start(
                    op(20),
                    &primary_snapshot(),
                    snap(4),
                    BackupNetworkObservation::Wifi,
                    invalid,
                    at(1100)
                ),
                Err(VaultBackupError::InvalidPolicy)
            );
            assert_eq!(backup.generation(), generation);
        }
        // Cùng thao tác bị từ chối ở trên bắt đầu thoát được khi
        // mọi cổng thật sự qua; khẳng định hoàn tất sai trục vẫn
        // bị chặn, khẳng định exact prune xuống sàn.
        backup
            .start(
                op(20),
                &primary_snapshot(),
                snap(4),
                BackupNetworkObservation::Wifi,
                lowered,
                at(1100),
            )
            .unwrap();
        let wrong_device = VerifiedBackupCompletionAssertion::from_server_verification(
            account(),
            secondary(),
            snap(4),
            4,
            4096,
            1,
            op(21),
            backup.generation(),
            at(1110),
            at(1210),
        );
        assert_eq!(
            backup.complete(op(21), &system_snapshot(), wrong_device, lowered, at(1110)),
            Err(VaultBackupError::AssertionMismatch)
        );
        assert!(backup.has_writing());
        let assertion = completion_assertion(&backup, op(21), snap(4), 4, 1, 1110);
        backup
            .complete(op(21), &system_snapshot(), assertion, lowered, at(1110))
            .unwrap();
        assert_eq!(backup.complete_count(), 2);

        // Disabled không thoát: tắt qua grant ở lịch sử trên sàn,
        // hạ trần, start sai pha; bật lại qua configure mới thoát.
        let mut backup = complete_history(3, min5);
        backup
            .disable(
                op(20),
                &primary_snapshot(),
                disable_grant(op(20), 1100),
                presenter_session_binding(),
                min5,
                sensitive_policy(),
                at(1100),
            )
            .unwrap();
        let mut backup = rehydrate_ok(&backup, lowered);
        assert_eq!(
            backup.start(
                op(21),
                &primary_snapshot(),
                snap(4),
                BackupNetworkObservation::Wifi,
                lowered,
                at(1110)
            ),
            Err(VaultBackupError::InvalidPhase)
        );
        backup
            .configure(op(22), &primary_snapshot(), settings(), lowered, at(1120))
            .unwrap();
        backup
            .start(
                op(23),
                &primary_snapshot(),
                snap(4),
                BackupNetworkObservation::Wifi,
                lowered,
                at(1130),
            )
            .unwrap();
        assert_eq!(backup.snapshots().len(), 4);
        rehydrate_ok(&backup, lowered);
    }

    #[test]
    fn lowered_cap_fixed_policy_random_history_never_bricks_or_grows() {
        // Lịch sử ngẫu nhiên xác định dưới chính sách đã hạ cố
        // định sàn 2/trần 3, khởi đầu từ 3 Complete của sàn 5:
        // start/complete/fail/abort/disable/configure/cleanup/
        // pin/restore/observe chen nhau. Không trạng thái nào
        // brick (Complete thuần không Writing luôn start được),
        // tập theo dõi không vượt lịch sử + 1, retention không
        // dưới sàn cứng 2, bản ghi dựng lại được sau mỗi bước.
        let lowered = VaultBackupPolicy {
            min_retained_complete: 2,
            max_tracked_snapshots: 3,
            ..policy()
        };
        let min5 = VaultBackupPolicy {
            min_retained_complete: 5,
            max_tracked_snapshots: 6,
            ..policy()
        };
        let backup = complete_history(3, min5);
        let mut backup = rehydrate_ok(&backup, lowered);
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next_rand = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut now = 1100_i64;
        let mut operation = 100_u128;
        let mut snapshot_raw = 3_u128;
        let mut escape_starts = 0_usize;
        let mut blocked_probes = 0_usize;
        let mut completes = 0_usize;
        let mut cleanups = 0_usize;
        for step in 0..240 {
            now += 5;
            operation += 1;
            let choice = next_rand() % 10;
            let generation_before = backup.generation();
            let writing = backup.writing().map(|entry| (entry.id(), entry.sequence()));
            let pin = backup
                .restore_pin()
                .map(|pin| (pin.snapshot_id(), pin.device_id(), pin.started_at()));
            let failed = backup
                .snapshots()
                .iter()
                .find(|entry| matches!(entry.state(), VaultSnapshotState::Failed { .. }))
                .map(|entry| (entry.id(), entry.sequence()));
            let prune_pending = backup
                .snapshots()
                .iter()
                .find(|entry| matches!(entry.state(), VaultSnapshotState::PrunePending { .. }))
                .map(|entry| (entry.id(), entry.sequence()));
            let enabled = matches!(backup.state(), VaultBackupState::Enabled { .. });
            if let Some((_, _, pin_started)) = pin
                && now >= pin_started.get() + lowered.restore_pin_ttl_seconds
            {
                backup
                    .observe_time(op(operation), &system_snapshot(), lowered, at(now))
                    .unwrap();
            } else if let Some((writing_id, writing_sequence)) = writing {
                if step % 13 == 0 {
                    // Không bao giờ hai Writing, kể cả bản thoát.
                    snapshot_raw += 1;
                    assert_eq!(
                        backup.start(
                            op(operation),
                            &primary_snapshot(),
                            snap(snapshot_raw),
                            BackupNetworkObservation::Wifi,
                            lowered,
                            at(now)
                        ),
                        Err(VaultBackupError::WritingInProgress)
                    );
                    operation += 1;
                }
                match choice {
                    0..=5 => {
                        let assertion = completion_assertion(
                            &backup,
                            op(operation),
                            writing_id,
                            writing_sequence,
                            1,
                            now,
                        );
                        backup
                            .complete(
                                op(operation),
                                &system_snapshot(),
                                assertion,
                                lowered,
                                at(now),
                            )
                            .unwrap();
                        completes += 1;
                        // Thử lại exact hoàn tất dưới trần hạ:
                        // AlreadyApplied, không prune lần hai.
                        let retry = completion_assertion(
                            &backup,
                            op(operation),
                            writing_id,
                            writing_sequence,
                            1,
                            now,
                        );
                        assert_eq!(
                            backup
                                .complete(
                                    op(operation),
                                    &system_snapshot(),
                                    retry,
                                    lowered,
                                    at(now)
                                )
                                .unwrap(),
                            VaultBackupOutcome::AlreadyApplied
                        );
                    }
                    6..=7 => {
                        backup
                            .fail(
                                op(operation),
                                &system_snapshot(),
                                writing_id,
                                SnapshotFailureCause::UploadInterrupted,
                                lowered,
                                at(now),
                            )
                            .unwrap();
                    }
                    8 => {
                        backup
                            .abort(
                                op(operation),
                                &primary_snapshot(),
                                writing_id,
                                lowered,
                                at(now),
                            )
                            .unwrap();
                    }
                    _ => {
                        backup
                            .disable(
                                op(operation),
                                &primary_snapshot(),
                                disable_grant(op(operation), now),
                                presenter_session_binding(),
                                lowered,
                                sensitive_policy(),
                                at(now),
                            )
                            .unwrap();
                    }
                }
            } else if let Some((pin_snapshot, pin_device, _)) = pin
                && choice < 3
            {
                let snapshot = if pin_device == primary() {
                    primary_snapshot()
                } else {
                    secondary_snapshot()
                };
                if choice == 0 {
                    match backup.complete_restore(
                        op(operation),
                        &snapshot,
                        restore_completion(&backup, op(operation), pin_device, pin_snapshot, now),
                        lowered,
                        at(now),
                    ) {
                        Ok(_) => {}
                        Err(VaultBackupError::RestoreSnapshotSuperseded) => {
                            backup
                                .abort_restore(
                                    op(operation),
                                    &snapshot,
                                    pin_snapshot,
                                    lowered,
                                    at(now),
                                )
                                .unwrap();
                        }
                        Err(error) => panic!("complete_restore: {error:?}"),
                    }
                } else {
                    backup
                        .abort_restore(op(operation), &snapshot, pin_snapshot, lowered, at(now))
                        .unwrap();
                }
            } else if !enabled {
                backup
                    .configure(
                        op(operation),
                        &primary_snapshot(),
                        settings(),
                        lowered,
                        at(now),
                    )
                    .unwrap();
            } else if (failed.is_some() || prune_pending.is_some())
                && (choice < 5 || backup.snapshots().len() >= 3)
            {
                if backup.snapshots().len() >= 3 {
                    // Đầy trần mà còn entry dọn được: không thoát,
                    // phải cleanup trước.
                    snapshot_raw += 1;
                    assert_eq!(
                        backup.start(
                            op(operation),
                            &primary_snapshot(),
                            snap(snapshot_raw),
                            BackupNetworkObservation::Wifi,
                            lowered,
                            at(now)
                        ),
                        Err(VaultBackupError::TrackedSnapshotLimit)
                    );
                    blocked_probes += 1;
                    operation += 1;
                }
                let (target, sequence, kind) = match (failed, prune_pending) {
                    (Some((id, sequence)), Some(_)) if next_rand() % 2 == 0 => {
                        (id, sequence, BackupCleanupKind::IncompleteCleanup)
                    }
                    (_, Some((id, sequence))) => {
                        (id, sequence, BackupCleanupKind::PrunedSnapshotDeletion)
                    }
                    (Some((id, sequence)), None) => {
                        (id, sequence, BackupCleanupKind::IncompleteCleanup)
                    }
                    _ => unreachable!(),
                };
                let assertion =
                    cleanup_assertion(&backup, op(operation), target, sequence, kind, now);
                backup
                    .confirm_cleanup(
                        op(operation),
                        &system_snapshot(),
                        assertion,
                        lowered,
                        at(now),
                    )
                    .unwrap();
                cleanups += 1;
                let retry = cleanup_assertion(&backup, op(operation), target, sequence, kind, now);
                assert_eq!(
                    backup
                        .confirm_cleanup(op(operation), &system_snapshot(), retry, lowered, at(now))
                        .unwrap(),
                    VaultBackupOutcome::AlreadyApplied
                );
            } else if pin.is_none() && choice == 9 {
                // Ghim bản Complete mới nhất (CTO D4); bản ghim
                // thành cũ và được prune bỏ qua khi bản mới hoàn tất.
                let (target, sequence) = backup
                    .latest_complete()
                    .map(|entry| (entry.id(), entry.sequence()))
                    .unwrap();
                let assertion = restore_assertion(
                    &backup,
                    op(operation),
                    secondary(),
                    target,
                    sequence,
                    RestoreKeyKind::RecoveryKey,
                    now,
                );
                backup
                    .begin_restore(
                        op(operation),
                        &secondary_snapshot(),
                        assertion,
                        1,
                        lowered,
                        at(now),
                    )
                    .unwrap();
            } else if choice == 8 {
                backup
                    .disable(
                        op(operation),
                        &primary_snapshot(),
                        disable_grant(op(operation), now),
                        presenter_session_binding(),
                        lowered,
                        sensitive_policy(),
                        at(now),
                    )
                    .unwrap();
            } else if choice == 7 {
                let generation = backup.generation();
                assert_eq!(
                    backup
                        .observe_time(op(operation), &system_snapshot(), lowered, at(now))
                        .unwrap(),
                    VaultBackupOutcome::NoChange
                );
                assert_eq!(backup.generation(), generation);
            } else {
                // Enabled, không Writing, và (không entry dọn được
                // hoặc còn dưới trần): start luôn qua — thường
                // hoặc đường thoát — không brick.
                if backup.snapshots().len() >= 3 {
                    escape_starts += 1;
                    assert_eq!(failed_count(&backup), 0);
                    assert_eq!(prune_pending_count(&backup), 0);
                    assert!(backup.complete_count() > 2);
                }
                snapshot_raw += 1;
                backup
                    .start(
                        op(operation),
                        &primary_snapshot(),
                        snap(snapshot_raw),
                        BackupNetworkObservation::Wifi,
                        lowered,
                        at(now),
                    )
                    .unwrap();
                // Thử lại exact start thoát/thường + xung đột trục.
                assert_eq!(
                    backup
                        .start(
                            op(operation),
                            &primary_snapshot(),
                            snap(snapshot_raw),
                            BackupNetworkObservation::Wifi,
                            lowered,
                            at(now)
                        )
                        .unwrap(),
                    VaultBackupOutcome::AlreadyApplied
                );
                assert_eq!(
                    backup.start(
                        op(operation),
                        &primary_snapshot(),
                        snap(snapshot_raw + 1000),
                        BackupNetworkObservation::Wifi,
                        lowered,
                        at(now)
                    ),
                    Err(VaultBackupError::OperationConflict)
                );
            }
            // Bất biến sau mỗi bước dưới chính sách hạ cố định.
            assert!(backup.snapshots().len() <= 4, "step {step}");
            assert!(backup.complete_count() >= 2, "step {step}");
            assert!(backup.complete_count() <= 3, "step {step}");
            assert!(
                backup
                    .snapshots()
                    .iter()
                    .filter(|entry| matches!(entry.state(), VaultSnapshotState::Writing { .. }))
                    .count()
                    <= 1,
                "step {step}"
            );
            if let Some(writing) = backup.writing() {
                assert_eq!(
                    writing.sequence() + 1,
                    backup.next_sequence(),
                    "step {step}"
                );
            }
            let latest_sequence = backup.latest_complete().unwrap().sequence();
            assert!(
                backup.snapshots().iter().all(|entry| {
                    !matches!(entry.state(), VaultSnapshotState::PrunePending { .. })
                        || entry.sequence() < latest_sequence
                }),
                "step {step}"
            );
            if let Some(pin) = backup.restore_pin() {
                assert!(matches!(
                    backup.entry(pin.snapshot_id()).unwrap().state(),
                    VaultSnapshotState::Complete { .. }
                ));
            }
            assert!(
                backup
                    .snapshots()
                    .windows(2)
                    .all(|pair| pair[0].sequence() < pair[1].sequence()),
                "step {step}"
            );
            assert!(
                backup.generation() == generation_before
                    || backup.generation() == generation_before + 1,
                "step {step}"
            );
            rehydrate_ok(&backup, lowered);
            if step % 17 == 0 {
                rehydrate_ok(&backup, min5);
            }
        }
        assert!(escape_starts >= 1, "escape starts: {escape_starts}");
        assert!(blocked_probes >= 1, "blocked probes: {blocked_probes}");
        assert!(completes >= 5, "completes: {completes}");
        assert!(cleanups >= 5, "cleanups: {cleanups}");
    }

    #[test]
    fn security_poc_disable_attacker_matrix_pending_and_writing_keeps_complete_pin() {
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 1);
        let assertion = restore_assertion(
            &backup,
            op(12),
            secondary(),
            snap(1),
            1,
            RestoreKeyKind::RecoveryKey,
            1040,
        );
        backup
            .begin_restore(
                op(12),
                &secondary_snapshot(),
                assertion,
                1,
                policy(),
                at(1040),
            )
            .unwrap();
        backup
            .start(
                op(13),
                &primary_snapshot(),
                snap(2),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1050),
            )
            .unwrap();
        // Kẻ chiếm email/OTP/passkey, thiết bị phụ, khóa khôi phục
        // hay phương thức Unknown đều không mint được grant tắt.
        for (trust, session, device, method) in [
            (
                DeviceTrustState::Untrusted,
                SessionAuthentication::OtpOnly,
                None,
                ReauthenticationMethod::VaultPassword,
            ),
            (
                DeviceTrustState::Untrusted,
                SessionAuthentication::PasskeyOnly,
                Some(secondary()),
                ReauthenticationMethod::VaultPassword,
            ),
            (
                DeviceTrustState::TrustedSecondary,
                SessionAuthentication::TrustedDevice,
                Some(secondary()),
                ReauthenticationMethod::VaultPassword,
            ),
            (
                DeviceTrustState::TrustedPrimary,
                SessionAuthentication::TrustedDevice,
                Some(primary()),
                ReauthenticationMethod::RecoveryKey,
            ),
            (
                DeviceTrustState::TrustedPrimary,
                SessionAuthentication::TrustedDevice,
                Some(primary()),
                ReauthenticationMethod::Unknown,
            ),
        ] {
            let context = SensitiveActionContext {
                account_id: account(),
                account_state: AccountState::Active,
                device_id: device,
                device_trust: trust,
                session_authentication: session,
                restriction: AccountRestriction::None,
            };
            let evidence = VerifiedReauthentication::from_server_verification_with_binding(
                account(),
                device,
                id(op(90).as_uuid().as_u128(), SensitiveOperationId::from_uuid),
                SensitiveAction::DisableBackup,
                method,
                at(1200),
                at(1300),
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
                    SensitiveAction::DisableBackup,
                    Some(evidence),
                    sensitive_policy(),
                    at(1200),
                )
                .is_err(),
                "{trust:?} {session:?} {method:?} must not mint DisableBackup"
            );
        }
        // Grant transplant mọi trục: action khác, tài khoản khác,
        // UUID thao tác khác, snapshot thiết bị phụ.
        let grant = grant_axes(
            op(91),
            account(),
            primary(),
            SensitiveAction::DeleteAccount,
            ReauthenticationMethod::VaultPassword,
            1200,
            1300,
            1200,
        );
        assert_eq!(
            backup.disable(
                op(91),
                &primary_snapshot(),
                grant,
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1200)
            ),
            Err(VaultBackupError::GrantMismatch)
        );
        let grant = grant_axes(
            op(92),
            other_account(),
            primary(),
            SensitiveAction::DisableBackup,
            ReauthenticationMethod::VaultPassword,
            1200,
            1300,
            1200,
        );
        assert_eq!(
            backup.disable(
                op(92),
                &primary_snapshot(),
                grant,
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1200)
            ),
            Err(VaultBackupError::GrantMismatch)
        );
        assert_eq!(
            backup.disable(
                op(94),
                &primary_snapshot(),
                disable_grant(op(93), 1200),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1200)
            ),
            Err(VaultBackupError::GrantMismatch)
        );
        assert_eq!(
            backup.disable(
                op(95),
                &secondary_snapshot(),
                disable_grant(op(95), 1200),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1200)
            ),
            Err(VaultBackupError::DeviceNotPrimary)
        );
        assert!(matches!(backup.state(), VaultBackupState::Enabled { .. }));
        assert!(backup.has_writing());
        assert_eq!(backup.complete_count(), 1);
        assert!(backup.restore_pin().is_some());
        // Chờ đổi email mất email cũ do thiết bị khác khởi tạo:
        // cấu hình/bắt đầu/khôi phục chặn fail-closed, tắt §4.4 từ
        // thiết bị chính khác phía khởi tạo vẫn qua nhưng không đụng
        // bản Complete/pin/cấu hình, chỉ hủy bản Writing.
        let pending = snapshot_with(
            AccountState::Active,
            Some(primary()),
            DeviceTrustState::TrustedPrimary,
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Known(Some(secondary())),
            },
        );
        let mut moved = settings();
        moved.destination = other_destination();
        assert_eq!(
            backup.configure(op(96), &pending, moved, policy(), at(1210)),
            Err(VaultBackupError::AccountRestricted)
        );
        assert_eq!(
            backup.start(
                op(96),
                &pending,
                snap(3),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1210)
            ),
            Err(VaultBackupError::AccountRestricted)
        );
        let assertion = restore_assertion(
            &backup,
            op(96),
            primary(),
            snap(1),
            1,
            RestoreKeyKind::VaultPassword,
            1210,
        );
        assert_eq!(
            backup.begin_restore(op(96), &pending, assertion, 1, policy(), at(1210)),
            Err(VaultBackupError::AccountRestricted)
        );
        let outcome = backup
            .disable(
                op(97),
                &pending,
                disable_grant(op(97), 1220),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1220),
            )
            .unwrap();
        assert_eq!(
            effects_of(outcome),
            vec![
                VaultBackupEffect::Audit(VaultBackupAuditKind::Disabled),
                VaultBackupEffect::CancelScheduledBackup,
                VaultBackupEffect::CleanupIncompleteSnapshot {
                    snapshot_id: snap(2),
                    sequence: 2,
                },
                VaultBackupEffect::NotifyOwnerSecurityEvent(
                    VaultBackupNotificationKind::BackupDisabled
                ),
            ]
        );
        assert_eq!(backup.complete_count(), 1);
        assert_eq!(backup.settings(), Some(settings()));
        assert_eq!(
            backup.restore_pin().map(|pin| pin.snapshot_id()),
            Some(snap(1))
        );
        assert!(matches!(
            backup
                .snapshots()
                .iter()
                .find(|entry| entry.id() == snap(2))
                .map(|entry| entry.state()),
            Some(VaultSnapshotState::Failed {
                cause: SnapshotFailureCause::CancelledByDisable,
                ..
            })
        ));
    }

    #[test]
    fn security_poc_assertion_transplant_replay_and_cleanup_restore_axes() {
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 2);
        backup
            .start(
                op(12),
                &primary_snapshot(),
                snap(2),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1040),
            )
            .unwrap();
        let generation = backup.generation();
        // Transplant khẳng định hoàn tất: tài khoản/thiết bị/ảnh
        // chụp/sequence/thao tác/generation/format tụt/bytes-format 0.
        for (assertion, expected) in [
            (
                VerifiedBackupCompletionAssertion::from_server_verification(
                    other_account(),
                    primary(),
                    snap(2),
                    2,
                    4096,
                    2,
                    op(13),
                    generation,
                    at(1045),
                    at(1145),
                ),
                VaultBackupError::AssertionMismatch,
            ),
            (
                VerifiedBackupCompletionAssertion::from_server_verification(
                    account(),
                    secondary(),
                    snap(2),
                    2,
                    4096,
                    2,
                    op(13),
                    generation,
                    at(1045),
                    at(1145),
                ),
                VaultBackupError::AssertionMismatch,
            ),
            (
                VerifiedBackupCompletionAssertion::from_server_verification(
                    account(),
                    primary(),
                    snap(1),
                    1,
                    4096,
                    2,
                    op(13),
                    generation,
                    at(1045),
                    at(1145),
                ),
                VaultBackupError::AssertionMismatch,
            ),
            (
                VerifiedBackupCompletionAssertion::from_server_verification(
                    account(),
                    primary(),
                    snap(2),
                    1,
                    4096,
                    2,
                    op(13),
                    generation,
                    at(1045),
                    at(1145),
                ),
                VaultBackupError::AssertionMismatch,
            ),
            (
                VerifiedBackupCompletionAssertion::from_server_verification(
                    account(),
                    primary(),
                    snap(2),
                    2,
                    4096,
                    2,
                    op(99),
                    generation,
                    at(1045),
                    at(1145),
                ),
                VaultBackupError::AssertionMismatch,
            ),
            (
                VerifiedBackupCompletionAssertion::from_server_verification(
                    account(),
                    primary(),
                    snap(2),
                    2,
                    4096,
                    2,
                    op(13),
                    generation + 1,
                    at(1045),
                    at(1145),
                ),
                VaultBackupError::SnapshotMismatch,
            ),
            (
                VerifiedBackupCompletionAssertion::from_server_verification(
                    account(),
                    primary(),
                    snap(2),
                    2,
                    4096,
                    1,
                    op(13),
                    generation,
                    at(1045),
                    at(1145),
                ),
                VaultBackupError::FormatDowngrade,
            ),
            (
                VerifiedBackupCompletionAssertion::from_server_verification(
                    account(),
                    primary(),
                    snap(2),
                    2,
                    0,
                    2,
                    op(13),
                    generation,
                    at(1045),
                    at(1145),
                ),
                VaultBackupError::InvalidPhase,
            ),
            (
                VerifiedBackupCompletionAssertion::from_server_verification(
                    account(),
                    primary(),
                    snap(2),
                    2,
                    4096,
                    0,
                    op(13),
                    generation,
                    at(1045),
                    at(1145),
                ),
                VaultBackupError::InvalidPhase,
            ),
        ] {
            assert_eq!(
                backup.complete(op(13), &system_snapshot(), assertion, policy(), at(1045)),
                Err(expected)
            );
        }
        assert_eq!(backup.generation(), generation);
        assert!(backup.has_writing());
        let assertion = completion_assertion(&backup, op(20), snap(2), 2, 2, 1050);
        backup
            .complete(op(20), &system_snapshot(), assertion, policy(), at(1050))
            .unwrap();
        // Thử lại exact nhận AlreadyApplied; tráo bytes/format/thiết
        // bị cùng UUID là xung đột, không prune/hiệu ứng lần hai.
        let assertion = completion_assertion(&backup, op(20), snap(2), 2, 2, 1060);
        assert_eq!(
            backup
                .complete(op(20), &system_snapshot(), assertion, policy(), at(1060))
                .unwrap(),
            VaultBackupOutcome::AlreadyApplied
        );
        for assertion in [
            VerifiedBackupCompletionAssertion::from_server_verification(
                account(),
                primary(),
                snap(2),
                2,
                8192,
                2,
                op(20),
                backup.generation(),
                at(1060),
                at(1160),
            ),
            VerifiedBackupCompletionAssertion::from_server_verification(
                account(),
                primary(),
                snap(2),
                2,
                4096,
                3,
                op(20),
                backup.generation(),
                at(1060),
                at(1160),
            ),
            VerifiedBackupCompletionAssertion::from_server_verification(
                account(),
                secondary(),
                snap(2),
                2,
                4096,
                2,
                op(20),
                backup.generation(),
                at(1060),
                at(1160),
            ),
        ] {
            assert_eq!(
                backup.complete(op(20), &system_snapshot(), assertion, policy(), at(1060)),
                Err(VaultBackupError::OperationConflict)
            );
        }
        // Replay sau thao tác chen giữa: generation fence chặn.
        let generation_before_configure = backup.generation();
        let mut manual = settings();
        manual.mode = BackupMode::Manual;
        backup
            .configure(op(21), &primary_snapshot(), manual, policy(), at(1070))
            .unwrap();
        let replay = VerifiedBackupCompletionAssertion::from_server_verification(
            account(),
            primary(),
            snap(2),
            2,
            4096,
            2,
            op(20),
            generation_before_configure,
            at(1080),
            at(1180),
        );
        assert_eq!(
            backup.complete(op(20), &system_snapshot(), replay, policy(), at(1080)),
            Err(VaultBackupError::SnapshotMismatch)
        );
        // Dọn dẹp: tráo loại, dọn bản Complete, tráo sequence/tài khoản.
        complete_one(&mut backup, 30, 3, 1090, 2);
        for (assertion, expected) in [
            (
                cleanup_assertion(
                    &backup,
                    op(35),
                    snap(1),
                    1,
                    BackupCleanupKind::IncompleteCleanup,
                    1105,
                ),
                VaultBackupError::InvalidPhase,
            ),
            (
                cleanup_assertion(
                    &backup,
                    op(36),
                    snap(2),
                    2,
                    BackupCleanupKind::PrunedSnapshotDeletion,
                    1105,
                ),
                VaultBackupError::InvalidPhase,
            ),
            (
                BackupCleanupAssertion::from_server_verification(
                    account(),
                    snap(1),
                    2,
                    BackupCleanupKind::PrunedSnapshotDeletion,
                    op(37),
                    backup.generation(),
                    at(1105),
                    at(1205),
                ),
                VaultBackupError::AssertionMismatch,
            ),
            (
                BackupCleanupAssertion::from_server_verification(
                    other_account(),
                    snap(1),
                    1,
                    BackupCleanupKind::PrunedSnapshotDeletion,
                    op(38),
                    backup.generation(),
                    at(1105),
                    at(1205),
                ),
                VaultBackupError::AssertionMismatch,
            ),
        ] {
            let operation = assertion.operation_id();
            assert_eq!(
                backup.confirm_cleanup(
                    operation,
                    &system_snapshot(),
                    assertion,
                    policy(),
                    at(1105)
                ),
                Err(expected)
            );
        }
        assert_eq!(backup.complete_count(), 2);
        // Khôi phục: bản PrunePending, format mới hơn trần ứng dụng,
        // thiết bị khẳng định lệch snapshot đều bị chặn.
        let assertion = restore_assertion(
            &backup,
            op(39),
            primary(),
            snap(1),
            1,
            RestoreKeyKind::VaultPassword,
            1110,
        );
        assert_eq!(
            backup.begin_restore(
                op(39),
                &primary_snapshot(),
                assertion,
                2,
                policy(),
                at(1110)
            ),
            Err(VaultBackupError::InvalidPhase)
        );
        let assertion = restore_assertion(
            &backup,
            op(39),
            primary(),
            snap(3),
            3,
            RestoreKeyKind::VaultPassword,
            1110,
        );
        assert_eq!(
            backup.begin_restore(
                op(39),
                &primary_snapshot(),
                assertion,
                1,
                policy(),
                at(1110)
            ),
            Err(VaultBackupError::FormatUnsupported)
        );
        let assertion = restore_assertion(
            &backup,
            op(39),
            secondary(),
            snap(3),
            3,
            RestoreKeyKind::RecoveryKey,
            1110,
        );
        assert_eq!(
            backup.begin_restore(
                op(39),
                &primary_snapshot(),
                assertion,
                2,
                policy(),
                at(1110)
            ),
            Err(VaultBackupError::AssertionMismatch)
        );
        let assertion = restore_assertion(
            &backup,
            op(40),
            secondary(),
            snap(3),
            3,
            RestoreKeyKind::RecoveryKey,
            1110,
        );
        backup
            .begin_restore(
                op(40),
                &secondary_snapshot(),
                assertion,
                2,
                policy(),
                at(1110),
            )
            .unwrap();
        let generation_at_begin = backup.generation();
        let assertion = restore_assertion(
            &backup,
            op(40),
            secondary(),
            snap(3),
            3,
            RestoreKeyKind::RecoveryKey,
            1115,
        );
        assert_eq!(
            backup
                .begin_restore(
                    op(40),
                    &secondary_snapshot(),
                    assertion,
                    2,
                    policy(),
                    at(1115)
                )
                .unwrap(),
            VaultBackupOutcome::AlreadyApplied
        );
        // Tráo loại khóa/trần format/thiết bị ở thử lại là xung đột.
        let assertion = restore_assertion(
            &backup,
            op(40),
            secondary(),
            snap(3),
            3,
            RestoreKeyKind::VaultPassword,
            1115,
        );
        assert_eq!(
            backup.begin_restore(
                op(40),
                &secondary_snapshot(),
                assertion,
                2,
                policy(),
                at(1115)
            ),
            Err(VaultBackupError::OperationConflict)
        );
        let assertion = restore_assertion(
            &backup,
            op(40),
            secondary(),
            snap(3),
            3,
            RestoreKeyKind::RecoveryKey,
            1115,
        );
        assert_eq!(
            backup.begin_restore(
                op(40),
                &secondary_snapshot(),
                assertion,
                3,
                policy(),
                at(1115)
            ),
            Err(VaultBackupError::OperationConflict)
        );
        assert_eq!(
            backup.complete_restore(
                op(41),
                &primary_snapshot(),
                restore_completion(&backup, op(41), primary(), snap(3), 1120),
                policy(),
                at(1120)
            ),
            Err(VaultBackupError::AssertionMismatch)
        );
        backup
            .complete_restore(
                op(41),
                &secondary_snapshot(),
                restore_completion(&backup, op(41), secondary(), snap(3), 1120),
                policy(),
                at(1120),
            )
            .unwrap();
        // Replay khẳng định khóa sau khi pin đã gỡ + generation tiến.
        let replay = VerifiedRestoreKeyAssertion::from_server_verification(
            account(),
            secondary(),
            snap(3),
            3,
            RestoreKeyKind::RecoveryKey,
            op(40),
            generation_at_begin,
            at(1130),
            at(1230),
        );
        assert_eq!(
            backup.begin_restore(op(40), &secondary_snapshot(), replay, 2, policy(), at(1130)),
            Err(VaultBackupError::SnapshotMismatch)
        );
        assert!(backup.restore_pin().is_none());
    }

    #[test]
    fn security_poc_prune_pin_skip_failed_interleave_watermark_never_below_floor() {
        let mut backup = enabled();
        backup
            .start(
                op(10),
                &primary_snapshot(),
                snap(1),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1020),
            )
            .unwrap();
        backup
            .fail(
                op(11),
                &system_snapshot(),
                snap(1),
                SnapshotFailureCause::UploadInterrupted,
                policy(),
                at(1030),
            )
            .unwrap();
        complete_one(&mut backup, 12, 2, 1040, 1);
        // Ghim bản Complete mới nhất (2) trước khi bản 3/4 hoàn
        // tất biến nó thành bản ghim bị prune bỏ qua (CTO D4).
        let assertion = restore_assertion(
            &backup,
            op(20),
            secondary(),
            snap(2),
            2,
            RestoreKeyKind::RecoveryKey,
            1065,
        );
        backup
            .begin_restore(
                op(20),
                &secondary_snapshot(),
                assertion,
                1,
                policy(),
                at(1065),
            )
            .unwrap();
        complete_one(&mut backup, 14, 3, 1070, 1);
        // Hoàn tất bản 4: ghim bản 2 bị bỏ qua, bản 3 PrunePending,
        // sàn Complete chưa đánh dấu vẫn đúng 2, bản mới nhất an toàn.
        complete_one(&mut backup, 22, 4, 1090, 1);
        assert_eq!(backup.complete_count(), 2);
        assert_eq!(
            backup.latest_complete().map(|entry| entry.id()),
            Some(snap(4))
        );
        assert!(matches!(
            backup
                .snapshots()
                .iter()
                .find(|entry| entry.id() == snap(3))
                .map(|entry| entry.state()),
            Some(VaultSnapshotState::PrunePending { .. })
        ));
        // Prune-confirm bản 3 khi bản Failed 1 còn lại: watermark
        // không nhảy qua entry chặn; dọn Failed cũng không tự tiến.
        let assertion = cleanup_assertion(
            &backup,
            op(30),
            snap(3),
            3,
            BackupCleanupKind::PrunedSnapshotDeletion,
            1110,
        );
        backup
            .confirm_cleanup(op(30), &system_snapshot(), assertion, policy(), at(1110))
            .unwrap();
        assert_eq!(backup.pruned_through_sequence(), 0);
        let assertion = cleanup_assertion(
            &backup,
            op(31),
            snap(1),
            1,
            BackupCleanupKind::IncompleteCleanup,
            1120,
        );
        backup
            .confirm_cleanup(op(31), &system_snapshot(), assertion, policy(), at(1120))
            .unwrap();
        assert_eq!(backup.pruned_through_sequence(), 0);
        // Bản 5 prune bản 4 (ghim 2 vẫn bỏ qua); confirm bản 4 chỉ
        // tiến watermark tới 1 vì bản ghim 2 còn hiện diện.
        complete_one(&mut backup, 32, 5, 1130, 1);
        assert_eq!(backup.complete_count(), 2);
        let assertion = cleanup_assertion(
            &backup,
            op(40),
            snap(4),
            4,
            BackupCleanupKind::PrunedSnapshotDeletion,
            1150,
        );
        backup
            .confirm_cleanup(op(40), &system_snapshot(), assertion, policy(), at(1150))
            .unwrap();
        assert_eq!(backup.pruned_through_sequence(), 1);
        // Pin bản 2 đã bị bản 5 complete vượt: gỡ bằng abort.
        backup
            .abort_restore(op(41), &secondary_snapshot(), snap(2), policy(), at(1160))
            .unwrap();
        // Gỡ ghim xong bản 6 mới prune được bản 2; confirm tiến
        // watermark qua tiền tố trống 2..=4, dừng ở bản 5 còn giữ.
        complete_one(&mut backup, 42, 6, 1170, 1);
        assert_eq!(backup.complete_count(), 2);
        let assertion = cleanup_assertion(
            &backup,
            op(50),
            snap(2),
            2,
            BackupCleanupKind::PrunedSnapshotDeletion,
            1190,
        );
        backup
            .confirm_cleanup(op(50), &system_snapshot(), assertion, policy(), at(1190))
            .unwrap();
        assert_eq!(backup.pruned_through_sequence(), 4);
        assert_eq!(backup.complete_count(), 2);
        assert_eq!(
            backup.latest_complete().map(|entry| entry.id()),
            Some(snap(6))
        );
        // Bản đã prune/dọn không hồi sinh qua khôi phục hay tái dùng
        // định danh ngay sau thao tác dọn; sequence không tái dùng.
        let assertion = restore_assertion(
            &backup,
            op(51),
            primary(),
            snap(2),
            2,
            RestoreKeyKind::RecoveryKey,
            1200,
        );
        assert_eq!(
            backup.begin_restore(
                op(51),
                &primary_snapshot(),
                assertion,
                1,
                policy(),
                at(1200)
            ),
            Err(VaultBackupError::InvalidPhase)
        );
        assert_eq!(
            backup.start(
                op(52),
                &primary_snapshot(),
                snap(2),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1210)
            ),
            Err(VaultBackupError::SnapshotIdReused)
        );
        assert_eq!(backup.next_sequence(), 7);
    }

    #[test]
    fn security_poc_rehydrate_resurrect_rollback_and_destination_transplant() {
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 1);
        complete_one(&mut backup, 12, 2, 1040, 1);
        complete_one(&mut backup, 14, 3, 1060, 1);
        let assertion = cleanup_assertion(
            &backup,
            op(20),
            snap(1),
            1,
            BackupCleanupKind::PrunedSnapshotDeletion,
            1080,
        );
        backup
            .confirm_cleanup(op(20), &system_snapshot(), assertion, policy(), at(1080))
            .unwrap();
        assert_eq!(backup.pruned_through_sequence(), 1);
        let genuine_generation = backup.generation();
        let expected = || ExpectedVaultBackupBinding {
            account_id: account(),
            destination: Some(destination()),
            destination_kind: Some(BackupDestinationKind::GoogleDrive),
            generation: genuine_generation,
            next_sequence: 4,
            pruned_through_sequence: 1,
        };
        let resurrect = |record: &mut AccountVaultBackupRecord| {
            record.snapshots.insert(
                0,
                VaultSnapshotRecordEntry::from_storage(
                    snap(1),
                    1,
                    at(1020),
                    VaultSnapshotStateKind::Complete,
                    None,
                    Some(at(1030)),
                    Some(4096),
                    Some(1),
                    None,
                    None,
                    None,
                ),
            );
        };
        // Hồi sinh bản đã prune dưới watermark thật: InvalidRecord.
        let mut record = backup.to_record();
        resurrect(&mut record);
        assert_eq!(
            AccountVaultBackup::rehydrate(record, &expected(), policy(), at(2000)).map(|_| ()),
            Err(VaultBackupError::InvalidRecord)
        );
        // Rollback watermark trong bản ghi + fingerprint: hàng rào
        // độc lập vẫn giữ watermark thật nên SnapshotMismatch.
        let mut record = backup.to_record();
        resurrect(&mut record);
        record.pruned_through_sequence = 0;
        if let Some(last) = &mut record.last_operation {
            last.fingerprint.resulting_pruned_through_sequence = 0;
        }
        assert_eq!(
            AccountVaultBackup::rehydrate(record, &expected(), policy(), at(2000)).map(|_| ()),
            Err(VaultBackupError::SnapshotMismatch)
        );
        // Rollback next_sequence/generation, transplant đích và sửa
        // fingerprint resulting_generation đều bị hàng rào/sàn chặn.
        let mut record = backup.to_record();
        record.next_sequence = 3;
        if let Some(last) = &mut record.last_operation {
            last.fingerprint.resulting_next_sequence = 3;
        }
        assert_eq!(
            AccountVaultBackup::rehydrate(record, &expected(), policy(), at(2000)).map(|_| ()),
            Err(VaultBackupError::SnapshotMismatch)
        );
        let mut record = backup.to_record();
        record.generation += 1;
        assert_eq!(
            AccountVaultBackup::rehydrate(record, &expected(), policy(), at(2000)).map(|_| ()),
            Err(VaultBackupError::SnapshotMismatch)
        );
        let mut record = backup.to_record();
        if let Some(settings) = &mut record.settings {
            settings.destination = other_destination();
        }
        assert_eq!(
            AccountVaultBackup::rehydrate(record, &expected(), policy(), at(2000)).map(|_| ()),
            Err(VaultBackupError::SnapshotMismatch)
        );
        let mut record = backup.to_record();
        if let Some(last) = &mut record.last_operation {
            last.fingerprint.resulting_generation -= 1;
        }
        assert_eq!(
            AccountVaultBackup::rehydrate(record, &expected(), policy(), at(2000)).map(|_| ()),
            Err(VaultBackupError::InvalidRecord)
        );
        // Pin bịa trỏ bản PrunePending không dựng lại được.
        let mut pending_backup = enabled();
        complete_one(&mut pending_backup, 10, 1, 1020, 1);
        complete_one(&mut pending_backup, 12, 2, 1040, 1);
        complete_one(&mut pending_backup, 14, 3, 1060, 1);
        let mut record = pending_backup.to_record();
        record.restore_pin = Some(VaultRestorePinRecord {
            snapshot_id: snap(1),
            sequence: 1,
            device_id: primary(),
            operation_id: op(99),
            key_kind: RestoreKeyKind::VaultPassword,
            started_at: at(1080),
        });
        let binding = expected_of(&record);
        assert_eq!(
            AccountVaultBackup::rehydrate(record, &binding, policy(), at(2000)).map(|_| ()),
            Err(VaultBackupError::InvalidRecord)
        );
    }

    #[test]
    fn security_poc_genesis_configure_destination_start_network_id_and_cap() {
        let mut backup = created();
        let mut moved = settings();
        moved.destination = other_destination();
        moved.destination_kind = BackupDestinationKind::OneDrive;
        for (snapshot, expected) in [
            (secondary_snapshot(), VaultBackupError::DeviceNotPrimary),
            (
                snapshot_with(
                    AccountState::Active,
                    None,
                    DeviceTrustState::Untrusted,
                    AccountRestriction::None,
                ),
                VaultBackupError::DeviceNotTrusted,
            ),
            (
                snapshot_with(
                    AccountState::Active,
                    Some(primary()),
                    DeviceTrustState::TrustedPrimary,
                    AccountRestriction::PendingEmailChangeWithoutOldEmail {
                        initiator: RestrictionInitiator::Unknown,
                    },
                ),
                VaultBackupError::AccountRestricted,
            ),
        ] {
            assert_eq!(
                backup.configure(op(2), &snapshot, moved, policy(), at(1010)),
                Err(expected)
            );
        }
        backup
            .configure(op(2), &primary_snapshot(), settings(), policy(), at(1010))
            .unwrap();
        // Đổi đích trước ảnh chụp đầu tiên được; sau một bản Failed
        // (kể cả đã dọn sạch) đích bất biến vĩnh viễn.
        backup
            .configure(op(3), &primary_snapshot(), moved, policy(), at(1020))
            .unwrap();
        backup
            .start(
                op(4),
                &primary_snapshot(),
                snap(1),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1030),
            )
            .unwrap();
        backup
            .fail(
                op(5),
                &system_snapshot(),
                snap(1),
                SnapshotFailureCause::ProviderUnavailable,
                policy(),
                at(1040),
            )
            .unwrap();
        assert_eq!(
            backup.configure(op(6), &primary_snapshot(), settings(), policy(), at(1050)),
            Err(VaultBackupError::DestinationImmutable)
        );
        let assertion = cleanup_assertion(
            &backup,
            op(7),
            snap(1),
            1,
            BackupCleanupKind::IncompleteCleanup,
            1060,
        );
        backup
            .confirm_cleanup(op(7), &system_snapshot(), assertion, policy(), at(1060))
            .unwrap();
        assert_eq!(
            backup.configure(op(8), &primary_snapshot(), settings(), policy(), at(1070)),
            Err(VaultBackupError::DestinationImmutable)
        );
        // Hai Writing, mạng sai và tái dùng định danh đều bị chặn.
        let mut cellular = moved;
        cellular.mode = BackupMode::Manual;
        cellular.network = BackupNetworkPolicy::CellularAllowed;
        backup
            .configure(op(9), &primary_snapshot(), cellular, policy(), at(1080))
            .unwrap();
        backup
            .start(
                op(10),
                &primary_snapshot(),
                snap(2),
                BackupNetworkObservation::Cellular,
                policy(),
                at(1090),
            )
            .unwrap();
        assert_eq!(
            backup.start(
                op(11),
                &primary_snapshot(),
                snap(3),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1100)
            ),
            Err(VaultBackupError::WritingInProgress)
        );
        backup
            .abort(op(12), &primary_snapshot(), snap(2), policy(), at(1110))
            .unwrap();
        let mut wifi_only = cellular;
        wifi_only.network = BackupNetworkPolicy::WifiOnly;
        backup
            .configure(op(13), &primary_snapshot(), wifi_only, policy(), at(1120))
            .unwrap();
        for network in [
            BackupNetworkObservation::Cellular,
            BackupNetworkObservation::Unknown,
        ] {
            assert_eq!(
                backup.start(
                    op(14),
                    &primary_snapshot(),
                    snap(3),
                    network,
                    policy(),
                    at(1130)
                ),
                Err(VaultBackupError::NetworkNotAllowed)
            );
        }
        backup
            .start(
                op(14),
                &primary_snapshot(),
                snap(3),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1130),
            )
            .unwrap();
        let assertion = completion_assertion(&backup, op(15), snap(3), 3, 1, 1140);
        backup
            .complete(op(15), &system_snapshot(), assertion, policy(), at(1140))
            .unwrap();
        assert_eq!(
            backup.start(
                op(16),
                &primary_snapshot(),
                snap(3),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1150)
            ),
            Err(VaultBackupError::SnapshotIdReused)
        );
        // Trần theo dõi chặn DoS entry Failed; dọn một bản mở lại chỗ.
        let cap3 = VaultBackupPolicy {
            max_tracked_snapshots: 3,
            ..policy()
        };
        let mut backup = enabled();
        for raw in 1..=3_u128 {
            let start_at = 1000 + (raw as i64) * 20;
            backup
                .start(
                    op(10 + raw * 2),
                    &primary_snapshot(),
                    snap(raw),
                    BackupNetworkObservation::Wifi,
                    cap3,
                    at(start_at),
                )
                .unwrap();
            backup
                .fail(
                    op(11 + raw * 2),
                    &system_snapshot(),
                    snap(raw),
                    SnapshotFailureCause::UploadInterrupted,
                    cap3,
                    at(start_at + 10),
                )
                .unwrap();
        }
        assert_eq!(
            backup.start(
                op(20),
                &primary_snapshot(),
                snap(4),
                BackupNetworkObservation::Wifi,
                cap3,
                at(1080)
            ),
            Err(VaultBackupError::TrackedSnapshotLimit)
        );
        let assertion = cleanup_assertion(
            &backup,
            op(21),
            snap(1),
            1,
            BackupCleanupKind::IncompleteCleanup,
            1090,
        );
        backup
            .confirm_cleanup(op(21), &system_snapshot(), assertion, cap3, at(1090))
            .unwrap();
        assert!(matches!(
            backup.start(
                op(22),
                &primary_snapshot(),
                snap(4),
                BackupNetworkObservation::Wifi,
                cap3,
                at(1100)
            ),
            Ok(VaultBackupOutcome::Applied { .. })
        ));
    }

    #[test]
    fn security_poc_restore_pin_hold_observe_expiry_and_device_binding() {
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 1);
        complete_one(&mut backup, 12, 2, 1040, 1);
        let assertion = restore_assertion(
            &backup,
            op(20),
            secondary(),
            snap(2),
            2,
            RestoreKeyKind::RecoveryKey,
            1060,
        );
        backup
            .begin_restore(
                op(20),
                &secondary_snapshot(),
                assertion,
                1,
                policy(),
                at(1060),
            )
            .unwrap();
        // Máy chính không kết thúc/hủy pin của thiết bị phụ và không
        // ghim bản thứ hai trong lúc pin còn giữ.
        assert_eq!(
            backup.complete_restore(
                op(21),
                &primary_snapshot(),
                restore_completion(&backup, op(21), primary(), snap(2), 1070),
                policy(),
                at(1070)
            ),
            Err(VaultBackupError::AssertionMismatch)
        );
        assert_eq!(
            backup.abort_restore(op(21), &primary_snapshot(), snap(2), policy(), at(1070)),
            Err(VaultBackupError::InvalidPhase)
        );
        let assertion = restore_assertion(
            &backup,
            op(22),
            primary(),
            snap(1),
            1,
            RestoreKeyKind::VaultPassword,
            1070,
        );
        assert_eq!(
            backup.begin_restore(
                op(22),
                &primary_snapshot(),
                assertion,
                1,
                policy(),
                at(1070)
            ),
            Err(VaultBackupError::RestorePinActive)
        );
        // Observe chưa hết hạn là NoChange không ghi; pin quá TTL vẫn
        // chặn begin/finish tới khi observe gỡ đúng một lần.
        let generation = backup.generation();
        let last_event = backup.last_event_at();
        assert_eq!(
            backup
                .observe_time(op(23), &system_snapshot(), policy(), at(1159))
                .unwrap(),
            VaultBackupOutcome::NoChange
        );
        assert_eq!(backup.generation(), generation);
        assert_eq!(backup.last_event_at(), last_event);
        let assertion = restore_assertion(
            &backup,
            op(24),
            primary(),
            snap(1),
            1,
            RestoreKeyKind::VaultPassword,
            1159,
        );
        assert_eq!(
            backup.begin_restore(
                op(24),
                &primary_snapshot(),
                assertion,
                1,
                policy(),
                at(1159)
            ),
            Err(VaultBackupError::RestorePinActive)
        );
        assert_eq!(
            backup.complete_restore(
                op(24),
                &secondary_snapshot(),
                restore_completion(&backup, op(24), secondary(), snap(2), 1160),
                policy(),
                at(1160)
            ),
            Err(VaultBackupError::InvalidPhase)
        );
        assert!(matches!(
            backup.observe_time(op(23), &system_snapshot(), policy(), at(1160)),
            Ok(VaultBackupOutcome::Applied { .. })
        ));
        assert!(backup.restore_pin().is_none());
        assert_eq!(
            backup
                .observe_time(op(23), &system_snapshot(), policy(), at(1170))
                .unwrap(),
            VaultBackupOutcome::AlreadyApplied
        );
        let assertion = restore_assertion(
            &backup,
            op(25),
            primary(),
            snap(2),
            2,
            RestoreKeyKind::VaultPassword,
            1180,
        );
        backup
            .begin_restore(
                op(25),
                &primary_snapshot(),
                assertion,
                1,
                policy(),
                at(1180),
            )
            .unwrap();
        backup
            .abort_restore(op(26), &primary_snapshot(), snap(2), policy(), at(1190))
            .unwrap();
        assert!(backup.restore_pin().is_none());
    }

    #[test]
    fn security_poc_clock_window_overflow_caps_and_debug_public_code() {
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 1);
        backup
            .start(
                op(12),
                &primary_snapshot(),
                snap(2),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1040),
            )
            .unwrap();
        let generation = backup.generation();
        for (assertion, expected) in [
            (
                VerifiedBackupCompletionAssertion::from_server_verification(
                    account(),
                    primary(),
                    snap(2),
                    2,
                    4096,
                    1,
                    op(13),
                    generation,
                    at(i64::MIN),
                    at(i64::MAX),
                ),
                VaultBackupError::AssertionWindowTooLong,
            ),
            (
                VerifiedBackupCompletionAssertion::from_server_verification(
                    account(),
                    primary(),
                    snap(2),
                    2,
                    4096,
                    1,
                    op(13),
                    generation,
                    at(1039),
                    at(1139),
                ),
                VaultBackupError::AssertionOutsideValidityWindow,
            ),
            (
                VerifiedBackupCompletionAssertion::from_server_verification(
                    account(),
                    primary(),
                    snap(2),
                    2,
                    4096,
                    1,
                    op(13),
                    generation,
                    at(1040),
                    at(1050),
                ),
                VaultBackupError::AssertionOutsideValidityWindow,
            ),
            (
                VerifiedBackupCompletionAssertion::from_server_verification(
                    account(),
                    primary(),
                    snap(2),
                    2,
                    4096,
                    1,
                    op(13),
                    generation,
                    at(1050),
                    at(1351),
                ),
                VaultBackupError::AssertionWindowTooLong,
            ),
        ] {
            assert_eq!(
                backup.complete(op(13), &system_snapshot(), assertion, policy(), at(1050)),
                Err(expected)
            );
        }
        // Đúng trần cửa sổ được chấp nhận; clock rollback chặn cả retry.
        let assertion = VerifiedBackupCompletionAssertion::from_server_verification(
            account(),
            primary(),
            snap(2),
            2,
            4096,
            1,
            op(13),
            generation,
            at(1050),
            at(1350),
        );
        backup
            .complete(op(13), &system_snapshot(), assertion, policy(), at(1050))
            .unwrap();
        let assertion = completion_assertion(&backup, op(13), snap(2), 2, 1, 1049);
        assert_eq!(
            backup.complete(op(13), &system_snapshot(), assertion, policy(), at(1049)),
            Err(VaultBackupError::ClockRollback)
        );
        // Trần grant là trần nhỏ hơn của hai chính sách, cả hai chiều.
        let mut backup = enabled();
        let grant = grant_axes(
            op(20),
            account(),
            primary(),
            SensitiveAction::DisableBackup,
            ReauthenticationMethod::VaultPassword,
            1020,
            1220,
            1020,
        );
        let narrow_vault = VaultBackupPolicy {
            max_assertion_window_seconds: 100,
            ..policy()
        };
        assert_eq!(
            backup.disable(
                op(20),
                &primary_snapshot(),
                grant,
                presenter_session_binding(),
                narrow_vault,
                sensitive_policy(),
                at(1020)
            ),
            Err(VaultBackupError::GrantWindowTooLong)
        );
        let mut backup = enabled();
        assert_eq!(
            backup.disable(
                op(20),
                &primary_snapshot(),
                disable_grant(op(20), 1020),
                presenter_session_binding(),
                policy(),
                SensitiveActionPolicy {
                    max_reauthentication_window_secs: 50,
                },
                at(1020)
            ),
            Err(VaultBackupError::GrantWindowTooLong)
        );
        // Debug mọi kiểu mang định danh đều che; public_code/Display
        // duy nhất cho mọi biến thể lỗi, không oracle tồn tại/trạng thái.
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 1);
        let assertion = restore_assertion(
            &backup,
            op(20),
            secondary(),
            snap(1),
            1,
            RestoreKeyKind::RecoveryKey,
            1040,
        );
        backup
            .begin_restore(
                op(20),
                &secondary_snapshot(),
                assertion,
                1,
                policy(),
                at(1040),
            )
            .unwrap();
        let record = backup.to_record();
        let binding = expected_of(&record);
        let texts = [
            format!(
                "{:?}",
                completion_assertion(&backup, op(21), snap(1), 1, 1, 1050)
            ),
            format!(
                "{:?}",
                cleanup_assertion(
                    &backup,
                    op(21),
                    snap(1),
                    1,
                    BackupCleanupKind::IncompleteCleanup,
                    1050
                )
            ),
            format!(
                "{:?}",
                restore_assertion(
                    &backup,
                    op(21),
                    secondary(),
                    snap(1),
                    1,
                    RestoreKeyKind::RecoveryKey,
                    1050
                )
            ),
            format!(
                "{:?}",
                VaultBackupEffect::VaultRestoreVerified {
                    snapshot_id: snap(1),
                    sequence: 1,
                    device_id: secondary(),
                    key_kind: RestoreKeyKind::RecoveryKey,
                    begin_operation_id: op(20),
                    complete_operation_id: op(21),
                    manifest_digest: [7; 32],
                }
            ),
            format!("{:?}", VaultBackupOutcome::AlreadyApplied),
            format!("{:?}", backup.last_operation().fingerprint),
            format!("{:?}", backup.snapshots()[0]),
            format!("{:?}", backup.restore_pin().unwrap()),
            format!("{:?}", record.snapshots()[0]),
            format!("{:?}", binding),
        ];
        for text in texts {
            assert!(text.contains("(..)"), "{text}");
            assert!(!text.contains(&account().to_string()), "{text}");
            assert!(!text.contains(&destination().to_string()), "{text}");
            assert!(!text.contains(&snap(1).to_string()), "{text}");
            assert!(!text.contains(&secondary().to_string()), "{text}");
        }
        for error in [
            VaultBackupError::InvalidPolicy,
            VaultBackupError::ClockRollback,
            VaultBackupError::SnapshotMismatch,
            VaultBackupError::AccountNotActive,
            VaultBackupError::AccountStateUnknown,
            VaultBackupError::AccountRestricted,
            VaultBackupError::RestrictionUnknown,
            VaultBackupError::DeviceNotPrimary,
            VaultBackupError::DeviceNotTrusted,
            VaultBackupError::DeviceUnavailable,
            VaultBackupError::DeviceUnknown,
            VaultBackupError::OperationConflict,
            VaultBackupError::GrantMismatch,
            VaultBackupError::ObligationsMismatch,
            VaultBackupError::GrantMethodNotAllowed,
            VaultBackupError::GrantWindowTooLong,
            VaultBackupError::GrantOutsideValidityWindow,
            VaultBackupError::AssertionMismatch,
            VaultBackupError::AssertionWindowTooLong,
            VaultBackupError::AssertionOutsideValidityWindow,
            VaultBackupError::UnsupportedDestinationKind,
            VaultBackupError::DestinationImmutable,
            VaultBackupError::InvalidPhase,
            VaultBackupError::SnapshotIdReused,
            VaultBackupError::WritingInProgress,
            VaultBackupError::TrackedSnapshotLimit,
            VaultBackupError::NetworkNotAllowed,
            VaultBackupError::FormatDowngrade,
            VaultBackupError::FormatUnsupported,
            VaultBackupError::RestorePinActive,
            VaultBackupError::RestoreDataMissing,
            VaultBackupError::RestoreIntegrityMismatch,
            VaultBackupError::RestoreKeyUnavailable,
            VaultBackupError::Overflow,
            VaultBackupError::InvalidRecord,
        ] {
            assert_eq!(error.public_code(), "vault.backup_not_available");
            assert_eq!(error.to_string(), "vault backup not available");
            assert!(!format!("{error:?}").contains(&account().to_string()));
        }
    }

    #[test]
    fn security_poc_lowered_cap_escape_abort_disable_cycles_and_pin_during_writing() {
        // Recheck độc lập đường thoát trần hạ: chu kỳ abort và
        // disable-hủy bản thoát không tích lũy entry, retry thoát
        // dưới chính sách đã đổi không thêm Writing, trục Unknown/
        // tài khoản khác vẫn fail-closed ở trạng thái đủ điều kiện
        // thoát, và ghim bản cũ nhất trong lúc bản thoát đang ghi
        // vẫn giữ pin + sàn khi hoàn tất prune.
        let lowered = VaultBackupPolicy {
            min_retained_complete: 2,
            max_tracked_snapshots: 3,
            ..policy()
        };
        let min5 = VaultBackupPolicy {
            min_retained_complete: 5,
            max_tracked_snapshots: 6,
            ..policy()
        };
        let backup = complete_history(3, min5);
        let mut backup = rehydrate_ok(&backup, lowered);
        let generation = backup.generation();
        for (snapshot, expected) in [
            (
                snapshot_with(
                    AccountState::Unknown,
                    Some(primary()),
                    DeviceTrustState::TrustedPrimary,
                    AccountRestriction::None,
                ),
                VaultBackupError::AccountStateUnknown,
            ),
            (
                snapshot_with(
                    AccountState::Active,
                    Some(primary()),
                    DeviceTrustState::TrustedPrimary,
                    AccountRestriction::Unknown,
                ),
                VaultBackupError::RestrictionUnknown,
            ),
            (
                snapshot_with(
                    AccountState::Active,
                    Some(primary()),
                    DeviceTrustState::Unknown,
                    AccountRestriction::None,
                ),
                VaultBackupError::DeviceUnknown,
            ),
            (
                VaultBackupSnapshot::new(
                    other_account(),
                    AccountState::Active,
                    Some(primary()),
                    DeviceTrustState::TrustedPrimary,
                    DeviceTrustState::TrustedPrimary,
                    AccountRestriction::None,
                ),
                VaultBackupError::SnapshotMismatch,
            ),
        ] {
            assert_eq!(
                backup.start(
                    op(20),
                    &snapshot,
                    snap(4),
                    BackupNetworkObservation::Wifi,
                    lowered,
                    at(1100)
                ),
                Err(expected)
            );
            assert_eq!(backup.generation(), generation);
            assert_eq!(backup.snapshots().len(), 3);
        }
        // Thoát + retry exact dưới chính sách mà điều kiện thoát
        // không còn đúng (sàn 3/trần 4): AlreadyApplied, không
        // Writing thứ hai; khác mạng cùng thao tác là xung đột;
        // máy phụ retry bị thẩm quyền chặn trước nhận diện retry.
        backup
            .start(
                op(21),
                &primary_snapshot(),
                snap(4),
                BackupNetworkObservation::Wifi,
                lowered,
                at(1100),
            )
            .unwrap();
        assert_eq!(backup.snapshots().len(), 4);
        let raised = VaultBackupPolicy {
            min_retained_complete: 3,
            max_tracked_snapshots: 4,
            ..policy()
        };
        assert_eq!(
            backup
                .start(
                    op(21),
                    &primary_snapshot(),
                    snap(4),
                    BackupNetworkObservation::Wifi,
                    raised,
                    at(1105)
                )
                .unwrap(),
            VaultBackupOutcome::AlreadyApplied
        );
        assert_eq!(
            backup.start(
                op(21),
                &primary_snapshot(),
                snap(4),
                BackupNetworkObservation::Cellular,
                lowered,
                at(1105)
            ),
            Err(VaultBackupError::OperationConflict)
        );
        assert_eq!(
            backup.start(
                op(21),
                &secondary_snapshot(),
                snap(4),
                BackupNetworkObservation::Wifi,
                lowered,
                at(1105)
            ),
            Err(VaultBackupError::DeviceNotPrimary)
        );
        assert_eq!(backup.snapshots().len(), 4);
        // Chu kỳ abort: bản thoát thành Failed, start kế bị chặn
        // tới khi dọn, tập theo dõi không vượt lịch sử + 1.
        backup
            .abort(op(22), &primary_snapshot(), snap(4), lowered, at(1110))
            .unwrap();
        assert!(matches!(
            backup.entry(snap(4)).unwrap().state(),
            VaultSnapshotState::Failed {
                cause: SnapshotFailureCause::AbortedByOwner,
                ..
            }
        ));
        assert_eq!(
            backup.start(
                op(23),
                &primary_snapshot(),
                snap(5),
                BackupNetworkObservation::Wifi,
                lowered,
                at(1120)
            ),
            Err(VaultBackupError::TrackedSnapshotLimit)
        );
        let assertion = cleanup_assertion(
            &backup,
            op(24),
            snap(4),
            4,
            BackupCleanupKind::IncompleteCleanup,
            1130,
        );
        backup
            .confirm_cleanup(op(24), &system_snapshot(), assertion, lowered, at(1130))
            .unwrap();
        assert_eq!(backup.snapshots().len(), 3);
        // Chu kỳ disable: grant exact hủy bản thoát thành Failed
        // CancelledByDisable, Complete nguyên vẹn; retry disable
        // grant tươi AlreadyApplied; bật lại vẫn cleanup-first.
        backup
            .start(
                op(25),
                &primary_snapshot(),
                snap(5),
                BackupNetworkObservation::Wifi,
                lowered,
                at(1140),
            )
            .unwrap();
        assert_eq!(backup.snapshots().len(), 4);
        backup
            .disable(
                op(26),
                &primary_snapshot(),
                disable_grant(op(26), 1150),
                presenter_session_binding(),
                lowered,
                sensitive_policy(),
                at(1150),
            )
            .unwrap();
        assert_eq!(backup.complete_count(), 3);
        assert!(matches!(
            backup.entry(snap(5)).unwrap().state(),
            VaultSnapshotState::Failed {
                cause: SnapshotFailureCause::CancelledByDisable,
                ..
            }
        ));
        assert_eq!(
            backup.start(
                op(27),
                &primary_snapshot(),
                snap(6),
                BackupNetworkObservation::Wifi,
                lowered,
                at(1160)
            ),
            Err(VaultBackupError::InvalidPhase)
        );
        assert_eq!(
            backup
                .disable(
                    op(26),
                    &primary_snapshot(),
                    disable_grant(op(26), 1160),
                    presenter_session_binding(),
                    lowered,
                    sensitive_policy(),
                    at(1160),
                )
                .unwrap(),
            VaultBackupOutcome::AlreadyApplied
        );
        backup
            .configure(op(28), &primary_snapshot(), settings(), lowered, at(1170))
            .unwrap();
        assert_eq!(
            backup.start(
                op(29),
                &primary_snapshot(),
                snap(6),
                BackupNetworkObservation::Wifi,
                lowered,
                at(1175)
            ),
            Err(VaultBackupError::TrackedSnapshotLimit)
        );
        let assertion = cleanup_assertion(
            &backup,
            op(30),
            snap(5),
            5,
            BackupCleanupKind::IncompleteCleanup,
            1180,
        );
        backup
            .confirm_cleanup(op(30), &system_snapshot(), assertion, lowered, at(1180))
            .unwrap();
        assert_eq!(backup.snapshots().len(), 3);
        // Ghim bản Complete mới nhất trong lúc bản thoát đang ghi:
        // hoàn tất prune hai bản cũ, giữ pin + bản mới nhất đúng sàn 2.
        backup
            .start(
                op(31),
                &primary_snapshot(),
                snap(6),
                BackupNetworkObservation::Wifi,
                lowered,
                at(1190),
            )
            .unwrap();
        let assertion = restore_assertion(
            &backup,
            op(32),
            secondary(),
            snap(3),
            3,
            RestoreKeyKind::RecoveryKey,
            1200,
        );
        backup
            .begin_restore(
                op(32),
                &secondary_snapshot(),
                assertion,
                1,
                lowered,
                at(1200),
            )
            .unwrap();
        let assertion = completion_assertion(&backup, op(33), snap(6), 6, 1, 1210);
        backup
            .complete(op(33), &system_snapshot(), assertion, lowered, at(1210))
            .unwrap();
        assert_eq!(backup.complete_count(), 2);
        assert_eq!(prune_pending_count(&backup), 2);
        assert_eq!(backup.latest_complete().unwrap().sequence(), 6);
        assert_eq!(backup.restore_pin().unwrap().snapshot_id(), snap(3));
        assert!(matches!(
            backup.entry(snap(3)).unwrap().state(),
            VaultSnapshotState::Complete { .. }
        ));
        rehydrate_ok(&backup, lowered);
        cleanup_all_prune_pending(&mut backup, 34, 1220, lowered);
        assert_eq!(backup.snapshots().len(), 2);
        // Pin bản 3 đã bị bản 6 complete vượt: gỡ bằng abort.
        backup
            .abort_restore(op(36), &secondary_snapshot(), snap(3), lowered, at(1250))
            .unwrap();
        assert!(backup.restore_pin().is_none());
        rehydrate_ok(&backup, lowered);
    }

    // ---- QA độc lập FR-13 (qa_*): biên ngoài Dev/Reviewer/Security ----

    type QaStateTuple = (
        u64,
        UnixSeconds,
        VaultBackupState,
        Option<BackupSettings>,
        u64,
        u64,
        Vec<(VaultSnapshotId, u64, VaultSnapshotState)>,
        Option<(
            VaultSnapshotId,
            u64,
            DeviceId,
            VaultBackupOperationId,
            UnixSeconds,
        )>,
        VaultBackupOperationId,
    );

    fn qa_tuple(backup: &AccountVaultBackup) -> QaStateTuple {
        (
            backup.generation(),
            backup.last_event_at(),
            backup.state(),
            backup.settings(),
            backup.next_sequence(),
            backup.pruned_through_sequence(),
            backup
                .snapshots()
                .iter()
                .map(|entry| (entry.id(), entry.sequence(), entry.state()))
                .collect(),
            backup.restore_pin().map(|pin| {
                (
                    pin.snapshot_id(),
                    pin.sequence(),
                    pin.device_id(),
                    pin.operation_id(),
                    pin.started_at(),
                )
            }),
            backup.last_operation().id,
        )
    }

    fn qa_rehydrate_at(
        backup: &AccountVaultBackup,
        policy: VaultBackupPolicy,
        now: i64,
    ) -> AccountVaultBackup {
        let record = backup.to_record();
        let expected = expected_of(&record);
        let restored = AccountVaultBackup::rehydrate(record, &expected, policy, at(now)).unwrap();
        assert_eq!(qa_tuple(&restored), qa_tuple(backup));
        assert_eq!(restored.created_at(), backup.created_at());
        assert_eq!(restored.account_id(), backup.account_id());
        restored
    }

    fn qa_pending_snapshot() -> VaultBackupSnapshot {
        // Chờ do thiết bị phụ khởi tạo, máy chính presenter là phía
        // khác: start vẫn chặn thô, disable qua trục khởi tạo.
        snapshot_with(
            AccountState::Active,
            Some(primary()),
            DeviceTrustState::TrustedPrimary,
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Known(Some(secondary())),
            },
        )
    }

    fn qa_disabled_with_complete() -> AccountVaultBackup {
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 1);
        backup
            .disable(
                op(20),
                &primary_snapshot(),
                disable_grant(op(20), 1040),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1040),
            )
            .unwrap();
        backup
    }

    #[test]
    fn qa_authority_precedence_and_device_id_cross_matrix() {
        // create (PrimaryBlockPending): precedence account -> restriction
        // -> trust -> device_id presence, mọi tổ hợp trục.
        let trusts = [
            (Some(primary()), DeviceTrustState::TrustedPrimary),
            (Some(secondary()), DeviceTrustState::TrustedPrimary),
            (None, DeviceTrustState::TrustedPrimary),
            (Some(secondary()), DeviceTrustState::TrustedSecondary),
            (None, DeviceTrustState::TrustedSecondary),
            (Some(primary()), DeviceTrustState::Untrusted),
            (None, DeviceTrustState::Untrusted),
            (Some(primary()), DeviceTrustState::Revoked),
            (None, DeviceTrustState::Revoked),
            (Some(primary()), DeviceTrustState::Unknown),
            (None, DeviceTrustState::Unknown),
        ];
        for account_state in [
            AccountState::Active,
            AccountState::Inactive,
            AccountState::Unknown,
        ] {
            for restriction in [
                AccountRestriction::None,
                AccountRestriction::PendingEmailChangeWithoutOldEmail {
                    initiator: RestrictionInitiator::Unknown,
                },
                AccountRestriction::Unknown,
            ] {
                for (device_id, trust) in trusts {
                    let snapshot = snapshot_with(account_state, device_id, trust, restriction);
                    let expected: Result<(), VaultBackupError> = match account_state {
                        AccountState::Unknown => Err(VaultBackupError::AccountStateUnknown),
                        AccountState::Inactive => Err(VaultBackupError::AccountNotActive),
                        AccountState::Active => match restriction {
                            AccountRestriction::Unknown => {
                                Err(VaultBackupError::RestrictionUnknown)
                            }
                            AccountRestriction::PendingEmailChangeWithoutOldEmail { .. }
                            | AccountRestriction::Locked { .. } => {
                                Err(VaultBackupError::AccountRestricted)
                            }
                            AccountRestriction::None => match trust {
                                DeviceTrustState::TrustedPrimary => {
                                    if device_id.is_none() {
                                        Err(VaultBackupError::SnapshotMismatch)
                                    } else {
                                        Ok(())
                                    }
                                }
                                DeviceTrustState::TrustedSecondary => {
                                    Err(VaultBackupError::DeviceNotPrimary)
                                }
                                DeviceTrustState::Untrusted => {
                                    Err(VaultBackupError::DeviceNotTrusted)
                                }
                                DeviceTrustState::Revoked => {
                                    Err(VaultBackupError::DeviceUnavailable)
                                }
                                DeviceTrustState::Unknown => Err(VaultBackupError::DeviceUnknown),
                            },
                        },
                    };
                    assert_eq!(
                        AccountVaultBackup::create(op(1), &snapshot, policy(), at(1000))
                            .map(|_| ()),
                        expected,
                        "{account_state:?} {restriction:?} {trust:?} {device_id:?}"
                    );
                }
            }
        }
        // Đường hệ thống bỏ qua hoàn toàn trục thiết bị/trust: observe
        // NoChange cho mọi trust x device, Active|Inactive, None|Pending.
        for account_state in [AccountState::Active, AccountState::Inactive] {
            for restriction in [
                AccountRestriction::None,
                AccountRestriction::PendingEmailChangeWithoutOldEmail {
                    initiator: RestrictionInitiator::Unknown,
                },
            ] {
                for (device_id, trust) in trusts {
                    let mut backup = enabled();
                    let before = qa_tuple(&backup);
                    let snapshot = snapshot_with(account_state, device_id, trust, restriction);
                    assert_eq!(
                        backup.observe_time(op(50), &snapshot, policy(), at(1020)),
                        Ok(VaultBackupOutcome::NoChange)
                    );
                    assert_eq!(qa_tuple(&backup), before);
                }
            }
        }
        // System: Unknown account thắng Unknown restriction; Inactive +
        // Unknown restriction là RestrictionUnknown.
        let mut backup = enabled();
        assert_eq!(
            backup.observe_time(
                op(50),
                &snapshot_with(
                    AccountState::Unknown,
                    None,
                    DeviceTrustState::Unknown,
                    AccountRestriction::Unknown
                ),
                policy(),
                at(1020)
            ),
            Err(VaultBackupError::AccountStateUnknown)
        );
        assert_eq!(
            backup.observe_time(
                op(50),
                &snapshot_with(
                    AccountState::Inactive,
                    None,
                    DeviceTrustState::Unknown,
                    AccountRestriction::Unknown
                ),
                policy(),
                at(1020)
            ),
            Err(VaultBackupError::RestrictionUnknown)
        );
        // RestoreDevice: trusted nhưng device_id None là SnapshotMismatch
        // (cả primary lẫn secondary); pending thắng trust khi begin,
        // không thắng khi finish.
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 1);
        for trust in [
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
        ] {
            let assertion = restore_assertion(
                &backup,
                op(20),
                primary(),
                snap(1),
                1,
                RestoreKeyKind::VaultPassword,
                1040,
            );
            assert_eq!(
                backup.begin_restore(
                    op(20),
                    &snapshot_with(AccountState::Active, None, trust, AccountRestriction::None),
                    assertion,
                    1,
                    policy(),
                    at(1040)
                ),
                Err(VaultBackupError::SnapshotMismatch)
            );
        }
        let assertion = restore_assertion(
            &backup,
            op(20),
            secondary(),
            snap(1),
            1,
            RestoreKeyKind::VaultPassword,
            1040,
        );
        assert_eq!(
            backup.begin_restore(
                op(20),
                &snapshot_with(
                    AccountState::Active,
                    Some(secondary()),
                    DeviceTrustState::Untrusted,
                    AccountRestriction::PendingEmailChangeWithoutOldEmail {
                        initiator: RestrictionInitiator::Unknown,
                    }
                ),
                assertion,
                1,
                policy(),
                at(1040)
            ),
            Err(VaultBackupError::AccountRestricted)
        );
        // Precedence đầu: policy -> clock -> wrong account -> authority,
        // kể cả disable (sensitive policy) và rehydrate (policy -> binding).
        let bad_policy = VaultBackupPolicy {
            min_retained_complete: 1,
            ..policy()
        };
        let wrong_account = VaultBackupSnapshot::new(
            other_account(),
            AccountState::Unknown,
            None,
            DeviceTrustState::Unknown,
            DeviceTrustState::Unknown,
            AccountRestriction::Unknown,
        );
        let mut backup = enabled();
        assert_eq!(
            backup.disable(
                op(9),
                &wrong_account,
                disable_grant(op(9), 500),
                presenter_session_binding(),
                bad_policy,
                SensitiveActionPolicy {
                    max_reauthentication_window_secs: 0
                },
                at(500)
            ),
            Err(VaultBackupError::InvalidPolicy)
        );
        assert_eq!(
            backup.disable(
                op(9),
                &wrong_account,
                disable_grant(op(9), 500),
                presenter_session_binding(),
                policy(),
                SensitiveActionPolicy {
                    max_reauthentication_window_secs: 0
                },
                at(500)
            ),
            Err(VaultBackupError::InvalidPolicy)
        );
        assert_eq!(
            backup.disable(
                op(9),
                &wrong_account,
                disable_grant(op(9), 500),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(500)
            ),
            Err(VaultBackupError::ClockRollback)
        );
        assert_eq!(
            backup.disable(
                op(9),
                &wrong_account,
                disable_grant(op(9), 1020),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020)
            ),
            Err(VaultBackupError::SnapshotMismatch)
        );
        let record = backup.to_record();
        let mut binding = expected_of(&record);
        binding.generation += 1;
        assert_eq!(
            AccountVaultBackup::rehydrate(record, &binding, bad_policy, at(2000)).map(|_| ()),
            Err(VaultBackupError::InvalidPolicy)
        );
    }

    #[test]
    fn qa_phase_op_matrix_all_states() {
        // NotConfigured: chỉ configure + observe qua; còn lại InvalidPhase
        // (disable qua grant hợp lệ vẫn InvalidPhase sau cửa sổ).
        let mut backup = created();
        assert_eq!(
            backup.disable(
                op(10),
                &primary_snapshot(),
                disable_grant(op(10), 1010),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1010)
            ),
            Err(VaultBackupError::InvalidPhase)
        );
        assert_eq!(
            backup.start(
                op(11),
                &primary_snapshot(),
                snap(1),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1010)
            ),
            Err(VaultBackupError::InvalidPhase)
        );
        for result in [
            backup.fail(
                op(12),
                &system_snapshot(),
                snap(1),
                SnapshotFailureCause::UploadInterrupted,
                policy(),
                at(1010),
            ),
            backup.abort(op(13), &primary_snapshot(), snap(1), policy(), at(1010)),
            backup.complete_restore(
                op(14),
                &primary_snapshot(),
                restore_completion(&backup, op(14), primary(), snap(1), 1010),
                policy(),
                at(1010),
            ),
            backup.abort_restore(op(15), &primary_snapshot(), snap(1), policy(), at(1010)),
        ] {
            assert_eq!(result, Err(VaultBackupError::InvalidPhase));
        }
        let assertion = completion_assertion(&backup, op(16), snap(1), 1, 1, 1010);
        assert_eq!(
            backup.complete(op(16), &system_snapshot(), assertion, policy(), at(1010)),
            Err(VaultBackupError::InvalidPhase)
        );
        for kind in [
            BackupCleanupKind::IncompleteCleanup,
            BackupCleanupKind::PrunedSnapshotDeletion,
        ] {
            let assertion = cleanup_assertion(&backup, op(17), snap(1), 1, kind, 1010);
            assert_eq!(
                backup.confirm_cleanup(op(17), &system_snapshot(), assertion, policy(), at(1010)),
                Err(VaultBackupError::InvalidPhase)
            );
        }
        let assertion = restore_assertion(
            &backup,
            op(18),
            primary(),
            snap(1),
            1,
            RestoreKeyKind::RecoveryKey,
            1010,
        );
        assert_eq!(
            backup.begin_restore(
                op(18),
                &primary_snapshot(),
                assertion,
                1,
                policy(),
                at(1010)
            ),
            Err(VaultBackupError::InvalidPhase)
        );
        assert_eq!(
            backup.observe_time(op(19), &system_snapshot(), policy(), at(1010)),
            Ok(VaultBackupOutcome::NoChange)
        );
        // Disabled (có Complete): start/complete/fail/abort/disable chặn,
        // restore + cleanup-failed + observe + re-configure được.
        let mut backup = qa_disabled_with_complete();
        assert_eq!(
            backup.start(
                op(30),
                &primary_snapshot(),
                snap(2),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1050)
            ),
            Err(VaultBackupError::InvalidPhase)
        );
        assert_eq!(
            backup.disable(
                op(31),
                &primary_snapshot(),
                disable_grant(op(31), 1050),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1050)
            ),
            Err(VaultBackupError::InvalidPhase)
        );
        let assertion = restore_assertion(
            &backup,
            op(32),
            secondary(),
            snap(1),
            1,
            RestoreKeyKind::RecoveryKey,
            1050,
        );
        backup
            .begin_restore(
                op(32),
                &secondary_snapshot(),
                assertion,
                1,
                policy(),
                at(1050),
            )
            .unwrap();
        // Pin đang giữ: begin nữa (kể cả snapshot không tồn tại) là
        // RestorePinActive trước kiểm entry/format.
        let assertion = restore_assertion(
            &backup,
            op(33),
            secondary(),
            snap(99),
            99,
            RestoreKeyKind::RecoveryKey,
            1060,
        );
        assert_eq!(
            backup.begin_restore(
                op(33),
                &secondary_snapshot(),
                assertion,
                0,
                policy(),
                at(1060)
            ),
            Err(VaultBackupError::RestorePinActive)
        );
        backup
            .complete_restore(
                op(34),
                &secondary_snapshot(),
                restore_completion(&backup, op(34), secondary(), snap(1), 1070),
                policy(),
                at(1070),
            )
            .unwrap();
        // Re-configure cùng settings từ Disabled là Applied (since mới),
        // không phải NoChange; từ Enabled giống hệt mới là NoChange có ghi.
        let generation = backup.generation();
        let outcome = backup
            .configure(op(35), &primary_snapshot(), settings(), policy(), at(1080))
            .unwrap();
        assert!(matches!(outcome, VaultBackupOutcome::Applied { .. }));
        assert_eq!(
            backup.state(),
            VaultBackupState::Enabled { since: at(1080) }
        );
        assert_eq!(backup.generation(), generation + 1);
        let outcome = backup
            .configure(op(36), &primary_snapshot(), settings(), policy(), at(1090))
            .unwrap();
        assert_eq!(outcome, VaultBackupOutcome::NoChange);
        assert_eq!(
            backup.state(),
            VaultBackupState::Enabled { since: at(1080) }
        );
        assert_eq!(backup.generation(), generation + 2);
        // Enabled + Writing + Pin đồng thời: configure/start chặn đúng
        // cổng, cleanup Writing/Complete đều InvalidPhase, disable hủy
        // Writing nhưng giữ pin + Complete.
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 1);
        backup
            .start(
                op(20),
                &primary_snapshot(),
                snap(2),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1040),
            )
            .unwrap();
        let assertion = restore_assertion(
            &backup,
            op(21),
            secondary(),
            snap(1),
            1,
            RestoreKeyKind::VaultPassword,
            1050,
        );
        backup
            .begin_restore(
                op(21),
                &secondary_snapshot(),
                assertion,
                1,
                policy(),
                at(1050),
            )
            .unwrap();
        assert_eq!(
            backup.start(
                op(22),
                &primary_snapshot(),
                snap(3),
                BackupNetworkObservation::Unknown,
                policy(),
                at(1060)
            ),
            Err(VaultBackupError::WritingInProgress)
        );
        for (snapshot_id, sequence, kind) in [
            (snap(2), 2, BackupCleanupKind::IncompleteCleanup),
            (snap(2), 2, BackupCleanupKind::PrunedSnapshotDeletion),
            (snap(1), 1, BackupCleanupKind::IncompleteCleanup),
            (snap(1), 1, BackupCleanupKind::PrunedSnapshotDeletion),
        ] {
            let assertion = cleanup_assertion(&backup, op(23), snapshot_id, sequence, kind, 1060);
            assert_eq!(
                backup.confirm_cleanup(op(23), &system_snapshot(), assertion, policy(), at(1060)),
                Err(VaultBackupError::InvalidPhase)
            );
        }
        backup
            .disable(
                op(24),
                &primary_snapshot(),
                disable_grant(op(24), 1070),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1070),
            )
            .unwrap();
        assert!(backup.restore_pin().is_some());
        assert_eq!(backup.complete_count(), 1);
        assert!(matches!(
            backup.snapshots()[1].state(),
            VaultSnapshotState::Failed {
                cause: SnapshotFailureCause::CancelledByDisable,
                ..
            }
        ));
        qa_rehydrate_at(&backup, policy(), 1070);
    }

    #[test]
    fn qa_time_equality_boundaries_all_windows() {
        // Toàn bộ vòng đời tại cùng một mốc: equality ở clock, cửa sổ,
        // pin, terminal/started khi rehydrate đều được chấp nhận.
        let mut backup =
            AccountVaultBackup::create(op(1), &primary_snapshot(), policy(), at(2000)).unwrap();
        backup
            .configure(op(2), &primary_snapshot(), settings(), policy(), at(2000))
            .unwrap();
        backup
            .start(
                op(3),
                &primary_snapshot(),
                snap(1),
                BackupNetworkObservation::Wifi,
                policy(),
                at(2000),
            )
            .unwrap();
        let assertion = VerifiedBackupCompletionAssertion::from_server_verification(
            account(),
            primary(),
            snap(1),
            1,
            1,
            1,
            op(4),
            backup.generation(),
            at(2000),
            at(2001),
        );
        backup
            .complete(op(4), &system_snapshot(), assertion, policy(), at(2000))
            .unwrap();
        let assertion = VerifiedRestoreKeyAssertion::from_server_verification(
            account(),
            secondary(),
            snap(1),
            1,
            RestoreKeyKind::RecoveryKey,
            op(5),
            backup.generation(),
            at(2000),
            at(2001),
        );
        backup
            .begin_restore(
                op(5),
                &secondary_snapshot(),
                assertion,
                1,
                policy(),
                at(2000),
            )
            .unwrap();
        backup
            .complete_restore(
                op(6),
                &secondary_snapshot(),
                restore_completion(&backup, op(6), secondary(), snap(1), 2000),
                policy(),
                at(2000),
            )
            .unwrap();
        qa_rehydrate_at(&backup, policy(), 2000);
        // Cửa sổ khẳng định: observed == floor, độ dài == trần, now ==
        // observed và now == valid_until - 1 qua; now == valid_until,
        // observed == floor - 1, độ dài trần + 1, cửa sổ 0/âm đều chặn.
        let window_cases: [(i64, i64, i64, Option<VaultBackupError>); 8] = [
            (1040, 1340, 1040, None),
            (1040, 1340, 1339, None),
            (
                1040,
                1340,
                1340,
                Some(VaultBackupError::AssertionOutsideValidityWindow),
            ),
            (
                1039,
                1339,
                1040,
                Some(VaultBackupError::AssertionOutsideValidityWindow),
            ),
            (
                1040,
                1341,
                1040,
                Some(VaultBackupError::AssertionWindowTooLong),
            ),
            (
                1040,
                1040,
                1040,
                Some(VaultBackupError::AssertionOutsideValidityWindow),
            ),
            (
                1040,
                1039,
                1040,
                Some(VaultBackupError::AssertionOutsideValidityWindow),
            ),
            (
                1050,
                1350,
                1040,
                Some(VaultBackupError::AssertionOutsideValidityWindow),
            ),
        ];
        for (observed, valid_until, now, expected) in window_cases {
            let mut backup = enabled();
            backup
                .start(
                    op(10),
                    &primary_snapshot(),
                    snap(1),
                    BackupNetworkObservation::Wifi,
                    policy(),
                    at(1020),
                )
                .unwrap();
            // Đưa last_event tới 1040 bằng configure NoChange có ghi.
            backup
                .configure(op(11), &primary_snapshot(), settings(), policy(), at(1040))
                .unwrap();
            let assertion = VerifiedBackupCompletionAssertion::from_server_verification(
                account(),
                primary(),
                snap(1),
                1,
                4096,
                1,
                op(12),
                backup.generation(),
                at(observed),
                at(valid_until),
            );
            let result = backup.complete(op(12), &system_snapshot(), assertion, policy(), at(now));
            match expected {
                None => assert!(result.is_ok(), "{observed} {valid_until} {now}"),
                Some(error) => assert_eq!(result, Err(error), "{observed} {valid_until} {now}"),
            }
        }
        // Pin TTL: finish tại expiry - 1 qua; tại expiry chặn cả
        // complete/abort; observe tại expiry - 1 NoChange không ghi,
        // tại expiry gỡ đúng một lần.
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 1);
        let assertion = restore_assertion(
            &backup,
            op(20),
            primary(),
            snap(1),
            1,
            RestoreKeyKind::VaultPassword,
            1040,
        );
        backup
            .begin_restore(
                op(20),
                &primary_snapshot(),
                assertion,
                1,
                policy(),
                at(1040),
            )
            .unwrap();
        let before = qa_tuple(&backup);
        assert_eq!(
            backup.observe_time(op(21), &system_snapshot(), policy(), at(1139)),
            Ok(VaultBackupOutcome::NoChange)
        );
        assert_eq!(qa_tuple(&backup), before);
        backup
            .complete_restore(
                op(22),
                &primary_snapshot(),
                restore_completion(&backup, op(22), primary(), snap(1), 1139),
                policy(),
                at(1139),
            )
            .unwrap();
        let assertion = restore_assertion(
            &backup,
            op(23),
            primary(),
            snap(1),
            1,
            RestoreKeyKind::VaultPassword,
            1140,
        );
        backup
            .begin_restore(
                op(23),
                &primary_snapshot(),
                assertion,
                1,
                policy(),
                at(1140),
            )
            .unwrap();
        assert_eq!(
            backup.complete_restore(
                op(24),
                &primary_snapshot(),
                restore_completion(&backup, op(24), primary(), snap(1), 1240),
                policy(),
                at(1240)
            ),
            Err(VaultBackupError::InvalidPhase)
        );
        assert_eq!(
            backup.abort_restore(op(24), &primary_snapshot(), snap(1), policy(), at(1240)),
            Err(VaultBackupError::InvalidPhase)
        );
        assert!(backup.restore_pin().is_some());
        assert!(matches!(
            backup
                .observe_time(op(24), &system_snapshot(), policy(), at(1240))
                .unwrap(),
            VaultBackupOutcome::Applied { .. }
        ));
        assert!(backup.restore_pin().is_none());
        // Clock rollback chặn mọi mutation, kể cả observe/retry; now ==
        // last_event thì qua.
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 1);
        let last = backup.last_event_at().get();
        assert_eq!(
            backup.configure(
                op(20),
                &primary_snapshot(),
                settings(),
                policy(),
                at(last - 1)
            ),
            Err(VaultBackupError::ClockRollback)
        );
        assert_eq!(
            backup.start(
                op(20),
                &primary_snapshot(),
                snap(2),
                BackupNetworkObservation::Wifi,
                policy(),
                at(last - 1)
            ),
            Err(VaultBackupError::ClockRollback)
        );
        assert_eq!(
            backup.observe_time(op(20), &system_snapshot(), policy(), at(last - 1)),
            Err(VaultBackupError::ClockRollback)
        );
        assert_eq!(
            backup.fail(
                op(20),
                &system_snapshot(),
                snap(1),
                SnapshotFailureCause::UploadInterrupted,
                policy(),
                at(last - 1)
            ),
            Err(VaultBackupError::ClockRollback)
        );
        assert_eq!(
            backup.complete_restore(
                op(20),
                &primary_snapshot(),
                restore_completion(&backup, op(20), primary(), snap(1), last - 1),
                policy(),
                at(last - 1)
            ),
            Err(VaultBackupError::ClockRollback)
        );
        backup
            .configure(op(20), &primary_snapshot(), settings(), policy(), at(last))
            .unwrap();
    }

    #[test]
    fn qa_pin_ttl_overflow_finish_observe_consistency() {
        // Pin bắt đầu MAX-50, TTL 100: expiry toán học MAX+50. Tại
        // MAX-10 pin chưa hết hạn nên finish phải qua; observe tại MAX
        // cũng chưa hết hạn. finish coi tràn là hết hạn còn observe
        // coi tràn là chưa hết hạn sẽ ghim pin vĩnh viễn (brick).
        let base = i64::MAX - 1000;
        let mut backup =
            AccountVaultBackup::create(op(1), &primary_snapshot(), policy(), at(base)).unwrap();
        backup
            .configure(
                op(2),
                &primary_snapshot(),
                settings(),
                policy(),
                at(base + 10),
            )
            .unwrap();
        backup
            .start(
                op(3),
                &primary_snapshot(),
                snap(1),
                BackupNetworkObservation::Wifi,
                policy(),
                at(base + 20),
            )
            .unwrap();
        let assertion = VerifiedBackupCompletionAssertion::from_server_verification(
            account(),
            primary(),
            snap(1),
            1,
            4096,
            1,
            op(4),
            backup.generation(),
            at(base + 30),
            at(base + 90),
        );
        backup
            .complete(
                op(4),
                &system_snapshot(),
                assertion,
                policy(),
                at(base + 30),
            )
            .unwrap();
        let pin_start = i64::MAX - 50;
        let assertion = VerifiedRestoreKeyAssertion::from_server_verification(
            account(),
            secondary(),
            snap(1),
            1,
            RestoreKeyKind::RecoveryKey,
            op(5),
            backup.generation(),
            at(pin_start),
            at(i64::MAX - 10),
        );
        backup
            .begin_restore(
                op(5),
                &secondary_snapshot(),
                assertion,
                1,
                policy(),
                at(pin_start),
            )
            .unwrap();
        qa_rehydrate_at(&backup, policy(), i64::MAX);
        assert_eq!(
            backup.observe_time(op(6), &system_snapshot(), policy(), at(i64::MAX - 10)),
            Ok(VaultBackupOutcome::NoChange)
        );
        let outcome = backup
            .complete_restore(
                op(7),
                &secondary_snapshot(),
                restore_completion(&backup, op(7), secondary(), snap(1), i64::MAX - 10),
                policy(),
                at(i64::MAX - 10),
            )
            .unwrap();
        assert!(matches!(outcome, VaultBackupOutcome::Applied { .. }));
        assert!(backup.restore_pin().is_none());
    }

    #[test]
    fn qa_pin_ttl_finish_observe_symmetric_matrix() {
        // QA recheck độc lập: cùng một trạng thái pin fork qua
        // rehydrate thành hai bản; tại cùng `now`/TTL, observe và
        // finish phải phán cùng một phía của mốc hết hạn
        // (elapsed >= TTL): chưa hết thì observe NoChange không ghi
        // (tuple trạng thái nguyên vẹn) và finish gỡ được pin;
        // đã hết thì finish bị chặn nhưng pin còn nguyên để observe
        // gỡ đúng một lần (không brick), retry AlreadyApplied và
        // observe mới sau đó NoChange không ghi.
        fn pinned(create_at: i64, pin_start: i64) -> AccountVaultBackup {
            let mut backup =
                AccountVaultBackup::create(op(1), &primary_snapshot(), policy(), at(create_at))
                    .unwrap();
            backup
                .configure(
                    op(2),
                    &primary_snapshot(),
                    settings(),
                    policy(),
                    at(create_at + 10),
                )
                .unwrap();
            backup
                .start(
                    op(3),
                    &primary_snapshot(),
                    snap(1),
                    BackupNetworkObservation::Wifi,
                    policy(),
                    at(create_at + 20),
                )
                .unwrap();
            let assertion = VerifiedBackupCompletionAssertion::from_server_verification(
                account(),
                primary(),
                snap(1),
                1,
                4096,
                1,
                op(4),
                backup.generation(),
                at(create_at + 30),
                at(create_at + 90),
            );
            backup
                .complete(
                    op(4),
                    &system_snapshot(),
                    assertion,
                    policy(),
                    at(create_at + 30),
                )
                .unwrap();
            let assertion = VerifiedRestoreKeyAssertion::from_server_verification(
                account(),
                primary(),
                snap(1),
                1,
                RestoreKeyKind::VaultPassword,
                op(5),
                backup.generation(),
                at(pin_start),
                at(pin_start.saturating_add(100)),
            );
            backup
                .begin_restore(
                    op(5),
                    &primary_snapshot(),
                    assertion,
                    1,
                    policy(),
                    at(pin_start),
                )
                .unwrap();
            backup
        }

        // (create_at, pin_start, ttl, now, expired): expiry-1/expiry
        // ở vùng âm qua 0, sát MIN, TTL=1, TTL=MAX (pin sát MIN
        // expiry 49 và pin 0 expiry đúng MAX), expiry đúng MAX và
        // expiry vượt MAX.
        for (create_at, pin_start, ttl, now, expired) in [
            (-1000, -50, 100, 49, false),
            (-1000, -50, 100, 50, true),
            (i64::MIN, i64::MIN + 50, 100, i64::MIN + 149, false),
            (i64::MIN, i64::MIN + 50, 100, i64::MIN + 150, true),
            (
                i64::MIN,
                i64::MIN + 50,
                2_592_000,
                i64::MIN + 2_592_049,
                false,
            ),
            (
                i64::MIN,
                i64::MIN + 50,
                2_592_000,
                i64::MIN + 2_592_050,
                true,
            ),
            (-1000, -1, 1, -1, false),
            (-1000, -1, 1, 0, true),
            (-1000, 0, 2_592_000, 2_591_999, false),
            (-1000, 0, 2_592_000, 2_592_000, true),
            (i64::MAX - 1000, i64::MAX - 100, 100, i64::MAX - 1, false),
            (i64::MAX - 1000, i64::MAX - 100, 100, i64::MAX, true),
            (i64::MAX - 1000, i64::MAX - 50, 100, i64::MAX, false),
        ] {
            let case_policy = VaultBackupPolicy {
                restore_pin_ttl_seconds: ttl,
                ..policy()
            };
            let backup = pinned(create_at, pin_start);
            let mut observed = qa_rehydrate_at(&backup, case_policy, now);
            let mut finished = qa_rehydrate_at(&backup, case_policy, now);
            let before = qa_tuple(&backup);
            if expired {
                // Finish bị chặn, không ghi, pin còn để observe gỡ.
                assert_eq!(
                    finished.complete_restore(
                        op(6),
                        &primary_snapshot(),
                        restore_completion(&finished, op(6), primary(), snap(1), now),
                        case_policy,
                        at(now)
                    ),
                    // Tại now=i64::MAX không cửa sổ khẳng định nào
                    // chứa now (valid_until > now bất khả thi) nên
                    // cửa sổ chặn trước pha pin hết hạn.
                    Err(if now == i64::MAX {
                        VaultBackupError::AssertionOutsideValidityWindow
                    } else {
                        VaultBackupError::InvalidPhase
                    }),
                    "pin={pin_start} ttl={ttl} now={now}"
                );
                assert_eq!(
                    finished.abort_restore(
                        op(6),
                        &primary_snapshot(),
                        snap(1),
                        case_policy,
                        at(now)
                    ),
                    Err(VaultBackupError::InvalidPhase)
                );
                assert_eq!(qa_tuple(&finished), before);
                let outcome = finished
                    .observe_time(op(7), &system_snapshot(), case_policy, at(now))
                    .unwrap();
                assert_eq!(
                    effects_of(outcome),
                    vec![VaultBackupEffect::Audit(
                        VaultBackupAuditKind::RestorePinExpired
                    )]
                );
                assert!(finished.restore_pin().is_none());
                // Observe gỡ đúng một lần; retry exact và observe
                // UUID mới đều không ghi thêm.
                let after_expiry = qa_tuple(&finished);
                assert_eq!(
                    finished.observe_time(op(7), &system_snapshot(), case_policy, at(now)),
                    Ok(VaultBackupOutcome::AlreadyApplied)
                );
                assert_eq!(
                    finished.observe_time(op(8), &system_snapshot(), case_policy, at(now)),
                    Ok(VaultBackupOutcome::NoChange)
                );
                assert_eq!(qa_tuple(&finished), after_expiry);
                // Bản fork còn lại: observe trước cũng cùng kết quả.
                let outcome = observed
                    .observe_time(op(7), &system_snapshot(), case_policy, at(now))
                    .unwrap();
                assert_eq!(
                    effects_of(outcome),
                    vec![VaultBackupEffect::Audit(
                        VaultBackupAuditKind::RestorePinExpired
                    )]
                );
                assert_eq!(qa_tuple(&observed), after_expiry);
            } else {
                // Observe NoChange không ghi (kể cả trình lại cùng
                // UUID), finish cùng mốc gỡ được pin, retry exact
                // AlreadyApplied không ghi thêm.
                assert_eq!(
                    observed.observe_time(op(6), &system_snapshot(), case_policy, at(now)),
                    Ok(VaultBackupOutcome::NoChange),
                    "pin={pin_start} ttl={ttl} now={now}"
                );
                assert_eq!(
                    observed.observe_time(op(6), &system_snapshot(), case_policy, at(now)),
                    Ok(VaultBackupOutcome::NoChange)
                );
                assert_eq!(qa_tuple(&observed), before);
                if now == i64::MAX {
                    // Không cửa sổ khẳng định chứa i64::MAX: hoàn
                    // tất bị chặn ở cửa sổ, hủy (không khẳng định)
                    // vẫn gỡ pin chưa hết TTL cùng mốc.
                    assert_eq!(
                        finished.complete_restore(
                            op(6),
                            &primary_snapshot(),
                            restore_completion(&finished, op(6), primary(), snap(1), now),
                            case_policy,
                            at(now)
                        ),
                        Err(VaultBackupError::AssertionOutsideValidityWindow)
                    );
                    assert_eq!(qa_tuple(&finished), before);
                    finished
                        .abort_restore(op(6), &primary_snapshot(), snap(1), case_policy, at(now))
                        .unwrap();
                    assert!(finished.restore_pin().is_none());
                    continue;
                }
                let outcome = finished
                    .complete_restore(
                        op(6),
                        &primary_snapshot(),
                        restore_completion(&finished, op(6), primary(), snap(1), now),
                        case_policy,
                        at(now),
                    )
                    .unwrap();
                assert!(matches!(outcome, VaultBackupOutcome::Applied { .. }));
                assert!(finished.restore_pin().is_none());
                let after_finish = qa_tuple(&finished);
                assert_eq!(
                    finished.complete_restore(
                        op(6),
                        &primary_snapshot(),
                        restore_completion(&finished, op(6), primary(), snap(1), now),
                        case_policy,
                        at(now)
                    ),
                    Ok(VaultBackupOutcome::AlreadyApplied)
                );
                assert_eq!(qa_tuple(&finished), after_finish);
            }
        }
    }

    #[test]
    fn pin_ttl_elapsed_boundaries_negative_and_overflow() {
        // Ngữ nghĩa elapsed i128 dùng chung: expiry-1 chưa hết, đúng
        // expiry đã hết, ở cả vùng âm, qua 0 và biên i64.
        for (started, now, ttl, expired) in [
            (1040, 1139, 100, false),
            (1040, 1140, 100, true),
            (-50, 49, 100, false),
            (-50, 50, 100, true),
            (-100, -100, 100, false),
            (-100, 0, 100, true),
            (100, 99, 100, false),
            (i64::MIN, i64::MIN, 1, false),
            (i64::MIN, i64::MIN + 1, 1, true),
            (i64::MIN, -2, i64::MAX, false),
            (i64::MIN, -1, i64::MAX, true),
            (i64::MIN, i64::MAX, i64::MAX, true),
            (i64::MAX - 100, i64::MAX, 100, true),
            (i64::MAX - 99, i64::MAX, 100, false),
            // Expiry toán học MAX+50: chưa hết ở mọi now biểu diễn được.
            (i64::MAX - 50, i64::MAX - 10, 100, false),
            (i64::MAX - 50, i64::MAX, 100, false),
        ] {
            assert_eq!(
                pin_expired(at(started), at(now), ttl),
                expired,
                "started={started} now={now} ttl={ttl}"
            );
        }

        // Tích hợp vùng âm qua 0: pin bắt đầu -50, TTL 100, expiry
        // 50. Observe 49 NoChange không ghi; finish đúng 50 chặn;
        // observe đúng 50 (lại đúng UUID NoChange) gỡ một lần kèm
        // audit, thử lại AlreadyApplied.
        let mut backup =
            AccountVaultBackup::create(op(1), &primary_snapshot(), policy(), at(-1000)).unwrap();
        backup
            .configure(op(2), &primary_snapshot(), settings(), policy(), at(-990))
            .unwrap();
        complete_one(&mut backup, 10, 1, -980, 1);
        let assertion = restore_assertion(
            &backup,
            op(20),
            primary(),
            snap(1),
            1,
            RestoreKeyKind::VaultPassword,
            -50,
        );
        backup
            .begin_restore(op(20), &primary_snapshot(), assertion, 1, policy(), at(-50))
            .unwrap();
        let generation = backup.generation();
        assert_eq!(
            backup.observe_time(op(21), &system_snapshot(), policy(), at(49)),
            Ok(VaultBackupOutcome::NoChange)
        );
        assert_eq!(backup.generation(), generation);
        assert_eq!(backup.last_operation().id, op(20));
        assert!(backup.restore_pin().is_some());
        assert_eq!(
            backup.complete_restore(
                op(22),
                &primary_snapshot(),
                restore_completion(&backup, op(22), primary(), snap(1), 50),
                policy(),
                at(50)
            ),
            Err(VaultBackupError::InvalidPhase)
        );
        assert_eq!(
            backup.abort_restore(op(22), &primary_snapshot(), snap(1), policy(), at(50)),
            Err(VaultBackupError::InvalidPhase)
        );
        let outcome = backup
            .observe_time(op(21), &system_snapshot(), policy(), at(50))
            .unwrap();
        assert_eq!(
            effects_of(outcome),
            vec![VaultBackupEffect::Audit(
                VaultBackupAuditKind::RestorePinExpired
            )]
        );
        assert!(backup.restore_pin().is_none());
        assert_eq!(
            backup.observe_time(op(21), &system_snapshot(), policy(), at(51)),
            Ok(VaultBackupOutcome::AlreadyApplied)
        );

        // Tích hợp overflow phía abort: pin MAX-50, TTL 100. Observe
        // tại MAX vẫn NoChange không ghi, abort tại MAX gỡ được pin
        // (không brick như complete ở test qa trên).
        let base = i64::MAX - 1000;
        let mut backup =
            AccountVaultBackup::create(op(1), &primary_snapshot(), policy(), at(base)).unwrap();
        backup
            .configure(
                op(2),
                &primary_snapshot(),
                settings(),
                policy(),
                at(base + 10),
            )
            .unwrap();
        backup
            .start(
                op(3),
                &primary_snapshot(),
                snap(1),
                BackupNetworkObservation::Wifi,
                policy(),
                at(base + 20),
            )
            .unwrap();
        let assertion = VerifiedBackupCompletionAssertion::from_server_verification(
            account(),
            primary(),
            snap(1),
            1,
            4096,
            1,
            op(4),
            backup.generation(),
            at(base + 30),
            at(base + 90),
        );
        backup
            .complete(
                op(4),
                &system_snapshot(),
                assertion,
                policy(),
                at(base + 30),
            )
            .unwrap();
        let pin_start = i64::MAX - 50;
        let assertion = VerifiedRestoreKeyAssertion::from_server_verification(
            account(),
            secondary(),
            snap(1),
            1,
            RestoreKeyKind::RecoveryKey,
            op(5),
            backup.generation(),
            at(pin_start),
            at(i64::MAX - 10),
        );
        backup
            .begin_restore(
                op(5),
                &secondary_snapshot(),
                assertion,
                1,
                policy(),
                at(pin_start),
            )
            .unwrap();
        let generation = backup.generation();
        assert_eq!(
            backup.observe_time(op(6), &system_snapshot(), policy(), at(i64::MAX)),
            Ok(VaultBackupOutcome::NoChange)
        );
        assert_eq!(backup.generation(), generation);
        assert_eq!(backup.last_operation().id, op(5));
        let outcome = backup
            .abort_restore(
                op(7),
                &secondary_snapshot(),
                snap(1),
                policy(),
                at(i64::MAX),
            )
            .unwrap();
        assert_eq!(
            effects_of(outcome),
            vec![VaultBackupEffect::Audit(
                VaultBackupAuditKind::RestoreAborted
            )]
        );
        assert!(backup.restore_pin().is_none());
        assert_eq!(
            backup.abort_restore(
                op(7),
                &secondary_snapshot(),
                snap(1),
                policy(),
                at(i64::MAX)
            ),
            Ok(VaultBackupOutcome::AlreadyApplied)
        );
    }

    #[test]
    fn qa_policy_and_numeric_extremes() {
        // Biên chính sách: giá trị dương nhỏ nhất, min/cap/TTL và
        // cửa sổ khẳng định đúng trần CTO 300.
        for valid in [
            VaultBackupPolicy {
                max_assertion_window_seconds: 1,
                min_retained_complete: 2,
                max_tracked_snapshots: 3,
                restore_pin_ttl_seconds: 1,
            },
            VaultBackupPolicy {
                max_assertion_window_seconds: 300,
                min_retained_complete: 5,
                max_tracked_snapshots: 6,
                restore_pin_ttl_seconds: 2_592_000,
            },
        ] {
            assert!(
                AccountVaultBackup::create(op(1), &primary_snapshot(), valid, at(-1000)).is_ok()
            );
        }
        for invalid in [
            VaultBackupPolicy {
                max_assertion_window_seconds: 0,
                ..policy()
            },
            VaultBackupPolicy {
                max_assertion_window_seconds: -1,
                ..policy()
            },
            VaultBackupPolicy {
                restore_pin_ttl_seconds: 0,
                ..policy()
            },
            VaultBackupPolicy {
                restore_pin_ttl_seconds: -1,
                ..policy()
            },
            VaultBackupPolicy {
                min_retained_complete: 0,
                ..policy()
            },
            VaultBackupPolicy {
                min_retained_complete: 1,
                ..policy()
            },
            VaultBackupPolicy {
                min_retained_complete: 3,
                max_tracked_snapshots: 3,
                ..policy()
            },
            VaultBackupPolicy {
                min_retained_complete: u32::MAX,
                max_tracked_snapshots: u32::MAX,
                ..policy()
            },
        ] {
            assert_eq!(
                AccountVaultBackup::create(op(1), &primary_snapshot(), invalid, at(1000))
                    .map(|_| ()),
                Err(VaultBackupError::InvalidPolicy)
            );
        }
        // Format/bytes cực đại: format u32::MAX, bytes u64::MAX qua;
        // format bằng nhau qua, tụt 1 chặn; restore app_max bằng format
        // qua, thấp hơn 1 / 0 chặn.
        let mut backup = enabled();
        backup
            .start(
                op(10),
                &primary_snapshot(),
                snap(1),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1020),
            )
            .unwrap();
        let assertion = VerifiedBackupCompletionAssertion::from_server_verification(
            account(),
            primary(),
            snap(1),
            1,
            u64::MAX,
            u32::MAX,
            op(11),
            backup.generation(),
            at(1030),
            at(1130),
        );
        backup
            .complete(op(11), &system_snapshot(), assertion, policy(), at(1030))
            .unwrap();
        for (index, (app_max, expected_ok)) in [(u32::MAX, true), (u32::MAX - 1, false), (0, false)]
            .into_iter()
            .enumerate()
        {
            let now = 1040 + (index as i64) * 20;
            let assertion = restore_assertion(
                &backup,
                op(12),
                primary(),
                snap(1),
                1,
                RestoreKeyKind::VaultPassword,
                now,
            );
            let result = backup.begin_restore(
                op(12),
                &primary_snapshot(),
                assertion,
                app_max,
                policy(),
                at(now),
            );
            assert_eq!(result.is_ok(), expected_ok, "app_max {app_max}");
            if expected_ok {
                backup
                    .abort_restore(op(13), &primary_snapshot(), snap(1), policy(), at(now + 10))
                    .unwrap();
            } else {
                assert_eq!(result, Err(VaultBackupError::FormatUnsupported));
            }
        }
        backup
            .start(
                op(14),
                &primary_snapshot(),
                snap(2),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1100),
            )
            .unwrap();
        let assertion = completion_assertion(&backup, op(15), snap(2), 2, u32::MAX - 1, 1110);
        assert_eq!(
            backup.complete(op(15), &system_snapshot(), assertion, policy(), at(1110)),
            Err(VaultBackupError::FormatDowngrade)
        );
        let assertion = completion_assertion(&backup, op(15), snap(2), 2, u32::MAX, 1110);
        backup
            .complete(op(15), &system_snapshot(), assertion, policy(), at(1110))
            .unwrap();
        // Generation u64::MAX qua rehydrate: mutation ghi mới là
        // Overflow nguyên tử; retry exact + observe NoChange không cần
        // generation mới vẫn qua.
        let mut record = enabled().to_record();
        record.generation = u64::MAX;
        if let Some(last) = &mut record.last_operation {
            last.fingerprint.base_generation = u64::MAX - 1;
            last.fingerprint.resulting_generation = u64::MAX;
        }
        let expected = expected_of(&record);
        let mut backup =
            AccountVaultBackup::rehydrate(record, &expected, policy(), at(2000)).unwrap();
        let before = qa_tuple(&backup);
        assert_eq!(
            backup.configure(op(2), &primary_snapshot(), settings(), policy(), at(1020)),
            Ok(VaultBackupOutcome::AlreadyApplied)
        );
        assert_eq!(
            backup.observe_time(op(3), &system_snapshot(), policy(), at(1020)),
            Ok(VaultBackupOutcome::NoChange)
        );
        assert_eq!(
            backup.configure(op(3), &primary_snapshot(), settings(), policy(), at(1020)),
            Err(VaultBackupError::Overflow)
        );
        assert_eq!(
            backup.start(
                op(3),
                &primary_snapshot(),
                snap(1),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1020)
            ),
            Err(VaultBackupError::Overflow)
        );
        assert_eq!(
            backup.disable(
                op(3),
                &primary_snapshot(),
                disable_grant(op(3), 1020),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020)
            ),
            Err(VaultBackupError::Overflow)
        );
        assert_eq!(qa_tuple(&backup), before);
        // next_sequence u64::MAX không dựng lại được: sàn generation từ
        // sequence đã cấp vượt cả generation u64::MAX.
        let mut record = enabled().to_record();
        record.generation = u64::MAX;
        record.next_sequence = u64::MAX;
        record.pruned_through_sequence = u64::MAX - 1;
        if let Some(last) = &mut record.last_operation {
            last.fingerprint.base_generation = u64::MAX - 1;
            last.fingerprint.resulting_generation = u64::MAX;
            last.fingerprint.resulting_next_sequence = u64::MAX;
            last.fingerprint.resulting_pruned_through_sequence = u64::MAX - 1;
        }
        let expected = expected_of(&record);
        assert_eq!(
            AccountVaultBackup::rehydrate(record, &expected, policy(), at(2000)).map(|_| ()),
            Err(VaultBackupError::InvalidRecord)
        );
    }

    #[test]
    fn qa_rejected_mutations_atomic_and_op_id_reusable() {
        // Mỗi mutation bị từ chối: trạng thái nguyên tử (tuple không
        // đổi), định danh thao tác không bị tiêu hao — trình lại cùng
        // UUID với trục đúng thì áp dụng.
        let mut backup = created();
        let before = qa_tuple(&backup);
        let mut unknown_kind = settings();
        unknown_kind.destination_kind = BackupDestinationKind::Unknown;
        assert_eq!(
            backup.configure(
                op(10),
                &primary_snapshot(),
                unknown_kind,
                policy(),
                at(1010)
            ),
            Err(VaultBackupError::UnsupportedDestinationKind)
        );
        assert_eq!(qa_tuple(&backup), before);
        backup
            .configure(op(10), &primary_snapshot(), settings(), policy(), at(1010))
            .unwrap();
        // start: mạng sai -> đúng, cùng UUID.
        let before = qa_tuple(&backup);
        assert_eq!(
            backup.start(
                op(11),
                &primary_snapshot(),
                snap(1),
                BackupNetworkObservation::Cellular,
                policy(),
                at(1020)
            ),
            Err(VaultBackupError::NetworkNotAllowed)
        );
        assert_eq!(qa_tuple(&backup), before);
        backup
            .start(
                op(11),
                &primary_snapshot(),
                snap(1),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1020),
            )
            .unwrap();
        // complete: bytes 0 -> assertion tươi cùng UUID.
        let before = qa_tuple(&backup);
        let assertion = VerifiedBackupCompletionAssertion::from_server_verification(
            account(),
            primary(),
            snap(1),
            1,
            0,
            1,
            op(12),
            backup.generation(),
            at(1030),
            at(1130),
        );
        assert_eq!(
            backup.complete(op(12), &system_snapshot(), assertion, policy(), at(1030)),
            Err(VaultBackupError::InvalidPhase)
        );
        assert_eq!(qa_tuple(&backup), before);
        let assertion = completion_assertion(&backup, op(12), snap(1), 1, 1, 1030);
        backup
            .complete(op(12), &system_snapshot(), assertion, policy(), at(1030))
            .unwrap();
        // begin_restore: app_max thấp -> đúng, cùng UUID.
        let before = qa_tuple(&backup);
        let assertion = restore_assertion(
            &backup,
            op(13),
            secondary(),
            snap(1),
            1,
            RestoreKeyKind::RecoveryKey,
            1040,
        );
        assert_eq!(
            backup.begin_restore(
                op(13),
                &secondary_snapshot(),
                assertion,
                0,
                policy(),
                at(1040)
            ),
            Err(VaultBackupError::FormatUnsupported)
        );
        assert_eq!(qa_tuple(&backup), before);
        let assertion = restore_assertion(
            &backup,
            op(13),
            secondary(),
            snap(1),
            1,
            RestoreKeyKind::RecoveryKey,
            1040,
        );
        backup
            .begin_restore(
                op(13),
                &secondary_snapshot(),
                assertion,
                1,
                policy(),
                at(1040),
            )
            .unwrap();
        // complete_restore: sai thiết bị -> đúng thiết bị, cùng UUID.
        let before = qa_tuple(&backup);
        assert_eq!(
            backup.complete_restore(
                op(14),
                &primary_snapshot(),
                restore_completion(&backup, op(14), primary(), snap(1), 1050),
                policy(),
                at(1050)
            ),
            Err(VaultBackupError::AssertionMismatch)
        );
        assert_eq!(qa_tuple(&backup), before);
        backup
            .complete_restore(
                op(14),
                &secondary_snapshot(),
                restore_completion(&backup, op(14), secondary(), snap(1), 1050),
                policy(),
                at(1050),
            )
            .unwrap();
        // fail: nguyên nhân Unknown/CancelledByDisable/AbortedByOwner
        // qua đường hệ thống đều chặn; nguyên nhân đóng đúng cùng UUID.
        backup
            .start(
                op(15),
                &primary_snapshot(),
                snap(2),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1060),
            )
            .unwrap();
        for cause in [
            SnapshotFailureCause::Unknown,
            SnapshotFailureCause::CancelledByDisable,
            SnapshotFailureCause::AbortedByOwner,
        ] {
            let before = qa_tuple(&backup);
            assert_eq!(
                backup.fail(
                    op(16),
                    &system_snapshot(),
                    snap(2),
                    cause,
                    policy(),
                    at(1070)
                ),
                Err(VaultBackupError::InvalidPhase)
            );
            assert_eq!(qa_tuple(&backup), before);
        }
        backup
            .fail(
                op(16),
                &system_snapshot(),
                snap(2),
                SnapshotFailureCause::ProviderUnavailable,
                policy(),
                at(1070),
            )
            .unwrap();
        // confirm_cleanup: sai loại -> đúng loại, cùng UUID.
        let before = qa_tuple(&backup);
        let assertion = cleanup_assertion(
            &backup,
            op(17),
            snap(2),
            2,
            BackupCleanupKind::PrunedSnapshotDeletion,
            1080,
        );
        assert_eq!(
            backup.confirm_cleanup(op(17), &system_snapshot(), assertion, policy(), at(1080)),
            Err(VaultBackupError::InvalidPhase)
        );
        assert_eq!(qa_tuple(&backup), before);
        let assertion = cleanup_assertion(
            &backup,
            op(17),
            snap(2),
            2,
            BackupCleanupKind::IncompleteCleanup,
            1080,
        );
        backup
            .confirm_cleanup(op(17), &system_snapshot(), assertion, policy(), at(1080))
            .unwrap();
        // abort: sai snapshot id -> đúng, cùng UUID.
        backup
            .start(
                op(18),
                &primary_snapshot(),
                snap(3),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1090),
            )
            .unwrap();
        let before = qa_tuple(&backup);
        assert_eq!(
            backup.abort(op(19), &primary_snapshot(), snap(99), policy(), at(1100)),
            Err(VaultBackupError::InvalidPhase)
        );
        assert_eq!(qa_tuple(&backup), before);
        backup
            .abort(op(19), &primary_snapshot(), snap(3), policy(), at(1100))
            .unwrap();
        // disable: grant sai action -> grant đúng, cùng UUID.
        let before = qa_tuple(&backup);
        let cloud_grant = grant_axes(
            op(20),
            account(),
            primary(),
            SensitiveAction::DisconnectCloud {
                connection: id(77, crate::ids::CloudConnectionId::from_uuid),
            },
            ReauthenticationMethod::VaultPassword,
            1110,
            1210,
            1110,
        );
        assert_eq!(
            backup.disable(
                op(20),
                &primary_snapshot(),
                cloud_grant,
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1110)
            ),
            Err(VaultBackupError::GrantMismatch)
        );
        assert_eq!(qa_tuple(&backup), before);
        backup
            .disable(
                op(20),
                &primary_snapshot(),
                disable_grant(op(20), 1110),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1110),
            )
            .unwrap();
        // Xung đột thử lại không phá thử lại exact sau đó.
        let before = qa_tuple(&backup);
        assert_eq!(
            backup.configure(op(20), &primary_snapshot(), settings(), policy(), at(1120)),
            Err(VaultBackupError::OperationConflict)
        );
        assert_eq!(qa_tuple(&backup), before);
        assert_eq!(
            backup.disable(
                op(20),
                &primary_snapshot(),
                disable_grant(op(20), 1120),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1120)
            ),
            Ok(VaultBackupOutcome::AlreadyApplied)
        );
        assert_eq!(qa_tuple(&backup), before);
    }

    #[test]
    fn qa_idempotency_retry_degraded_authority_and_after_progress() {
        // Retry exact ngay sau thao tác nhưng thẩm quyền suy giảm:
        // lỗi thẩm quyền/clock/policy, trạng thái không đổi, retry
        // đúng sau đó vẫn AlreadyApplied.
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 1);
        let before = qa_tuple(&backup);
        let assertion = completion_assertion(&backup, op(11), snap(1), 1, 1, 1040);
        assert_eq!(
            backup.complete(
                op(11),
                &snapshot_with(
                    AccountState::Unknown,
                    None,
                    DeviceTrustState::Untrusted,
                    AccountRestriction::None
                ),
                assertion,
                policy(),
                at(1040)
            ),
            Err(VaultBackupError::AccountStateUnknown)
        );
        let assertion = completion_assertion(&backup, op(11), snap(1), 1, 1, 1040);
        assert_eq!(
            backup.complete(
                op(11),
                &system_snapshot(),
                assertion,
                VaultBackupPolicy {
                    min_retained_complete: 1,
                    ..policy()
                },
                at(1040)
            ),
            Err(VaultBackupError::InvalidPolicy)
        );
        // Assertion retry cửa sổ cũ (observed trước last_event) chặn;
        // expected_generation cũ chặn trước cửa sổ; trục khác là xung
        // đột trước cả hai.
        let stale = VerifiedBackupCompletionAssertion::from_server_verification(
            account(),
            primary(),
            snap(1),
            1,
            4096,
            1,
            op(11),
            backup.generation(),
            at(1029),
            at(1129),
        );
        assert_eq!(
            backup.complete(op(11), &system_snapshot(), stale, policy(), at(1040)),
            Err(VaultBackupError::AssertionOutsideValidityWindow)
        );
        let wrong_generation = VerifiedBackupCompletionAssertion::from_server_verification(
            account(),
            primary(),
            snap(1),
            1,
            4096,
            1,
            op(11),
            backup.generation() - 1,
            at(1029),
            at(1129),
        );
        assert_eq!(
            backup.complete(
                op(11),
                &system_snapshot(),
                wrong_generation,
                policy(),
                at(1040)
            ),
            Err(VaultBackupError::SnapshotMismatch)
        );
        let conflict = VerifiedBackupCompletionAssertion::from_server_verification(
            account(),
            primary(),
            snap(1),
            1,
            8192,
            1,
            op(11),
            backup.generation() - 1,
            at(1029),
            at(1129),
        );
        assert_eq!(
            backup.complete(op(11), &system_snapshot(), conflict, policy(), at(1040)),
            Err(VaultBackupError::OperationConflict)
        );
        assert_eq!(qa_tuple(&backup), before);
        let assertion = completion_assertion(&backup, op(11), snap(1), 1, 1, 1040);
        assert_eq!(
            backup.complete(op(11), &system_snapshot(), assertion, policy(), at(1040)),
            Ok(VaultBackupOutcome::AlreadyApplied)
        );
        assert_eq!(qa_tuple(&backup), before);
        // Sau khi trạng thái tiến, UUID cũ không còn là thao tác cuối:
        // aggregate áp dụng như thao tác mới hoặc chặn theo pha — khử
        // trùng lặp vĩnh viễn A-B-A là nghĩa vụ tầng gọi (doc module).
        // configure cũ sau khi đổi mode: áp dụng lại, generation tiến.
        let mut manual = settings();
        manual.mode = BackupMode::Manual;
        backup
            .configure(op(20), &primary_snapshot(), manual, policy(), at(1050))
            .unwrap();
        let generation = backup.generation();
        let outcome = backup
            .configure(op(2), &primary_snapshot(), settings(), policy(), at(1060))
            .unwrap();
        assert!(matches!(outcome, VaultBackupOutcome::Applied { .. }));
        assert_eq!(backup.generation(), generation + 1);
        assert_eq!(backup.settings(), Some(settings()));
        // start cũ (UUID + snapshot id còn trong tập theo dõi) chặn
        // SnapshotIdReused, không AlreadyApplied.
        assert_eq!(
            backup.start(
                op(10),
                &primary_snapshot(),
                snap(1),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1070)
            ),
            Err(VaultBackupError::SnapshotIdReused)
        );
        // disable cũ sau bật lại: grant tươi cùng UUID tắt lại thật.
        backup
            .disable(
                op(21),
                &primary_snapshot(),
                disable_grant(op(21), 1080),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1080),
            )
            .unwrap();
        backup
            .configure(op(22), &primary_snapshot(), settings(), policy(), at(1090))
            .unwrap();
        let outcome = backup
            .disable(
                op(21),
                &primary_snapshot(),
                disable_grant(op(21), 1100),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1100),
            )
            .unwrap();
        assert!(matches!(outcome, VaultBackupOutcome::Applied { .. }));
        assert!(matches!(backup.state(), VaultBackupState::Disabled { .. }));
        // begin_restore cũ sau pin đã kết thúc + thao tác chen giữa:
        // ghim lại thật với assertion tươi.
        let assertion = restore_assertion(
            &backup,
            op(23),
            primary(),
            snap(1),
            1,
            RestoreKeyKind::VaultPassword,
            1110,
        );
        backup
            .begin_restore(
                op(23),
                &primary_snapshot(),
                assertion,
                1,
                policy(),
                at(1110),
            )
            .unwrap();
        backup
            .abort_restore(op(24), &primary_snapshot(), snap(1), policy(), at(1120))
            .unwrap();
        let assertion = restore_assertion(
            &backup,
            op(23),
            primary(),
            snap(1),
            1,
            RestoreKeyKind::VaultPassword,
            1130,
        );
        let outcome = backup
            .begin_restore(
                op(23),
                &primary_snapshot(),
                assertion,
                1,
                policy(),
                at(1130),
            )
            .unwrap();
        assert!(matches!(outcome, VaultBackupOutcome::Applied { .. }));
        assert!(backup.restore_pin().is_some());
        // observe NoChange không ghi: cùng UUID observe lại vẫn
        // NoChange, tới khi TTL qua thì ghi hết hạn đúng một lần, retry
        // sau đó AlreadyApplied; UUID observe đó dùng cho configure là
        // xung đột chỉ khi nó đã thành thao tác cuối đã ghi.
        assert_eq!(
            backup.observe_time(op(25), &system_snapshot(), policy(), at(1140)),
            Ok(VaultBackupOutcome::NoChange)
        );
        assert_eq!(
            backup.observe_time(op(25), &system_snapshot(), policy(), at(1229)),
            Ok(VaultBackupOutcome::NoChange)
        );
        assert!(matches!(
            backup
                .observe_time(op(25), &system_snapshot(), policy(), at(1230))
                .unwrap(),
            VaultBackupOutcome::Applied { .. }
        ));
        assert_eq!(
            backup.observe_time(op(25), &system_snapshot(), policy(), at(1240)),
            Ok(VaultBackupOutcome::AlreadyApplied)
        );
        assert_eq!(
            backup.configure(op(25), &primary_snapshot(), settings(), policy(), at(1240)),
            Err(VaultBackupError::OperationConflict)
        );
    }

    #[test]
    fn qa_retention_prune_cleanup_order_interleavings() {
        // Failed dọn theo thứ tự bất kỳ; watermark chỉ tiến tại
        // prune-confirm và nhảy qua tiền tố đã trống.
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 1);
        backup
            .start(
                op(12),
                &primary_snapshot(),
                snap(2),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1040),
            )
            .unwrap();
        backup
            .fail(
                op(13),
                &system_snapshot(),
                snap(2),
                SnapshotFailureCause::UploadInterrupted,
                policy(),
                at(1050),
            )
            .unwrap();
        complete_one(&mut backup, 14, 3, 1060, 1);
        complete_one(&mut backup, 16, 4, 1080, 1);
        // seq1 PrunePending, seq2 Failed, seq3/4 Complete.
        assert_eq!(prune_pending_count(&backup), 1);
        assert_eq!(backup.pruned_through_sequence(), 0);
        // Dọn Failed seq2 trước: watermark đứng yên.
        let assertion = cleanup_assertion(
            &backup,
            op(20),
            snap(2),
            2,
            BackupCleanupKind::IncompleteCleanup,
            1100,
        );
        backup
            .confirm_cleanup(op(20), &system_snapshot(), assertion, policy(), at(1100))
            .unwrap();
        assert_eq!(backup.pruned_through_sequence(), 0);
        // Prune-confirm seq1: watermark nhảy qua seq2 đã trống, dừng ở
        // seq3 còn giữ.
        let assertion = cleanup_assertion(
            &backup,
            op(21),
            snap(1),
            1,
            BackupCleanupKind::PrunedSnapshotDeletion,
            1110,
        );
        backup
            .confirm_cleanup(op(21), &system_snapshot(), assertion, policy(), at(1110))
            .unwrap();
        assert_eq!(backup.pruned_through_sequence(), 2);
        qa_rehydrate_at(&backup, policy(), 1110);
        // Chiều ngược: prune-confirm trước khi Failed xen giữa còn giữ
        // thì watermark dừng trước Failed; dọn Failed không tiến
        // watermark; prune-confirm sau mới nhảy qua.
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 1);
        backup
            .start(
                op(12),
                &primary_snapshot(),
                snap(2),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1040),
            )
            .unwrap();
        backup
            .fail(
                op(13),
                &system_snapshot(),
                snap(2),
                SnapshotFailureCause::UploadInterrupted,
                policy(),
                at(1050),
            )
            .unwrap();
        complete_one(&mut backup, 14, 3, 1060, 1);
        complete_one(&mut backup, 16, 4, 1080, 1);
        let assertion = cleanup_assertion(
            &backup,
            op(20),
            snap(1),
            1,
            BackupCleanupKind::PrunedSnapshotDeletion,
            1100,
        );
        backup
            .confirm_cleanup(op(20), &system_snapshot(), assertion, policy(), at(1100))
            .unwrap();
        assert_eq!(backup.pruned_through_sequence(), 1);
        let assertion = cleanup_assertion(
            &backup,
            op(21),
            snap(2),
            2,
            BackupCleanupKind::IncompleteCleanup,
            1110,
        );
        backup
            .confirm_cleanup(op(21), &system_snapshot(), assertion, policy(), at(1110))
            .unwrap();
        assert_eq!(backup.pruned_through_sequence(), 1);
        complete_one(&mut backup, 22, 5, 1120, 1);
        assert_eq!(prune_pending_count(&backup), 1);
        let assertion = cleanup_assertion(
            &backup,
            op(24),
            snap(3),
            3,
            BackupCleanupKind::PrunedSnapshotDeletion,
            1140,
        );
        backup
            .confirm_cleanup(op(24), &system_snapshot(), assertion, policy(), at(1140))
            .unwrap();
        assert_eq!(backup.pruned_through_sequence(), 3);
        // PrunePending vẫn tính retention tới khi xác nhận: complete
        // tiếp prune bản Complete cũ nhất tiếp theo, không đụng pending.
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 1);
        complete_one(&mut backup, 12, 2, 1040, 1);
        complete_one(&mut backup, 14, 3, 1060, 1);
        assert_eq!(prune_pending_count(&backup), 1);
        complete_one(&mut backup, 16, 4, 1080, 1);
        assert_eq!(prune_pending_count(&backup), 2);
        assert_eq!(backup.complete_count(), 2);
        assert_eq!(backup.latest_complete().unwrap().sequence(), 4);
        // Xác nhận prune sai thứ tự (seq2 trước seq1) chặn nguyên tử;
        // đúng thứ tự cùng UUID qua.
        let before = qa_tuple(&backup);
        let assertion = cleanup_assertion(
            &backup,
            op(20),
            snap(2),
            2,
            BackupCleanupKind::PrunedSnapshotDeletion,
            1100,
        );
        assert_eq!(
            backup.confirm_cleanup(op(20), &system_snapshot(), assertion, policy(), at(1100)),
            Err(VaultBackupError::InvalidPhase)
        );
        assert_eq!(qa_tuple(&backup), before);
        let assertion = cleanup_assertion(
            &backup,
            op(20),
            snap(1),
            1,
            BackupCleanupKind::PrunedSnapshotDeletion,
            1100,
        );
        backup
            .confirm_cleanup(op(20), &system_snapshot(), assertion, policy(), at(1100))
            .unwrap();
        assert_eq!(backup.pruned_through_sequence(), 1);
        // Sàn retention nâng giữa lịch sử: min 2 -> 4 không prune tới
        // khi vượt 4; trần 5 đầy Complete thuần thì đường thoát mở.
        let raised = VaultBackupPolicy {
            min_retained_complete: 4,
            max_tracked_snapshots: 5,
            ..policy()
        };
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 1);
        complete_one(&mut backup, 12, 2, 1040, 1);
        complete_one_with_policy(&mut backup, 14, 3, 1060, 1, raised);
        complete_one_with_policy(&mut backup, 16, 4, 1080, 1, raised);
        assert_eq!(backup.complete_count(), 4);
        assert_eq!(prune_pending_count(&backup), 0);
        complete_one_with_policy(&mut backup, 18, 5, 1100, 1, raised);
        assert_eq!(backup.complete_count(), 4);
        assert_eq!(prune_pending_count(&backup), 1);
        // Đích bất biến cả khi mọi snapshot đã dọn hết; mode/network
        // vẫn đổi được, đổi id hoặc kind đều chặn, Unknown thắng
        // immutable.
        let mut backup = enabled();
        backup
            .start(
                op(10),
                &primary_snapshot(),
                snap(1),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1020),
            )
            .unwrap();
        backup
            .fail(
                op(11),
                &system_snapshot(),
                snap(1),
                SnapshotFailureCause::UploadInterrupted,
                policy(),
                at(1030),
            )
            .unwrap();
        let assertion = cleanup_assertion(
            &backup,
            op(12),
            snap(1),
            1,
            BackupCleanupKind::IncompleteCleanup,
            1040,
        );
        backup
            .confirm_cleanup(op(12), &system_snapshot(), assertion, policy(), at(1040))
            .unwrap();
        assert!(backup.snapshots().is_empty());
        assert!(backup.has_any_snapshot());
        // Snapshot id vừa dọn còn là thao tác cuối: dùng lại bị chặn.
        assert_eq!(
            backup.start(
                op(14),
                &primary_snapshot(),
                snap(1),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1040)
            ),
            Err(VaultBackupError::SnapshotIdReused)
        );
        for changed in [
            BackupSettings {
                destination: other_destination(),
                ..settings()
            },
            BackupSettings {
                destination_kind: BackupDestinationKind::OneDrive,
                ..settings()
            },
        ] {
            assert_eq!(
                backup.configure(op(13), &primary_snapshot(), changed, policy(), at(1050)),
                Err(VaultBackupError::DestinationImmutable)
            );
        }
        let unknown_and_moved = BackupSettings {
            destination: other_destination(),
            destination_kind: BackupDestinationKind::Unknown,
            ..settings()
        };
        assert_eq!(
            backup.configure(
                op(13),
                &primary_snapshot(),
                unknown_and_moved,
                policy(),
                at(1050)
            ),
            Err(VaultBackupError::UnsupportedDestinationKind)
        );
        let mode_network = BackupSettings {
            mode: BackupMode::Manual,
            network: BackupNetworkPolicy::CellularAllowed,
            ..settings()
        };
        backup
            .configure(
                op(13),
                &primary_snapshot(),
                mode_network,
                policy(),
                at(1050),
            )
            .unwrap();
        // Sau thao tác chen giữa aggregate cho dùng lại snapshot id đã
        // dọn (khử trùng lặp vĩnh viễn là nghĩa vụ tầng gọi), sequence
        // vẫn đơn điệu.
        backup
            .configure(
                op(15),
                &primary_snapshot(),
                mode_network,
                policy(),
                at(1070),
            )
            .unwrap();
        backup
            .start(
                op(16),
                &primary_snapshot(),
                snap(1),
                BackupNetworkObservation::Cellular,
                policy(),
                at(1080),
            )
            .unwrap();
        assert_eq!(backup.writing().unwrap().sequence(), 2);
        qa_rehydrate_at(&backup, policy(), 1080);
    }

    #[test]
    fn qa_lowered_cap_escape_boundary_matrix() {
        let history_policy = VaultBackupPolicy {
            min_retained_complete: 4,
            max_tracked_snapshots: 6,
            ..policy()
        };
        let lowered = VaultBackupPolicy {
            min_retained_complete: 2,
            max_tracked_snapshots: 3,
            ..policy()
        };
        // Lịch sử 4 Complete, trần hạ 3: thoát đúng một Writing vượt
        // trần; Writing thứ hai chặn; fail bản thoát thì chặn tới khi
        // dọn Failed, rồi thoát lại được.
        let mut backup = complete_history(4, history_policy);
        assert_eq!(backup.snapshots().len(), 4);
        // Mọi cổng khác của start vẫn nguyên trên đường thoát, và bị
        // từ chối không tiêu hao UUID.
        assert_eq!(
            backup.start(
                op(30),
                &secondary_snapshot(),
                snap(5),
                BackupNetworkObservation::Wifi,
                lowered,
                at(1200)
            ),
            Err(VaultBackupError::DeviceNotPrimary)
        );
        assert_eq!(
            backup.start(
                op(30),
                &qa_pending_snapshot(),
                snap(5),
                BackupNetworkObservation::Wifi,
                lowered,
                at(1200)
            ),
            Err(VaultBackupError::AccountRestricted)
        );
        assert_eq!(
            backup.start(
                op(30),
                &primary_snapshot(),
                snap(5),
                BackupNetworkObservation::Cellular,
                lowered,
                at(1200)
            ),
            Err(VaultBackupError::NetworkNotAllowed)
        );
        assert_eq!(
            backup.start(
                op(30),
                &primary_snapshot(),
                snap(1),
                BackupNetworkObservation::Wifi,
                lowered,
                at(1200)
            ),
            Err(VaultBackupError::SnapshotIdReused)
        );
        backup
            .start(
                op(30),
                &primary_snapshot(),
                snap(5),
                BackupNetworkObservation::Wifi,
                lowered,
                at(1200),
            )
            .unwrap();
        assert_eq!(backup.snapshots().len(), 5);
        assert_eq!(
            backup.start(
                op(31),
                &primary_snapshot(),
                snap(6),
                BackupNetworkObservation::Wifi,
                lowered,
                at(1210)
            ),
            Err(VaultBackupError::WritingInProgress)
        );
        backup
            .fail(
                op(31),
                &system_snapshot(),
                snap(5),
                SnapshotFailureCause::UploadInterrupted,
                lowered,
                at(1210),
            )
            .unwrap();
        assert_eq!(
            backup.start(
                op(32),
                &primary_snapshot(),
                snap(6),
                BackupNetworkObservation::Wifi,
                lowered,
                at(1220)
            ),
            Err(VaultBackupError::TrackedSnapshotLimit)
        );
        let assertion = cleanup_assertion(
            &backup,
            op(33),
            snap(5),
            5,
            BackupCleanupKind::IncompleteCleanup,
            1230,
        );
        backup
            .confirm_cleanup(op(33), &system_snapshot(), assertion, lowered, at(1230))
            .unwrap();
        backup
            .start(
                op(32),
                &primary_snapshot(),
                snap(6),
                BackupNetworkObservation::Wifi,
                lowered,
                at(1240),
            )
            .unwrap();
        // Hoàn tất bản thoát prune xuống đúng sàn 2 (3 PrunePending);
        // start chặn ở từng bước dọn cho tới khi tracked < trần.
        let assertion = completion_assertion(&backup, op(34), snap(6), 6, 1, 1250);
        let outcome = backup
            .complete(op(34), &system_snapshot(), assertion, lowered, at(1250))
            .unwrap();
        assert_eq!(backup.complete_count(), 2);
        assert_eq!(prune_pending_count(&backup), 3);
        assert_eq!(
            effects_of(outcome),
            vec![
                VaultBackupEffect::Audit(VaultBackupAuditKind::SnapshotCompleted),
                VaultBackupEffect::DeletePrunedSnapshot {
                    snapshot_id: snap(1),
                    sequence: 1
                },
                VaultBackupEffect::DeletePrunedSnapshot {
                    snapshot_id: snap(2),
                    sequence: 2
                },
                VaultBackupEffect::DeletePrunedSnapshot {
                    snapshot_id: snap(3),
                    sequence: 3
                },
                VaultBackupEffect::NotifyOwner(VaultBackupNotificationKind::BackupCompleted),
            ]
        );
        let mut operation = 40_u128;
        let mut now = 1260_i64;
        while prune_pending_count(&backup) > 0 {
            assert_eq!(
                backup.start(
                    op(50),
                    &primary_snapshot(),
                    snap(7),
                    BackupNetworkObservation::Wifi,
                    lowered,
                    at(now)
                ),
                Err(VaultBackupError::TrackedSnapshotLimit)
            );
            let (snapshot_id, sequence) = backup
                .snapshots()
                .iter()
                .find(|entry| matches!(entry.state(), VaultSnapshotState::PrunePending { .. }))
                .map(|entry| (entry.id(), entry.sequence()))
                .unwrap();
            let assertion = cleanup_assertion(
                &backup,
                op(operation),
                snapshot_id,
                sequence,
                BackupCleanupKind::PrunedSnapshotDeletion,
                now,
            );
            backup
                .confirm_cleanup(
                    op(operation),
                    &system_snapshot(),
                    assertion,
                    lowered,
                    at(now),
                )
                .unwrap();
            operation += 1;
            now += 10;
        }
        assert_eq!(backup.snapshots().len(), 2);
        assert_eq!(backup.pruned_through_sequence(), 3);
        backup
            .start(
                op(50),
                &primary_snapshot(),
                snap(7),
                BackupNetworkObservation::Wifi,
                lowered,
                at(now),
            )
            .unwrap();
        qa_rehydrate_at(&backup, lowered, now);
        // Trần chạm đúng (tracked == cap) Complete thuần cũng thoát;
        // có Failed/PrunePending xen thì không thoát dù Complete > sàn.
        let mut backup = complete_history(3, history_policy);
        backup
            .start(
                op(30),
                &primary_snapshot(),
                snap(4),
                BackupNetworkObservation::Wifi,
                lowered,
                at(1200),
            )
            .unwrap();
        backup
            .abort(op(31), &primary_snapshot(), snap(4), lowered, at(1210))
            .unwrap();
        assert_eq!(
            backup.start(
                op(32),
                &primary_snapshot(),
                snap(5),
                BackupNetworkObservation::Wifi,
                lowered,
                at(1220)
            ),
            Err(VaultBackupError::TrackedSnapshotLimit)
        );
        // Disable hủy bản thoát, bật lại vẫn chặn tới khi dọn Failed.
        let mut backup = complete_history(4, history_policy);
        backup
            .start(
                op(30),
                &primary_snapshot(),
                snap(5),
                BackupNetworkObservation::Wifi,
                lowered,
                at(1200),
            )
            .unwrap();
        backup
            .disable(
                op(31),
                &primary_snapshot(),
                disable_grant(op(31), 1210),
                presenter_session_binding(),
                lowered,
                sensitive_policy(),
                at(1210),
            )
            .unwrap();
        backup
            .configure(op(32), &primary_snapshot(), settings(), lowered, at(1220))
            .unwrap();
        assert_eq!(
            backup.start(
                op(33),
                &primary_snapshot(),
                snap(6),
                BackupNetworkObservation::Wifi,
                lowered,
                at(1230)
            ),
            Err(VaultBackupError::TrackedSnapshotLimit)
        );
        let assertion = cleanup_assertion(
            &backup,
            op(34),
            snap(5),
            5,
            BackupCleanupKind::IncompleteCleanup,
            1240,
        );
        backup
            .confirm_cleanup(op(34), &system_snapshot(), assertion, lowered, at(1240))
            .unwrap();
        backup
            .start(
                op(33),
                &primary_snapshot(),
                snap(6),
                BackupNetworkObservation::Wifi,
                lowered,
                at(1250),
            )
            .unwrap();
        qa_rehydrate_at(&backup, lowered, 1250);
    }

    #[test]
    fn qa_restore_format_device_pin_matrix() {
        // Format bản mới nhất bằng đúng trần ứng dụng khôi phục
        // được; trần thấp hơn format bị chặn (bản cũ hơn bản mới
        // nhất bị chống rollback CTO D4 chặn riêng).
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 2);
        for (app_max, expected_ok) in [(1, false), (2, true)] {
            let assertion = restore_assertion(
                &backup,
                op(20),
                secondary(),
                snap(1),
                1,
                RestoreKeyKind::RecoveryKey,
                1060,
            );
            let result = backup.begin_restore(
                op(20),
                &secondary_snapshot(),
                assertion,
                app_max,
                policy(),
                at(1060),
            );
            assert_eq!(result.is_ok(), expected_ok);
            if !expected_ok {
                assert_eq!(result, Err(VaultBackupError::FormatUnsupported));
            }
        }
        // Finish: pending không chặn, Inactive/Unknown restriction
        // chặn, sai thiết bị/snapshot chặn nguyên tử; nhãn trust phụ
        // nhưng đúng device_id của pin thì qua (trust do tầng gọi suy).
        assert_eq!(
            backup.complete_restore(
                op(21),
                &snapshot_with(
                    AccountState::Inactive,
                    Some(secondary()),
                    DeviceTrustState::TrustedSecondary,
                    AccountRestriction::None
                ),
                restore_completion(&backup, op(21), secondary(), snap(1), 1070),
                policy(),
                at(1070)
            ),
            Err(VaultBackupError::AccountNotActive)
        );
        assert_eq!(
            backup.complete_restore(
                op(21),
                &snapshot_with(
                    AccountState::Active,
                    Some(secondary()),
                    DeviceTrustState::TrustedSecondary,
                    AccountRestriction::Unknown
                ),
                restore_completion(&backup, op(21), secondary(), snap(1), 1070),
                policy(),
                at(1070)
            ),
            Err(VaultBackupError::RestrictionUnknown)
        );
        assert_eq!(
            backup.complete_restore(
                op(21),
                &primary_snapshot(),
                restore_completion(&backup, op(21), primary(), snap(1), 1070),
                policy(),
                at(1070)
            ),
            Err(VaultBackupError::AssertionMismatch)
        );
        assert_eq!(
            backup.complete_restore(
                op(21),
                &secondary_snapshot(),
                restore_completion(&backup, op(21), secondary(), snap(2), 1070),
                policy(),
                at(1070)
            ),
            Err(VaultBackupError::AssertionMismatch)
        );
        backup
            .complete_restore(
                op(21),
                &snapshot_with(
                    AccountState::Active,
                    Some(secondary()),
                    DeviceTrustState::TrustedSecondary,
                    AccountRestriction::PendingEmailChangeWithoutOldEmail {
                        initiator: RestrictionInitiator::Unknown,
                    },
                ),
                restore_completion(&backup, op(21), secondary(), snap(1), 1070),
                policy(),
                at(1070),
            )
            .unwrap();
        // Pin target không phải Complete: Writing/Failed/PrunePending/
        // không tồn tại/sequence lệch đều chặn; assertion device lệch
        // thiết bị đích trong snapshot là AssertionMismatch.
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 1);
        complete_one(&mut backup, 12, 2, 1040, 1);
        complete_one(&mut backup, 14, 3, 1060, 1);
        backup
            .start(
                op(20),
                &primary_snapshot(),
                snap(4),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1080),
            )
            .unwrap();
        backup
            .fail(
                op(21),
                &system_snapshot(),
                snap(4),
                SnapshotFailureCause::UploadInterrupted,
                policy(),
                at(1090),
            )
            .unwrap();
        backup
            .start(
                op(22),
                &primary_snapshot(),
                snap(5),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1100),
            )
            .unwrap();
        for (snapshot_id, sequence) in [(snap(1), 1), (snap(4), 4), (snap(5), 5), (snap(99), 99)] {
            let assertion = restore_assertion(
                &backup,
                op(23),
                primary(),
                snapshot_id,
                sequence,
                RestoreKeyKind::VaultPassword,
                1110,
            );
            assert_eq!(
                backup.begin_restore(
                    op(23),
                    &primary_snapshot(),
                    assertion,
                    1,
                    policy(),
                    at(1110)
                ),
                Err(VaultBackupError::InvalidPhase),
                "seq {sequence}"
            );
        }
        let assertion = restore_assertion(
            &backup,
            op(23),
            primary(),
            snap(3),
            2,
            RestoreKeyKind::VaultPassword,
            1110,
        );
        assert_eq!(
            backup.begin_restore(
                op(23),
                &primary_snapshot(),
                assertion,
                1,
                policy(),
                at(1110)
            ),
            Err(VaultBackupError::AssertionMismatch)
        );
        let assertion = restore_assertion(
            &backup,
            op(23),
            secondary(),
            snap(3),
            3,
            RestoreKeyKind::VaultPassword,
            1110,
        );
        assert_eq!(
            backup.begin_restore(
                op(23),
                &primary_snapshot(),
                assertion,
                1,
                policy(),
                at(1110)
            ),
            Err(VaultBackupError::AssertionMismatch)
        );
        // Cả hai loại khóa, cả hai thiết bị tin cậy đều ghim/kết thúc
        // được; ghim lại cùng bản sau khi kết thúc bằng UUID mới được.
        for (index, (device, snapshot, key_kind)) in [
            (primary(), primary_snapshot(), RestoreKeyKind::VaultPassword),
            (
                secondary(),
                secondary_snapshot(),
                RestoreKeyKind::RecoveryKey,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let now = 1120 + (index as i64) * 20;
            let assertion = restore_assertion(&backup, op(24), device, snap(3), 3, key_kind, now);
            backup
                .begin_restore(op(24), &snapshot, assertion, 1, policy(), at(now))
                .unwrap();
            backup
                .abort_restore(op(25), &snapshot, snap(3), policy(), at(now + 10))
                .unwrap();
        }
        qa_rehydrate_at(&backup, policy(), 1150);
    }

    #[test]
    fn qa_disable_grant_boundaries_and_method_mint() {
        // Cửa sổ grant đúng trần nhỏ hơn cả hai chiều qua; trần + 1
        // chặn; observed == floor, now == valid_until - 1 qua, now ==
        // valid_until chặn (mint grant tại observed).
        let narrow_vault = VaultBackupPolicy {
            max_assertion_window_seconds: 100,
            ..policy()
        };
        let mut backup = enabled();
        let grant = grant_axes(
            op(10),
            account(),
            primary(),
            SensitiveAction::DisableBackup,
            ReauthenticationMethod::VaultPassword,
            1010,
            1110,
            1010,
        );
        backup
            .disable(
                op(10),
                &primary_snapshot(),
                grant,
                presenter_session_binding(),
                narrow_vault,
                sensitive_policy(),
                at(1109),
            )
            .unwrap();
        let mut backup = enabled();
        let grant = grant_axes(
            op(10),
            account(),
            primary(),
            SensitiveAction::DisableBackup,
            ReauthenticationMethod::BiometricCurrentSet,
            1010,
            1110,
            1010,
        );
        backup
            .disable(
                op(10),
                &primary_snapshot(),
                grant,
                presenter_session_binding(),
                policy(),
                SensitiveActionPolicy {
                    max_reauthentication_window_secs: 100,
                },
                at(1010),
            )
            .unwrap();
        let mut backup = enabled();
        let grant = grant_axes(
            op(10),
            account(),
            primary(),
            SensitiveAction::DisableBackup,
            ReauthenticationMethod::VaultPassword,
            1010,
            1111,
            1010,
        );
        assert_eq!(
            backup.disable(
                op(10),
                &primary_snapshot(),
                grant,
                presenter_session_binding(),
                narrow_vault,
                sensitive_policy(),
                at(1010)
            ),
            Err(VaultBackupError::GrantWindowTooLong)
        );
        let grant = grant_axes(
            op(10),
            account(),
            primary(),
            SensitiveAction::DisableBackup,
            ReauthenticationMethod::VaultPassword,
            1010,
            1110,
            1010,
        );
        assert_eq!(
            backup.disable(
                op(10),
                &primary_snapshot(),
                grant,
                presenter_session_binding(),
                narrow_vault,
                sensitive_policy(),
                at(1110)
            ),
            Err(VaultBackupError::GrantOutsideValidityWindow)
        );
        // Pending email do thiết bị khác khởi tạo không chặn
        // disable/abort; Unknown restriction
        // chặn; grant gắn thiết bị khác thiết bị chính trong snapshot
        // là GrantMismatch kể cả snapshot mang nhãn TrustedPrimary với
        // device_id phụ.
        let mut backup = enabled();
        backup
            .disable(
                op(10),
                &qa_pending_snapshot(),
                disable_grant(op(10), 1020),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            )
            .unwrap();
        let mut backup = enabled();
        assert_eq!(
            backup.disable(
                op(10),
                &snapshot_with(
                    AccountState::Active,
                    Some(primary()),
                    DeviceTrustState::TrustedPrimary,
                    AccountRestriction::Unknown
                ),
                disable_grant(op(10), 1020),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020)
            ),
            Err(VaultBackupError::RestrictionUnknown)
        );
        let secondary_as_primary = snapshot_with(
            AccountState::Active,
            Some(secondary()),
            DeviceTrustState::TrustedPrimary,
            AccountRestriction::None,
        );
        assert_eq!(
            backup.disable(
                op(10),
                &secondary_as_primary,
                disable_grant(op(10), 1020),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020)
            ),
            Err(VaultBackupError::GrantMismatch)
        );
        let grant = grant_axes(
            op(10),
            account(),
            secondary(),
            SensitiveAction::DisableBackup,
            ReauthenticationMethod::VaultPassword,
            1020,
            1120,
            1020,
        );
        backup
            .disable(
                op(10),
                &secondary_as_primary,
                grant,
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            )
            .unwrap();
        // Phương thức RecoveryKey/Unknown: hoặc tầng mint grant đã
        // chặn (GrantMethodNotAllowed không đạt được qua đường công
        // khai), hoặc aggregate chặn — không bao giờ tắt được.
        for method in [
            ReauthenticationMethod::RecoveryKey,
            ReauthenticationMethod::Unknown,
        ] {
            let context = SensitiveActionContext {
                account_id: account(),
                account_state: AccountState::Active,
                device_id: Some(primary()),
                device_trust: DeviceTrustState::TrustedPrimary,
                session_authentication: SessionAuthentication::TrustedDevice,
                restriction: AccountRestriction::None,
            };
            let evidence =
                VerifiedReauthentication::from_server_verification_with_binding_and_session(
                    account(),
                    Some(primary()),
                    id(op(10).as_uuid().as_u128(), SensitiveOperationId::from_uuid),
                    SensitiveAction::DisableBackup,
                    method,
                    at(1020),
                    at(1120),
                    crate::sensitive_action::SensitiveGrantBinding {
                        param_digest: [1; 32],
                        fence_digest: [2; 32],
                        audience_digest: [3; 32],
                        digest_version: 1,
                    },
                    presenter_session_binding(),
                );
            let minted = authorize_sensitive_action(
                context,
                SensitiveAction::DisableBackup,
                Some(evidence),
                sensitive_policy(),
                at(1020),
            );
            if let Ok(grant) = minted {
                let mut backup = enabled();
                let before = qa_tuple(&backup);
                assert_eq!(
                    backup.disable(
                        op(10),
                        &primary_snapshot(),
                        grant,
                        presenter_session_binding(),
                        policy(),
                        sensitive_policy(),
                        at(1020)
                    ),
                    Err(VaultBackupError::GrantMethodNotAllowed)
                );
                assert_eq!(qa_tuple(&backup), before);
            }
        }
        // Precedence disable: grant mismatch thắng phase; cửa sổ thắng
        // phase; grant đúng + Disabled mới là InvalidPhase.
        let mut backup = qa_disabled_with_complete();
        let bad_grant = grant_axes(
            op(30),
            other_account(),
            primary(),
            SensitiveAction::DisableBackup,
            ReauthenticationMethod::VaultPassword,
            1050,
            1150,
            1050,
        );
        assert_eq!(
            backup.disable(
                op(30),
                &primary_snapshot(),
                bad_grant,
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1050)
            ),
            Err(VaultBackupError::GrantMismatch)
        );
        assert_eq!(
            backup.disable(
                op(30),
                &primary_snapshot(),
                disable_grant(op(30), 1050),
                presenter_session_binding(),
                VaultBackupPolicy {
                    max_assertion_window_seconds: 50,
                    ..policy()
                },
                sensitive_policy(),
                at(1050)
            ),
            Err(VaultBackupError::GrantWindowTooLong)
        );
    }

    #[test]
    fn qa_effects_exact_order_and_once() {
        let mut backup = created();
        assert_eq!(
            effects_of(
                backup
                    .configure(op(2), &primary_snapshot(), settings(), policy(), at(1010))
                    .unwrap()
            ),
            vec![VaultBackupEffect::Audit(VaultBackupAuditKind::Configured)]
        );
        assert_eq!(
            effects_of(
                backup
                    .start(
                        op(3),
                        &primary_snapshot(),
                        snap(1),
                        BackupNetworkObservation::Wifi,
                        policy(),
                        at(1020)
                    )
                    .unwrap()
            ),
            vec![VaultBackupEffect::Audit(
                VaultBackupAuditKind::SnapshotStarted
            )]
        );
        let assertion = completion_assertion(&backup, op(4), snap(1), 1, 1, 1030);
        assert_eq!(
            effects_of(
                backup
                    .complete(op(4), &system_snapshot(), assertion, policy(), at(1030))
                    .unwrap()
            ),
            vec![
                VaultBackupEffect::Audit(VaultBackupAuditKind::SnapshotCompleted),
                VaultBackupEffect::NotifyOwner(VaultBackupNotificationKind::BackupCompleted),
            ]
        );
        // Fail và abort cùng hình hiệu ứng, đúng snapshot/sequence.
        backup
            .start(
                op(5),
                &primary_snapshot(),
                snap(2),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1040),
            )
            .unwrap();
        assert_eq!(
            effects_of(
                backup
                    .fail(
                        op(6),
                        &system_snapshot(),
                        snap(2),
                        SnapshotFailureCause::UploadInterrupted,
                        policy(),
                        at(1050)
                    )
                    .unwrap()
            ),
            vec![
                VaultBackupEffect::Audit(VaultBackupAuditKind::SnapshotFailed),
                VaultBackupEffect::CleanupIncompleteSnapshot {
                    snapshot_id: snap(2),
                    sequence: 2
                },
                VaultBackupEffect::NotifyOwner(VaultBackupNotificationKind::BackupFailed),
            ]
        );
        let assertion = cleanup_assertion(
            &backup,
            op(7),
            snap(2),
            2,
            BackupCleanupKind::IncompleteCleanup,
            1060,
        );
        assert_eq!(
            effects_of(
                backup
                    .confirm_cleanup(op(7), &system_snapshot(), assertion, policy(), at(1060))
                    .unwrap()
            ),
            vec![VaultBackupEffect::Audit(
                VaultBackupAuditKind::CleanupConfirmed
            )]
        );
        backup
            .start(
                op(8),
                &primary_snapshot(),
                snap(3),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1070),
            )
            .unwrap();
        assert_eq!(
            effects_of(
                backup
                    .abort(op(9), &primary_snapshot(), snap(3), policy(), at(1080))
                    .unwrap()
            ),
            vec![
                VaultBackupEffect::Audit(VaultBackupAuditKind::SnapshotFailed),
                VaultBackupEffect::CleanupIncompleteSnapshot {
                    snapshot_id: snap(3),
                    sequence: 3
                },
                VaultBackupEffect::NotifyOwner(VaultBackupNotificationKind::BackupFailed),
            ]
        );
        // Restore complete/abort/observe-expire.
        let assertion = restore_assertion(
            &backup,
            op(10),
            secondary(),
            snap(1),
            1,
            RestoreKeyKind::RecoveryKey,
            1090,
        );
        assert_eq!(
            effects_of(
                backup
                    .begin_restore(
                        op(10),
                        &secondary_snapshot(),
                        assertion,
                        1,
                        policy(),
                        at(1090)
                    )
                    .unwrap()
            ),
            vec![VaultBackupEffect::Audit(
                VaultBackupAuditKind::RestoreStarted
            )]
        );
        assert_eq!(
            effects_of(
                backup
                    .complete_restore(
                        op(11),
                        &secondary_snapshot(),
                        restore_completion(&backup, op(11), secondary(), snap(1), 1100),
                        policy(),
                        at(1100)
                    )
                    .unwrap()
            ),
            vec![
                VaultBackupEffect::Audit(VaultBackupAuditKind::RestoreCompleted),
                VaultBackupEffect::VaultRestoreVerified {
                    snapshot_id: snap(1),
                    sequence: 1,
                    device_id: secondary(),
                    key_kind: RestoreKeyKind::RecoveryKey,
                    begin_operation_id: op(10),
                    complete_operation_id: op(11),
                    manifest_digest: [7; 32],
                },
            ]
        );
        let assertion = restore_assertion(
            &backup,
            op(12),
            secondary(),
            snap(1),
            1,
            RestoreKeyKind::RecoveryKey,
            1110,
        );
        backup
            .begin_restore(
                op(12),
                &secondary_snapshot(),
                assertion,
                1,
                policy(),
                at(1110),
            )
            .unwrap();
        assert_eq!(
            effects_of(
                backup
                    .abort_restore(op(13), &secondary_snapshot(), snap(1), policy(), at(1120))
                    .unwrap()
            ),
            vec![VaultBackupEffect::Audit(
                VaultBackupAuditKind::RestoreAborted
            )]
        );
        let assertion = restore_assertion(
            &backup,
            op(14),
            secondary(),
            snap(1),
            1,
            RestoreKeyKind::RecoveryKey,
            1130,
        );
        backup
            .begin_restore(
                op(14),
                &secondary_snapshot(),
                assertion,
                1,
                policy(),
                at(1130),
            )
            .unwrap();
        assert_eq!(
            effects_of(
                backup
                    .observe_time(op(15), &system_snapshot(), policy(), at(1230))
                    .unwrap()
            ),
            vec![VaultBackupEffect::Audit(
                VaultBackupAuditKind::RestorePinExpired
            )]
        );
        // Disable không Writing: không CleanupIncompleteSnapshot.
        assert_eq!(
            effects_of(
                backup
                    .disable(
                        op(16),
                        &primary_snapshot(),
                        disable_grant(op(16), 1240),
                        presenter_session_binding(),
                        policy(),
                        sensitive_policy(),
                        at(1240)
                    )
                    .unwrap()
            ),
            vec![
                VaultBackupEffect::Audit(VaultBackupAuditKind::Disabled),
                VaultBackupEffect::CancelScheduledBackup,
                VaultBackupEffect::NotifyOwnerSecurityEvent(
                    VaultBackupNotificationKind::BackupDisabled
                ),
            ]
        );
        // Disable có Writing: cleanup nằm giữa cancel-schedule và notify.
        backup
            .configure(op(17), &primary_snapshot(), settings(), policy(), at(1250))
            .unwrap();
        backup
            .start(
                op(18),
                &primary_snapshot(),
                snap(4),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1260),
            )
            .unwrap();
        assert_eq!(
            effects_of(
                backup
                    .disable(
                        op(19),
                        &primary_snapshot(),
                        disable_grant(op(19), 1270),
                        presenter_session_binding(),
                        policy(),
                        sensitive_policy(),
                        at(1270)
                    )
                    .unwrap()
            ),
            vec![
                VaultBackupEffect::Audit(VaultBackupAuditKind::Disabled),
                VaultBackupEffect::CancelScheduledBackup,
                VaultBackupEffect::CleanupIncompleteSnapshot {
                    snapshot_id: snap(4),
                    sequence: 4
                },
                VaultBackupEffect::NotifyOwnerSecurityEvent(
                    VaultBackupNotificationKind::BackupDisabled
                ),
            ]
        );
        // NoChange/AlreadyApplied không mang hiệu ứng (biến thể đóng).
        backup
            .configure(op(20), &primary_snapshot(), settings(), policy(), at(1280))
            .unwrap();
        assert_eq!(
            backup
                .configure(op(21), &primary_snapshot(), settings(), policy(), at(1290))
                .unwrap(),
            VaultBackupOutcome::NoChange
        );
        assert_eq!(
            backup
                .configure(op(21), &primary_snapshot(), settings(), policy(), at(1300))
                .unwrap(),
            VaultBackupOutcome::NoChange
        );
        assert_eq!(
            backup.observe_time(op(22), &system_snapshot(), policy(), at(1300)),
            Ok(VaultBackupOutcome::NoChange)
        );
    }

    #[test]
    fn qa_queries_all_states_and_backup_due_matrix() {
        // Genesis / Enabled chưa snapshot / Writing / Failed / dọn hết.
        let backup = created();
        assert!(backup.latest_complete().is_none());
        assert_eq!(backup.last_success_at(), None);
        assert_eq!(backup.complete_count(), 0);
        assert!(!backup.has_any_snapshot());
        assert!(!backup.has_complete());
        assert!(!backup.has_writing());
        assert!(backup.restore_pin().is_none());
        assert!(!backup.backup_due(at(i64::MAX), 1));
        let mut backup = enabled();
        assert!(!backup.has_any_snapshot());
        backup
            .start(
                op(10),
                &primary_snapshot(),
                snap(1),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1020),
            )
            .unwrap();
        assert!(backup.has_any_snapshot());
        assert!(backup.has_writing());
        assert_eq!(backup.writing().unwrap().sequence(), 1);
        assert_eq!(backup.last_success_at(), None);
        backup
            .fail(
                op(11),
                &system_snapshot(),
                snap(1),
                SnapshotFailureCause::UploadInterrupted,
                policy(),
                at(1030),
            )
            .unwrap();
        assert!(!backup.has_writing());
        assert!(!backup.has_complete());
        assert_eq!(backup.last_success_at(), None);
        // Chưa từng thành công: due tính từ mốc bật, không từ mốc fail.
        assert!(!backup.backup_due(at(1069), 60));
        assert!(backup.backup_due(at(1070), 60));
        let assertion = cleanup_assertion(
            &backup,
            op(12),
            snap(1),
            1,
            BackupCleanupKind::IncompleteCleanup,
            1040,
        );
        backup
            .confirm_cleanup(op(12), &system_snapshot(), assertion, policy(), at(1040))
            .unwrap();
        assert!(backup.has_any_snapshot());
        assert!(backup.snapshots().is_empty());
        assert_eq!(backup.last_success_at(), None);
        // Complete + PrunePending + Failed + Writing đồng thời.
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 1);
        complete_one(&mut backup, 12, 2, 1040, 1);
        complete_one(&mut backup, 14, 3, 1060, 1);
        backup
            .start(
                op(20),
                &primary_snapshot(),
                snap(4),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1080),
            )
            .unwrap();
        backup
            .fail(
                op(21),
                &system_snapshot(),
                snap(4),
                SnapshotFailureCause::ProviderUnavailable,
                policy(),
                at(1090),
            )
            .unwrap();
        backup
            .start(
                op(22),
                &primary_snapshot(),
                snap(5),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1100),
            )
            .unwrap();
        assert_eq!(backup.latest_complete().unwrap().sequence(), 3);
        assert_eq!(backup.last_success_at(), Some(at(1070)));
        assert_eq!(backup.complete_count(), 2);
        assert!(backup.has_complete());
        assert!(backup.has_writing());
        assert!(!backup.backup_due(at(99999), 60));
        backup
            .abort(op(23), &primary_snapshot(), snap(5), policy(), at(1110))
            .unwrap();
        assert!(backup.backup_due(at(1130), 60));
        assert!(!backup.backup_due(at(1129), 60));
        // Interval biên: 1, cực đại tràn, now trước mốc thành công.
        assert!(!backup.backup_due(at(1070), 1));
        assert!(backup.backup_due(at(1071), 1));
        assert!(!backup.backup_due(at(i64::MAX), i64::MAX));
        assert!(!backup.backup_due(at(0), 60));
        // Bật lại sau disable với thành công cũ: due ngay theo mốc
        // thành công, không chờ khoảng từ mốc bật lại.
        backup
            .disable(
                op(24),
                &primary_snapshot(),
                disable_grant(op(24), 1200),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1200),
            )
            .unwrap();
        assert!(!backup.backup_due(at(99999), 60));
        assert_eq!(backup.last_success_at(), Some(at(1070)));
        assert_eq!(backup.latest_complete().unwrap().sequence(), 3);
        backup
            .configure(op(25), &primary_snapshot(), settings(), policy(), at(1210))
            .unwrap();
        assert!(backup.backup_due(at(1210), 60));
        // Manual -> Automatic: due theo mốc thành công cũ; Automatic
        // -> Manual tắt due ngay.
        let mut manual = settings();
        manual.mode = BackupMode::Manual;
        backup
            .configure(op(26), &primary_snapshot(), manual, policy(), at(1220))
            .unwrap();
        assert!(!backup.backup_due(at(99999), 60));
        backup
            .configure(op(27), &primary_snapshot(), settings(), policy(), at(1230))
            .unwrap();
        assert!(backup.backup_due(at(1230), 60));
        // Mốc âm: create/configure/complete trước epoch, due equality.
        let mut backup =
            AccountVaultBackup::create(op(1), &primary_snapshot(), policy(), at(-1000)).unwrap();
        backup
            .configure(op(2), &primary_snapshot(), settings(), policy(), at(-990))
            .unwrap();
        assert!(!backup.backup_due(at(-931), 60));
        assert!(backup.backup_due(at(-930), 60));
        complete_one(&mut backup, 10, 1, -900, 1);
        assert_eq!(backup.last_success_at(), Some(at(-890)));
        assert!(!backup.backup_due(at(-831), 60));
        assert!(backup.backup_due(at(-830), 60));
        qa_rehydrate_at(&backup, policy(), -890);
    }

    #[test]
    fn qa_settings_network_and_phase_precedence() {
        // Ma trận network policy x observation đầy đủ.
        for (network_policy, observation, expected_ok) in [
            (
                BackupNetworkPolicy::WifiOnly,
                BackupNetworkObservation::Wifi,
                true,
            ),
            (
                BackupNetworkPolicy::WifiOnly,
                BackupNetworkObservation::Cellular,
                false,
            ),
            (
                BackupNetworkPolicy::WifiOnly,
                BackupNetworkObservation::Unknown,
                false,
            ),
            (
                BackupNetworkPolicy::CellularAllowed,
                BackupNetworkObservation::Wifi,
                true,
            ),
            (
                BackupNetworkPolicy::CellularAllowed,
                BackupNetworkObservation::Cellular,
                true,
            ),
            (
                BackupNetworkPolicy::CellularAllowed,
                BackupNetworkObservation::Unknown,
                false,
            ),
        ] {
            let mut backup = created();
            backup
                .configure(
                    op(2),
                    &primary_snapshot(),
                    BackupSettings {
                        network: network_policy,
                        ..settings()
                    },
                    policy(),
                    at(1010),
                )
                .unwrap();
            let result = backup.start(
                op(3),
                &primary_snapshot(),
                snap(1),
                observation,
                policy(),
                at(1020),
            );
            assert_eq!(result.is_ok(), expected_ok);
            if !expected_ok {
                assert_eq!(result, Err(VaultBackupError::NetworkNotAllowed));
            }
        }
        // Mọi loại đích đã biết configure được trước snapshot, đổi đích
        // tự do; Unknown chặn.
        for kind in [
            BackupDestinationKind::GoogleDrive,
            BackupDestinationKind::OneDrive,
            BackupDestinationKind::ICloudDeviceOnly,
        ] {
            let mut backup = created();
            backup
                .configure(
                    op(2),
                    &primary_snapshot(),
                    BackupSettings {
                        destination_kind: kind,
                        ..settings()
                    },
                    policy(),
                    at(1010),
                )
                .unwrap();
            backup
                .configure(
                    op(3),
                    &primary_snapshot(),
                    BackupSettings {
                        destination: other_destination(),
                        destination_kind: BackupDestinationKind::OneDrive,
                        ..settings()
                    },
                    policy(),
                    at(1020),
                )
                .unwrap();
            assert_eq!(
                backup.state(),
                VaultBackupState::Enabled { since: at(1010) }
            );
        }
        // Precedence start: phase > writing > cap > network > id reuse.
        let tight = VaultBackupPolicy {
            min_retained_complete: 2,
            max_tracked_snapshots: 3,
            ..policy()
        };
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 1);
        backup
            .start(
                op(12),
                &primary_snapshot(),
                snap(2),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1040),
            )
            .unwrap();
        backup
            .fail(
                op(13),
                &system_snapshot(),
                snap(2),
                SnapshotFailureCause::UploadInterrupted,
                policy(),
                at(1050),
            )
            .unwrap();
        backup
            .start(
                op(14),
                &primary_snapshot(),
                snap(3),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1060),
            )
            .unwrap();
        backup
            .fail(
                op(15),
                &system_snapshot(),
                snap(3),
                SnapshotFailureCause::UploadInterrupted,
                policy(),
                at(1070),
            )
            .unwrap();
        // Tracked 3 == cap, có Failed nên không thoát: cap thắng
        // network + id reuse.
        assert_eq!(
            backup.start(
                op(16),
                &primary_snapshot(),
                snap(1),
                BackupNetworkObservation::Unknown,
                tight,
                at(1080)
            ),
            Err(VaultBackupError::TrackedSnapshotLimit)
        );
        // Dưới cap: network thắng id reuse; network đúng mới tới id.
        assert_eq!(
            backup.start(
                op(16),
                &primary_snapshot(),
                snap(1),
                BackupNetworkObservation::Unknown,
                policy(),
                at(1080)
            ),
            Err(VaultBackupError::NetworkNotAllowed)
        );
        assert_eq!(
            backup.start(
                op(16),
                &primary_snapshot(),
                snap(1),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1080)
            ),
            Err(VaultBackupError::SnapshotIdReused)
        );
        // Precedence complete: account/op mismatch > generation >
        // writing binding > window > phase/bytes > downgrade.
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 3);
        backup
            .start(
                op(12),
                &primary_snapshot(),
                snap(2),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1040),
            )
            .unwrap();
        let generation = backup.generation();
        let cases: Vec<(VerifiedBackupCompletionAssertion, VaultBackupError)> = vec![
            (
                VerifiedBackupCompletionAssertion::from_server_verification(
                    other_account(),
                    primary(),
                    snap(99),
                    99,
                    0,
                    1,
                    op(13),
                    generation - 1,
                    at(1050),
                    at(2000),
                ),
                VaultBackupError::AssertionMismatch,
            ),
            (
                VerifiedBackupCompletionAssertion::from_server_verification(
                    account(),
                    primary(),
                    snap(99),
                    99,
                    0,
                    1,
                    op(13),
                    generation - 1,
                    at(1050),
                    at(2000),
                ),
                VaultBackupError::SnapshotMismatch,
            ),
            (
                VerifiedBackupCompletionAssertion::from_server_verification(
                    account(),
                    secondary(),
                    snap(2),
                    2,
                    0,
                    1,
                    op(13),
                    generation,
                    at(1050),
                    at(2000),
                ),
                VaultBackupError::AssertionMismatch,
            ),
            (
                VerifiedBackupCompletionAssertion::from_server_verification(
                    account(),
                    primary(),
                    snap(2),
                    2,
                    0,
                    1,
                    op(13),
                    generation,
                    at(1050),
                    at(2000),
                ),
                VaultBackupError::AssertionWindowTooLong,
            ),
            (
                VerifiedBackupCompletionAssertion::from_server_verification(
                    account(),
                    primary(),
                    snap(2),
                    2,
                    0,
                    1,
                    op(13),
                    generation,
                    at(1050),
                    at(1150),
                ),
                VaultBackupError::InvalidPhase,
            ),
            (
                VerifiedBackupCompletionAssertion::from_server_verification(
                    account(),
                    primary(),
                    snap(2),
                    2,
                    4096,
                    0,
                    op(13),
                    generation,
                    at(1050),
                    at(1150),
                ),
                VaultBackupError::InvalidPhase,
            ),
            (
                VerifiedBackupCompletionAssertion::from_server_verification(
                    account(),
                    primary(),
                    snap(2),
                    2,
                    4096,
                    2,
                    op(13),
                    generation,
                    at(1050),
                    at(1150),
                ),
                VaultBackupError::FormatDowngrade,
            ),
        ];
        for (assertion, expected) in cases {
            let before = qa_tuple(&backup);
            assert_eq!(
                backup.complete(op(13), &system_snapshot(), assertion, policy(), at(1050)),
                Err(expected)
            );
            assert_eq!(qa_tuple(&backup), before);
        }
        // Configure NoChange có ghi giết assertion đang bay
        // (expected_generation cũ); observe NoChange và thao tác bị từ
        // chối thì không.
        let in_flight = completion_assertion(&backup, op(13), snap(2), 2, 3, 1050);
        backup
            .configure(op(14), &primary_snapshot(), settings(), policy(), at(1050))
            .unwrap();
        assert_eq!(
            backup.complete(op(13), &system_snapshot(), in_flight, policy(), at(1050)),
            Err(VaultBackupError::SnapshotMismatch)
        );
        let in_flight = completion_assertion(&backup, op(13), snap(2), 2, 3, 1050);
        assert_eq!(
            backup.observe_time(op(15), &system_snapshot(), policy(), at(1050)),
            Ok(VaultBackupOutcome::NoChange)
        );
        backup
            .complete(op(13), &system_snapshot(), in_flight, policy(), at(1050))
            .unwrap();
    }

    #[test]
    fn qa_rehydrate_swap_continue_under_extreme_policies() {
        // Sau mỗi bước: rehydrate tại now == last_event dưới chính
        // sách cực trị luân phiên, rồi tiếp tục lịch sử trên aggregate
        // đã dựng lại (không chỉ so sánh tuple).
        let extreme_policies = [
            VaultBackupPolicy {
                max_assertion_window_seconds: 1,
                min_retained_complete: 5,
                max_tracked_snapshots: 6,
                restore_pin_ttl_seconds: 1,
            },
            VaultBackupPolicy {
                max_assertion_window_seconds: 300,
                min_retained_complete: 2,
                max_tracked_snapshots: 3,
                restore_pin_ttl_seconds: 2_592_000,
            },
            policy(),
        ];
        let mut backup = created();
        let mut step = 0_usize;
        let mut swap = |backup: &AccountVaultBackup| {
            let restored = qa_rehydrate_at(
                backup,
                extreme_policies[step % extreme_policies.len()],
                backup.last_event_at().get(),
            );
            step += 1;
            restored
        };
        backup = swap(&backup);
        backup
            .configure(op(2), &primary_snapshot(), settings(), policy(), at(1010))
            .unwrap();
        backup = swap(&backup);
        for raw in 1..=4_u128 {
            complete_one(&mut backup, 10 + raw * 2, raw, 1000 + (raw as i64) * 20, 1);
            backup = swap(&backup);
        }
        assert_eq!(prune_pending_count(&backup), 2);
        let assertion = restore_assertion(
            &backup,
            op(30),
            secondary(),
            snap(2),
            2,
            RestoreKeyKind::RecoveryKey,
            1100,
        );
        // snap(2) đang PrunePending; bản Complete cũ hơn mới nhất
        // bị chống rollback chặn, ghim bản mới nhất snap(4).
        assert_eq!(
            backup.begin_restore(
                op(30),
                &secondary_snapshot(),
                assertion,
                1,
                policy(),
                at(1100)
            ),
            Err(VaultBackupError::InvalidPhase)
        );
        let assertion = restore_assertion(
            &backup,
            op(30),
            secondary(),
            snap(4),
            4,
            RestoreKeyKind::RecoveryKey,
            1100,
        );
        backup
            .begin_restore(
                op(30),
                &secondary_snapshot(),
                assertion,
                1,
                policy(),
                at(1100),
            )
            .unwrap();
        backup = swap(&backup);
        backup
            .disable(
                op(31),
                &primary_snapshot(),
                disable_grant(op(31), 1110),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1110),
            )
            .unwrap();
        backup = swap(&backup);
        backup
            .complete_restore(
                op(32),
                &secondary_snapshot(),
                restore_completion(&backup, op(32), secondary(), snap(4), 1120),
                policy(),
                at(1120),
            )
            .unwrap();
        backup = swap(&backup);
        let cleaned = cleanup_all_prune_pending(&mut backup, 33, 1130, policy());
        backup = swap(&backup);
        backup
            .configure(
                op(40),
                &primary_snapshot(),
                settings(),
                policy(),
                at(cleaned),
            )
            .unwrap();
        backup = swap(&backup);
        complete_one(&mut backup, 41, 5, cleaned + 10, 2);
        backup = swap(&backup);
        assert_eq!(backup.latest_complete().unwrap().sequence(), 5);
        assert_eq!(backup.pruned_through_sequence(), 2);
        // Rehydrate tại now trước last_event 1 giây là InvalidRecord;
        // binding lệch từng trục là SnapshotMismatch kể cả record hỏng
        // kèm theo; policy hỏng thắng cả hai.
        let record = backup.to_record();
        let expected = expected_of(&record);
        assert_eq!(
            AccountVaultBackup::rehydrate(
                backup.to_record(),
                &expected,
                policy(),
                at(backup.last_event_at().get() - 1)
            )
            .map(|_| ()),
            Err(VaultBackupError::InvalidRecord)
        );
        for mutate in [
            (|binding: &mut ExpectedVaultBackupBinding| binding.account_id = other_account())
                as fn(&mut ExpectedVaultBackupBinding),
            |binding| binding.destination = Some(other_destination()),
            |binding| binding.destination = None,
            |binding| binding.destination_kind = Some(BackupDestinationKind::OneDrive),
            |binding| binding.destination_kind = None,
            |binding| binding.generation += 1,
            |binding| binding.next_sequence += 1,
            |binding| binding.pruned_through_sequence += 1,
        ] {
            let mut record = backup.to_record();
            record.generation = 0;
            let mut binding = expected_of(&backup.to_record());
            mutate(&mut binding);
            assert_eq!(
                AccountVaultBackup::rehydrate(record, &binding, policy(), at(5000)).map(|_| ()),
                Err(VaultBackupError::SnapshotMismatch)
            );
        }
    }

    #[test]
    fn qa_rehydrate_corrupt_combinations() {
        // Tổ hợp hỏng trên bản ghi thật (rich: seq1 PrunePending,
        // seq2/3 Complete, pin seq3, generation 9 = sàn lịch sử).
        let rich = rich_backup();
        assert_eq!(rich.generation(), 9);
        let corruptions: Vec<fn(&mut AccountVaultBackupRecord)> = vec![
            // Generation dưới sàn lịch sử đúng 1, fingerprint khớp nhau.
            |record| {
                record.generation = 8;
                if let Some(last) = &mut record.last_operation {
                    last.fingerprint.base_generation = 7;
                    last.fingerprint.resulting_generation = 8;
                }
            },
            // Pin trỏ PrunePending / sequence lệch / bắt đầu trước khi
            // bản hoàn tất / operation_id trùng thao tác cuối không
            // phải BeginRestore.
            |record| {
                if let Some(pin) = &mut record.restore_pin {
                    pin.snapshot_id = snap(1);
                    pin.sequence = 1;
                }
            },
            |record| {
                if let Some(pin) = &mut record.restore_pin {
                    pin.started_at = at(1069);
                }
            },
            |record| {
                if let Some(pin) = &mut record.restore_pin {
                    pin.operation_id = op(999);
                }
            },
            // Fingerprint BeginRestore: app_max 0 / dưới format.
            |record| {
                if let Some(last) = &mut record.last_operation
                    && let VaultBackupFingerprintKind::BeginRestore {
                        app_max_format_version,
                        ..
                    } = &mut last.fingerprint.kind
                {
                    *app_max_format_version = 0;
                }
            },
            // Kết cục NoChange ngoài Configure.
            |record| {
                if let Some(last) = &mut record.last_operation {
                    last.outcome = VaultBackupRecordedOutcome::NoChange;
                }
            },
            // Entry: terminal sau khi bản kế bắt đầu + format tụt.
            |record| {
                record.snapshots[0].completed_at = Some(at(1041));
                record.snapshots[1].format_version = Some(9);
                record.snapshots[2].format_version = Some(1);
            },
            // Hình dạng phẳng: Complete mang device_id, PrunePending
            // thiếu marked_at, marked trước completed.
            |record| record.snapshots[1].device_id = Some(primary()),
            |record| record.snapshots[0].marked_at = None,
            |record| record.snapshots[0].marked_at = Some(at(1029)),
            // Watermark nuốt entry còn giữ; state_since sau last_event.
            |record| record.pruned_through_sequence = 1,
            |record| record.state_since = Some(at(99999)),
            // Fingerprint kết quả lệch settings/next/watermark/state.
            |record| {
                if let Some(last) = &mut record.last_operation {
                    last.fingerprint.resulting_settings = None;
                }
            },
            |record| {
                if let Some(last) = &mut record.last_operation {
                    last.fingerprint.resulting_next_sequence += 1;
                }
            },
        ];
        for corrupt in corruptions {
            let mut record = rich.to_record();
            corrupt(&mut record);
            let expected = expected_of(&record);
            assert_eq!(
                AccountVaultBackup::rehydrate(record, &expected, policy(), at(2000)).map(|_| ()),
                Err(VaultBackupError::InvalidRecord)
            );
        }
        // Hai Complete cũ hơn PrunePending trẻ nhất (pin-skip chỉ tối
        // đa một): lịch sử 4 Complete rồi sửa entry seq3 thành pending.
        let history_policy = VaultBackupPolicy {
            min_retained_complete: 4,
            max_tracked_snapshots: 6,
            ..policy()
        };
        let backup = complete_history(4, history_policy);
        let mut record = backup.to_record();
        record.snapshots[2].state_kind = VaultSnapshotStateKind::PrunePending;
        record.snapshots[2].marked_at = record.snapshots[2].completed_at;
        let expected = expected_of(&record);
        assert_eq!(
            AccountVaultBackup::rehydrate(record, &expected, policy(), at(2000)).map(|_| ()),
            Err(VaultBackupError::InvalidRecord)
        );
        // Fingerprint từng loại lệch entry hiện tại.
        // Start: network không khớp settings WifiOnly.
        let mut backup = enabled();
        backup
            .start(
                op(10),
                &primary_snapshot(),
                snap(1),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1020),
            )
            .unwrap();
        let mut record = backup.to_record();
        if let Some(last) = &mut record.last_operation
            && let VaultBackupFingerprintKind::Start { network, .. } = &mut last.fingerprint.kind
        {
            *network = BackupNetworkObservation::Cellular;
        }
        let expected = expected_of(&record);
        assert_eq!(
            AccountVaultBackup::rehydrate(record, &expected, policy(), at(2000)).map(|_| ()),
            Err(VaultBackupError::InvalidRecord)
        );
        // Writing khi Disabled + hai Writing + Writing không cao nhất.
        for corrupt in [
            (|record: &mut AccountVaultBackupRecord| {
                record.state_kind = VaultBackupStateKind::Disabled;
                record.state_since = Some(at(1020));
                if let Some(last) = &mut record.last_operation {
                    last.fingerprint.resulting_state =
                        VaultBackupState::Disabled { since: at(1020) };
                }
            }) as fn(&mut AccountVaultBackupRecord),
            |record| {
                record.snapshots[0].state_kind = VaultSnapshotStateKind::Complete;
                record.snapshots[0].device_id = None;
                record.snapshots[0].completed_at = Some(at(1020));
                record.snapshots[0].ciphertext_bytes = Some(1);
                record.snapshots[0].format_version = Some(1);
            },
        ] {
            let mut record = backup.to_record();
            corrupt(&mut record);
            let expected = expected_of(&record);
            assert_eq!(
                AccountVaultBackup::rehydrate(record, &expected, policy(), at(2000)).map(|_| ()),
                Err(VaultBackupError::InvalidRecord)
            );
        }
        // Fail: fingerprint cause CancelledByDisable / entry cause
        // Unknown / hình dạng phẳng thừa trường.
        let mut backup = enabled();
        backup
            .start(
                op(10),
                &primary_snapshot(),
                snap(1),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1020),
            )
            .unwrap();
        backup
            .fail(
                op(11),
                &system_snapshot(),
                snap(1),
                SnapshotFailureCause::UploadInterrupted,
                policy(),
                at(1030),
            )
            .unwrap();
        for corrupt in [
            (|record: &mut AccountVaultBackupRecord| {
                if let Some(last) = &mut record.last_operation
                    && let VaultBackupFingerprintKind::Fail { cause, .. } =
                        &mut last.fingerprint.kind
                {
                    *cause = SnapshotFailureCause::CancelledByDisable;
                }
            }) as fn(&mut AccountVaultBackupRecord),
            |record| record.snapshots[0].failure_cause = Some(SnapshotFailureCause::Unknown),
            |record| record.snapshots[0].ciphertext_bytes = Some(1),
            |record| record.snapshots[0].failed_at = Some(at(1019)),
        ] {
            let mut record = backup.to_record();
            corrupt(&mut record);
            let expected = expected_of(&record);
            assert_eq!(
                AccountVaultBackup::rehydrate(record, &expected, policy(), at(2000)).map(|_| ()),
                Err(VaultBackupError::InvalidRecord)
            );
        }
        // Disable: fingerprint method RecoveryKey không đạt được.
        let backup = qa_disabled_with_complete();
        let mut record = backup.to_record();
        if let Some(last) = &mut record.last_operation
            && let VaultBackupFingerprintKind::Disable { method, .. } = &mut last.fingerprint.kind
        {
            *method = ReauthenticationMethod::RecoveryKey;
        }
        let expected = expected_of(&record);
        assert_eq!(
            AccountVaultBackup::rehydrate(record, &expected, policy(), at(2000)).map(|_| ()),
            Err(VaultBackupError::InvalidRecord)
        );
        // Complete: pruned trùng/đảo/tự tham chiếu/bytes lệch entry.
        let mut backup = enabled();
        for raw in 1..=4_u128 {
            complete_one(&mut backup, 10 + raw * 2, raw, 1000 + (raw as i64) * 20, 1);
        }
        assert_eq!(prune_pending_count(&backup), 2);
        for corrupt in [
            (|record: &mut AccountVaultBackupRecord| {
                if let Some(last) = &mut record.last_operation
                    && let VaultBackupFingerprintKind::Complete { pruned, .. } =
                        &mut last.fingerprint.kind
                {
                    *pruned = vec![(snap(2), 2), (snap(1), 1)];
                }
            }) as fn(&mut AccountVaultBackupRecord),
            |record| {
                if let Some(last) = &mut record.last_operation
                    && let VaultBackupFingerprintKind::Complete { pruned, .. } =
                        &mut last.fingerprint.kind
                {
                    pruned.push(pruned[0]);
                }
            },
            |record| {
                if let Some(last) = &mut record.last_operation
                    && let VaultBackupFingerprintKind::Complete {
                        snapshot_id,
                        sequence,
                        pruned,
                        ..
                    } = &mut last.fingerprint.kind
                {
                    pruned.push((*snapshot_id, *sequence));
                }
            },
            |record| {
                if let Some(last) = &mut record.last_operation
                    && let VaultBackupFingerprintKind::Complete {
                        ciphertext_bytes, ..
                    } = &mut last.fingerprint.kind
                {
                    *ciphertext_bytes += 1;
                }
            },
        ] {
            let mut record = backup.to_record();
            corrupt(&mut record);
            let expected = expected_of(&record);
            assert_eq!(
                AccountVaultBackup::rehydrate(record, &expected, policy(), at(2000)).map(|_| ()),
                Err(VaultBackupError::InvalidRecord)
            );
        }
        // ConfirmCleanup/ObserveTime fingerprint trên record còn entry
        // / còn pin; Configure NoChange khi Disabled.
        let rich = rich_backup();
        for kind in [
            VaultBackupFingerprintKind::ConfirmCleanup {
                snapshot_id: snap(1),
                sequence: 1,
                kind: BackupCleanupKind::PrunedSnapshotDeletion,
            },
            VaultBackupFingerprintKind::ObserveTime {
                expired_pin: (snap(3), 3),
            },
            VaultBackupFingerprintKind::CompleteRestore {
                device_id: primary(),
                snapshot_id: snap(3),
                sequence: 3,
                key_kind: RestoreKeyKind::RecoveryKey,
                begin_operation_id: op(20),
                ciphertext_bytes: 4096,
                format_version: 1,
                manifest_digest: [7; 32],
                conclusion: RestoreVerificationConclusion::Verified,
            },
        ] {
            let mut record = rich.to_record();
            if let Some(last) = &mut record.last_operation {
                last.fingerprint.kind = kind;
            }
            let expected = expected_of(&record);
            assert_eq!(
                AccountVaultBackup::rehydrate(record, &expected, policy(), at(2000)).map(|_| ()),
                Err(VaultBackupError::InvalidRecord)
            );
        }
    }

    fn pinned_backup(key_kind: RestoreKeyKind) -> AccountVaultBackup {
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 1);
        let assertion = restore_assertion(&backup, op(20), secondary(), snap(1), 1, key_kind, 1040);
        backup
            .begin_restore(
                op(20),
                &secondary_snapshot(),
                assertion,
                1,
                policy(),
                at(1040),
            )
            .unwrap();
        assert_eq!(backup.restore_pin().unwrap().key_kind(), key_kind);
        backup
    }

    #[test]
    fn restore_completion_conclusion_matrix_pin_kept_then_verified() {
        // AC-26: kết luận thiếu khóa/không rõ phân biệt nội bộ,
        // không hiệu ứng/mutate, pin giữ; cùng pin + cùng UUID
        // hoàn tất Verified sau đó thành công, cả hai loại khóa.
        // Thiếu dữ liệu/lệch toàn vẹn là thao tác ghi marker
        // (CTO D4, test riêng dưới).
        for key_kind in [RestoreKeyKind::VaultPassword, RestoreKeyKind::RecoveryKey] {
            for (conclusion, expected) in [
                (
                    RestoreVerificationConclusion::KeyUnavailable,
                    VaultBackupError::RestoreKeyUnavailable,
                ),
                (
                    RestoreVerificationConclusion::Unknown,
                    VaultBackupError::AssertionMismatch,
                ),
            ] {
                let mut backup = pinned_backup(key_kind);
                let generation = backup.generation();
                let assertion = restore_completion_with(
                    &backup,
                    op(21),
                    secondary(),
                    snap(1),
                    1050,
                    conclusion,
                    [7; 32],
                );
                assert_eq!(
                    backup.complete_restore(
                        op(21),
                        &secondary_snapshot(),
                        assertion,
                        policy(),
                        at(1050)
                    ),
                    Err(expected)
                );
                assert_eq!(backup.generation(), generation);
                assert!(backup.restore_pin().is_some());
                let outcome = backup
                    .complete_restore(
                        op(21),
                        &secondary_snapshot(),
                        restore_completion(&backup, op(21), secondary(), snap(1), 1060),
                        policy(),
                        at(1060),
                    )
                    .unwrap();
                assert_eq!(
                    effects_of(outcome),
                    vec![
                        VaultBackupEffect::Audit(VaultBackupAuditKind::RestoreCompleted),
                        VaultBackupEffect::VaultRestoreVerified {
                            snapshot_id: snap(1),
                            sequence: 1,
                            device_id: secondary(),
                            key_kind,
                            begin_operation_id: op(20),
                            complete_operation_id: op(21),
                            manifest_digest: [7; 32],
                        },
                    ]
                );
                assert!(backup.restore_pin().is_none());
                rehydrate_ok(&backup, policy());
            }
        }
    }

    #[test]
    fn restore_completion_transplant_each_axis_rejected() {
        // AC-26: cấy ghép từng trục khẳng định kết luận (tài khoản/
        // thiết bị/ảnh chụp/sequence/loại khóa/thao tác bắt đầu/
        // bytes/format/digest 0/generation/cửa sổ) đều bị từ chối
        // không mutate, pin giữ nguyên.
        let mut backup = pinned_backup(RestoreKeyKind::VaultPassword);
        let generation = backup.generation();
        #[allow(clippy::too_many_arguments)]
        let make = |account_id: AccountId,
                    device_id: DeviceId,
                    snapshot_id: VaultSnapshotId,
                    sequence: u64,
                    key_kind: RestoreKeyKind,
                    begin_operation_id: VaultBackupOperationId,
                    expected_generation: u64,
                    ciphertext_bytes: u64,
                    format_version: u32,
                    manifest_digest: [u8; 32],
                    observed_at: i64,
                    valid_until: i64| {
            RestoreCompletionAssertion::from_server_verification(
                account_id,
                device_id,
                snapshot_id,
                sequence,
                key_kind,
                begin_operation_id,
                op(21),
                expected_generation,
                ciphertext_bytes,
                format_version,
                manifest_digest,
                RestoreVerificationConclusion::Verified,
                at(observed_at),
                at(valid_until),
            )
        };
        let base = |backup: &AccountVaultBackup| {
            make(
                account(),
                secondary(),
                snap(1),
                1,
                RestoreKeyKind::VaultPassword,
                op(20),
                backup.generation(),
                4096,
                1,
                [7; 32],
                1050,
                1150,
            )
        };
        let cases: Vec<(RestoreCompletionAssertion, VaultBackupError)> = vec![
            (
                make(
                    other_account(),
                    secondary(),
                    snap(1),
                    1,
                    RestoreKeyKind::VaultPassword,
                    op(20),
                    generation,
                    4096,
                    1,
                    [7; 32],
                    1050,
                    1150,
                ),
                VaultBackupError::AssertionMismatch,
            ),
            (
                make(
                    account(),
                    primary(),
                    snap(1),
                    1,
                    RestoreKeyKind::VaultPassword,
                    op(20),
                    generation,
                    4096,
                    1,
                    [7; 32],
                    1050,
                    1150,
                ),
                VaultBackupError::AssertionMismatch,
            ),
            (
                make(
                    account(),
                    secondary(),
                    snap(2),
                    2,
                    RestoreKeyKind::VaultPassword,
                    op(20),
                    generation,
                    4096,
                    1,
                    [7; 32],
                    1050,
                    1150,
                ),
                VaultBackupError::AssertionMismatch,
            ),
            (
                make(
                    account(),
                    secondary(),
                    snap(1),
                    2,
                    RestoreKeyKind::VaultPassword,
                    op(20),
                    generation,
                    4096,
                    1,
                    [7; 32],
                    1050,
                    1150,
                ),
                VaultBackupError::AssertionMismatch,
            ),
            (
                make(
                    account(),
                    secondary(),
                    snap(1),
                    1,
                    RestoreKeyKind::RecoveryKey,
                    op(20),
                    generation,
                    4096,
                    1,
                    [7; 32],
                    1050,
                    1150,
                ),
                VaultBackupError::AssertionMismatch,
            ),
            (
                make(
                    account(),
                    secondary(),
                    snap(1),
                    1,
                    RestoreKeyKind::VaultPassword,
                    op(99),
                    generation,
                    4096,
                    1,
                    [7; 32],
                    1050,
                    1150,
                ),
                VaultBackupError::AssertionMismatch,
            ),
            (
                make(
                    account(),
                    secondary(),
                    snap(1),
                    1,
                    RestoreKeyKind::VaultPassword,
                    op(20),
                    generation,
                    4097,
                    1,
                    [7; 32],
                    1050,
                    1150,
                ),
                VaultBackupError::AssertionMismatch,
            ),
            (
                make(
                    account(),
                    secondary(),
                    snap(1),
                    1,
                    RestoreKeyKind::VaultPassword,
                    op(20),
                    generation,
                    4096,
                    2,
                    [7; 32],
                    1050,
                    1150,
                ),
                VaultBackupError::AssertionMismatch,
            ),
            (
                make(
                    account(),
                    secondary(),
                    snap(1),
                    1,
                    RestoreKeyKind::VaultPassword,
                    op(20),
                    generation,
                    4096,
                    1,
                    [0; 32],
                    1050,
                    1150,
                ),
                VaultBackupError::AssertionMismatch,
            ),
            (
                make(
                    account(),
                    secondary(),
                    snap(1),
                    1,
                    RestoreKeyKind::VaultPassword,
                    op(20),
                    generation - 1,
                    4096,
                    1,
                    [7; 32],
                    1050,
                    1150,
                ),
                VaultBackupError::SnapshotMismatch,
            ),
            (
                make(
                    account(),
                    secondary(),
                    snap(1),
                    1,
                    RestoreKeyKind::VaultPassword,
                    op(20),
                    generation,
                    4096,
                    1,
                    [7; 32],
                    950,
                    1050,
                ),
                VaultBackupError::AssertionOutsideValidityWindow,
            ),
            (
                make(
                    account(),
                    secondary(),
                    snap(1),
                    1,
                    RestoreKeyKind::VaultPassword,
                    op(20),
                    generation,
                    4096,
                    1,
                    [7; 32],
                    1050,
                    1351,
                ),
                VaultBackupError::AssertionWindowTooLong,
            ),
        ];
        for (assertion, expected) in cases {
            assert_eq!(
                backup.complete_restore(
                    op(21),
                    &secondary_snapshot(),
                    assertion,
                    policy(),
                    at(1050)
                ),
                Err(expected)
            );
            assert_eq!(backup.generation(), generation);
            assert!(backup.restore_pin().is_some());
        }
        // Khẳng định đúng exact cùng UUID vẫn qua sau các lần từ chối.
        backup
            .complete_restore(
                op(21),
                &secondary_snapshot(),
                base(&backup),
                policy(),
                at(1050),
            )
            .unwrap();
        assert!(backup.restore_pin().is_none());
    }

    #[test]
    fn restore_completion_retry_exact_conflict_and_expired_pin() {
        // AC-26: retry exact tươi AlreadyApplied không trùng hiệu
        // ứng; đổi digest/kết luận/loại khóa là xung đột; pin hết
        // TTL + Verified bị từ chối pin giữ.
        let mut expired = pinned_backup(RestoreKeyKind::RecoveryKey);
        assert_eq!(
            expired.complete_restore(
                op(21),
                &secondary_snapshot(),
                restore_completion(&expired, op(21), secondary(), snap(1), 1140),
                policy(),
                at(1140)
            ),
            Err(VaultBackupError::InvalidPhase)
        );
        assert!(expired.restore_pin().is_some());

        let mut backup = pinned_backup(RestoreKeyKind::RecoveryKey);
        backup
            .complete_restore(
                op(21),
                &secondary_snapshot(),
                restore_completion(&backup, op(21), secondary(), snap(1), 1050),
                policy(),
                at(1050),
            )
            .unwrap();
        let generation = backup.generation();
        assert_eq!(
            backup.complete_restore(
                op(21),
                &secondary_snapshot(),
                restore_completion(&backup, op(21), secondary(), snap(1), 1060),
                policy(),
                at(1060)
            ),
            Ok(VaultBackupOutcome::AlreadyApplied)
        );
        assert_eq!(backup.generation(), generation);
        for assertion in [
            restore_completion_with(
                &backup,
                op(21),
                secondary(),
                snap(1),
                1060,
                RestoreVerificationConclusion::Verified,
                [8; 32],
            ),
            restore_completion_with(
                &backup,
                op(21),
                secondary(),
                snap(1),
                1060,
                RestoreVerificationConclusion::MissingData,
                [7; 32],
            ),
        ] {
            assert_eq!(
                backup.complete_restore(
                    op(21),
                    &secondary_snapshot(),
                    assertion,
                    policy(),
                    at(1060)
                ),
                Err(VaultBackupError::OperationConflict)
            );
        }
        assert_eq!(backup.generation(), generation);
        rehydrate_ok(&backup, policy());
        // Bản ghi giả: fingerprint CompleteRestore digest 0/bytes
        // lệch/begin trùng thao tác hoàn tất đều bất khả thi.
        for corrupt in 0..3 {
            let mut record = backup.to_record();
            if let Some(last) = &mut record.last_operation
                && let VaultBackupFingerprintKind::CompleteRestore {
                    begin_operation_id,
                    ciphertext_bytes,
                    manifest_digest,
                    ..
                } = &mut last.fingerprint.kind
            {
                match corrupt {
                    0 => *manifest_digest = [0; 32],
                    1 => *ciphertext_bytes += 1,
                    _ => *begin_operation_id = op(21),
                }
            }
            let binding = expected_of(&record);
            assert_eq!(
                AccountVaultBackup::rehydrate(record, &binding, policy(), at(2000)).map(|_| ()),
                Err(VaultBackupError::InvalidRecord)
            );
        }
        // Pin giả lệch loại khóa với fingerprint BeginRestore cuối.
        let pinned = pinned_backup(RestoreKeyKind::VaultPassword);
        let mut record = pinned.to_record();
        if let Some(pin) = &mut record.restore_pin {
            pin.key_kind = RestoreKeyKind::RecoveryKey;
        }
        let binding = expected_of(&record);
        assert_eq!(
            AccountVaultBackup::rehydrate(record, &binding, policy(), at(2000)).map(|_| ()),
            Err(VaultBackupError::InvalidRecord)
        );
    }

    #[test]
    fn qa_restore_completion_retry_axis_changes_freshness_and_rehydrate() {
        // QA độc lập AC-26: retry cùng UUID đổi bất kỳ trục nào của
        // khẳng định kết luận (tài khoản/thiết bị/ảnh chụp/sequence/
        // loại khóa/thao tác bắt đầu/bytes/format/digest 0) đều là
        // OperationConflict không mutate; retry exact nhưng
        // generation cũ là SnapshotMismatch, cửa sổ hết hạn là
        // AssertionOutsideValidityWindow (thử lại exact phải tươi);
        // sau rehydrate retry exact tươi vẫn AlreadyApplied và đổi
        // loại khóa vẫn xung đột.
        let mut backup = pinned_backup(RestoreKeyKind::RecoveryKey);
        backup
            .complete_restore(
                op(21),
                &secondary_snapshot(),
                restore_completion(&backup, op(21), secondary(), snap(1), 1050),
                policy(),
                at(1050),
            )
            .unwrap();
        let generation = backup.generation();
        #[allow(clippy::too_many_arguments)]
        let make = |account_id: AccountId,
                    device_id: DeviceId,
                    snapshot_id: VaultSnapshotId,
                    sequence: u64,
                    key_kind: RestoreKeyKind,
                    begin_operation_id: VaultBackupOperationId,
                    expected_generation: u64,
                    ciphertext_bytes: u64,
                    format_version: u32,
                    manifest_digest: [u8; 32],
                    observed_at: i64,
                    valid_until: i64| {
            RestoreCompletionAssertion::from_server_verification(
                account_id,
                device_id,
                snapshot_id,
                sequence,
                key_kind,
                begin_operation_id,
                op(21),
                expected_generation,
                ciphertext_bytes,
                format_version,
                manifest_digest,
                RestoreVerificationConclusion::Verified,
                at(observed_at),
                at(valid_until),
            )
        };
        let exact = |expected_generation: u64, observed_at: i64, valid_until: i64| {
            make(
                account(),
                secondary(),
                snap(1),
                1,
                RestoreKeyKind::RecoveryKey,
                op(20),
                expected_generation,
                4096,
                1,
                [7; 32],
                observed_at,
                valid_until,
            )
        };
        for assertion in [
            make(
                other_account(),
                secondary(),
                snap(1),
                1,
                RestoreKeyKind::RecoveryKey,
                op(20),
                generation,
                4096,
                1,
                [7; 32],
                1060,
                1160,
            ),
            make(
                account(),
                primary(),
                snap(1),
                1,
                RestoreKeyKind::RecoveryKey,
                op(20),
                generation,
                4096,
                1,
                [7; 32],
                1060,
                1160,
            ),
            make(
                account(),
                secondary(),
                snap(2),
                1,
                RestoreKeyKind::RecoveryKey,
                op(20),
                generation,
                4096,
                1,
                [7; 32],
                1060,
                1160,
            ),
            make(
                account(),
                secondary(),
                snap(1),
                2,
                RestoreKeyKind::RecoveryKey,
                op(20),
                generation,
                4096,
                1,
                [7; 32],
                1060,
                1160,
            ),
            make(
                account(),
                secondary(),
                snap(1),
                1,
                RestoreKeyKind::VaultPassword,
                op(20),
                generation,
                4096,
                1,
                [7; 32],
                1060,
                1160,
            ),
            make(
                account(),
                secondary(),
                snap(1),
                1,
                RestoreKeyKind::RecoveryKey,
                op(99),
                generation,
                4096,
                1,
                [7; 32],
                1060,
                1160,
            ),
            make(
                account(),
                secondary(),
                snap(1),
                1,
                RestoreKeyKind::RecoveryKey,
                op(20),
                generation,
                4097,
                1,
                [7; 32],
                1060,
                1160,
            ),
            make(
                account(),
                secondary(),
                snap(1),
                1,
                RestoreKeyKind::RecoveryKey,
                op(20),
                generation,
                4096,
                2,
                [7; 32],
                1060,
                1160,
            ),
            make(
                account(),
                secondary(),
                snap(1),
                1,
                RestoreKeyKind::RecoveryKey,
                op(20),
                generation,
                4096,
                1,
                [0; 32],
                1060,
                1160,
            ),
        ] {
            assert_eq!(
                backup.complete_restore(
                    op(21),
                    &secondary_snapshot(),
                    assertion,
                    policy(),
                    at(1060)
                ),
                Err(VaultBackupError::OperationConflict)
            );
            assert_eq!(backup.generation(), generation);
            assert!(backup.restore_pin().is_none());
        }
        assert_eq!(
            backup.complete_restore(
                op(21),
                &secondary_snapshot(),
                exact(generation - 1, 1060, 1160),
                policy(),
                at(1060)
            ),
            Err(VaultBackupError::SnapshotMismatch)
        );
        assert_eq!(
            backup.complete_restore(
                op(21),
                &secondary_snapshot(),
                exact(generation, 900, 1000),
                policy(),
                at(1060)
            ),
            Err(VaultBackupError::AssertionOutsideValidityWindow)
        );
        assert_eq!(backup.generation(), generation);
        let mut restored = rehydrate_ok(&backup, policy());
        assert_eq!(
            restored.complete_restore(
                op(21),
                &secondary_snapshot(),
                restore_completion(&restored, op(21), secondary(), snap(1), 1060),
                policy(),
                at(1060)
            ),
            Ok(VaultBackupOutcome::AlreadyApplied)
        );
        assert_eq!(
            restored.complete_restore(
                op(21),
                &secondary_snapshot(),
                make(
                    account(),
                    secondary(),
                    snap(1),
                    1,
                    RestoreKeyKind::VaultPassword,
                    op(20),
                    generation,
                    4096,
                    1,
                    [7; 32],
                    1060,
                    1160,
                ),
                policy(),
                at(1060)
            ),
            Err(VaultBackupError::OperationConflict)
        );
        assert_eq!(restored.generation(), generation);
    }

    #[test]
    fn qa_debug_public_code_all_variants_and_types() {
        let errors = [
            VaultBackupError::InvalidPolicy,
            VaultBackupError::ClockRollback,
            VaultBackupError::SnapshotMismatch,
            VaultBackupError::AccountNotActive,
            VaultBackupError::AccountStateUnknown,
            VaultBackupError::AccountRestricted,
            VaultBackupError::RestrictionUnknown,
            VaultBackupError::DeviceNotPrimary,
            VaultBackupError::DeviceNotTrusted,
            VaultBackupError::DeviceUnavailable,
            VaultBackupError::DeviceUnknown,
            VaultBackupError::OperationConflict,
            VaultBackupError::GrantMismatch,
            VaultBackupError::ObligationsMismatch,
            VaultBackupError::GrantMethodNotAllowed,
            VaultBackupError::GrantWindowTooLong,
            VaultBackupError::GrantOutsideValidityWindow,
            VaultBackupError::AssertionMismatch,
            VaultBackupError::AssertionWindowTooLong,
            VaultBackupError::AssertionOutsideValidityWindow,
            VaultBackupError::UnsupportedDestinationKind,
            VaultBackupError::DestinationImmutable,
            VaultBackupError::InvalidPhase,
            VaultBackupError::SnapshotIdReused,
            VaultBackupError::WritingInProgress,
            VaultBackupError::TrackedSnapshotLimit,
            VaultBackupError::NetworkNotAllowed,
            VaultBackupError::FormatDowngrade,
            VaultBackupError::FormatUnsupported,
            VaultBackupError::RestorePinActive,
            VaultBackupError::RestoreDataMissing,
            VaultBackupError::RestoreIntegrityMismatch,
            VaultBackupError::RestoreKeyUnavailable,
            VaultBackupError::Overflow,
            VaultBackupError::InvalidRecord,
        ];
        assert_eq!(errors.len(), 35);
        for error in errors {
            assert_eq!(error.public_code(), "vault.backup_not_available");
            assert_eq!(error.to_string(), "vault backup not available");
            assert_eq!(format!("{error:?}"), "VaultBackupError (..)");
            assert_eq!(format!("{error:#?}"), "VaultBackupError (..)");
        }
        let mut backup = rich_backup();
        let record = backup.to_record();
        let binding = expected_of(&record);
        let pin_record = VaultRestorePinRecord {
            snapshot_id: snap(3),
            sequence: 3,
            device_id: primary(),
            operation_id: op(20),
            key_kind: RestoreKeyKind::RecoveryKey,
            started_at: at(1080),
        };
        let texts = [
            format!("{:?}", policy()),
            format!("{:?}", BackupMode::Automatic),
            format!("{:?}", BackupNetworkPolicy::WifiOnly),
            format!("{:?}", BackupDestinationKind::GoogleDrive),
            format!("{:?}", BackupNetworkObservation::Wifi),
            format!("{:?}", settings()),
            format!("{:?}", backup.state()),
            format!("{:?}", VaultBackupStateKind::Enabled),
            format!("{:?}", SnapshotFailureCause::UploadInterrupted),
            format!("{:?}", backup.snapshots()[0].state()),
            format!("{:?}", VaultSnapshotStateKind::PrunePending),
            format!("{:?}", backup.snapshots()[0]),
            format!("{:?}", backup.restore_pin().unwrap()),
            format!("{:?}", primary_snapshot()),
            format!(
                "{:?}",
                completion_assertion(&backup, op(30), snap(3), 3, 1, 1090)
            ),
            format!("{:?}", BackupCleanupKind::IncompleteCleanup),
            format!(
                "{:?}",
                cleanup_assertion(
                    &backup,
                    op(30),
                    snap(1),
                    1,
                    BackupCleanupKind::PrunedSnapshotDeletion,
                    1090
                )
            ),
            format!("{:?}", RestoreKeyKind::RecoveryKey),
            format!(
                "{:?}",
                restore_assertion(
                    &backup,
                    op(30),
                    primary(),
                    snap(3),
                    3,
                    RestoreKeyKind::RecoveryKey,
                    1090
                )
            ),
            format!("{:?}", VaultBackupAuditKind::Configured),
            format!("{:?}", VaultBackupNotificationKind::BackupCompleted),
            format!(
                "{:?}",
                VaultBackupEffect::DeletePrunedSnapshot {
                    snapshot_id: snap(1),
                    sequence: 1
                }
            ),
            format!(
                "{:?}",
                VaultBackupOutcome::Applied {
                    effects: vec![VaultBackupEffect::Audit(VaultBackupAuditKind::Configured)]
                }
            ),
            format!("{:?}", backup.last_operation().fingerprint.kind),
            format!("{:?}", backup.last_operation().fingerprint),
            format!("{:?}", backup.last_operation().outcome),
            format!("{:?}", backup.last_operation()),
            format!("{:?}", binding),
            format!("{:?}", record.snapshots()[0]),
            format!("{:?}", pin_record),
            format!("{:?}", record),
            format!("{:#?}", record),
            format!(
                "{:#?}",
                completion_assertion(&backup, op(30), snap(3), 3, 1, 1090)
            ),
        ];
        for text in &texts {
            assert!(text.contains("(..)"), "{text}");
            for secret in [
                account().to_string(),
                destination().to_string(),
                snap(1).to_string(),
                snap(3).to_string(),
                primary().to_string(),
                op(20).to_string(),
            ] {
                assert!(!text.contains(&secret), "{text} leaks {secret}");
            }
        }
        // Aggregate Debug chỉ generation, không định danh/trạng thái.
        assert_eq!(
            format!("{:?}", backup),
            format!("AccountVaultBackup(generation={})", backup.generation())
        );
        assert_eq!(
            format!("{:#?}", backup),
            format!("AccountVaultBackup(generation={})", backup.generation())
        );
        backup
            .abort_restore(op(30), &primary_snapshot(), snap(3), policy(), at(1090))
            .unwrap();
    }

    fn backup_completes(count: u128, backup_policy: VaultBackupPolicy) -> AccountVaultBackup {
        let mut backup = enabled();
        for raw in 1..=count {
            complete_one_with_policy(
                &mut backup,
                10 + raw * 2,
                raw,
                1000 + (raw as i64) * 20,
                1,
                backup_policy,
            );
        }
        backup
    }

    fn min3_policy() -> VaultBackupPolicy {
        VaultBackupPolicy {
            min_retained_complete: 3,
            max_tracked_snapshots: 6,
            ..policy()
        }
    }

    /// CTO D3: máy phụ chỉ begin/complete khôi phục khi máy chính
    /// cũ đã Revoked; abort không bị cổng; ảnh chụp primary_trust
    /// nhất quán theo presenter, hệ thống bỏ qua; exact-retry
    /// begin/complete không bị cổng mới chặn ngược, kể cả sau khi
    /// máy đích đã thành máy chính.
    #[test]
    fn cto_d3_secondary_restore_gate_and_primary_trust_consistency() {
        let mut backup = backup_completes(2, policy());
        let generation = backup.generation();
        // Máy phụ + máy chính cũ còn hoạt động: không ghim.
        let assertion = restore_assertion(
            &backup,
            op(20),
            secondary(),
            snap(2),
            2,
            RestoreKeyKind::VaultPassword,
            1080,
        );
        assert_eq!(
            backup.begin_restore(
                op(20),
                &secondary_active_primary_snapshot(),
                assertion,
                1,
                policy(),
                at(1080)
            ),
            Err(VaultBackupError::RestorePrimaryStillActive)
        );
        assert!(backup.restore_pin().is_none());
        assert_eq!(backup.generation(), generation);
        // Máy chính cũ Revoked: ghim được; exact-retry khi máy
        // chính lại hoạt động / máy đích đã promote vẫn AlreadyApplied.
        let assertion = restore_assertion(
            &backup,
            op(20),
            secondary(),
            snap(2),
            2,
            RestoreKeyKind::VaultPassword,
            1080,
        );
        backup
            .begin_restore(
                op(20),
                &secondary_snapshot(),
                assertion,
                1,
                policy(),
                at(1080),
            )
            .unwrap();
        let retry = restore_assertion(
            &backup,
            op(20),
            secondary(),
            snap(2),
            2,
            RestoreKeyKind::VaultPassword,
            1090,
        );
        assert_eq!(
            backup.begin_restore(
                op(20),
                &secondary_active_primary_snapshot(),
                retry,
                1,
                policy(),
                at(1090)
            ),
            Ok(VaultBackupOutcome::AlreadyApplied)
        );
        let promoted = snapshot_with_primary_trust(
            AccountState::Active,
            Some(secondary()),
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedPrimary,
            AccountRestriction::None,
        );
        let retry = restore_assertion(
            &backup,
            op(20),
            secondary(),
            snap(2),
            2,
            RestoreKeyKind::VaultPassword,
            1090,
        );
        assert_eq!(
            backup.begin_restore(op(20), &promoted, retry, 1, policy(), at(1090)),
            Ok(VaultBackupOutcome::AlreadyApplied)
        );
        // Complete khi máy chính cũ còn hoạt động: chối, pin giữ.
        let generation = backup.generation();
        assert_eq!(
            backup.complete_restore(
                op(21),
                &secondary_active_primary_snapshot(),
                restore_completion(&backup, op(21), secondary(), snap(2), 1100),
                policy(),
                at(1100)
            ),
            Err(VaultBackupError::RestorePrimaryStillActive)
        );
        assert!(backup.restore_pin().is_some());
        assert_eq!(backup.generation(), generation);
        // Abort không bị cổng máy chính.
        backup
            .abort_restore(
                op(21),
                &secondary_active_primary_snapshot(),
                snap(2),
                policy(),
                at(1100),
            )
            .unwrap();
        assert!(backup.restore_pin().is_none());
        // Begin + complete khi Revoked; retry complete sau promote.
        let assertion = restore_assertion(
            &backup,
            op(22),
            secondary(),
            snap(2),
            2,
            RestoreKeyKind::RecoveryKey,
            1110,
        );
        backup
            .begin_restore(
                op(22),
                &secondary_snapshot(),
                assertion,
                1,
                policy(),
                at(1110),
            )
            .unwrap();
        backup
            .complete_restore(
                op(23),
                &secondary_snapshot(),
                restore_completion(&backup, op(23), secondary(), snap(2), 1120),
                policy(),
                at(1120),
            )
            .unwrap();
        assert_eq!(
            backup.complete_restore(
                op(23),
                &promoted,
                restore_completion(&backup, op(23), secondary(), snap(2), 1130),
                policy(),
                at(1130)
            ),
            Ok(VaultBackupOutcome::AlreadyApplied)
        );
        // Nhất quán primary_trust theo presenter.
        for (device, trust, primary_trust) in [
            (
                primary(),
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::Revoked,
            ),
            (
                primary(),
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::TrustedSecondary,
            ),
            (
                primary(),
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::Untrusted,
            ),
            (
                primary(),
                DeviceTrustState::TrustedPrimary,
                DeviceTrustState::Unknown,
            ),
            (
                secondary(),
                DeviceTrustState::TrustedSecondary,
                DeviceTrustState::TrustedSecondary,
            ),
            (
                secondary(),
                DeviceTrustState::TrustedSecondary,
                DeviceTrustState::Untrusted,
            ),
            (
                secondary(),
                DeviceTrustState::TrustedSecondary,
                DeviceTrustState::Unknown,
            ),
        ] {
            let snapshot = snapshot_with_primary_trust(
                AccountState::Active,
                Some(device),
                trust,
                primary_trust,
                AccountRestriction::None,
            );
            let assertion = restore_assertion(
                &backup,
                op(24),
                device,
                snap(2),
                2,
                RestoreKeyKind::VaultPassword,
                1140,
            );
            assert_eq!(
                backup.begin_restore(op(24), &snapshot, assertion, 1, policy(), at(1140)),
                Err(VaultBackupError::SnapshotMismatch),
                "{trust:?} {primary_trust:?}"
            );
        }
        assert!(backup.restore_pin().is_none());
        // Đường hệ thống bỏ qua primary_trust.
        backup
            .start(
                op(25),
                &primary_snapshot(),
                snap(3),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1150),
            )
            .unwrap();
        let system_unknown_primary = snapshot_with_primary_trust(
            AccountState::Active,
            None,
            DeviceTrustState::Untrusted,
            DeviceTrustState::Unknown,
            AccountRestriction::None,
        );
        let assertion = completion_assertion(&backup, op(26), snap(3), 3, 1, 1160);
        backup
            .complete(
                op(26),
                &system_unknown_primary,
                assertion,
                policy(),
                at(1160),
            )
            .unwrap();
        rehydrate_ok(&backup, policy());
    }

    /// CTO D4: chống rollback — chỉ bản Complete mới nhất hoặc
    /// fallback qua mọi bản mới hơn đã marker Missing/Integrity;
    /// KeyUnavailable/Unknown/abort/TTL/format-vượt không mở
    /// fallback; failure complete là thao tác ghi audit
    /// RestoreFailed + marker, exact-retry theo conclusion.
    #[test]
    fn cto_d4_rollback_fallback_marker_lifecycle() {
        let backup_policy = min3_policy();
        let mut backup = backup_completes(3, backup_policy);
        let generation = backup.generation();
        for (raw, sequence) in [(1_u128, 1_u64), (2, 2)] {
            let assertion = restore_assertion(
                &backup,
                op(20),
                secondary(),
                snap(raw),
                sequence,
                RestoreKeyKind::RecoveryKey,
                1080,
            );
            assert_eq!(
                backup.begin_restore(
                    op(20),
                    &secondary_snapshot(),
                    assertion,
                    1,
                    backup_policy,
                    at(1080)
                ),
                Err(VaultBackupError::RestoreSnapshotSuperseded)
            );
        }
        assert!(backup.restore_pin().is_none());
        assert_eq!(backup.generation(), generation);
        assert!(backup.restore_unusable_sequences().is_empty());
        // Begin bản mới nhất, MissingData ghi marker + gỡ pin.
        let assertion = restore_assertion(
            &backup,
            op(20),
            secondary(),
            snap(3),
            3,
            RestoreKeyKind::RecoveryKey,
            1080,
        );
        backup
            .begin_restore(
                op(20),
                &secondary_snapshot(),
                assertion,
                1,
                backup_policy,
                at(1080),
            )
            .unwrap();
        let outcome = backup
            .complete_restore(
                op(21),
                &secondary_snapshot(),
                restore_completion_with(
                    &backup,
                    op(21),
                    secondary(),
                    snap(3),
                    1090,
                    RestoreVerificationConclusion::MissingData,
                    [7; 32],
                ),
                backup_policy,
                at(1090),
            )
            .unwrap();
        assert_eq!(
            effects_of(outcome),
            vec![VaultBackupEffect::Audit(
                VaultBackupAuditKind::RestoreFailed
            )]
        );
        assert!(backup.restore_pin().is_none());
        assert_eq!(backup.restore_unusable_sequences(), [3]);
        assert_eq!(backup.generation(), generation + 2);
        rehydrate_ok(&backup, backup_policy);
        // Exact-retry failure: cùng conclusion AlreadyApplied kể
        // cả máy chính lại hoạt động; khác conclusion xung đột.
        assert_eq!(
            backup.complete_restore(
                op(21),
                &secondary_active_primary_snapshot(),
                restore_completion_with(
                    &backup,
                    op(21),
                    secondary(),
                    snap(3),
                    1100,
                    RestoreVerificationConclusion::MissingData,
                    [7; 32],
                ),
                backup_policy,
                at(1100)
            ),
            Ok(VaultBackupOutcome::AlreadyApplied)
        );
        for conclusion in [
            RestoreVerificationConclusion::IntegrityMismatch,
            RestoreVerificationConclusion::Verified,
            RestoreVerificationConclusion::KeyUnavailable,
        ] {
            assert_eq!(
                backup.complete_restore(
                    op(21),
                    &secondary_snapshot(),
                    restore_completion_with(
                        &backup,
                        op(21),
                        secondary(),
                        snap(3),
                        1100,
                        conclusion,
                        [7; 32],
                    ),
                    backup_policy,
                    at(1100)
                ),
                Err(VaultBackupError::OperationConflict)
            );
        }
        // Fallback bản 2 được; bản 1 vẫn bị bản 2 chưa marker chặn;
        // bản marker 3 begin lại được.
        let assertion = restore_assertion(
            &backup,
            op(22),
            secondary(),
            snap(1),
            1,
            RestoreKeyKind::RecoveryKey,
            1110,
        );
        assert_eq!(
            backup.begin_restore(
                op(22),
                &secondary_snapshot(),
                assertion,
                1,
                backup_policy,
                at(1110)
            ),
            Err(VaultBackupError::RestoreSnapshotSuperseded)
        );
        let assertion = restore_assertion(
            &backup,
            op(22),
            secondary(),
            snap(3),
            3,
            RestoreKeyKind::RecoveryKey,
            1110,
        );
        backup
            .begin_restore(
                op(22),
                &secondary_snapshot(),
                assertion,
                1,
                backup_policy,
                at(1110),
            )
            .unwrap();
        backup
            .abort_restore(
                op(23),
                &secondary_snapshot(),
                snap(3),
                backup_policy,
                at(1120),
            )
            .unwrap();
        // Abort không mở thêm fallback: bản 1 vẫn superseded.
        let assertion = restore_assertion(
            &backup,
            op(24),
            secondary(),
            snap(1),
            1,
            RestoreKeyKind::RecoveryKey,
            1130,
        );
        assert_eq!(
            backup.begin_restore(
                op(24),
                &secondary_snapshot(),
                assertion,
                1,
                backup_policy,
                at(1130)
            ),
            Err(VaultBackupError::RestoreSnapshotSuperseded)
        );
        // Bản 2 IntegrityMismatch: marker [2, 3] sắp xếp.
        let assertion = restore_assertion(
            &backup,
            op(24),
            secondary(),
            snap(2),
            2,
            RestoreKeyKind::VaultPassword,
            1130,
        );
        backup
            .begin_restore(
                op(24),
                &secondary_snapshot(),
                assertion,
                1,
                backup_policy,
                at(1130),
            )
            .unwrap();
        let outcome = backup
            .complete_restore(
                op(25),
                &secondary_snapshot(),
                restore_completion_with(
                    &backup,
                    op(25),
                    secondary(),
                    snap(2),
                    1140,
                    RestoreVerificationConclusion::IntegrityMismatch,
                    [9; 32],
                ),
                backup_policy,
                at(1140),
            )
            .unwrap();
        assert_eq!(
            effects_of(outcome),
            vec![VaultBackupEffect::Audit(
                VaultBackupAuditKind::RestoreFailed
            )]
        );
        assert_eq!(backup.restore_unusable_sequences(), [2, 3]);
        // Bản 1 fallback được; KeyUnavailable/Unknown giữ pin,
        // không ghi, marker nguyên.
        let assertion = restore_assertion(
            &backup,
            op(26),
            secondary(),
            snap(1),
            1,
            RestoreKeyKind::VaultPassword,
            1150,
        );
        backup
            .begin_restore(
                op(26),
                &secondary_snapshot(),
                assertion,
                1,
                backup_policy,
                at(1150),
            )
            .unwrap();
        let generation = backup.generation();
        for (conclusion, expected) in [
            (
                RestoreVerificationConclusion::KeyUnavailable,
                VaultBackupError::RestoreKeyUnavailable,
            ),
            (
                RestoreVerificationConclusion::Unknown,
                VaultBackupError::AssertionMismatch,
            ),
        ] {
            assert_eq!(
                backup.complete_restore(
                    op(27),
                    &secondary_snapshot(),
                    restore_completion_with(
                        &backup,
                        op(27),
                        secondary(),
                        snap(1),
                        1160,
                        conclusion,
                        [7; 32],
                    ),
                    backup_policy,
                    at(1160)
                ),
                Err(expected)
            );
            assert!(backup.restore_pin().is_some());
            assert_eq!(backup.generation(), generation);
            assert_eq!(backup.restore_unusable_sequences(), [2, 3]);
        }
        backup
            .abort_restore(
                op(27),
                &secondary_snapshot(),
                snap(1),
                backup_policy,
                at(1170),
            )
            .unwrap();
        rehydrate_ok(&backup, backup_policy);

        // KeyUnavailable/abort/TTL/format-vượt không mở fallback.
        let mut backup = backup_completes(3, backup_policy);
        let assertion = restore_assertion(
            &backup,
            op(20),
            secondary(),
            snap(3),
            3,
            RestoreKeyKind::RecoveryKey,
            1080,
        );
        backup
            .begin_restore(
                op(20),
                &secondary_snapshot(),
                assertion,
                1,
                backup_policy,
                at(1080),
            )
            .unwrap();
        assert_eq!(
            backup.complete_restore(
                op(21),
                &secondary_snapshot(),
                restore_completion_with(
                    &backup,
                    op(21),
                    secondary(),
                    snap(3),
                    1090,
                    RestoreVerificationConclusion::KeyUnavailable,
                    [7; 32],
                ),
                backup_policy,
                at(1090)
            ),
            Err(VaultBackupError::RestoreKeyUnavailable)
        );
        backup
            .abort_restore(
                op(21),
                &secondary_snapshot(),
                snap(3),
                backup_policy,
                at(1100),
            )
            .unwrap();
        let assertion = restore_assertion(
            &backup,
            op(22),
            secondary(),
            snap(2),
            2,
            RestoreKeyKind::RecoveryKey,
            1110,
        );
        assert_eq!(
            backup.begin_restore(
                op(22),
                &secondary_snapshot(),
                assertion,
                1,
                backup_policy,
                at(1110)
            ),
            Err(VaultBackupError::RestoreSnapshotSuperseded)
        );
        // TTL hết hạn gỡ pin không marker.
        let assertion = restore_assertion(
            &backup,
            op(22),
            secondary(),
            snap(3),
            3,
            RestoreKeyKind::RecoveryKey,
            1110,
        );
        backup
            .begin_restore(
                op(22),
                &secondary_snapshot(),
                assertion,
                1,
                backup_policy,
                at(1110),
            )
            .unwrap();
        backup
            .observe_time(op(23), &system_snapshot(), backup_policy, at(1210))
            .unwrap();
        assert!(backup.restore_pin().is_none());
        assert!(backup.restore_unusable_sequences().is_empty());
        let assertion = restore_assertion(
            &backup,
            op(24),
            secondary(),
            snap(2),
            2,
            RestoreKeyKind::RecoveryKey,
            1220,
        );
        assert_eq!(
            backup.begin_restore(
                op(24),
                &secondary_snapshot(),
                assertion,
                1,
                backup_policy,
                at(1220)
            ),
            Err(VaultBackupError::RestoreSnapshotSuperseded)
        );
        // Format vượt trần ở bản mới nhất không mở fallback bản cũ.
        let mut backup = enabled();
        complete_one_with_policy(&mut backup, 10, 1, 1020, 1, backup_policy);
        complete_one_with_policy(&mut backup, 12, 2, 1040, 2, backup_policy);
        let assertion = restore_assertion(
            &backup,
            op(20),
            secondary(),
            snap(2),
            2,
            RestoreKeyKind::RecoveryKey,
            1070,
        );
        assert_eq!(
            backup.begin_restore(
                op(20),
                &secondary_snapshot(),
                assertion,
                1,
                backup_policy,
                at(1070)
            ),
            Err(VaultBackupError::FormatUnsupported)
        );
        let assertion = restore_assertion(
            &backup,
            op(20),
            secondary(),
            snap(1),
            1,
            RestoreKeyKind::RecoveryKey,
            1070,
        );
        assert_eq!(
            backup.begin_restore(
                op(20),
                &secondary_snapshot(),
                assertion,
                1,
                backup_policy,
                at(1070)
            ),
            Err(VaultBackupError::RestoreSnapshotSuperseded)
        );
        assert!(backup.restore_unusable_sequences().is_empty());
    }

    /// CTO D4: backup mới complete đóng fallback cũ (xóa marker);
    /// marker mất khi bản bị prune/cleanup; bản Complete marker
    /// không cleanup trực tiếp được.
    #[test]
    fn cto_d4_marker_prune_cleanup_and_new_backup_closes_fallback() {
        let backup_policy = min3_policy();
        let mut backup = backup_completes(3, backup_policy);
        let assertion = restore_assertion(
            &backup,
            op(20),
            secondary(),
            snap(3),
            3,
            RestoreKeyKind::RecoveryKey,
            1080,
        );
        backup
            .begin_restore(
                op(20),
                &secondary_snapshot(),
                assertion,
                1,
                backup_policy,
                at(1080),
            )
            .unwrap();
        backup
            .complete_restore(
                op(21),
                &secondary_snapshot(),
                restore_completion_with(
                    &backup,
                    op(21),
                    secondary(),
                    snap(3),
                    1090,
                    RestoreVerificationConclusion::MissingData,
                    [7; 32],
                ),
                backup_policy,
                at(1090),
            )
            .unwrap();
        assert_eq!(backup.restore_unusable_sequences(), [3]);
        // Cleanup trực tiếp bản Complete marker: InvalidPhase.
        let assertion = cleanup_assertion(
            &backup,
            op(22),
            snap(3),
            3,
            BackupCleanupKind::PrunedSnapshotDeletion,
            1100,
        );
        assert_eq!(
            backup.confirm_cleanup(
                op(22),
                &system_snapshot(),
                assertion,
                backup_policy,
                at(1100)
            ),
            Err(VaultBackupError::InvalidPhase)
        );
        assert_eq!(backup.restore_unusable_sequences(), [3]);
        // Backup mới complete: marker xóa, fallback cũ đóng.
        complete_one_with_policy(&mut backup, 22, 4, 1110, 1, backup_policy);
        assert!(backup.restore_unusable_sequences().is_empty());
        for (raw, sequence) in [(2_u128, 2_u64), (3, 3)] {
            let assertion = restore_assertion(
                &backup,
                op(24),
                secondary(),
                snap(raw),
                sequence,
                RestoreKeyKind::RecoveryKey,
                1140,
            );
            assert_eq!(
                backup.begin_restore(
                    op(24),
                    &secondary_snapshot(),
                    assertion,
                    1,
                    backup_policy,
                    at(1140)
                ),
                Err(VaultBackupError::RestoreSnapshotSuperseded)
            );
        }
        // Bản 4 failure mở fallback đúng một cấp tới bản 3.
        let assertion = restore_assertion(
            &backup,
            op(24),
            secondary(),
            snap(4),
            4,
            RestoreKeyKind::RecoveryKey,
            1140,
        );
        backup
            .begin_restore(
                op(24),
                &secondary_snapshot(),
                assertion,
                1,
                backup_policy,
                at(1140),
            )
            .unwrap();
        backup
            .complete_restore(
                op(25),
                &secondary_snapshot(),
                restore_completion_with(
                    &backup,
                    op(25),
                    secondary(),
                    snap(4),
                    1150,
                    RestoreVerificationConclusion::IntegrityMismatch,
                    [7; 32],
                ),
                backup_policy,
                at(1150),
            )
            .unwrap();
        assert_eq!(backup.restore_unusable_sequences(), [4]);
        let assertion = restore_assertion(
            &backup,
            op(26),
            secondary(),
            snap(2),
            2,
            RestoreKeyKind::RecoveryKey,
            1160,
        );
        assert_eq!(
            backup.begin_restore(
                op(26),
                &secondary_snapshot(),
                assertion,
                1,
                backup_policy,
                at(1160)
            ),
            Err(VaultBackupError::RestoreSnapshotSuperseded)
        );
        let assertion = restore_assertion(
            &backup,
            op(26),
            secondary(),
            snap(3),
            3,
            RestoreKeyKind::RecoveryKey,
            1160,
        );
        backup
            .begin_restore(
                op(26),
                &secondary_snapshot(),
                assertion,
                1,
                backup_policy,
                at(1160),
            )
            .unwrap();
        backup
            .abort_restore(
                op(27),
                &secondary_snapshot(),
                snap(3),
                backup_policy,
                at(1170),
            )
            .unwrap();
        rehydrate_ok(&backup, backup_policy);

        // Marker mất khi bản marker bị prune rồi cleanup.
        let mut backup = backup_completes(2, policy());
        let assertion = restore_assertion(
            &backup,
            op(20),
            secondary(),
            snap(2),
            2,
            RestoreKeyKind::RecoveryKey,
            1080,
        );
        backup
            .begin_restore(
                op(20),
                &secondary_snapshot(),
                assertion,
                1,
                policy(),
                at(1080),
            )
            .unwrap();
        backup
            .complete_restore(
                op(21),
                &secondary_snapshot(),
                restore_completion_with(
                    &backup,
                    op(21),
                    secondary(),
                    snap(2),
                    1090,
                    RestoreVerificationConclusion::MissingData,
                    [7; 32],
                ),
                policy(),
                at(1090),
            )
            .unwrap();
        assert_eq!(backup.restore_unusable_sequences(), [2]);
        complete_one(&mut backup, 22, 3, 1110, 1);
        complete_one(&mut backup, 24, 4, 1140, 1);
        assert!(backup.restore_unusable_sequences().is_empty());
        assert!(matches!(
            backup.entry(snap(2)).unwrap().state(),
            VaultSnapshotState::PrunePending { .. }
        ));
        cleanup_all_prune_pending(&mut backup, 30, 1180, policy());
        assert!(backup.entry(snap(2)).is_none());
        assert!(backup.restore_unusable_sequences().is_empty());
        rehydrate_ok(&backup, policy());
    }

    /// Race Writing complete giữa begin–complete: begin vẫn được
    /// khi bản Writing tồn tại, nhưng complete_restore kiểm lại
    /// chống rollback trước kết luận — bản mới complete chưa
    /// marker chặn mọi kết luận của bản ghim cũ, pin giữ, không
    /// ghi marker; marker bản mới rồi fallback bản cũ qua được.
    /// Helper freshness suy đúng ba trục cho mint promote.
    #[test]
    fn writing_complete_between_begin_and_complete_blocks_restore() {
        let backup_policy = min3_policy();
        let mut backup = backup_completes(2, backup_policy);
        backup
            .start(
                op(30),
                &primary_snapshot(),
                snap(3),
                BackupNetworkObservation::Wifi,
                backup_policy,
                at(1060),
            )
            .unwrap();
        let freshness = backup.restore_promotion_freshness(2).unwrap();
        assert_eq!(freshness.latest_complete_sequence(), 2);
        assert!(freshness.writing_present());
        assert!(freshness.newer_complete_all_unusable());
        assert!(!freshness.allows_promotion_of(2));
        // Begin bản Complete mới nhất khi Writing tồn tại: được.
        let assertion = restore_assertion(
            &backup,
            op(32),
            secondary(),
            snap(2),
            2,
            RestoreKeyKind::RecoveryKey,
            1070,
        );
        backup
            .begin_restore(
                op(32),
                &secondary_snapshot(),
                assertion,
                1,
                backup_policy,
                at(1070),
            )
            .unwrap();
        // Bản Writing complete giữa begin–complete.
        let assertion = completion_assertion(&backup, op(31), snap(3), 3, 1, 1080);
        backup
            .complete(
                op(31),
                &system_snapshot(),
                assertion,
                backup_policy,
                at(1080),
            )
            .unwrap();
        let freshness = backup.restore_promotion_freshness(2).unwrap();
        assert_eq!(freshness.latest_complete_sequence(), 3);
        assert!(!freshness.writing_present());
        assert!(!freshness.newer_complete_all_unusable());
        assert!(!freshness.allows_promotion_of(2));
        let generation = backup.generation();
        for conclusion in [
            RestoreVerificationConclusion::Verified,
            RestoreVerificationConclusion::MissingData,
            RestoreVerificationConclusion::IntegrityMismatch,
        ] {
            assert_eq!(
                backup.complete_restore(
                    op(33),
                    &secondary_snapshot(),
                    restore_completion_with(
                        &backup,
                        op(33),
                        secondary(),
                        snap(2),
                        1090,
                        conclusion,
                        [7; 32],
                    ),
                    backup_policy,
                    at(1090),
                ),
                Err(VaultBackupError::RestoreSnapshotSuperseded)
            );
            assert!(backup.restore_pin().is_some());
            assert_eq!(backup.generation(), generation);
            assert!(backup.restore_unusable_sequences().is_empty());
        }
        // Marker bản 3 rồi fallback bản 2 hoàn tất được.
        backup
            .abort_restore(
                op(33),
                &secondary_snapshot(),
                snap(2),
                backup_policy,
                at(1100),
            )
            .unwrap();
        let assertion = restore_assertion(
            &backup,
            op(34),
            secondary(),
            snap(3),
            3,
            RestoreKeyKind::RecoveryKey,
            1110,
        );
        backup
            .begin_restore(
                op(34),
                &secondary_snapshot(),
                assertion,
                1,
                backup_policy,
                at(1110),
            )
            .unwrap();
        backup
            .complete_restore(
                op(35),
                &secondary_snapshot(),
                restore_completion_with(
                    &backup,
                    op(35),
                    secondary(),
                    snap(3),
                    1120,
                    RestoreVerificationConclusion::MissingData,
                    [7; 32],
                ),
                backup_policy,
                at(1120),
            )
            .unwrap();
        let freshness = backup.restore_promotion_freshness(2).unwrap();
        assert_eq!(freshness.latest_complete_sequence(), 3);
        assert!(!freshness.writing_present());
        assert!(freshness.newer_complete_all_unusable());
        assert!(freshness.allows_promotion_of(2));
        let assertion = restore_assertion(
            &backup,
            op(36),
            secondary(),
            snap(2),
            2,
            RestoreKeyKind::RecoveryKey,
            1130,
        );
        backup
            .begin_restore(
                op(36),
                &secondary_snapshot(),
                assertion,
                1,
                backup_policy,
                at(1130),
            )
            .unwrap();
        backup
            .complete_restore(
                op(37),
                &secondary_snapshot(),
                restore_completion(&backup, op(37), secondary(), snap(2), 1140),
                backup_policy,
                at(1140),
            )
            .unwrap();
        assert_eq!(backup.restore_unusable_sequences(), [3]);
        rehydrate_ok(&backup, backup_policy);
    }

    /// Marker stale: bản marker khôi phục lại Verified thì marker
    /// của chính nó bị xóa, bản cũ hơn bị chặn rollback trở lại;
    /// bản ghi giả Verified + marker chứa chính sequence đó bị
    /// rehydrate chối.
    #[test]
    fn verified_restore_clears_own_unusable_marker() {
        let backup_policy = min3_policy();
        let mut backup = backup_completes(3, backup_policy);
        let assertion = restore_assertion(
            &backup,
            op(20),
            secondary(),
            snap(3),
            3,
            RestoreKeyKind::RecoveryKey,
            1080,
        );
        backup
            .begin_restore(
                op(20),
                &secondary_snapshot(),
                assertion,
                1,
                backup_policy,
                at(1080),
            )
            .unwrap();
        backup
            .complete_restore(
                op(21),
                &secondary_snapshot(),
                restore_completion_with(
                    &backup,
                    op(21),
                    secondary(),
                    snap(3),
                    1090,
                    RestoreVerificationConclusion::MissingData,
                    [7; 32],
                ),
                backup_policy,
                at(1090),
            )
            .unwrap();
        assert_eq!(backup.restore_unusable_sequences(), [3]);
        assert_eq!(
            backup.restore_promotion_freshness(3),
            Err(VaultBackupError::RestoreSnapshotUnusable)
        );
        let assertion = restore_assertion(
            &backup,
            op(22),
            secondary(),
            snap(3),
            3,
            RestoreKeyKind::RecoveryKey,
            1100,
        );
        backup
            .begin_restore(
                op(22),
                &secondary_snapshot(),
                assertion,
                1,
                backup_policy,
                at(1100),
            )
            .unwrap();
        backup
            .complete_restore(
                op(23),
                &secondary_snapshot(),
                restore_completion(&backup, op(23), secondary(), snap(3), 1110),
                backup_policy,
                at(1110),
            )
            .unwrap();
        assert!(backup.restore_pin().is_none());
        assert!(backup.restore_unusable_sequences().is_empty());
        assert!(
            backup
                .restore_promotion_freshness(3)
                .unwrap()
                .allows_promotion_of(3)
        );
        rehydrate_ok(&backup, backup_policy);
        // Marker đã xóa: bản 2 không còn fallback qua bản 3.
        let assertion = restore_assertion(
            &backup,
            op(24),
            secondary(),
            snap(2),
            2,
            RestoreKeyKind::RecoveryKey,
            1120,
        );
        assert_eq!(
            backup.begin_restore(
                op(24),
                &secondary_snapshot(),
                assertion,
                1,
                backup_policy,
                at(1120),
            ),
            Err(VaultBackupError::RestoreSnapshotSuperseded)
        );
        // Giả: fingerprint Verified mà marker còn chứa sequence đó.
        let mut record = backup.to_record();
        record.restore_unusable_sequences = vec![3];
        let expected = expected_of(&record);
        assert_eq!(
            AccountVaultBackup::rehydrate(record, &expected, backup_policy, at(5000)).map(|_| ()),
            Err(VaultBackupError::InvalidRecord)
        );
    }

    /// Hủy pin máy pin đã thu hồi: presenter tin cậy khác máy pin
    /// và trục pin Revoked gỡ pin kèm audit RestoreAborted; mọi
    /// trục tin cậy khác, presenter là máy pin, abort thường từ
    /// máy khác và pin hết TTL đều bị chối; exact-retry trục tươi
    /// AlreadyApplied, lệch trục xung đột, rehydrate giả
    /// presenter trùng máy pin bị chối.
    #[test]
    fn cancel_restore_pin_revoked_device_matrix_and_retry() {
        let mut backup = backup_completes(2, policy());
        let assertion = restore_assertion(
            &backup,
            op(20),
            secondary(),
            snap(2),
            2,
            RestoreKeyKind::RecoveryKey,
            1060,
        );
        backup
            .begin_restore(
                op(20),
                &secondary_snapshot(),
                assertion,
                1,
                policy(),
                at(1060),
            )
            .unwrap();
        let generation = backup.generation();
        // Trục pin không phải Revoked: chối, pin giữ, không ghi.
        for trust in [
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedSecondary,
            DeviceTrustState::Untrusted,
            DeviceTrustState::Unknown,
        ] {
            assert_eq!(
                backup.cancel_restore_pin_revoked_device(
                    op(21),
                    &primary_snapshot(),
                    snap(2),
                    trust,
                    policy(),
                    at(1070),
                ),
                Err(VaultBackupError::InvalidPhase),
                "trust={trust:?}"
            );
            assert!(backup.restore_pin().is_some());
            assert_eq!(backup.generation(), generation);
        }
        // Presenter là chính máy pin dù khai trục Revoked: chối.
        assert_eq!(
            backup.cancel_restore_pin_revoked_device(
                op(21),
                &secondary_snapshot(),
                snap(2),
                DeviceTrustState::Revoked,
                policy(),
                at(1070),
            ),
            Err(VaultBackupError::InvalidPhase)
        );
        // Abort thường từ máy khác vẫn chối khi pin còn sống.
        assert_eq!(
            backup.abort_restore(op(21), &primary_snapshot(), snap(2), policy(), at(1070)),
            Err(VaultBackupError::InvalidPhase)
        );
        assert!(backup.restore_pin().is_some());
        // Presenter chính khác máy pin + trục Revoked: gỡ pin.
        let outcome = backup
            .cancel_restore_pin_revoked_device(
                op(21),
                &primary_snapshot(),
                snap(2),
                DeviceTrustState::Revoked,
                policy(),
                at(1070),
            )
            .unwrap();
        assert_eq!(
            effects_of(outcome),
            vec![VaultBackupEffect::Audit(
                VaultBackupAuditKind::RestoreAborted
            )]
        );
        assert!(backup.restore_pin().is_none());
        assert_eq!(backup.generation(), generation + 1);
        rehydrate_ok(&backup, policy());
        // Exact-retry trục tươi AlreadyApplied; lệch trục xung đột.
        assert_eq!(
            backup.cancel_restore_pin_revoked_device(
                op(21),
                &primary_snapshot(),
                snap(2),
                DeviceTrustState::Revoked,
                policy(),
                at(1080),
            ),
            Ok(VaultBackupOutcome::AlreadyApplied)
        );
        for (snapshot, snapshot_id, trust) in [
            (
                primary_snapshot(),
                snap(2),
                DeviceTrustState::TrustedSecondary,
            ),
            (primary_snapshot(), snap(1), DeviceTrustState::Revoked),
            (secondary_snapshot(), snap(2), DeviceTrustState::Revoked),
        ] {
            assert_eq!(
                backup.cancel_restore_pin_revoked_device(
                    op(21),
                    &snapshot,
                    snapshot_id,
                    trust,
                    policy(),
                    at(1080),
                ),
                Err(VaultBackupError::OperationConflict)
            );
        }
        // Abort thường trình lại định danh hủy pin: xung đột.
        assert_eq!(
            backup.abort_restore(op(21), &primary_snapshot(), snap(2), policy(), at(1080)),
            Err(VaultBackupError::OperationConflict)
        );
        // Không pin: thao tác mới bị chối.
        assert_eq!(
            backup.cancel_restore_pin_revoked_device(
                op(22),
                &primary_snapshot(),
                snap(2),
                DeviceTrustState::Revoked,
                policy(),
                at(1090),
            ),
            Err(VaultBackupError::InvalidPhase)
        );
        // Giả: fingerprint presenter trùng máy pin.
        let mut record = backup.to_record();
        if let Some(last) = &mut record.last_operation
            && let VaultBackupFingerprintKind::CancelRestorePinRevokedDevice {
                pin_device_id, ..
            } = &mut last.fingerprint.kind
        {
            *pin_device_id = primary();
        }
        let expected = expected_of(&record);
        assert_eq!(
            AccountVaultBackup::rehydrate(record, &expected, policy(), at(5000)).map(|_| ()),
            Err(VaultBackupError::InvalidRecord)
        );
        // Presenter phụ hủy pin của máy chính đã thu hồi: được.
        let mut backup = backup_completes(2, policy());
        let assertion = restore_assertion(
            &backup,
            op(20),
            primary(),
            snap(2),
            2,
            RestoreKeyKind::VaultPassword,
            1060,
        );
        backup
            .begin_restore(
                op(20),
                &primary_snapshot(),
                assertion,
                1,
                policy(),
                at(1060),
            )
            .unwrap();
        backup
            .cancel_restore_pin_revoked_device(
                op(21),
                &secondary_snapshot(),
                snap(2),
                DeviceTrustState::Revoked,
                policy(),
                at(1070),
            )
            .unwrap();
        assert!(backup.restore_pin().is_none());
        rehydrate_ok(&backup, policy());
        // Pin hết TTL: hủy bị chối như abort, observe gỡ pin.
        let mut backup = backup_completes(2, policy());
        let assertion = restore_assertion(
            &backup,
            op(20),
            secondary(),
            snap(2),
            2,
            RestoreKeyKind::RecoveryKey,
            1060,
        );
        backup
            .begin_restore(
                op(20),
                &secondary_snapshot(),
                assertion,
                1,
                policy(),
                at(1060),
            )
            .unwrap();
        assert_eq!(
            backup.cancel_restore_pin_revoked_device(
                op(21),
                &primary_snapshot(),
                snap(2),
                DeviceTrustState::Revoked,
                policy(),
                at(1160),
            ),
            Err(VaultBackupError::InvalidPhase)
        );
        backup
            .observe_time(op(21), &system_snapshot(), policy(), at(1160))
            .unwrap();
        assert!(backup.restore_pin().is_none());
    }

    /// CTO D4 rehydrate: lịch sử marker thật roundtrip (failure
    /// cuối, fallback pin, nhiều marker, marker qua configure,
    /// marker trùng bản ghim-bỏ-qua); bản ghi giả marker
    /// unsorted/dup/0/non-Complete, fingerprint conclusion không
    /// ghi, thiếu marker bắt buộc, marker sau complete mới và
    /// generation dưới sàn marker đều InvalidRecord.
    #[test]
    fn cto_d4_rehydrate_marker_genuine_and_forged() {
        let backup_policy = min3_policy();
        fn invalid(record: AccountVaultBackupRecord, backup_policy: VaultBackupPolicy) {
            let expected = expected_of(&record);
            assert_eq!(
                AccountVaultBackup::rehydrate(record, &expected, backup_policy, at(5000))
                    .map(|_| ()),
                Err(VaultBackupError::InvalidRecord)
            );
        }
        // Genuine: failure cuối marker [3].
        let mut backup = backup_completes(3, backup_policy);
        let assertion = restore_assertion(
            &backup,
            op(20),
            secondary(),
            snap(3),
            3,
            RestoreKeyKind::RecoveryKey,
            1080,
        );
        backup
            .begin_restore(
                op(20),
                &secondary_snapshot(),
                assertion,
                1,
                backup_policy,
                at(1080),
            )
            .unwrap();
        backup
            .complete_restore(
                op(21),
                &secondary_snapshot(),
                restore_completion_with(
                    &backup,
                    op(21),
                    secondary(),
                    snap(3),
                    1090,
                    RestoreVerificationConclusion::MissingData,
                    [7; 32],
                ),
                backup_policy,
                at(1090),
            )
            .unwrap();
        let restored = rehydrate_ok(&backup, backup_policy);
        assert_eq!(restored.restore_unusable_sequences(), [3]);
        // Giả: marker unsorted/dup/0/non-Complete/thiếu marker failure.
        for markers in [vec![3, 2], vec![3, 3], vec![0], vec![99], vec![]] {
            let mut record = backup.to_record();
            record.restore_unusable_sequences = markers;
            invalid(record, backup_policy);
        }
        // Giả: fingerprint conclusion KeyUnavailable/Unknown.
        for conclusion in [
            RestoreVerificationConclusion::KeyUnavailable,
            RestoreVerificationConclusion::Unknown,
        ] {
            let mut record = backup.to_record();
            if let Some(last) = &mut record.last_operation
                && let VaultBackupFingerprintKind::CompleteRestore {
                    conclusion: recorded,
                    ..
                } = &mut last.fingerprint.kind
            {
                *recorded = conclusion;
            }
            invalid(record, backup_policy);
        }
        // Giả: generation dưới sàn (failure cuối đã tính chu kỳ).
        let mut record = backup.to_record();
        record.generation -= 1;
        if let Some(last) = &mut record.last_operation {
            last.fingerprint.base_generation -= 1;
            last.fingerprint.resulting_generation -= 1;
        }
        invalid(record, backup_policy);
        // Genuine: fallback pin bản 2, marker [3] là bằng chứng begin.
        let assertion = restore_assertion(
            &backup,
            op(22),
            secondary(),
            snap(2),
            2,
            RestoreKeyKind::RecoveryKey,
            1100,
        );
        backup
            .begin_restore(
                op(22),
                &secondary_snapshot(),
                assertion,
                1,
                backup_policy,
                at(1100),
            )
            .unwrap();
        rehydrate_ok(&backup, backup_policy);
        // Giả: begin cuối bản 2 mà marker bản 3 bị xóa.
        let mut record = backup.to_record();
        record.restore_unusable_sequences.clear();
        invalid(record, backup_policy);
        // Genuine: marker [2,3] + pin bản 1; sàn generation exact.
        backup
            .complete_restore(
                op(23),
                &secondary_snapshot(),
                restore_completion_with(
                    &backup,
                    op(23),
                    secondary(),
                    snap(2),
                    1110,
                    RestoreVerificationConclusion::IntegrityMismatch,
                    [7; 32],
                ),
                backup_policy,
                at(1110),
            )
            .unwrap();
        let assertion = restore_assertion(
            &backup,
            op(24),
            secondary(),
            snap(1),
            1,
            RestoreKeyKind::RecoveryKey,
            1120,
        );
        backup
            .begin_restore(
                op(24),
                &secondary_snapshot(),
                assertion,
                1,
                backup_policy,
                at(1120),
            )
            .unwrap();
        let restored = rehydrate_ok(&backup, backup_policy);
        assert_eq!(restored.restore_unusable_sequences(), [2, 3]);
        let mut record = backup.to_record();
        record.generation -= 1;
        if let Some(last) = &mut record.last_operation {
            last.fingerprint.base_generation -= 1;
            last.fingerprint.resulting_generation -= 1;
        }
        invalid(record, backup_policy);
        // Genuine: marker sống qua configure NoChange sau failure.
        backup
            .abort_restore(
                op(25),
                &secondary_snapshot(),
                snap(1),
                backup_policy,
                at(1130),
            )
            .unwrap();
        backup
            .configure(
                op(26),
                &primary_snapshot(),
                settings(),
                backup_policy,
                at(1140),
            )
            .unwrap();
        rehydrate_ok(&backup, backup_policy);
        // Giả: marker còn sau backup complete mới (complete đóng fallback).
        let backup = backup_completes(3, backup_policy);
        let mut record = backup.to_record();
        record.restore_unusable_sequences = vec![3];
        invalid(record, backup_policy);
        // Genuine: marker trùng bản ghim-bỏ-qua + failure cuối
        // không đếm trùng sàn generation.
        let mut backup = enabled();
        complete_one(&mut backup, 10, 1, 1020, 1);
        let assertion = restore_assertion(
            &backup,
            op(20),
            secondary(),
            snap(1),
            1,
            RestoreKeyKind::RecoveryKey,
            1040,
        );
        backup
            .begin_restore(
                op(20),
                &secondary_snapshot(),
                assertion,
                1,
                policy(),
                at(1040),
            )
            .unwrap();
        complete_one(&mut backup, 12, 2, 1050, 1);
        complete_one(&mut backup, 22, 3, 1070, 1);
        // Pin bản 1 bị bản 3 vượt nên MissingData của nó không ghi
        // marker được nữa; gỡ pin, marker bản 3 trước rồi fallback
        // bản 1 (bản ghim-bỏ-qua) MissingData marker cả hai.
        backup
            .abort_restore(op(30), &secondary_snapshot(), snap(1), policy(), at(1090))
            .unwrap();
        let assertion = restore_assertion(
            &backup,
            op(31),
            secondary(),
            snap(3),
            3,
            RestoreKeyKind::RecoveryKey,
            1100,
        );
        backup
            .begin_restore(
                op(31),
                &secondary_snapshot(),
                assertion,
                1,
                policy(),
                at(1100),
            )
            .unwrap();
        backup
            .complete_restore(
                op(32),
                &secondary_snapshot(),
                restore_completion_with(
                    &backup,
                    op(32),
                    secondary(),
                    snap(3),
                    1110,
                    RestoreVerificationConclusion::MissingData,
                    [7; 32],
                ),
                policy(),
                at(1110),
            )
            .unwrap();
        let assertion = restore_assertion(
            &backup,
            op(33),
            secondary(),
            snap(1),
            1,
            RestoreKeyKind::RecoveryKey,
            1120,
        );
        backup
            .begin_restore(
                op(33),
                &secondary_snapshot(),
                assertion,
                1,
                policy(),
                at(1120),
            )
            .unwrap();
        backup
            .complete_restore(
                op(34),
                &secondary_snapshot(),
                restore_completion_with(
                    &backup,
                    op(34),
                    secondary(),
                    snap(1),
                    1130,
                    RestoreVerificationConclusion::MissingData,
                    [7; 32],
                ),
                policy(),
                at(1130),
            )
            .unwrap();
        assert_eq!(backup.restore_unusable_sequences(), [1, 3]);
        rehydrate_ok(&backup, policy());
        // Giả: marker trên PrunePending.
        let mut record = backup.to_record();
        record.restore_unusable_sequences = vec![2];
        invalid(record, policy());
    }

    /// QA biên chuỗi fallback ba bản tới Verified và race bản
    /// `Writing` fail giữa begin–complete: marker [2, 3] giữ nguyên
    /// khi bản 1 Verified (chỉ marker của chính bản Verified bị
    /// xóa), freshness cho promote bản 1, exact-retry complete rất
    /// lâu sau TTL pin vẫn `AlreadyApplied`; bản `Writing` fail
    /// (không complete) không chặn complete bản ghim và freshness
    /// chuyển `writing_present` true -> false, latest không đổi.
    #[test]
    fn qa_fallback_three_chain_verified_and_writing_fail_race() {
        let backup_policy = min3_policy();
        let mut backup = backup_completes(3, backup_policy);
        for (begin_op, complete_op, raw, sequence, now, conclusion) in [
            (
                20_u128,
                21_u128,
                3_u128,
                3_u64,
                1080_i64,
                RestoreVerificationConclusion::MissingData,
            ),
            (
                22,
                23,
                2,
                2,
                1100,
                RestoreVerificationConclusion::IntegrityMismatch,
            ),
        ] {
            let assertion = restore_assertion(
                &backup,
                op(begin_op),
                secondary(),
                snap(raw),
                sequence,
                RestoreKeyKind::RecoveryKey,
                now,
            );
            backup
                .begin_restore(
                    op(begin_op),
                    &secondary_snapshot(),
                    assertion,
                    1,
                    backup_policy,
                    at(now),
                )
                .unwrap();
            backup
                .complete_restore(
                    op(complete_op),
                    &secondary_snapshot(),
                    restore_completion_with(
                        &backup,
                        op(complete_op),
                        secondary(),
                        snap(raw),
                        now + 10,
                        conclusion,
                        [7; 32],
                    ),
                    backup_policy,
                    at(now + 10),
                )
                .unwrap();
        }
        assert_eq!(backup.restore_unusable_sequences(), [2, 3]);
        let assertion = restore_assertion(
            &backup,
            op(24),
            secondary(),
            snap(1),
            1,
            RestoreKeyKind::VaultPassword,
            1120,
        );
        backup
            .begin_restore(
                op(24),
                &secondary_snapshot(),
                assertion,
                1,
                backup_policy,
                at(1120),
            )
            .unwrap();
        let outcome = backup
            .complete_restore(
                op(25),
                &secondary_snapshot(),
                restore_completion(&backup, op(25), secondary(), snap(1), 1130),
                backup_policy,
                at(1130),
            )
            .unwrap();
        assert!(matches!(
            effects_of(outcome).as_slice(),
            [
                VaultBackupEffect::Audit(VaultBackupAuditKind::RestoreCompleted),
                VaultBackupEffect::VaultRestoreVerified { sequence: 1, .. }
            ]
        ));
        assert!(backup.restore_pin().is_none());
        assert_eq!(backup.restore_unusable_sequences(), [2, 3]);
        let freshness = backup.restore_promotion_freshness(1).unwrap();
        assert_eq!(freshness.latest_complete_sequence(), 3);
        assert!(!freshness.writing_present());
        assert!(freshness.newer_complete_all_unusable());
        assert!(freshness.allows_promotion_of(1));
        let rehydrated = rehydrate_ok(&backup, backup_policy);
        assert_eq!(rehydrated.restore_unusable_sequences(), [2, 3]);
        assert!(
            rehydrated
                .restore_promotion_freshness(1)
                .unwrap()
                .allows_promotion_of(1)
        );
        // Exact-retry complete sau TTL pin rất lâu: không kiểm lại
        // TTL/rollback, không ghi thêm.
        let generation = backup.generation();
        assert_eq!(
            backup.complete_restore(
                op(25),
                &secondary_snapshot(),
                restore_completion_with(
                    &backup,
                    op(25),
                    secondary(),
                    snap(1),
                    100_000,
                    RestoreVerificationConclusion::Verified,
                    [7; 32],
                ),
                backup_policy,
                at(100_000),
            ),
            Ok(VaultBackupOutcome::AlreadyApplied)
        );
        assert_eq!(backup.generation(), generation);

        // Race Writing fail giữa begin–complete.
        let mut backup = backup_completes(2, backup_policy);
        backup
            .start(
                op(30),
                &primary_snapshot(),
                snap(3),
                BackupNetworkObservation::Wifi,
                backup_policy,
                at(1060),
            )
            .unwrap();
        let assertion = restore_assertion(
            &backup,
            op(32),
            secondary(),
            snap(2),
            2,
            RestoreKeyKind::RecoveryKey,
            1070,
        );
        backup
            .begin_restore(
                op(32),
                &secondary_snapshot(),
                assertion,
                1,
                backup_policy,
                at(1070),
            )
            .unwrap();
        let freshness = backup.restore_promotion_freshness(2).unwrap();
        assert_eq!(freshness.latest_complete_sequence(), 2);
        assert!(freshness.writing_present());
        assert!(!freshness.allows_promotion_of(2));
        backup
            .fail(
                op(33),
                &system_snapshot(),
                snap(3),
                SnapshotFailureCause::UploadInterrupted,
                backup_policy,
                at(1080),
            )
            .unwrap();
        let freshness = backup.restore_promotion_freshness(2).unwrap();
        assert_eq!(freshness.latest_complete_sequence(), 2);
        assert!(!freshness.writing_present());
        assert!(freshness.newer_complete_all_unusable());
        assert!(freshness.allows_promotion_of(2));
        backup
            .complete_restore(
                op(34),
                &secondary_snapshot(),
                restore_completion(&backup, op(34), secondary(), snap(2), 1090),
                backup_policy,
                at(1090),
            )
            .unwrap();
        assert!(backup.restore_pin().is_none());
        assert!(backup.restore_unusable_sequences().is_empty());
        rehydrate_ok(&backup, backup_policy);
    }

    /// QA biên hủy pin máy thu hồi theo TTL pin: đúng TTL-1 hủy
    /// được, đúng TTL bị chối pin giữ (observe gỡ, không brick);
    /// exact-retry hủy tại đúng mốc TTL và rất lâu sau vẫn
    /// `AlreadyApplied` không ghi thêm (retry xét trước TTL).
    #[test]
    fn qa_cancel_pin_revoked_ttl_minus_one_retry_after_ttl() {
        fn pinned() -> AccountVaultBackup {
            let mut backup = backup_completes(2, policy());
            let assertion = restore_assertion(
                &backup,
                op(20),
                secondary(),
                snap(2),
                2,
                RestoreKeyKind::RecoveryKey,
                1060,
            );
            backup
                .begin_restore(
                    op(20),
                    &secondary_snapshot(),
                    assertion,
                    1,
                    policy(),
                    at(1060),
                )
                .unwrap();
            backup
        }
        // TTL policy() = 100: pin 1060, expiry 1160.
        let mut backup = pinned();
        let outcome = backup
            .cancel_restore_pin_revoked_device(
                op(21),
                &primary_snapshot(),
                snap(2),
                DeviceTrustState::Revoked,
                policy(),
                at(1159),
            )
            .unwrap();
        assert_eq!(
            effects_of(outcome),
            vec![VaultBackupEffect::Audit(
                VaultBackupAuditKind::RestoreAborted
            )]
        );
        assert!(backup.restore_pin().is_none());
        let generation = backup.generation();
        for now in [1160_i64, 100_000] {
            assert_eq!(
                backup.cancel_restore_pin_revoked_device(
                    op(21),
                    &primary_snapshot(),
                    snap(2),
                    DeviceTrustState::Revoked,
                    policy(),
                    at(now),
                ),
                Ok(VaultBackupOutcome::AlreadyApplied),
                "now={now}"
            );
            assert_eq!(backup.generation(), generation);
        }
        rehydrate_ok(&backup, policy());
        // Đúng expiry: hủy mới bị chối, pin giữ để observe gỡ.
        let mut backup = pinned();
        let generation = backup.generation();
        assert_eq!(
            backup.cancel_restore_pin_revoked_device(
                op(21),
                &primary_snapshot(),
                snap(2),
                DeviceTrustState::Revoked,
                policy(),
                at(1160),
            ),
            Err(VaultBackupError::InvalidPhase)
        );
        assert!(backup.restore_pin().is_some());
        assert_eq!(backup.generation(), generation);
        backup
            .observe_time(op(21), &system_snapshot(), policy(), at(1160))
            .unwrap();
        assert!(backup.restore_pin().is_none());
        rehydrate_ok(&backup, policy());
    }
    #[test]
    fn disable_restriction_initiator_axis_enforced_at_consume() {
        // Part A: grant mint trước hạn chế (restriction None lúc
        // mint, helper `disable_grant`) trình tiêu thụ khi đang chờ
        // đổi email/khóa: phía khởi tạo bị chặn kể cả thử lại exact,
        // thiết bị chính khác qua, khóa chặn mọi presenter, từ chối
        // không đổi trạng thái/generation/mốc sự kiện và không tiêu
        // hao định danh; cấu hình/bắt đầu không đổi.
        let pending =
            |initiator| AccountRestriction::PendingEmailChangeWithoutOldEmail { initiator };
        let locked = |initiator| AccountRestriction::Locked {
            pending_email_change_initiator: initiator,
        };
        let snapshot_of = |restriction| {
            snapshot_with(
                AccountState::Active,
                Some(primary()),
                DeviceTrustState::TrustedPrimary,
                restriction,
            )
        };
        let state_of = |backup: &AccountVaultBackup| {
            (backup.state(), backup.generation(), backup.last_event_at())
        };

        // Initiator = presenter (máy chính): AccountRestricted,
        // không mutate; cùng định danh trình lại khi hết hạn chế
        // thì tắt được (định danh chưa bị tiêu hao).
        let mut backup = enabled();
        let before = state_of(&backup);
        assert_eq!(
            backup.disable(
                op(3),
                &snapshot_of(pending(RestrictionInitiator::Known(Some(primary())))),
                disable_grant(op(3), 1020),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            ),
            Err(VaultBackupError::AccountRestricted)
        );
        assert_eq!(state_of(&backup), before);
        assert!(matches!(
            backup.disable(
                op(3),
                &primary_snapshot(),
                disable_grant(op(3), 1030),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1030),
            ),
            Ok(VaultBackupOutcome::Applied { .. })
        ));

        // Presenter khác phía khởi tạo (initiator thiết bị khác,
        // hoặc khóa khôi phục máy lạ Known(None)): tắt qua.
        for initiator in [
            RestrictionInitiator::Known(Some(secondary())),
            RestrictionInitiator::Known(None),
        ] {
            let mut backup = enabled();
            assert!(
                matches!(
                    backup.disable(
                        op(3),
                        &snapshot_of(pending(initiator)),
                        disable_grant(op(3), 1020),
                        presenter_session_binding(),
                        policy(),
                        sensitive_policy(),
                        at(1020),
                    ),
                    Ok(VaultBackupOutcome::Applied { .. })
                ),
                "{initiator:?}"
            );
            assert!(matches!(backup.state(), VaultBackupState::Disabled { .. }));
        }

        // Initiator Unknown/restriction Unknown fail-closed; khóa
        // (thuần, kèm trục chờ phía khởi tạo hay thiết bị khác) chặn
        // tắt mọi presenter. Không mutate.
        for (restriction, expected) in [
            (
                pending(RestrictionInitiator::Unknown),
                VaultBackupError::AccountRestricted,
            ),
            (
                AccountRestriction::Unknown,
                VaultBackupError::RestrictionUnknown,
            ),
            (
                locked(Some(RestrictionInitiator::Known(Some(primary())))),
                VaultBackupError::AccountRestricted,
            ),
            (
                locked(Some(RestrictionInitiator::Known(Some(secondary())))),
                VaultBackupError::AccountRestricted,
            ),
            (locked(None), VaultBackupError::AccountRestricted),
        ] {
            let mut backup = enabled();
            let before = state_of(&backup);
            assert_eq!(
                backup.disable(
                    op(3),
                    &snapshot_of(restriction),
                    disable_grant(op(3), 1020),
                    presenter_session_binding(),
                    policy(),
                    sensitive_policy(),
                    at(1020),
                ),
                Err(expected),
                "{restriction:?}"
            );
            assert_eq!(state_of(&backup), before);
        }

        // Thử lại exact còn là thao tác cuối: trục khởi tạo áp cả
        // cho AlreadyApplied.
        let mut backup = enabled();
        backup
            .disable(
                op(3),
                &primary_snapshot(),
                disable_grant(op(3), 1020),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            )
            .unwrap();
        let before = state_of(&backup);
        for (restriction, expected) in [
            (
                pending(RestrictionInitiator::Known(Some(primary()))),
                Err(VaultBackupError::AccountRestricted),
            ),
            (
                pending(RestrictionInitiator::Unknown),
                Err(VaultBackupError::AccountRestricted),
            ),
            (
                locked(Some(RestrictionInitiator::Known(Some(primary())))),
                Err(VaultBackupError::AccountRestricted),
            ),
            (
                pending(RestrictionInitiator::Known(Some(secondary()))),
                Ok(VaultBackupOutcome::AlreadyApplied),
            ),
            (
                pending(RestrictionInitiator::Known(None)),
                Ok(VaultBackupOutcome::AlreadyApplied),
            ),
            (
                AccountRestriction::None,
                Ok(VaultBackupOutcome::AlreadyApplied),
            ),
        ] {
            assert_eq!(
                backup.disable(
                    op(3),
                    &snapshot_of(restriction),
                    disable_grant(op(3), 1030),
                    presenter_session_binding(),
                    policy(),
                    sensitive_policy(),
                    at(1030),
                ),
                expected,
                "{restriction:?}"
            );
            assert_eq!(state_of(&backup), before);
        }

        // Không đổi cấu hình/bắt đầu: chờ do thiết bị khác khởi tạo
        // vẫn chặn thô cả hai đường.
        let mut backup = enabled();
        let before = state_of(&backup);
        let pending_other = snapshot_of(pending(RestrictionInitiator::Known(Some(secondary()))));
        assert_eq!(
            backup.configure(op(4), &pending_other, settings(), policy(), at(1020)),
            Err(VaultBackupError::AccountRestricted)
        );
        assert_eq!(
            backup.start(
                op(4),
                &pending_other,
                snap(9),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1020),
            ),
            Err(VaultBackupError::AccountRestricted)
        );
        assert_eq!(state_of(&backup), before);
    }

    #[test]
    fn disable_restriction_presenter_is_grant_device_and_writing_intact_qa() {
        // QA Part A bổ sung: presenter lúc tiêu thụ là thiết bị
        // trên grant, không phải thiết bị trong ảnh chụp (grant
        // thiết bị phụ + ảnh chụp máy chính: initiator là grant
        // thì AccountRestricted, initiator là ảnh chụp thì qua trục
        // khởi tạo và GrantMismatch ở gắn kết); tắt bị từ chối vì
        // phía khởi tạo không hủy bản Writing; thử lại exact bị từ
        // chối vì hạn chế không phá bản ghi thao tác cuối.
        let pending =
            |initiator| AccountRestriction::PendingEmailChangeWithoutOldEmail { initiator };
        let snapshot_of = |restriction| {
            snapshot_with(
                AccountState::Active,
                Some(primary()),
                DeviceTrustState::TrustedPrimary,
                restriction,
            )
        };
        let secondary_grant = |now| {
            grant_axes(
                op(3),
                account(),
                secondary(),
                SensitiveAction::DisableBackup,
                ReauthenticationMethod::VaultPassword,
                now,
                now + 100,
                now,
            )
        };
        let state_of = |backup: &AccountVaultBackup| {
            (backup.state(), backup.generation(), backup.last_event_at())
        };

        let mut backup = enabled();
        let before = state_of(&backup);
        assert_eq!(
            backup.disable(
                op(3),
                &snapshot_of(pending(RestrictionInitiator::Known(Some(secondary())))),
                secondary_grant(1020),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            ),
            Err(VaultBackupError::AccountRestricted)
        );
        assert_eq!(state_of(&backup), before);
        assert_eq!(
            backup.disable(
                op(3),
                &snapshot_of(pending(RestrictionInitiator::Known(Some(primary())))),
                secondary_grant(1030),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1030),
            ),
            Err(VaultBackupError::GrantMismatch)
        );
        assert_eq!(state_of(&backup), before);
        assert!(matches!(
            backup.disable(
                op(3),
                &primary_snapshot(),
                disable_grant(op(3), 1040),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1040),
            ),
            Ok(VaultBackupOutcome::Applied { .. })
        ));

        // Bản Writing nguyên vẹn khi phía khởi tạo bị chặn; cùng
        // định danh tắt được từ phía khác và mới hủy Writing.
        let mut backup = enabled();
        backup
            .start(
                op(3),
                &primary_snapshot(),
                snap(9),
                BackupNetworkObservation::Wifi,
                policy(),
                at(1020),
            )
            .unwrap();
        assert!(backup.has_writing());
        let before = state_of(&backup);
        assert_eq!(
            backup.disable(
                op(4),
                &snapshot_of(pending(RestrictionInitiator::Known(Some(primary())))),
                disable_grant(op(4), 1030),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1030),
            ),
            Err(VaultBackupError::AccountRestricted)
        );
        assert_eq!(state_of(&backup), before);
        assert!(backup.has_writing());
        assert!(matches!(
            backup.disable(
                op(4),
                &snapshot_of(pending(RestrictionInitiator::Known(Some(secondary())))),
                disable_grant(op(4), 1040),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1040),
            ),
            Ok(VaultBackupOutcome::Applied { .. })
        ));
        assert!(!backup.has_writing());

        // Thử lại exact: khóa thuần/restriction Unknown chặn
        // AlreadyApplied; thử lại sạch sau đó vẫn AlreadyApplied.
        let mut backup = enabled();
        backup
            .disable(
                op(3),
                &primary_snapshot(),
                disable_grant(op(3), 1020),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            )
            .unwrap();
        let before = state_of(&backup);
        for (restriction, expected) in [
            (
                AccountRestriction::Locked {
                    pending_email_change_initiator: None,
                },
                Err(VaultBackupError::AccountRestricted),
            ),
            (
                AccountRestriction::Unknown,
                Err(VaultBackupError::RestrictionUnknown),
            ),
            (
                AccountRestriction::None,
                Ok(VaultBackupOutcome::AlreadyApplied),
            ),
        ] {
            assert_eq!(
                backup.disable(
                    op(3),
                    &snapshot_of(restriction),
                    disable_grant(op(3), 1030),
                    presenter_session_binding(),
                    policy(),
                    sensitive_policy(),
                    at(1030),
                ),
                expected,
                "{restriction:?}"
            );
            assert_eq!(state_of(&backup), before);
        }
    }
}
