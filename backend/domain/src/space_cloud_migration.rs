//! Chuyển cloud của space sang cloud cá nhân dự phòng (FR-12, biên
//! liên quan AC-14/AC-18): aggregate [`SpaceCloudStorage`] sở hữu đúng
//! một câu hỏi — con trỏ đích cloud hiện tại của space trỏ tới cặp kết
//! nối nào, và lần chuyển hoàn chỉnh sang một cloud cá nhân dự phòng
//! khác của **cùng chủ** đang ở pha nào. Phạm vi thu hẹp có chủ đích:
//! chuyển hoàn chỉnh (chép toàn bộ, kiểm chứng, đổi con trỏ, dọn bản
//! nguồn), nguồn còn đọc được trong suốt quá trình, cloud cá nhân →
//! cloud cá nhân. Module này **không** tuyên bố AC-14/AC-18 hay bất kỳ
//! AC nào đạt; OAuth/token broker, chép đối tượng thật, DB/HTTP/push/
//! email, quota/giá và mật mã đều ngoài phạm vi (không mật mã sản phẩm
//! trước G2).
//!
//! Domain **cấm** nhận token, email/tên tài khoản provider, đường dẫn/
//! URL provider, khóa, mật khẩu, tên tệp, manifest, hash, IP hay PII
//! vào aggregate, bản ghi, khẳng định, hiệu ứng, lỗi hay log: kết nối
//! chỉ xuất hiện dưới dạng cặp định danh mờ phía server
//! ([`SpaceCloudDestination`]: [`CloudConnectionId`] +
//! [`StorageConnectionId`]) và loại provider đóng
//! ([`crate::cloud_connection::CloudProvider`], chỉ
//! `GoogleDrive`/`OneDrive`; iCloud/cloud ứng dụng không có biến thể
//! ở đây). Cờ tự khai của máy khách ("đã chép xong", "đã kiểm chứng",
//! "đã dọn") không tồn tại trong API: mọi kết luận chép/kiểm chứng/dọn
//! chỉ qua khẳng định broker trường riêng tư gắn exact lần chuyển.
//!
//! # Con trỏ đích và pha đóng
//!
//! Con trỏ đích là cặp bất biến ([`CloudConnectionId`],
//! [`StorageConnectionId`]) lấy từ aggregate
//! [`crate::cloud_connection::AccountCloudConnection`] hiện hành,
//! không ghép lại với đối tác khác và không boolean tự khai: sẵn sàng
//! phục vụ luôn suy qua
//! [`crate::cloud_connection::AccountCloudConnection::destination_serving_state`]
//! của chính aggregate kết nối đó trong cùng giao dịch. Con trỏ chỉ
//! đổi tại đúng hai điểm: commit của lần chuyển đã kiểm chứng, hoặc
//! [`SpaceCloudStorage::observe_ownership_transfer_commit`] khi đang
//! `Idle` (vòng đời FR-15 sở hữu chuyển chủ; aggregate này chỉ quan
//! sát commit để đổi chủ + con trỏ, không audit/thông báo trùng vòng
//! đời). Pha đóng, tối đa một lần chuyển chưa terminal cho một space:
//!
//! - `Idle { destination }` — không lần chuyển nào đang chạy, ghi
//!   không đóng băng. Genesis nguyên tử cùng tạo space: đích ban đầu
//!   thuộc chủ, phục vụ `Usable`/`UsableDegraded`.
//! - `Copying { migration, from, to, totals, copied }` — đang chép;
//!   tiến trình hai trục đối tượng/byte tăng đơn điệu, không vượt
//!   tổng, bằng cũ là `NoChange` **không ghi**, đạt tổng không tự
//!   hoàn tất.
//! - `Verified` — broker kết luận `Verified` và chép đủ cả hai trục;
//!   chỉ từ đây mới commit được.
//! - `FailedCleanupPending` / `AbortedCleanupPending` — kiểm chứng
//!   `Missing`/`Mismatch`, mất ủy quyền nguồn/đích, hết TTL miễn trừ
//!   quota khi chưa commit, hoặc hủy trước commit: con trỏ giữ
//!   nguyên ở nguồn, nghĩa vụ dọn bản đích dở (`cleanup = to`) còn
//!   treo và đến hạn ngay, ghi vẫn đóng băng.
//! - `SourceCleanupPending` — đã commit, con trỏ đã sang đích, nghĩa
//!   vụ dọn bản nguồn (`cleanup = from`) phát đúng một lần; sau commit
//!   không hủy được nữa.
//!
//! Chỉ khẳng định dọn `Confirmed` mới terminal hóa: thất bại/hủy về
//! `Idle { from }`, hoàn tất về `Idle { to }`, và chỉ lúc đó ghi mới
//! mở băng. `AuthorizationLost` khi dọn giữ nguyên pha chờ dọn (ghi
//! nhận lần dọn không thực hiện được, nghĩa vụ không mất);
//! `Unknown` ở mọi kết luận broker bị từ chối không đổi trạng thái.
//! Thất bại/hủy không tự retry: lần chuyển mới cần định danh chuyển
//! mới (không tái dùng kể cả định danh của lần vừa terminal; dấu vết
//! thao tác cuối + định danh chuyển cuối giữ ở `Idle`). Không
//! `observe_time` tự phát: hết TTL miễn trừ quota chỉ có hiệu lực
//! khi tầng gọi quan sát qua
//! [`SpaceCloudStorage::observe_copy_exemption_expiry`] bằng khẳng
//! định mint từ đúng mục quota `Held`; hết TTL không tự xóa bản sao
//! phía provider.
//!
//! # Thẩm quyền bắt đầu: thủ công và tự động, fail-closed mọi trục
//!
//! Ảnh chụp thẩm quyền ([`SpaceCloudMigrationSnapshot`]) suy từ
//! CSDL/server trong cùng giao dịch với hiệu ứng, không trường nào từ
//! request hay đồng hồ máy khách: space, chủ, actor, thiết bị,
//! `trust_state` chỉ qua
//! [`crate::device_registry::AccountDeviceRegistry::trust_state`]
//! (nguồn duy nhất; phiên chỉ-OTP/passkey là `Untrusted` và không bao
//! giờ ánh xạ thành máy chính), epoch, `policy_version`, pha + trạng
//! thái hiệu lực vòng đời, trạng thái tài khoản, hạn chế. `Unknown`
//! ở bất kỳ trục nào là từ chối.
//!
//! - **Thủ công**: actor là chủ, máy chính tin cậy
//!   (`TrustedPrimary`), phiên gắn thiết bị tin cậy, tài khoản
//!   `Active`, hạn chế `None` (chờ đổi email mất email cũ chặn bắt
//!   đầu; tiến trình/kiểm chứng/dọn/hủy của lần chuyển đã bắt đầu
//!   vẫn chạy, commit đóng fail-closed chờ Smith), vòng đời `Open`
//!   với trạng thái hiệu lực `Active` hoặc `Locked(Cloud)` mà nguồn
//!   còn phục vụ; khóa bảo mật, hết hạn chờ gia hạn, vượt hạn mức,
//!   chuyển chủ, xóa space đều chặn. Kèm khẳng định xác thực lại cục
//!   bộ ([`VerifiedMigrationReauthenticationAssertion`]: mật khẩu
//!   két/sinh trắc tập hiện tại trên đúng máy chính, gắn exact
//!   chủ/thiết bị/space/nguồn/đích/epoch/`policy_version`/thao tác
//!   trong cửa sổ trần chính sách truyền tường minh) — đây **không** phải grant §4.4, không
//!   tiêu hao [`crate::ids::SensitiveOperationId`], không thêm biến
//!   thể `SensitiveAction` nào; OTP/passkey/thiết bị phụ/khóa khôi
//!   phục bị từ chối, và toàn bộ đường xác thực lại này đóng
//!   fail-closed chờ Smith chốt (xem điểm chờ).
//! - **Tự động**: khẳng định đồng ý dự phòng
//!   ([`VerifiedFallbackConsentAssertion`], trường riêng tư, chỉ
//!   `from_server_verification`) gắn exact chủ/space/nguồn/đích/
//!   epoch/`policy_version`/thao tác/chế độ tự động trong cùng cửa
//!   sổ trần, **và** nguồn đang `UsableDegraded`: không tự chuyển khi nguồn khỏe, không khi
//!   nguồn đã mất ủy quyền (`LockedCloud`). Đường tự động vẫn đòi
//!   tài khoản `Active`, hạn chế `None` và vòng đời đủ điều kiện như
//!   thủ công (đóng fail-closed chờ Smith: tài khoản không hoạt động/
//!   đang chờ đổi email thì không tự chuyển). Lưu/thu hồi đồng ý và
//!   ngưỡng suy giảm kích hoạt thuộc điểm chờ Smith; domain chỉ kiểm
//!   gắn kết exact + cửa sổ + trạng thái phục vụ.
//!
//! Đích phải là cặp khác đích hiện tại (khác cả hai định danh), thuộc
//! chủ space, phục vụ `Usable` (`UsableDegraded` ở đích chặn bắt đầu
//! lẫn commit); nguồn phục vụ `Usable`/`UsableDegraded`; đích cùng
//! tài khoản provider với nguồn (cùng provider + cùng
//! [`crate::ids::ProviderAccountRefId`]) bị từ chối fail-closed chờ
//! Smith. Kiểm kê nguồn tại bắt đầu qua
//! [`VerifiedSourceInventoryAssertion`] gắn exact
//! space/chủ/nguồn/epoch/`policy_version`/thao tác kèm
//! `total_objects`/`total_bytes` (space rỗng 0/0 hợp lệ); dung lượng
//! trống đích qua [`VerifiedDestinationFreeSpaceAssertion`]
//! (`free_bytes >= total_bytes`, `Unknown`/thiếu bị từ chối — đích
//! chưa chứng minh thì không miễn tính trùng); quota qua ảnh chụp
//! byte tầng gọi ([`MigrationQuotaSnapshot`]) chứng minh
//! `used + reserved <= limit` bằng arithmetic checked — bản sao di
//! chuyển là [`crate::quota::UsageCategory::MigrationCopy`] với
//! [`crate::quota::QuotaTreatment::DoesNotCount`] có điều kiện
//! CTO-QUOTA-01 (cùng chủ/space, một lần chạy, đóng băng ghi, đích
//! `Known`, TTL miễn trừ 7 ngày; `reserved` trong ảnh chụp gồm bản
//! sao hết TTL còn `Held` đã tính lại, không cộng `total_bytes` lần
//! này; đã vượt quota sẵn thì chặn fail-closed).
//!
//! Đích tiêu thụ hạch toán quota bản sao di chuyển là sổ quota lưu
//! trữ [`crate::quota_ledger::AccountQuotaLedger`] của chủ space: bắt
//! đầu chuyển `Applied` mint
//! [`crate::quota_ledger::VerifiedQuotaMigrationHoldAssertion`] ghi
//! mục `Held` đủ `total_bytes` (kể cả 0) không tính trùng trong TTL
//! miễn trừ, terminal sau dọn `Confirmed` cả hai hướng mint khẳng
//! định giải phóng `MigrationTerminal` đúng một lần (kể cả sau hết
//! TTL); commit chưa terminal không giải phóng. Ảnh chụp quota tại
//! bắt đầu suy từ tổng đã tính tại `now` của chính sổ đó trong cùng
//! giao dịch/CAS; sổ thực thi một lần chạy/space + tần suất 3 lần
//! bắt đầu/30 ngày. Hết TTL miễn trừ không tự xóa bản sao phía
//! provider và không giải phóng quota: sổ quota chiếu mục `Held`
//! tới hạn (truy vấn thuần, gồm byte 0, sắp xếp xác định), scheduler
//! tầng gọi (G1) mint
//! [`VerifiedCopyExemptionExpiryAssertion`] từ đúng mục đó trong
//! cùng giao dịch quan sát hết hạn ở aggregate này — pha quyết định
//! phía dọn (`Copying`/`Verified` thất bại dọn bản đích; đã chờ dọn
//! bản đích `NoChange` không hiệu ứng lần hai; đã commit chỉ dọn bản
//! nguồn, không xóa bản đích đang sống; `Idle` + mục `Held` từ chối
//! fail-closed), race với commit theo tuyến tính hóa, quota chỉ nhả
//! khi dọn `Confirmed` terminal đúng byte một lần. Nghĩa vụ dọn qua
//! [`SpaceCloudStorage::cleanup_obligation`] đến hạn ngay khi vào
//! pha chờ dọn, không chờ TTL; mốc 30 ngày của sổ quota là leo thang
//! kiểm toán/sàn purge lịch sử, không tự `Deleted`/giải phóng.
//!
//! # Hàng rào epoch/policy/chủ, mất ủy quyền, đóng băng ghi
//!
//! Lần chuyển neo hàng rào (chủ, epoch, `policy_version`) tại bắt
//! đầu. Tiến trình/kiểm chứng/commit đòi ảnh chụp + khẳng định khớp
//! exact hàng rào đó; epoch/`policy_version`/chủ đổi giữa chừng làm
//! khẳng định lệch hàng rào bị từ chối — đường thoát duy nhất là hủy
//! (chủ hoặc hệ thống; hủy và dọn chấp nhận ảnh chụp đã đổi hàng rào)
//! rồi dọn xong bắt đầu lại với định danh chuyển mới. Nguồn hoặc đích
//! mất ủy quyền giữa `Copying`/`Verified` (quan sát hệ thống nội bộ
//! qua chính aggregate kết nối, cấm endpoint người dùng) đưa lần
//! chuyển vào `FailedCleanupPending` dọn bản đích dở, không đổi con
//! trỏ, không xóa nguồn; quan sát lại khi đã chờ dọn là `NoChange`
//! không ghi, nghĩa vụ dọn giữ nguyên.
//!
//! [`SpaceCloudStorage::write_freeze`] và
//! [`SpaceCloudStorage::referenced_connections`] là truy vấn cho tầng
//! gọi: khi lần chuyển chưa terminal (mọi pha khác `Idle`, kể cả chờ
//! dọn), tầng gọi phải đóng băng ghi của space — đặt chỗ/commit
//! upload, xóa/khôi phục tệp, đổi cấu hình, thay đổi thành viên,
//! chuyển chủ, xóa space, đóng tài khoản — trừ chính lần chuyển này
//! và xem nội dung từ nguồn; chỉ terminal hóa (dọn `Confirmed`) mới
//! mở băng. `referenced_connections` liệt kê cặp đích hiện tại ở
//! `Idle`, cả nguồn + đích khi đang chuyển, để đóng tài khoản/ngắt
//! kết nối không hủy vật liệu broker còn được tham chiếu. Phạm vi
//! đóng băng exact là điểm chờ Smith; danh sách trên đóng fail-closed.
//!
//! # Hiệu ứng đóng, thứ tự cố định, đúng một lần
//!
//! Mọi lần ghi `Applied` phát hiệu ứng theo thứ tự cố định: audit đầu
//! đúng một lần ([`SpaceCloudMigrationEffect::RecordAudit`], đích
//! tiêu thụ là aggregate sổ nhật ký
//! [`crate::space_audit_log::SpaceAuditLog`] §11: append trong cùng
//! giao dịch với lần ghi `Applied` phát hiệu ứng đó; quan sát commit
//! chuyển chủ không audit ở đây nên không append) →
//! đóng/mở băng ghi (chỉ bắt đầu/terminal) →
//! `StartCopy`/`RepointSpaceDestination`/`CleanupDestinationCopy`/
//! `CleanupSourceCopy` → thông báo thành viên (chỉ mang loại sự kiện;
//! outbox tầng gọi chốt người nhận tại thời điểm sự kiện trong cùng
//! giao dịch, không suy lại lúc gửi). Ngoại lệ duy nhất:
//! `observe_ownership_transfer_commit` phát **không** hiệu ứng nào
//! (audit/thông báo thuộc vòng đời chuyển chủ, không trùng). Phi-hiệu-
//! ứng tường minh: không xoay epoch, không hủy lease/lời mời/thiết
//! bị/passkey/gói, không đụng sao lưu két, không ngắt kết nối cloud,
//! không giải phóng quota, không xóa nguồn trước commit.
//!
//! # Idempotency, bản ghi, thứ tự kiểm
//!
//! Mỗi mutation mang [`SpaceCloudMigrationOperationId`]; fingerprint
//! đóng mọi trục trình bày (kể cả trục bằng chứng: tổng kiểm kê, dung
//! lượng trống, byte quota, trạng thái phục vụ/provider hai phía).
//! Thử lại exact thao tác cuối nhận `AlreadyApplied` không hiệu ứng/
//! không tăng `generation`, chỉ sau ảnh chụp hiện tại + khẳng định/
//! bằng chứng tươi khớp exact; cùng định danh khác trục là xung đột;
//! bị từ chối không tiêu hao định danh nhưng khẳng định/bằng chứng đã
//! trình bị cháy theo giá trị (không trình lại cho đích/thao tác
//! khác); tầng gọi khử trùng lặp định danh thao tác vĩnh viễn theo
//! `(space_id, operation UUID)` và định danh chuyển theo space
//! (A-B-A ở tầng gọi, domain chỉ nhận diện thao tác cuối). `NoChange`
//! (tiến trình bằng cũ, quan sát mất ủy quyền/hết TTL khi đã chờ
//! dọn) không ghi fingerprint/không tiêu hao/không hiệu ứng lần hai.
//!
//! Thứ tự kiểm cố định mọi mutation: chính sách dương → đồng hồ đơn
//! điệu (`now` không trước mốc sự kiện cuối, kể cả thử lại) → ảnh
//! chụp khớp aggregate → thẩm quyền đường → nhận diện thử lại/xung
//! đột → gắn kết exact khẳng định **trước** cửa sổ → độ dài cửa sổ
//! checked không vượt trần chính sách → `observed_at <= now <
//! valid_until` và không quan sát trước mốc sự kiện cuối → pha →
//! kiểm ngữ nghĩa (phục vụ/dung lượng/quota/tiến trình/kết luận).
//! `generation`/cửa sổ/byte đều checked, tràn fail-closed; thử lại
//! exact ở `generation` cực đại vẫn `AlreadyApplied` vì không ghi.
//!
//! [`SpaceCloudStorage::to_record`]/`SpaceCloudStorage::rehydrate`:
//! hàng rào kỳ vọng độc lập (space, chủ, con trỏ hiện tại,
//! `generation`) suy từ hàng space/CSDL, không chép từ bản ghi; chính sách chỉ kiểm
//! hợp lệ nội tại (dương), không phán lịch sử. Dựng lại fail-closed
//! mọi mâu thuẫn pha × con trỏ × nguồn/đích, chép vượt tổng,
//! `Verified`/`SourceCleanupPending` mà chép chưa đủ, terminal còn
//! nghĩa vụ, fingerprint `resulting_generation` khác exact
//! `generation`, sàn `generation` theo số ghi tối thiểu của pha/thao
//! tác cuối, mốc sự kiện lùi. Aggregate/bản ghi/khẳng định/hiệu ứng/
//! fingerprint/kết cục/ảnh chụp không
//! `Clone`/`Copy`/`Default`/`Serialize`, không cache qua request;
//! `Debug` che toàn bộ (aggregate chỉ tên kiểu + `generation`), lỗi
//! ra ngoài chỉ `public_code` generic duy nhất
//! `space.cloud_migration_not_available`. Tầng gọi ghi bản ghi CAS
//! `generation` + audit + outbox hiệu ứng + con trỏ đích của hàng
//! space trong **cùng một giao dịch**, rate-limit endpoint bắt đầu/
//! hủy và nộp khẳng định broker.
//!
//! Đích tiêu thụ khử trùng lặp: sổ
//! [`crate::space_operation_ledger::SpaceOperationLedger`] của
//! space, khóa `(space_id, operation UUID)` — genesis đích cloud
//! là mục sequence 2 trong bundle tạo space, 9 kind fingerprint
//! còn lại ghi sổ sau kết cục `Applied` trong cùng giao dịch;
//! `NoChange` không ghi phía nguồn không ghi sổ. Module này không
//! đổi hành vi/API vì đích đó.
//!
//! # Điểm chờ Smith, đóng fail-closed
//!
//! Scheduler/DB/provider thật thực thi xóa bản sao phía provider
//! khi hết TTL miễn trừ 7 ngày (G1; domain đã có chiếu tới hạn +
//! quan sát hết hạn + nghĩa vụ dọn theo pha, hết TTL không tự xóa,
//! quota chỉ nhả khi dọn `Confirmed` terminal; lịch sử đếm tần suất
//! có sàn purge 30 ngày ở sổ quota, mốc 30 ngày là leo thang không
//! tự `Deleted`/giải phóng); khôi phục một phần khi chép dở (hiện chỉ
//! dọn bản đích dở rồi bắt đầu lại từ đầu); đồng ý dự phòng lưu/thu
//! hồi thế nào + ngưỡng suy giảm nào kích hoạt tự động; xác thực lại
//! cục bộ + yêu cầu máy chính khi bắt đầu thủ công (hiện đóng như
//! trên, không trình bày như §4.4); phạm vi đóng băng ghi exact +
//! epoch đổi giữa chừng làm hỏng lần chuyển (hiện hủy + dọn + bắt đầu
//! lại); upload/xóa tệp chưa đóng trước bắt đầu + thứ tự đóng tài
//! khoản với lần chuyển đang chạy (hiện tầng gọi đóng băng/đóng
//! trước, aggregate này không tự hủy lần chuyển); tự động khi tài
//! khoản không `Active`/có hạn chế, commit khi chờ đổi email, quan
//! sát commit chuyển chủ khi chủ mới không `Active`/có hạn chế/vòng
//! đời chưa `Open` đủ điều kiện (hiện đều chặn fail-closed); dọn
//! `AuthorizationLost` ghi `Applied` audit mỗi lần thử (hiện giữ pha
//! cùng nghĩa vụ, tăng `generation`, không thông báo); dọn không
//! xong treo vô hạn (ghi đóng băng tới khi dọn `Confirmed`, leo
//! thang vận hành thuộc G1); đích suy giảm, đích cùng tài khoản provider,
//! dung lượng trống `Unknown`, chi phí provider khi chép/dọn; tập
//! người nhận/nội dung thông báo. Trần cửa sổ khẳng định đã chốt
//! CTO 300 giây (xem [`SpaceCloudMigrationPolicy`]).
//!
//! ```compile_fail
//! use duovault_domain::space_cloud_migration::SpaceCloudStorage;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<SpaceCloudStorage>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_cloud_migration::SpaceCloudStorageRecord;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<SpaceCloudStorageRecord>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_cloud_migration::VerifiedMigrationProgressAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VerifiedMigrationProgressAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_cloud_migration::VerifiedCopyExemptionExpiryAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VerifiedCopyExemptionExpiryAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_cloud_migration::VerifiedCopyExemptionExpiryAssertion;
//! fn needs_copy<T: Copy>() {}
//! needs_copy::<VerifiedCopyExemptionExpiryAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_cloud_migration::VerifiedCopyExemptionExpiryAssertion;
//! let _assertion = VerifiedCopyExemptionExpiryAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_cloud_migration::VerifiedCopyExemptionExpiryAssertion;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<VerifiedCopyExemptionExpiryAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_cloud_migration::MigrationCleanupObligation;
//! let _obligation = MigrationCleanupObligation::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_cloud_migration::MigrationCleanupObligation;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<MigrationCleanupObligation>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_cloud_migration::SpaceCloudMigrationEffect;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<SpaceCloudMigrationEffect>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_cloud_migration::SpaceCloudMigrationOutcome;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<SpaceCloudMigrationOutcome>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_cloud_migration::SpaceCloudMigrationOperationFingerprint;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<SpaceCloudMigrationOperationFingerprint>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_cloud_migration::SpaceCloudStorage;
//! fn needs_copy<T: Copy>() {}
//! needs_copy::<SpaceCloudStorage>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_cloud_migration::SpaceCloudMigrationSnapshot;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<SpaceCloudMigrationSnapshot>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_cloud_migration::SpaceCloudStorage;
//! let _storage = SpaceCloudStorage::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_cloud_migration::SpaceCloudStorageRecord;
//! let _record = SpaceCloudStorageRecord::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_cloud_migration::VerifiedSourceInventoryAssertion;
//! let _assertion = VerifiedSourceInventoryAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_cloud_migration::SpaceCloudMigrationEffect;
//! let _effect = SpaceCloudMigrationEffect::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_cloud_migration::SpaceCloudMigrationOutcome;
//! let _outcome = SpaceCloudMigrationOutcome::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_cloud_migration::SpaceCloudMigrationOperationFingerprint;
//! let _fingerprint = SpaceCloudMigrationOperationFingerprint::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_cloud_migration::SpaceCloudMigrationSnapshot;
//! let _snapshot = SpaceCloudMigrationSnapshot::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_cloud_migration::SpaceCloudMigrationPolicy;
//! let _policy = SpaceCloudMigrationPolicy::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_cloud_migration::SpaceCloudStorage;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<SpaceCloudStorage>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_cloud_migration::SpaceCloudStorageRecord;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<SpaceCloudStorageRecord>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_cloud_migration::VerifiedMigrationCleanupAssertion;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<VerifiedMigrationCleanupAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_cloud_migration::SpaceCloudMigrationEffect;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<SpaceCloudMigrationEffect>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_cloud_migration::SpaceCloudMigrationOutcome;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<SpaceCloudMigrationOutcome>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_cloud_migration::SpaceCloudMigrationOperationFingerprint;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<SpaceCloudMigrationOperationFingerprint>();
//! ```
//!
//! # Tripwire visibility `rehydrate`/`from_storage` đã thu hẹp
//!
//! `SpaceCloudStorageRecord::from_storage` (arity 19),
//! `SpaceCloudStorage::rehydrate` (arity 3)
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
//! use duovault_domain::space_cloud_migration::SpaceCloudStorageRecord;
//! let _ = SpaceCloudStorageRecord::from_storage(
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(),
//! );
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_cloud_migration::SpaceCloudStorage;
//! let _ = SpaceCloudStorage::rehydrate(todo!(), todo!(), todo!());
//! ```
//!
//! # Tripwire visibility mint đã thu hẹp (đợt narrow 48 hàm, Tier
//! A/B/C)
//!
//! `SpaceCloudStorage::create`,
//! `VerifiedMigrationReauthenticationAssertion::from_server_verification_with_session`,
//! `VerifiedFallbackConsentAssertion::from_server_verification`,
//! `VerifiedSourceInventoryAssertion::from_server_verification`,
//! `VerifiedDestinationFreeSpaceAssertion::from_server_verification`,
//! `VerifiedMigrationProgressAssertion::from_server_verification`,
//! `VerifiedMigrationVerificationAssertion::from_server_verification`,
//! `VerifiedMigrationCleanupAssertion::from_server_verification`,
//! `VerifiedCopyExemptionExpiryAssertion::from_server_verification`,
//! `VerifiedOwnershipTransferCommitAssertion::from_server_verification`,
//! `SpaceCloudDestination::from_ids` đã thu xuống `pub(crate)`: caller
//! hợp lệ ngoài crate hiện không có; chỉ nội bộ domain (gồm domain
//! test) gọi. Không blanket-seal, không feature/re-export mở lại. Mỗi
//! block `compile_fail` dưới đây là một path-expression đúng tên hàm đó
//! từ crate ngoài (doctest là external crate nên bắt visibility): nếu
//! mutation mở lại `pub`, path resolve được và block biên dịch thành
//! công, doctest `compile_fail` sẽ đỏ. Disclaimer blindness trung thực:
//! doctest không phân biệt hàm vắng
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
//! Residual: `SpaceCloudDestination::of_connection` vẫn `pub`; chỉ
//! `from_ids` trần (cặp id tự khai) đã thu.
//!
//! ```compile_fail
//! let _ = duovault_domain::space_cloud_migration::SpaceCloudStorage::create;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::space_cloud_migration::VerifiedMigrationReauthenticationAssertion::from_server_verification_with_session;
//! ```
//! ```compile_fail
//! let _ = duovault_domain::space_cloud_migration::VerifiedMigrationReauthenticationAssertion::from_server_verification;
//! ```
//! ```compile_fail
//! use duovault_domain::space_cloud_migration::SpaceCloudMigrationBeginAuthority;
//! let _ = SpaceCloudMigrationBeginAuthority::Manual {
//!     assertion: todo!(), expected_session_binding: None,
//! };
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::space_cloud_migration::VerifiedFallbackConsentAssertion::from_server_verification;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::space_cloud_migration::VerifiedSourceInventoryAssertion::from_server_verification;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::space_cloud_migration::VerifiedDestinationFreeSpaceAssertion::from_server_verification;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::space_cloud_migration::VerifiedMigrationProgressAssertion::from_server_verification;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::space_cloud_migration::VerifiedMigrationVerificationAssertion::from_server_verification;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::space_cloud_migration::VerifiedMigrationCleanupAssertion::from_server_verification;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::space_cloud_migration::VerifiedCopyExemptionExpiryAssertion::from_server_verification;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::space_cloud_migration::VerifiedOwnershipTransferCommitAssertion::from_server_verification;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::space_cloud_migration::SpaceCloudDestination::from_ids;
//! ```

use std::fmt;

use thiserror::Error;

use crate::cloud_connection::{AccountCloudConnection, CloudProvider, CloudServingState};
use crate::ids::{
    AccountId, CloudConnectionId, DeviceId, OAuthScopeBindingId, ProviderAccountRefId,
    SpaceCloudMigrationId, SpaceCloudMigrationOperationId, SpaceId, StorageConnectionId,
};
use crate::invite::UnixSeconds;
use crate::lease::{AccountState, PolicyVersion};
use crate::lifecycle::{
    LifecycleOperationKind, LifecyclePhase, OperationParameters, RecordedOutcome, SpaceLifecycle,
};
use crate::sensitive_action::{
    AccountRestriction, DeviceTrustState, GrantSessionBinding, ReauthenticationMethod,
    SessionAuthentication,
};
use crate::space::Epoch;
use crate::status::{LockReason, SpaceStatus};

const PUBLIC_CODE: &str = "space.cloud_migration_not_available";

macro_rules! redacted_debug {
    ($($name:ident),+ $(,)?) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    )+};
}

/// Chính sách cửa sổ khẳng định do tầng gọi truyền tường minh: trần độ
/// dài cửa sổ (giây) áp mọi khẳng định xác thực lại/đồng ý/kiểm kê/
/// dung lượng trống/tiến trình/kiểm chứng/dọn/chuyển chủ — trường
/// dùng chung lấy trần nhỏ hơn, đã chốt
/// [`crate::cto_policy::AUTH_ASSERTION_WINDOW_SECS`] 300 giây
/// (CTO-AUTH-01, CTO bổ sung; constructor
/// `SpaceCloudMigrationPolicy::cto()`), không `Default`. Mọi
/// mutation và rehydrate kiểm `1..=300` đầu tiên (`validate`, trước
/// hàng rào rehydrate), phủ struct-literal/gán lại trường `pub`/
/// thử lại exact.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SpaceCloudMigrationPolicy {
    pub max_assertion_window_secs: i64,
}

impl SpaceCloudMigrationPolicy {
    fn validate(self) -> Result<(), SpaceCloudMigrationError> {
        if self.max_assertion_window_secs <= 0
            || self.max_assertion_window_secs > crate::cto_policy::AUTH_ASSERTION_WINDOW_SECS
        {
            return Err(SpaceCloudMigrationError::InvalidPolicy);
        }
        Ok(())
    }
}

/// Cặp đích cloud bất biến của space: định danh kết nối cloud (đích
/// của aggregate kết nối) + định danh kết nối lưu trữ (đích upload).
/// Cặp chỉ sinh từ một [`AccountCloudConnection`] hiện hành
/// ([`SpaceCloudDestination::of_connection`]) hoặc đọc từ bản ghi lưu
/// trữ; hai định danh không bao giờ ghép lại với đối tác khác. Không
/// mang token/đường dẫn/tên tài khoản provider.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SpaceCloudDestination {
    cloud_connection_id: CloudConnectionId,
    storage_connection_id: StorageConnectionId,
}

impl SpaceCloudDestination {
    /// Cặp đích của đúng aggregate kết nối này.
    #[must_use]
    pub const fn of_connection(connection: &AccountCloudConnection) -> Self {
        Self {
            cloud_connection_id: connection.cloud_connection_id(),
            storage_connection_id: connection.storage_connection_id(),
        }
    }

    /// Dựng cặp từ hai định danh đã lưu (bản ghi CSDL/hàng rào kỳ
    /// vọng). Tính nhất quán của cặp kiểm ở aggregate kết nối khi
    /// dùng, không ở đây.
    #[must_use]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_ids(
        cloud_connection_id: CloudConnectionId,
        storage_connection_id: StorageConnectionId,
    ) -> Self {
        Self {
            cloud_connection_id,
            storage_connection_id,
        }
    }

    #[must_use]
    pub const fn cloud_connection_id(self) -> CloudConnectionId {
        self.cloud_connection_id
    }

    #[must_use]
    pub const fn storage_connection_id(self) -> StorageConnectionId {
        self.storage_connection_id
    }
}

/// Pha đóng của aggregate lưu trữ cloud của space. Dữ liệu lần chuyển
/// (định danh/nguồn/đích/tổng/đã chép/hàng rào) truy vấn qua getter
/// của [`SpaceCloudStorage`], không nằm trong biến thể pha.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpaceCloudMigrationPhase {
    /// Không lần chuyển nào đang chạy; con trỏ đích là đích hiện tại.
    Idle,
    /// Đang chép nguồn → đích; ghi đóng băng, xem từ nguồn.
    Copying,
    /// Broker đã kiểm chứng đủ; chờ commit đổi con trỏ.
    Verified,
    /// Thất bại trước commit; chờ dọn bản đích dở, con trỏ ở nguồn.
    FailedCleanupPending,
    /// Đã hủy trước commit; chờ dọn bản đích dở, con trỏ ở nguồn.
    AbortedCleanupPending,
    /// Đã commit; con trỏ ở đích, chờ dọn bản nguồn.
    SourceCleanupPending,
}

impl SpaceCloudMigrationPhase {
    /// Lần chuyển chưa terminal (ghi đóng băng) ở mọi pha khác
    /// `Idle`, kể cả chờ dọn.
    #[must_use]
    pub const fn is_active(self) -> bool {
        !matches!(self, Self::Idle)
    }

    /// Pha chờ dọn còn nghĩa vụ dọn treo.
    #[must_use]
    pub const fn cleanup_pending(self) -> bool {
        matches!(
            self,
            Self::FailedCleanupPending | Self::AbortedCleanupPending | Self::SourceCleanupPending
        )
    }
}

/// Chế độ bắt đầu lần chuyển, đóng. Thủ công do chủ khởi xướng kèm
/// xác thực lại cục bộ; tự động do hệ thống theo đồng ý dự phòng +
/// nguồn suy giảm.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpaceCloudMigrationMode {
    Manual,
    Automatic,
}

/// Pha vòng đời space dạng phẳng cho ảnh chụp thẩm quyền, suy từ
/// [`crate::lifecycle::SpaceLifecycle::phase`] qua
/// [`SpaceCloudMigrationLifecyclePhase::from_lifecycle_phase`].
/// `Unknown` là đầu vào không khẳng định được, luôn bị từ chối
/// fail-closed ở bắt đầu/commit/quan sát chuyển chủ.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpaceCloudMigrationLifecyclePhase {
    Open,
    RecoveryHold,
    DeletePendingProvider,
    Deleted,
    TransferWaiting,
    TransferCopying,
    TransferPendingClosure,
    Unknown,
}

impl SpaceCloudMigrationLifecyclePhase {
    /// Suy pha phẳng từ pha vòng đời hiện hành; không nhận pha từ
    /// request.
    #[must_use]
    pub const fn from_lifecycle_phase(phase: LifecyclePhase) -> Self {
        match phase {
            LifecyclePhase::Open => Self::Open,
            LifecyclePhase::RecoveryHold { .. } => Self::RecoveryHold,
            LifecyclePhase::DeletePendingProvider { .. } => Self::DeletePendingProvider,
            LifecyclePhase::Deleted { .. } => Self::Deleted,
            LifecyclePhase::TransferWaiting { .. } => Self::TransferWaiting,
            LifecyclePhase::TransferCopying { .. } => Self::TransferCopying,
            LifecyclePhase::TransferPendingClosure { .. } => Self::TransferPendingClosure,
        }
    }
}

/// Kết luận kiểm chứng bản đích đóng do broker phân loại. Chỉ
/// `Verified` kèm chép đủ hai trục mới vào `Verified`;
/// `Missing`/`Mismatch` thất bại chờ dọn bản đích dở; `Unknown` bị
/// từ chối không đổi trạng thái.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum MigrationVerificationConclusion {
    Verified,
    Missing,
    Mismatch,
    Unknown,
}

/// Loại nghĩa vụ dọn đóng: bản đích dở sau thất bại/hủy, hoặc bản
/// nguồn sau commit. Khẳng định dọn gắn exact loại + kết nối đích
/// dọn; dọn sai loại/sai kết nối bị từ chối, nghĩa vụ không mất.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum MigrationCleanupKind {
    PartialDestinationCopy,
    SourceCopy,
}

/// Kết luận dọn đóng do broker phân loại. Chỉ `Confirmed`
/// terminal hóa; `AuthorizationLost` giữ pha chờ dọn (ghi nhận lần
/// dọn không thực hiện được); `Unknown` bị từ chối không đổi trạng
/// thái/không tiêu hao định danh.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum MigrationCleanupConclusion {
    Confirmed,
    AuthorizationLost,
    Unknown,
}

/// Nghĩa vụ dọn còn treo của lần chuyển đang chờ dọn, truy vấn qua
/// [`SpaceCloudStorage::cleanup_obligation`]: định danh lần chuyển,
/// loại dọn và cặp kết nối đích dọn mờ. Nghĩa vụ đến hạn **ngay** khi
/// vào pha chờ dọn, không chờ TTL miễn trừ quota; chỉ khẳng định dọn
/// `Confirmed` đúng loại/kết nối mới làm mất nghĩa vụ (và chỉ lúc
/// terminal đó quota mới được giải phóng ở sổ quota). Truy vấn tự
/// thân không cấp quyền xóa phía provider. Trường riêng tư, không
/// `Default`/`Serialize`, `Debug` đã che.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct MigrationCleanupObligation {
    migration_id: SpaceCloudMigrationId,
    kind: MigrationCleanupKind,
    destination: SpaceCloudDestination,
}

impl MigrationCleanupObligation {
    #[must_use]
    pub const fn migration_id(&self) -> SpaceCloudMigrationId {
        self.migration_id
    }

    #[must_use]
    pub const fn kind(&self) -> MigrationCleanupKind {
        self.kind
    }

    #[must_use]
    pub const fn destination(&self) -> SpaceCloudDestination {
        self.destination
    }
}

/// Dung lượng trống đích đóng do broker khẳng định. `Unknown` là
/// không khẳng định được dung lượng trống và luôn bị từ chối
/// fail-closed ở bắt đầu (điểm chờ Smith).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum DestinationFreeSpace {
    Known { free_bytes: u64 },
    Unknown,
}

/// Phía mất ủy quyền quan sát được khi bắt đầu/thử lại quan sát mất
/// ủy quyền, suy từ trạng thái phục vụ của chính hai aggregate kết
/// nối, không boolean tự khai.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum MigrationAuthorizationLostSide {
    Source,
    Destination,
    Both,
}

/// Chủ thể hủy lần chuyển trước commit, đóng. Hủy bởi chủ đòi máy
/// chính tin cậy; hủy hệ thống là đường nội bộ (cấm endpoint người
/// dùng) cho hàng rào đổi/mất ủy quyền/thiết bị chủ không còn dùng
/// được.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum MigrationAborter {
    Owner,
    System,
}

/// Nguyên nhân thất bại đóng ghi audit/thông báo.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum MigrationFailureCause {
    VerificationMissing,
    VerificationMismatch,
    AuthorizationLost {
        side: MigrationAuthorizationLostSide,
    },
    /// TTL miễn trừ quota của bản sao di chuyển hết hạn khi lần
    /// chuyển chưa commit (`Copying`/`Verified`): thất bại chờ dọn
    /// bản đích dở, con trỏ giữ ở nguồn. Hết TTL tự thân không xóa
    /// bản sao phía provider và không giải phóng quota.
    ExemptionExpired,
}

/// Ảnh chụp thẩm quyền tại thời điểm xét, do server suy độc lập từ
/// hàng space/vòng đời/tài khoản/sổ thiết bị/hạn chế trong cùng giao
/// dịch; không trường nào lấy từ request hay chép từ bản ghi chuyển.
/// Trường riêng tư, không `Default`/`Clone`: `device_trust` chỉ suy
/// qua
/// [`crate::device_registry::AccountDeviceRegistry::trust_state`]
/// (phiên chỉ-OTP/passkey là `Untrusted` với `device_id` có thể
/// `None`, không bao giờ ánh xạ thành máy chính), pha/trạng thái hiệu
/// lực/`over_limit`/`expired_awaiting_extension` suy từ aggregate
/// vòng đời hiện hành. `actor` là `None` ở đường hệ thống nội bộ
/// (tự động/tiến trình/kiểm chứng/dọn/quan sát), `Some` ở đường chủ
/// hành động.
pub struct SpaceCloudMigrationSnapshot {
    space_id: SpaceId,
    owner: AccountId,
    actor: Option<AccountId>,
    device_id: Option<DeviceId>,
    device_trust: DeviceTrustState,
    session_authentication: SessionAuthentication,
    epoch: Epoch,
    policy_version: PolicyVersion,
    lifecycle_phase: SpaceCloudMigrationLifecyclePhase,
    effective_status: Option<SpaceStatus>,
    over_limit: bool,
    expired_awaiting_extension: bool,
    account_state: AccountState,
    restriction: AccountRestriction,
    transfer_postcommit: Option<TransferPostcommitEvidence>,
}

struct TransferPostcommitEvidence {
    former_owner: AccountId,
    over_limit_from_commit: bool,
}

impl SpaceCloudMigrationSnapshot {
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        space_id: SpaceId,
        owner: AccountId,
        actor: Option<AccountId>,
        device_id: Option<DeviceId>,
        device_trust: DeviceTrustState,
        session_authentication: SessionAuthentication,
        epoch: Epoch,
        policy_version: PolicyVersion,
        lifecycle_phase: SpaceCloudMigrationLifecyclePhase,
        effective_status: Option<SpaceStatus>,
        over_limit: bool,
        expired_awaiting_extension: bool,
        account_state: AccountState,
        restriction: AccountRestriction,
    ) -> Self {
        Self {
            space_id,
            owner,
            actor,
            device_id,
            device_trust,
            session_authentication,
            epoch,
            policy_version,
            lifecycle_phase,
            effective_status,
            over_limit,
            expired_awaiting_extension,
            account_state,
            restriction,
            transfer_postcommit: None,
        }
    }

    /// Derive the internal destination observation from an actual lifecycle
    /// commit, not a caller-declared status. A postcommit Space has no member;
    /// the only allowed cloud lock is the overlimit created by that commit.
    /// # Errors
    /// No current, matching committed transfer, or an ineligible lifecycle.
    pub fn from_verified_transfer_lifecycle(
        lifecycle: &SpaceLifecycle,
        account_state: AccountState,
        restriction: AccountRestriction,
    ) -> Result<Self, SpaceCloudMigrationError> {
        let invalid = SpaceCloudMigrationError::LifecycleNotEligible;
        let last = lifecycle.to_record().last_operation().ok_or(invalid)?;
        let pending = lifecycle.pending_source_deletion().ok_or(invalid)?;
        let OperationParameters::Commit {
            transfer_id,
            used_after,
            limit,
            owned_spaces_before_transfer,
            max_owned_spaces,
            ..
        } = last.parameters
        else {
            return Err(invalid);
        };
        let over_limit_from_commit =
            used_after > limit || owned_spaces_before_transfer >= max_owned_spaces;
        if last.kind != LifecycleOperationKind::CommitTransfer
            || last.outcome != RecordedOutcome::Applied
            || last.actor != Some(lifecycle.owner())
            || last.resulting_policy_version != lifecycle.policy_version()
            || transfer_id != pending.transfer_id
            || pending.former_owner == lifecycle.owner()
            || lifecycle.member().is_some()
            || lifecycle.phase() != LifecyclePhase::Open
            || lifecycle.security_lock()
            || lifecycle.cloud_quota_policy_lock()
            || lifecycle.expired_awaiting_extension()
            || match lifecycle.over_limit() {
                Some(over) => {
                    !over_limit_from_commit
                        || over.since != lifecycle.last_event_at()
                        || over.overdue_noted
                }
                None => over_limit_from_commit,
            }
        {
            return Err(invalid);
        }
        let mut snapshot = Self::new(
            lifecycle.space_id(),
            lifecycle.owner(),
            None,
            None,
            DeviceTrustState::Untrusted,
            SessionAuthentication::Unknown,
            lifecycle.epoch(),
            lifecycle.policy_version(),
            SpaceCloudMigrationLifecyclePhase::from_lifecycle_phase(lifecycle.phase()),
            lifecycle.effective_status(),
            lifecycle.over_limit().is_some(),
            lifecycle.expired_awaiting_extension(),
            account_state,
            restriction,
        );
        snapshot.transfer_postcommit = Some(TransferPostcommitEvidence {
            former_owner: pending.former_owner,
            over_limit_from_commit,
        });
        SpaceCloudStorage::check_transfer_postcommit_eligible(&snapshot)?;
        Ok(snapshot)
    }

    #[must_use]
    pub const fn space_id(&self) -> SpaceId {
        self.space_id
    }

    #[must_use]
    pub const fn owner(&self) -> AccountId {
        self.owner
    }

    #[must_use]
    pub const fn actor(&self) -> Option<AccountId> {
        self.actor
    }

    #[must_use]
    pub const fn device_id(&self) -> Option<DeviceId> {
        self.device_id
    }

    #[must_use]
    pub const fn device_trust(&self) -> DeviceTrustState {
        self.device_trust
    }

    #[must_use]
    pub const fn session_authentication(&self) -> SessionAuthentication {
        self.session_authentication
    }

    #[must_use]
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    #[must_use]
    pub const fn policy_version(&self) -> PolicyVersion {
        self.policy_version
    }

    #[must_use]
    pub const fn lifecycle_phase(&self) -> SpaceCloudMigrationLifecyclePhase {
        self.lifecycle_phase
    }

    #[must_use]
    pub const fn effective_status(&self) -> Option<SpaceStatus> {
        self.effective_status
    }

    #[must_use]
    pub const fn account_state(&self) -> AccountState {
        self.account_state
    }

    #[must_use]
    pub const fn restriction(&self) -> AccountRestriction {
        self.restriction
    }
}

/// Ảnh chụp byte quota của chủ tại bắt đầu, do tầng gọi đọc từ
/// CSDL/server trong cùng giao dịch: gắn exact chủ/space/đích, chứng
/// minh `used + reserved <= limit` bằng arithmetic checked ở
/// aggregate. `used`/`reserved` loại trừ chính lần chuyển đang xét
/// và các lần thử lại của nó; `reserved` gồm bản sao hết TTL miễn
/// trừ còn `Held` đã tính lại và loại bản sao còn TTL. Bản sao di
/// chuyển là [`crate::quota::UsageCategory::MigrationCopy`]
/// ([`crate::quota::QuotaTreatment::DoesNotCount`] có điều kiện
/// CTO-QUOTA-01): không cộng `total_bytes` lần này, đã vượt quota
/// sẵn thì chặn fail-closed, không giải phóng quota ở bất kỳ hiệu
/// ứng nào của module này.
pub struct MigrationQuotaSnapshot {
    owner: AccountId,
    space_id: SpaceId,
    destination: SpaceCloudDestination,
    used_bytes: u64,
    reserved_bytes: u64,
    limit_bytes: u64,
}

impl MigrationQuotaSnapshot {
    #[must_use]
    pub const fn new(
        owner: AccountId,
        space_id: SpaceId,
        destination: SpaceCloudDestination,
        used_bytes: u64,
        reserved_bytes: u64,
        limit_bytes: u64,
    ) -> Self {
        Self {
            owner,
            space_id,
            destination,
            used_bytes,
            reserved_bytes,
            limit_bytes,
        }
    }

    #[must_use]
    pub const fn owner(&self) -> AccountId {
        self.owner
    }

    #[must_use]
    pub const fn space_id(&self) -> SpaceId {
        self.space_id
    }

    #[must_use]
    pub const fn destination(&self) -> SpaceCloudDestination {
        self.destination
    }

    #[must_use]
    pub const fn used_bytes(&self) -> u64 {
        self.used_bytes
    }

    #[must_use]
    pub const fn reserved_bytes(&self) -> u64 {
        self.reserved_bytes
    }

    #[must_use]
    pub const fn limit_bytes(&self) -> u64 {
        self.limit_bytes
    }
}

/// Getter dùng chung của khẳng định: định danh thao tác + cửa sổ.
/// Định nghĩa trường vẫn tường minh ở từng struct.
macro_rules! assertion_getters {
    ($($name:ident),+ $(,)?) => {$(
        impl $name {
            #[must_use]
            pub const fn operation_id(&self) -> SpaceCloudMigrationOperationId {
                self.operation_id
            }

            #[must_use]
            pub const fn observed_at(&self) -> UnixSeconds {
                self.observed_at
            }

            #[must_use]
            pub const fn valid_until(&self) -> UnixSeconds {
                self.valid_until
            }
        }
    )+};
}

/// Khẳng định xác thực lại cục bộ cho bắt đầu thủ công, đã được
/// **server xác minh**: mật khẩu két hoặc sinh trắc tập hiện tại trên
/// đúng máy chính của chủ, gắn exact chủ/thiết bị chính/space/nguồn/
/// đích/epoch/`policy_version`/thao tác trong cửa sổ
/// `observed_at <= now < valid_until` (xác thực lại dưới hàng rào cũ
/// không transplant sang bắt đầu dưới hàng rào mới).
/// Đây **không** phải grant §4.4: không tiêu hao
/// [`crate::ids::SensitiveOperationId`], không trình bày như thao tác
/// nhạy cảm §4.4, và toàn bộ đường này đóng fail-closed chờ Smith
/// chốt yêu cầu xác thực lại + máy chính. OTP/passkey không có biến
/// thể phương thức ở đây; khóa khôi phục/`Unknown` bị aggregate từ
/// chối. Trường riêng tư, không `Clone`/`Copy`/`Serialize`, `Debug`
/// đã che; đường dựng duy nhất `from_server_verification_with_session`
/// buộc binding phiên presenter, tiêu hao theo giá trị kể cả bị từ chối.
/// Không chứa mật khẩu/khóa/
/// sinh trắc nào.
pub struct VerifiedMigrationReauthenticationAssertion {
    owner: AccountId,
    device_id: DeviceId,
    space_id: SpaceId,
    from: SpaceCloudDestination,
    to: SpaceCloudDestination,
    epoch: Epoch,
    policy_version: PolicyVersion,
    operation_id: SpaceCloudMigrationOperationId,
    method: ReauthenticationMethod,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
    session_binding: GrantSessionBinding,
}

impl VerifiedMigrationReauthenticationAssertion {
    /// Dựng khẳng định từ kết quả **server đã xác minh** xác thực lại
    /// cục bộ. Đây là khẳng định của tầng gọi, không phải kiểm chứng
    /// của domain: chỉ gọi sau xác minh thật ở server/thiết bị, với
    /// `observed_at` là giờ server xác minh, không bao giờ từ cờ máy
    /// khách. Rủi ro tồn dư: domain không tự thẩm định được mật khẩu
    /// két/sinh trắc (cơ chế G2); tầng gọi mint sai là xác thực lại
    /// giả — aggregate chỉ kiểm gắn kết exact, thẩm quyền chủ/máy
    /// chính, phương thức và cửa sổ.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_server_verification_with_session(
        owner: AccountId,
        device_id: DeviceId,
        space_id: SpaceId,
        from: SpaceCloudDestination,
        to: SpaceCloudDestination,
        epoch: Epoch,
        policy_version: PolicyVersion,
        operation_id: SpaceCloudMigrationOperationId,
        method: ReauthenticationMethod,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
        session_binding: GrantSessionBinding,
    ) -> Self {
        Self {
            owner,
            device_id,
            space_id,
            from,
            to,
            epoch,
            policy_version,
            operation_id,
            method,
            observed_at,
            valid_until,
            session_binding,
        }
    }

    #[must_use]
    pub const fn method(&self) -> ReauthenticationMethod {
        self.method
    }
}

/// Khẳng định đồng ý dự phòng cho bắt đầu tự động, đã được **server
/// xác minh** là còn hiệu lực: chủ đã đồng ý chuyển tự động sang đúng
/// đích dự phòng này, gắn exact chủ/space/nguồn/đích/epoch/
/// `policy_version`/thao tác/chế độ
/// tự động trong cửa sổ. Lưu/thu hồi đồng ý + ngưỡng suy giảm kích
/// hoạt là điểm chờ Smith; domain chỉ kiểm gắn kết exact, cửa sổ và
/// nguồn đang `UsableDegraded`. Trường riêng tư, không
/// `Clone`/`Copy`/`Serialize`, `Debug` đã che, đường dựng duy nhất
/// `from_server_verification`; tiêu hao theo giá trị khi trình kể cả
/// bị từ chối.
pub struct VerifiedFallbackConsentAssertion {
    owner: AccountId,
    space_id: SpaceId,
    from: SpaceCloudDestination,
    to: SpaceCloudDestination,
    epoch: Epoch,
    policy_version: PolicyVersion,
    operation_id: SpaceCloudMigrationOperationId,
    mode: SpaceCloudMigrationMode,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedFallbackConsentAssertion {
    /// Dựng khẳng định từ bản ghi đồng ý **server đã xác minh** còn
    /// hiệu lực cho đúng cặp nguồn/đích này. Rủi ro tồn dư như
    /// [`VerifiedMigrationReauthenticationAssertion`]: domain không
    /// tự thẩm định được đồng ý đã lưu; mint sai là đồng ý giả.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        owner: AccountId,
        space_id: SpaceId,
        from: SpaceCloudDestination,
        to: SpaceCloudDestination,
        epoch: Epoch,
        policy_version: PolicyVersion,
        operation_id: SpaceCloudMigrationOperationId,
        mode: SpaceCloudMigrationMode,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            owner,
            space_id,
            from,
            to,
            epoch,
            policy_version,
            operation_id,
            mode,
            observed_at,
            valid_until,
        }
    }

    #[must_use]
    pub const fn mode(&self) -> SpaceCloudMigrationMode {
        self.mode
    }
}

/// Đường thẩm quyền bắt đầu đóng: thủ công kèm khẳng định xác thực
/// lại cục bộ, hoặc tự động kèm khẳng định đồng ý dự phòng. Không
/// biến thể nào mang cờ tự khai; khẳng định tiêu hao theo giá trị kể
/// cả khi bắt đầu bị từ chối. Manual cần binding phiên presenter kỳ
/// vọng non-Option, suy độc lập từ phiên sống server, không từ khẳng định.
/// Automatic là đường hệ thống với consent, không giả lập phiên presenter.
pub enum SpaceCloudMigrationBeginAuthority {
    Manual {
        assertion: VerifiedMigrationReauthenticationAssertion,
        expected_session_binding: GrantSessionBinding,
    },
    Automatic(VerifiedFallbackConsentAssertion),
}

impl SpaceCloudMigrationBeginAuthority {
    #[must_use]
    pub const fn mode(&self) -> SpaceCloudMigrationMode {
        match self {
            Self::Manual { .. } => SpaceCloudMigrationMode::Manual,
            Self::Automatic(_) => SpaceCloudMigrationMode::Automatic,
        }
    }
}

/// Khẳng định kiểm kê nguồn tại bắt đầu do **broker/server xác
/// minh**: tổng đối tượng/byte phải chép của space tại đúng nguồn,
/// gắn exact space/chủ/nguồn/epoch/`policy_version`/thao tác trong
/// cửa sổ. Space rỗng 0/0 hợp lệ. Không mang tên tệp/manifest/hash/
/// đường dẫn: chỉ hai tổng số. Trường riêng tư, không
/// `Clone`/`Copy`/`Serialize`, `Debug` đã che; tiêu hao theo giá trị
/// khi trình kể cả bị từ chối.
pub struct VerifiedSourceInventoryAssertion {
    space_id: SpaceId,
    owner: AccountId,
    from: SpaceCloudDestination,
    epoch: Epoch,
    policy_version: PolicyVersion,
    operation_id: SpaceCloudMigrationOperationId,
    total_objects: u64,
    total_bytes: u64,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedSourceInventoryAssertion {
    /// Dựng khẳng định từ kiểm kê **broker/server đã xác minh** tại
    /// nguồn trong cùng giao dịch bắt đầu. Rủi ro tồn dư: domain
    /// không tự đếm được đối tượng ở provider; kiểm kê thiếu làm
    /// tổng chép sai — kiểm chứng cuối + hàng rào epoch/policy là
    /// chốt chặn còn lại ở domain.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        space_id: SpaceId,
        owner: AccountId,
        from: SpaceCloudDestination,
        epoch: Epoch,
        policy_version: PolicyVersion,
        operation_id: SpaceCloudMigrationOperationId,
        total_objects: u64,
        total_bytes: u64,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            space_id,
            owner,
            from,
            epoch,
            policy_version,
            operation_id,
            total_objects,
            total_bytes,
            observed_at,
            valid_until,
        }
    }

    #[must_use]
    pub const fn total_objects(&self) -> u64 {
        self.total_objects
    }

    #[must_use]
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }
}

/// Khẳng định dung lượng trống đích tại bắt đầu do **broker/server
/// xác minh**, gắn exact space/chủ/đích/epoch/`policy_version`/thao
/// tác trong cửa sổ. `Unknown` bị từ chối fail-closed; biết dung
/// lượng trống nhưng nhỏ hơn `total_bytes` cũng bị từ chối. Trường
/// riêng tư, không `Clone`/`Copy`/`Serialize`, `Debug` đã che; tiêu
/// hao theo giá trị khi trình kể cả bị từ chối.
pub struct VerifiedDestinationFreeSpaceAssertion {
    space_id: SpaceId,
    owner: AccountId,
    to: SpaceCloudDestination,
    epoch: Epoch,
    policy_version: PolicyVersion,
    operation_id: SpaceCloudMigrationOperationId,
    free_space: DestinationFreeSpace,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedDestinationFreeSpaceAssertion {
    /// Dựng khẳng định từ dung lượng trống **broker/server đã xác
    /// minh** tại đích. Rủi ro tồn dư: domain không tự đo được dung
    /// lượng provider; chi phí/dung lượng thật thuộc broker/G1.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        space_id: SpaceId,
        owner: AccountId,
        to: SpaceCloudDestination,
        epoch: Epoch,
        policy_version: PolicyVersion,
        operation_id: SpaceCloudMigrationOperationId,
        free_space: DestinationFreeSpace,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            space_id,
            owner,
            to,
            epoch,
            policy_version,
            operation_id,
            free_space,
            observed_at,
            valid_until,
        }
    }

    #[must_use]
    pub const fn free_space(&self) -> DestinationFreeSpace {
        self.free_space
    }
}

/// Khẳng định tiến trình chép do **broker/server xác minh**, gắn
/// exact lần chuyển/space/chủ/nguồn/đích/epoch/`policy_version`/thao
/// tác kèm số đối tượng/byte đã chép trong cửa sổ. Cờ "đã chép xong"
/// của máy khách không tồn tại: đạt tổng không tự hoàn tất, chỉ kiểm
/// chứng broker mới đưa sang `Verified`. Trường riêng tư, không
/// `Clone`/`Copy`/`Serialize`, `Debug` đã che; tiêu hao theo giá trị
/// khi trình kể cả bị từ chối/`NoChange`.
pub struct VerifiedMigrationProgressAssertion {
    migration_id: SpaceCloudMigrationId,
    space_id: SpaceId,
    owner: AccountId,
    from: SpaceCloudDestination,
    to: SpaceCloudDestination,
    epoch: Epoch,
    policy_version: PolicyVersion,
    operation_id: SpaceCloudMigrationOperationId,
    copied_objects: u64,
    copied_bytes: u64,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedMigrationProgressAssertion {
    /// Dựng khẳng định từ tiến trình **broker/server đã xác minh**.
    /// Rủi ro tồn dư: domain không tự đo được byte ở provider; tiến
    /// trình đơn điệu/không vượt tổng + kiểm chứng cuối là chốt chặn
    /// ở domain.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        migration_id: SpaceCloudMigrationId,
        space_id: SpaceId,
        owner: AccountId,
        from: SpaceCloudDestination,
        to: SpaceCloudDestination,
        epoch: Epoch,
        policy_version: PolicyVersion,
        operation_id: SpaceCloudMigrationOperationId,
        copied_objects: u64,
        copied_bytes: u64,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            migration_id,
            space_id,
            owner,
            from,
            to,
            epoch,
            policy_version,
            operation_id,
            copied_objects,
            copied_bytes,
            observed_at,
            valid_until,
        }
    }

    #[must_use]
    pub const fn copied_objects(&self) -> u64 {
        self.copied_objects
    }

    #[must_use]
    pub const fn copied_bytes(&self) -> u64 {
        self.copied_bytes
    }
}

/// Khẳng định kiểm chứng bản đích do **broker/server xác minh**, gắn
/// exact lần chuyển/space/chủ/nguồn/đích/epoch/`policy_version`/thao
/// tác kèm kết luận đóng trong cửa sổ. Không mang manifest/hash/tên
/// tệp: cơ chế so khớp thuộc broker/G2, domain chỉ áp kết luận.
/// Trường riêng tư, không `Clone`/`Copy`/`Serialize`, `Debug` đã
/// che; tiêu hao theo giá trị khi trình kể cả bị từ chối.
pub struct VerifiedMigrationVerificationAssertion {
    migration_id: SpaceCloudMigrationId,
    space_id: SpaceId,
    owner: AccountId,
    from: SpaceCloudDestination,
    to: SpaceCloudDestination,
    epoch: Epoch,
    policy_version: PolicyVersion,
    operation_id: SpaceCloudMigrationOperationId,
    conclusion: MigrationVerificationConclusion,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedMigrationVerificationAssertion {
    /// Dựng khẳng định từ kết luận kiểm chứng **broker/server đã xác
    /// minh**. Rủi ro tồn dư: domain không tự kiểm chứng được bản
    /// đích; mint sai là kiểm chứng giả — gắn kết exact + chép đủ hai
    /// trục là chốt chặn ở domain.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        migration_id: SpaceCloudMigrationId,
        space_id: SpaceId,
        owner: AccountId,
        from: SpaceCloudDestination,
        to: SpaceCloudDestination,
        epoch: Epoch,
        policy_version: PolicyVersion,
        operation_id: SpaceCloudMigrationOperationId,
        conclusion: MigrationVerificationConclusion,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            migration_id,
            space_id,
            owner,
            from,
            to,
            epoch,
            policy_version,
            operation_id,
            conclusion,
            observed_at,
            valid_until,
        }
    }

    #[must_use]
    pub const fn conclusion(&self) -> MigrationVerificationConclusion {
        self.conclusion
    }
}

/// Khẳng định dọn bản sao do **broker/server xác minh**, gắn exact
/// lần chuyển/space/chủ/nguồn/đích/epoch/`policy_version`/thao tác
/// kèm kết nối đích dọn + loại dọn (bản đích dở hay bản nguồn) + kết
/// luận đóng trong cửa sổ. Chỉ `Confirmed` đúng kết nối/đúng loại
/// mới terminal hóa; dọn sai kết nối/sai loại bị từ chối, nghĩa vụ
/// không mất. Trường riêng tư, không `Clone`/`Copy`/`Serialize`,
/// `Debug` đã che; tiêu hao theo giá trị khi trình kể cả bị từ chối.
pub struct VerifiedMigrationCleanupAssertion {
    migration_id: SpaceCloudMigrationId,
    space_id: SpaceId,
    owner: AccountId,
    from: SpaceCloudDestination,
    to: SpaceCloudDestination,
    epoch: Epoch,
    policy_version: PolicyVersion,
    operation_id: SpaceCloudMigrationOperationId,
    cleanup_destination: SpaceCloudDestination,
    cleanup_kind: MigrationCleanupKind,
    conclusion: MigrationCleanupConclusion,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedMigrationCleanupAssertion {
    /// Dựng khẳng định từ kết quả dọn **broker/server đã xác minh**.
    /// Rủi ro tồn dư: domain không tự xóa/đo được đối tượng ở
    /// provider; mint `Confirmed` sai là báo dọn giả — gắn kết exact
    /// kết nối/loại/hàng rào là chốt chặn ở domain.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        migration_id: SpaceCloudMigrationId,
        space_id: SpaceId,
        owner: AccountId,
        from: SpaceCloudDestination,
        to: SpaceCloudDestination,
        epoch: Epoch,
        policy_version: PolicyVersion,
        operation_id: SpaceCloudMigrationOperationId,
        cleanup_destination: SpaceCloudDestination,
        cleanup_kind: MigrationCleanupKind,
        conclusion: MigrationCleanupConclusion,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            migration_id,
            space_id,
            owner,
            from,
            to,
            epoch,
            policy_version,
            operation_id,
            cleanup_destination,
            cleanup_kind,
            conclusion,
            observed_at,
            valid_until,
        }
    }

    #[must_use]
    pub const fn cleanup_kind(&self) -> MigrationCleanupKind {
        self.cleanup_kind
    }

    #[must_use]
    pub const fn conclusion(&self) -> MigrationCleanupConclusion {
        self.conclusion
    }
}

/// Khẳng định quan sát hết TTL miễn trừ quota của bản sao di chuyển,
/// đã được **server xác minh** từ đúng mục `Held` của sổ quota
/// ([`crate::quota_ledger::AccountQuotaLedger::expired_migration_copies_at`])
/// trong cùng giao dịch: gắn exact lần chuyển/space/chủ/nguồn/đích/
/// epoch/`policy_version` hàng rào/`total_bytes`/`held_at`/thao tác
/// trong cửa sổ `observed_at <= now < valid_until` (trần chính sách
/// ≤300 giây). Chỉ mint khi mục quota còn `Held` và mọi trục khớp
/// exact mục đó (kể cả `from`/`to` phía lưu trữ của cặp kết nối) cùng
/// hàng rào lần chuyển đang chạy; khẳng định tự thân không cấp quyền
/// xóa bản sao phía provider và không giải phóng quota — pha của lần
/// chuyển quyết định phía dọn ở
/// [`SpaceCloudStorage::observe_copy_exemption_expiry`]. Trường riêng
/// tư, không `Clone`/`Copy`/`Default`/`Serialize`, `Debug` đã che,
/// đường dựng duy nhất `from_server_verification`; tiêu hao theo giá
/// trị khi trình kể cả bị từ chối/`NoChange`.
pub struct VerifiedCopyExemptionExpiryAssertion {
    migration_id: SpaceCloudMigrationId,
    space_id: SpaceId,
    owner: AccountId,
    from: SpaceCloudDestination,
    to: SpaceCloudDestination,
    epoch: Epoch,
    policy_version: PolicyVersion,
    total_bytes: u64,
    held_at: UnixSeconds,
    operation_id: SpaceCloudMigrationOperationId,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedCopyExemptionExpiryAssertion {
    /// Dựng khẳng định từ mục quota `Held` **server đã xác minh**
    /// trong cùng giao dịch quan sát hết hạn. Rủi ro tồn dư: domain
    /// không tự đọc được sổ quota/provider; mint từ mục không còn
    /// `Held` hoặc lệch trục là quan sát hết hạn giả — gắn kết exact
    /// với lần chuyển đang chạy + deadline `held_at + TTL` + cửa sổ
    /// tươi là chốt chặn ở domain, mint đúng mục là bất biến tầng gọi.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        migration_id: SpaceCloudMigrationId,
        space_id: SpaceId,
        owner: AccountId,
        from: SpaceCloudDestination,
        to: SpaceCloudDestination,
        epoch: Epoch,
        policy_version: PolicyVersion,
        total_bytes: u64,
        held_at: UnixSeconds,
        operation_id: SpaceCloudMigrationOperationId,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            migration_id,
            space_id,
            owner,
            from,
            to,
            epoch,
            policy_version,
            total_bytes,
            held_at,
            operation_id,
            observed_at,
            valid_until,
        }
    }

    #[must_use]
    pub const fn migration_id(&self) -> SpaceCloudMigrationId {
        self.migration_id
    }

    #[must_use]
    pub const fn space_id(&self) -> SpaceId {
        self.space_id
    }

    #[must_use]
    pub const fn owner(&self) -> AccountId {
        self.owner
    }

    #[must_use]
    pub const fn from(&self) -> SpaceCloudDestination {
        self.from
    }

    #[must_use]
    pub const fn to(&self) -> SpaceCloudDestination {
        self.to
    }

    #[must_use]
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    #[must_use]
    pub const fn policy_version(&self) -> PolicyVersion {
        self.policy_version
    }

    #[must_use]
    pub const fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    #[must_use]
    pub const fn held_at(&self) -> UnixSeconds {
        self.held_at
    }
}

/// Khẳng định commit chuyển chủ đã xảy ra ở vòng đời FR-15, do
/// **server xác minh** trong cùng giao dịch commit: gắn exact
/// space/chủ cũ/chủ mới/đích mới/epoch/`policy_version` hậu commit/
/// thao tác trong cửa sổ. Aggregate này chỉ quan sát để đổi chủ +
/// con trỏ khi đang `Idle`; audit/thông báo thuộc vòng đời, không
/// phát trùng ở đây. Trường riêng tư, không
/// `Clone`/`Copy`/`Serialize`, `Debug` đã che; tiêu hao theo giá trị
/// khi trình kể cả bị từ chối.
pub struct VerifiedOwnershipTransferCommitAssertion {
    space_id: SpaceId,
    old_owner: AccountId,
    new_owner: AccountId,
    new_destination: SpaceCloudDestination,
    epoch: Epoch,
    policy_version: PolicyVersion,
    operation_id: SpaceCloudMigrationOperationId,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedOwnershipTransferCommitAssertion {
    /// Dựng khẳng định từ commit chuyển chủ **server đã xác minh**
    /// (vòng đời đã commit trong cùng giao dịch). Rủi ro tồn dư:
    /// domain không tự thẩm định được vòng đời; mint sai là chuyển
    /// chủ giả — gắn kết exact chủ cũ/chủ mới/đích/hàng rào hậu
    /// commit + đích thuộc chủ mới còn phục vụ là chốt chặn ở domain.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        space_id: SpaceId,
        old_owner: AccountId,
        new_owner: AccountId,
        new_destination: SpaceCloudDestination,
        epoch: Epoch,
        policy_version: PolicyVersion,
        operation_id: SpaceCloudMigrationOperationId,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            space_id,
            old_owner,
            new_owner,
            new_destination,
            epoch,
            policy_version,
            operation_id,
            observed_at,
            valid_until,
        }
    }
}

assertion_getters!(
    VerifiedMigrationReauthenticationAssertion,
    VerifiedFallbackConsentAssertion,
    VerifiedSourceInventoryAssertion,
    VerifiedDestinationFreeSpaceAssertion,
    VerifiedMigrationProgressAssertion,
    VerifiedMigrationVerificationAssertion,
    VerifiedMigrationCleanupAssertion,
    VerifiedCopyExemptionExpiryAssertion,
    VerifiedOwnershipTransferCommitAssertion
);

/// Loại sự kiện audit của lần chuyển. Audit đầu đúng một lần ở mọi
/// lần ghi `Applied` trừ quan sát commit chuyển chủ (audit thuộc
/// vòng đời). Không mang token/đường dẫn/tên tệp/manifest/hash/IP/
/// PII.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpaceCloudMigrationAuditKind {
    Begun { mode: SpaceCloudMigrationMode },
    ProgressRecorded,
    Verified,
    Failed { cause: MigrationFailureCause },
    Aborted { by: MigrationAborter },
    Committed,
    CleanupAuthorizationLost { kind: MigrationCleanupKind },
    CleanupConfirmed { kind: MigrationCleanupKind },
}

/// Loại thông báo thành viên, chỉ mang loại sự kiện: người nhận/nội
/// dung cụ thể do outbox tầng gọi chốt tại thời điểm sự kiện trong
/// cùng giao dịch, không suy lại lúc gửi. Tập người nhận/nội dung là
/// điểm chờ Smith. Đích tiêu thụ giao push/email là sổ
/// [`crate::notification_delivery::NotificationDelivery`], mỗi
/// người nhận × kênh một bản ghi giao.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpaceCloudMigrationNotificationKind {
    Begun,
    Failed { cause: MigrationFailureCause },
    Aborted,
    Committed,
    Completed,
}

/// Hiệu ứng tầng gọi phải thực thi đúng một lần, cùng giao dịch/CAS
/// `generation` + con trỏ đích hàng space, theo đúng thứ tự phát ra:
/// audit đầu → đóng/mở băng ghi (chỉ bắt đầu/terminal) →
/// `StartCopy`/`RepointSpaceDestination`/`CleanupDestinationCopy`/
/// `CleanupSourceCopy` → thông báo thành viên. Enum đóng, không
/// token/đường dẫn/tên tệp/manifest/hash/PII. Phi-hiệu-ứng tường
/// minh: không biến thể nào xoay epoch, hủy lease/lời mời/thiết bị/
/// passkey/gói, đụng sao lưu két, ngắt kết nối cloud, giải phóng
/// quota hay xóa nguồn trước commit.
#[derive(PartialEq, Eq)]
pub enum SpaceCloudMigrationEffect {
    RecordAudit {
        kind: SpaceCloudMigrationAuditKind,
    },
    /// Đóng băng ghi của space (danh sách ghi bị chặn ở doc module);
    /// chỉ phát ở bắt đầu.
    FreezeSpaceWrites {
        space_id: SpaceId,
    },
    /// Mở băng ghi của space; chỉ phát ở terminal hóa (dọn
    /// `Confirmed`).
    UnfreezeSpaceWrites {
        space_id: SpaceId,
    },
    /// Bắt đầu chép toàn bộ nguồn → đích cho đúng lần chuyển này.
    StartCopy {
        migration_id: SpaceCloudMigrationId,
        from: SpaceCloudDestination,
        to: SpaceCloudDestination,
    },
    /// Đổi con trỏ đích của hàng space từ nguồn sang đích; chỉ phát
    /// tại commit, đúng một lần.
    RepointSpaceDestination {
        from: SpaceCloudDestination,
        to: SpaceCloudDestination,
    },
    /// Dọn bản đích dở của lần chuyển thất bại/hủy; chỉ khẳng định
    /// dọn `Confirmed` đúng kết nối/loại mới xác nhận đã dọn.
    CleanupDestinationCopy {
        migration_id: SpaceCloudMigrationId,
        destination: SpaceCloudDestination,
    },
    /// Dọn bản nguồn sau commit; phát đúng một lần tại commit, chỉ
    /// khẳng định dọn `Confirmed` đúng kết nối/loại mới xác nhận.
    CleanupSourceCopy {
        migration_id: SpaceCloudMigrationId,
        source: SpaceCloudDestination,
    },
    NotifySpaceMembers {
        kind: SpaceCloudMigrationNotificationKind,
    },
}

/// Kết cục một thao tác chuyển cloud. `Applied` mang hiệu ứng đóng
/// thứ tự cố định (rỗng chỉ ở quan sát commit chuyển chủ). `NoChange`
/// không ghi: không đổi `generation`/mốc sự kiện cuối/thao tác cuối,
/// không hiệu ứng, không tiêu hao định danh. `AlreadyApplied` là thử
/// lại exact thao tác cuối: không hiệu ứng, không tăng `generation`.
#[derive(PartialEq, Eq)]
pub enum SpaceCloudMigrationOutcome {
    Applied {
        effects: Vec<SpaceCloudMigrationEffect>,
    },
    NoChange,
    AlreadyApplied,
}

/// Trục riêng của từng loại thao tác trong fingerprint thao tác cuối:
/// trục ý định và bằng chứng lịch sử (tổng kiểm kê đóng băng, dung lượng
/// trống, byte quota, provider/trạng thái phục vụ). Bằng chứng lưu vẫn
/// đối chiếu đầy đủ khi dựng lại. So retry theo ý định Begin/Commit:
/// không so các quan sát phục vụ, free space và quota nhất thời;
/// vẫn so định danh/kết nối/provider/OAuth/hàng rào/tổng kiểm kê.
/// Cửa sổ khẳng định không nằm trong fingerprint: thử lại trình khẳng định tươi.
#[derive(PartialEq, Eq)]
pub enum SpaceCloudMigrationFingerprintKind {
    Genesis {
        owner: AccountId,
        destination: SpaceCloudDestination,
        provider: CloudProvider,
        provider_account_ref: ProviderAccountRefId,
        oauth_scope_binding: OAuthScopeBindingId,
        serving: CloudServingState,
    },
    Begin {
        migration_id: SpaceCloudMigrationId,
        mode: SpaceCloudMigrationMode,
        owner: AccountId,
        actor: Option<AccountId>,
        device_id: Option<DeviceId>,
        method: Option<ReauthenticationMethod>,
        from: SpaceCloudDestination,
        to: SpaceCloudDestination,
        source_owner: AccountId,
        destination_owner: AccountId,
        source_provider: CloudProvider,
        destination_provider: CloudProvider,
        source_provider_account_ref: ProviderAccountRefId,
        destination_provider_account_ref: ProviderAccountRefId,
        source_oauth_scope_binding: OAuthScopeBindingId,
        destination_oauth_scope_binding: OAuthScopeBindingId,
        source_serving: CloudServingState,
        destination_serving: CloudServingState,
        epoch: Epoch,
        policy_version: PolicyVersion,
        total_objects: u64,
        total_bytes: u64,
        free_space: DestinationFreeSpace,
        quota_used_bytes: u64,
        quota_reserved_bytes: u64,
        quota_limit_bytes: u64,
    },
    Progress {
        migration_id: SpaceCloudMigrationId,
        owner: AccountId,
        from: SpaceCloudDestination,
        to: SpaceCloudDestination,
        epoch: Epoch,
        policy_version: PolicyVersion,
        copied_objects: u64,
        copied_bytes: u64,
    },
    Verify {
        migration_id: SpaceCloudMigrationId,
        owner: AccountId,
        from: SpaceCloudDestination,
        to: SpaceCloudDestination,
        epoch: Epoch,
        policy_version: PolicyVersion,
        conclusion: MigrationVerificationConclusion,
        copied_objects: u64,
        copied_bytes: u64,
    },
    Abort {
        migration_id: SpaceCloudMigrationId,
        by: MigrationAborter,
        owner: AccountId,
        actor: Option<AccountId>,
        device_id: Option<DeviceId>,
        from: SpaceCloudDestination,
        to: SpaceCloudDestination,
        epoch: Epoch,
        policy_version: PolicyVersion,
    },
    Commit {
        migration_id: SpaceCloudMigrationId,
        owner: AccountId,
        actor: Option<AccountId>,
        device_id: Option<DeviceId>,
        from: SpaceCloudDestination,
        to: SpaceCloudDestination,
        destination_owner: AccountId,
        destination_provider: CloudProvider,
        destination_provider_account_ref: ProviderAccountRefId,
        destination_oauth_scope_binding: OAuthScopeBindingId,
        destination_serving: CloudServingState,
        epoch: Epoch,
        policy_version: PolicyVersion,
    },
    ConfirmCleanup {
        migration_id: SpaceCloudMigrationId,
        owner: AccountId,
        from: SpaceCloudDestination,
        to: SpaceCloudDestination,
        epoch: Epoch,
        policy_version: PolicyVersion,
        cleanup_destination: SpaceCloudDestination,
        cleanup_kind: MigrationCleanupKind,
        conclusion: MigrationCleanupConclusion,
    },
    ObserveAuthorizationLost {
        migration_id: SpaceCloudMigrationId,
        owner: AccountId,
        from: SpaceCloudDestination,
        to: SpaceCloudDestination,
        epoch: Epoch,
        policy_version: PolicyVersion,
        side: Option<MigrationAuthorizationLostSide>,
    },
    ObserveCopyExemptionExpiry {
        migration_id: SpaceCloudMigrationId,
        space_id: SpaceId,
        owner: AccountId,
        from: SpaceCloudDestination,
        to: SpaceCloudDestination,
        epoch: Epoch,
        policy_version: PolicyVersion,
        total_bytes: u64,
        held_at: UnixSeconds,
    },
    ObserveOwnershipTransfer {
        old_owner: AccountId,
        new_owner: AccountId,
        new_destination: SpaceCloudDestination,
        destination_owner: AccountId,
        provider: CloudProvider,
        provider_account_ref: ProviderAccountRefId,
        oauth_scope_binding: OAuthScopeBindingId,
        serving: CloudServingState,
        epoch: Epoch,
        policy_version: PolicyVersion,
    },
}

impl SpaceCloudMigrationFingerprintKind {
    /// Compare immutable retry intent, retaining full structural Eq for the
    /// stored audit/rehydration evidence. Availability changes do not initiate
    /// a second migration or rewrite the previously admitted operation.
    fn matches_retry_intent(&self, presented: &Self) -> bool {
        match (self, presented) {
            (
                Self::Begin {
                    migration_id,
                    mode,
                    owner,
                    actor,
                    device_id,
                    method,
                    from,
                    to,
                    source_owner,
                    destination_owner,
                    source_provider,
                    destination_provider,
                    source_provider_account_ref,
                    destination_provider_account_ref,
                    source_oauth_scope_binding,
                    destination_oauth_scope_binding,
                    epoch,
                    policy_version,
                    total_objects,
                    total_bytes,
                    source_serving: _,
                    destination_serving: _,
                    free_space: _,
                    quota_used_bytes: _,
                    quota_reserved_bytes: _,
                    quota_limit_bytes: _,
                },
                Self::Begin {
                    migration_id: other_migration_id,
                    mode: other_mode,
                    owner: other_owner,
                    actor: other_actor,
                    device_id: other_device_id,
                    method: other_method,
                    from: other_from,
                    to: other_to,
                    source_owner: other_source_owner,
                    destination_owner: other_destination_owner,
                    source_provider: other_source_provider,
                    destination_provider: other_destination_provider,
                    source_provider_account_ref: other_source_provider_account_ref,
                    destination_provider_account_ref: other_destination_provider_account_ref,
                    source_oauth_scope_binding: other_source_oauth_scope_binding,
                    destination_oauth_scope_binding: other_destination_oauth_scope_binding,
                    epoch: other_epoch,
                    policy_version: other_policy_version,
                    total_objects: other_total_objects,
                    total_bytes: other_total_bytes,
                    source_serving: _,
                    destination_serving: _,
                    free_space: _,
                    quota_used_bytes: _,
                    quota_reserved_bytes: _,
                    quota_limit_bytes: _,
                },
            ) => {
                migration_id == other_migration_id
                    && mode == other_mode
                    && owner == other_owner
                    && actor == other_actor
                    && device_id == other_device_id
                    && method == other_method
                    && from == other_from
                    && to == other_to
                    && source_owner == other_source_owner
                    && destination_owner == other_destination_owner
                    && source_provider == other_source_provider
                    && destination_provider == other_destination_provider
                    && source_provider_account_ref == other_source_provider_account_ref
                    && destination_provider_account_ref == other_destination_provider_account_ref
                    && source_oauth_scope_binding == other_source_oauth_scope_binding
                    && destination_oauth_scope_binding == other_destination_oauth_scope_binding
                    && epoch == other_epoch
                    && policy_version == other_policy_version
                    && total_objects == other_total_objects
                    && total_bytes == other_total_bytes
            }
            (
                Self::Commit {
                    migration_id,
                    owner,
                    actor,
                    device_id,
                    from,
                    to,
                    destination_owner,
                    destination_provider,
                    destination_provider_account_ref,
                    destination_oauth_scope_binding,
                    epoch,
                    policy_version,
                    destination_serving: _,
                },
                Self::Commit {
                    migration_id: other_migration_id,
                    owner: other_owner,
                    actor: other_actor,
                    device_id: other_device_id,
                    from: other_from,
                    to: other_to,
                    destination_owner: other_destination_owner,
                    destination_provider: other_destination_provider,
                    destination_provider_account_ref: other_destination_provider_account_ref,
                    destination_oauth_scope_binding: other_destination_oauth_scope_binding,
                    epoch: other_epoch,
                    policy_version: other_policy_version,
                    destination_serving: _,
                },
            ) => {
                migration_id == other_migration_id
                    && owner == other_owner
                    && actor == other_actor
                    && device_id == other_device_id
                    && from == other_from
                    && to == other_to
                    && destination_owner == other_destination_owner
                    && destination_provider == other_destination_provider
                    && destination_provider_account_ref == other_destination_provider_account_ref
                    && destination_oauth_scope_binding == other_destination_oauth_scope_binding
                    && epoch == other_epoch
                    && policy_version == other_policy_version
            }
            _ => self == presented,
        }
    }
}

/// Fingerprint đóng của thao tác cuối đã ghi, cho thử lại/xung đột và
/// đối chiếu khi dựng lại: trục riêng của loại thao tác cộng pha/con
/// trỏ/tiến trình kết quả và `generation` nền/kết quả (kết quả bằng
/// nền cộng 1 checked, genesis nền 0). Tiến trình kết quả là 0/0 ở genesis,
/// bắt đầu, terminal hóa và quan sát chuyển chủ.
#[derive(PartialEq, Eq)]
pub struct SpaceCloudMigrationOperationFingerprint {
    pub kind: SpaceCloudMigrationFingerprintKind,
    pub base_generation: u64,
    pub resulting_generation: u64,
    pub resulting_phase: SpaceCloudMigrationPhase,
    pub resulting_destination: SpaceCloudDestination,
    pub resulting_copied_objects: u64,
    pub resulting_copied_bytes: u64,
}

/// Thao tác cuối đã ghi, cho idempotency thử lại ngay sau nó và dấu
/// vết terminal ở `Idle`. `NoChange` không bao giờ thành thao tác
/// cuối. Tầng gọi vẫn khử trùng lặp định danh vĩnh viễn (A-B-A) theo
/// khóa ở doc module.
#[derive(PartialEq, Eq)]
pub struct SpaceCloudMigrationLastOperation {
    pub id: SpaceCloudMigrationOperationId,
    pub fingerprint: SpaceCloudMigrationOperationFingerprint,
    pub recorded_at: UnixSeconds,
}

/// Lỗi chuyển cloud phía server. Phân biệt lý do cho nội bộ; ra ngoài
/// chỉ [`SpaceCloudMigrationError::public_code`] generic duy nhất và
/// `Display`/`Debug` đã che, cấm đưa ra API hay log — nhất là không
/// lộ space/chủ/kết nối/pha có tồn tại hay không.
#[derive(Clone, Copy, PartialEq, Eq, Error)]
pub enum SpaceCloudMigrationError {
    #[error("space cloud migration not available")]
    InvalidPolicy,
    #[error("space cloud migration not available")]
    ClockRollback,
    #[error("space cloud migration not available")]
    SnapshotMismatch,
    #[error("space cloud migration not available")]
    AccountNotActive,
    #[error("space cloud migration not available")]
    AccountStateUnknown,
    #[error("space cloud migration not available")]
    AccountRestricted,
    #[error("space cloud migration not available")]
    RestrictionUnknown,
    #[error("space cloud migration not available")]
    ActorNotOwner,
    #[error("space cloud migration not available")]
    DeviceNotPrimary,
    #[error("space cloud migration not available")]
    DeviceNotTrusted,
    #[error("space cloud migration not available")]
    DeviceUnavailable,
    #[error("space cloud migration not available")]
    DeviceUnknown,
    #[error("space cloud migration not available")]
    SessionNotTrusted,
    #[error("space cloud migration not available")]
    LifecycleNotEligible,
    #[error("space cloud migration not available")]
    OperationConflict,
    #[error("space cloud migration not available")]
    AssertionMismatch,
    #[error("space cloud migration not available")]
    AssertionWindowTooLong,
    #[error("space cloud migration not available")]
    AssertionOutsideValidityWindow,
    #[error("space cloud migration not available")]
    InvalidPhase,
    #[error("space cloud migration not available")]
    MigrationIdReused,
    #[error("space cloud migration not available")]
    DestinationMismatch,
    #[error("space cloud migration not available")]
    UnsupportedProvider,
    #[error("space cloud migration not available")]
    SourceNotServing,
    #[error("space cloud migration not available")]
    DestinationNotUsable,
    #[error("space cloud migration not available")]
    SameProviderAccount,
    #[error("space cloud migration not available")]
    FreeSpaceUnknown,
    #[error("space cloud migration not available")]
    InsufficientFreeSpace,
    #[error("space cloud migration not available")]
    QuotaExceeded,
    #[error("space cloud migration not available")]
    ProgressRegression,
    #[error("space cloud migration not available")]
    ProgressExceedsTotal,
    #[error("space cloud migration not available")]
    VerificationIncomplete,
    #[error("space cloud migration not available")]
    UnknownConclusion,
    #[error("space cloud migration not available")]
    CleanupMismatch,
    #[error("space cloud migration not available")]
    ObservationMismatch,
    #[error("space cloud migration not available")]
    Overflow,
    #[error("space cloud migration not available")]
    InvalidRecord,
}

impl SpaceCloudMigrationError {
    /// Mã lỗi công khai duy nhất được phép trả ra ngoài, giống nhau
    /// cho mọi lý do.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        PUBLIC_CODE
    }
}

redacted_debug!(
    SpaceCloudMigrationPolicy,
    SpaceCloudDestination,
    SpaceCloudMigrationPhase,
    SpaceCloudMigrationMode,
    SpaceCloudMigrationLifecyclePhase,
    MigrationVerificationConclusion,
    MigrationCleanupKind,
    MigrationCleanupConclusion,
    DestinationFreeSpace,
    MigrationAuthorizationLostSide,
    MigrationAborter,
    MigrationFailureCause,
    SpaceCloudMigrationSnapshot,
    MigrationQuotaSnapshot,
    VerifiedMigrationReauthenticationAssertion,
    VerifiedFallbackConsentAssertion,
    SpaceCloudMigrationBeginAuthority,
    VerifiedSourceInventoryAssertion,
    VerifiedDestinationFreeSpaceAssertion,
    VerifiedMigrationProgressAssertion,
    VerifiedMigrationVerificationAssertion,
    VerifiedMigrationCleanupAssertion,
    VerifiedCopyExemptionExpiryAssertion,
    VerifiedOwnershipTransferCommitAssertion,
    MigrationCleanupObligation,
    SpaceCloudMigrationAuditKind,
    SpaceCloudMigrationNotificationKind,
    SpaceCloudMigrationEffect,
    SpaceCloudMigrationOutcome,
    SpaceCloudMigrationFingerprintKind,
    SpaceCloudMigrationOperationFingerprint,
    SpaceCloudMigrationLastOperation,
    SpaceCloudMigrationError,
    ExpectedSpaceCloudStorageBinding,
    SpaceCloudStorageRecord,
);

/// Dữ liệu lần chuyển đang chạy, neo hàng rào chủ/epoch/
/// `policy_version` tại bắt đầu.
#[derive(Clone, Copy, PartialEq, Eq)]
struct ActiveMigration {
    migration_id: SpaceCloudMigrationId,
    from: SpaceCloudDestination,
    to: SpaceCloudDestination,
    total_objects: u64,
    total_bytes: u64,
    copied_objects: u64,
    copied_bytes: u64,
    fence_owner: AccountId,
    fence_epoch: Epoch,
    fence_policy_version: PolicyVersion,
}

/// Trạng thái nội bộ đóng: `Idle` không mang dữ liệu lần chuyển (dấu
/// vết ở thao tác cuối + định danh chuyển cuối), các pha còn lại
/// mang đúng một lần chuyển.
#[derive(Clone, Copy, PartialEq, Eq)]
enum MigrationState {
    Idle,
    Copying(ActiveMigration),
    Verified(ActiveMigration),
    FailedCleanupPending(ActiveMigration),
    AbortedCleanupPending(ActiveMigration),
    SourceCleanupPending(ActiveMigration),
}

impl MigrationState {
    const fn phase(self) -> SpaceCloudMigrationPhase {
        match self {
            Self::Idle => SpaceCloudMigrationPhase::Idle,
            Self::Copying(_) => SpaceCloudMigrationPhase::Copying,
            Self::Verified(_) => SpaceCloudMigrationPhase::Verified,
            Self::FailedCleanupPending(_) => SpaceCloudMigrationPhase::FailedCleanupPending,
            Self::AbortedCleanupPending(_) => SpaceCloudMigrationPhase::AbortedCleanupPending,
            Self::SourceCleanupPending(_) => SpaceCloudMigrationPhase::SourceCleanupPending,
        }
    }

    const fn active(self) -> Option<ActiveMigration> {
        match self {
            Self::Idle => None,
            Self::Copying(active)
            | Self::Verified(active)
            | Self::FailedCleanupPending(active)
            | Self::AbortedCleanupPending(active)
            | Self::SourceCleanupPending(active) => Some(active),
        }
    }

    /// Tiến trình kết quả ghi vào fingerprint: đã chép hai trục của
    /// lần chuyển đang chạy, 0/0 ở `Idle`.
    const fn copied_pair(self) -> (u64, u64) {
        match self.active() {
            Some(active) => (active.copied_objects, active.copied_bytes),
            None => (0, 0),
        }
    }
}

/// Aggregate lưu trữ cloud của một space: con trỏ đích hiện tại + tối
/// đa một lần chuyển chưa terminal. Không `Clone`, không `Default`:
/// genesis qua `SpaceCloudStorage::create` nguyên tử cùng tạo
/// space, hoặc `SpaceCloudStorage::rehydrate` từ bản ghi CSDL trong
/// giao dịch của thao tác. Không chứa token/đường dẫn/tên tệp/
/// manifest/hash/PII. `Debug` chỉ tên kiểu + `generation`.
pub struct SpaceCloudStorage {
    space_id: SpaceId,
    owner: AccountId,
    destination: SpaceCloudDestination,
    state: MigrationState,
    last_migration_id: Option<SpaceCloudMigrationId>,
    created_at: UnixSeconds,
    generation: u64,
    last_event_at: UnixSeconds,
    last_operation: SpaceCloudMigrationLastOperation,
}

impl fmt::Debug for SpaceCloudStorage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SpaceCloudStorage(generation={})", self.generation)
    }
}

/// Hàng rào kỳ vọng độc lập khi dựng lại từ bản ghi, suy từ hàng
/// space/CSDL (không chép từ bản ghi hay request): space, chủ hiện
/// tại của hàng, con trỏ đích hiện tại của hàng và `generation`
/// hiện tại. Thiếu trục chủ thì bản ghi giả mạo chủ transplant được
/// aggregate sang chủ khác mà hàng rào không phát hiện.
#[derive(PartialEq, Eq)]
pub struct ExpectedSpaceCloudStorageBinding {
    pub space_id: SpaceId,
    pub owner: AccountId,
    pub destination: SpaceCloudDestination,
    pub generation: u64,
}

/// Đường thẩm quyền của một mutation: tài khoản/hạn chế/actor được
/// chấp nhận. Chi tiết thiết bị/phiên kiểm tại chỗ gọi theo đường.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AuthorityPath {
    /// Bắt đầu (thủ công/tự động) và commit: `Active` + hạn chế
    /// `None` (chờ đổi email chặn bắt đầu; commit đóng fail-closed
    /// chờ Smith).
    BeginOrCommit,
    /// Tiến trình/kiểm chứng/dọn/hủy/quan sát mất ủy quyền: hệ thống
    /// hoặc chủ tiếp tục lần chuyển đã bắt đầu; `Active`|`Inactive`,
    /// chờ đổi email không chặn, `Unknown` fail-closed.
    Continue,
    /// Quan sát commit chuyển chủ: tài khoản chủ mới `Active`, hạn
    /// chế `None` (chuyển chủ đã qua cổng vòng đời; chờ đổi email ở
    /// chủ mới đóng fail-closed chờ Smith).
    ObserveTransfer,
}

/// Ảnh chụp quota tại bắt đầu có trong hạn mức không:
/// `used + reserved <= limit` arithmetic checked, **không cộng
/// `total_bytes`** của lần chuyển (bản sao miễn tính trùng có điều
/// kiện CTO-QUOTA-01; `reserved` đã gồm bản sao hết TTL còn `Held`
/// tính lại). Một định nghĩa duy nhất cho admission lúc bắt đầu và
/// kiểm khả thi fingerprint khi dựng lại — cộng lại `total_bytes`
/// ở một phía sẽ brick bản ghi hợp lệ của phía kia.
fn migration_quota_within_limit(used_bytes: u64, reserved_bytes: u64, limit_bytes: u64) -> bool {
    used_bytes
        .checked_add(reserved_bytes)
        .is_some_and(|total| total <= limit_bytes)
}

fn method_allowed(method: ReauthenticationMethod) -> bool {
    matches!(
        method,
        ReauthenticationMethod::VaultPassword | ReauthenticationMethod::BiometricCurrentSet
    )
}

/// Trạng thái phục vụ của chính aggregate kết nối này: cặp đích +
/// chủ đều lấy từ cùng một aggregate, không ghép cặp của kết nối này
/// với chủ của kết nối khác tại chỗ gọi.
fn connection_serving_state(connection: &AccountCloudConnection) -> CloudServingState {
    connection.destination_serving_state(connection.storage_connection_id(), connection.owner())
}

/// Hiệu ứng của lần ghi chỉ audit (tiến trình/kiểm chứng/dọn
/// `AuthorizationLost`): audit đầu đúng một lần, không đóng/mở băng,
/// không thông báo.
fn audit_only_outcome(kind: SpaceCloudMigrationAuditKind) -> SpaceCloudMigrationOutcome {
    SpaceCloudMigrationOutcome::Applied {
        effects: vec![SpaceCloudMigrationEffect::RecordAudit { kind }],
    }
}

/// Hiệu ứng thất bại trước commit, thứ tự cố định: audit → dọn bản
/// đích dở → thông báo thất bại. Con trỏ giữ ở nguồn, ghi vẫn đóng
/// băng tới khi dọn `Confirmed`.
fn failed_cleanup_outcome(
    active: ActiveMigration,
    cause: MigrationFailureCause,
) -> SpaceCloudMigrationOutcome {
    SpaceCloudMigrationOutcome::Applied {
        effects: vec![
            SpaceCloudMigrationEffect::RecordAudit {
                kind: SpaceCloudMigrationAuditKind::Failed { cause },
            },
            SpaceCloudMigrationEffect::CleanupDestinationCopy {
                migration_id: active.migration_id,
                destination: active.to,
            },
            SpaceCloudMigrationEffect::NotifySpaceMembers {
                kind: SpaceCloudMigrationNotificationKind::Failed { cause },
            },
        ],
    }
}

impl SpaceCloudStorage {
    /// Genesis `Idle` `generation` 1, nguyên tử cùng tạo space: đích
    /// ban đầu là cặp của chính aggregate kết nối này, thuộc chủ,
    /// provider đóng, phục vụ `Usable`/`UsableDegraded` qua
    /// [`AccountCloudConnection::destination_serving_state`] (không
    /// boolean tự khai). Genesis này là một phần bundle của kế hoạch
    /// [`crate::space_creation::plan_space_creation`]; tầng gọi chặn
    /// thử lại tạo trước khi gọi kế hoạch (sổ khử trùng lặp + ràng
    /// buộc duy nhất một aggregate cho space) và ghi bundle một giao
    /// dịch; domain không phát hiệu ứng genesis.
    ///
    /// # Errors
    ///
    /// [`SpaceCloudMigrationError`] khi đích không thuộc chủ, provider
    /// không hỗ trợ hoặc đích không phục vụ; ra ngoài chỉ trả
    /// `public_code` generic.
    pub(crate) fn create(
        operation_id: SpaceCloudMigrationOperationId,
        space_id: SpaceId,
        owner: AccountId,
        destination_connection: &AccountCloudConnection,
        now: UnixSeconds,
    ) -> Result<Self, SpaceCloudMigrationError> {
        if destination_connection.owner() != owner {
            return Err(SpaceCloudMigrationError::DestinationMismatch);
        }
        if destination_connection.provider() == CloudProvider::Unknown {
            return Err(SpaceCloudMigrationError::UnsupportedProvider);
        }
        let destination = SpaceCloudDestination::of_connection(destination_connection);
        let serving = connection_serving_state(destination_connection);
        if serving == CloudServingState::LockedCloud {
            return Err(SpaceCloudMigrationError::DestinationNotUsable);
        }
        Ok(Self {
            space_id,
            owner,
            destination,
            state: MigrationState::Idle,
            last_migration_id: None,
            created_at: now,
            generation: 1,
            last_event_at: now,
            last_operation: SpaceCloudMigrationLastOperation {
                id: operation_id,
                fingerprint: SpaceCloudMigrationOperationFingerprint {
                    kind: SpaceCloudMigrationFingerprintKind::Genesis {
                        owner,
                        destination,
                        provider: destination_connection.provider(),
                        provider_account_ref: destination_connection.provider_account_ref(),
                        oauth_scope_binding: destination_connection.oauth_scope_binding(),
                        serving,
                    },
                    base_generation: 0,
                    resulting_generation: 1,
                    resulting_phase: SpaceCloudMigrationPhase::Idle,
                    resulting_destination: destination,
                    resulting_copied_objects: 0,
                    resulting_copied_bytes: 0,
                },
                recorded_at: now,
            },
        })
    }

    #[must_use]
    pub const fn space_id(&self) -> SpaceId {
        self.space_id
    }

    #[must_use]
    pub const fn owner(&self) -> AccountId {
        self.owner
    }

    /// Con trỏ đích hiện tại của space. Chỉ đổi tại commit hoặc quan
    /// sát commit chuyển chủ khi `Idle`.
    #[must_use]
    pub const fn destination(&self) -> SpaceCloudDestination {
        self.destination
    }

    #[must_use]
    pub const fn phase(&self) -> SpaceCloudMigrationPhase {
        self.state.phase()
    }

    /// Đóng băng ghi của space cho tầng gọi: `true` ở mọi pha khác
    /// `Idle` (kể cả chờ dọn). Danh sách ghi bị chặn ở doc module;
    /// trừ chính lần chuyển và xem từ nguồn.
    #[must_use]
    pub const fn write_freeze(&self) -> bool {
        self.phase().is_active()
    }

    /// Các cặp kết nối còn được aggregate tham chiếu: đích hiện tại
    /// ở `Idle`; nguồn + đích khi đang chuyển (kể cả chờ dọn). Đóng
    /// tài khoản/ngắt kết nối không hủy vật liệu broker của các kết
    /// nối này khi còn tham chiếu.
    #[must_use]
    pub fn referenced_connections(&self) -> Vec<SpaceCloudDestination> {
        match self.state.active() {
            None => vec![self.destination],
            Some(active) => vec![active.from, active.to],
        }
    }

    #[must_use]
    pub const fn active_migration_id(&self) -> Option<SpaceCloudMigrationId> {
        match self.state.active() {
            Some(active) => Some(active.migration_id),
            None => None,
        }
    }

    /// Định danh lần chuyển gần nhất, giữ ở `Idle` sau terminal để
    /// chặn tái dùng; `None` khi chưa từng chuyển.
    #[must_use]
    pub const fn last_migration_id(&self) -> Option<SpaceCloudMigrationId> {
        self.last_migration_id
    }

    /// Nguồn/đích của lần chuyển đang chạy, `None` ở `Idle`.
    #[must_use]
    pub const fn migration_route(&self) -> Option<(SpaceCloudDestination, SpaceCloudDestination)> {
        match self.state.active() {
            Some(active) => Some((active.from, active.to)),
            None => None,
        }
    }

    /// Tổng phải chép (đối tượng, byte) neo tại bắt đầu, `None` ở
    /// `Idle`.
    #[must_use]
    pub const fn migration_totals(&self) -> Option<(u64, u64)> {
        match self.state.active() {
            Some(active) => Some((active.total_objects, active.total_bytes)),
            None => None,
        }
    }

    /// Đã chép (đối tượng, byte), `None` ở `Idle`.
    #[must_use]
    pub const fn migration_copied(&self) -> Option<(u64, u64)> {
        match self.state.active() {
            Some(active) => Some((active.copied_objects, active.copied_bytes)),
            None => None,
        }
    }

    /// Nghĩa vụ dọn còn treo (định danh lần chuyển + loại + cặp kết
    /// nối đích dọn mờ), `None` khi không chờ dọn. Nghĩa vụ đến hạn
    /// ngay khi vào pha chờ dọn, không chờ TTL miễn trừ quota; chỉ
    /// khẳng định dọn `Confirmed` đúng kết nối/loại mới làm mất
    /// nghĩa vụ.
    #[must_use]
    pub const fn cleanup_obligation(&self) -> Option<MigrationCleanupObligation> {
        match self.state {
            MigrationState::FailedCleanupPending(active)
            | MigrationState::AbortedCleanupPending(active) => Some(MigrationCleanupObligation {
                migration_id: active.migration_id,
                kind: MigrationCleanupKind::PartialDestinationCopy,
                destination: active.to,
            }),
            MigrationState::SourceCleanupPending(active) => Some(MigrationCleanupObligation {
                migration_id: active.migration_id,
                kind: MigrationCleanupKind::SourceCopy,
                destination: active.from,
            }),
            MigrationState::Idle | MigrationState::Copying(_) | MigrationState::Verified(_) => None,
        }
    }

    #[must_use]
    pub const fn created_at(&self) -> UnixSeconds {
        self.created_at
    }

    /// Phiên bản bản ghi cho CAS: genesis 1, tăng checked mỗi lần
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
    pub const fn last_operation(&self) -> &SpaceCloudMigrationLastOperation {
        &self.last_operation
    }

    fn check_preamble(
        &self,
        snapshot: &SpaceCloudMigrationSnapshot,
        policy: SpaceCloudMigrationPolicy,
        now: UnixSeconds,
    ) -> Result<(), SpaceCloudMigrationError> {
        policy.validate()?;
        if now < self.last_event_at {
            return Err(SpaceCloudMigrationError::ClockRollback);
        }
        if snapshot.space_id != self.space_id {
            return Err(SpaceCloudMigrationError::SnapshotMismatch);
        }
        Ok(())
    }

    /// Mở đầu mutation của chủ hiện tại: [`Self::check_preamble`]
    /// rồi chủ ảnh chụp khớp chủ aggregate, đúng thứ tự đó. Quan sát
    /// commit chuyển chủ không dùng bản này (chủ đổi tại chính thao
    /// tác đó).
    fn check_preamble_and_owner(
        &self,
        snapshot: &SpaceCloudMigrationSnapshot,
        policy: SpaceCloudMigrationPolicy,
        now: UnixSeconds,
    ) -> Result<(), SpaceCloudMigrationError> {
        self.check_preamble(snapshot, policy, now)?;
        if snapshot.owner != self.owner {
            return Err(SpaceCloudMigrationError::SnapshotMismatch);
        }
        Ok(())
    }

    /// Cửa sổ khẳng định dùng chung: độ dài checked không vượt trần
    /// chính sách (đúng trần được chấp nhận), chứa `now`, không quan
    /// sát trước mốc sự kiện cuối đã ghi.
    fn check_assertion_window(
        &self,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
        policy: SpaceCloudMigrationPolicy,
        now: UnixSeconds,
    ) -> Result<(), SpaceCloudMigrationError> {
        match valid_until.get().checked_sub(observed_at.get()) {
            Some(window) if window <= policy.max_assertion_window_secs => {}
            Some(_) | None => {
                return Err(SpaceCloudMigrationError::AssertionWindowTooLong);
            }
        }
        if observed_at < self.last_event_at || !(observed_at <= now && now < valid_until) {
            return Err(SpaceCloudMigrationError::AssertionOutsideValidityWindow);
        }
        Ok(())
    }

    /// Thẩm quyền đường: tài khoản rồi hạn chế, đúng thứ tự con này.
    /// Actor/thiết bị/phiên kiểm tại chỗ gọi theo đường cụ thể.
    fn check_account_authority(
        snapshot: &SpaceCloudMigrationSnapshot,
        path: AuthorityPath,
    ) -> Result<(), SpaceCloudMigrationError> {
        match (path, snapshot.account_state) {
            (_, AccountState::Unknown) => {
                return Err(SpaceCloudMigrationError::AccountStateUnknown);
            }
            (AuthorityPath::Continue, AccountState::Active | AccountState::Inactive) => {}
            (_, AccountState::Active) => {}
            (_, AccountState::Inactive) => {
                return Err(SpaceCloudMigrationError::AccountNotActive);
            }
        }
        match snapshot.restriction {
            AccountRestriction::Unknown => Err(SpaceCloudMigrationError::RestrictionUnknown),
            AccountRestriction::PendingEmailChangeWithoutOldEmail { .. }
                if path != AuthorityPath::Continue =>
            {
                Err(SpaceCloudMigrationError::AccountRestricted)
            }
            // Đang khóa phòng thủ: bắt đầu/commit/quan sát chuyển
            // chủ chặn như chờ đổi email; đường tiếp tục/hủy/dọn
            // phía hệ thống đi tiếp.
            AccountRestriction::Locked { .. } if path != AuthorityPath::Continue => {
                Err(SpaceCloudMigrationError::AccountRestricted)
            }
            AccountRestriction::None
            | AccountRestriction::PendingEmailChangeWithoutOldEmail { .. }
            | AccountRestriction::Locked { .. } => Ok(()),
        }
    }

    /// Actor là chủ trên máy chính tin cậy, phiên gắn thiết bị tin
    /// cậy. `trust_state` trong ảnh chụp chỉ suy từ sổ thiết bị;
    /// OTP/passkey (`Untrusted` + phiên không tin cậy) không bao giờ
    /// qua được cổng này.
    fn check_owner_primary(
        &self,
        snapshot: &SpaceCloudMigrationSnapshot,
    ) -> Result<DeviceId, SpaceCloudMigrationError> {
        if snapshot.actor != Some(self.owner) || snapshot.owner != self.owner {
            return Err(SpaceCloudMigrationError::ActorNotOwner);
        }
        match snapshot.device_trust {
            DeviceTrustState::TrustedPrimary => {}
            DeviceTrustState::TrustedSecondary => {
                return Err(SpaceCloudMigrationError::DeviceNotPrimary);
            }
            DeviceTrustState::Untrusted => {
                return Err(SpaceCloudMigrationError::DeviceNotTrusted);
            }
            DeviceTrustState::Revoked => {
                return Err(SpaceCloudMigrationError::DeviceUnavailable);
            }
            DeviceTrustState::Unknown => {
                return Err(SpaceCloudMigrationError::DeviceUnknown);
            }
        }
        if snapshot.session_authentication != SessionAuthentication::TrustedDevice {
            return Err(SpaceCloudMigrationError::SessionNotTrusted);
        }
        snapshot
            .device_id
            .ok_or(SpaceCloudMigrationError::SnapshotMismatch)
    }

    /// Đường hệ thống nội bộ: không actor người dùng. Endpoint người
    /// dùng trình actor vào đường này bị từ chối.
    fn check_system_actor(
        snapshot: &SpaceCloudMigrationSnapshot,
    ) -> Result<(), SpaceCloudMigrationError> {
        if snapshot.actor.is_some() {
            return Err(SpaceCloudMigrationError::ActorNotOwner);
        }
        Ok(())
    }

    /// Vòng đời đủ điều kiện bắt đầu/commit: `Open`, hiệu lực
    /// `Active` hoặc `Locked(Cloud)`, không vượt hạn mức, không hết
    /// hạn chờ gia hạn. Khóa bảo mật/chuyển chủ/xóa/hiệu lực không
    /// khẳng định được đều chặn fail-closed.
    fn check_lifecycle_eligible(
        snapshot: &SpaceCloudMigrationSnapshot,
    ) -> Result<(), SpaceCloudMigrationError> {
        let eligible = snapshot.lifecycle_phase == SpaceCloudMigrationLifecyclePhase::Open
            && matches!(
                snapshot.effective_status,
                Some(SpaceStatus::Active)
                    | Some(SpaceStatus::Locked(LockReason::CloudQuotaOrPolicy))
            )
            && !snapshot.over_limit
            && !snapshot.expired_awaiting_extension;
        if eligible {
            Ok(())
        } else {
            Err(SpaceCloudMigrationError::LifecycleNotEligible)
        }
    }

    /// Separate from ordinary cloud migration begin/commit eligibility.
    fn check_transfer_postcommit_eligible(
        snapshot: &SpaceCloudMigrationSnapshot,
    ) -> Result<(), SpaceCloudMigrationError> {
        let Some(evidence) = &snapshot.transfer_postcommit else {
            return Err(SpaceCloudMigrationError::LifecycleNotEligible);
        };
        let eligible = snapshot.lifecycle_phase == SpaceCloudMigrationLifecyclePhase::Open
            && !snapshot.expired_awaiting_extension
            && match snapshot.effective_status {
                Some(SpaceStatus::DraftOrInvited) => {
                    !snapshot.over_limit && !evidence.over_limit_from_commit
                }
                Some(SpaceStatus::Locked(LockReason::CloudQuotaOrPolicy)) => {
                    snapshot.over_limit && evidence.over_limit_from_commit
                }
                _ => false,
            };
        if eligible {
            Ok(())
        } else {
            Err(SpaceCloudMigrationError::LifecycleNotEligible)
        }
    }

    /// Nhận diện thử lại/xung đột thao tác cuối theo fingerprint mọi
    /// trục: `Ok(true)` là thử lại exact (kết cục trả sau khi gắn kết
    /// + cửa sổ tươi qua), cùng định danh khác trục là xung đột.
    fn identify_retry(
        &self,
        operation_id: SpaceCloudMigrationOperationId,
        kind: &SpaceCloudMigrationFingerprintKind,
    ) -> Result<bool, SpaceCloudMigrationError> {
        if self.last_operation.id != operation_id {
            return Ok(false);
        }
        if self
            .last_operation
            .fingerprint
            .kind
            .matches_retry_intent(kind)
        {
            Ok(true)
        } else {
            Err(SpaceCloudMigrationError::OperationConflict)
        }
    }

    fn next_generation(&self) -> Result<u64, SpaceCloudMigrationError> {
        self.generation
            .checked_add(1)
            .ok_or(SpaceCloudMigrationError::Overflow)
    }

    /// Ghi kết cục một thao tác đã qua mọi cổng. Chỉ gọi sau khi mọi
    /// kiểm tra/overflow đã xong để từ chối không đổi trạng thái.
    fn commit_record(
        &mut self,
        operation_id: SpaceCloudMigrationOperationId,
        kind: SpaceCloudMigrationFingerprintKind,
        generation: u64,
        now: UnixSeconds,
    ) {
        let (copied_objects, copied_bytes) = self.state.copied_pair();
        self.generation = generation;
        self.last_event_at = now;
        self.last_operation = SpaceCloudMigrationLastOperation {
            id: operation_id,
            fingerprint: SpaceCloudMigrationOperationFingerprint {
                kind,
                base_generation: generation - 1,
                resulting_generation: generation,
                resulting_phase: self.phase(),
                resulting_destination: self.destination,
                resulting_copied_objects: copied_objects,
                resulting_copied_bytes: copied_bytes,
            },
            recorded_at: now,
        };
    }

    /// Kết cục thử lại exact thao tác cuối sau khi gắn kết/cửa sổ tươi
    /// đã qua: pha/con trỏ/tiến trình hiện tại phải đúng kết quả đã
    /// ghi.
    fn retry_outcome(&self) -> Result<SpaceCloudMigrationOutcome, SpaceCloudMigrationError> {
        let fingerprint = &self.last_operation.fingerprint;
        let (copied_objects, copied_bytes) = self.state.copied_pair();
        if fingerprint.resulting_phase != self.phase()
            || fingerprint.resulting_destination != self.destination
            || fingerprint.resulting_copied_objects != copied_objects
            || fingerprint.resulting_copied_bytes != copied_bytes
            || fingerprint.resulting_generation != self.generation
        {
            return Err(SpaceCloudMigrationError::SnapshotMismatch);
        }
        Ok(SpaceCloudMigrationOutcome::AlreadyApplied)
    }
}

impl SpaceCloudStorage {
    /// Bắt đầu lần chuyển `Idle -> Copying`: đóng băng ghi, phát
    /// `StartCopy`, neo hàng rào chủ/epoch/`policy_version` + tổng
    /// kiểm kê. Thủ công/tự động theo doc module; mọi trục
    /// fail-closed, `Unknown` là từ chối. Khẳng định xác thực lại/
    /// đồng ý/kiểm kê/dung lượng trống tiêu hao theo giá trị kể cả
    /// khi bị từ chối; bị từ chối không tiêu hao định danh thao tác.
    /// Thử lại exact thao tác cuối nhận `AlreadyApplied` chỉ sau ảnh
    /// chụp + khẳng định tươi khớp mọi trục.
    ///
    /// # Errors
    ///
    /// [`SpaceCloudMigrationError`] theo thứ tự kiểm ở doc module; ra
    /// ngoài chỉ trả `public_code` generic.
    #[allow(clippy::too_many_arguments)]
    pub fn begin(
        &mut self,
        operation_id: SpaceCloudMigrationOperationId,
        migration_id: SpaceCloudMigrationId,
        snapshot: &SpaceCloudMigrationSnapshot,
        authority: SpaceCloudMigrationBeginAuthority,
        inventory: VerifiedSourceInventoryAssertion,
        free_space_assertion: VerifiedDestinationFreeSpaceAssertion,
        quota: &MigrationQuotaSnapshot,
        source_connection: &AccountCloudConnection,
        destination_connection: &AccountCloudConnection,
        policy: SpaceCloudMigrationPolicy,
        now: UnixSeconds,
    ) -> Result<SpaceCloudMigrationOutcome, SpaceCloudMigrationError> {
        self.check_preamble_and_owner(snapshot, policy, now)?;
        Self::check_account_authority(snapshot, AuthorityPath::BeginOrCommit)?;
        let mode = authority.mode();
        let (actor, device_id, method) = match &authority {
            SpaceCloudMigrationBeginAuthority::Manual {
                assertion,
                expected_session_binding,
            } => {
                let device = self.check_owner_primary(snapshot)?;
                if &assertion.session_binding != expected_session_binding {
                    return Err(SpaceCloudMigrationError::AssertionMismatch);
                }
                (Some(self.owner), Some(device), Some(assertion.method))
            }
            SpaceCloudMigrationBeginAuthority::Automatic(_) => {
                Self::check_system_actor(snapshot)?;
                (None, None, None)
            }
        };
        Self::check_lifecycle_eligible(snapshot)?;
        let from = inventory.from;
        let to = free_space_assertion.to;
        let source_serving = connection_serving_state(source_connection);
        let destination_serving = connection_serving_state(destination_connection);
        let kind = SpaceCloudMigrationFingerprintKind::Begin {
            migration_id,
            mode,
            owner: self.owner,
            actor,
            device_id,
            method,
            from,
            to,
            source_owner: source_connection.owner(),
            destination_owner: destination_connection.owner(),
            source_provider: source_connection.provider(),
            destination_provider: destination_connection.provider(),
            source_provider_account_ref: source_connection.provider_account_ref(),
            destination_provider_account_ref: destination_connection.provider_account_ref(),
            source_oauth_scope_binding: source_connection.oauth_scope_binding(),
            destination_oauth_scope_binding: destination_connection.oauth_scope_binding(),
            source_serving,
            destination_serving,
            epoch: snapshot.epoch,
            policy_version: snapshot.policy_version,
            total_objects: inventory.total_objects,
            total_bytes: inventory.total_bytes,
            free_space: free_space_assertion.free_space,
            quota_used_bytes: quota.used_bytes,
            quota_reserved_bytes: quota.reserved_bytes,
            quota_limit_bytes: quota.limit_bytes,
        };
        let is_retry = self.identify_retry(operation_id, &kind)?;
        // Gắn kết exact mọi khẳng định trước cửa sổ.
        let authority_binding_ok = match &authority {
            SpaceCloudMigrationBeginAuthority::Manual { assertion, .. } => {
                assertion.owner == self.owner
                    && assertion.device_id == device_id.expect("primary checked")
                    && assertion.space_id == self.space_id
                    && assertion.from == from
                    && assertion.to == to
                    && assertion.epoch == snapshot.epoch
                    && assertion.policy_version == snapshot.policy_version
                    && assertion.operation_id == operation_id
            }
            SpaceCloudMigrationBeginAuthority::Automatic(assertion) => {
                assertion.owner == self.owner
                    && assertion.space_id == self.space_id
                    && assertion.from == from
                    && assertion.to == to
                    && assertion.epoch == snapshot.epoch
                    && assertion.policy_version == snapshot.policy_version
                    && assertion.operation_id == operation_id
                    && assertion.mode == SpaceCloudMigrationMode::Automatic
            }
        };
        if !authority_binding_ok
            || SpaceCloudDestination::of_connection(source_connection) != from
            || SpaceCloudDestination::of_connection(destination_connection) != to
            || inventory.space_id != self.space_id
            || inventory.owner != self.owner
            || inventory.epoch != snapshot.epoch
            || inventory.policy_version != snapshot.policy_version
            || inventory.operation_id != operation_id
            || free_space_assertion.space_id != self.space_id
            || free_space_assertion.owner != self.owner
            || free_space_assertion.epoch != snapshot.epoch
            || free_space_assertion.policy_version != snapshot.policy_version
            || free_space_assertion.operation_id != operation_id
            || quota.owner != self.owner
            || quota.space_id != self.space_id
            || quota.destination != to
        {
            return Err(SpaceCloudMigrationError::AssertionMismatch);
        }
        let (authority_observed, authority_valid) = match &authority {
            SpaceCloudMigrationBeginAuthority::Manual { assertion, .. } => {
                (assertion.observed_at, assertion.valid_until)
            }
            SpaceCloudMigrationBeginAuthority::Automatic(assertion) => {
                (assertion.observed_at, assertion.valid_until)
            }
        };
        self.check_assertion_window(authority_observed, authority_valid, policy, now)?;
        self.check_assertion_window(inventory.observed_at, inventory.valid_until, policy, now)?;
        self.check_assertion_window(
            free_space_assertion.observed_at,
            free_space_assertion.valid_until,
            policy,
            now,
        )?;
        if is_retry {
            return self.retry_outcome();
        }
        if self.phase() != SpaceCloudMigrationPhase::Idle {
            return Err(SpaceCloudMigrationError::InvalidPhase);
        }
        if self.last_migration_id == Some(migration_id) {
            return Err(SpaceCloudMigrationError::MigrationIdReused);
        }
        if from != self.destination
            || SpaceCloudDestination::of_connection(source_connection) != from
            || SpaceCloudDestination::of_connection(destination_connection) != to
            || source_connection.owner() != self.owner
            || destination_connection.owner() != self.owner
            || to.cloud_connection_id == from.cloud_connection_id
            || to.storage_connection_id == from.storage_connection_id
        {
            return Err(SpaceCloudMigrationError::DestinationMismatch);
        }
        if source_connection.provider() == CloudProvider::Unknown
            || destination_connection.provider() == CloudProvider::Unknown
        {
            return Err(SpaceCloudMigrationError::UnsupportedProvider);
        }
        if source_connection.provider() == destination_connection.provider()
            && source_connection.provider_account_ref()
                == destination_connection.provider_account_ref()
        {
            return Err(SpaceCloudMigrationError::SameProviderAccount);
        }
        if source_serving == CloudServingState::LockedCloud {
            return Err(SpaceCloudMigrationError::SourceNotServing);
        }
        if destination_serving != CloudServingState::Usable {
            return Err(SpaceCloudMigrationError::DestinationNotUsable);
        }
        match mode {
            SpaceCloudMigrationMode::Manual => {
                if !method.is_some_and(method_allowed) {
                    return Err(SpaceCloudMigrationError::AssertionMismatch);
                }
            }
            SpaceCloudMigrationMode::Automatic => {
                if source_serving != CloudServingState::UsableDegraded {
                    return Err(SpaceCloudMigrationError::SourceNotServing);
                }
            }
        }
        match free_space_assertion.free_space {
            DestinationFreeSpace::Unknown => {
                return Err(SpaceCloudMigrationError::FreeSpaceUnknown);
            }
            DestinationFreeSpace::Known { free_bytes } if free_bytes < inventory.total_bytes => {
                return Err(SpaceCloudMigrationError::InsufficientFreeSpace);
            }
            DestinationFreeSpace::Known { .. } => {}
        }
        if !migration_quota_within_limit(quota.used_bytes, quota.reserved_bytes, quota.limit_bytes)
        {
            return Err(SpaceCloudMigrationError::QuotaExceeded);
        }
        let generation = self.next_generation()?;
        self.state = MigrationState::Copying(ActiveMigration {
            migration_id,
            from,
            to,
            total_objects: inventory.total_objects,
            total_bytes: inventory.total_bytes,
            copied_objects: 0,
            copied_bytes: 0,
            fence_owner: self.owner,
            fence_epoch: snapshot.epoch,
            fence_policy_version: snapshot.policy_version,
        });
        self.last_migration_id = Some(migration_id);
        self.commit_record(operation_id, kind, generation, now);
        Ok(SpaceCloudMigrationOutcome::Applied {
            effects: vec![
                SpaceCloudMigrationEffect::RecordAudit {
                    kind: SpaceCloudMigrationAuditKind::Begun { mode },
                },
                SpaceCloudMigrationEffect::FreezeSpaceWrites {
                    space_id: self.space_id,
                },
                SpaceCloudMigrationEffect::StartCopy {
                    migration_id,
                    from,
                    to,
                },
                SpaceCloudMigrationEffect::NotifySpaceMembers {
                    kind: SpaceCloudMigrationNotificationKind::Begun,
                },
            ],
        })
    }
}

impl SpaceCloudStorage {
    /// Ghi tiến trình chép từ khẳng định broker: hai trục tăng đơn
    /// điệu, không vượt tổng; bằng cũ cả hai trục là `NoChange`
    /// không ghi/không tiêu hao định danh; đạt tổng không tự hoàn
    /// tất. Đường hệ thống nội bộ, chờ đổi email không chặn. Khẳng
    /// định lệch hàng rào epoch/`policy_version`/chủ bị từ chối —
    /// đường thoát là hủy + dọn + bắt đầu lại.
    ///
    /// # Errors
    ///
    /// [`SpaceCloudMigrationError`] theo thứ tự kiểm ở doc module.
    pub fn report_progress(
        &mut self,
        operation_id: SpaceCloudMigrationOperationId,
        snapshot: &SpaceCloudMigrationSnapshot,
        assertion: VerifiedMigrationProgressAssertion,
        policy: SpaceCloudMigrationPolicy,
        now: UnixSeconds,
    ) -> Result<SpaceCloudMigrationOutcome, SpaceCloudMigrationError> {
        self.check_preamble_and_owner(snapshot, policy, now)?;
        Self::check_account_authority(snapshot, AuthorityPath::Continue)?;
        Self::check_system_actor(snapshot)?;
        let kind = SpaceCloudMigrationFingerprintKind::Progress {
            migration_id: assertion.migration_id,
            owner: assertion.owner,
            from: assertion.from,
            to: assertion.to,
            epoch: assertion.epoch,
            policy_version: assertion.policy_version,
            copied_objects: assertion.copied_objects,
            copied_bytes: assertion.copied_bytes,
        };
        let is_retry = self.identify_retry(operation_id, &kind)?;
        let Some(active) = self.state.active() else {
            return Err(SpaceCloudMigrationError::InvalidPhase);
        };
        if assertion.migration_id != active.migration_id
            || assertion.space_id != self.space_id
            || assertion.owner != active.fence_owner
            || assertion.from != active.from
            || assertion.to != active.to
            || assertion.epoch != active.fence_epoch
            || assertion.policy_version != active.fence_policy_version
            || assertion.operation_id != operation_id
            || snapshot.epoch != active.fence_epoch
            || snapshot.policy_version != active.fence_policy_version
        {
            return Err(SpaceCloudMigrationError::AssertionMismatch);
        }
        self.check_assertion_window(assertion.observed_at, assertion.valid_until, policy, now)?;
        if is_retry {
            return self.retry_outcome();
        }
        if self.phase() != SpaceCloudMigrationPhase::Copying {
            return Err(SpaceCloudMigrationError::InvalidPhase);
        }
        if assertion.copied_objects > active.total_objects
            || assertion.copied_bytes > active.total_bytes
        {
            return Err(SpaceCloudMigrationError::ProgressExceedsTotal);
        }
        if assertion.copied_objects < active.copied_objects
            || assertion.copied_bytes < active.copied_bytes
        {
            return Err(SpaceCloudMigrationError::ProgressRegression);
        }
        if assertion.copied_objects == active.copied_objects
            && assertion.copied_bytes == active.copied_bytes
        {
            return Ok(SpaceCloudMigrationOutcome::NoChange);
        }
        let generation = self.next_generation()?;
        let mut updated = active;
        updated.copied_objects = assertion.copied_objects;
        updated.copied_bytes = assertion.copied_bytes;
        self.state = MigrationState::Copying(updated);
        self.commit_record(operation_id, kind, generation, now);
        Ok(audit_only_outcome(
            SpaceCloudMigrationAuditKind::ProgressRecorded,
        ))
    }

    /// Áp kết luận kiểm chứng broker ở `Copying`: chỉ `Verified` kèm
    /// chép đủ cả hai trục mới sang `Verified`; `Missing`/`Mismatch`
    /// sang `FailedCleanupPending` dọn bản đích dở, con trỏ giữ ở
    /// nguồn; `Unknown` bị từ chối không đổi trạng thái/không tiêu
    /// hao định danh. Đường hệ thống nội bộ, chờ đổi email không
    /// chặn.
    ///
    /// # Errors
    ///
    /// [`SpaceCloudMigrationError`] theo thứ tự kiểm ở doc module.
    pub fn verify(
        &mut self,
        operation_id: SpaceCloudMigrationOperationId,
        snapshot: &SpaceCloudMigrationSnapshot,
        assertion: VerifiedMigrationVerificationAssertion,
        policy: SpaceCloudMigrationPolicy,
        now: UnixSeconds,
    ) -> Result<SpaceCloudMigrationOutcome, SpaceCloudMigrationError> {
        self.check_preamble_and_owner(snapshot, policy, now)?;
        Self::check_account_authority(snapshot, AuthorityPath::Continue)?;
        Self::check_system_actor(snapshot)?;
        let (copied_objects, copied_bytes) = self.state.copied_pair();
        let kind = SpaceCloudMigrationFingerprintKind::Verify {
            migration_id: assertion.migration_id,
            owner: assertion.owner,
            from: assertion.from,
            to: assertion.to,
            epoch: assertion.epoch,
            policy_version: assertion.policy_version,
            conclusion: assertion.conclusion,
            copied_objects,
            copied_bytes,
        };
        let is_retry = self.identify_retry(operation_id, &kind)?;
        let Some(active) = self.state.active() else {
            return Err(SpaceCloudMigrationError::InvalidPhase);
        };
        if assertion.migration_id != active.migration_id
            || assertion.space_id != self.space_id
            || assertion.owner != active.fence_owner
            || assertion.from != active.from
            || assertion.to != active.to
            || assertion.epoch != active.fence_epoch
            || assertion.policy_version != active.fence_policy_version
            || assertion.operation_id != operation_id
            || snapshot.epoch != active.fence_epoch
            || snapshot.policy_version != active.fence_policy_version
        {
            return Err(SpaceCloudMigrationError::AssertionMismatch);
        }
        self.check_assertion_window(assertion.observed_at, assertion.valid_until, policy, now)?;
        if is_retry {
            return self.retry_outcome();
        }
        if self.phase() != SpaceCloudMigrationPhase::Copying {
            return Err(SpaceCloudMigrationError::InvalidPhase);
        }
        let generation = self.next_generation()?;
        match assertion.conclusion {
            MigrationVerificationConclusion::Unknown => {
                Err(SpaceCloudMigrationError::UnknownConclusion)
            }
            MigrationVerificationConclusion::Verified => {
                if active.copied_objects != active.total_objects
                    || active.copied_bytes != active.total_bytes
                {
                    return Err(SpaceCloudMigrationError::VerificationIncomplete);
                }
                self.state = MigrationState::Verified(active);
                self.commit_record(operation_id, kind, generation, now);
                Ok(audit_only_outcome(SpaceCloudMigrationAuditKind::Verified))
            }
            MigrationVerificationConclusion::Missing
            | MigrationVerificationConclusion::Mismatch => {
                let cause = if assertion.conclusion == MigrationVerificationConclusion::Missing {
                    MigrationFailureCause::VerificationMissing
                } else {
                    MigrationFailureCause::VerificationMismatch
                };
                self.state = MigrationState::FailedCleanupPending(active);
                self.commit_record(operation_id, kind, generation, now);
                Ok(failed_cleanup_outcome(active, cause))
            }
        }
    }

    /// Hủy lần chuyển trước commit (`Copying`/`Verified` →
    /// `AbortedCleanupPending` dọn bản đích dở, con trỏ giữ ở
    /// nguồn). Chủ hủy đòi máy chính tin cậy; hệ thống hủy là đường
    /// nội bộ. Chấp nhận ảnh chụp đã đổi epoch/`policy_version` —
    /// đây là đường thoát khi hàng rào đổi giữa chừng — nhưng chủ
    /// trong ảnh chụp vẫn phải là chủ của lần chuyển. Sau commit
    /// không hủy được.
    ///
    /// # Errors
    ///
    /// [`SpaceCloudMigrationError`] theo thứ tự kiểm ở doc module.
    pub fn abort(
        &mut self,
        operation_id: SpaceCloudMigrationOperationId,
        migration_id: SpaceCloudMigrationId,
        snapshot: &SpaceCloudMigrationSnapshot,
        by: MigrationAborter,
        policy: SpaceCloudMigrationPolicy,
        now: UnixSeconds,
    ) -> Result<SpaceCloudMigrationOutcome, SpaceCloudMigrationError> {
        self.check_preamble_and_owner(snapshot, policy, now)?;
        Self::check_account_authority(snapshot, AuthorityPath::Continue)?;
        let (actor, device_id) = match by {
            MigrationAborter::Owner => {
                let device = self.check_owner_primary(snapshot)?;
                (Some(self.owner), Some(device))
            }
            MigrationAborter::System => {
                Self::check_system_actor(snapshot)?;
                (None, None)
            }
        };
        let (from, to) = match self.state.active() {
            Some(active) => (active.from, active.to),
            None => (self.destination, self.destination),
        };
        let kind = SpaceCloudMigrationFingerprintKind::Abort {
            migration_id,
            by,
            owner: self.owner,
            actor,
            device_id,
            from,
            to,
            epoch: snapshot.epoch,
            policy_version: snapshot.policy_version,
        };
        let is_retry = self.identify_retry(operation_id, &kind)?;
        let Some(active) = self.state.active() else {
            return Err(SpaceCloudMigrationError::InvalidPhase);
        };
        if migration_id != active.migration_id {
            return Err(SpaceCloudMigrationError::AssertionMismatch);
        }
        if is_retry {
            return self.retry_outcome();
        }
        if !matches!(
            self.phase(),
            SpaceCloudMigrationPhase::Copying | SpaceCloudMigrationPhase::Verified
        ) {
            return Err(SpaceCloudMigrationError::InvalidPhase);
        }
        let generation = self.next_generation()?;
        self.state = MigrationState::AbortedCleanupPending(active);
        self.commit_record(operation_id, kind, generation, now);
        Ok(SpaceCloudMigrationOutcome::Applied {
            effects: vec![
                SpaceCloudMigrationEffect::RecordAudit {
                    kind: SpaceCloudMigrationAuditKind::Aborted { by },
                },
                SpaceCloudMigrationEffect::CleanupDestinationCopy {
                    migration_id: active.migration_id,
                    destination: active.to,
                },
                SpaceCloudMigrationEffect::NotifySpaceMembers {
                    kind: SpaceCloudMigrationNotificationKind::Aborted,
                },
            ],
        })
    }

    /// Quan sát nguồn/đích mất ủy quyền (hệ thống nội bộ, cấm
    /// endpoint người dùng; trạng thái phục vụ suy từ chính hai
    /// aggregate kết nối). Ở `Copying`/`Verified`: sang
    /// `FailedCleanupPending` dọn bản đích dở, không đổi con trỏ,
    /// không xóa nguồn. Đã chờ dọn: `NoChange` không ghi, nghĩa vụ
    /// dọn giữ nguyên. Cả hai còn phục vụ hoặc cặp/chủ lệch lần
    /// chuyển là quan sát không khớp, bị từ chối.
    ///
    /// # Errors
    ///
    /// [`SpaceCloudMigrationError`] theo thứ tự kiểm ở doc module.
    #[allow(clippy::too_many_arguments)]
    pub fn observe_authorization_lost(
        &mut self,
        operation_id: SpaceCloudMigrationOperationId,
        migration_id: SpaceCloudMigrationId,
        snapshot: &SpaceCloudMigrationSnapshot,
        source_connection: &AccountCloudConnection,
        destination_connection: &AccountCloudConnection,
        policy: SpaceCloudMigrationPolicy,
        now: UnixSeconds,
    ) -> Result<SpaceCloudMigrationOutcome, SpaceCloudMigrationError> {
        self.check_preamble_and_owner(snapshot, policy, now)?;
        Self::check_account_authority(snapshot, AuthorityPath::Continue)?;
        Self::check_system_actor(snapshot)?;
        let source_locked =
            connection_serving_state(source_connection) == CloudServingState::LockedCloud;
        let destination_locked =
            connection_serving_state(destination_connection) == CloudServingState::LockedCloud;
        let side = match (source_locked, destination_locked) {
            (true, true) => Some(MigrationAuthorizationLostSide::Both),
            (true, false) => Some(MigrationAuthorizationLostSide::Source),
            (false, true) => Some(MigrationAuthorizationLostSide::Destination),
            (false, false) => None,
        };
        let (from, to) = match self.state.active() {
            Some(active) => (active.from, active.to),
            None => (self.destination, self.destination),
        };
        let kind = SpaceCloudMigrationFingerprintKind::ObserveAuthorizationLost {
            migration_id,
            owner: self.owner,
            from,
            to,
            epoch: snapshot.epoch,
            policy_version: snapshot.policy_version,
            side,
        };
        let is_retry = self.identify_retry(operation_id, &kind)?;
        let Some(active) = self.state.active() else {
            return Err(SpaceCloudMigrationError::InvalidPhase);
        };
        if migration_id != active.migration_id
            || SpaceCloudDestination::of_connection(source_connection) != active.from
            || SpaceCloudDestination::of_connection(destination_connection) != active.to
            || source_connection.owner() != self.owner
            || destination_connection.owner() != self.owner
        {
            return Err(SpaceCloudMigrationError::ObservationMismatch);
        }
        if is_retry {
            return self.retry_outcome();
        }
        let Some(side) = side else {
            return Err(SpaceCloudMigrationError::ObservationMismatch);
        };
        if self.phase().cleanup_pending() {
            return Ok(SpaceCloudMigrationOutcome::NoChange);
        }
        let generation = self.next_generation()?;
        let cause = MigrationFailureCause::AuthorizationLost { side };
        self.state = MigrationState::FailedCleanupPending(active);
        self.commit_record(operation_id, kind, generation, now);
        Ok(failed_cleanup_outcome(active, cause))
    }

    /// Quan sát TTL miễn trừ quota của bản sao di chuyển hết hạn (hệ
    /// thống nội bộ, cấm endpoint người dùng; khẳng định mint từ
    /// đúng mục quota `Held` trong cùng giao dịch). Hết TTL **không
    /// tự xóa** bản sao phía provider và không giải phóng quota: pha
    /// của lần chuyển quyết định phía dọn.
    ///
    /// - `Copying`/`Verified` tại/sau `held_at + TTL` (hết hạn tại
    ///   đúng mốc, so trên `i128`): sang `FailedCleanupPending`,
    ///   hiệu ứng đúng thứ tự audit
    ///   `Failed{ExemptionExpired}` → `CleanupDestinationCopy` đích
    ///   → thông báo `Failed{ExemptionExpired}`; con trỏ giữ ở
    ///   nguồn, ghi vẫn đóng băng, quota vẫn `Held` tới dọn
    ///   `Confirmed` terminal.
    /// - Đã `FailedCleanupPending`/`AbortedCleanupPending`: `NoChange`
    ///   không ghi fingerprint/không hiệu ứng lần hai (nghĩa vụ dọn
    ///   bản đích đã treo và đến hạn ngay, không chờ TTL).
    /// - `SourceCleanupPending` (commit tuyến tính hóa trước quan
    ///   sát hết hạn): `NoChange`, chỉ dọn bản nguồn theo nghĩa vụ
    ///   đã phát, không xóa bản đích đang sống.
    /// - `Idle` mà khẳng định trình mục `Held`: từ chối fail-closed.
    /// - Chưa tới deadline: từ chối, không đổi trạng thái. Race với
    ///   commit theo tuyến tính hóa: quan sát hết hạn ghi trước thì
    ///   commit sau bị từ chối vì pha đã chờ dọn; commit ghi trước
    ///   thì quan sát hết hạn là `NoChange` ở trên.
    ///
    /// Tài khoản `Inactive` vẫn quan sát/dọn được; hạn chế
    /// `Unknown`, trạng thái tài khoản `Unknown`, actor người dùng
    /// và ảnh chụp lệch space/chủ đều fail-closed. Ảnh chụp đã đổi
    /// epoch/`policy_version` so hàng rào vẫn quan sát được như
    /// hủy/dọn (khẳng định gắn exact hàng rào lần chuyển), để hết
    /// TTL không kẹt sau khi hàng rào đổi. Thử lại exact
    /// thao tác cuối nhận `AlreadyApplied` sau khẳng định tươi khớp
    /// mọi trục fingerprint (trừ cửa sổ tươi); cùng định danh khác
    /// trục là xung đột; đồng hồ lùi bị từ chối kể cả thử lại.
    ///
    /// # Errors
    ///
    /// [`SpaceCloudMigrationError`] theo thứ tự kiểm ở doc module.
    pub fn observe_copy_exemption_expiry(
        &mut self,
        operation_id: SpaceCloudMigrationOperationId,
        snapshot: &SpaceCloudMigrationSnapshot,
        assertion: VerifiedCopyExemptionExpiryAssertion,
        policy: SpaceCloudMigrationPolicy,
        now: UnixSeconds,
    ) -> Result<SpaceCloudMigrationOutcome, SpaceCloudMigrationError> {
        self.check_preamble_and_owner(snapshot, policy, now)?;
        Self::check_account_authority(snapshot, AuthorityPath::Continue)?;
        Self::check_system_actor(snapshot)?;
        let kind = SpaceCloudMigrationFingerprintKind::ObserveCopyExemptionExpiry {
            migration_id: assertion.migration_id,
            space_id: assertion.space_id,
            owner: assertion.owner,
            from: assertion.from,
            to: assertion.to,
            epoch: assertion.epoch,
            policy_version: assertion.policy_version,
            total_bytes: assertion.total_bytes,
            held_at: assertion.held_at,
        };
        let is_retry = self.identify_retry(operation_id, &kind)?;
        let Some(active) = self.state.active() else {
            // Idle + mục Held trình vào: không lần chuyển nào để
            // thất bại/dọn, fail-closed thay vì NoChange nuốt nghĩa vụ.
            return Err(SpaceCloudMigrationError::InvalidPhase);
        };
        if assertion.migration_id != active.migration_id
            || assertion.space_id != self.space_id
            || assertion.owner != active.fence_owner
            || assertion.from != active.from
            || assertion.to != active.to
            || assertion.epoch != active.fence_epoch
            || assertion.policy_version != active.fence_policy_version
            || assertion.total_bytes != active.total_bytes
            || assertion.operation_id != operation_id
            || assertion.held_at < self.created_at
            || assertion.held_at > self.last_event_at
        {
            return Err(SpaceCloudMigrationError::AssertionMismatch);
        }
        self.check_assertion_window(assertion.observed_at, assertion.valid_until, policy, now)?;
        if is_retry {
            return self.retry_outcome();
        }
        if !crate::quota_ledger::migration_exemption_expired(assertion.held_at, now) {
            return Err(SpaceCloudMigrationError::ObservationMismatch);
        }
        match self.phase() {
            SpaceCloudMigrationPhase::Copying | SpaceCloudMigrationPhase::Verified => {
                let generation = self.next_generation()?;
                self.state = MigrationState::FailedCleanupPending(active);
                self.commit_record(operation_id, kind, generation, now);
                Ok(failed_cleanup_outcome(
                    active,
                    MigrationFailureCause::ExemptionExpired,
                ))
            }
            SpaceCloudMigrationPhase::FailedCleanupPending
            | SpaceCloudMigrationPhase::AbortedCleanupPending
            | SpaceCloudMigrationPhase::SourceCleanupPending => {
                Ok(SpaceCloudMigrationOutcome::NoChange)
            }
            SpaceCloudMigrationPhase::Idle => Err(SpaceCloudMigrationError::InvalidPhase),
        }
    }
}

impl SpaceCloudStorage {
    /// Commit lần chuyển đã kiểm chứng (`Verified` →
    /// `SourceCleanupPending`): ảnh chụp tươi khớp chủ/epoch/
    /// `policy_version` hàng rào, vòng đời đủ điều kiện, đích còn
    /// `Usable` thuộc chủ; đổi con trỏ sang đích và phát nghĩa vụ
    /// dọn bản nguồn đúng một lần. Chủ trên máy chính hoặc hệ thống
    /// nội bộ đều commit được; chờ đổi email chặn commit fail-closed
    /// chờ Smith. Sau commit không hủy được.
    ///
    /// # Errors
    ///
    /// [`SpaceCloudMigrationError`] theo thứ tự kiểm ở doc module.
    #[allow(clippy::too_many_arguments)]
    pub fn commit(
        &mut self,
        operation_id: SpaceCloudMigrationOperationId,
        migration_id: SpaceCloudMigrationId,
        snapshot: &SpaceCloudMigrationSnapshot,
        destination_connection: &AccountCloudConnection,
        policy: SpaceCloudMigrationPolicy,
        now: UnixSeconds,
    ) -> Result<SpaceCloudMigrationOutcome, SpaceCloudMigrationError> {
        self.check_preamble_and_owner(snapshot, policy, now)?;
        Self::check_account_authority(snapshot, AuthorityPath::BeginOrCommit)?;
        let (actor, device_id) = match snapshot.actor {
            None => (None, None),
            Some(_) => {
                let device = self.check_owner_primary(snapshot)?;
                (Some(self.owner), Some(device))
            }
        };
        Self::check_lifecycle_eligible(snapshot)?;
        let (from, to) = match self.state.active() {
            Some(active) => (active.from, active.to),
            None => (
                self.destination,
                SpaceCloudDestination::of_connection(destination_connection),
            ),
        };
        let destination_serving = connection_serving_state(destination_connection);
        let kind = SpaceCloudMigrationFingerprintKind::Commit {
            migration_id,
            owner: self.owner,
            actor,
            device_id,
            from,
            to,
            destination_owner: destination_connection.owner(),
            destination_provider: destination_connection.provider(),
            destination_provider_account_ref: destination_connection.provider_account_ref(),
            destination_oauth_scope_binding: destination_connection.oauth_scope_binding(),
            destination_serving,
            epoch: snapshot.epoch,
            policy_version: snapshot.policy_version,
        };
        let is_retry = self.identify_retry(operation_id, &kind)?;
        let Some(active) = self.state.active() else {
            return Err(SpaceCloudMigrationError::InvalidPhase);
        };
        if migration_id != active.migration_id
            || snapshot.epoch != active.fence_epoch
            || snapshot.policy_version != active.fence_policy_version
            || SpaceCloudDestination::of_connection(destination_connection) != active.to
        {
            return Err(SpaceCloudMigrationError::AssertionMismatch);
        }
        if is_retry {
            return self.retry_outcome();
        }
        if self.phase() != SpaceCloudMigrationPhase::Verified {
            return Err(SpaceCloudMigrationError::InvalidPhase);
        }
        if destination_connection.owner() != self.owner {
            return Err(SpaceCloudMigrationError::DestinationMismatch);
        }
        if destination_connection.provider() == CloudProvider::Unknown {
            return Err(SpaceCloudMigrationError::UnsupportedProvider);
        }
        if destination_serving != CloudServingState::Usable {
            return Err(SpaceCloudMigrationError::DestinationNotUsable);
        }
        let generation = self.next_generation()?;
        self.destination = active.to;
        self.state = MigrationState::SourceCleanupPending(active);
        self.commit_record(operation_id, kind, generation, now);
        Ok(SpaceCloudMigrationOutcome::Applied {
            effects: vec![
                SpaceCloudMigrationEffect::RecordAudit {
                    kind: SpaceCloudMigrationAuditKind::Committed,
                },
                SpaceCloudMigrationEffect::RepointSpaceDestination {
                    from: active.from,
                    to: active.to,
                },
                SpaceCloudMigrationEffect::CleanupSourceCopy {
                    migration_id: active.migration_id,
                    source: active.from,
                },
                SpaceCloudMigrationEffect::NotifySpaceMembers {
                    kind: SpaceCloudMigrationNotificationKind::Committed,
                },
            ],
        })
    }

    /// Áp kết luận dọn broker ở pha chờ dọn: chỉ `Confirmed` đúng
    /// kết nối/đúng loại mới terminal hóa về `Idle` (thất bại/hủy về
    /// nguồn, hoàn tất ở đích) và mở băng ghi;
    /// `AuthorizationLost` ghi nhận lần dọn không thực hiện được,
    /// giữ nguyên pha + nghĩa vụ; `Unknown` bị từ chối không đổi
    /// trạng thái/không tiêu hao định danh. Đường hệ thống nội bộ,
    /// chờ đổi email không chặn; khẳng định gắn exact hàng rào lần
    /// chuyển kể cả khi ảnh chụp đã đổi epoch/`policy_version`.
    ///
    /// # Errors
    ///
    /// [`SpaceCloudMigrationError`] theo thứ tự kiểm ở doc module.
    pub fn confirm_cleanup(
        &mut self,
        operation_id: SpaceCloudMigrationOperationId,
        snapshot: &SpaceCloudMigrationSnapshot,
        assertion: VerifiedMigrationCleanupAssertion,
        policy: SpaceCloudMigrationPolicy,
        now: UnixSeconds,
    ) -> Result<SpaceCloudMigrationOutcome, SpaceCloudMigrationError> {
        self.check_preamble_and_owner(snapshot, policy, now)?;
        Self::check_account_authority(snapshot, AuthorityPath::Continue)?;
        Self::check_system_actor(snapshot)?;
        let kind = SpaceCloudMigrationFingerprintKind::ConfirmCleanup {
            migration_id: assertion.migration_id,
            owner: assertion.owner,
            from: assertion.from,
            to: assertion.to,
            epoch: assertion.epoch,
            policy_version: assertion.policy_version,
            cleanup_destination: assertion.cleanup_destination,
            cleanup_kind: assertion.cleanup_kind,
            conclusion: assertion.conclusion,
        };
        let is_retry = self.identify_retry(operation_id, &kind)?;
        let Some(active) = self.state.active() else {
            // Thử lại exact xác nhận dọn terminal: không còn lần
            // chuyển đang chạy, gắn kết đối chiếu fingerprint thao
            // tác cuối (kind dựng từ chính khẳng định) + space/chủ.
            if is_retry
                && assertion.space_id == self.space_id
                && assertion.owner == self.owner
                && assertion.operation_id == operation_id
            {
                self.check_assertion_window(
                    assertion.observed_at,
                    assertion.valid_until,
                    policy,
                    now,
                )?;
                return self.retry_outcome();
            }
            return Err(SpaceCloudMigrationError::InvalidPhase);
        };
        if assertion.migration_id != active.migration_id
            || assertion.space_id != self.space_id
            || assertion.owner != active.fence_owner
            || assertion.from != active.from
            || assertion.to != active.to
            || assertion.epoch != active.fence_epoch
            || assertion.policy_version != active.fence_policy_version
            || assertion.operation_id != operation_id
        {
            return Err(SpaceCloudMigrationError::AssertionMismatch);
        }
        self.check_assertion_window(assertion.observed_at, assertion.valid_until, policy, now)?;
        if is_retry {
            return self.retry_outcome();
        }
        let Some(obligation) = self.cleanup_obligation() else {
            return Err(SpaceCloudMigrationError::InvalidPhase);
        };
        let obligation_kind = obligation.kind();
        let obligation_destination = obligation.destination();
        if assertion.cleanup_kind != obligation_kind
            || assertion.cleanup_destination != obligation_destination
        {
            return Err(SpaceCloudMigrationError::CleanupMismatch);
        }
        let generation = self.next_generation()?;
        match assertion.conclusion {
            MigrationCleanupConclusion::Unknown => Err(SpaceCloudMigrationError::UnknownConclusion),
            MigrationCleanupConclusion::AuthorizationLost => {
                self.commit_record(operation_id, kind, generation, now);
                Ok(audit_only_outcome(
                    SpaceCloudMigrationAuditKind::CleanupAuthorizationLost {
                        kind: obligation_kind,
                    },
                ))
            }
            MigrationCleanupConclusion::Confirmed => {
                let completed = obligation_kind == MigrationCleanupKind::SourceCopy;
                self.state = MigrationState::Idle;
                self.commit_record(operation_id, kind, generation, now);
                let mut effects = vec![
                    SpaceCloudMigrationEffect::RecordAudit {
                        kind: SpaceCloudMigrationAuditKind::CleanupConfirmed {
                            kind: obligation_kind,
                        },
                    },
                    SpaceCloudMigrationEffect::UnfreezeSpaceWrites {
                        space_id: self.space_id,
                    },
                ];
                if completed {
                    effects.push(SpaceCloudMigrationEffect::NotifySpaceMembers {
                        kind: SpaceCloudMigrationNotificationKind::Completed,
                    });
                }
                Ok(SpaceCloudMigrationOutcome::Applied { effects })
            }
        }
    }

    /// Quan sát commit chuyển chủ của vòng đời FR-15 khi đang `Idle`:
    /// khẳng định exact space/chủ cũ/chủ mới/đích mới/epoch/
    /// `policy_version` hậu commit/thao tác, đích thuộc chủ mới,
    /// provider đóng, phục vụ `Usable`/`UsableDegraded`, tài khoản
    /// chủ mới `Active` + hạn chế `None` + vòng đời hậu commit
    /// `Open` không thành viên: `DraftOrInvited` hoặc `Locked(Cloud)`
    /// do vượt quota từ chính lần commit, suy bằng
    /// [`SpaceCloudMigrationSnapshot::from_verified_transfer_lifecycle`].
    /// Không dùng điều kiện bắt đầu/commit chuyển cloud thông thường; đổi chủ +
    /// con trỏ, **không** hiệu ứng audit/thông báo trùng vòng đời.
    /// Đang chuyển cloud thì đóng băng ghi đã chặn chuyển chủ, quan
    /// sát ở pha khác `Idle` bị từ chối.
    ///
    /// # Errors
    ///
    /// [`SpaceCloudMigrationError`] theo thứ tự kiểm ở doc module.
    #[allow(clippy::too_many_arguments)]
    pub fn observe_ownership_transfer_commit(
        &mut self,
        operation_id: SpaceCloudMigrationOperationId,
        snapshot: &SpaceCloudMigrationSnapshot,
        assertion: VerifiedOwnershipTransferCommitAssertion,
        new_destination_connection: &AccountCloudConnection,
        policy: SpaceCloudMigrationPolicy,
        now: UnixSeconds,
    ) -> Result<SpaceCloudMigrationOutcome, SpaceCloudMigrationError> {
        self.check_preamble(snapshot, policy, now)?;
        Self::check_account_authority(snapshot, AuthorityPath::ObserveTransfer)?;
        Self::check_system_actor(snapshot)?;
        Self::check_transfer_postcommit_eligible(snapshot)?;
        let new_destination = SpaceCloudDestination::of_connection(new_destination_connection);
        let serving = connection_serving_state(new_destination_connection);
        let kind = SpaceCloudMigrationFingerprintKind::ObserveOwnershipTransfer {
            old_owner: assertion.old_owner,
            new_owner: assertion.new_owner,
            new_destination: assertion.new_destination,
            destination_owner: new_destination_connection.owner(),
            provider: new_destination_connection.provider(),
            provider_account_ref: new_destination_connection.provider_account_ref(),
            oauth_scope_binding: new_destination_connection.oauth_scope_binding(),
            serving,
            epoch: assertion.epoch,
            policy_version: assertion.policy_version,
        };
        let is_retry = self.identify_retry(operation_id, &kind)?;
        if assertion.space_id != self.space_id
            || snapshot
                .transfer_postcommit
                .as_ref()
                .is_none_or(|e| e.former_owner != assertion.old_owner)
            || (assertion.old_owner != self.owner
                && !(is_retry && assertion.new_owner == self.owner))
            || assertion.new_owner != snapshot.owner
            || assertion.new_destination != new_destination
            || assertion.epoch != snapshot.epoch
            || assertion.policy_version != snapshot.policy_version
            || assertion.operation_id != operation_id
        {
            return Err(SpaceCloudMigrationError::AssertionMismatch);
        }
        self.check_assertion_window(assertion.observed_at, assertion.valid_until, policy, now)?;
        if is_retry {
            return self.retry_outcome();
        }
        if self.phase() != SpaceCloudMigrationPhase::Idle {
            return Err(SpaceCloudMigrationError::InvalidPhase);
        }
        if assertion.new_owner == assertion.old_owner
            || new_destination_connection.owner() != assertion.new_owner
        {
            return Err(SpaceCloudMigrationError::DestinationMismatch);
        }
        if new_destination_connection.provider() == CloudProvider::Unknown {
            return Err(SpaceCloudMigrationError::UnsupportedProvider);
        }
        if serving == CloudServingState::LockedCloud {
            return Err(SpaceCloudMigrationError::DestinationNotUsable);
        }
        let generation = self.next_generation()?;
        self.owner = assertion.new_owner;
        self.destination = new_destination;
        self.commit_record(operation_id, kind, generation, now);
        Ok(SpaceCloudMigrationOutcome::Applied {
            effects: Vec::new(),
        })
    }
}

/// Bản ghi lưu trữ phẳng của aggregate: trường lần chuyển tách
/// `Option` để bản ghi hỏng (ví dụ `Idle` còn nghĩa vụ dọn,
/// `Verified` chép chưa đủ, con trỏ lệch pha) biểu diễn được và bị
/// `SpaceCloudStorage::rehydrate` từ chối. Không
/// `Clone`/`Copy`/`Default`/`Serialize`, `Debug` đã che.
pub struct SpaceCloudStorageRecord {
    space_id: SpaceId,
    owner: AccountId,
    destination: SpaceCloudDestination,
    phase: SpaceCloudMigrationPhase,
    migration_id: Option<SpaceCloudMigrationId>,
    from: Option<SpaceCloudDestination>,
    to: Option<SpaceCloudDestination>,
    total_objects: Option<u64>,
    total_bytes: Option<u64>,
    copied_objects: Option<u64>,
    copied_bytes: Option<u64>,
    fence_owner: Option<AccountId>,
    fence_epoch: Option<Epoch>,
    fence_policy_version: Option<PolicyVersion>,
    last_migration_id: Option<SpaceCloudMigrationId>,
    created_at: UnixSeconds,
    generation: u64,
    last_event_at: UnixSeconds,
    last_operation: Option<SpaceCloudMigrationLastOperation>,
}

impl SpaceCloudStorageRecord {
    /// Dựng bản ghi từ một hàng CSDL. Tính nhất quán kiểm ở
    /// `SpaceCloudStorage::rehydrate`, không ở đây.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_storage(
        space_id: SpaceId,
        owner: AccountId,
        destination: SpaceCloudDestination,
        phase: SpaceCloudMigrationPhase,
        migration_id: Option<SpaceCloudMigrationId>,
        from: Option<SpaceCloudDestination>,
        to: Option<SpaceCloudDestination>,
        total_objects: Option<u64>,
        total_bytes: Option<u64>,
        copied_objects: Option<u64>,
        copied_bytes: Option<u64>,
        fence_owner: Option<AccountId>,
        fence_epoch: Option<Epoch>,
        fence_policy_version: Option<PolicyVersion>,
        last_migration_id: Option<SpaceCloudMigrationId>,
        created_at: UnixSeconds,
        generation: u64,
        last_event_at: UnixSeconds,
        last_operation: Option<SpaceCloudMigrationLastOperation>,
    ) -> Self {
        Self {
            space_id,
            owner,
            destination,
            phase,
            migration_id,
            from,
            to,
            total_objects,
            total_bytes,
            copied_objects,
            copied_bytes,
            fence_owner,
            fence_epoch,
            fence_policy_version,
            last_migration_id,
            created_at,
            generation,
            last_event_at,
            last_operation,
        }
    }

    #[must_use]
    pub const fn space_id(&self) -> SpaceId {
        self.space_id
    }

    #[must_use]
    pub const fn owner(&self) -> AccountId {
        self.owner
    }

    #[must_use]
    pub const fn destination(&self) -> SpaceCloudDestination {
        self.destination
    }

    #[must_use]
    pub const fn phase(&self) -> SpaceCloudMigrationPhase {
        self.phase
    }

    #[must_use]
    pub const fn migration_id(&self) -> Option<SpaceCloudMigrationId> {
        self.migration_id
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
    pub const fn last_operation(&self) -> Option<&SpaceCloudMigrationLastOperation> {
        self.last_operation.as_ref()
    }
}

impl SpaceCloudStorage {
    /// Bản ghi để tầng lưu trữ ghi CSDL trong cùng giao dịch/CAS
    /// `generation` với hiệu ứng + con trỏ đích hàng space. Không
    /// dùng để sao chép/cache aggregate qua request.
    #[must_use]
    pub fn to_record(&self) -> SpaceCloudStorageRecord {
        let active = self.state.active();
        SpaceCloudStorageRecord {
            space_id: self.space_id,
            owner: self.owner,
            destination: self.destination,
            phase: self.phase(),
            migration_id: active.map(|a| a.migration_id),
            from: active.map(|a| a.from),
            to: active.map(|a| a.to),
            total_objects: active.map(|a| a.total_objects),
            total_bytes: active.map(|a| a.total_bytes),
            copied_objects: active.map(|a| a.copied_objects),
            copied_bytes: active.map(|a| a.copied_bytes),
            fence_owner: active.map(|a| a.fence_owner),
            fence_epoch: active.map(|a| a.fence_epoch),
            fence_policy_version: active.map(|a| a.fence_policy_version),
            last_migration_id: self.last_migration_id,
            created_at: self.created_at,
            generation: self.generation,
            last_event_at: self.last_event_at,
            last_operation: Some(copy_last_operation(&self.last_operation)),
        }
    }

    /// Dựng lại aggregate từ bản ghi CSDL, đối chiếu hàng rào kỳ vọng
    /// độc lập (space, chủ, con trỏ hiện tại, `generation`) và kiểm bản
    /// ghi bất khả thi fail-closed. Chính sách chỉ kiểm hợp lệ nội
    /// tại (dương), không phán lịch sử: đổi trần cửa sổ không làm
    /// bản ghi cũ không dựng lại được.
    ///
    /// - hàng rào khớp bản ghi exact, lệch là `SnapshotMismatch`;
    /// - `generation` >= 1, `created_at <= last_event_at`, hình dạng
    ///   pha nhất quán (`Idle` không trường lần chuyển/nghĩa vụ; pha
    ///   đang chạy đủ trường, nguồn khác đích, hàng rào chủ = chủ,
    ///   chép không vượt tổng, `Verified`/`SourceCleanupPending`
    ///   chép đủ hai trục, con trỏ ở nguồn trước commit/ở đích sau
    ///   commit, định danh chuyển cuối = lần chuyển đang chạy);
    /// - thao tác cuối tồn tại, `recorded_at = last_event_at` không
    ///   trước `created_at`, fingerprint pha/con trỏ/tiến trình kết
    ///   quả khớp bản ghi exact, `generation` kết quả = nền + 1
    ///   checked và bằng exact `generation` bản ghi;
    /// - cặp (pha, loại thao tác cuối, trục bằng chứng) đạt được theo
    ///   ma trận chuyển trạng thái và sàn `generation` theo số ghi
    ///   tối thiểu của lịch sử ngắn nhất tới thao tác cuối đó
    ///   (genesis 1; bắt đầu/quan sát chuyển chủ 2; tiến trình/kiểm
    ///   chứng/hủy/mất ủy quyền/quan sát hết TTL 3; commit/dọn bản
    ///   đích dở 4; dọn bản nguồn 5; đã chép khác 0 cộng thêm một ghi
    ///   tiến trình vào sàn của kiểm chứng/hủy/mất ủy quyền/hết
    ///   TTL/commit/dọn `AuthorizationLost`, quan sát chuyển chủ còn
    ///   dấu lần chuyển trước sàn 5). Fingerprint quan sát hết TTL chỉ
    ///   hợp lệ ở `FailedCleanupPending` khớp lần chuyển đang chạy
    ///   với `recorded_at >= held_at + TTL` (so trên `i128`) và
    ///   `generation` kết quả khớp exact; bản ghi cũ không mang
    ///   fingerprint này dựng lại như cũ. Sàn không chứng minh toàn
    ///   bộ lịch sử ngoài số ghi tối thiểu đó.
    ///
    /// # Errors
    ///
    /// [`SpaceCloudMigrationError::SnapshotMismatch`] khi hàng rào kỳ
    /// vọng lệch; [`SpaceCloudMigrationError::InvalidPolicy`] khi
    /// chính sách không dương; [`SpaceCloudMigrationError::InvalidRecord`]
    /// khi bất biến bản ghi vỡ.
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) fn rehydrate(
        record: SpaceCloudStorageRecord,
        expected: &ExpectedSpaceCloudStorageBinding,
        policy: SpaceCloudMigrationPolicy,
    ) -> Result<Self, SpaceCloudMigrationError> {
        policy.validate()?;
        if record.space_id != expected.space_id
            || record.owner != expected.owner
            || record.destination != expected.destination
            || record.generation != expected.generation
        {
            return Err(SpaceCloudMigrationError::SnapshotMismatch);
        }
        let invalid = SpaceCloudMigrationError::InvalidRecord;
        if record.generation == 0 || record.created_at > record.last_event_at {
            return Err(invalid);
        }
        let active = match record.phase {
            SpaceCloudMigrationPhase::Idle => {
                if record.migration_id.is_some()
                    || record.from.is_some()
                    || record.to.is_some()
                    || record.total_objects.is_some()
                    || record.total_bytes.is_some()
                    || record.copied_objects.is_some()
                    || record.copied_bytes.is_some()
                    || record.fence_owner.is_some()
                    || record.fence_epoch.is_some()
                    || record.fence_policy_version.is_some()
                {
                    return Err(invalid);
                }
                None
            }
            phase => {
                let (
                    Some(migration_id),
                    Some(from),
                    Some(to),
                    Some(total_objects),
                    Some(total_bytes),
                    Some(copied_objects),
                    Some(copied_bytes),
                    Some(fence_owner),
                    Some(fence_epoch),
                    Some(fence_policy_version),
                ) = (
                    record.migration_id,
                    record.from,
                    record.to,
                    record.total_objects,
                    record.total_bytes,
                    record.copied_objects,
                    record.copied_bytes,
                    record.fence_owner,
                    record.fence_epoch,
                    record.fence_policy_version,
                )
                else {
                    return Err(invalid);
                };
                if from == to
                    || to.cloud_connection_id == from.cloud_connection_id
                    || to.storage_connection_id == from.storage_connection_id
                    || fence_owner != record.owner
                    || copied_objects > total_objects
                    || copied_bytes > total_bytes
                    || record.last_migration_id != Some(migration_id)
                {
                    return Err(invalid);
                }
                let pointer_ok = match phase {
                    SpaceCloudMigrationPhase::Copying
                    | SpaceCloudMigrationPhase::Verified
                    | SpaceCloudMigrationPhase::FailedCleanupPending
                    | SpaceCloudMigrationPhase::AbortedCleanupPending => record.destination == from,
                    SpaceCloudMigrationPhase::SourceCleanupPending => record.destination == to,
                    SpaceCloudMigrationPhase::Idle => unreachable!("phase checked"),
                };
                let copied_full = copied_objects == total_objects && copied_bytes == total_bytes;
                if !pointer_ok
                    || (matches!(
                        phase,
                        SpaceCloudMigrationPhase::Verified
                            | SpaceCloudMigrationPhase::SourceCleanupPending
                    ) && !copied_full)
                {
                    return Err(invalid);
                }
                Some(ActiveMigration {
                    migration_id,
                    from,
                    to,
                    total_objects,
                    total_bytes,
                    copied_objects,
                    copied_bytes,
                    fence_owner,
                    fence_epoch,
                    fence_policy_version,
                })
            }
        };
        let Some(last) = record.last_operation else {
            return Err(invalid);
        };
        if last.recorded_at != record.last_event_at || last.recorded_at < record.created_at {
            return Err(invalid);
        }
        let fingerprint = &last.fingerprint;
        let (copied_objects, copied_bytes) =
            active.map_or((0, 0), |a| (a.copied_objects, a.copied_bytes));
        if fingerprint.resulting_phase != record.phase
            || fingerprint.resulting_destination != record.destination
            || fingerprint.resulting_copied_objects != copied_objects
            || fingerprint.resulting_copied_bytes != copied_bytes
            || fingerprint.base_generation.checked_add(1) != Some(fingerprint.resulting_generation)
            || fingerprint.resulting_generation != record.generation
        {
            return Err(invalid);
        }
        let floor = recorded_floor(
            &fingerprint.kind,
            record.space_id,
            record.phase,
            record.owner,
            record.destination,
            active,
            record.last_migration_id,
            record.generation,
            last.recorded_at,
            record.created_at,
        )
        .ok_or(invalid)?;
        if record.generation < floor {
            return Err(invalid);
        }
        let state = match (record.phase, active) {
            (SpaceCloudMigrationPhase::Idle, None) => MigrationState::Idle,
            (SpaceCloudMigrationPhase::Copying, Some(a)) => MigrationState::Copying(a),
            (SpaceCloudMigrationPhase::Verified, Some(a)) => MigrationState::Verified(a),
            (SpaceCloudMigrationPhase::FailedCleanupPending, Some(a)) => {
                MigrationState::FailedCleanupPending(a)
            }
            (SpaceCloudMigrationPhase::AbortedCleanupPending, Some(a)) => {
                MigrationState::AbortedCleanupPending(a)
            }
            (SpaceCloudMigrationPhase::SourceCleanupPending, Some(a)) => {
                MigrationState::SourceCleanupPending(a)
            }
            _ => return Err(invalid),
        };
        Ok(Self {
            space_id: record.space_id,
            owner: record.owner,
            destination: record.destination,
            state,
            last_migration_id: record.last_migration_id,
            created_at: record.created_at,
            generation: record.generation,
            last_event_at: record.last_event_at,
            last_operation: last,
        })
    }
}

/// Sàn `generation` + tính đạt được của cặp (loại thao tác cuối, pha,
/// trục bằng chứng): `None` là cặp không đạt được/bản ghi mâu thuẫn.
/// Sàn là số lần ghi tối thiểu của lịch sử ngắn nhất tới đúng thao
/// tác cuối đó (genesis tính 1); caller đã đòi `generation` kết quả
/// của fingerprint bằng exact `generation` bản ghi nên sàn xét đúng
/// `generation` của thao tác cuối.
#[allow(clippy::too_many_arguments)]
fn recorded_floor(
    kind: &SpaceCloudMigrationFingerprintKind,
    space_id: SpaceId,
    phase: SpaceCloudMigrationPhase,
    owner: AccountId,
    destination: SpaceCloudDestination,
    active: Option<ActiveMigration>,
    last_migration_id: Option<SpaceCloudMigrationId>,
    generation: u64,
    recorded_at: UnixSeconds,
    created_at: UnixSeconds,
) -> Option<u64> {
    use SpaceCloudMigrationFingerprintKind as Kind;
    use SpaceCloudMigrationPhase as Phase;
    // Trục lần chuyển đang chạy khớp fingerprint exact.
    let active_matches = |migration_id: SpaceCloudMigrationId,
                          kind_owner: AccountId,
                          from: SpaceCloudDestination,
                          to: SpaceCloudDestination|
     -> Option<ActiveMigration> {
        let a = active?;
        (a.migration_id == migration_id
            && kind_owner == owner
            && a.fence_owner == owner
            && a.from == from
            && a.to == to
            && last_migration_id == Some(migration_id))
        .then_some(a)
    };
    // Hàng rào lần chuyển khớp epoch/policy của fingerprint exact.
    let fence_matches = |a: &ActiveMigration, epoch: &Epoch, policy_version: &PolicyVersion| {
        a.fence_epoch == *epoch && a.fence_policy_version == *policy_version
    };
    // Đã chép khác 0 đòi ít nhất một ghi tiến trình trước thao tác
    // cuối: sàn nền cộng một.
    let floor_with_progress = |base: u64, a: &ActiveMigration| {
        base + u64::from((a.copied_objects, a.copied_bytes) != (0, 0))
    };
    match kind {
        Kind::Genesis {
            owner: kind_owner,
            destination: kind_destination,
            provider,
            serving,
            ..
        } => (phase == Phase::Idle
            && *kind_owner == owner
            && *kind_destination == destination
            && *provider != CloudProvider::Unknown
            && *serving != CloudServingState::LockedCloud
            && last_migration_id.is_none()
            && generation == 1
            && recorded_at == created_at)
            .then_some(1),
        Kind::Begin {
            migration_id,
            mode,
            owner: kind_owner,
            actor,
            device_id,
            method,
            from,
            to,
            source_owner,
            destination_owner,
            source_provider,
            destination_provider,
            source_provider_account_ref,
            destination_provider_account_ref,
            source_oauth_scope_binding: _,
            destination_oauth_scope_binding: _,
            source_serving,
            destination_serving,
            epoch,
            policy_version,
            total_objects,
            total_bytes,
            free_space,
            quota_used_bytes,
            quota_reserved_bytes,
            quota_limit_bytes,
        } => {
            let a = active_matches(*migration_id, *kind_owner, *from, *to)?;
            let mode_ok = match mode {
                SpaceCloudMigrationMode::Manual => {
                    *actor == Some(owner)
                        && device_id.is_some()
                        && method.is_some_and(method_allowed)
                }
                SpaceCloudMigrationMode::Automatic => {
                    actor.is_none()
                        && device_id.is_none()
                        && method.is_none()
                        && *source_serving == CloudServingState::UsableDegraded
                }
            };
            let quota_ok = migration_quota_within_limit(
                *quota_used_bytes,
                *quota_reserved_bytes,
                *quota_limit_bytes,
            );
            (phase == Phase::Copying
                && a.copied_objects == 0
                && a.copied_bytes == 0
                && a.total_objects == *total_objects
                && a.total_bytes == *total_bytes
                && fence_matches(&a, epoch, policy_version)
                && destination == *from
                && *source_owner == owner
                && *destination_owner == owner
                && *source_provider != CloudProvider::Unknown
                && *destination_provider != CloudProvider::Unknown
                && !(*source_provider == *destination_provider
                    && source_provider_account_ref == destination_provider_account_ref)
                && *source_serving != CloudServingState::LockedCloud
                && *destination_serving == CloudServingState::Usable
                && mode_ok
                && matches!(
                    free_space,
                    DestinationFreeSpace::Known { free_bytes }
                        if *free_bytes >= *total_bytes
                )
                && quota_ok)
                .then_some(2)
        }
        Kind::Progress {
            migration_id,
            owner: kind_owner,
            from,
            to,
            epoch,
            policy_version,
            copied_objects,
            copied_bytes,
        } => {
            let a = active_matches(*migration_id, *kind_owner, *from, *to)?;
            (phase == Phase::Copying
                && fence_matches(&a, epoch, policy_version)
                && a.copied_objects == *copied_objects
                && a.copied_bytes == *copied_bytes
                && (*copied_objects, *copied_bytes) != (0, 0))
                .then_some(3)
        }
        Kind::Verify {
            migration_id,
            owner: kind_owner,
            from,
            to,
            epoch,
            policy_version,
            conclusion,
            copied_objects,
            copied_bytes,
        } => {
            let a = active_matches(*migration_id, *kind_owner, *from, *to)?;
            let phase_ok = match conclusion {
                MigrationVerificationConclusion::Verified => {
                    phase == Phase::Verified
                        && a.copied_objects == a.total_objects
                        && a.copied_bytes == a.total_bytes
                }
                MigrationVerificationConclusion::Missing
                | MigrationVerificationConclusion::Mismatch => phase == Phase::FailedCleanupPending,
                MigrationVerificationConclusion::Unknown => false,
            };
            (phase_ok
                && fence_matches(&a, epoch, policy_version)
                && a.copied_objects == *copied_objects
                && a.copied_bytes == *copied_bytes)
                // Đã chép khác 0 đòi ít nhất một ghi tiến trình
                // trước kiểm chứng: sàn 4 thay vì 3.
                .then_some(floor_with_progress(3, &a))
        }
        Kind::Abort {
            migration_id,
            by,
            owner: kind_owner,
            actor,
            device_id,
            from,
            to,
            // Epoch/policy của ảnh chụp lúc hủy: đường thoát chấp
            // nhận hàng rào đã đổi nên không đối chiếu hàng rào lần
            // chuyển ở đây (đối chiếu sẽ brick bản ghi hợp lệ).
            ..
        } => {
            let a = active_matches(*migration_id, *kind_owner, *from, *to)?;
            let actor_ok = match by {
                MigrationAborter::Owner => *actor == Some(owner) && device_id.is_some(),
                MigrationAborter::System => actor.is_none() && device_id.is_none(),
            };
            (phase == Phase::AbortedCleanupPending && actor_ok)
                .then_some(floor_with_progress(3, &a))
        }
        Kind::Commit {
            migration_id,
            owner: kind_owner,
            actor,
            device_id,
            from,
            to,
            destination_owner,
            destination_provider,
            destination_provider_account_ref: _,
            destination_oauth_scope_binding: _,
            destination_serving,
            epoch,
            policy_version,
        } => {
            let a = active_matches(*migration_id, *kind_owner, *from, *to)?;
            let actor_ok = (actor.is_none() && device_id.is_none())
                || (*actor == Some(owner) && device_id.is_some());
            (phase == Phase::SourceCleanupPending
                && destination == *to
                && fence_matches(&a, epoch, policy_version)
                && *destination_owner == owner
                && *destination_provider != CloudProvider::Unknown
                && *destination_serving == CloudServingState::Usable
                && actor_ok)
                // Tổng khác 0 (đã chép đủ khác 0) đòi ghi tiến
                // trình trước kiểm chứng/commit: sàn 5 thay vì 4.
                .then_some(floor_with_progress(4, &a))
        }
        Kind::ConfirmCleanup {
            migration_id,
            owner: kind_owner,
            from,
            to,
            epoch,
            policy_version,
            cleanup_destination,
            cleanup_kind,
            conclusion,
        } => match conclusion {
            MigrationCleanupConclusion::Unknown => None,
            MigrationCleanupConclusion::Confirmed => {
                let route_ok = match cleanup_kind {
                    MigrationCleanupKind::PartialDestinationCopy => {
                        *cleanup_destination == *to && destination == *from
                    }
                    MigrationCleanupKind::SourceCopy => {
                        *cleanup_destination == *from && destination == *to
                    }
                };
                (phase == Phase::Idle
                    && active.is_none()
                    && *kind_owner == owner
                    && from != to
                    && to.cloud_connection_id != from.cloud_connection_id
                    && to.storage_connection_id != from.storage_connection_id
                    && last_migration_id == Some(*migration_id)
                    && route_ok)
                    .then_some(match cleanup_kind {
                        MigrationCleanupKind::PartialDestinationCopy => 4,
                        MigrationCleanupKind::SourceCopy => 5,
                    })
            }
            MigrationCleanupConclusion::AuthorizationLost => {
                let a = active_matches(*migration_id, *kind_owner, *from, *to)?;
                let (phase_ok, floor) = match cleanup_kind {
                    MigrationCleanupKind::PartialDestinationCopy => (
                        matches!(
                            phase,
                            Phase::FailedCleanupPending | Phase::AbortedCleanupPending
                        ) && *cleanup_destination == *to,
                        4,
                    ),
                    MigrationCleanupKind::SourceCopy => (
                        phase == Phase::SourceCleanupPending && *cleanup_destination == *from,
                        5,
                    ),
                };
                (phase_ok && fence_matches(&a, epoch, policy_version))
                    .then_some(floor_with_progress(floor, &a))
            }
        },
        Kind::ObserveAuthorizationLost {
            migration_id,
            owner: kind_owner,
            from,
            to,
            // Epoch/policy ảnh chụp lúc quan sát, như hủy ở trên.
            side,
            ..
        } => {
            let a = active_matches(*migration_id, *kind_owner, *from, *to)?;
            (phase == Phase::FailedCleanupPending && side.is_some())
                .then_some(floor_with_progress(3, &a))
        }
        Kind::ObserveCopyExemptionExpiry {
            migration_id,
            space_id: kind_space_id,
            owner: kind_owner,
            from,
            to,
            epoch,
            policy_version,
            total_bytes,
            held_at,
        } => {
            let a = active_matches(*migration_id, *kind_owner, *from, *to)?;
            // Fingerprint hết TTL chỉ hợp lệ ở FailedCleanupPending
            // khớp lần chuyển đang chạy, ghi tại/sau deadline
            // `held_at + TTL` (định nghĩa chung ở sổ quota);
            // generation kết quả khớp exact đã kiểm ở caller, sàn ở
            // đây là số ghi tối thiểu tới thao tác này. Bản ghi cũ
            // không mang fingerprint này đi các nhánh trên như cũ.
            (phase == Phase::FailedCleanupPending
                && *kind_space_id == space_id
                && fence_matches(&a, epoch, policy_version)
                && a.total_bytes == *total_bytes
                && *held_at >= created_at
                && crate::quota_ledger::migration_exemption_expired(*held_at, recorded_at))
            .then_some(floor_with_progress(3, &a))
        }
        Kind::ObserveOwnershipTransfer {
            old_owner,
            new_owner,
            new_destination,
            destination_owner,
            provider,
            serving,
            ..
        } => (phase == Phase::Idle
            && *new_owner == owner
            && *old_owner != *new_owner
            && *new_destination == destination
            && *destination_owner == *new_owner
            && *provider != CloudProvider::Unknown
            && *serving != CloudServingState::LockedCloud)
            // Còn dấu lần chuyển trước thì lịch sử ngắn nhất là
            // genesis + bắt đầu + hủy + dọn + chuyển chủ: sàn 5.
            .then_some(if last_migration_id.is_some() { 5 } else { 2 }),
    }
}

/// Dựng lại thao tác cuối cho bản ghi từ fingerprint đã ghi: mọi
/// trường fingerprint là định danh/giá trị đóng sao chép được từng
/// trường, nhưng kiểu fingerprint cố ý không `Clone`/`Copy` để không
/// ai nhân bản thao tác cuối ngoài đường ghi bản ghi này.
fn copy_last_operation(
    last: &SpaceCloudMigrationLastOperation,
) -> SpaceCloudMigrationLastOperation {
    use SpaceCloudMigrationFingerprintKind as Kind;
    let kind = match &last.fingerprint.kind {
        Kind::Genesis {
            owner,
            destination,
            provider,
            provider_account_ref,
            oauth_scope_binding,
            serving,
        } => Kind::Genesis {
            owner: *owner,
            destination: *destination,
            provider: *provider,
            provider_account_ref: *provider_account_ref,
            oauth_scope_binding: *oauth_scope_binding,
            serving: *serving,
        },
        Kind::Begin {
            migration_id,
            mode,
            owner,
            actor,
            device_id,
            method,
            from,
            to,
            source_owner,
            destination_owner,
            source_provider,
            destination_provider,
            source_provider_account_ref,
            destination_provider_account_ref,
            source_oauth_scope_binding,
            destination_oauth_scope_binding,
            source_serving,
            destination_serving,
            epoch,
            policy_version,
            total_objects,
            total_bytes,
            free_space,
            quota_used_bytes,
            quota_reserved_bytes,
            quota_limit_bytes,
        } => Kind::Begin {
            migration_id: *migration_id,
            mode: *mode,
            owner: *owner,
            actor: *actor,
            device_id: *device_id,
            method: *method,
            from: *from,
            to: *to,
            source_owner: *source_owner,
            destination_owner: *destination_owner,
            source_provider: *source_provider,
            destination_provider: *destination_provider,
            source_provider_account_ref: *source_provider_account_ref,
            destination_provider_account_ref: *destination_provider_account_ref,
            source_oauth_scope_binding: *source_oauth_scope_binding,
            destination_oauth_scope_binding: *destination_oauth_scope_binding,
            source_serving: *source_serving,
            destination_serving: *destination_serving,
            epoch: *epoch,
            policy_version: *policy_version,
            total_objects: *total_objects,
            total_bytes: *total_bytes,
            free_space: *free_space,
            quota_used_bytes: *quota_used_bytes,
            quota_reserved_bytes: *quota_reserved_bytes,
            quota_limit_bytes: *quota_limit_bytes,
        },
        Kind::Progress {
            migration_id,
            owner,
            from,
            to,
            epoch,
            policy_version,
            copied_objects,
            copied_bytes,
        } => Kind::Progress {
            migration_id: *migration_id,
            owner: *owner,
            from: *from,
            to: *to,
            epoch: *epoch,
            policy_version: *policy_version,
            copied_objects: *copied_objects,
            copied_bytes: *copied_bytes,
        },
        Kind::Verify {
            migration_id,
            owner,
            from,
            to,
            epoch,
            policy_version,
            conclusion,
            copied_objects,
            copied_bytes,
        } => Kind::Verify {
            migration_id: *migration_id,
            owner: *owner,
            from: *from,
            to: *to,
            epoch: *epoch,
            policy_version: *policy_version,
            conclusion: *conclusion,
            copied_objects: *copied_objects,
            copied_bytes: *copied_bytes,
        },
        Kind::Abort {
            migration_id,
            by,
            owner,
            actor,
            device_id,
            from,
            to,
            epoch,
            policy_version,
        } => Kind::Abort {
            migration_id: *migration_id,
            by: *by,
            owner: *owner,
            actor: *actor,
            device_id: *device_id,
            from: *from,
            to: *to,
            epoch: *epoch,
            policy_version: *policy_version,
        },
        Kind::Commit {
            migration_id,
            owner,
            actor,
            device_id,
            from,
            to,
            destination_owner,
            destination_provider,
            destination_provider_account_ref,
            destination_oauth_scope_binding,
            destination_serving,
            epoch,
            policy_version,
        } => Kind::Commit {
            migration_id: *migration_id,
            owner: *owner,
            actor: *actor,
            device_id: *device_id,
            from: *from,
            to: *to,
            destination_owner: *destination_owner,
            destination_provider: *destination_provider,
            destination_provider_account_ref: *destination_provider_account_ref,
            destination_oauth_scope_binding: *destination_oauth_scope_binding,
            destination_serving: *destination_serving,
            epoch: *epoch,
            policy_version: *policy_version,
        },
        Kind::ConfirmCleanup {
            migration_id,
            owner,
            from,
            to,
            epoch,
            policy_version,
            cleanup_destination,
            cleanup_kind,
            conclusion,
        } => Kind::ConfirmCleanup {
            migration_id: *migration_id,
            owner: *owner,
            from: *from,
            to: *to,
            epoch: *epoch,
            policy_version: *policy_version,
            cleanup_destination: *cleanup_destination,
            cleanup_kind: *cleanup_kind,
            conclusion: *conclusion,
        },
        Kind::ObserveAuthorizationLost {
            migration_id,
            owner,
            from,
            to,
            epoch,
            policy_version,
            side,
        } => Kind::ObserveAuthorizationLost {
            migration_id: *migration_id,
            owner: *owner,
            from: *from,
            to: *to,
            epoch: *epoch,
            policy_version: *policy_version,
            side: *side,
        },
        Kind::ObserveCopyExemptionExpiry {
            migration_id,
            space_id,
            owner,
            from,
            to,
            epoch,
            policy_version,
            total_bytes,
            held_at,
        } => Kind::ObserveCopyExemptionExpiry {
            migration_id: *migration_id,
            space_id: *space_id,
            owner: *owner,
            from: *from,
            to: *to,
            epoch: *epoch,
            policy_version: *policy_version,
            total_bytes: *total_bytes,
            held_at: *held_at,
        },
        Kind::ObserveOwnershipTransfer {
            old_owner,
            new_owner,
            new_destination,
            destination_owner,
            provider,
            provider_account_ref,
            oauth_scope_binding,
            serving,
            epoch,
            policy_version,
        } => Kind::ObserveOwnershipTransfer {
            old_owner: *old_owner,
            new_owner: *new_owner,
            new_destination: *new_destination,
            destination_owner: *destination_owner,
            provider: *provider,
            provider_account_ref: *provider_account_ref,
            oauth_scope_binding: *oauth_scope_binding,
            serving: *serving,
            epoch: *epoch,
            policy_version: *policy_version,
        },
    };
    SpaceCloudMigrationLastOperation {
        id: last.id,
        fingerprint: SpaceCloudMigrationOperationFingerprint {
            kind,
            base_generation: last.fingerprint.base_generation,
            resulting_generation: last.fingerprint.resulting_generation,
            resulting_phase: last.fingerprint.resulting_phase,
            resulting_destination: last.fingerprint.resulting_destination,
            resulting_copied_objects: last.fingerprint.resulting_copied_objects,
            resulting_copied_bytes: last.fingerprint.resulting_copied_bytes,
        },
        recorded_at: last.recorded_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloud_connection::{
        BrokerHealthConclusion, CloudConnectionSnapshot, VerifiedBrokerHealthEvidence,
        VerifiedCloudConnectAssertion,
    };
    use crate::device_registry::AccountDeviceRegistry;
    use crate::ids::{
        CloudConnectionOperationId, ItemId, OAuthScopeBindingId, UploadId, UploadOperationId,
    };
    use crate::lease::MembershipState;
    use crate::lifecycle::{DeleteMode, LifecycleSnapshot, SpaceLifecycle};
    use crate::permission::{DeviceContext, MemberPermissions};
    use crate::quota::ByteCount;
    use crate::sensitive_action::RestrictionInitiator;
    use crate::space::Role;
    use crate::upload::{SpaceItemUpload, UploadBundle, UploadPolicy, UploadQuotaSnapshot};
    use uuid::Uuid;

    type Mutator<T> = Box<dyn Fn(&mut T)>;

    fn id<T>(raw: u128, from: fn(Uuid) -> Option<T>) -> T {
        from(Uuid::from_u128(raw)).unwrap()
    }
    fn owner() -> AccountId {
        id(1, AccountId::from_uuid)
    }
    fn member() -> AccountId {
        id(2, AccountId::from_uuid)
    }
    fn outsider() -> AccountId {
        id(3, AccountId::from_uuid)
    }
    fn new_owner() -> AccountId {
        id(4, AccountId::from_uuid)
    }
    fn primary() -> DeviceId {
        id(10, DeviceId::from_uuid)
    }
    fn secondary() -> DeviceId {
        id(11, DeviceId::from_uuid)
    }
    fn space() -> SpaceId {
        id(20, SpaceId::from_uuid)
    }
    fn op(raw: u128) -> SpaceCloudMigrationOperationId {
        id(1000 + raw, SpaceCloudMigrationOperationId::from_uuid)
    }
    fn mig(raw: u128) -> SpaceCloudMigrationId {
        id(2000 + raw, SpaceCloudMigrationId::from_uuid)
    }
    fn at(secs: i64) -> UnixSeconds {
        UnixSeconds::new(secs)
    }
    fn policy() -> SpaceCloudMigrationPolicy {
        SpaceCloudMigrationPolicy {
            max_assertion_window_secs: 300,
        }
    }
    fn epoch() -> Epoch {
        Epoch::INITIAL
    }
    fn pv() -> PolicyVersion {
        PolicyVersion::new(1)
    }

    #[allow(clippy::too_many_arguments)]
    fn conn(
        conn_owner: AccountId,
        cloud: u128,
        storage: u128,
        provider: CloudProvider,
        provider_ref: u128,
        now: i64,
    ) -> AccountCloudConnection {
        let snapshot = CloudConnectionSnapshot::new(
            conn_owner,
            AccountState::Active,
            Some(primary()),
            DeviceTrustState::TrustedPrimary,
            AccountRestriction::None,
        );
        let assertion = VerifiedCloudConnectAssertion::from_server_verification(
            conn_owner,
            primary(),
            id(cloud, CloudConnectionId::from_uuid),
            id(storage, StorageConnectionId::from_uuid),
            provider,
            id(provider_ref, ProviderAccountRefId::from_uuid),
            id(cloud + 500, OAuthScopeBindingId::from_uuid),
            id(cloud + 900, CloudConnectionOperationId::from_uuid),
            0,
            at(now),
            at(now + 100),
        );
        AccountCloudConnection::create(
            id(cloud + 900, CloudConnectionOperationId::from_uuid),
            &snapshot,
            assertion,
            crate::cloud_connection::CloudConnectionPolicy {
                max_assertion_window_secs: 300,
            },
            at(now),
        )
        .unwrap()
    }

    fn source_conn() -> AccountCloudConnection {
        conn(owner(), 30, 31, CloudProvider::GoogleDrive, 32, 900)
    }
    fn dest_conn() -> AccountCloudConnection {
        conn(owner(), 40, 41, CloudProvider::OneDrive, 42, 900)
    }
    fn dest2_conn() -> AccountCloudConnection {
        conn(owner(), 50, 51, CloudProvider::GoogleDrive, 52, 900)
    }

    fn health(
        connection: &mut AccountCloudConnection,
        conclusion: BrokerHealthConclusion,
        now: i64,
    ) {
        let snapshot = CloudConnectionSnapshot::new(
            connection.owner(),
            AccountState::Active,
            None,
            DeviceTrustState::Untrusted,
            AccountRestriction::None,
        );
        let operation = id(
            5000 + u128::from(connection.generation()) * 7
                + connection.cloud_connection_id().as_uuid().as_u128(),
            CloudConnectionOperationId::from_uuid,
        );
        let evidence = VerifiedBrokerHealthEvidence::from_server_verification(
            connection.owner(),
            connection.cloud_connection_id(),
            connection.storage_connection_id(),
            connection.provider(),
            connection.provider_account_ref(),
            connection.oauth_scope_binding(),
            operation,
            connection.generation(),
            conclusion,
            at(now),
            at(now + 100),
        );
        connection
            .observe_broker_health(
                operation,
                &snapshot,
                evidence,
                crate::cloud_connection::CloudConnectionPolicy {
                    max_assertion_window_secs: 300,
                },
                at(now),
            )
            .unwrap();
    }

    fn degraded(mut connection: AccountCloudConnection) -> AccountCloudConnection {
        health(&mut connection, BrokerHealthConclusion::RefreshFailing, 950);
        connection
    }
    fn auth_lost(mut connection: AccountCloudConnection) -> AccountCloudConnection {
        health(
            &mut connection,
            BrokerHealthConclusion::AuthorizationRevoked,
            950,
        );
        connection
    }

    struct SnapAxes {
        owner: AccountId,
        actor: Option<AccountId>,
        device: Option<DeviceId>,
        trust: DeviceTrustState,
        session: SessionAuthentication,
        epoch: Epoch,
        policy_version: PolicyVersion,
        phase: SpaceCloudMigrationLifecyclePhase,
        status: Option<SpaceStatus>,
        over_limit: bool,
        expired: bool,
        account: AccountState,
        restriction: AccountRestriction,
    }

    fn manual_axes() -> SnapAxes {
        SnapAxes {
            owner: owner(),
            actor: Some(owner()),
            device: Some(primary()),
            trust: DeviceTrustState::TrustedPrimary,
            session: SessionAuthentication::TrustedDevice,
            epoch: epoch(),
            policy_version: pv(),
            phase: SpaceCloudMigrationLifecyclePhase::Open,
            status: Some(SpaceStatus::Active),
            over_limit: false,
            expired: false,
            account: AccountState::Active,
            restriction: AccountRestriction::None,
        }
    }

    fn system_axes() -> SnapAxes {
        SnapAxes {
            actor: None,
            device: None,
            trust: DeviceTrustState::Untrusted,
            session: SessionAuthentication::Unknown,
            ..manual_axes()
        }
    }

    fn snap(axes: SnapAxes) -> SpaceCloudMigrationSnapshot {
        SpaceCloudMigrationSnapshot::new(
            space(),
            axes.owner,
            axes.actor,
            axes.device,
            axes.trust,
            axes.session,
            axes.epoch,
            axes.policy_version,
            axes.phase,
            axes.status,
            axes.over_limit,
            axes.expired,
            axes.account,
            axes.restriction,
        )
    }

    fn transfer_snap(mut axes: SnapAxes) -> SpaceCloudMigrationSnapshot {
        axes.status = Some(SpaceStatus::DraftOrInvited);
        let mut snapshot = snap(axes);
        snapshot.transfer_postcommit = Some(TransferPostcommitEvidence {
            former_owner: owner(),
            over_limit_from_commit: false,
        });
        snapshot
    }

    fn manual_snap() -> SpaceCloudMigrationSnapshot {
        snap(manual_axes())
    }
    fn system_snap() -> SpaceCloudMigrationSnapshot {
        snap(system_axes())
    }

    fn pair(connection: &AccountCloudConnection) -> SpaceCloudDestination {
        SpaceCloudDestination::of_connection(connection)
    }

    fn presenter_session_binding() -> GrantSessionBinding {
        GrantSessionBinding::from_server_session(uuid::Uuid::from_u128(0x5052_4553_454e_5431))
            .unwrap()
    }
    fn manual_authority(
        assertion: VerifiedMigrationReauthenticationAssertion,
    ) -> SpaceCloudMigrationBeginAuthority {
        SpaceCloudMigrationBeginAuthority::Manual {
            assertion,
            expected_session_binding: presenter_session_binding(),
        }
    }

    fn reauth(
        operation: SpaceCloudMigrationOperationId,
        from: SpaceCloudDestination,
        to: SpaceCloudDestination,
        now: i64,
    ) -> VerifiedMigrationReauthenticationAssertion {
        VerifiedMigrationReauthenticationAssertion::from_server_verification_with_session(
            owner(),
            primary(),
            space(),
            from,
            to,
            epoch(),
            pv(),
            operation,
            ReauthenticationMethod::VaultPassword,
            at(now),
            at(now + 100),
            presenter_session_binding(),
        )
    }

    fn consent(
        operation: SpaceCloudMigrationOperationId,
        from: SpaceCloudDestination,
        to: SpaceCloudDestination,
        now: i64,
    ) -> VerifiedFallbackConsentAssertion {
        VerifiedFallbackConsentAssertion::from_server_verification(
            owner(),
            space(),
            from,
            to,
            epoch(),
            pv(),
            operation,
            SpaceCloudMigrationMode::Automatic,
            at(now),
            at(now + 100),
        )
    }

    fn inventory(
        operation: SpaceCloudMigrationOperationId,
        from: SpaceCloudDestination,
        total_objects: u64,
        total_bytes: u64,
        now: i64,
    ) -> VerifiedSourceInventoryAssertion {
        VerifiedSourceInventoryAssertion::from_server_verification(
            space(),
            owner(),
            from,
            epoch(),
            pv(),
            operation,
            total_objects,
            total_bytes,
            at(now),
            at(now + 100),
        )
    }

    fn free_assertion(
        operation: SpaceCloudMigrationOperationId,
        to: SpaceCloudDestination,
        free_space: DestinationFreeSpace,
        now: i64,
    ) -> VerifiedDestinationFreeSpaceAssertion {
        VerifiedDestinationFreeSpaceAssertion::from_server_verification(
            space(),
            owner(),
            to,
            epoch(),
            pv(),
            operation,
            free_space,
            at(now),
            at(now + 100),
        )
    }

    fn quota(
        to: SpaceCloudDestination,
        used: u64,
        reserved: u64,
        limit: u64,
    ) -> MigrationQuotaSnapshot {
        MigrationQuotaSnapshot::new(owner(), space(), to, used, reserved, limit)
    }

    struct BeginParts {
        reauth: VerifiedMigrationReauthenticationAssertion,
        inventory: VerifiedSourceInventoryAssertion,
        free: VerifiedDestinationFreeSpaceAssertion,
        quota: MigrationQuotaSnapshot,
    }

    fn begin_parts(
        operation: SpaceCloudMigrationOperationId,
        source: &AccountCloudConnection,
        dest: &AccountCloudConnection,
        now: i64,
    ) -> BeginParts {
        BeginParts {
            reauth: reauth(operation, pair(source), pair(dest), now),
            inventory: inventory(operation, pair(source), 4, 1000, now),
            free: free_assertion(
                operation,
                pair(dest),
                DestinationFreeSpace::Known { free_bytes: 1000 },
                now,
            ),
            quota: quota(pair(dest), 0, 0, 1000),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn begin_with_parts(
        agg: &mut SpaceCloudStorage,
        operation: SpaceCloudMigrationOperationId,
        migration: SpaceCloudMigrationId,
        snapshot: &SpaceCloudMigrationSnapshot,
        parts: BeginParts,
        source: &AccountCloudConnection,
        dest: &AccountCloudConnection,
        now: i64,
    ) -> Result<SpaceCloudMigrationOutcome, SpaceCloudMigrationError> {
        agg.begin(
            operation,
            migration,
            snapshot,
            manual_authority(parts.reauth),
            parts.inventory,
            parts.free,
            &parts.quota,
            source,
            dest,
            policy(),
            at(now),
        )
    }

    fn genesis() -> (
        SpaceCloudStorage,
        AccountCloudConnection,
        AccountCloudConnection,
    ) {
        let source = source_conn();
        let dest = dest_conn();
        let agg = SpaceCloudStorage::create(op(0), space(), owner(), &source, at(1000)).unwrap();
        (agg, source, dest)
    }

    fn begin_ok(
        agg: &mut SpaceCloudStorage,
        source: &AccountCloudConnection,
        dest: &AccountCloudConnection,
    ) -> SpaceCloudMigrationOutcome {
        begin_with_parts(
            agg,
            op(1),
            mig(1),
            &manual_snap(),
            begin_parts(op(1), source, dest, 1010),
            source,
            dest,
            1010,
        )
        .unwrap()
    }

    fn copying() -> (
        SpaceCloudStorage,
        AccountCloudConnection,
        AccountCloudConnection,
    ) {
        let (mut agg, source, dest) = genesis();
        begin_ok(&mut agg, &source, &dest);
        (agg, source, dest)
    }

    fn progress_assertion(
        operation: SpaceCloudMigrationOperationId,
        agg: &SpaceCloudStorage,
        copied_objects: u64,
        copied_bytes: u64,
        now: i64,
    ) -> VerifiedMigrationProgressAssertion {
        let (from, to) = agg.migration_route().unwrap();
        VerifiedMigrationProgressAssertion::from_server_verification(
            agg.active_migration_id().unwrap(),
            space(),
            owner(),
            from,
            to,
            epoch(),
            pv(),
            operation,
            copied_objects,
            copied_bytes,
            at(now),
            at(now + 100),
        )
    }

    fn progress_ok(
        agg: &mut SpaceCloudStorage,
        operation: u128,
        copied_objects: u64,
        copied_bytes: u64,
        now: i64,
    ) -> SpaceCloudMigrationOutcome {
        let assertion = progress_assertion(op(operation), agg, copied_objects, copied_bytes, now);
        agg.report_progress(op(operation), &system_snap(), assertion, policy(), at(now))
            .unwrap()
    }

    fn verify_assertion(
        operation: SpaceCloudMigrationOperationId,
        agg: &SpaceCloudStorage,
        conclusion: MigrationVerificationConclusion,
        now: i64,
    ) -> VerifiedMigrationVerificationAssertion {
        let (from, to) = agg.migration_route().unwrap();
        VerifiedMigrationVerificationAssertion::from_server_verification(
            agg.active_migration_id().unwrap(),
            space(),
            owner(),
            from,
            to,
            epoch(),
            pv(),
            operation,
            conclusion,
            at(now),
            at(now + 100),
        )
    }

    fn verified() -> (
        SpaceCloudStorage,
        AccountCloudConnection,
        AccountCloudConnection,
    ) {
        let (mut agg, source, dest) = copying();
        progress_ok(&mut agg, 2, 4, 1000, 1020);
        let assertion =
            verify_assertion(op(3), &agg, MigrationVerificationConclusion::Verified, 1030);
        agg.verify(op(3), &system_snap(), assertion, policy(), at(1030))
            .unwrap();
        (agg, source, dest)
    }

    fn committed() -> (
        SpaceCloudStorage,
        AccountCloudConnection,
        AccountCloudConnection,
    ) {
        let (mut agg, source, dest) = verified();
        agg.commit(op(4), mig(1), &system_snap(), &dest, policy(), at(1040))
            .unwrap();
        (agg, source, dest)
    }

    fn obligation(
        migration_id: SpaceCloudMigrationId,
        kind: MigrationCleanupKind,
        destination: SpaceCloudDestination,
    ) -> MigrationCleanupObligation {
        MigrationCleanupObligation {
            migration_id,
            kind,
            destination,
        }
    }

    fn cleanup_assertion(
        operation: SpaceCloudMigrationOperationId,
        agg: &SpaceCloudStorage,
        conclusion: MigrationCleanupConclusion,
        now: i64,
    ) -> VerifiedMigrationCleanupAssertion {
        let (from, to) = agg.migration_route().unwrap();
        let obligation = agg.cleanup_obligation().unwrap();
        let (kind, destination) = (obligation.kind(), obligation.destination());
        VerifiedMigrationCleanupAssertion::from_server_verification(
            agg.active_migration_id().unwrap(),
            space(),
            owner(),
            from,
            to,
            epoch(),
            pv(),
            operation,
            destination,
            kind,
            conclusion,
            at(now),
            at(now + 100),
        )
    }

    /// Mốc giữ quota của `copying()`/`verified()` (bắt đầu tại 1010)
    /// và deadline TTL miễn trừ tương ứng.
    const HELD_AT: i64 = 1010;
    const EXPIRY_DEADLINE: i64 = HELD_AT + crate::cto_policy::MIGRATION_COPY_EXEMPTION_TTL_SECS;

    fn expiry_assertion(
        operation: SpaceCloudMigrationOperationId,
        agg: &SpaceCloudStorage,
        now: i64,
    ) -> VerifiedCopyExemptionExpiryAssertion {
        let (from, to) = agg.migration_route().unwrap();
        VerifiedCopyExemptionExpiryAssertion::from_server_verification(
            agg.active_migration_id().unwrap(),
            space(),
            owner(),
            from,
            to,
            epoch(),
            pv(),
            agg.migration_totals().unwrap().1,
            at(HELD_AT),
            operation,
            at(now),
            at(now + 100),
        )
    }

    fn confirm_cleanup_ok(
        agg: &mut SpaceCloudStorage,
        operation: u128,
        now: i64,
    ) -> SpaceCloudMigrationOutcome {
        let assertion = cleanup_assertion(
            op(operation),
            agg,
            MigrationCleanupConclusion::Confirmed,
            now,
        );
        agg.confirm_cleanup(op(operation), &system_snap(), assertion, policy(), at(now))
            .unwrap()
    }

    fn audit(kind: SpaceCloudMigrationAuditKind) -> SpaceCloudMigrationEffect {
        SpaceCloudMigrationEffect::RecordAudit { kind }
    }

    #[test]
    fn genesis_idle_pointer_queries_and_degraded_destination() {
        let (agg, source, _dest) = genesis();
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Idle);
        assert_eq!(agg.destination(), pair(&source));
        assert_eq!(agg.owner(), owner());
        assert_eq!(agg.generation(), 1);
        assert!(!agg.write_freeze());
        assert_eq!(agg.referenced_connections(), vec![pair(&source)]);
        assert_eq!(agg.active_migration_id(), None);
        assert_eq!(agg.last_migration_id(), None);
        assert_eq!(agg.cleanup_obligation(), None);
        // Đích ban đầu suy giảm vẫn phục vụ: genesis được.
        let degraded_source = degraded(source_conn());
        let agg =
            SpaceCloudStorage::create(op(0), space(), owner(), &degraded_source, at(1000)).unwrap();
        assert_eq!(agg.destination(), pair(&degraded_source));
    }

    #[test]
    fn genesis_rejects_wrong_owner_and_locked_destination() {
        let member_conn = conn(member(), 70, 71, CloudProvider::GoogleDrive, 72, 900);
        assert_eq!(
            SpaceCloudStorage::create(op(0), space(), owner(), &member_conn, at(1000)).unwrap_err(),
            SpaceCloudMigrationError::DestinationMismatch
        );
        let locked = auth_lost(source_conn());
        assert_eq!(
            SpaceCloudStorage::create(op(0), space(), owner(), &locked, at(1000)).unwrap_err(),
            SpaceCloudMigrationError::DestinationNotUsable
        );
    }

    #[test]
    fn manual_migration_requires_presenter_session_binding() {
        let (mut agg, source, dest) = genesis();
        let generation = agg.generation();
        let wrong = |parts: BeginParts| SpaceCloudMigrationBeginAuthority::Manual {
            assertion: parts.reauth,
            expected_session_binding: GrantSessionBinding::from_server_session(
                uuid::Uuid::from_u128(99),
            )
            .unwrap(),
        };
        // Use the same complete fresh intent and change only presenter session.
        let parts = begin_parts(op(1), &source, &dest, 1010);
        let wrong_authority = SpaceCloudMigrationBeginAuthority::Manual {
            assertion: reauth(op(1), pair(&source), pair(&dest), 1010),
            expected_session_binding: GrantSessionBinding::from_server_session(
                uuid::Uuid::from_u128(99),
            )
            .unwrap(),
        };
        assert_eq!(
            agg.begin(
                op(1),
                mig(1),
                &manual_snap(),
                wrong_authority,
                parts.inventory,
                parts.free,
                &parts.quota,
                &source,
                &dest,
                policy(),
                at(1010)
            )
            .unwrap_err(),
            SpaceCloudMigrationError::AssertionMismatch
        );
        assert_eq!(agg.generation(), generation);
        begin_ok(&mut agg, &source, &dest);
        let after = copy_last_operation(agg.last_operation());
        let parts = begin_parts(op(1), &source, &dest, 1012);
        let authority = wrong(begin_parts(op(1), &source, &dest, 1012));
        assert_eq!(
            agg.begin(
                op(1),
                mig(1),
                &manual_snap(),
                authority,
                parts.inventory,
                parts.free,
                &parts.quota,
                &source,
                &dest,
                policy(),
                at(1012)
            )
            .unwrap_err(),
            SpaceCloudMigrationError::AssertionMismatch
        );
        assert_eq!(agg.last_operation(), &after);
        let parts = begin_parts(op(1), &source, &dest, 1012);
        assert_eq!(
            begin_with_parts(
                &mut agg,
                op(1),
                mig(1),
                &manual_snap(),
                parts,
                &source,
                &dest,
                1012
            )
            .unwrap(),
            SpaceCloudMigrationOutcome::AlreadyApplied
        );
    }

    #[test]
    fn begin_manual_happy_effects_freeze_and_referenced() {
        let (mut agg, source, dest) = genesis();
        let outcome = begin_ok(&mut agg, &source, &dest);
        assert_eq!(
            outcome,
            SpaceCloudMigrationOutcome::Applied {
                effects: vec![
                    audit(SpaceCloudMigrationAuditKind::Begun {
                        mode: SpaceCloudMigrationMode::Manual,
                    }),
                    SpaceCloudMigrationEffect::FreezeSpaceWrites { space_id: space() },
                    SpaceCloudMigrationEffect::StartCopy {
                        migration_id: mig(1),
                        from: pair(&source),
                        to: pair(&dest),
                    },
                    SpaceCloudMigrationEffect::NotifySpaceMembers {
                        kind: SpaceCloudMigrationNotificationKind::Begun,
                    },
                ],
            }
        );
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Copying);
        assert_eq!(agg.destination(), pair(&source));
        assert!(agg.write_freeze());
        assert_eq!(
            agg.referenced_connections(),
            vec![pair(&source), pair(&dest)]
        );
        assert_eq!(agg.migration_totals(), Some((4, 1000)));
        assert_eq!(agg.migration_copied(), Some((0, 0)));
        assert_eq!(agg.generation(), 2);
        // Bắt đầu lần hai khi chưa Idle bị từ chối.
        let parts = begin_parts(op(9), &source, &dest2_conn(), 1015);
        assert_eq!(
            begin_with_parts(
                &mut agg,
                op(9),
                mig(2),
                &manual_snap(),
                parts,
                &source,
                &dest2_conn(),
                1015,
            )
            .unwrap_err(),
            SpaceCloudMigrationError::InvalidPhase
        );
    }

    #[test]
    fn begin_authority_matrix_owner_member_outsider_devices_sessions() {
        let cases: Vec<(SnapAxes, SpaceCloudMigrationError)> = vec![
            (
                SnapAxes {
                    actor: Some(member()),
                    ..manual_axes()
                },
                SpaceCloudMigrationError::ActorNotOwner,
            ),
            (
                SnapAxes {
                    actor: Some(outsider()),
                    ..manual_axes()
                },
                SpaceCloudMigrationError::ActorNotOwner,
            ),
            (
                SnapAxes {
                    actor: None,
                    ..manual_axes()
                },
                SpaceCloudMigrationError::ActorNotOwner,
            ),
            (
                SnapAxes {
                    device: Some(secondary()),
                    trust: DeviceTrustState::TrustedSecondary,
                    ..manual_axes()
                },
                SpaceCloudMigrationError::DeviceNotPrimary,
            ),
            (
                SnapAxes {
                    device: None,
                    trust: DeviceTrustState::Untrusted,
                    session: SessionAuthentication::OtpOnly,
                    ..manual_axes()
                },
                SpaceCloudMigrationError::DeviceNotTrusted,
            ),
            (
                SnapAxes {
                    device: None,
                    trust: DeviceTrustState::Untrusted,
                    session: SessionAuthentication::PasskeyOnly,
                    ..manual_axes()
                },
                SpaceCloudMigrationError::DeviceNotTrusted,
            ),
            (
                SnapAxes {
                    session: SessionAuthentication::OtpOnly,
                    ..manual_axes()
                },
                SpaceCloudMigrationError::SessionNotTrusted,
            ),
            (
                SnapAxes {
                    session: SessionAuthentication::PasskeyOnly,
                    ..manual_axes()
                },
                SpaceCloudMigrationError::SessionNotTrusted,
            ),
            (
                SnapAxes {
                    trust: DeviceTrustState::Revoked,
                    ..manual_axes()
                },
                SpaceCloudMigrationError::DeviceUnavailable,
            ),
            (
                SnapAxes {
                    trust: DeviceTrustState::Unknown,
                    ..manual_axes()
                },
                SpaceCloudMigrationError::DeviceUnknown,
            ),
            (
                SnapAxes {
                    account: AccountState::Inactive,
                    ..manual_axes()
                },
                SpaceCloudMigrationError::AccountNotActive,
            ),
            (
                SnapAxes {
                    account: AccountState::Unknown,
                    ..manual_axes()
                },
                SpaceCloudMigrationError::AccountStateUnknown,
            ),
            (
                SnapAxes {
                    restriction: AccountRestriction::PendingEmailChangeWithoutOldEmail {
                        initiator: RestrictionInitiator::Unknown,
                    },
                    ..manual_axes()
                },
                SpaceCloudMigrationError::AccountRestricted,
            ),
            (
                SnapAxes {
                    restriction: AccountRestriction::Unknown,
                    ..manual_axes()
                },
                SpaceCloudMigrationError::RestrictionUnknown,
            ),
        ];
        for (axes, expected) in cases {
            let (mut agg, source, dest) = genesis();
            let parts = begin_parts(op(1), &source, &dest, 1010);
            assert_eq!(
                begin_with_parts(
                    &mut agg,
                    op(1),
                    mig(1),
                    &snap(axes),
                    parts,
                    &source,
                    &dest,
                    1010,
                )
                .unwrap_err(),
                expected
            );
            assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Idle);
            assert_eq!(agg.generation(), 1);
        }
        // Phương thức xác thực lại: sinh trắc được, khóa khôi phục/
        // Unknown bị từ chối.
        for (method, ok) in [
            (ReauthenticationMethod::BiometricCurrentSet, true),
            (ReauthenticationMethod::RecoveryKey, false),
            (ReauthenticationMethod::Unknown, false),
        ] {
            let (mut agg, source, dest) = genesis();
            let mut parts = begin_parts(op(1), &source, &dest, 1010);
            parts.reauth.method = method;
            let result = begin_with_parts(
                &mut agg,
                op(1),
                mig(1),
                &manual_snap(),
                parts,
                &source,
                &dest,
                1010,
            );
            assert_eq!(result.is_ok(), ok, "{method:?}");
        }
    }

    #[test]
    fn begin_lifecycle_matrix() {
        let blocked: Vec<SnapAxes> = vec![
            SnapAxes {
                phase: SpaceCloudMigrationLifecyclePhase::RecoveryHold,
                status: Some(SpaceStatus::RecoveryHold),
                ..manual_axes()
            },
            SnapAxes {
                phase: SpaceCloudMigrationLifecyclePhase::DeletePendingProvider,
                status: Some(SpaceStatus::DeletePendingProvider),
                ..manual_axes()
            },
            SnapAxes {
                phase: SpaceCloudMigrationLifecyclePhase::Deleted,
                status: Some(SpaceStatus::Deleted),
                ..manual_axes()
            },
            SnapAxes {
                phase: SpaceCloudMigrationLifecyclePhase::TransferWaiting,
                ..manual_axes()
            },
            SnapAxes {
                phase: SpaceCloudMigrationLifecyclePhase::TransferCopying,
                ..manual_axes()
            },
            SnapAxes {
                phase: SpaceCloudMigrationLifecyclePhase::TransferPendingClosure,
                status: Some(SpaceStatus::TransferPending),
                ..manual_axes()
            },
            SnapAxes {
                phase: SpaceCloudMigrationLifecyclePhase::Unknown,
                ..manual_axes()
            },
            SnapAxes {
                status: Some(SpaceStatus::Locked(LockReason::SecurityEvent)),
                ..manual_axes()
            },
            SnapAxes {
                status: Some(SpaceStatus::DraftOrInvited),
                ..manual_axes()
            },
            SnapAxes {
                status: None,
                ..manual_axes()
            },
            SnapAxes {
                over_limit: true,
                ..manual_axes()
            },
            SnapAxes {
                expired: true,
                ..manual_axes()
            },
        ];
        for axes in blocked {
            let (mut agg, source, dest) = genesis();
            let parts = begin_parts(op(1), &source, &dest, 1010);
            assert_eq!(
                begin_with_parts(
                    &mut agg,
                    op(1),
                    mig(1),
                    &snap(axes),
                    parts,
                    &source,
                    &dest,
                    1010,
                )
                .unwrap_err(),
                SpaceCloudMigrationError::LifecycleNotEligible
            );
        }
        // Locked(Cloud) mà nguồn còn phục vụ: bắt đầu được (đây là
        // đường thoát khỏi khóa cloud/quota/chính sách).
        let (mut agg, source, dest) = genesis();
        let axes = SnapAxes {
            status: Some(SpaceStatus::Locked(LockReason::CloudQuotaOrPolicy)),
            ..manual_axes()
        };
        let parts = begin_parts(op(1), &source, &dest, 1010);
        begin_with_parts(
            &mut agg,
            op(1),
            mig(1),
            &snap(axes),
            parts,
            &source,
            &dest,
            1010,
        )
        .unwrap();
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Copying);
    }

    #[test]
    fn begin_destination_matrix() {
        // Đích trùng đích hiện tại.
        let (mut agg, source, _dest) = genesis();
        let parts = begin_parts(op(1), &source, &source, 1010);
        assert_eq!(
            begin_with_parts(
                &mut agg,
                op(1),
                mig(1),
                &manual_snap(),
                parts,
                &source,
                &source,
                1010,
            )
            .unwrap_err(),
            SpaceCloudMigrationError::DestinationMismatch
        );
        // Đích thuộc thành viên, không thuộc chủ.
        let (mut agg, source, _dest) = genesis();
        let member_dest = conn(member(), 70, 71, CloudProvider::GoogleDrive, 72, 900);
        let parts = begin_parts(op(1), &source, &member_dest, 1010);
        assert_eq!(
            begin_with_parts(
                &mut agg,
                op(1),
                mig(1),
                &manual_snap(),
                parts,
                &source,
                &member_dest,
                1010,
            )
            .unwrap_err(),
            SpaceCloudMigrationError::DestinationMismatch
        );
        // Đích suy giảm chặn; đích mất ủy quyền chặn.
        for dest in [degraded(dest_conn()), auth_lost(dest_conn())] {
            let (mut agg, source, _d) = genesis();
            let parts = begin_parts(op(1), &source, &dest, 1010);
            assert_eq!(
                begin_with_parts(
                    &mut agg,
                    op(1),
                    mig(1),
                    &manual_snap(),
                    parts,
                    &source,
                    &dest,
                    1010,
                )
                .unwrap_err(),
                SpaceCloudMigrationError::DestinationNotUsable
            );
        }
        // Nguồn mất ủy quyền chặn; nguồn suy giảm thủ công được.
        let (mut agg, _s, dest) = genesis();
        let locked_source = auth_lost(source_conn());
        let parts = begin_parts(op(1), &locked_source, &dest, 1010);
        assert_eq!(
            begin_with_parts(
                &mut agg,
                op(1),
                mig(1),
                &manual_snap(),
                parts,
                &locked_source,
                &dest,
                1010,
            )
            .unwrap_err(),
            SpaceCloudMigrationError::SourceNotServing
        );
        let (mut agg, _s, dest) = genesis();
        let degraded_source = degraded(source_conn());
        let parts = begin_parts(op(1), &degraded_source, &dest, 1010);
        begin_with_parts(
            &mut agg,
            op(1),
            mig(1),
            &manual_snap(),
            parts,
            &degraded_source,
            &dest,
            1010,
        )
        .unwrap();
        // Đích cùng tài khoản provider với nguồn bị từ chối.
        let (mut agg, source, _d) = genesis();
        let same_account = conn(owner(), 60, 61, CloudProvider::GoogleDrive, 32, 900);
        let parts = begin_parts(op(1), &source, &same_account, 1010);
        assert_eq!(
            begin_with_parts(
                &mut agg,
                op(1),
                mig(1),
                &manual_snap(),
                parts,
                &source,
                &same_account,
                1010,
            )
            .unwrap_err(),
            SpaceCloudMigrationError::SameProviderAccount
        );
        // Cùng provider khác tài khoản provider: được.
        let (mut agg, source, _d) = genesis();
        let other_account = dest2_conn();
        let parts = begin_parts(op(1), &source, &other_account, 1010);
        begin_with_parts(
            &mut agg,
            op(1),
            mig(1),
            &manual_snap(),
            parts,
            &source,
            &other_account,
            1010,
        )
        .unwrap();
    }

    #[test]
    fn begin_automatic_requires_degraded_source_and_exact_consent() {
        let begin_auto =
            |agg: &mut SpaceCloudStorage,
             source: &AccountCloudConnection,
             dest: &AccountCloudConnection,
             consent_assertion: VerifiedFallbackConsentAssertion| {
                agg.begin(
                    op(1),
                    mig(1),
                    &system_snap(),
                    SpaceCloudMigrationBeginAuthority::Automatic(consent_assertion),
                    inventory(op(1), pair(source), 4, 1000, 1010),
                    free_assertion(
                        op(1),
                        pair(dest),
                        DestinationFreeSpace::Known { free_bytes: 1000 },
                        1010,
                    ),
                    &quota(pair(dest), 0, 0, 1000),
                    source,
                    dest,
                    policy(),
                    at(1010),
                )
            };
        // Nguồn khỏe: không tự chuyển.
        let (mut agg, source, dest) = genesis();
        assert_eq!(
            begin_auto(
                &mut agg,
                &source,
                &dest,
                consent(op(1), pair(&source), pair(&dest), 1010),
            )
            .unwrap_err(),
            SpaceCloudMigrationError::SourceNotServing
        );
        // Nguồn suy giảm + đồng ý exact: được, audit chế độ tự động.
        let (mut agg, _s, dest) = genesis();
        let degraded_source = degraded(source_conn());
        let outcome = begin_auto(
            &mut agg,
            &degraded_source,
            &dest,
            consent(op(1), pair(&degraded_source), pair(&dest), 1010),
        )
        .unwrap();
        assert!(matches!(
            outcome,
            SpaceCloudMigrationOutcome::Applied { effects }
                if effects[0]
                    == audit(SpaceCloudMigrationAuditKind::Begun {
                        mode: SpaceCloudMigrationMode::Automatic,
                    })
        ));
        // Nguồn mất ủy quyền: không tự chuyển.
        let (mut agg, _s, dest) = genesis();
        let locked_source = auth_lost(source_conn());
        assert_eq!(
            begin_auto(
                &mut agg,
                &locked_source,
                &dest,
                consent(op(1), pair(&locked_source), pair(&dest), 1010),
            )
            .unwrap_err(),
            SpaceCloudMigrationError::SourceNotServing
        );
        // Đồng ý transplant từng trục bị từ chối.
        let transplants: Vec<Mutator<VerifiedFallbackConsentAssertion>> = vec![
            Box::new(|a| a.owner = member()),
            Box::new(|a| a.space_id = id(21, SpaceId::from_uuid)),
            Box::new(|a| a.from = pair(&dest2_conn())),
            Box::new(|a| a.to = pair(&dest2_conn())),
            Box::new(|a| a.operation_id = op(99)),
            Box::new(|a| a.mode = SpaceCloudMigrationMode::Manual),
        ];
        for transplant in transplants {
            let (mut agg, _s, dest) = genesis();
            let degraded_source = degraded(source_conn());
            let mut assertion = consent(op(1), pair(&degraded_source), pair(&dest), 1010);
            transplant(&mut assertion);
            assert_eq!(
                begin_auto(&mut agg, &degraded_source, &dest, assertion).unwrap_err(),
                SpaceCloudMigrationError::AssertionMismatch
            );
        }
        // Tự động với actor người dùng bị từ chối.
        let (mut agg, _s, dest) = genesis();
        let degraded_source = degraded(source_conn());
        assert_eq!(
            agg.begin(
                op(1),
                mig(1),
                &manual_snap(),
                SpaceCloudMigrationBeginAuthority::Automatic(consent(
                    op(1),
                    pair(&degraded_source),
                    pair(&dest),
                    1010,
                )),
                inventory(op(1), pair(&degraded_source), 4, 1000, 1010),
                free_assertion(
                    op(1),
                    pair(&dest),
                    DestinationFreeSpace::Known { free_bytes: 1000 },
                    1010,
                ),
                &quota(pair(&dest), 0, 0, 1000),
                &degraded_source,
                &dest,
                policy(),
                at(1010),
            )
            .unwrap_err(),
            SpaceCloudMigrationError::ActorNotOwner
        );
    }

    #[test]
    fn begin_assertion_transplant_every_axis() {
        let transplants: Vec<Mutator<BeginParts>> = vec![
            Box::new(|p| p.reauth.owner = member()),
            Box::new(|p| p.reauth.device_id = secondary()),
            Box::new(|p| p.reauth.space_id = id(21, SpaceId::from_uuid)),
            Box::new(|p| p.reauth.from = pair(&dest2_conn())),
            Box::new(|p| p.reauth.to = pair(&dest2_conn())),
            Box::new(|p| p.reauth.operation_id = op(99)),
            Box::new(|p| p.inventory.space_id = id(21, SpaceId::from_uuid)),
            Box::new(|p| p.inventory.owner = member()),
            Box::new(|p| p.inventory.from = pair(&dest2_conn())),
            Box::new(|p| p.inventory.epoch = Epoch::from_raw(2).unwrap()),
            Box::new(|p| p.inventory.policy_version = PolicyVersion::new(2)),
            Box::new(|p| p.inventory.operation_id = op(99)),
            Box::new(|p| p.free.space_id = id(21, SpaceId::from_uuid)),
            Box::new(|p| p.free.owner = member()),
            Box::new(|p| p.free.to = pair(&dest2_conn())),
            Box::new(|p| p.free.epoch = Epoch::from_raw(2).unwrap()),
            Box::new(|p| p.free.policy_version = PolicyVersion::new(2)),
            Box::new(|p| p.free.operation_id = op(99)),
            Box::new(|p| p.quota.owner = member()),
            Box::new(|p| p.quota.space_id = id(21, SpaceId::from_uuid)),
            Box::new(|p| p.quota.destination = pair(&dest2_conn())),
        ];
        for transplant in transplants {
            let (mut agg, source, dest) = genesis();
            let mut parts = begin_parts(op(1), &source, &dest, 1010);
            transplant(&mut parts);
            assert_eq!(
                begin_with_parts(
                    &mut agg,
                    op(1),
                    mig(1),
                    &manual_snap(),
                    parts,
                    &source,
                    &dest,
                    1010,
                )
                .unwrap_err(),
                SpaceCloudMigrationError::AssertionMismatch
            );
            assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Idle);
        }
        // Đối chứng: không transplant thì qua.
        let (mut agg, source, dest) = genesis();
        begin_ok(&mut agg, &source, &dest);
    }

    #[test]
    fn cto_window_cap_matrix_entry_boundaries_and_rehydrate() {
        // Ma trận trần CTO 300 qua entry thật begin (các cửa sổ
        // dài 100): 299/300 qua, 301/0/-1/i64::MAX InvalidPolicy
        // không mutate; struct-literal và gán lại trường pub đều
        // bị chặn.
        let begin = |policy_value: SpaceCloudMigrationPolicy| {
            let (mut agg, source, dest) = genesis();
            let parts = begin_parts(op(1), &source, &dest, 1010);
            let generation = agg.generation();
            let result = agg.begin(
                op(1),
                mig(1),
                &manual_snap(),
                manual_authority(parts.reauth),
                parts.inventory,
                parts.free,
                &parts.quota,
                &source,
                &dest,
                policy_value,
                at(1010),
            );
            (result, agg.generation(), generation)
        };
        for cap in [299, 300] {
            let (result, generation, before) = begin(SpaceCloudMigrationPolicy {
                max_assertion_window_secs: cap,
            });
            assert!(result.is_ok(), "cap={cap}");
            assert_eq!(generation, before + 1);
        }
        let mut pub_policy = SpaceCloudMigrationPolicy::cto();
        pub_policy.max_assertion_window_secs = 301;
        for policy_value in [
            SpaceCloudMigrationPolicy {
                max_assertion_window_secs: 301,
            },
            SpaceCloudMigrationPolicy {
                max_assertion_window_secs: 0,
            },
            SpaceCloudMigrationPolicy {
                max_assertion_window_secs: -1,
            },
            SpaceCloudMigrationPolicy {
                max_assertion_window_secs: i64::MAX,
            },
            pub_policy,
        ] {
            let (result, generation, before) = begin(policy_value);
            assert_eq!(result.unwrap_err(), SpaceCloudMigrationError::InvalidPolicy);
            assert_eq!(generation, before);
        }
        // Biên: reauth dài đúng trần 300 qua, 301 quá dài; now =
        // valid-1 qua, now = valid ngoài cửa sổ (các khẳng định
        // còn lại cùng valid 1110).
        let (mut agg, source, dest) = genesis();
        let mut parts = begin_parts(op(1), &source, &dest, 1010);
        parts.reauth =
            VerifiedMigrationReauthenticationAssertion::from_server_verification_with_session(
                owner(),
                primary(),
                space(),
                pair(&source),
                pair(&dest),
                epoch(),
                pv(),
                op(1),
                ReauthenticationMethod::VaultPassword,
                at(1010),
                at(1310),
                presenter_session_binding(),
            );
        assert!(
            begin_with_parts(
                &mut agg,
                op(1),
                mig(1),
                &manual_snap(),
                parts,
                &source,
                &dest,
                1010,
            )
            .is_ok()
        );
        for (now, expected) in [
            (1109, None),
            (
                1110,
                Some(SpaceCloudMigrationError::AssertionOutsideValidityWindow),
            ),
        ] {
            let (mut agg, source, dest) = genesis();
            let parts = begin_parts(op(1), &source, &dest, 1010);
            let result = begin_with_parts(
                &mut agg,
                op(1),
                mig(1),
                &manual_snap(),
                parts,
                &source,
                &dest,
                now,
            );
            assert_eq!(result.err(), expected, "now={now}");
        }
        // Rehydrate: chính sách 301 là InvalidPolicy ở đầu, thắng
        // cả hàng rào lệch (SnapshotMismatch).
        let (agg, _source, _dest) = genesis();
        let expected = ExpectedSpaceCloudStorageBinding {
            space_id: space(),
            owner: owner(),
            destination: agg.destination(),
            generation: agg.generation() + 1,
        };
        assert_eq!(
            SpaceCloudStorage::rehydrate(
                agg.to_record(),
                &expected,
                SpaceCloudMigrationPolicy {
                    max_assertion_window_secs: 301,
                },
            )
            .unwrap_err(),
            SpaceCloudMigrationError::InvalidPolicy
        );
    }

    #[test]
    fn begin_window_boundaries_and_policy_extremes() {
        // Biên cửa sổ: observed_at == now, valid_until == now + 1.
        let (mut agg, source, dest) = genesis();
        let mut parts = begin_parts(op(1), &source, &dest, 1010);
        parts.reauth.valid_until = at(1011);
        parts.inventory.valid_until = at(1011);
        parts.free.valid_until = at(1011);
        begin_with_parts(
            &mut agg,
            op(1),
            mig(1),
            &manual_snap(),
            parts,
            &source,
            &dest,
            1010,
        )
        .unwrap();
        // valid_until == now: ngoài cửa sổ.
        let (mut agg, source, dest) = genesis();
        let mut parts = begin_parts(op(1), &source, &dest, 1010);
        parts.reauth.valid_until = at(1010);
        assert_eq!(
            begin_with_parts(
                &mut agg,
                op(1),
                mig(1),
                &manual_snap(),
                parts,
                &source,
                &dest,
                1010,
            )
            .unwrap_err(),
            SpaceCloudMigrationError::AssertionOutsideValidityWindow
        );
        // observed_at == now + 1: ngoài cửa sổ.
        let (mut agg, source, dest) = genesis();
        let mut parts = begin_parts(op(1), &source, &dest, 1010);
        parts.inventory.observed_at = at(1011);
        parts.inventory.valid_until = at(1111);
        assert_eq!(
            begin_with_parts(
                &mut agg,
                op(1),
                mig(1),
                &manual_snap(),
                parts,
                &source,
                &dest,
                1010,
            )
            .unwrap_err(),
            SpaceCloudMigrationError::AssertionOutsideValidityWindow
        );
        // observed_at trước mốc sự kiện cuối (genesis 1000).
        let (mut agg, source, dest) = genesis();
        let mut parts = begin_parts(op(1), &source, &dest, 1010);
        parts.free.observed_at = at(999);
        parts.free.valid_until = at(1099);
        assert_eq!(
            begin_with_parts(
                &mut agg,
                op(1),
                mig(1),
                &manual_snap(),
                parts,
                &source,
                &dest,
                1010,
            )
            .unwrap_err(),
            SpaceCloudMigrationError::AssertionOutsideValidityWindow
        );
        // Độ dài đúng trần 300 được, trần + 1 bị từ chối.
        let (mut agg, source, dest) = genesis();
        let mut parts = begin_parts(op(1), &source, &dest, 1010);
        parts.reauth.valid_until = at(1310);
        begin_with_parts(
            &mut agg,
            op(1),
            mig(1),
            &manual_snap(),
            parts,
            &source,
            &dest,
            1010,
        )
        .unwrap();
        let (mut agg, source, dest) = genesis();
        let mut parts = begin_parts(op(1), &source, &dest, 1010);
        parts.reauth.valid_until = at(1311);
        assert_eq!(
            begin_with_parts(
                &mut agg,
                op(1),
                mig(1),
                &manual_snap(),
                parts,
                &source,
                &dest,
                1010,
            )
            .unwrap_err(),
            SpaceCloudMigrationError::AssertionWindowTooLong
        );
        // Cửa sổ tràn i64 và chính sách không dương/cực trị.
        let (mut agg, source, dest) = genesis();
        let mut parts = begin_parts(op(1), &source, &dest, 1010);
        parts.reauth.observed_at = at(i64::MIN);
        parts.reauth.valid_until = at(i64::MAX);
        assert_eq!(
            agg.begin(
                op(1),
                mig(1),
                &manual_snap(),
                manual_authority(parts.reauth),
                parts.inventory,
                parts.free,
                &parts.quota,
                &source,
                &dest,
                SpaceCloudMigrationPolicy {
                    max_assertion_window_secs: 300,
                },
                at(1010),
            )
            .unwrap_err(),
            SpaceCloudMigrationError::AssertionWindowTooLong
        );
        for cap in [0, -1, i64::MIN] {
            let (mut agg, source, dest) = genesis();
            let parts = begin_parts(op(1), &source, &dest, 1010);
            assert_eq!(
                agg.begin(
                    op(1),
                    mig(1),
                    &manual_snap(),
                    manual_authority(parts.reauth),
                    parts.inventory,
                    parts.free,
                    &parts.quota,
                    &source,
                    &dest,
                    SpaceCloudMigrationPolicy {
                        max_assertion_window_secs: cap,
                    },
                    at(1010),
                )
                .unwrap_err(),
                SpaceCloudMigrationError::InvalidPolicy
            );
        }
        // Đồng hồ lùi trước mốc sự kiện cuối.
        let (mut agg, source, dest) = genesis();
        let parts = begin_parts(op(1), &source, &dest, 999);
        assert_eq!(
            begin_with_parts(
                &mut agg,
                op(1),
                mig(1),
                &manual_snap(),
                parts,
                &source,
                &dest,
                999,
            )
            .unwrap_err(),
            SpaceCloudMigrationError::ClockRollback
        );
    }

    #[test]
    fn begin_inventory_free_quota_boundaries_and_empty_space() {
        // free bằng tổng được (helper), thiếu 1 bị từ chối, Unknown
        // bị từ chối.
        for (free_space, expected) in [
            (
                DestinationFreeSpace::Known { free_bytes: 999 },
                SpaceCloudMigrationError::InsufficientFreeSpace,
            ),
            (
                DestinationFreeSpace::Unknown,
                SpaceCloudMigrationError::FreeSpaceUnknown,
            ),
        ] {
            let (mut agg, source, dest) = genesis();
            let mut parts = begin_parts(op(1), &source, &dest, 1010);
            parts.free.free_space = free_space;
            assert_eq!(
                begin_with_parts(
                    &mut agg,
                    op(1),
                    mig(1),
                    &manual_snap(),
                    parts,
                    &source,
                    &dest,
                    1010,
                )
                .unwrap_err(),
                expected
            );
        }
        // Quota: used+reserved bằng limit được dù total 1000 không
        // cộng (miễn tính trùng), vượt 1 và tràn u64 bị từ chối
        // fail-closed.
        let (mut agg, source, dest) = genesis();
        let mut parts = begin_parts(op(1), &source, &dest, 1010);
        parts.quota = quota(pair(&dest), 500, 400, 900);
        begin_with_parts(
            &mut agg,
            op(1),
            mig(1),
            &manual_snap(),
            parts,
            &source,
            &dest,
            1010,
        )
        .unwrap();
        // Security PoC: bản ghi của lần bắt đầu dùng miễn tính trùng
        // thật (used+reserved = limit, total 1000 không cộng) phải
        // rehydrate được — kiểm fingerprint không cộng lại total.
        rehydrate_round_trip(&agg);
        for (used, reserved, limit) in [(500, 400, 899), (u64::MAX, 1, u64::MAX), (1, 0, 0)] {
            let (mut agg, source, dest) = genesis();
            let mut parts = begin_parts(op(1), &source, &dest, 1010);
            parts.quota = quota(pair(&dest), used, reserved, limit);
            assert_eq!(
                begin_with_parts(
                    &mut agg,
                    op(1),
                    mig(1),
                    &manual_snap(),
                    parts,
                    &source,
                    &dest,
                    1010,
                )
                .unwrap_err(),
                SpaceCloudMigrationError::QuotaExceeded
            );
        }
        // Tổng cực trị u64::MAX với free/quota cực trị: bắt đầu được.
        let (mut agg, source, dest) = genesis();
        let parts = BeginParts {
            reauth: reauth(op(1), pair(&source), pair(&dest), 1010),
            inventory: inventory(op(1), pair(&source), u64::MAX, u64::MAX, 1010),
            free: free_assertion(
                op(1),
                pair(&dest),
                DestinationFreeSpace::Known {
                    free_bytes: u64::MAX,
                },
                1010,
            ),
            quota: quota(pair(&dest), 0, 0, u64::MAX),
        };
        begin_with_parts(
            &mut agg,
            op(1),
            mig(1),
            &manual_snap(),
            parts,
            &source,
            &dest,
            1010,
        )
        .unwrap();
        assert_eq!(agg.migration_totals(), Some((u64::MAX, u64::MAX)));
        // Space rỗng 0/0: toàn bộ vòng đời tới terminal.
        let (mut agg, source, dest) = genesis();
        let parts = BeginParts {
            reauth: reauth(op(1), pair(&source), pair(&dest), 1010),
            inventory: inventory(op(1), pair(&source), 0, 0, 1010),
            free: free_assertion(
                op(1),
                pair(&dest),
                DestinationFreeSpace::Known { free_bytes: 0 },
                1010,
            ),
            quota: quota(pair(&dest), 0, 0, 0),
        };
        begin_with_parts(
            &mut agg,
            op(1),
            mig(1),
            &manual_snap(),
            parts,
            &source,
            &dest,
            1010,
        )
        .unwrap();
        let assertion =
            verify_assertion(op(2), &agg, MigrationVerificationConclusion::Verified, 1020);
        agg.verify(op(2), &system_snap(), assertion, policy(), at(1020))
            .unwrap();
        agg.commit(op(3), mig(1), &system_snap(), &dest, policy(), at(1030))
            .unwrap();
        confirm_cleanup_ok(&mut agg, 4, 1040);
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Idle);
        assert_eq!(agg.destination(), pair(&dest));
    }

    #[test]
    fn progress_monotonic_nochange_regression_exceeds_no_auto_complete() {
        let (mut agg, _source, _dest) = copying();
        // Bằng cũ 0/0: NoChange không ghi.
        let generation = agg.generation();
        assert_eq!(
            progress_ok(&mut agg, 2, 0, 0, 1015),
            SpaceCloudMigrationOutcome::NoChange
        );
        assert_eq!(agg.generation(), generation);
        // Tăng một trục, trục kia giữ nguyên: được.
        let outcome = progress_ok(&mut agg, 3, 2, 0, 1020);
        assert_eq!(
            outcome,
            SpaceCloudMigrationOutcome::Applied {
                effects: vec![audit(SpaceCloudMigrationAuditKind::ProgressRecorded)],
            }
        );
        assert_eq!(
            progress_ok(&mut agg, 4, 2, 500, 1025),
            SpaceCloudMigrationOutcome::Applied {
                effects: vec![audit(SpaceCloudMigrationAuditKind::ProgressRecorded)],
            }
        );
        // Bằng cũ cả hai trục: NoChange, định danh không tiêu hao —
        // dùng lại cùng định danh cho tiến trình thật được.
        let generation = agg.generation();
        assert_eq!(
            progress_ok(&mut agg, 5, 2, 500, 1026),
            SpaceCloudMigrationOutcome::NoChange
        );
        assert_eq!(agg.generation(), generation);
        progress_ok(&mut agg, 5, 3, 500, 1027);
        // Lùi một trục bị từ chối.
        let assertion = progress_assertion(op(6), &agg, 2, 600, 1028);
        assert_eq!(
            agg.report_progress(op(6), &system_snap(), assertion, policy(), at(1028),)
                .unwrap_err(),
            SpaceCloudMigrationError::ProgressRegression
        );
        let assertion = progress_assertion(op(6), &agg, 3, 499, 1028);
        assert_eq!(
            agg.report_progress(op(6), &system_snap(), assertion, policy(), at(1028),)
                .unwrap_err(),
            SpaceCloudMigrationError::ProgressRegression
        );
        // Vượt tổng một trục bị từ chối.
        let assertion = progress_assertion(op(6), &agg, 5, 500, 1028);
        assert_eq!(
            agg.report_progress(op(6), &system_snap(), assertion, policy(), at(1028),)
                .unwrap_err(),
            SpaceCloudMigrationError::ProgressExceedsTotal
        );
        let assertion = progress_assertion(op(6), &agg, 3, 1001, 1028);
        assert_eq!(
            agg.report_progress(op(6), &system_snap(), assertion, policy(), at(1028),)
                .unwrap_err(),
            SpaceCloudMigrationError::ProgressExceedsTotal
        );
        // Đạt tổng không tự hoàn tất: vẫn Copying, con trỏ ở nguồn.
        progress_ok(&mut agg, 7, 4, 1000, 1030);
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Copying);
        assert_eq!(agg.destination(), agg.migration_route().unwrap().0);
        // Transplant khẳng định tiến trình từng trục.
        let transplants: Vec<Mutator<VerifiedMigrationProgressAssertion>> = vec![
            Box::new(|a| a.migration_id = mig(99)),
            Box::new(|a| a.space_id = id(21, SpaceId::from_uuid)),
            Box::new(|a| a.owner = member()),
            Box::new(|a| a.from = pair(&dest2_conn())),
            Box::new(|a| a.to = pair(&dest2_conn())),
            Box::new(|a| a.epoch = Epoch::from_raw(2).unwrap()),
            Box::new(|a| a.policy_version = PolicyVersion::new(2)),
            Box::new(|a| a.operation_id = op(99)),
        ];
        for transplant in transplants {
            let mut assertion = progress_assertion(op(8), &agg, 4, 1000, 1035);
            transplant(&mut assertion);
            assert_eq!(
                agg.report_progress(op(8), &system_snap(), assertion, policy(), at(1035),)
                    .unwrap_err(),
                SpaceCloudMigrationError::AssertionMismatch
            );
        }
    }

    #[test]
    fn verify_conclusions_missing_mismatch_unknown_incomplete() {
        // Verified khi chép thiếu trục bị từ chối, không tiêu hao
        // định danh: chép đủ rồi thử lại cùng định danh được.
        let (mut agg, _s, _d) = copying();
        progress_ok(&mut agg, 2, 4, 999, 1020);
        let assertion =
            verify_assertion(op(3), &agg, MigrationVerificationConclusion::Verified, 1025);
        assert_eq!(
            agg.verify(op(3), &system_snap(), assertion, policy(), at(1025))
                .unwrap_err(),
            SpaceCloudMigrationError::VerificationIncomplete
        );
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Copying);
        progress_ok(&mut agg, 4, 4, 1000, 1026);
        let assertion =
            verify_assertion(op(3), &agg, MigrationVerificationConclusion::Verified, 1027);
        let outcome = agg
            .verify(op(3), &system_snap(), assertion, policy(), at(1027))
            .unwrap();
        assert_eq!(
            outcome,
            SpaceCloudMigrationOutcome::Applied {
                effects: vec![audit(SpaceCloudMigrationAuditKind::Verified)],
            }
        );
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Verified);
        // Unknown bị từ chối không đổi trạng thái, thử lại cùng định
        // danh với kết luận thật được.
        let (mut agg, _s, _d) = copying();
        progress_ok(&mut agg, 2, 4, 1000, 1020);
        let assertion =
            verify_assertion(op(3), &agg, MigrationVerificationConclusion::Unknown, 1025);
        assert_eq!(
            agg.verify(op(3), &system_snap(), assertion, policy(), at(1025))
                .unwrap_err(),
            SpaceCloudMigrationError::UnknownConclusion
        );
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Copying);
        let assertion =
            verify_assertion(op(3), &agg, MigrationVerificationConclusion::Verified, 1026);
        agg.verify(op(3), &system_snap(), assertion, policy(), at(1026))
            .unwrap();
        // Missing/Mismatch: thất bại chờ dọn bản đích dở, con trỏ ở
        // nguồn, hiệu ứng exact.
        for (conclusion, cause) in [
            (
                MigrationVerificationConclusion::Missing,
                MigrationFailureCause::VerificationMissing,
            ),
            (
                MigrationVerificationConclusion::Mismatch,
                MigrationFailureCause::VerificationMismatch,
            ),
        ] {
            let (mut agg, source, dest) = copying();
            progress_ok(&mut agg, 2, 1, 100, 1020);
            let assertion = verify_assertion(op(3), &agg, conclusion, 1025);
            let outcome = agg
                .verify(op(3), &system_snap(), assertion, policy(), at(1025))
                .unwrap();
            assert_eq!(
                outcome,
                SpaceCloudMigrationOutcome::Applied {
                    effects: vec![
                        audit(SpaceCloudMigrationAuditKind::Failed { cause }),
                        SpaceCloudMigrationEffect::CleanupDestinationCopy {
                            migration_id: mig(1),
                            destination: pair(&dest),
                        },
                        SpaceCloudMigrationEffect::NotifySpaceMembers {
                            kind: SpaceCloudMigrationNotificationKind::Failed { cause },
                        },
                    ],
                }
            );
            assert_eq!(agg.phase(), SpaceCloudMigrationPhase::FailedCleanupPending);
            assert_eq!(agg.destination(), pair(&source));
            assert!(agg.write_freeze());
            assert_eq!(
                agg.cleanup_obligation(),
                Some(obligation(
                    mig(1),
                    MigrationCleanupKind::PartialDestinationCopy,
                    pair(&dest)
                ))
            );
        }
    }

    #[test]
    fn fence_change_mid_migration_blocks_progress_verify_commit_abort_escapes() {
        let (mut agg, _source, dest) = copying();
        // Ảnh chụp epoch đổi: tiến trình bị từ chối.
        let axes = SnapAxes {
            epoch: Epoch::from_raw(2).unwrap(),
            ..system_axes()
        };
        let assertion = progress_assertion(op(2), &agg, 1, 100, 1020);
        assert_eq!(
            agg.report_progress(op(2), &snap(axes), assertion, policy(), at(1020))
                .unwrap_err(),
            SpaceCloudMigrationError::AssertionMismatch
        );
        // Ảnh chụp policy_version đổi: kiểm chứng bị từ chối.
        progress_ok(&mut agg, 2, 4, 1000, 1020);
        let axes = SnapAxes {
            policy_version: PolicyVersion::new(2),
            ..system_axes()
        };
        let assertion =
            verify_assertion(op(3), &agg, MigrationVerificationConclusion::Verified, 1025);
        assert_eq!(
            agg.verify(op(3), &snap(axes), assertion, policy(), at(1025))
                .unwrap_err(),
            SpaceCloudMigrationError::AssertionMismatch
        );
        // Kiểm chứng đúng hàng rào, commit với policy đổi bị từ chối.
        let assertion =
            verify_assertion(op(3), &agg, MigrationVerificationConclusion::Verified, 1026);
        agg.verify(op(3), &system_snap(), assertion, policy(), at(1026))
            .unwrap();
        let axes = SnapAxes {
            policy_version: PolicyVersion::new(2),
            ..system_axes()
        };
        assert_eq!(
            agg.commit(op(4), mig(1), &snap(axes), &dest, policy(), at(1030))
                .unwrap_err(),
            SpaceCloudMigrationError::AssertionMismatch
        );
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Verified);
        // Hủy hệ thống với hàng rào đã đổi là đường thoát; dọn bằng
        // khẳng định hàng rào gốc vẫn terminal hóa được.
        let axes = SnapAxes {
            epoch: Epoch::from_raw(2).unwrap(),
            policy_version: PolicyVersion::new(2),
            ..system_axes()
        };
        agg.abort(
            op(5),
            mig(1),
            &snap(axes),
            MigrationAborter::System,
            policy(),
            at(1035),
        )
        .unwrap();
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::AbortedCleanupPending);
        confirm_cleanup_ok(&mut agg, 6, 1040);
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Idle);
        // Chủ đổi giữa chừng: ảnh chụp chủ khác bị từ chối mọi đường
        // tiếp tục.
        let (mut agg, _s, _d) = copying();
        let axes = SnapAxes {
            owner: member(),
            ..system_axes()
        };
        let assertion = progress_assertion(op(2), &agg, 1, 100, 1020);
        assert_eq!(
            agg.report_progress(op(2), &snap(axes), assertion, policy(), at(1020))
                .unwrap_err(),
            SpaceCloudMigrationError::SnapshotMismatch
        );
    }

    #[test]
    fn authorization_lost_each_phase() {
        // Copying, nguồn mất ủy quyền.
        let (mut agg, _s, dest) = copying();
        let locked_source = auth_lost(source_conn());
        let outcome = agg
            .observe_authorization_lost(
                op(2),
                mig(1),
                &system_snap(),
                &locked_source,
                &dest,
                policy(),
                at(1020),
            )
            .unwrap();
        let cause = MigrationFailureCause::AuthorizationLost {
            side: MigrationAuthorizationLostSide::Source,
        };
        assert_eq!(
            outcome,
            SpaceCloudMigrationOutcome::Applied {
                effects: vec![
                    audit(SpaceCloudMigrationAuditKind::Failed { cause }),
                    SpaceCloudMigrationEffect::CleanupDestinationCopy {
                        migration_id: mig(1),
                        destination: pair(&dest),
                    },
                    SpaceCloudMigrationEffect::NotifySpaceMembers {
                        kind: SpaceCloudMigrationNotificationKind::Failed { cause },
                    },
                ],
            }
        );
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::FailedCleanupPending);
        // Quan sát lại khi đã chờ dọn: NoChange không ghi, nghĩa vụ
        // giữ nguyên.
        let generation = agg.generation();
        assert_eq!(
            agg.observe_authorization_lost(
                op(3),
                mig(1),
                &system_snap(),
                &locked_source,
                &auth_lost(dest_conn()),
                policy(),
                at(1025),
            )
            .unwrap(),
            SpaceCloudMigrationOutcome::NoChange
        );
        assert_eq!(agg.generation(), generation);
        assert!(agg.cleanup_obligation().is_some());
        // Verified, đích mất ủy quyền; cả hai mất ủy quyền.
        for (source, dest, side) in [
            (
                source_conn(),
                auth_lost(dest_conn()),
                MigrationAuthorizationLostSide::Destination,
            ),
            (
                auth_lost(source_conn()),
                auth_lost(dest_conn()),
                MigrationAuthorizationLostSide::Both,
            ),
        ] {
            let (mut agg, _s, _d) = verified();
            agg.observe_authorization_lost(
                op(9),
                mig(1),
                &system_snap(),
                &source,
                &dest,
                policy(),
                at(1040),
            )
            .unwrap();
            assert_eq!(agg.phase(), SpaceCloudMigrationPhase::FailedCleanupPending);
            assert_eq!(
                agg.last_operation().fingerprint.kind,
                SpaceCloudMigrationFingerprintKind::ObserveAuthorizationLost {
                    migration_id: mig(1),
                    owner: owner(),
                    from: agg.migration_route().unwrap().0,
                    to: agg.migration_route().unwrap().1,
                    epoch: epoch(),
                    policy_version: pv(),
                    side: Some(side),
                }
            );
        }
        // SourceCleanupPending: NoChange, nghĩa vụ dọn nguồn giữ.
        let (mut agg, _s, _d) = committed();
        assert_eq!(
            agg.observe_authorization_lost(
                op(9),
                mig(1),
                &system_snap(),
                &auth_lost(source_conn()),
                &dest_conn(),
                policy(),
                at(1050),
            )
            .unwrap(),
            SpaceCloudMigrationOutcome::NoChange
        );
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::SourceCleanupPending);
        // Idle: không lần chuyển để thất bại.
        let (mut agg, source, dest) = genesis();
        assert_eq!(
            agg.observe_authorization_lost(
                op(1),
                mig(1),
                &system_snap(),
                &auth_lost(source_conn()),
                &dest,
                policy(),
                at(1010),
            )
            .unwrap_err(),
            SpaceCloudMigrationError::InvalidPhase
        );
        let _ = source;
        // Cả hai còn phục vụ: quan sát không khớp.
        let (mut agg, source, dest) = copying();
        assert_eq!(
            agg.observe_authorization_lost(
                op(2),
                mig(1),
                &system_snap(),
                &source,
                &dest,
                policy(),
                at(1020),
            )
            .unwrap_err(),
            SpaceCloudMigrationError::ObservationMismatch
        );
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Copying);
    }

    #[test]
    fn commit_only_from_verified_pointer_and_effects_abort_after_commit() {
        // Commit trước Verified bị từ chối.
        let (mut agg, _s, dest) = copying();
        progress_ok(&mut agg, 2, 4, 1000, 1020);
        assert_eq!(
            agg.commit(op(3), mig(1), &system_snap(), &dest, policy(), at(1025))
                .unwrap_err(),
            SpaceCloudMigrationError::InvalidPhase
        );
        // Đích suy giảm/mất ủy quyền tại commit bị từ chối, vẫn
        // Verified để hủy hoặc chờ đích khỏe lại.
        let (mut agg, _s, _d) = verified();
        for dest in [degraded(dest_conn()), auth_lost(dest_conn())] {
            assert_eq!(
                agg.commit(op(4), mig(1), &system_snap(), &dest, policy(), at(1040))
                    .unwrap_err(),
                SpaceCloudMigrationError::DestinationNotUsable
            );
            assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Verified);
        }
        // Commit hạnh phúc: con trỏ đổi, nghĩa vụ dọn nguồn đúng một
        // lần, hiệu ứng exact.
        let (mut agg, source, dest) = verified();
        let outcome = agg
            .commit(op(4), mig(1), &manual_snap(), &dest, policy(), at(1040))
            .unwrap();
        assert_eq!(
            outcome,
            SpaceCloudMigrationOutcome::Applied {
                effects: vec![
                    audit(SpaceCloudMigrationAuditKind::Committed),
                    SpaceCloudMigrationEffect::RepointSpaceDestination {
                        from: pair(&source),
                        to: pair(&dest),
                    },
                    SpaceCloudMigrationEffect::CleanupSourceCopy {
                        migration_id: mig(1),
                        source: pair(&source),
                    },
                    SpaceCloudMigrationEffect::NotifySpaceMembers {
                        kind: SpaceCloudMigrationNotificationKind::Committed,
                    },
                ],
            }
        );
        assert_eq!(agg.destination(), pair(&dest));
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::SourceCleanupPending);
        assert!(agg.write_freeze());
        assert_eq!(
            agg.cleanup_obligation(),
            Some(obligation(
                mig(1),
                MigrationCleanupKind::SourceCopy,
                pair(&source)
            ))
        );
        // Sau commit không hủy được, cả chủ lẫn hệ thống.
        for (snapshot, by) in [
            (manual_snap(), MigrationAborter::Owner),
            (system_snap(), MigrationAborter::System),
        ] {
            assert_eq!(
                agg.abort(op(5), mig(1), &snapshot, by, policy(), at(1045))
                    .unwrap_err(),
                SpaceCloudMigrationError::InvalidPhase
            );
        }
        // Chờ đổi email chặn commit nhưng hủy vẫn chạy.
        let (mut agg, _s, dest) = verified();
        let axes = SnapAxes {
            restriction: AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Unknown,
            },
            ..system_axes()
        };
        assert_eq!(
            agg.commit(op(4), mig(1), &snap(axes), &dest, policy(), at(1040))
                .unwrap_err(),
            SpaceCloudMigrationError::AccountRestricted
        );
        let axes = SnapAxes {
            restriction: AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Unknown,
            },
            ..system_axes()
        };
        agg.abort(
            op(5),
            mig(1),
            &snap(axes),
            MigrationAborter::System,
            policy(),
            at(1045),
        )
        .unwrap();
    }

    #[test]
    fn abort_owner_and_system_paths() {
        // Chủ hủy ở Copying: hiệu ứng exact, về chờ dọn bản đích dở.
        let (mut agg, source, dest) = copying();
        let outcome = agg
            .abort(
                op(2),
                mig(1),
                &manual_snap(),
                MigrationAborter::Owner,
                policy(),
                at(1020),
            )
            .unwrap();
        assert_eq!(
            outcome,
            SpaceCloudMigrationOutcome::Applied {
                effects: vec![
                    audit(SpaceCloudMigrationAuditKind::Aborted {
                        by: MigrationAborter::Owner,
                    }),
                    SpaceCloudMigrationEffect::CleanupDestinationCopy {
                        migration_id: mig(1),
                        destination: pair(&dest),
                    },
                    SpaceCloudMigrationEffect::NotifySpaceMembers {
                        kind: SpaceCloudMigrationNotificationKind::Aborted,
                    },
                ],
            }
        );
        assert_eq!(agg.destination(), pair(&source));
        // Thành viên hủy bị từ chối; hệ thống hủy với actor bị từ
        // chối; hủy ở Idle/chờ dọn bị từ chối.
        let (mut agg, _s, _d) = copying();
        let axes = SnapAxes {
            actor: Some(member()),
            ..manual_axes()
        };
        assert_eq!(
            agg.abort(
                op(2),
                mig(1),
                &snap(axes),
                MigrationAborter::Owner,
                policy(),
                at(1020),
            )
            .unwrap_err(),
            SpaceCloudMigrationError::ActorNotOwner
        );
        assert_eq!(
            agg.abort(
                op(2),
                mig(1),
                &manual_snap(),
                MigrationAborter::System,
                policy(),
                at(1020),
            )
            .unwrap_err(),
            SpaceCloudMigrationError::ActorNotOwner
        );
        agg.abort(
            op(2),
            mig(1),
            &system_snap(),
            MigrationAborter::System,
            policy(),
            at(1020),
        )
        .unwrap();
        assert_eq!(
            agg.abort(
                op(3),
                mig(1),
                &system_snap(),
                MigrationAborter::System,
                policy(),
                at(1025),
            )
            .unwrap_err(),
            SpaceCloudMigrationError::InvalidPhase
        );
        let (mut agg, _s, _d) = genesis();
        assert_eq!(
            agg.abort(
                op(1),
                mig(1),
                &system_snap(),
                MigrationAborter::System,
                policy(),
                at(1010),
            )
            .unwrap_err(),
            SpaceCloudMigrationError::InvalidPhase
        );
    }

    #[test]
    fn cleanup_wrong_connection_kind_authorization_lost_unknown_then_retry() {
        let (mut agg, source, dest) = copying();
        agg.abort(
            op(2),
            mig(1),
            &system_snap(),
            MigrationAborter::System,
            policy(),
            at(1020),
        )
        .unwrap();
        // Dọn sai kết nối (nguồn thay vì bản đích dở).
        let mut assertion =
            cleanup_assertion(op(3), &agg, MigrationCleanupConclusion::Confirmed, 1025);
        assertion.cleanup_destination = pair(&source);
        assert_eq!(
            agg.confirm_cleanup(op(3), &system_snap(), assertion, policy(), at(1025),)
                .unwrap_err(),
            SpaceCloudMigrationError::CleanupMismatch
        );
        // Dọn sai loại.
        let mut assertion =
            cleanup_assertion(op(3), &agg, MigrationCleanupConclusion::Confirmed, 1025);
        assertion.cleanup_kind = MigrationCleanupKind::SourceCopy;
        assert_eq!(
            agg.confirm_cleanup(op(3), &system_snap(), assertion, policy(), at(1025),)
                .unwrap_err(),
            SpaceCloudMigrationError::CleanupMismatch
        );
        // Unknown bị từ chối không tiêu hao định danh.
        let assertion = cleanup_assertion(op(3), &agg, MigrationCleanupConclusion::Unknown, 1025);
        assert_eq!(
            agg.confirm_cleanup(op(3), &system_snap(), assertion, policy(), at(1025),)
                .unwrap_err(),
            SpaceCloudMigrationError::UnknownConclusion
        );
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::AbortedCleanupPending);
        // AuthorizationLost: ghi nhận, giữ pha + nghĩa vụ; thử lại
        // exact AlreadyApplied; định danh mới Confirmed terminal hóa
        // về Idle{from} + mở băng, không thông báo hoàn tất.
        let assertion = cleanup_assertion(
            op(3),
            &agg,
            MigrationCleanupConclusion::AuthorizationLost,
            1026,
        );
        let outcome = agg
            .confirm_cleanup(op(3), &system_snap(), assertion, policy(), at(1026))
            .unwrap();
        assert_eq!(
            outcome,
            SpaceCloudMigrationOutcome::Applied {
                effects: vec![audit(
                    SpaceCloudMigrationAuditKind::CleanupAuthorizationLost {
                        kind: MigrationCleanupKind::PartialDestinationCopy,
                    },
                )],
            }
        );
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::AbortedCleanupPending);
        let assertion = cleanup_assertion(
            op(3),
            &agg,
            MigrationCleanupConclusion::AuthorizationLost,
            1027,
        );
        assert_eq!(
            agg.confirm_cleanup(op(3), &system_snap(), assertion, policy(), at(1027),)
                .unwrap(),
            SpaceCloudMigrationOutcome::AlreadyApplied
        );
        let outcome = confirm_cleanup_ok(&mut agg, 4, 1030);
        assert_eq!(
            outcome,
            SpaceCloudMigrationOutcome::Applied {
                effects: vec![
                    audit(SpaceCloudMigrationAuditKind::CleanupConfirmed {
                        kind: MigrationCleanupKind::PartialDestinationCopy,
                    }),
                    SpaceCloudMigrationEffect::UnfreezeSpaceWrites { space_id: space() },
                ],
            }
        );
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Idle);
        assert_eq!(agg.destination(), pair(&source));
        assert!(!agg.write_freeze());
        assert_eq!(agg.referenced_connections(), vec![pair(&source)]);
        let _ = dest;
        // Hoàn tất: dọn nguồn Confirmed về Idle{to} + thông báo
        // Completed.
        let (mut agg, _source, dest) = committed();
        let outcome = confirm_cleanup_ok(&mut agg, 5, 1050);
        assert_eq!(
            outcome,
            SpaceCloudMigrationOutcome::Applied {
                effects: vec![
                    audit(SpaceCloudMigrationAuditKind::CleanupConfirmed {
                        kind: MigrationCleanupKind::SourceCopy,
                    }),
                    SpaceCloudMigrationEffect::UnfreezeSpaceWrites { space_id: space() },
                    SpaceCloudMigrationEffect::NotifySpaceMembers {
                        kind: SpaceCloudMigrationNotificationKind::Completed,
                    },
                ],
            }
        );
        assert_eq!(agg.destination(), pair(&dest));
        assert_eq!(agg.last_migration_id(), Some(mig(1)));
    }

    #[test]
    fn transfer_storage_postcommit_status_and_evidence_matrix() {
        let destination = conn(new_owner(), 80, 81, CloudProvider::OneDrive, 82, 900);
        use SpaceCloudMigrationLifecyclePhase as P;
        use SpaceStatus as S;
        let cases = [
            (P::Open, Some(S::DraftOrInvited), false, false, false, true),
            (
                P::Open,
                Some(S::Locked(LockReason::CloudQuotaOrPolicy)),
                true,
                true,
                false,
                true,
            ),
            (P::Open, Some(S::Active), false, false, false, false),
            (
                P::Open,
                Some(S::Locked(LockReason::CloudQuotaOrPolicy)),
                false,
                false,
                false,
                false,
            ),
            (
                P::Open,
                Some(S::Locked(LockReason::CloudQuotaOrPolicy)),
                true,
                false,
                false,
                false,
            ),
            (P::Open, Some(S::DraftOrInvited), true, true, false, false),
            (
                P::Open,
                Some(S::Locked(LockReason::SecurityEvent)),
                true,
                true,
                false,
                false,
            ),
            (P::Open, Some(S::DraftOrInvited), false, false, true, false),
            (P::Open, None, false, false, false, false),
            (
                P::Unknown,
                Some(S::DraftOrInvited),
                false,
                false,
                false,
                false,
            ),
            (
                P::TransferWaiting,
                Some(S::DraftOrInvited),
                false,
                false,
                false,
                false,
            ),
            (
                P::TransferCopying,
                Some(S::DraftOrInvited),
                false,
                false,
                false,
                false,
            ),
            (
                P::TransferPendingClosure,
                Some(S::DraftOrInvited),
                false,
                false,
                false,
                false,
            ),
            (
                P::RecoveryHold,
                Some(S::DraftOrInvited),
                false,
                false,
                false,
                false,
            ),
            (
                P::DeletePendingProvider,
                Some(S::DraftOrInvited),
                false,
                false,
                false,
                false,
            ),
            (
                P::Deleted,
                Some(S::DraftOrInvited),
                false,
                false,
                false,
                false,
            ),
        ];
        for (phase, status, over_limit, commit_over, expired, eligible) in cases {
            let (mut aggregate, _, _) = genesis();
            let mut snapshot = snap(SnapAxes {
                owner: new_owner(),
                phase,
                status,
                over_limit,
                expired,
                ..system_axes()
            });
            let proof = || qa_transfer_assertion(op(1), owner(), new_owner(), &destination, 1010);
            // Generic caller-declared status (even truthful-looking) cannot authorize this internal path.
            assert_eq!(
                aggregate
                    .observe_ownership_transfer_commit(
                        op(1),
                        &snapshot,
                        proof(),
                        &destination,
                        policy(),
                        at(1010)
                    )
                    .unwrap_err(),
                SpaceCloudMigrationError::LifecycleNotEligible
            );
            snapshot.transfer_postcommit = Some(TransferPostcommitEvidence {
                former_owner: owner(),
                over_limit_from_commit: commit_over,
            });
            let outcome = aggregate.observe_ownership_transfer_commit(
                op(1),
                &snapshot,
                proof(),
                &destination,
                policy(),
                at(1010),
            );
            if eligible {
                assert_eq!(
                    outcome.unwrap(),
                    SpaceCloudMigrationOutcome::Applied { effects: vec![] }
                );
                assert_eq!(
                    aggregate
                        .observe_ownership_transfer_commit(
                            op(1),
                            &snapshot,
                            proof(),
                            &destination,
                            policy(),
                            at(1011)
                        )
                        .unwrap(),
                    SpaceCloudMigrationOutcome::AlreadyApplied
                );
                assert_eq!(aggregate.owner(), new_owner());
            } else {
                assert_eq!(
                    outcome.unwrap_err(),
                    SpaceCloudMigrationError::LifecycleNotEligible
                );
                assert_eq!(aggregate.owner(), owner());
            }
        }
    }

    #[test]
    fn observe_ownership_transfer_commit_only_idle_exact() {
        let new_dest = conn(new_owner(), 80, 81, CloudProvider::OneDrive, 82, 900);
        let transfer_assertion = |operation: SpaceCloudMigrationOperationId, now: i64| {
            VerifiedOwnershipTransferCommitAssertion::from_server_verification(
                space(),
                owner(),
                new_owner(),
                pair(&new_dest),
                Epoch::from_raw(2).unwrap(),
                PolicyVersion::new(2),
                operation,
                at(now),
                at(now + 100),
            )
        };
        let new_owner_axes = SnapAxes {
            owner: new_owner(),
            epoch: Epoch::from_raw(2).unwrap(),
            policy_version: PolicyVersion::new(2),
            ..system_axes()
        };
        // Hạnh phúc kể cả đích suy giảm; không hiệu ứng trùng vòng
        // đời; thử lại exact AlreadyApplied.
        let (mut agg, _s, _d) = genesis();
        let degraded_new_dest =
            degraded(conn(new_owner(), 80, 81, CloudProvider::OneDrive, 82, 900));
        let outcome = agg
            .observe_ownership_transfer_commit(
                op(1),
                &transfer_snap(SnapAxes { ..new_owner_axes }),
                transfer_assertion(op(1), 1010),
                &degraded_new_dest,
                policy(),
                at(1010),
            )
            .unwrap();
        assert_eq!(
            outcome,
            SpaceCloudMigrationOutcome::Applied { effects: vec![] }
        );
        assert_eq!(agg.owner(), new_owner());
        assert_eq!(agg.destination(), pair(&new_dest));
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Idle);
        let axes = SnapAxes {
            owner: new_owner(),
            epoch: Epoch::from_raw(2).unwrap(),
            policy_version: PolicyVersion::new(2),
            ..system_axes()
        };
        assert_eq!(
            agg.observe_ownership_transfer_commit(
                op(1),
                &transfer_snap(axes),
                transfer_assertion(op(1), 1015),
                &degraded_new_dest,
                policy(),
                at(1015),
            )
            .unwrap(),
            SpaceCloudMigrationOutcome::AlreadyApplied
        );
        // Đang chuyển cloud: quan sát chuyển chủ bị từ chối.
        let (mut agg, _s, _d) = copying();
        let axes = SnapAxes {
            owner: new_owner(),
            epoch: Epoch::from_raw(2).unwrap(),
            policy_version: PolicyVersion::new(2),
            ..system_axes()
        };
        assert_eq!(
            agg.observe_ownership_transfer_commit(
                op(9),
                &transfer_snap(axes),
                transfer_assertion(op(9), 1020),
                &new_dest,
                policy(),
                at(1020),
            )
            .unwrap_err(),
            SpaceCloudMigrationError::InvalidPhase
        );
        // Transplant từng trục khẳng định.
        let transplants: Vec<Mutator<VerifiedOwnershipTransferCommitAssertion>> = vec![
            Box::new(|a| a.space_id = id(21, SpaceId::from_uuid)),
            Box::new(|a| a.old_owner = member()),
            Box::new(|a| a.new_owner = member()),
            Box::new(|a| a.new_destination = pair(&dest2_conn())),
            Box::new(|a| a.epoch = Epoch::from_raw(3).unwrap()),
            Box::new(|a| a.policy_version = PolicyVersion::new(3)),
            Box::new(|a| a.operation_id = op(99)),
        ];
        for transplant in transplants {
            let (mut agg, _s, _d) = genesis();
            let mut assertion = transfer_assertion(op(1), 1010);
            transplant(&mut assertion);
            let axes = SnapAxes {
                owner: new_owner(),
                epoch: Epoch::from_raw(2).unwrap(),
                policy_version: PolicyVersion::new(2),
                ..system_axes()
            };
            assert_eq!(
                agg.observe_ownership_transfer_commit(
                    op(1),
                    &transfer_snap(axes),
                    assertion,
                    &new_dest,
                    policy(),
                    at(1010),
                )
                .unwrap_err(),
                SpaceCloudMigrationError::AssertionMismatch
            );
        }
        // Đích mất ủy quyền / đích không thuộc chủ mới / chủ mới =
        // chủ cũ bị từ chối.
        let (mut agg, _s, _d) = genesis();
        let axes = SnapAxes {
            owner: new_owner(),
            epoch: Epoch::from_raw(2).unwrap(),
            policy_version: PolicyVersion::new(2),
            ..system_axes()
        };
        assert_eq!(
            agg.observe_ownership_transfer_commit(
                op(1),
                &transfer_snap(axes),
                transfer_assertion(op(1), 1010),
                &auth_lost(conn(new_owner(), 80, 81, CloudProvider::OneDrive, 82, 900,)),
                policy(),
                at(1010),
            )
            .unwrap_err(),
            SpaceCloudMigrationError::DestinationNotUsable
        );
        let (mut agg, _s, dest) = genesis();
        let mut assertion = transfer_assertion(op(1), 1010);
        assertion.new_destination = pair(&dest);
        let axes = SnapAxes {
            owner: new_owner(),
            epoch: Epoch::from_raw(2).unwrap(),
            policy_version: PolicyVersion::new(2),
            ..system_axes()
        };
        assert_eq!(
            agg.observe_ownership_transfer_commit(
                op(1),
                &transfer_snap(axes),
                assertion,
                &dest,
                policy(),
                at(1010),
            )
            .unwrap_err(),
            SpaceCloudMigrationError::DestinationMismatch
        );
    }

    #[test]
    fn pending_email_restriction_progress_verify_cleanup_abort_still_run() {
        let pending_axes = || SnapAxes {
            restriction: AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Unknown,
            },
            ..system_axes()
        };
        let (mut agg, _s, _d) = copying();
        let assertion = progress_assertion(op(2), &agg, 4, 1000, 1020);
        agg.report_progress(op(2), &snap(pending_axes()), assertion, policy(), at(1020))
            .unwrap();
        let assertion =
            verify_assertion(op(3), &agg, MigrationVerificationConclusion::Missing, 1025);
        agg.verify(op(3), &snap(pending_axes()), assertion, policy(), at(1025))
            .unwrap();
        let assertion = cleanup_assertion(op(4), &agg, MigrationCleanupConclusion::Confirmed, 1030);
        agg.confirm_cleanup(op(4), &snap(pending_axes()), assertion, policy(), at(1030))
            .unwrap();
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Idle);
    }

    #[test]
    fn migration_id_never_reused_and_no_auto_retry_after_failure() {
        let (mut agg, source, dest) = copying();
        let assertion =
            verify_assertion(op(2), &agg, MigrationVerificationConclusion::Mismatch, 1020);
        agg.verify(op(2), &system_snap(), assertion, policy(), at(1020))
            .unwrap();
        confirm_cleanup_ok(&mut agg, 3, 1025);
        // Cùng định danh chuyển: bị từ chối dù đích/thao tác mới.
        let parts = begin_parts(op(4), &source, &dest, 1030);
        assert_eq!(
            begin_with_parts(
                &mut agg,
                op(4),
                mig(1),
                &manual_snap(),
                parts,
                &source,
                &dest,
                1030,
            )
            .unwrap_err(),
            SpaceCloudMigrationError::MigrationIdReused
        );
        // Định danh chuyển mới: bắt đầu lại được.
        let parts = begin_parts(op(4), &source, &dest, 1030);
        begin_with_parts(
            &mut agg,
            op(4),
            mig(2),
            &manual_snap(),
            parts,
            &source,
            &dest,
            1030,
        )
        .unwrap();
        assert_eq!(agg.active_migration_id(), Some(mig(2)));
    }

    #[test]
    fn migration_begin_retry_ignores_fresh_environment_but_retains_record_and_intent() {
        let (mut agg, source, dest) = copying();
        let before = copy_last_operation(agg.last_operation());
        let generation = agg.generation();
        let source_lost = auth_lost(source_conn());
        let dest_lost = auth_lost(dest_conn());
        let mut parts = begin_parts(op(1), &source, &dest, 1012);
        // Availability and quota may change after commit: the repeat must
        // acknowledge only, not attempt a new copy or overwrite the evidence.
        parts.free.free_space = DestinationFreeSpace::Unknown;
        parts.quota = quota(pair(&dest), 1000, 1, 1000);
        assert_eq!(
            begin_with_parts(
                &mut agg,
                op(1),
                mig(1),
                &manual_snap(),
                parts,
                &source_lost,
                &dest_lost,
                1012
            )
            .unwrap(),
            SpaceCloudMigrationOutcome::AlreadyApplied
        );
        assert_eq!(agg.last_operation(), &before);
        assert_eq!(agg.generation(), generation);
        assert_eq!(agg.migration_copied(), Some((0, 0)));
        rehydrate_round_trip(&agg);
        let mut changed = begin_parts(op(1), &source, &dest, 1012);
        changed.inventory.total_bytes = 999;
        assert_eq!(
            begin_with_parts(
                &mut agg,
                op(1),
                mig(1),
                &manual_snap(),
                changed,
                &source,
                &dest,
                1012
            )
            .unwrap_err(),
            SpaceCloudMigrationError::OperationConflict
        );
        assert_eq!(agg.last_operation(), &before);
    }

    #[test]
    fn migration_commit_retry_ignores_serving_observation_but_retains_record() {
        let (mut agg, _source, _dest) = committed();
        let original = copy_last_operation(agg.last_operation());
        let generation = agg.generation();
        let unavailable = auth_lost(dest_conn());
        assert_eq!(
            agg.commit(
                op(4),
                mig(1),
                &system_snap(),
                &unavailable,
                policy(),
                at(1041)
            )
            .unwrap(),
            SpaceCloudMigrationOutcome::AlreadyApplied
        );
        assert_eq!(agg.last_operation(), &original);
        assert_eq!(agg.generation(), generation);
        rehydrate_round_trip(&agg);
    }

    #[test]
    fn idempotency_exact_retry_every_mutation_and_conflicts() {
        let (mut agg, source, dest) = genesis();
        // Begin + thử lại exact + xung đột khác trục cùng định danh.
        begin_ok(&mut agg, &source, &dest);
        let generation = agg.generation();
        let parts = begin_parts(op(1), &source, &dest, 1012);
        assert_eq!(
            begin_with_parts(
                &mut agg,
                op(1),
                mig(1),
                &manual_snap(),
                parts,
                &source,
                &dest,
                1012,
            )
            .unwrap(),
            SpaceCloudMigrationOutcome::AlreadyApplied
        );
        assert_eq!(agg.generation(), generation);
        // Thử lại begin với aggregate kết nối mạo danh: cùng chủ/
        // provider/tài khoản provider/phục vụ nhưng cặp định danh +
        // ràng buộc OAuth khác route đã ghi thì không phải bằng
        // chứng tươi exact (xung đột fingerprint).
        for (impostor_source, impostor_dest) in [
            (
                conn(owner(), 80, 81, CloudProvider::GoogleDrive, 32, 900),
                dest_conn(),
            ),
            (
                source_conn(),
                conn(owner(), 90, 91, CloudProvider::OneDrive, 42, 900),
            ),
        ] {
            let parts = begin_parts(op(1), &source, &dest, 1012);
            assert_eq!(
                begin_with_parts(
                    &mut agg,
                    op(1),
                    mig(1),
                    &manual_snap(),
                    parts,
                    &impostor_source,
                    &impostor_dest,
                    1012,
                )
                .unwrap_err(),
                SpaceCloudMigrationError::OperationConflict
            );
            assert_eq!(agg.generation(), generation);
        }
        let mut parts = begin_parts(op(1), &source, &dest, 1012);
        parts.inventory.total_bytes = 999;
        assert_eq!(
            begin_with_parts(
                &mut agg,
                op(1),
                mig(1),
                &manual_snap(),
                parts,
                &source,
                &dest,
                1012,
            )
            .unwrap_err(),
            SpaceCloudMigrationError::OperationConflict
        );
        // Progress + thử lại exact + xung đột.
        progress_ok(&mut agg, 2, 4, 1000, 1020);
        let assertion = progress_assertion(op(2), &agg, 4, 1000, 1021);
        assert_eq!(
            agg.report_progress(op(2), &system_snap(), assertion, policy(), at(1021),)
                .unwrap(),
            SpaceCloudMigrationOutcome::AlreadyApplied
        );
        let assertion = progress_assertion(op(2), &agg, 3, 1000, 1021);
        assert_eq!(
            agg.report_progress(op(2), &system_snap(), assertion, policy(), at(1021),)
                .unwrap_err(),
            SpaceCloudMigrationError::OperationConflict
        );
        // A-B-A mức domain: định danh begin cũ sau progress không
        // còn là thao tác cuối, không nhận AlreadyApplied.
        let parts = begin_parts(op(1), &source, &dest, 1022);
        assert_eq!(
            begin_with_parts(
                &mut agg,
                op(1),
                mig(1),
                &manual_snap(),
                parts,
                &source,
                &dest,
                1022,
            )
            .unwrap_err(),
            SpaceCloudMigrationError::InvalidPhase
        );
        // Verify + thử lại exact.
        let assertion =
            verify_assertion(op(3), &agg, MigrationVerificationConclusion::Verified, 1030);
        agg.verify(op(3), &system_snap(), assertion, policy(), at(1030))
            .unwrap();
        let assertion =
            verify_assertion(op(3), &agg, MigrationVerificationConclusion::Verified, 1031);
        assert_eq!(
            agg.verify(op(3), &system_snap(), assertion, policy(), at(1031))
                .unwrap(),
            SpaceCloudMigrationOutcome::AlreadyApplied
        );
        // Commit + thử lại exact (hệ thống) + xung đột actor khác.
        agg.commit(op(4), mig(1), &system_snap(), &dest, policy(), at(1040))
            .unwrap();
        let generation = agg.generation();
        assert_eq!(
            agg.commit(op(4), mig(1), &system_snap(), &dest, policy(), at(1041))
                .unwrap(),
            SpaceCloudMigrationOutcome::AlreadyApplied
        );
        assert_eq!(agg.generation(), generation);
        assert_eq!(
            agg.commit(op(4), mig(1), &manual_snap(), &dest, policy(), at(1041))
                .unwrap_err(),
            SpaceCloudMigrationError::OperationConflict
        );
        // Confirm cleanup terminal + thử lại exact ở Idle.
        confirm_cleanup_ok(&mut agg, 5, 1050);
        let (from, to) = (pair(&source), pair(&dest));
        let assertion = VerifiedMigrationCleanupAssertion::from_server_verification(
            mig(1),
            space(),
            owner(),
            from,
            to,
            epoch(),
            pv(),
            op(5),
            from,
            MigrationCleanupKind::SourceCopy,
            MigrationCleanupConclusion::Confirmed,
            at(1051),
            at(1151),
        );
        assert_eq!(
            agg.confirm_cleanup(op(5), &system_snap(), assertion, policy(), at(1051),)
                .unwrap(),
            SpaceCloudMigrationOutcome::AlreadyApplied
        );
        // Abort + thử lại exact; quan sát mất ủy quyền + thử lại.
        let (mut agg, _s, _d) = copying();
        agg.abort(
            op(2),
            mig(1),
            &system_snap(),
            MigrationAborter::System,
            policy(),
            at(1020),
        )
        .unwrap();
        assert_eq!(
            agg.abort(
                op(2),
                mig(1),
                &system_snap(),
                MigrationAborter::System,
                policy(),
                at(1021),
            )
            .unwrap(),
            SpaceCloudMigrationOutcome::AlreadyApplied
        );
        let (mut agg, _s, dest) = copying();
        let locked_source = auth_lost(source_conn());
        agg.observe_authorization_lost(
            op(2),
            mig(1),
            &system_snap(),
            &locked_source,
            &dest,
            policy(),
            at(1020),
        )
        .unwrap();
        assert_eq!(
            agg.observe_authorization_lost(
                op(2),
                mig(1),
                &system_snap(),
                &locked_source,
                &dest,
                policy(),
                at(1021),
            )
            .unwrap(),
            SpaceCloudMigrationOutcome::AlreadyApplied
        );
        // Bị từ chối không tiêu hao định danh thao tác.
        let (mut agg, source, dest) = genesis();
        let mut parts = begin_parts(op(1), &source, &dest, 1010);
        parts.free.free_space = DestinationFreeSpace::Known { free_bytes: 1 };
        assert!(
            begin_with_parts(
                &mut agg,
                op(1),
                mig(1),
                &manual_snap(),
                parts,
                &source,
                &dest,
                1010,
            )
            .is_err()
        );
        let parts = begin_parts(op(1), &source, &dest, 1011);
        begin_with_parts(
            &mut agg,
            op(1),
            mig(1),
            &manual_snap(),
            parts,
            &source,
            &dest,
            1011,
        )
        .unwrap();
    }

    #[test]
    fn generation_max_retry_applied_new_write_overflow() {
        let (agg, source, dest) = copying();
        let mut record = agg.to_record();
        record.generation = u64::MAX;
        let last = record.last_operation.as_mut().unwrap();
        last.fingerprint.base_generation = u64::MAX - 1;
        last.fingerprint.resulting_generation = u64::MAX;
        let expected = ExpectedSpaceCloudStorageBinding {
            space_id: space(),
            owner: owner(),
            destination: pair(&source),
            generation: u64::MAX,
        };
        let mut agg = SpaceCloudStorage::rehydrate(record, &expected, policy()).unwrap();
        // Thử lại exact begin ở generation cực đại: AlreadyApplied.
        let parts = begin_parts(op(1), &source, &dest, 1012);
        assert_eq!(
            begin_with_parts(
                &mut agg,
                op(1),
                mig(1),
                &manual_snap(),
                parts,
                &source,
                &dest,
                1012,
            )
            .unwrap(),
            SpaceCloudMigrationOutcome::AlreadyApplied
        );
        // Ghi mới tràn generation: từ chối, trạng thái nguyên vẹn.
        let assertion = progress_assertion(op(2), &agg, 1, 100, 1020);
        assert_eq!(
            agg.report_progress(op(2), &system_snap(), assertion, policy(), at(1020),)
                .unwrap_err(),
            SpaceCloudMigrationError::Overflow
        );
        assert_eq!(agg.generation(), u64::MAX);
        assert_eq!(agg.migration_copied(), Some((0, 0)));
    }

    fn rehydrate_round_trip(agg: &SpaceCloudStorage) {
        let record = agg.to_record();
        let expected = ExpectedSpaceCloudStorageBinding {
            space_id: agg.space_id(),
            owner: agg.owner(),
            destination: agg.destination(),
            generation: agg.generation(),
        };
        // Chính sách đổi (trần nhỏ hơn) không brick bản ghi cũ.
        let restored = SpaceCloudStorage::rehydrate(
            record,
            &expected,
            SpaceCloudMigrationPolicy {
                max_assertion_window_secs: 1,
            },
        )
        .unwrap();
        assert_eq!(restored.phase(), agg.phase());
        assert_eq!(restored.destination(), agg.destination());
        assert_eq!(restored.owner(), agg.owner());
        assert_eq!(restored.generation(), agg.generation());
        assert_eq!(restored.last_operation().id, agg.last_operation().id);
        assert_eq!(restored.migration_copied(), agg.migration_copied());
        assert_eq!(restored.cleanup_obligation(), agg.cleanup_obligation());
    }

    #[test]
    fn rehydrate_round_trip_every_phase_and_binding_mismatch() {
        let (agg, _s, _d) = genesis();
        rehydrate_round_trip(&agg);
        let (agg, _s, _d) = copying();
        rehydrate_round_trip(&agg);
        let (agg, _s, _d) = verified();
        rehydrate_round_trip(&agg);
        let (mut agg, _s, _d) = copying();
        let assertion =
            verify_assertion(op(2), &agg, MigrationVerificationConclusion::Missing, 1020);
        agg.verify(op(2), &system_snap(), assertion, policy(), at(1020))
            .unwrap();
        rehydrate_round_trip(&agg);
        let (mut agg, _s, _d) = copying();
        agg.abort(
            op(2),
            mig(1),
            &system_snap(),
            MigrationAborter::System,
            policy(),
            at(1020),
        )
        .unwrap();
        rehydrate_round_trip(&agg);
        let (agg, _s, _d) = committed();
        rehydrate_round_trip(&agg);
        let (mut agg, _s, _d) = committed();
        confirm_cleanup_ok(&mut agg, 5, 1050);
        rehydrate_round_trip(&agg);
        // Hàng rào kỳ vọng lệch từng trục: SnapshotMismatch.
        let (agg, _s, _d) = copying();
        for expected in [
            ExpectedSpaceCloudStorageBinding {
                space_id: id(21, SpaceId::from_uuid),
                owner: owner(),
                destination: agg.destination(),
                generation: agg.generation(),
            },
            ExpectedSpaceCloudStorageBinding {
                space_id: space(),
                owner: outsider(),
                destination: agg.destination(),
                generation: agg.generation(),
            },
            ExpectedSpaceCloudStorageBinding {
                space_id: space(),
                owner: owner(),
                destination: pair(&dest2_conn()),
                generation: agg.generation(),
            },
            ExpectedSpaceCloudStorageBinding {
                space_id: space(),
                owner: owner(),
                destination: agg.destination(),
                generation: agg.generation() + 1,
            },
        ] {
            assert_eq!(
                SpaceCloudStorage::rehydrate(agg.to_record(), &expected, policy()).unwrap_err(),
                SpaceCloudMigrationError::SnapshotMismatch
            );
        }
        // Chính sách không dương khi dựng lại.
        let expected = ExpectedSpaceCloudStorageBinding {
            space_id: space(),
            owner: owner(),
            destination: agg.destination(),
            generation: agg.generation(),
        };
        assert_eq!(
            SpaceCloudStorage::rehydrate(
                agg.to_record(),
                &expected,
                SpaceCloudMigrationPolicy {
                    max_assertion_window_secs: 0,
                },
            )
            .unwrap_err(),
            SpaceCloudMigrationError::InvalidPolicy
        );
    }

    #[test]
    fn rehydrate_corrupt_record_every_field_with_counterpart() {
        // Đối chứng hợp lệ.
        let (agg, _s, _d) = verified();
        rehydrate_round_trip(&agg);
        // Chủ bản ghi lệch hàng rào kỳ vọng là SnapshotMismatch
        // (security_poc_rehydrate_owner_transplant_rejected), không
        // nằm trong danh sách InvalidRecord dưới đây.
        let corrupt: Vec<Mutator<SpaceCloudStorageRecord>> = vec![
            Box::new(|r| r.phase = SpaceCloudMigrationPhase::Idle),
            Box::new(|r| r.migration_id = None),
            Box::new(|r| r.migration_id = Some(mig(99))),
            Box::new(|r| r.from = None),
            Box::new(|r| r.to = r.from),
            Box::new(|r| r.total_objects = None),
            Box::new(|r| r.total_bytes = Some(999)),
            Box::new(|r| r.copied_objects = Some(5)),
            Box::new(|r| r.copied_bytes = Some(999)),
            Box::new(|r| r.fence_owner = Some(member())),
            Box::new(|r| r.fence_epoch = Some(Epoch::from_raw(2).unwrap())),
            Box::new(|r| r.fence_policy_version = Some(PolicyVersion::new(2))),
            Box::new(|r| r.last_migration_id = None),
            Box::new(|r| r.last_migration_id = Some(mig(99))),
            Box::new(|r| r.created_at = at(2000)),
            Box::new(|r| r.last_event_at = at(999)),
            Box::new(|r| r.last_operation = None),
            Box::new(|r| r.last_operation.as_mut().unwrap().recorded_at = at(999)),
            Box::new(|r| {
                r.last_operation
                    .as_mut()
                    .unwrap()
                    .fingerprint
                    .resulting_phase = SpaceCloudMigrationPhase::Copying
            }),
            Box::new(|r| {
                r.last_operation
                    .as_mut()
                    .unwrap()
                    .fingerprint
                    .resulting_destination = pair(&dest2_conn())
            }),
            Box::new(|r| {
                r.last_operation
                    .as_mut()
                    .unwrap()
                    .fingerprint
                    .resulting_copied_bytes = 999
            }),
            Box::new(|r| {
                r.last_operation
                    .as_mut()
                    .unwrap()
                    .fingerprint
                    .base_generation = 0
            }),
            Box::new(|r| {
                r.last_operation
                    .as_mut()
                    .unwrap()
                    .fingerprint
                    .resulting_generation = 99
            }),
        ];
        for mutate in corrupt {
            let (agg, _s, _d) = verified();
            let mut record = agg.to_record();
            mutate(&mut record);
            let expected = ExpectedSpaceCloudStorageBinding {
                space_id: space(),
                owner: owner(),
                destination: agg.destination(),
                generation: agg.generation(),
            };
            assert_eq!(
                SpaceCloudStorage::rehydrate(record, &expected, policy()).unwrap_err(),
                SpaceCloudMigrationError::InvalidRecord
            );
        }
        // Con trỏ lệch pha: Copying mà con trỏ ở đích; SourceCleanup
        // mà con trỏ ở nguồn; terminal còn nghĩa vụ; Verified chép
        // thiếu đã ở trên (copied_bytes 999).
        let (agg, _s, dest) = copying();
        let mut record = agg.to_record();
        record.destination = pair(&dest);
        let expected = ExpectedSpaceCloudStorageBinding {
            space_id: space(),
            owner: owner(),
            destination: pair(&dest),
            generation: agg.generation(),
        };
        assert_eq!(
            SpaceCloudStorage::rehydrate(record, &expected, policy()).unwrap_err(),
            SpaceCloudMigrationError::InvalidRecord
        );
        let (agg, source, _d) = committed();
        let mut record = agg.to_record();
        record.destination = pair(&source);
        let expected = ExpectedSpaceCloudStorageBinding {
            space_id: space(),
            owner: owner(),
            destination: pair(&source),
            generation: agg.generation(),
        };
        assert_eq!(
            SpaceCloudStorage::rehydrate(record, &expected, policy()).unwrap_err(),
            SpaceCloudMigrationError::InvalidRecord
        );
        let (mut agg, _s, _d) = committed();
        confirm_cleanup_ok(&mut agg, 5, 1050);
        let mut record = agg.to_record();
        record.migration_id = Some(mig(1));
        let expected = ExpectedSpaceCloudStorageBinding {
            space_id: space(),
            owner: owner(),
            destination: agg.destination(),
            generation: agg.generation(),
        };
        assert_eq!(
            SpaceCloudStorage::rehydrate(record, &expected, policy()).unwrap_err(),
            SpaceCloudMigrationError::InvalidRecord
        );
        // Terminal dọn bản nguồn mà route fingerprint đích dùng lại
        // định danh kết nối cloud của nguồn (chỉ khác định danh lưu
        // trữ): route không đạt được từ begin hợp lệ.
        let (mut agg, source, dest) = committed();
        confirm_cleanup_ok(&mut agg, 5, 1050);
        let mut record = agg.to_record();
        let shared = SpaceCloudDestination::from_ids(
            pair(&source).cloud_connection_id(),
            pair(&dest).storage_connection_id(),
        );
        record.destination = shared;
        let last = record.last_operation.as_mut().unwrap();
        last.fingerprint.resulting_destination = shared;
        if let SpaceCloudMigrationFingerprintKind::ConfirmCleanup { to, .. } =
            &mut last.fingerprint.kind
        {
            *to = shared;
        }
        let expected = ExpectedSpaceCloudStorageBinding {
            space_id: space(),
            owner: owner(),
            destination: shared,
            generation: agg.generation(),
        };
        assert_eq!(
            SpaceCloudStorage::rehydrate(record, &expected, policy()).unwrap_err(),
            SpaceCloudMigrationError::InvalidRecord
        );
        // Sàn generation: genesis ở generation 2; dọn bản nguồn
        // terminal ở generation 4 (sàn 5); begin fingerprint free
        // Unknown/quota vượt.
        let (agg, _s, _d) = genesis();
        let mut record = agg.to_record();
        record.generation = 2;
        let last = record.last_operation.as_mut().unwrap();
        last.fingerprint.base_generation = 1;
        last.fingerprint.resulting_generation = 2;
        let expected = ExpectedSpaceCloudStorageBinding {
            space_id: space(),
            owner: owner(),
            destination: agg.destination(),
            generation: 2,
        };
        assert_eq!(
            SpaceCloudStorage::rehydrate(record, &expected, policy()).unwrap_err(),
            SpaceCloudMigrationError::InvalidRecord
        );
        let (mut agg, _s, _d) = committed();
        confirm_cleanup_ok(&mut agg, 5, 1050);
        let mut record = agg.to_record();
        record.generation = 4;
        let last = record.last_operation.as_mut().unwrap();
        last.fingerprint.base_generation = 3;
        last.fingerprint.resulting_generation = 4;
        let expected = ExpectedSpaceCloudStorageBinding {
            space_id: space(),
            owner: owner(),
            destination: agg.destination(),
            generation: 4,
        };
        assert_eq!(
            SpaceCloudStorage::rehydrate(record, &expected, policy()).unwrap_err(),
            SpaceCloudMigrationError::InvalidRecord
        );
        for mutate_kind in [
            |kind: &mut SpaceCloudMigrationFingerprintKind| {
                if let SpaceCloudMigrationFingerprintKind::Begin { free_space, .. } = kind {
                    *free_space = DestinationFreeSpace::Unknown;
                }
            },
            |kind: &mut SpaceCloudMigrationFingerprintKind| {
                if let SpaceCloudMigrationFingerprintKind::Begin {
                    quota_used_bytes, ..
                } = kind
                {
                    // used+reserved vượt limit: bất khả thi (total
                    // không cộng vì miễn tính trùng).
                    *quota_used_bytes = 1001;
                }
            },
            |kind: &mut SpaceCloudMigrationFingerprintKind| {
                if let SpaceCloudMigrationFingerprintKind::Begin {
                    destination_serving,
                    ..
                } = kind
                {
                    *destination_serving = CloudServingState::UsableDegraded;
                }
            },
        ] {
            let (agg, _s, _d) = copying();
            let mut record = agg.to_record();
            mutate_kind(&mut record.last_operation.as_mut().unwrap().fingerprint.kind);
            let expected = ExpectedSpaceCloudStorageBinding {
                space_id: space(),
                owner: owner(),
                destination: agg.destination(),
                generation: agg.generation(),
            };
            assert_eq!(
                SpaceCloudStorage::rehydrate(record, &expected, policy()).unwrap_err(),
                SpaceCloudMigrationError::InvalidRecord
            );
        }
        // Generation 0 và đồng hồ bản ghi lùi.
        let (agg, _s, _d) = genesis();
        let mut record = agg.to_record();
        record.generation = 0;
        let expected = ExpectedSpaceCloudStorageBinding {
            space_id: space(),
            owner: owner(),
            destination: agg.destination(),
            generation: 0,
        };
        assert_eq!(
            SpaceCloudStorage::rehydrate(record, &expected, policy()).unwrap_err(),
            SpaceCloudMigrationError::InvalidRecord
        );
    }

    #[test]
    fn integration_registry_trust_lifecycle_serving_upload_destination() {
        // trust_state là nguồn duy nhất: máy chính/phụ/không rõ/OTP.
        let registry = AccountDeviceRegistry::create(owner(), primary(), at(900));
        assert_eq!(
            registry.trust_state(Some(primary())),
            DeviceTrustState::TrustedPrimary
        );
        assert_eq!(
            registry.trust_state(Some(secondary())),
            DeviceTrustState::Unknown
        );
        assert_eq!(registry.trust_state(None), DeviceTrustState::Untrusted);
        // Ảnh chụp suy từ vòng đời thật + sổ thiết bị thật.
        let lifecycle = SpaceLifecycle::new(
            space(),
            owner(),
            Some(member()),
            DeleteMode::Recovery24h,
            epoch(),
            pv(),
            at(1000),
        )
        .unwrap();
        let axes = SnapAxes {
            owner: lifecycle.owner(),
            epoch: lifecycle.epoch(),
            policy_version: lifecycle.policy_version(),
            phase: SpaceCloudMigrationLifecyclePhase::from_lifecycle_phase(lifecycle.phase()),
            status: lifecycle.effective_status(),
            over_limit: lifecycle.over_limit().is_some(),
            expired: lifecycle.expired_awaiting_extension(),
            trust: registry.trust_state(Some(primary())),
            ..manual_axes()
        };
        let (mut agg, source, dest) = genesis();
        // destination_serving_state thật của hai aggregate kết nối.
        assert_eq!(
            source.destination_serving_state(pair(&source).storage_connection_id(), owner(),),
            CloudServingState::Usable
        );
        assert_eq!(
            degraded(dest_conn())
                .destination_serving_state(pair(&dest).storage_connection_id(), owner(),),
            CloudServingState::UsableDegraded
        );
        let parts = begin_parts(op(1), &source, &dest, 1010);
        begin_with_parts(
            &mut agg,
            op(1),
            mig(1),
            &snap(axes),
            parts,
            &source,
            &dest,
            1010,
        )
        .unwrap();
        progress_ok(&mut agg, 2, 4, 1000, 1020);
        let assertion =
            verify_assertion(op(3), &agg, MigrationVerificationConclusion::Verified, 1030);
        agg.verify(op(3), &system_snap(), assertion, policy(), at(1030))
            .unwrap();
        agg.commit(op(4), mig(1), &system_snap(), &dest, policy(), at(1040))
            .unwrap();
        confirm_cleanup_ok(&mut agg, 5, 1050);
        // Đích upload sau commit là storage của đích mới: đặt chỗ
        // upload thật vào đích đó qua vòng đời thật.
        assert_eq!(
            agg.destination().storage_connection_id(),
            dest.storage_connection_id()
        );
        let lifecycle_snapshot = LifecycleSnapshot {
            space_id: space(),
            actor: owner(),
            device_id: primary(),
            account: AccountState::Active,
            membership: MembershipState::Active(Role::Owner),
            member_permissions: MemberPermissions {
                can_view: true,
                can_add: true,
                can_delete_own_items: true,
                can_delete_space: true,
            },
            device: crate::lease::DeviceState::Active(DeviceContext::Primary),
            expected_owner: lifecycle.owner(),
            expected_member: lifecycle.member(),
            epoch: lifecycle.epoch(),
            policy_version: lifecycle.policy_version(),
            restriction: AccountRestriction::None,
        };
        let (upload, _outcome) = SpaceItemUpload::reserve(
            &lifecycle,
            &lifecycle_snapshot,
            id(3000, UploadOperationId::from_uuid),
            id(3001, UploadId::from_uuid),
            id(3002, ItemId::from_uuid),
            agg.destination().storage_connection_id(),
            UploadBundle {
                original: Some(ByteCount::new(100)),
                optimized: Some(ByteCount::new(40)),
                preview: Some(ByteCount::new(10)),
            },
            UploadPolicy {
                reservation_ttl_secs: 3600,
                max_reservation_ttl_secs: 3600,
                max_evidence_window_secs: 900,
            },
            &UploadQuotaSnapshot {
                owner: owner(),
                destination: agg.destination().storage_connection_id(),
                destination_owner: owner(),
                used: ByteCount::new(0),
                reserved_other: ByteCount::new(0),
                limit: ByteCount::new(1000),
                provider_available: Some(ByteCount::new(1000)),
                provider_reserved_other: ByteCount::new(0),
                observed_at: at(1050),
                valid_until: at(1350),
            },
            at(1060),
        )
        .unwrap();
        assert_eq!(upload.destination(), dest.storage_connection_id());
        // Quan sát chuyển chủ tích hợp đích của chủ mới thật.
        let new_dest = conn(new_owner(), 80, 81, CloudProvider::OneDrive, 82, 900);
        let axes = SnapAxes {
            owner: new_owner(),
            epoch: Epoch::from_raw(2).unwrap(),
            policy_version: PolicyVersion::new(2),
            ..system_axes()
        };
        agg.observe_ownership_transfer_commit(
            op(6),
            &transfer_snap(axes),
            VerifiedOwnershipTransferCommitAssertion::from_server_verification(
                space(),
                owner(),
                new_owner(),
                pair(&new_dest),
                Epoch::from_raw(2).unwrap(),
                PolicyVersion::new(2),
                op(6),
                at(1070),
                at(1170),
            ),
            &new_dest,
            policy(),
            at(1070),
        )
        .unwrap();
        assert_eq!(agg.owner(), new_owner());
        assert_eq!(
            new_dest
                .destination_serving_state(agg.destination().storage_connection_id(), new_owner(),),
            CloudServingState::Usable
        );
    }

    #[test]
    fn public_code_single_and_debug_redacted() {
        use SpaceCloudMigrationError as E;
        let errors = [
            E::InvalidPolicy,
            E::ClockRollback,
            E::SnapshotMismatch,
            E::AccountNotActive,
            E::AccountStateUnknown,
            E::AccountRestricted,
            E::RestrictionUnknown,
            E::ActorNotOwner,
            E::DeviceNotPrimary,
            E::DeviceNotTrusted,
            E::DeviceUnavailable,
            E::DeviceUnknown,
            E::SessionNotTrusted,
            E::LifecycleNotEligible,
            E::OperationConflict,
            E::AssertionMismatch,
            E::AssertionWindowTooLong,
            E::AssertionOutsideValidityWindow,
            E::InvalidPhase,
            E::MigrationIdReused,
            E::DestinationMismatch,
            E::UnsupportedProvider,
            E::SourceNotServing,
            E::DestinationNotUsable,
            E::SameProviderAccount,
            E::FreeSpaceUnknown,
            E::InsufficientFreeSpace,
            E::QuotaExceeded,
            E::ProgressRegression,
            E::ProgressExceedsTotal,
            E::VerificationIncomplete,
            E::UnknownConclusion,
            E::CleanupMismatch,
            E::ObservationMismatch,
            E::Overflow,
            E::InvalidRecord,
        ];
        for error in errors {
            assert_eq!(error.public_code(), "space.cloud_migration_not_available");
            assert_eq!(format!("{error:?}"), "SpaceCloudMigrationError(..)");
            assert_eq!(error.to_string(), "space cloud migration not available");
        }
        let (agg, source, dest) = copying();
        assert_eq!(format!("{agg:?}"), "SpaceCloudStorage(generation=2)");
        assert_eq!(
            format!("{:?}", agg.to_record()),
            "SpaceCloudStorageRecord(..)"
        );
        assert_eq!(
            format!("{:?}", agg.last_operation()),
            "SpaceCloudMigrationLastOperation(..)"
        );
        assert_eq!(
            format!("{:?}", agg.last_operation().fingerprint),
            "SpaceCloudMigrationOperationFingerprint(..)"
        );
        let assertion = progress_assertion(op(9), &agg, 1, 1, 1020);
        assert_eq!(
            format!("{assertion:?}"),
            "VerifiedMigrationProgressAssertion(..)"
        );
        let debug = format!(
            "{agg:?} {:?} {:?}",
            pair(&source),
            SpaceCloudMigrationEffect::StartCopy {
                migration_id: mig(1),
                from: pair(&source),
                to: pair(&dest),
            }
        );
        assert!(!debug.contains(&owner().to_string()));
        assert!(!debug.contains(&mig(1).to_string()));
    }

    #[test]
    fn seeded_random_sequence_preserves_invariants() {
        // Chuỗi giả ngẫu nhiên hạt cố định (LCG) >= 240 bước: con trỏ
        // chỉ đổi sau Verified (commit), tối đa một lần chuyển đang
        // chạy, nghĩa vụ dọn không mất ngoài xác nhận dọn, generation
        // đơn điệu và chỉ tăng ở Applied.
        let (mut agg, mut source, mut dest) = genesis();
        let mut seed: u64 = 0x5eed_1234_5678_9abc;
        let mut next_random = move || {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as u32
        };
        let mut operation = 10_u128;
        let mut migration = 10_u128;
        let mut now = 1010_i64;
        for _step in 0..320 {
            operation += 1;
            now += 1;
            let phase_before = agg.phase();
            let pointer_before = agg.destination();
            let generation_before = agg.generation();
            let obligation_before = agg.cleanup_obligation();
            let choice = next_random() % 8;
            let result = match (phase_before, choice) {
                (SpaceCloudMigrationPhase::Idle, _) => {
                    migration += 1;
                    let parts = begin_parts(op(operation), &source, &dest, now);
                    begin_with_parts(
                        &mut agg,
                        op(operation),
                        mig(migration),
                        &manual_snap(),
                        parts,
                        &source,
                        &dest,
                        now,
                    )
                }
                (SpaceCloudMigrationPhase::Copying, 0..=2) => {
                    let (copied_objects, copied_bytes) = agg.migration_copied().unwrap();
                    let (total_objects, total_bytes) = agg.migration_totals().unwrap();
                    let next_objects =
                        (copied_objects + u64::from(next_random() % 3)).min(total_objects);
                    let next_bytes =
                        (copied_bytes + u64::from(next_random() % 400)).min(total_bytes);
                    let assertion =
                        progress_assertion(op(operation), &agg, next_objects, next_bytes, now);
                    agg.report_progress(op(operation), &system_snap(), assertion, policy(), at(now))
                }
                (SpaceCloudMigrationPhase::Copying, 3) => {
                    let conclusion = match next_random() % 4 {
                        0 => MigrationVerificationConclusion::Missing,
                        1 => MigrationVerificationConclusion::Mismatch,
                        2 => MigrationVerificationConclusion::Unknown,
                        _ => MigrationVerificationConclusion::Verified,
                    };
                    let assertion = verify_assertion(op(operation), &agg, conclusion, now);
                    agg.verify(op(operation), &system_snap(), assertion, policy(), at(now))
                }
                (SpaceCloudMigrationPhase::Copying, 4)
                | (SpaceCloudMigrationPhase::Verified, 0 | 1) => agg.abort(
                    op(operation),
                    agg.active_migration_id().unwrap(),
                    &system_snap(),
                    MigrationAborter::System,
                    policy(),
                    at(now),
                ),
                (SpaceCloudMigrationPhase::Verified, _) => agg.commit(
                    op(operation),
                    agg.active_migration_id().unwrap(),
                    &system_snap(),
                    &dest,
                    policy(),
                    at(now),
                ),
                (phase, _) if phase.cleanup_pending() => {
                    let conclusion = match next_random() % 4 {
                        0 => MigrationCleanupConclusion::AuthorizationLost,
                        1 => MigrationCleanupConclusion::Unknown,
                        _ => MigrationCleanupConclusion::Confirmed,
                    };
                    let assertion = cleanup_assertion(op(operation), &agg, conclusion, now);
                    agg.confirm_cleanup(op(operation), &system_snap(), assertion, policy(), at(now))
                }
                _ => {
                    // Copying lựa chọn còn lại: tiến trình đạt tổng.
                    let (total_objects, total_bytes) = agg.migration_totals().unwrap();
                    let assertion =
                        progress_assertion(op(operation), &agg, total_objects, total_bytes, now);
                    agg.report_progress(op(operation), &system_snap(), assertion, policy(), at(now))
                }
            };
            match &result {
                Ok(SpaceCloudMigrationOutcome::Applied { .. }) => {
                    assert_eq!(agg.generation(), generation_before + 1);
                }
                Ok(
                    SpaceCloudMigrationOutcome::NoChange
                    | SpaceCloudMigrationOutcome::AlreadyApplied,
                )
                | Err(_) => {
                    assert_eq!(agg.generation(), generation_before);
                    assert_eq!(agg.phase(), phase_before);
                    assert_eq!(agg.destination(), pointer_before);
                }
            }
            if agg.destination() != pointer_before {
                assert_eq!(phase_before, SpaceCloudMigrationPhase::Verified);
                assert_eq!(agg.phase(), SpaceCloudMigrationPhase::SourceCleanupPending);
            }
            if let Some(obligation) = obligation_before {
                let confirmed_terminal =
                    matches!(&result, Ok(SpaceCloudMigrationOutcome::Applied { .. }))
                        && agg.phase() == SpaceCloudMigrationPhase::Idle;
                if !confirmed_terminal {
                    assert_eq!(agg.cleanup_obligation(), Some(obligation));
                }
            }
            assert_eq!(agg.write_freeze(), agg.phase().is_active());
            assert!(agg.referenced_connections().contains(&agg.destination()));
            if agg.phase() == SpaceCloudMigrationPhase::Idle && agg.destination() == pair(&dest) {
                // Lần chuyển sau đi ngược lại đích cũ (cặp mới mỗi
                // vòng để không tái dùng kết nối đã dọn nguồn).
                std::mem::swap(&mut source, &mut dest);
                dest = dest2_conn();
                if pair(&source) == pair(&dest) {
                    dest = dest_conn();
                }
            }
        }
    }

    #[test]
    fn security_poc_rehydrate_owner_transplant_rejected() {
        // Bản ghi giả mạo chủ: hàng rào kỳ vọng độc lập từ hàng space
        // phải neo chủ, không chỉ space/con trỏ/generation.
        let (agg, source, _dest) = genesis();
        let mut record = agg.to_record();
        record.owner = outsider();
        let last = record.last_operation.as_mut().unwrap();
        if let SpaceCloudMigrationFingerprintKind::Genesis { owner, .. } =
            &mut last.fingerprint.kind
        {
            *owner = outsider();
        }
        let expected = ExpectedSpaceCloudStorageBinding {
            space_id: space(),
            owner: owner(),
            destination: pair(&source),
            generation: agg.generation(),
        };
        assert_eq!(
            SpaceCloudStorage::rehydrate(record, &expected, policy()).unwrap_err(),
            SpaceCloudMigrationError::SnapshotMismatch
        );
    }

    #[test]
    fn security_poc_begin_authority_assertion_fence_transplant_rejected() {
        // Xác thực lại/đồng ý mint dưới hàng rào epoch/policy cũ
        // không được transplant sang bắt đầu dưới hàng rào mới.
        let (mut agg, source, dest) = genesis();
        let mut parts = begin_parts(op(1), &source, &dest, 1010);
        parts.inventory.epoch = Epoch::from_raw(2).unwrap();
        parts.inventory.policy_version = PolicyVersion::new(2);
        parts.free.epoch = Epoch::from_raw(2).unwrap();
        parts.free.policy_version = PolicyVersion::new(2);
        let axes = SnapAxes {
            epoch: Epoch::from_raw(2).unwrap(),
            policy_version: PolicyVersion::new(2),
            ..manual_axes()
        };
        assert_eq!(
            begin_with_parts(
                &mut agg,
                op(1),
                mig(1),
                &snap(axes),
                parts,
                &source,
                &dest,
                1010
            )
            .unwrap_err(),
            SpaceCloudMigrationError::AssertionMismatch
        );
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Idle);
        // Đồng ý dự phòng dưới hàng rào cũ, bắt đầu tự động hàng rào mới.
        let (mut agg, _s, dest) = genesis();
        let degraded_source = degraded(source_conn());
        let mut inventory_assertion = inventory(op(1), pair(&degraded_source), 4, 1000, 1010);
        inventory_assertion.epoch = Epoch::from_raw(2).unwrap();
        inventory_assertion.policy_version = PolicyVersion::new(2);
        let mut free = free_assertion(
            op(1),
            pair(&dest),
            DestinationFreeSpace::Known { free_bytes: 1000 },
            1010,
        );
        free.epoch = Epoch::from_raw(2).unwrap();
        free.policy_version = PolicyVersion::new(2);
        let axes = SnapAxes {
            epoch: Epoch::from_raw(2).unwrap(),
            policy_version: PolicyVersion::new(2),
            ..system_axes()
        };
        assert_eq!(
            agg.begin(
                op(1),
                mig(1),
                &snap(axes),
                SpaceCloudMigrationBeginAuthority::Automatic(consent(
                    op(1),
                    pair(&degraded_source),
                    pair(&dest),
                    1010,
                )),
                inventory_assertion,
                free,
                &quota(pair(&dest), 0, 0, 1000),
                &degraded_source,
                &dest,
                policy(),
                at(1010),
            )
            .unwrap_err(),
            SpaceCloudMigrationError::AssertionMismatch
        );
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Idle);
    }

    #[test]
    fn security_poc_retry_impostor_connection_binding_rejected() {
        // Thử lại commit với aggregate đích mạo danh: cùng cặp/chủ/
        // provider/phục vụ nhưng tài khoản provider khác.
        let (mut agg, _source, _dest) = committed();
        let generation = agg.generation();
        let impostor_dest = conn(owner(), 40, 41, CloudProvider::OneDrive, 999, 900);
        assert_eq!(
            agg.commit(
                op(4),
                mig(1),
                &system_snap(),
                &impostor_dest,
                policy(),
                at(1041)
            )
            .unwrap_err(),
            SpaceCloudMigrationError::OperationConflict
        );
        assert_eq!(agg.generation(), generation);
        // Thử lại begin với đích cùng cặp/tài khoản provider nhưng
        // ràng buộc phạm vi OAuth khác.
        let (mut agg, source, dest) = genesis();
        begin_ok(&mut agg, &source, &dest);
        let generation = agg.generation();
        let snapshot = CloudConnectionSnapshot::new(
            owner(),
            AccountState::Active,
            Some(primary()),
            DeviceTrustState::TrustedPrimary,
            AccountRestriction::None,
        );
        let assertion = VerifiedCloudConnectAssertion::from_server_verification(
            owner(),
            primary(),
            id(40, CloudConnectionId::from_uuid),
            id(41, StorageConnectionId::from_uuid),
            CloudProvider::OneDrive,
            id(42, ProviderAccountRefId::from_uuid),
            id(777, OAuthScopeBindingId::from_uuid),
            id(940, CloudConnectionOperationId::from_uuid),
            0,
            at(900),
            at(1000),
        );
        let impostor_dest = AccountCloudConnection::create(
            id(940, CloudConnectionOperationId::from_uuid),
            &snapshot,
            assertion,
            crate::cloud_connection::CloudConnectionPolicy {
                max_assertion_window_secs: 300,
            },
            at(900),
        )
        .unwrap();
        let parts = begin_parts(op(1), &source, &dest, 1012);
        assert_eq!(
            begin_with_parts(
                &mut agg,
                op(1),
                mig(1),
                &manual_snap(),
                parts,
                &source,
                &impostor_dest,
                1012,
            )
            .unwrap_err(),
            SpaceCloudMigrationError::OperationConflict
        );
        assert_eq!(agg.generation(), generation);
    }

    #[test]
    fn security_poc_rehydrate_abort_observe_after_fence_change_round_trips() {
        // Hủy/quan sát mất ủy quyền sau khi hàng rào đổi là đường
        // thoát hợp lệ: bản ghi của chúng phải dựng lại được (sàn
        // generation không đối chiếu epoch/policy ảnh chụp với hàng
        // rào lần chuyển), nghĩa vụ dọn giữ nguyên.
        let (mut agg, source, _dest) = copying();
        let axes = SnapAxes {
            epoch: Epoch::from_raw(2).unwrap(),
            policy_version: PolicyVersion::new(2),
            ..system_axes()
        };
        agg.abort(
            op(2),
            mig(1),
            &snap(axes),
            MigrationAborter::System,
            policy(),
            at(1020),
        )
        .unwrap();
        rehydrate_round_trip(&agg);
        assert_eq!(agg.destination(), pair(&source));
        let (mut agg, _s, dest) = copying();
        let locked_source = auth_lost(source_conn());
        let axes = SnapAxes {
            epoch: Epoch::from_raw(2).unwrap(),
            policy_version: PolicyVersion::new(2),
            ..system_axes()
        };
        agg.observe_authorization_lost(
            op(2),
            mig(1),
            &snap(axes),
            &locked_source,
            &dest,
            policy(),
            at(1020),
        )
        .unwrap();
        rehydrate_round_trip(&agg);
        assert!(agg.cleanup_obligation().is_some());
    }

    // ---- QA độc lập (qa_*): ma trận pha × thao tác, biên, hồi quy ----

    fn qa_agg_for_phase(
        phase_idx: usize,
    ) -> (
        SpaceCloudStorage,
        AccountCloudConnection,
        AccountCloudConnection,
    ) {
        match phase_idx {
            0 => genesis(),
            1 => copying(),
            2 => verified(),
            3 => {
                let (mut agg, source, dest) = copying();
                let assertion =
                    verify_assertion(op(2), &agg, MigrationVerificationConclusion::Missing, 1020);
                agg.verify(op(2), &system_snap(), assertion, policy(), at(1020))
                    .unwrap();
                (agg, source, dest)
            }
            4 => {
                let (mut agg, source, dest) = copying();
                agg.abort(
                    op(2),
                    mig(1),
                    &system_snap(),
                    MigrationAborter::System,
                    policy(),
                    at(1020),
                )
                .unwrap();
                (agg, source, dest)
            }
            _ => committed(),
        }
    }

    fn qa_phases() -> [SpaceCloudMigrationPhase; 6] {
        [
            SpaceCloudMigrationPhase::Idle,
            SpaceCloudMigrationPhase::Copying,
            SpaceCloudMigrationPhase::Verified,
            SpaceCloudMigrationPhase::FailedCleanupPending,
            SpaceCloudMigrationPhase::AbortedCleanupPending,
            SpaceCloudMigrationPhase::SourceCleanupPending,
        ]
    }

    #[allow(clippy::type_complexity)]
    fn qa_state(
        agg: &SpaceCloudStorage,
    ) -> (
        SpaceCloudMigrationPhase,
        AccountId,
        SpaceCloudDestination,
        u64,
        UnixSeconds,
        bool,
        Vec<SpaceCloudDestination>,
        Option<(u64, u64)>,
        Option<MigrationCleanupObligation>,
        Option<SpaceCloudMigrationId>,
        Option<SpaceCloudMigrationId>,
    ) {
        (
            agg.phase(),
            agg.owner(),
            agg.destination(),
            agg.generation(),
            agg.last_event_at(),
            agg.write_freeze(),
            agg.referenced_connections(),
            agg.migration_copied(),
            agg.cleanup_obligation(),
            agg.active_migration_id(),
            agg.last_migration_id(),
        )
    }

    fn qa_transfer_snap(new: AccountId) -> SpaceCloudMigrationSnapshot {
        transfer_snap(SnapAxes {
            owner: new,
            ..system_axes()
        })
    }

    fn qa_transfer_assertion(
        operation: SpaceCloudMigrationOperationId,
        old: AccountId,
        new: AccountId,
        dest: &AccountCloudConnection,
        now: i64,
    ) -> VerifiedOwnershipTransferCommitAssertion {
        VerifiedOwnershipTransferCommitAssertion::from_server_verification(
            space(),
            old,
            new,
            pair(dest),
            epoch(),
            pv(),
            operation,
            at(now),
            at(now + 100),
        )
    }

    fn qa_manual_cleanup(
        operation: SpaceCloudMigrationOperationId,
        source: &AccountCloudConnection,
        dest: &AccountCloudConnection,
        kind: MigrationCleanupKind,
        cleanup_destination: SpaceCloudDestination,
        conclusion: MigrationCleanupConclusion,
        now: i64,
    ) -> VerifiedMigrationCleanupAssertion {
        VerifiedMigrationCleanupAssertion::from_server_verification(
            mig(1),
            space(),
            owner(),
            pair(source),
            pair(dest),
            epoch(),
            pv(),
            operation,
            cleanup_destination,
            kind,
            conclusion,
            at(now),
            at(now + 100),
        )
    }

    #[test]
    fn qa_phase_operation_matrix_exhaustive() {
        use SpaceCloudMigrationError as E;
        use SpaceCloudMigrationPhase as P;
        // Cột: begin, progress, verify, abort, observe_auth_lost,
        // commit, confirm_cleanup, observe_transfer. Mỗi ô aggregate
        // tươi, định danh thao tác tươi, đầu vào hợp lệ về gắn kết/
        // cửa sổ để chỉ pha quyết định.
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Expect {
            Applied(P),
            NoChange,
            Err(E),
        }
        let inv = Expect::Err(E::InvalidPhase);
        let table: [[Expect; 8]; 6] = [
            // Idle
            [
                Expect::Applied(P::Copying),
                inv,
                inv,
                inv,
                inv,
                inv,
                inv,
                Expect::Applied(P::Idle),
            ],
            // Copying (copied 0/0)
            [
                inv,
                Expect::Applied(P::Copying),
                Expect::Err(E::VerificationIncomplete),
                Expect::Applied(P::AbortedCleanupPending),
                Expect::Applied(P::FailedCleanupPending),
                inv,
                inv,
                inv,
            ],
            // Verified
            [
                inv,
                inv,
                inv,
                Expect::Applied(P::AbortedCleanupPending),
                Expect::Applied(P::FailedCleanupPending),
                Expect::Applied(P::SourceCleanupPending),
                inv,
                inv,
            ],
            // FailedCleanupPending
            [
                inv,
                inv,
                inv,
                inv,
                Expect::NoChange,
                inv,
                Expect::Applied(P::Idle),
                inv,
            ],
            // AbortedCleanupPending
            [
                inv,
                inv,
                inv,
                inv,
                Expect::NoChange,
                inv,
                Expect::Applied(P::Idle),
                inv,
            ],
            // SourceCleanupPending
            [
                inv,
                inv,
                inv,
                inv,
                Expect::NoChange,
                inv,
                Expect::Applied(P::Idle),
                inv,
            ],
        ];
        for (phase_idx, phase) in qa_phases().into_iter().enumerate() {
            // Bất biến truy vấn từng pha: đóng băng/tham chiếu/nghĩa vụ.
            let (agg, source, dest) = qa_agg_for_phase(phase_idx);
            assert_eq!(agg.phase(), phase);
            assert_eq!(agg.write_freeze(), phase != P::Idle, "freeze {phase:?}");
            assert_eq!(phase.is_active(), phase != P::Idle);
            assert_eq!(
                phase.cleanup_pending(),
                matches!(
                    phase,
                    P::FailedCleanupPending | P::AbortedCleanupPending | P::SourceCleanupPending
                )
            );
            let expected_refs = if phase == P::Idle {
                vec![pair(&source)]
            } else {
                vec![pair(&source), pair(&dest)]
            };
            assert_eq!(
                agg.referenced_connections(),
                expected_refs,
                "refs {phase:?}"
            );
            let expected_obligation = match phase {
                P::FailedCleanupPending | P::AbortedCleanupPending => Some(obligation(
                    mig(1),
                    MigrationCleanupKind::PartialDestinationCopy,
                    pair(&dest),
                )),
                P::SourceCleanupPending => Some(obligation(
                    mig(1),
                    MigrationCleanupKind::SourceCopy,
                    pair(&source),
                )),
                _ => None,
            };
            assert_eq!(agg.cleanup_obligation(), expected_obligation);
            let expected_pointer = if phase == P::SourceCleanupPending {
                pair(&dest)
            } else {
                pair(&source)
            };
            assert_eq!(agg.destination(), expected_pointer, "pointer {phase:?}");

            for op_idx in 0..8 {
                let (mut agg, source, dest) = qa_agg_for_phase(phase_idx);
                let before = qa_state(&agg);
                let operation = op(50);
                let now = 1100;
                let result = match op_idx {
                    0 => begin_with_parts(
                        &mut agg,
                        operation,
                        mig(50),
                        &manual_snap(),
                        begin_parts(operation, &source, &dest, now),
                        &source,
                        &dest,
                        now,
                    ),
                    1 => {
                        let assertion =
                            VerifiedMigrationProgressAssertion::from_server_verification(
                                mig(1),
                                space(),
                                owner(),
                                pair(&source),
                                pair(&dest),
                                epoch(),
                                pv(),
                                operation,
                                1,
                                100,
                                at(now),
                                at(now + 100),
                            );
                        agg.report_progress(operation, &system_snap(), assertion, policy(), at(now))
                    }
                    2 => {
                        let assertion =
                            VerifiedMigrationVerificationAssertion::from_server_verification(
                                mig(1),
                                space(),
                                owner(),
                                pair(&source),
                                pair(&dest),
                                epoch(),
                                pv(),
                                operation,
                                MigrationVerificationConclusion::Verified,
                                at(now),
                                at(now + 100),
                            );
                        agg.verify(operation, &system_snap(), assertion, policy(), at(now))
                    }
                    3 => agg.abort(
                        operation,
                        mig(1),
                        &system_snap(),
                        MigrationAborter::System,
                        policy(),
                        at(now),
                    ),
                    4 => {
                        let locked_source = auth_lost(source_conn());
                        agg.observe_authorization_lost(
                            operation,
                            mig(1),
                            &system_snap(),
                            &locked_source,
                            &dest,
                            policy(),
                            at(now),
                        )
                    }
                    5 => agg.commit(operation, mig(1), &system_snap(), &dest, policy(), at(now)),
                    6 => {
                        let assertion = if agg.cleanup_obligation().is_some() {
                            cleanup_assertion(
                                operation,
                                &agg,
                                MigrationCleanupConclusion::Confirmed,
                                now,
                            )
                        } else {
                            qa_manual_cleanup(
                                operation,
                                &source,
                                &dest,
                                MigrationCleanupKind::PartialDestinationCopy,
                                pair(&dest),
                                MigrationCleanupConclusion::Confirmed,
                                now,
                            )
                        };
                        agg.confirm_cleanup(operation, &system_snap(), assertion, policy(), at(now))
                    }
                    _ => {
                        let new_dest = conn(new_owner(), 80, 81, CloudProvider::OneDrive, 82, 900);
                        agg.observe_ownership_transfer_commit(
                            operation,
                            &qa_transfer_snap(new_owner()),
                            qa_transfer_assertion(operation, owner(), new_owner(), &new_dest, now),
                            &new_dest,
                            policy(),
                            at(now),
                        )
                    }
                };
                match (table[phase_idx][op_idx], result) {
                    (
                        Expect::Applied(expected_phase),
                        Ok(SpaceCloudMigrationOutcome::Applied { effects }),
                    ) => {
                        assert_eq!(agg.phase(), expected_phase, "cell {phase_idx}/{op_idx}");
                        assert_eq!(agg.generation(), before.3 + 1);
                        assert_eq!(agg.last_event_at(), at(now));
                        // Hiệu ứng exact cho từng ô Applied.
                        let expected_effects: Vec<SpaceCloudMigrationEffect> =
                            match (phase_idx, op_idx) {
                                (0, 0) => vec![
                                    audit(SpaceCloudMigrationAuditKind::Begun {
                                        mode: SpaceCloudMigrationMode::Manual,
                                    }),
                                    SpaceCloudMigrationEffect::FreezeSpaceWrites {
                                        space_id: space(),
                                    },
                                    SpaceCloudMigrationEffect::StartCopy {
                                        migration_id: mig(50),
                                        from: pair(&source),
                                        to: pair(&dest),
                                    },
                                    SpaceCloudMigrationEffect::NotifySpaceMembers {
                                        kind: SpaceCloudMigrationNotificationKind::Begun,
                                    },
                                ],
                                (0, 7) => vec![],
                                (1, 1) => {
                                    vec![audit(SpaceCloudMigrationAuditKind::ProgressRecorded)]
                                }
                                (_, 3) => vec![
                                    audit(SpaceCloudMigrationAuditKind::Aborted {
                                        by: MigrationAborter::System,
                                    }),
                                    SpaceCloudMigrationEffect::CleanupDestinationCopy {
                                        migration_id: mig(1),
                                        destination: pair(&dest),
                                    },
                                    SpaceCloudMigrationEffect::NotifySpaceMembers {
                                        kind: SpaceCloudMigrationNotificationKind::Aborted,
                                    },
                                ],
                                (_, 4) => {
                                    let cause = MigrationFailureCause::AuthorizationLost {
                                        side: MigrationAuthorizationLostSide::Source,
                                    };
                                    vec![
                                        audit(SpaceCloudMigrationAuditKind::Failed { cause }),
                                        SpaceCloudMigrationEffect::CleanupDestinationCopy {
                                            migration_id: mig(1),
                                            destination: pair(&dest),
                                        },
                                        SpaceCloudMigrationEffect::NotifySpaceMembers {
                                            kind: SpaceCloudMigrationNotificationKind::Failed {
                                                cause,
                                            },
                                        },
                                    ]
                                }
                                (2, 5) => vec![
                                    audit(SpaceCloudMigrationAuditKind::Committed),
                                    SpaceCloudMigrationEffect::RepointSpaceDestination {
                                        from: pair(&source),
                                        to: pair(&dest),
                                    },
                                    SpaceCloudMigrationEffect::CleanupSourceCopy {
                                        migration_id: mig(1),
                                        source: pair(&source),
                                    },
                                    SpaceCloudMigrationEffect::NotifySpaceMembers {
                                        kind: SpaceCloudMigrationNotificationKind::Committed,
                                    },
                                ],
                                (3, 6) | (4, 6) => vec![
                                    audit(SpaceCloudMigrationAuditKind::CleanupConfirmed {
                                        kind: MigrationCleanupKind::PartialDestinationCopy,
                                    }),
                                    SpaceCloudMigrationEffect::UnfreezeSpaceWrites {
                                        space_id: space(),
                                    },
                                ],
                                (5, 6) => vec![
                                    audit(SpaceCloudMigrationAuditKind::CleanupConfirmed {
                                        kind: MigrationCleanupKind::SourceCopy,
                                    }),
                                    SpaceCloudMigrationEffect::UnfreezeSpaceWrites {
                                        space_id: space(),
                                    },
                                    SpaceCloudMigrationEffect::NotifySpaceMembers {
                                        kind: SpaceCloudMigrationNotificationKind::Completed,
                                    },
                                ],
                                other => panic!("unexpected applied cell {other:?}"),
                            };
                        assert_eq!(effects, expected_effects, "effects {phase_idx}/{op_idx}");
                    }
                    (Expect::NoChange, Ok(SpaceCloudMigrationOutcome::NoChange)) => {
                        assert_eq!(qa_state(&agg), before, "nochange {phase_idx}/{op_idx}");
                    }
                    (Expect::Err(expected), Err(actual)) => {
                        assert_eq!(actual, expected, "cell {phase_idx}/{op_idx}");
                        assert_eq!(qa_state(&agg), before, "unchanged {phase_idx}/{op_idx}");
                    }
                    (expected, other) => {
                        panic!(
                            "cell {phase_idx}/{op_idx}: expected {:?}, got {:?}",
                            match expected {
                                Expect::Applied(p) => format!("Applied({p:?})"),
                                Expect::NoChange => "NoChange".to_string(),
                                Expect::Err(e) => format!("Err({e:?})"),
                            },
                            other.map(|_| "Ok").map_err(|e| format!("{e:?}"))
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn qa_time_window_boundaries_every_assertion_kind() {
        use SpaceCloudMigrationError as E;
        // Progress: biên ±1 quanh observed/valid/floor/trần.
        // (observed, valid, now, cap, kỳ vọng lỗi hoặc None=Applied)
        let cases: [(i64, i64, i64, i64, Option<E>); 10] = [
            (1020, 1120, 1020, 300, None), // observed == now
            (1020, 1021, 1020, 300, None), // valid == now + 1
            (
                1020,
                1020,
                1020,
                300,
                Some(E::AssertionOutsideValidityWindow),
            ),
            (
                1021,
                1121,
                1020,
                300,
                Some(E::AssertionOutsideValidityWindow),
            ),
            (
                1009,
                1109,
                1020,
                300,
                Some(E::AssertionOutsideValidityWindow),
            ), // trước floor 1010
            (1010, 1310, 1020, 300, None), // đúng trần, observed == floor
            (1010, 1311, 1020, 300, Some(E::AssertionWindowTooLong)),
            (
                1020,
                1020,
                1019,
                300,
                Some(E::AssertionOutsideValidityWindow),
            ), // cửa sổ 0
            (
                1120,
                1020,
                1020,
                300,
                Some(E::AssertionOutsideValidityWindow),
            ), // cửa sổ âm
            (1020, 1022, 1020, 1, Some(E::AssertionWindowTooLong)), // trần 1
        ];
        for (observed, valid, now, cap, expected) in cases {
            let (mut agg, _s, _d) = copying();
            let before = qa_state(&agg);
            let mut assertion = progress_assertion(op(2), &agg, 1, 100, observed);
            assertion.valid_until = at(valid);
            let result = agg.report_progress(
                op(2),
                &system_snap(),
                assertion,
                SpaceCloudMigrationPolicy {
                    max_assertion_window_secs: cap,
                },
                at(now),
            );
            match expected {
                None => {
                    assert!(matches!(
                        result.unwrap(),
                        SpaceCloudMigrationOutcome::Applied { .. }
                    ));
                }
                Some(error) => {
                    assert_eq!(result.unwrap_err(), error, "{observed}/{valid}/{now}/{cap}");
                    assert_eq!(qa_state(&agg), before);
                }
            }
        }
        // Verify/cleanup/transfer cùng biên valid == now và observed
        // trước floor đều bị từ chối, trạng thái nguyên vẹn.
        let (mut agg, _s, _d) = copying();
        progress_ok(&mut agg, 2, 4, 1000, 1020);
        let before = qa_state(&agg);
        let mut assertion =
            verify_assertion(op(3), &agg, MigrationVerificationConclusion::Verified, 1030);
        assertion.valid_until = at(1030);
        assert_eq!(
            agg.verify(op(3), &system_snap(), assertion, policy(), at(1030))
                .unwrap_err(),
            E::AssertionOutsideValidityWindow
        );
        assert_eq!(qa_state(&agg), before);

        let (mut agg, _s, _d) = qa_agg_for_phase(3);
        let before = qa_state(&agg);
        let mut assertion =
            cleanup_assertion(op(9), &agg, MigrationCleanupConclusion::Confirmed, 1019);
        assertion.valid_until = at(1119);
        assert_eq!(
            agg.confirm_cleanup(op(9), &system_snap(), assertion, policy(), at(1030))
                .unwrap_err(),
            E::AssertionOutsideValidityWindow
        );
        assert_eq!(qa_state(&agg), before);

        let (mut agg, _s, _d) = genesis();
        let new_dest = conn(new_owner(), 80, 81, CloudProvider::OneDrive, 82, 900);
        let mut assertion = qa_transfer_assertion(op(9), owner(), new_owner(), &new_dest, 1010);
        assertion.valid_until = at(1010);
        assert_eq!(
            agg.observe_ownership_transfer_commit(
                op(9),
                &qa_transfer_snap(new_owner()),
                assertion,
                &new_dest,
                policy(),
                at(1010),
            )
            .unwrap_err(),
            E::AssertionOutsideValidityWindow
        );
        assert_eq!(agg.owner(), owner());

        // Đồng hồ lùi + chính sách hỏng: chính sách kiểm trước đồng hồ.
        let (mut agg, _s, dest) = verified();
        let before = qa_state(&agg);
        assert_eq!(
            agg.commit(
                op(9),
                mig(1),
                &system_snap(),
                &dest,
                SpaceCloudMigrationPolicy {
                    max_assertion_window_secs: 0,
                },
                at(1029),
            )
            .unwrap_err(),
            E::InvalidPolicy
        );
        assert_eq!(
            agg.commit(op(9), mig(1), &system_snap(), &dest, policy(), at(1029))
                .unwrap_err(),
            E::ClockRollback
        );
        // now == mốc sự kiện cuối không phải lùi.
        agg.commit(op(9), mig(1), &system_snap(), &dest, policy(), at(1030))
            .unwrap();
        assert_ne!(qa_state(&agg), before);
    }

    #[test]
    fn qa_time_extremes_i64_min_and_max() {
        use SpaceCloudMigrationError as E;
        // Genesis/begin/progress ở i64::MIN.
        let source = source_conn();
        let dest = dest_conn();
        let mut agg =
            SpaceCloudStorage::create(op(0), space(), owner(), &source, at(i64::MIN)).unwrap();
        let mut parts = begin_parts(op(1), &source, &dest, i64::MIN + 1000);
        parts.reauth.observed_at = at(i64::MIN);
        parts.reauth.valid_until = at(i64::MIN + 100);
        parts.inventory.observed_at = at(i64::MIN);
        parts.inventory.valid_until = at(i64::MIN + 100);
        parts.free.observed_at = at(i64::MIN);
        parts.free.valid_until = at(i64::MIN + 100);
        begin_with_parts(
            &mut agg,
            op(1),
            mig(1),
            &manual_snap(),
            parts,
            &source,
            &dest,
            i64::MIN,
        )
        .unwrap();
        let mut assertion = progress_assertion(op(2), &agg, 4, 1000, i64::MIN + 1);
        assertion.valid_until = at(i64::MIN + 101);
        agg.report_progress(op(2), &system_snap(), assertion, policy(), at(i64::MIN + 1))
            .unwrap();

        // Gần i64::MAX: progress cửa sổ 1 giây sát trần thời gian
        // được; verify tại MAX không cửa sổ nào chứa được (valid >
        // now không biểu diễn được) nên bị từ chối; abort không
        // khẳng định là đường thoát tại MAX; cleanup tại MAX cũng
        // không khẳng định nào hợp lệ, nghĩa vụ + đóng băng giữ.
        let source = source_conn();
        let dest = dest_conn();
        let mut agg =
            SpaceCloudStorage::create(op(0), space(), owner(), &source, at(i64::MAX - 1000))
                .unwrap();
        let begin_now = i64::MAX - 500;
        let mut parts = begin_parts(op(1), &source, &dest, begin_now);
        parts.reauth.valid_until = at(begin_now + 100);
        parts.inventory.valid_until = at(begin_now + 100);
        parts.free.valid_until = at(begin_now + 100);
        begin_with_parts(
            &mut agg,
            op(1),
            mig(1),
            &manual_snap(),
            parts,
            &source,
            &dest,
            begin_now,
        )
        .unwrap();
        let mut assertion = progress_assertion(op(2), &agg, 4, 1000, i64::MAX - 1000);
        assertion.observed_at = at(i64::MAX - 1);
        assertion.valid_until = at(i64::MAX);
        agg.report_progress(op(2), &system_snap(), assertion, policy(), at(i64::MAX - 1))
            .unwrap();
        let mut assertion = verify_assertion(
            op(3),
            &agg,
            MigrationVerificationConclusion::Verified,
            i64::MAX - 1000,
        );
        assertion.observed_at = at(i64::MAX - 1);
        assertion.valid_until = at(i64::MAX);
        assert_eq!(
            agg.verify(op(3), &system_snap(), assertion, policy(), at(i64::MAX))
                .unwrap_err(),
            E::AssertionOutsideValidityWindow
        );
        agg.abort(
            op(4),
            mig(1),
            &system_snap(),
            MigrationAborter::System,
            policy(),
            at(i64::MAX),
        )
        .unwrap();
        assert!(agg.write_freeze());
        assert!(agg.cleanup_obligation().is_some());
        let mut assertion = cleanup_assertion(
            op(5),
            &agg,
            MigrationCleanupConclusion::Confirmed,
            i64::MAX - 1000,
        );
        assertion.observed_at = at(i64::MAX);
        assertion.valid_until = at(i64::MAX);
        assert_eq!(
            agg.confirm_cleanup(op(5), &system_snap(), assertion, policy(), at(i64::MAX))
                .unwrap_err(),
            E::AssertionOutsideValidityWindow
        );
        assert!(agg.cleanup_obligation().is_some());
    }

    fn qa_begin_totals(
        total_objects: u64,
        total_bytes: u64,
        free_bytes: u64,
        used: u64,
        reserved: u64,
        limit: u64,
    ) -> Result<
        (
            SpaceCloudStorage,
            AccountCloudConnection,
            AccountCloudConnection,
        ),
        SpaceCloudMigrationError,
    > {
        let (mut agg, source, dest) = genesis();
        let parts = BeginParts {
            reauth: reauth(op(1), pair(&source), pair(&dest), 1010),
            inventory: inventory(op(1), pair(&source), total_objects, total_bytes, 1010),
            free: free_assertion(
                op(1),
                pair(&dest),
                DestinationFreeSpace::Known { free_bytes },
                1010,
            ),
            quota: quota(pair(&dest), used, reserved, limit),
        };
        begin_with_parts(
            &mut agg,
            op(1),
            mig(1),
            &manual_snap(),
            parts,
            &source,
            &dest,
            1010,
        )?;
        Ok((agg, source, dest))
    }

    #[test]
    fn qa_totals_copied_asymmetric_extremes() {
        use SpaceCloudMigrationError as E;
        // Hai trục lệch cực trị: vòng đời đầy đủ từng cặp tổng.
        for (total_objects, total_bytes) in [
            (u64::MAX, 0),
            (0, u64::MAX),
            (1, 0),
            (0, 1),
            (u64::MAX, 1),
            (1, u64::MAX),
            (u64::MAX, u64::MAX),
        ] {
            let (mut agg, _s, dest) =
                qa_begin_totals(total_objects, total_bytes, total_bytes, 0, 0, total_bytes)
                    .unwrap();
            assert_eq!(agg.migration_totals(), Some((total_objects, total_bytes)));
            // Vượt trục 0/đầy thêm 1 bị từ chối (khi biểu diễn được).
            if total_objects < u64::MAX {
                let assertion = progress_assertion(op(2), &agg, total_objects + 1, 0, 1020);
                assert_eq!(
                    agg.report_progress(op(2), &system_snap(), assertion, policy(), at(1020))
                        .unwrap_err(),
                    E::ProgressExceedsTotal
                );
            }
            if total_bytes < u64::MAX {
                let assertion = progress_assertion(op(2), &agg, 0, total_bytes + 1, 1020);
                assert_eq!(
                    agg.report_progress(op(2), &system_snap(), assertion, policy(), at(1020))
                        .unwrap_err(),
                    E::ProgressExceedsTotal
                );
            }
            // Đầy một trục, trục kia 0: verify Verified chưa đủ nếu
            // trục kia có tổng dương.
            if total_objects > 0 && total_bytes > 0 {
                progress_ok(&mut agg, 2, total_objects, 0, 1020);
                let assertion =
                    verify_assertion(op(3), &agg, MigrationVerificationConclusion::Verified, 1030);
                assert_eq!(
                    agg.verify(op(3), &system_snap(), assertion, policy(), at(1030))
                        .unwrap_err(),
                    E::VerificationIncomplete
                );
                progress_ok(&mut agg, 4, total_objects, total_bytes, 1040);
            } else {
                progress_ok(&mut agg, 2, total_objects, total_bytes, 1020);
            }
            let assertion =
                verify_assertion(op(5), &agg, MigrationVerificationConclusion::Verified, 1050);
            agg.verify(op(5), &system_snap(), assertion, policy(), at(1050))
                .unwrap();
            agg.commit(op(6), mig(1), &system_snap(), &dest, policy(), at(1060))
                .unwrap();
            confirm_cleanup_ok(&mut agg, 7, 1070);
            assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Idle);
            assert_eq!(agg.destination(), pair(&dest));
            rehydrate_round_trip(&agg);
        }
        // Lùi một trục trong khi trục kia tăng: vẫn regression.
        let (mut agg, _s, _d) = copying();
        progress_ok(&mut agg, 2, 2, 500, 1020);
        for (objects, bytes) in [(1, 1000), (4, 499), (0, 0)] {
            let assertion = progress_assertion(op(3), &agg, objects, bytes, 1030);
            assert_eq!(
                agg.report_progress(op(3), &system_snap(), assertion, policy(), at(1030))
                    .unwrap_err(),
                E::ProgressRegression
            );
        }
        assert_eq!(agg.migration_copied(), Some((2, 500)));
        // Tăng đúng 1 ở từng trục biên 0/1.
        let (mut agg, _s, _d) = qa_begin_totals(1, 1, 1, 0, 0, 1).unwrap();
        progress_ok(&mut agg, 2, 1, 0, 1020);
        progress_ok(&mut agg, 3, 1, 1, 1030);
        assert_eq!(agg.migration_copied(), Some((1, 1)));
    }

    #[test]
    fn qa_quota_free_boundaries_overflow_and_transplant() {
        use SpaceCloudMigrationError as E;
        // (total_bytes, free, used, reserved, limit, lỗi kỳ vọng)
        let cases: [(u64, u64, u64, u64, u64, Option<E>); 12] = [
            (0, 0, u64::MAX, 0, u64::MAX, None),
            (1, 1, u64::MAX - 1, 0, u64::MAX, None),
            (1, 1, u64::MAX, 0, u64::MAX, None), // total không cộng: miễn tính trùng
            (0, 0, 0, u64::MAX, u64::MAX, None),
            (1, 1, 0, u64::MAX - 1, u64::MAX, None),
            (0, 0, u64::MAX, 1, u64::MAX, Some(E::QuotaExceeded)),
            (u64::MAX, u64::MAX, 0, 0, u64::MAX, None),
            (
                u64::MAX,
                u64::MAX - 1,
                0,
                0,
                u64::MAX,
                Some(E::InsufficientFreeSpace),
            ),
            (1000, 1000, 1000, 1000, 2000, None),
            (1000, 1000, 1000, 1000, 1999, Some(E::QuotaExceeded)),
            (1000, 999, 0, 0, 0, Some(E::InsufficientFreeSpace)), // free kiểm trước quota
            (0, 0, 5, 5, 9, Some(E::QuotaExceeded)),
        ];
        for (total, free, used, reserved, limit, expected) in cases {
            let result = qa_begin_totals(0, total, free, used, reserved, limit);
            match expected {
                None => {
                    let (agg, _s, _d) = result.unwrap();
                    assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Copying);
                }
                Some(error) => assert_eq!(result.unwrap_err(), error),
            }
        }
        // Free Unknown với tổng 0 vẫn fail-closed.
        let (mut agg, source, dest) = genesis();
        let mut parts = begin_parts(op(1), &source, &dest, 1010);
        parts.inventory.total_objects = 0;
        parts.inventory.total_bytes = 0;
        parts.free.free_space = DestinationFreeSpace::Unknown;
        parts.quota = quota(pair(&dest), 0, 0, 0);
        assert_eq!(
            begin_with_parts(
                &mut agg,
                op(1),
                mig(1),
                &manual_snap(),
                parts,
                &source,
                &dest,
                1010,
            )
            .unwrap_err(),
            E::FreeSpaceUnknown
        );
        // Ảnh chụp quota transplant từng trục gắn kết.
        let quota_transplants: Vec<Mutator<MigrationQuotaSnapshot>> = vec![
            Box::new(|q| q.owner = member()),
            Box::new(|q| q.space_id = id(21, SpaceId::from_uuid)),
            Box::new(|q| {
                q.destination = SpaceCloudDestination::from_ids(
                    id(40, CloudConnectionId::from_uuid),
                    id(99, StorageConnectionId::from_uuid),
                )
            }),
        ];
        for transplant in quota_transplants {
            let (mut agg, source, dest) = genesis();
            let mut parts = begin_parts(op(1), &source, &dest, 1010);
            transplant(&mut parts.quota);
            assert_eq!(
                begin_with_parts(
                    &mut agg,
                    op(1),
                    mig(1),
                    &manual_snap(),
                    parts,
                    &source,
                    &dest,
                    1010,
                )
                .unwrap_err(),
                E::AssertionMismatch
            );
            assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Idle);
        }
    }

    fn qa_rehydrate_at_generation(agg: &SpaceCloudStorage, generation: u64) -> SpaceCloudStorage {
        let mut record = agg.to_record();
        record.generation = generation;
        let last = record.last_operation.as_mut().unwrap();
        last.fingerprint.base_generation = generation - 1;
        last.fingerprint.resulting_generation = generation;
        let expected = ExpectedSpaceCloudStorageBinding {
            space_id: agg.space_id(),
            owner: agg.owner(),
            destination: agg.destination(),
            generation,
        };
        SpaceCloudStorage::rehydrate(record, &expected, policy()).unwrap()
    }

    #[test]
    fn qa_generation_max_every_phase_nochange_and_overflow() {
        use SpaceCloudMigrationError as E;
        // Idle terminal (sau dọn nguồn) ở MAX: begin mới tràn,
        // thử lại cleanup terminal exact vẫn AlreadyApplied.
        let (mut agg, source, dest) = committed();
        confirm_cleanup_ok(&mut agg, 5, 1050);
        let mut agg = qa_rehydrate_at_generation(&agg, u64::MAX);
        let assertion = VerifiedMigrationCleanupAssertion::from_server_verification(
            mig(1),
            space(),
            owner(),
            pair(&source),
            pair(&dest),
            epoch(),
            pv(),
            op(5),
            pair(&source),
            MigrationCleanupKind::SourceCopy,
            MigrationCleanupConclusion::Confirmed,
            at(1060),
            at(1160),
        );
        assert_eq!(
            agg.confirm_cleanup(op(5), &system_snap(), assertion, policy(), at(1060))
                .unwrap(),
            SpaceCloudMigrationOutcome::AlreadyApplied
        );
        let dest2 = dest2_conn();
        // Nguồn hiện tại là dest; begin dest -> dest2 tràn generation.
        let parts = BeginParts {
            reauth: reauth(op(6), pair(&dest), pair(&dest2), 1070),
            inventory: inventory(op(6), pair(&dest), 0, 0, 1070),
            free: free_assertion(
                op(6),
                pair(&dest2),
                DestinationFreeSpace::Known { free_bytes: 0 },
                1070,
            ),
            quota: quota(pair(&dest2), 0, 0, 0),
        };
        assert_eq!(
            begin_with_parts(
                &mut agg,
                op(6),
                mig(2),
                &manual_snap(),
                parts,
                &dest,
                &dest2,
                1070,
            )
            .unwrap_err(),
            E::Overflow
        );
        assert_eq!(agg.generation(), u64::MAX);
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Idle);

        // Copying MAX: NoChange progress không ghi; progress thật,
        // verify Missing, abort đều tràn và giữ trạng thái.
        let (agg, _s, _d) = copying();
        let mut agg = qa_rehydrate_at_generation(&agg, u64::MAX);
        let assertion = progress_assertion(op(2), &agg, 0, 0, 1020);
        assert_eq!(
            agg.report_progress(op(2), &system_snap(), assertion, policy(), at(1020))
                .unwrap(),
            SpaceCloudMigrationOutcome::NoChange
        );
        let assertion = progress_assertion(op(2), &agg, 1, 100, 1020);
        assert_eq!(
            agg.report_progress(op(2), &system_snap(), assertion, policy(), at(1020))
                .unwrap_err(),
            E::Overflow
        );
        let assertion =
            verify_assertion(op(2), &agg, MigrationVerificationConclusion::Missing, 1020);
        assert_eq!(
            agg.verify(op(2), &system_snap(), assertion, policy(), at(1020))
                .unwrap_err(),
            E::Overflow
        );
        assert_eq!(
            agg.abort(
                op(2),
                mig(1),
                &system_snap(),
                MigrationAborter::System,
                policy(),
                at(1020),
            )
            .unwrap_err(),
            E::Overflow
        );
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Copying);
        assert_eq!(agg.migration_copied(), Some((0, 0)));

        // Verified MAX: commit/abort tràn, con trỏ giữ nguồn.
        let (agg, source, dest) = verified();
        let mut agg = qa_rehydrate_at_generation(&agg, u64::MAX);
        assert_eq!(
            agg.commit(op(9), mig(1), &system_snap(), &dest, policy(), at(1040))
                .unwrap_err(),
            E::Overflow
        );
        assert_eq!(agg.destination(), pair(&source));
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Verified);

        // Chờ dọn MAX (cả ba pha): cleanup Confirmed/Unknown tràn,
        // nghĩa vụ giữ; observe mất ủy quyền NoChange không ghi.
        for phase_idx in [3, 4, 5] {
            let (agg, _s, dest) = qa_agg_for_phase(phase_idx);
            let mut agg = qa_rehydrate_at_generation(&agg, u64::MAX);
            let obligation = agg.cleanup_obligation();
            for conclusion in [
                MigrationCleanupConclusion::Confirmed,
                MigrationCleanupConclusion::AuthorizationLost,
                MigrationCleanupConclusion::Unknown,
            ] {
                let assertion = cleanup_assertion(op(9), &agg, conclusion, 1100);
                assert_eq!(
                    agg.confirm_cleanup(op(9), &system_snap(), assertion, policy(), at(1100))
                        .unwrap_err(),
                    E::Overflow,
                    "phase {phase_idx}"
                );
                assert_eq!(agg.cleanup_obligation(), obligation);
            }
            let locked_source = auth_lost(source_conn());
            assert_eq!(
                agg.observe_authorization_lost(
                    op(10),
                    mig(1),
                    &system_snap(),
                    &locked_source,
                    &dest,
                    policy(),
                    at(1100),
                )
                .unwrap(),
                SpaceCloudMigrationOutcome::NoChange
            );
            assert_eq!(agg.generation(), u64::MAX);
        }

        // MAX-1: đúng một ghi nữa tới MAX, ghi tiếp theo tràn.
        let (agg, _s, _d) = copying();
        let mut agg = qa_rehydrate_at_generation(&agg, u64::MAX - 1);
        progress_ok(&mut agg, 2, 1, 100, 1020);
        assert_eq!(agg.generation(), u64::MAX);
        let assertion = progress_assertion(op(3), &agg, 2, 200, 1030);
        assert_eq!(
            agg.report_progress(op(3), &system_snap(), assertion, policy(), at(1030))
                .unwrap_err(),
            E::Overflow
        );
        assert_eq!(agg.migration_copied(), Some((1, 100)));
    }

    #[test]
    fn qa_exact_retry_remaining_paths_and_conflict_axes() {
        use SpaceCloudMigrationError as E;
        // Verify Missing + thử lại exact; đổi kết luận cùng định
        // danh là xung đột.
        let (mut agg, _s, _d) = qa_agg_for_phase(3);
        let assertion =
            verify_assertion(op(2), &agg, MigrationVerificationConclusion::Missing, 1030);
        assert_eq!(
            agg.verify(op(2), &system_snap(), assertion, policy(), at(1030))
                .unwrap(),
            SpaceCloudMigrationOutcome::AlreadyApplied
        );
        let assertion =
            verify_assertion(op(2), &agg, MigrationVerificationConclusion::Mismatch, 1030);
        assert_eq!(
            agg.verify(op(2), &system_snap(), assertion, policy(), at(1030))
                .unwrap_err(),
            E::OperationConflict
        );

        // Abort bởi chủ + thử lại exact; đổi chủ thể hủy cùng định
        // danh là xung đột.
        let (mut agg, _s, _d) = copying();
        agg.abort(
            op(2),
            mig(1),
            &manual_snap(),
            MigrationAborter::Owner,
            policy(),
            at(1020),
        )
        .unwrap();
        assert_eq!(
            agg.abort(
                op(2),
                mig(1),
                &manual_snap(),
                MigrationAborter::Owner,
                policy(),
                at(1021),
            )
            .unwrap(),
            SpaceCloudMigrationOutcome::AlreadyApplied
        );
        assert_eq!(
            agg.abort(
                op(2),
                mig(1),
                &system_snap(),
                MigrationAborter::System,
                policy(),
                at(1021),
            )
            .unwrap_err(),
            E::OperationConflict
        );

        // Cleanup AuthorizationLost loại nguồn + thử lại exact; đổi
        // kết luận/loại cùng định danh là xung đột.
        let (mut agg, _s, _d) = committed();
        let assertion = cleanup_assertion(
            op(5),
            &agg,
            MigrationCleanupConclusion::AuthorizationLost,
            1050,
        );
        agg.confirm_cleanup(op(5), &system_snap(), assertion, policy(), at(1050))
            .unwrap();
        let assertion = cleanup_assertion(
            op(5),
            &agg,
            MigrationCleanupConclusion::AuthorizationLost,
            1051,
        );
        assert_eq!(
            agg.confirm_cleanup(op(5), &system_snap(), assertion, policy(), at(1051))
                .unwrap(),
            SpaceCloudMigrationOutcome::AlreadyApplied
        );
        let assertion = cleanup_assertion(op(5), &agg, MigrationCleanupConclusion::Confirmed, 1051);
        assert_eq!(
            agg.confirm_cleanup(op(5), &system_snap(), assertion, policy(), at(1051))
                .unwrap_err(),
            E::OperationConflict
        );

        // Observe mất ủy quyền cả hai phía + thử lại exact; phía
        // đổi (chỉ nguồn) cùng định danh là xung đột.
        let (mut agg, _s, _d) = copying();
        let locked_source = auth_lost(source_conn());
        let locked_dest = auth_lost(dest_conn());
        let outcome = agg
            .observe_authorization_lost(
                op(2),
                mig(1),
                &system_snap(),
                &locked_source,
                &locked_dest,
                policy(),
                at(1020),
            )
            .unwrap();
        assert!(matches!(
            outcome,
            SpaceCloudMigrationOutcome::Applied { .. }
        ));
        assert_eq!(
            agg.observe_authorization_lost(
                op(2),
                mig(1),
                &system_snap(),
                &locked_source,
                &locked_dest,
                policy(),
                at(1021),
            )
            .unwrap(),
            SpaceCloudMigrationOutcome::AlreadyApplied
        );
        assert_eq!(
            agg.observe_authorization_lost(
                op(2),
                mig(1),
                &system_snap(),
                &locked_source,
                &dest_conn(),
                policy(),
                at(1021),
            )
            .unwrap_err(),
            E::OperationConflict
        );

        // Begin tự động + thử lại exact; quota/free là quan sát
        // môi trường, đổi phương thức xác thực vẫn là xung đột.
        let (mut agg, source, dest) = genesis();
        let degraded_source = degraded(source_conn());
        let begin_auto = |agg: &mut SpaceCloudStorage, now: i64| {
            agg.begin(
                op(1),
                mig(1),
                &system_snap(),
                SpaceCloudMigrationBeginAuthority::Automatic(consent(
                    op(1),
                    pair(&degraded_source),
                    pair(&dest),
                    now,
                )),
                inventory(op(1), pair(&degraded_source), 4, 1000, now),
                free_assertion(
                    op(1),
                    pair(&dest),
                    DestinationFreeSpace::Known { free_bytes: 1000 },
                    now,
                ),
                &quota(pair(&dest), 0, 0, 1000),
                &degraded_source,
                &dest,
                policy(),
                at(now),
            )
        };
        begin_auto(&mut agg, 1010).unwrap();
        assert_eq!(
            begin_auto(&mut agg, 1011).unwrap(),
            SpaceCloudMigrationOutcome::AlreadyApplied
        );
        let _ = source;

        let (mut agg, source, dest) = copying();
        let original = copy_last_operation(agg.last_operation());
        for mutate in [
            (|parts: &mut BeginParts| parts.quota.limit_bytes = 1001) as fn(&mut BeginParts),
            |parts: &mut BeginParts| {
                parts.free.free_space = DestinationFreeSpace::Known { free_bytes: 1001 }
            },
        ] {
            let mut parts = begin_parts(op(1), &source, &dest, 1012);
            mutate(&mut parts);
            assert_eq!(
                begin_with_parts(
                    &mut agg,
                    op(1),
                    mig(1),
                    &manual_snap(),
                    parts,
                    &source,
                    &dest,
                    1012
                )
                .unwrap(),
                SpaceCloudMigrationOutcome::AlreadyApplied
            );
            assert_eq!(agg.last_operation(), &original);
        }
        let mut parts = begin_parts(op(1), &source, &dest, 1012);
        parts.reauth.method = ReauthenticationMethod::BiometricCurrentSet;
        assert_eq!(
            begin_with_parts(
                &mut agg,
                op(1),
                mig(1),
                &manual_snap(),
                parts,
                &source,
                &dest,
                1012
            )
            .unwrap_err(),
            E::OperationConflict
        );

        // Thử lại exact sau rehydrate: begin, cleanup terminal,
        // observe chuyển chủ.
        let (agg, source, dest) = copying();
        let mut agg = qa_rehydrate_at_generation(&agg, agg.generation());
        let parts = begin_parts(op(1), &source, &dest, 1012);
        assert_eq!(
            begin_with_parts(
                &mut agg,
                op(1),
                mig(1),
                &manual_snap(),
                parts,
                &source,
                &dest,
                1012,
            )
            .unwrap(),
            SpaceCloudMigrationOutcome::AlreadyApplied
        );

        let (mut agg, _s, _d) = genesis();
        let new_dest = conn(new_owner(), 80, 81, CloudProvider::OneDrive, 82, 900);
        agg.observe_ownership_transfer_commit(
            op(1),
            &qa_transfer_snap(new_owner()),
            qa_transfer_assertion(op(1), owner(), new_owner(), &new_dest, 1010),
            &new_dest,
            policy(),
            at(1010),
        )
        .unwrap();
        let mut agg = qa_rehydrate_at_generation(&agg, agg.generation());
        assert_eq!(
            agg.observe_ownership_transfer_commit(
                op(1),
                &qa_transfer_snap(new_owner()),
                qa_transfer_assertion(op(1), owner(), new_owner(), &new_dest, 1011),
                &new_dest,
                policy(),
                at(1011),
            )
            .unwrap(),
            SpaceCloudMigrationOutcome::AlreadyApplied
        );
        // Đích suy giảm khi thử lại chuyển chủ: trục bằng chứng đổi
        // là xung đột, không AlreadyApplied.
        let degraded_new_dest =
            degraded(conn(new_owner(), 80, 81, CloudProvider::OneDrive, 82, 900));
        assert_eq!(
            agg.observe_ownership_transfer_commit(
                op(1),
                &qa_transfer_snap(new_owner()),
                qa_transfer_assertion(op(1), owner(), new_owner(), &degraded_new_dest, 1011),
                &degraded_new_dest,
                policy(),
                at(1011),
            )
            .unwrap_err(),
            E::OperationConflict
        );
    }

    #[test]
    fn qa_stale_retry_rejected_then_exact_retry_still_works() {
        use SpaceCloudMigrationError as E;
        let (mut agg, _s, _d) = copying();
        progress_ok(&mut agg, 2, 2, 500, 1020);
        let before = qa_state(&agg);
        // Cửa sổ cũ: observed trước mốc sự kiện cuối.
        let mut assertion = progress_assertion(op(2), &agg, 2, 500, 1019);
        assertion.valid_until = at(1119);
        assert_eq!(
            agg.report_progress(op(2), &system_snap(), assertion, policy(), at(1021))
                .unwrap_err(),
            E::AssertionOutsideValidityWindow
        );
        // Cửa sổ hết hạn đúng now.
        let mut assertion = progress_assertion(op(2), &agg, 2, 500, 1021);
        assertion.valid_until = at(1021);
        assert_eq!(
            agg.report_progress(op(2), &system_snap(), assertion, policy(), at(1021))
                .unwrap_err(),
            E::AssertionOutsideValidityWindow
        );
        // Cửa sổ dài hơn trần.
        let mut assertion = progress_assertion(op(2), &agg, 2, 500, 1021);
        assertion.valid_until = at(1322);
        assert_eq!(
            agg.report_progress(op(2), &system_snap(), assertion, policy(), at(1021))
                .unwrap_err(),
            E::AssertionWindowTooLong
        );
        // Đồng hồ lùi, chính sách hỏng, tài khoản Unknown, actor
        // người dùng trên đường hệ thống: không AlreadyApplied.
        let assertion = progress_assertion(op(2), &agg, 2, 500, 1019);
        assert_eq!(
            agg.report_progress(op(2), &system_snap(), assertion, policy(), at(1019))
                .unwrap_err(),
            E::ClockRollback
        );
        let assertion = progress_assertion(op(2), &agg, 2, 500, 1021);
        assert_eq!(
            agg.report_progress(
                op(2),
                &system_snap(),
                assertion,
                SpaceCloudMigrationPolicy {
                    max_assertion_window_secs: -1,
                },
                at(1021),
            )
            .unwrap_err(),
            E::InvalidPolicy
        );
        let unknown_account = snap(SnapAxes {
            account: AccountState::Unknown,
            ..system_axes()
        });
        let assertion = progress_assertion(op(2), &agg, 2, 500, 1021);
        assert_eq!(
            agg.report_progress(op(2), &unknown_account, assertion, policy(), at(1021))
                .unwrap_err(),
            E::AccountStateUnknown
        );
        let assertion = progress_assertion(op(2), &agg, 2, 500, 1021);
        assert_eq!(
            agg.report_progress(op(2), &manual_snap(), assertion, policy(), at(1021))
                .unwrap_err(),
            E::ActorNotOwner
        );
        assert_eq!(qa_state(&agg), before);
        // Thử lại exact tươi sau các lần bị từ chối vẫn AlreadyApplied,
        // kể cả tại đúng mốc sự kiện cuối.
        let assertion = progress_assertion(op(2), &agg, 2, 500, 1020);
        assert_eq!(
            agg.report_progress(op(2), &system_snap(), assertion, policy(), at(1020))
                .unwrap(),
            SpaceCloudMigrationOutcome::AlreadyApplied
        );
        assert_eq!(qa_state(&agg), before);
    }

    #[test]
    fn qa_nochange_and_rejection_do_not_consume_operation_id() {
        // Verify Unknown rồi cùng định danh Verified.
        let (mut agg, _s, dest) = copying();
        progress_ok(&mut agg, 2, 4, 1000, 1020);
        let assertion =
            verify_assertion(op(3), &agg, MigrationVerificationConclusion::Unknown, 1030);
        assert!(
            agg.verify(op(3), &system_snap(), assertion, policy(), at(1030))
                .is_err()
        );
        let assertion =
            verify_assertion(op(3), &agg, MigrationVerificationConclusion::Verified, 1031);
        agg.verify(op(3), &system_snap(), assertion, policy(), at(1031))
            .unwrap();
        // Commit đích suy giảm bị từ chối, cùng định danh commit khi
        // đích khỏe lại được.
        let degraded_dest = degraded(dest_conn());
        assert!(
            agg.commit(
                op(4),
                mig(1),
                &system_snap(),
                &degraded_dest,
                policy(),
                at(1040)
            )
            .is_err()
        );
        agg.commit(op(4), mig(1), &system_snap(), &dest, policy(), at(1041))
            .unwrap();
        // Cleanup Unknown rồi cùng định danh Confirmed.
        let assertion = cleanup_assertion(op(5), &agg, MigrationCleanupConclusion::Unknown, 1050);
        assert!(
            agg.confirm_cleanup(op(5), &system_snap(), assertion, policy(), at(1050))
                .is_err()
        );
        confirm_cleanup_ok(&mut agg, 5, 1051);
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Idle);

        // Observe NoChange khi chờ dọn không tiêu hao: cùng định
        // danh dùng cho cleanup Confirmed được.
        let (mut agg, _s, dest) = qa_agg_for_phase(4);
        let locked_source = auth_lost(source_conn());
        assert_eq!(
            agg.observe_authorization_lost(
                op(9),
                mig(1),
                &system_snap(),
                &locked_source,
                &dest,
                policy(),
                at(1030),
            )
            .unwrap(),
            SpaceCloudMigrationOutcome::NoChange
        );
        confirm_cleanup_ok(&mut agg, 9, 1031);
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Idle);

        // Abort sai định danh chuyển bị từ chối, cùng định danh thao
        // tác abort đúng được.
        let (mut agg, _s, _d) = copying();
        assert!(
            agg.abort(
                op(2),
                mig(99),
                &system_snap(),
                MigrationAborter::System,
                policy(),
                at(1020),
            )
            .is_err()
        );
        agg.abort(
            op(2),
            mig(1),
            &system_snap(),
            MigrationAborter::System,
            policy(),
            at(1021),
        )
        .unwrap();

        // Transfer đích mất ủy quyền bị từ chối, cùng định danh
        // transfer đích khỏe được.
        let (mut agg, _s, _d) = genesis();
        let locked_new = auth_lost(conn(new_owner(), 80, 81, CloudProvider::OneDrive, 82, 900));
        assert!(
            agg.observe_ownership_transfer_commit(
                op(1),
                &qa_transfer_snap(new_owner()),
                qa_transfer_assertion(op(1), owner(), new_owner(), &locked_new, 1010),
                &locked_new,
                policy(),
                at(1010),
            )
            .is_err()
        );
        let new_dest = conn(new_owner(), 80, 81, CloudProvider::OneDrive, 82, 900);
        agg.observe_ownership_transfer_commit(
            op(1),
            &qa_transfer_snap(new_owner()),
            qa_transfer_assertion(op(1), owner(), new_owner(), &new_dest, 1011),
            &new_dest,
            policy(),
            at(1011),
        )
        .unwrap();
        assert_eq!(agg.owner(), new_owner());
    }

    fn qa_expect_invalid_record(
        agg: &SpaceCloudStorage,
        mutate: impl FnOnce(&mut SpaceCloudStorageRecord),
    ) {
        let mut record = agg.to_record();
        mutate(&mut record);
        // Hàng rào kỳ vọng khớp bản ghi đã sửa (space/chủ/con trỏ/
        // generation) để lỗi phải đến từ bất biến nội tại, không
        // phải lệch hàng rào.
        let expected = ExpectedSpaceCloudStorageBinding {
            space_id: record.space_id,
            owner: record.owner,
            destination: record.destination,
            generation: record.generation,
        };
        assert_eq!(
            SpaceCloudStorage::rehydrate(record, &expected, policy()).unwrap_err(),
            SpaceCloudMigrationError::InvalidRecord
        );
    }

    #[test]
    fn qa_rehydrate_round_trip_all_terminal_and_authlost_states() {
        // Mọi pha + terminal hai loại + cleanup AuthorizationLost +
        // chuyển chủ + tổng cực trị đều round-trip và giữ nguyên
        // trạng thái truy vấn.
        let mut aggregates: Vec<SpaceCloudStorage> =
            (0..6).map(|idx| qa_agg_for_phase(idx).0).collect();
        let (mut agg, _s, _d) = qa_agg_for_phase(4);
        confirm_cleanup_ok(&mut agg, 9, 1100);
        aggregates.push(agg);
        let (mut agg, _s, _d) = committed();
        let assertion = cleanup_assertion(
            op(5),
            &agg,
            MigrationCleanupConclusion::AuthorizationLost,
            1050,
        );
        agg.confirm_cleanup(op(5), &system_snap(), assertion, policy(), at(1050))
            .unwrap();
        aggregates.push(qa_rehydrate_at_generation(&agg, agg.generation()));
        confirm_cleanup_ok(&mut agg, 6, 1060);
        aggregates.push(agg);
        let (mut agg, _s, _d) = genesis();
        let new_dest = conn(new_owner(), 80, 81, CloudProvider::OneDrive, 82, 900);
        agg.observe_ownership_transfer_commit(
            op(1),
            &qa_transfer_snap(new_owner()),
            qa_transfer_assertion(op(1), owner(), new_owner(), &new_dest, 1010),
            &new_dest,
            policy(),
            at(1010),
        )
        .unwrap();
        aggregates.push(agg);
        let (agg, _s, _d) = qa_begin_totals(u64::MAX, 0, 0, 0, 0, 0).unwrap();
        aggregates.push(agg);
        for agg in &aggregates {
            rehydrate_round_trip(agg);
            let restored = qa_rehydrate_at_generation(agg, agg.generation());
            assert_eq!(qa_state(&restored), qa_state(agg));
        }
    }

    #[test]
    fn qa_rehydrate_corrupt_combinations_consistent_transplants() {
        let (copying_agg, source, dest) = copying();
        // Con trỏ sang đích + fingerprint kết quả sang đích + hàng
        // rào kỳ vọng sang đích: vẫn bất khả thi ở Copying.
        qa_expect_invalid_record(&copying_agg, |record| {
            record.destination = pair(&dest);
            record
                .last_operation
                .as_mut()
                .unwrap()
                .fingerprint
                .resulting_destination = pair(&dest);
        });
        // Transplant chủ nhất quán record/fence/hàng rào nhưng
        // fingerprint begin vẫn chủ cũ.
        qa_expect_invalid_record(&copying_agg, |record| {
            record.owner = new_owner();
            record.fence_owner = Some(new_owner());
        });
        // Chép vượt tổng + fingerprint kết quả khớp số chép vượt.
        qa_expect_invalid_record(&copying_agg, |record| {
            record.copied_objects = Some(5);
            record
                .last_operation
                .as_mut()
                .unwrap()
                .fingerprint
                .resulting_copied_objects = 5;
        });
        // Định danh chuyển cuối lệch + fingerprint lệch theo: pha
        // đang chạy đòi last = active.
        qa_expect_invalid_record(&copying_agg, |record| {
            record.last_migration_id = Some(mig(77));
        });
        // Sàn generation: begin ở generation 1 (base 0/resulting 1).
        qa_expect_invalid_record(&copying_agg, |record| {
            record.generation = 1;
            let last = record.last_operation.as_mut().unwrap();
            last.fingerprint.base_generation = 0;
            last.fingerprint.resulting_generation = 1;
        });
        // Mốc sự kiện/recorded/created mâu thuẫn tổ hợp.
        qa_expect_invalid_record(&copying_agg, |record| {
            record.created_at = at(2000);
        });
        qa_expect_invalid_record(&copying_agg, |record| {
            record.last_event_at = at(1005);
            record.last_operation.as_mut().unwrap().recorded_at = at(1005);
            record.created_at = at(1006);
        });
        // Fingerprint resulting_phase lệch pha bản ghi.
        qa_expect_invalid_record(&copying_agg, |record| {
            record
                .last_operation
                .as_mut()
                .unwrap()
                .fingerprint
                .resulting_phase = SpaceCloudMigrationPhase::Verified;
        });

        let (verified_agg, _s, _d) = verified();
        // Verified chép thiếu một trục + fingerprint khớp số thiếu.
        qa_expect_invalid_record(&verified_agg, |record| {
            record.copied_bytes = Some(999);
            record
                .last_operation
                .as_mut()
                .unwrap()
                .fingerprint
                .resulting_copied_bytes = 999;
        });
        // Verified nhưng thao tác cuối là progress (pha kết quả sửa
        // nhất quán): cặp pha/loại không đạt được.
        qa_expect_invalid_record(&verified_agg, |record| {
            let last = record.last_operation.as_mut().unwrap();
            last.fingerprint.kind = SpaceCloudMigrationFingerprintKind::Progress {
                migration_id: mig(1),
                owner: owner(),
                from: pair(&source),
                to: pair(&dest),
                epoch: epoch(),
                policy_version: pv(),
                copied_objects: 4,
                copied_bytes: 1000,
            };
        });

        // Sàn generation từng loại thao tác cuối: hạ generation
        // xuống sàn - 1 (base/resulting/hàng rào sửa nhất quán).
        let (progress_agg, _s, _d) = {
            let (mut agg, s, d) = copying();
            progress_ok(&mut agg, 2, 1, 100, 1020);
            (agg, s, d)
        };
        let (failed_agg, _s, _d) = qa_agg_for_phase(3);
        let (aborted_agg, _s, _d) = qa_agg_for_phase(4);
        let (committed_agg, _s, _d) = committed();
        let (terminal_partial, _s, _d) = {
            let (mut agg, s, d) = qa_agg_for_phase(4);
            confirm_cleanup_ok(&mut agg, 9, 1100);
            (agg, s, d)
        };
        let (terminal_source, _s, _d) = {
            let (mut agg, s, d) = committed();
            confirm_cleanup_ok(&mut agg, 5, 1050);
            (agg, s, d)
        };
        let (transfer_agg, _s, _d) = {
            let (mut agg, s, d) = genesis();
            let new_dest = conn(new_owner(), 80, 81, CloudProvider::OneDrive, 82, 900);
            agg.observe_ownership_transfer_commit(
                op(1),
                &qa_transfer_snap(new_owner()),
                qa_transfer_assertion(op(1), owner(), new_owner(), &new_dest, 1010),
                &new_dest,
                policy(),
                at(1010),
            )
            .unwrap();
            (agg, s, d)
        };
        let (genesis_agg, _s, _d) = genesis();
        for (agg, below_floor) in [
            (&progress_agg, 2u64),
            (&failed_agg, 2),
            (&aborted_agg, 2),
            (&committed_agg, 3),
            (&terminal_partial, 3),
            (&terminal_source, 4),
            (&transfer_agg, 1),
            (&genesis_agg, 2),
        ] {
            qa_expect_invalid_record(agg, |record| {
                record.generation = below_floor;
                let last = record.last_operation.as_mut().unwrap();
                last.fingerprint.base_generation = below_floor - 1;
                last.fingerprint.resulting_generation = below_floor;
            });
        }
        // Terminal dọn nguồn mà con trỏ quay về nguồn nhất quán
        // fingerprint: route không đạt được.
        qa_expect_invalid_record(&terminal_source, |record| {
            record.destination = pair(&source);
            record
                .last_operation
                .as_mut()
                .unwrap()
                .fingerprint
                .resulting_destination = pair(&source);
        });
        // Idle còn trường lần chuyển tổ hợp với thao tác cuối
        // cleanup hợp lệ.
        qa_expect_invalid_record(&terminal_partial, |record| {
            record.migration_id = Some(mig(1));
            record.from = Some(pair(&source));
            record.to = Some(pair(&dest));
        });
        // SourceCleanupPending mà thao tác cuối cleanup
        // AuthorizationLost loại bản đích dở: loại/pha lệch.
        qa_expect_invalid_record(&committed_agg, |record| {
            let last = record.last_operation.as_mut().unwrap();
            last.fingerprint.kind = SpaceCloudMigrationFingerprintKind::ConfirmCleanup {
                migration_id: mig(1),
                owner: owner(),
                from: pair(&source),
                to: pair(&dest),
                epoch: epoch(),
                policy_version: pv(),
                cleanup_destination: pair(&dest),
                cleanup_kind: MigrationCleanupKind::PartialDestinationCopy,
                conclusion: MigrationCleanupConclusion::AuthorizationLost,
            };
        });
    }

    #[test]
    fn qa_authority_account_restriction_lifecycle_matrices() {
        use SpaceCloudMigrationError as E;
        // Đường Continue (progress): Active/Inactive × None/chờ đổi
        // email chạy; Unknown hai trục fail-closed.
        for (account, restriction, expected) in [
            (AccountState::Active, AccountRestriction::None, None),
            (
                AccountState::Inactive,
                AccountRestriction::PendingEmailChangeWithoutOldEmail {
                    initiator: RestrictionInitiator::Unknown,
                },
                None,
            ),
            (
                AccountState::Unknown,
                AccountRestriction::None,
                Some(E::AccountStateUnknown),
            ),
            (
                AccountState::Active,
                AccountRestriction::Unknown,
                Some(E::RestrictionUnknown),
            ),
            (
                AccountState::Unknown,
                AccountRestriction::Unknown,
                Some(E::AccountStateUnknown),
            ),
        ] {
            let (mut agg, _s, _d) = copying();
            let snapshot = snap(SnapAxes {
                account,
                restriction,
                ..system_axes()
            });
            let assertion = progress_assertion(op(2), &agg, 1, 100, 1020);
            let result = agg.report_progress(op(2), &snapshot, assertion, policy(), at(1020));
            match expected {
                None => assert!(result.is_ok()),
                Some(error) => assert_eq!(result.unwrap_err(), error),
            }
        }
        // Commit/transfer: Inactive/chờ đổi email/Unknown đều chặn.
        for (account, restriction, expected) in [
            (
                AccountState::Inactive,
                AccountRestriction::None,
                E::AccountNotActive,
            ),
            (
                AccountState::Active,
                AccountRestriction::PendingEmailChangeWithoutOldEmail {
                    initiator: RestrictionInitiator::Unknown,
                },
                E::AccountRestricted,
            ),
            (
                AccountState::Unknown,
                AccountRestriction::None,
                E::AccountStateUnknown,
            ),
            (
                AccountState::Active,
                AccountRestriction::Unknown,
                E::RestrictionUnknown,
            ),
        ] {
            let (mut agg, _s, dest) = verified();
            let snapshot = snap(SnapAxes {
                account,
                restriction,
                ..system_axes()
            });
            assert_eq!(
                agg.commit(op(9), mig(1), &snapshot, &dest, policy(), at(1040))
                    .unwrap_err(),
                expected
            );
            assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Verified);
            let (mut agg, _s, _d) = genesis();
            let new_dest = conn(new_owner(), 80, 81, CloudProvider::OneDrive, 82, 900);
            let snapshot = snap(SnapAxes {
                owner: new_owner(),
                account,
                restriction,
                ..system_axes()
            });
            assert_eq!(
                agg.observe_ownership_transfer_commit(
                    op(9),
                    &snapshot,
                    qa_transfer_assertion(op(9), owner(), new_owner(), &new_dest, 1010),
                    &new_dest,
                    policy(),
                    at(1010),
                )
                .unwrap_err(),
                expected
            );
            assert_eq!(agg.owner(), owner());
        }
        // Vòng đời commit/transfer: chỉ Open + Active/Locked(Cloud),
        // không vượt hạn mức/hết hạn chờ gia hạn.
        let lifecycle_cases: Vec<(SnapAxes, bool)> = vec![
            (system_axes(), true),
            (
                SnapAxes {
                    status: Some(SpaceStatus::Locked(LockReason::CloudQuotaOrPolicy)),
                    ..system_axes()
                },
                true,
            ),
            (
                SnapAxes {
                    status: Some(SpaceStatus::Locked(LockReason::SecurityEvent)),
                    ..system_axes()
                },
                false,
            ),
            (
                SnapAxes {
                    status: Some(SpaceStatus::DraftOrInvited),
                    ..system_axes()
                },
                false,
            ),
            (
                SnapAxes {
                    status: None,
                    ..system_axes()
                },
                false,
            ),
            (
                SnapAxes {
                    over_limit: true,
                    ..system_axes()
                },
                false,
            ),
            (
                SnapAxes {
                    expired: true,
                    ..system_axes()
                },
                false,
            ),
            (
                SnapAxes {
                    phase: SpaceCloudMigrationLifecyclePhase::RecoveryHold,
                    ..system_axes()
                },
                false,
            ),
            (
                SnapAxes {
                    phase: SpaceCloudMigrationLifecyclePhase::TransferCopying,
                    ..system_axes()
                },
                false,
            ),
            (
                SnapAxes {
                    phase: SpaceCloudMigrationLifecyclePhase::Unknown,
                    ..system_axes()
                },
                false,
            ),
            (
                SnapAxes {
                    phase: SpaceCloudMigrationLifecyclePhase::Deleted,
                    ..system_axes()
                },
                false,
            ),
        ];
        for (axes, eligible) in lifecycle_cases {
            let (mut agg, _s, dest) = verified();
            let result = agg.commit(op(9), mig(1), &snap(axes), &dest, policy(), at(1040));
            assert_eq!(result.is_ok(), eligible);
            if !eligible {
                assert_eq!(result.unwrap_err(), E::LifecycleNotEligible);
                assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Verified);
            }
        }
        // Actor commit: hệ thống/chủ máy chính được; các trục còn
        // lại lỗi exact.
        let actor_cases: Vec<(SnapAxes, Option<E>)> = vec![
            (system_axes(), None),
            (manual_axes(), None),
            (
                SnapAxes {
                    actor: Some(member()),
                    ..manual_axes()
                },
                Some(E::ActorNotOwner),
            ),
            (
                SnapAxes {
                    device: Some(secondary()),
                    trust: DeviceTrustState::TrustedSecondary,
                    ..manual_axes()
                },
                Some(E::DeviceNotPrimary),
            ),
            (
                SnapAxes {
                    trust: DeviceTrustState::Untrusted,
                    ..manual_axes()
                },
                Some(E::DeviceNotTrusted),
            ),
            (
                SnapAxes {
                    trust: DeviceTrustState::Revoked,
                    ..manual_axes()
                },
                Some(E::DeviceUnavailable),
            ),
            (
                SnapAxes {
                    trust: DeviceTrustState::Unknown,
                    ..manual_axes()
                },
                Some(E::DeviceUnknown),
            ),
            (
                SnapAxes {
                    session: SessionAuthentication::OtpOnly,
                    ..manual_axes()
                },
                Some(E::SessionNotTrusted),
            ),
            (
                SnapAxes {
                    session: SessionAuthentication::PasskeyOnly,
                    ..manual_axes()
                },
                Some(E::SessionNotTrusted),
            ),
            (
                SnapAxes {
                    device: None,
                    ..manual_axes()
                },
                Some(E::SnapshotMismatch),
            ),
        ];
        for (axes, expected) in actor_cases {
            let (mut agg, _s, dest) = verified();
            let result = agg.commit(op(9), mig(1), &snap(axes), &dest, policy(), at(1040));
            match expected {
                None => assert!(result.is_ok()),
                Some(error) => {
                    assert_eq!(result.unwrap_err(), error);
                    assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Verified);
                }
            }
        }
        // Ảnh chụp lệch space/chủ ở mọi đường tiếp tục/commit.
        let (mut agg, _s, dest) = verified();
        let mut wrong_space = system_snap();
        wrong_space.space_id = id(21, SpaceId::from_uuid);
        assert_eq!(
            agg.commit(op(9), mig(1), &wrong_space, &dest, policy(), at(1040))
                .unwrap_err(),
            E::SnapshotMismatch
        );
        let wrong_owner = snap(SnapAxes {
            owner: member(),
            ..system_axes()
        });
        assert_eq!(
            agg.commit(op(9), mig(1), &wrong_owner, &dest, policy(), at(1040))
                .unwrap_err(),
            E::SnapshotMismatch
        );
    }

    #[test]
    fn qa_transplant_cleanup_commit_observe_begin_pair_axes() {
        use SpaceCloudMigrationError as E;
        // Cleanup transplant từng trục gắn kết.
        let cleanup_transplants: Vec<Mutator<VerifiedMigrationCleanupAssertion>> = vec![
            Box::new(|a| a.migration_id = mig(99)),
            Box::new(|a| a.space_id = id(21, SpaceId::from_uuid)),
            Box::new(|a| a.owner = member()),
            Box::new(|a| a.from = a.to),
            Box::new(|a| a.to = a.from),
            Box::new(|a| a.epoch = Epoch::from_raw(2).unwrap()),
            Box::new(|a| a.policy_version = PolicyVersion::new(2)),
            Box::new(|a| a.operation_id = op(99)),
        ];
        for transplant in cleanup_transplants {
            let (mut agg, _s, _d) = qa_agg_for_phase(3);
            let before = qa_state(&agg);
            let mut assertion =
                cleanup_assertion(op(9), &agg, MigrationCleanupConclusion::Confirmed, 1100);
            transplant(&mut assertion);
            assert_eq!(
                agg.confirm_cleanup(op(9), &system_snap(), assertion, policy(), at(1100))
                    .unwrap_err(),
                E::AssertionMismatch
            );
            assert_eq!(qa_state(&agg), before);
        }
        // Cleanup đúng loại sai kết nối một định danh, đúng kết nối
        // sai loại: nghĩa vụ giữ nguyên.
        let (mut agg, source, dest) = qa_agg_for_phase(3);
        let half_pair = SpaceCloudDestination::from_ids(
            pair(&dest).cloud_connection_id(),
            pair(&source).storage_connection_id(),
        );
        let assertion = qa_manual_cleanup(
            op(9),
            &source,
            &dest,
            MigrationCleanupKind::PartialDestinationCopy,
            half_pair,
            MigrationCleanupConclusion::Confirmed,
            1100,
        );
        assert_eq!(
            agg.confirm_cleanup(op(9), &system_snap(), assertion, policy(), at(1100))
                .unwrap_err(),
            E::CleanupMismatch
        );
        assert!(agg.cleanup_obligation().is_some());

        // Commit đích mạo danh từng trục.
        let commit_impostors: Vec<(AccountCloudConnection, E)> = vec![
            (
                conn(member(), 40, 41, CloudProvider::OneDrive, 42, 900),
                E::DestinationMismatch,
            ),
            (degraded(dest_conn()), E::DestinationNotUsable),
            (auth_lost(dest_conn()), E::DestinationNotUsable),
            (
                conn(owner(), 40, 99, CloudProvider::OneDrive, 42, 900),
                E::AssertionMismatch,
            ),
            (
                conn(owner(), 99, 41, CloudProvider::OneDrive, 42, 900),
                E::AssertionMismatch,
            ),
        ];
        for (impostor, expected) in commit_impostors {
            let (mut agg, source, _d) = verified();
            assert_eq!(
                agg.commit(op(9), mig(1), &system_snap(), &impostor, policy(), at(1040))
                    .unwrap_err(),
                expected
            );
            assert_eq!(agg.destination(), pair(&source));
            assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Verified);
        }

        // Observe mất ủy quyền: hoán đổi cặp nguồn/đích, chủ mạo
        // danh cùng cặp, định danh chuyển sai.
        let (mut agg, source, dest) = copying();
        let locked_source = auth_lost(source_conn());
        let locked_dest = auth_lost(dest_conn());
        assert_eq!(
            agg.observe_authorization_lost(
                op(9),
                mig(1),
                &system_snap(),
                &locked_dest,
                &locked_source,
                policy(),
                at(1020),
            )
            .unwrap_err(),
            E::ObservationMismatch
        );
        let member_source = auth_lost(conn(member(), 30, 31, CloudProvider::GoogleDrive, 32, 900));
        assert_eq!(
            agg.observe_authorization_lost(
                op(9),
                mig(1),
                &system_snap(),
                &member_source,
                &dest,
                policy(),
                at(1020),
            )
            .unwrap_err(),
            E::ObservationMismatch
        );
        assert_eq!(
            agg.observe_authorization_lost(
                op(9),
                mig(99),
                &system_snap(),
                &locked_source,
                &dest,
                policy(),
                at(1020),
            )
            .unwrap_err(),
            E::ObservationMismatch
        );
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Copying);
        let _ = source;

        // Begin đích dùng chung đúng một định danh với nguồn.
        for impostor_dest in [
            conn(owner(), 30, 41, CloudProvider::OneDrive, 42, 900),
            conn(owner(), 40, 31, CloudProvider::OneDrive, 42, 900),
        ] {
            let (mut agg, source, _d) = genesis();
            let parts = begin_parts(op(1), &source, &impostor_dest, 1010);
            assert_eq!(
                begin_with_parts(
                    &mut agg,
                    op(1),
                    mig(1),
                    &manual_snap(),
                    parts,
                    &source,
                    &impostor_dest,
                    1010,
                )
                .unwrap_err(),
                E::DestinationMismatch
            );
        }
        // Begin provider: cùng provider khác tài khoản được, khác
        // provider cùng mã tham chiếu được, Unknown hai phía chặn.
        let (mut agg, source, _d) = genesis();
        let same_provider = conn(owner(), 40, 41, CloudProvider::GoogleDrive, 43, 900);
        let parts = begin_parts(op(1), &source, &same_provider, 1010);
        begin_with_parts(
            &mut agg,
            op(1),
            mig(1),
            &manual_snap(),
            parts,
            &source,
            &same_provider,
            1010,
        )
        .unwrap();
        let (mut agg, source, _d) = genesis();
        let diff_provider_same_ref = conn(owner(), 40, 41, CloudProvider::OneDrive, 32, 900);
        let parts = begin_parts(op(1), &source, &diff_provider_same_ref, 1010);
        begin_with_parts(
            &mut agg,
            op(1),
            mig(1),
            &manual_snap(),
            parts,
            &source,
            &diff_provider_same_ref,
            1010,
        )
        .unwrap();
        // Provider Unknown không dựng được qua
        // AccountCloudConnection::create (aggregate kết nối chặn từ
        // genesis), nên nhánh UnsupportedProvider ở đây chỉ là
        // phòng thủ cho bản ghi dựng lại; không có đường trình kết
        // nối Unknown thật qua API công khai của aggregate kết nối.
        // Đồng ý dự phòng chế độ Manual bị từ chối.
        let (mut agg, _s, dest) = genesis();
        let degraded_source = degraded(source_conn());
        let mut consent_assertion = consent(op(1), pair(&degraded_source), pair(&dest), 1010);
        consent_assertion.mode = SpaceCloudMigrationMode::Manual;
        assert_eq!(
            agg.begin(
                op(1),
                mig(1),
                &system_snap(),
                SpaceCloudMigrationBeginAuthority::Automatic(consent_assertion),
                inventory(op(1), pair(&degraded_source), 4, 1000, 1010),
                free_assertion(
                    op(1),
                    pair(&dest),
                    DestinationFreeSpace::Known { free_bytes: 1000 },
                    1010,
                ),
                &quota(pair(&dest), 0, 0, 1000),
                &degraded_source,
                &dest,
                policy(),
                at(1010),
            )
            .unwrap_err(),
            E::AssertionMismatch
        );
    }

    #[test]
    fn qa_effects_exact_remaining_paths() {
        // Begin tự động.
        let (mut agg, _s, dest) = genesis();
        let degraded_source = degraded(source_conn());
        let outcome = agg
            .begin(
                op(1),
                mig(1),
                &system_snap(),
                SpaceCloudMigrationBeginAuthority::Automatic(consent(
                    op(1),
                    pair(&degraded_source),
                    pair(&dest),
                    1010,
                )),
                inventory(op(1), pair(&degraded_source), 4, 1000, 1010),
                free_assertion(
                    op(1),
                    pair(&dest),
                    DestinationFreeSpace::Known { free_bytes: 1000 },
                    1010,
                ),
                &quota(pair(&dest), 0, 0, 1000),
                &degraded_source,
                &dest,
                policy(),
                at(1010),
            )
            .unwrap();
        assert_eq!(
            outcome,
            SpaceCloudMigrationOutcome::Applied {
                effects: vec![
                    audit(SpaceCloudMigrationAuditKind::Begun {
                        mode: SpaceCloudMigrationMode::Automatic,
                    }),
                    SpaceCloudMigrationEffect::FreezeSpaceWrites { space_id: space() },
                    SpaceCloudMigrationEffect::StartCopy {
                        migration_id: mig(1),
                        from: pair(&degraded_source),
                        to: pair(&dest),
                    },
                    SpaceCloudMigrationEffect::NotifySpaceMembers {
                        kind: SpaceCloudMigrationNotificationKind::Begun,
                    },
                ]
            }
        );
        // Verify Missing/Mismatch hiệu ứng exact từng nguyên nhân.
        for (conclusion, cause) in [
            (
                MigrationVerificationConclusion::Missing,
                MigrationFailureCause::VerificationMissing,
            ),
            (
                MigrationVerificationConclusion::Mismatch,
                MigrationFailureCause::VerificationMismatch,
            ),
        ] {
            let (mut agg, _s, dest) = copying();
            let assertion = verify_assertion(op(2), &agg, conclusion, 1020);
            assert_eq!(
                agg.verify(op(2), &system_snap(), assertion, policy(), at(1020))
                    .unwrap(),
                SpaceCloudMigrationOutcome::Applied {
                    effects: vec![
                        audit(SpaceCloudMigrationAuditKind::Failed { cause }),
                        SpaceCloudMigrationEffect::CleanupDestinationCopy {
                            migration_id: mig(1),
                            destination: pair(&dest),
                        },
                        SpaceCloudMigrationEffect::NotifySpaceMembers {
                            kind: SpaceCloudMigrationNotificationKind::Failed { cause },
                        },
                    ]
                }
            );
        }
        // Observe mất ủy quyền phía đích/cả hai.
        for (src, dst, side) in [
            (
                source_conn(),
                auth_lost(dest_conn()),
                MigrationAuthorizationLostSide::Destination,
            ),
            (
                auth_lost(source_conn()),
                auth_lost(dest_conn()),
                MigrationAuthorizationLostSide::Both,
            ),
        ] {
            let (mut agg, _s, dest) = copying();
            let cause = MigrationFailureCause::AuthorizationLost { side };
            assert_eq!(
                agg.observe_authorization_lost(
                    op(2),
                    mig(1),
                    &system_snap(),
                    &src,
                    &dst,
                    policy(),
                    at(1020),
                )
                .unwrap(),
                SpaceCloudMigrationOutcome::Applied {
                    effects: vec![
                        audit(SpaceCloudMigrationAuditKind::Failed { cause }),
                        SpaceCloudMigrationEffect::CleanupDestinationCopy {
                            migration_id: mig(1),
                            destination: pair(&dest),
                        },
                        SpaceCloudMigrationEffect::NotifySpaceMembers {
                            kind: SpaceCloudMigrationNotificationKind::Failed { cause },
                        },
                    ]
                }
            );
        }
        // Abort bởi chủ audit đúng chủ thể; cleanup AuthorizationLost
        // hai loại chỉ audit, không mở băng/thông báo.
        let (mut agg, _s, dest) = copying();
        assert_eq!(
            agg.abort(
                op(2),
                mig(1),
                &manual_snap(),
                MigrationAborter::Owner,
                policy(),
                at(1020),
            )
            .unwrap(),
            SpaceCloudMigrationOutcome::Applied {
                effects: vec![
                    audit(SpaceCloudMigrationAuditKind::Aborted {
                        by: MigrationAborter::Owner,
                    }),
                    SpaceCloudMigrationEffect::CleanupDestinationCopy {
                        migration_id: mig(1),
                        destination: pair(&dest),
                    },
                    SpaceCloudMigrationEffect::NotifySpaceMembers {
                        kind: SpaceCloudMigrationNotificationKind::Aborted,
                    },
                ]
            }
        );
        let assertion = cleanup_assertion(
            op(3),
            &agg,
            MigrationCleanupConclusion::AuthorizationLost,
            1030,
        );
        assert_eq!(
            agg.confirm_cleanup(op(3), &system_snap(), assertion, policy(), at(1030))
                .unwrap(),
            SpaceCloudMigrationOutcome::Applied {
                effects: vec![audit(
                    SpaceCloudMigrationAuditKind::CleanupAuthorizationLost {
                        kind: MigrationCleanupKind::PartialDestinationCopy,
                    },
                )]
            }
        );
        assert!(agg.write_freeze());
        let (mut agg, _s, _d) = committed();
        let assertion = cleanup_assertion(
            op(5),
            &agg,
            MigrationCleanupConclusion::AuthorizationLost,
            1050,
        );
        assert_eq!(
            agg.confirm_cleanup(op(5), &system_snap(), assertion, policy(), at(1050))
                .unwrap(),
            SpaceCloudMigrationOutcome::Applied {
                effects: vec![audit(
                    SpaceCloudMigrationAuditKind::CleanupAuthorizationLost {
                        kind: MigrationCleanupKind::SourceCopy,
                    },
                )]
            }
        );
        assert!(agg.write_freeze());
    }

    #[test]
    fn qa_long_history_alternating_cycles_and_many_progress_steps() {
        // Chuỗi dài: 8 vòng chuyển (hoàn tất/hủy xen kẽ), đích tươi
        // mỗi vòng, bất biến + generation exact + round-trip mỗi
        // terminal và giữa vòng.
        let (mut agg, mut current, _d) = genesis();
        let mut expected_generation = 1u64;
        let mut now = 1010i64;
        for cycle in 0..8u128 {
            let next = conn(
                owner(),
                100 + cycle * 10,
                101 + cycle * 10,
                if cycle % 2 == 0 {
                    CloudProvider::OneDrive
                } else {
                    CloudProvider::GoogleDrive
                },
                102 + cycle * 10,
                900,
            );
            let migration = mig(100 + cycle);
            let begin_op = op(100 + cycle * 10);
            let parts = BeginParts {
                reauth: reauth(begin_op, pair(&current), pair(&next), now),
                inventory: inventory(begin_op, pair(&current), 10, 5000, now),
                free: free_assertion(
                    begin_op,
                    pair(&next),
                    DestinationFreeSpace::Known { free_bytes: 5000 },
                    now,
                ),
                quota: quota(pair(&next), 0, 0, 5000),
            };
            begin_with_parts(
                &mut agg,
                begin_op,
                migration,
                &manual_snap(),
                parts,
                &current,
                &next,
                now,
            )
            .unwrap();
            expected_generation += 1;
            now += 10;
            assert!(agg.write_freeze());
            assert_eq!(
                agg.referenced_connections(),
                vec![pair(&current), pair(&next)]
            );
            assert_eq!(agg.destination(), pair(&current));
            rehydrate_round_trip(&agg);
            // Tiến trình nhiều bước đơn điệu một trục rồi trục kia.
            for step in 1..=5u64 {
                let assertion = VerifiedMigrationProgressAssertion::from_server_verification(
                    migration,
                    space(),
                    owner(),
                    pair(&current),
                    pair(&next),
                    epoch(),
                    pv(),
                    op(100 + cycle * 10 + u128::from(step)),
                    step * 2,
                    step * 1000,
                    at(now),
                    at(now + 100),
                );
                agg.report_progress(
                    op(100 + cycle * 10 + u128::from(step)),
                    &system_snap(),
                    assertion,
                    policy(),
                    at(now),
                )
                .unwrap();
                expected_generation += 1;
                now += 10;
                assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Copying);
                assert_eq!(agg.destination(), pair(&current));
            }
            assert_eq!(agg.migration_copied(), Some((10, 5000)));
            if cycle % 2 == 0 {
                let assertion = VerifiedMigrationVerificationAssertion::from_server_verification(
                    migration,
                    space(),
                    owner(),
                    pair(&current),
                    pair(&next),
                    epoch(),
                    pv(),
                    op(106 + cycle * 10),
                    MigrationVerificationConclusion::Verified,
                    at(now),
                    at(now + 100),
                );
                agg.verify(
                    op(106 + cycle * 10),
                    &system_snap(),
                    assertion,
                    policy(),
                    at(now),
                )
                .unwrap();
                expected_generation += 1;
                now += 10;
                agg.commit(
                    op(107 + cycle * 10),
                    migration,
                    &system_snap(),
                    &next,
                    policy(),
                    at(now),
                )
                .unwrap();
                expected_generation += 1;
                now += 10;
                assert_eq!(agg.destination(), pair(&next));
                assert_eq!(
                    agg.cleanup_obligation(),
                    Some(obligation(
                        migration,
                        MigrationCleanupKind::SourceCopy,
                        pair(&current)
                    ))
                );
                confirm_cleanup_ok(&mut agg, 108 + cycle * 10, now);
                expected_generation += 1;
                now += 10;
                current = next;
            } else {
                agg.abort(
                    op(106 + cycle * 10),
                    migration,
                    &system_snap(),
                    MigrationAborter::System,
                    policy(),
                    at(now),
                )
                .unwrap();
                expected_generation += 1;
                now += 10;
                assert_eq!(agg.destination(), pair(&current));
                assert_eq!(
                    agg.cleanup_obligation(),
                    Some(obligation(
                        migration,
                        MigrationCleanupKind::PartialDestinationCopy,
                        pair(&next)
                    ))
                );
                confirm_cleanup_ok(&mut agg, 107 + cycle * 10, now);
                expected_generation += 1;
                now += 10;
            }
            assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Idle);
            assert!(!agg.write_freeze());
            assert_eq!(agg.destination(), pair(&current));
            assert_eq!(agg.referenced_connections(), vec![pair(&current)]);
            assert_eq!(agg.generation(), expected_generation);
            assert_eq!(agg.last_migration_id(), Some(migration));
            rehydrate_round_trip(&agg);
        }
        // Định danh chuyển vòng đầu không tái dùng được ở cuối chuỗi
        // (chỉ định danh cuối bị domain chặn trực tiếp; định danh cũ
        // hơn thuộc sổ khử trùng lặp tầng gọi — ở đây kiểm định danh
        // cuối và định danh thao tác genesis).
        let next = conn(owner(), 300, 301, CloudProvider::OneDrive, 302, 900);
        let parts = BeginParts {
            reauth: reauth(op(500), pair(&current), pair(&next), now),
            inventory: inventory(op(500), pair(&current), 0, 0, now),
            free: free_assertion(
                op(500),
                pair(&next),
                DestinationFreeSpace::Known { free_bytes: 0 },
                now,
            ),
            quota: quota(pair(&next), 0, 0, 0),
        };
        assert_eq!(
            begin_with_parts(
                &mut agg,
                op(500),
                mig(107),
                &manual_snap(),
                parts,
                &current,
                &next,
                now,
            )
            .unwrap_err(),
            SpaceCloudMigrationError::MigrationIdReused
        );
        // Định danh thao tác cuối trình lại cho begin khác trục:
        // xung đột (định danh cũ hơn thuộc sổ khử trùng lặp tầng gọi).
        let parts = BeginParts {
            reauth: reauth(op(177), pair(&current), pair(&next), now),
            inventory: inventory(op(177), pair(&current), 0, 0, now),
            free: free_assertion(
                op(177),
                pair(&next),
                DestinationFreeSpace::Known { free_bytes: 0 },
                now,
            ),
            quota: quota(pair(&next), 0, 0, 0),
        };
        assert_eq!(
            begin_with_parts(
                &mut agg,
                op(177),
                mig(500),
                &manual_snap(),
                parts,
                &current,
                &next,
                now,
            )
            .unwrap_err(),
            SpaceCloudMigrationError::OperationConflict
        );
    }

    #[test]
    fn qa_integration_transfer_then_new_owner_migrates_automatic_chain() {
        // Quan sát chuyển chủ xong chủ mới tự chuyển tiếp từ đích
        // của mình; đích upload cuối là storage của đích chủ mới.
        let (mut agg, _s, _d) = genesis();
        let new_dest = conn(new_owner(), 80, 81, CloudProvider::OneDrive, 82, 900);
        agg.observe_ownership_transfer_commit(
            op(1),
            &qa_transfer_snap(new_owner()),
            qa_transfer_assertion(op(1), owner(), new_owner(), &new_dest, 1010),
            &new_dest,
            policy(),
            at(1010),
        )
        .unwrap();
        let newer_dest = conn(new_owner(), 90, 91, CloudProvider::GoogleDrive, 92, 900);
        let new_owner_snap = snap(SnapAxes {
            owner: new_owner(),
            actor: Some(new_owner()),
            ..manual_axes()
        });
        let reauth_new =
            VerifiedMigrationReauthenticationAssertion::from_server_verification_with_session(
                new_owner(),
                primary(),
                space(),
                pair(&new_dest),
                pair(&newer_dest),
                epoch(),
                pv(),
                op(2),
                ReauthenticationMethod::BiometricCurrentSet,
                at(1020),
                at(1120),
                presenter_session_binding(),
            );
        let inventory_new = VerifiedSourceInventoryAssertion::from_server_verification(
            space(),
            new_owner(),
            pair(&new_dest),
            epoch(),
            pv(),
            op(2),
            2,
            200,
            at(1020),
            at(1120),
        );
        let free_new = VerifiedDestinationFreeSpaceAssertion::from_server_verification(
            space(),
            new_owner(),
            pair(&newer_dest),
            epoch(),
            pv(),
            op(2),
            DestinationFreeSpace::Known { free_bytes: 200 },
            at(1020),
            at(1120),
        );
        let quota_new =
            MigrationQuotaSnapshot::new(new_owner(), space(), pair(&newer_dest), 0, 0, 200);
        agg.begin(
            op(2),
            mig(1),
            &new_owner_snap,
            manual_authority(reauth_new),
            inventory_new,
            free_new,
            &quota_new,
            &new_dest,
            &newer_dest,
            policy(),
            at(1020),
        )
        .unwrap();
        // Tiến trình/kiểm chứng/dọn dùng khẳng định chủ mới (helper
        // mặc định chủ cũ nên dựng tay).
        let progress_new = VerifiedMigrationProgressAssertion::from_server_verification(
            mig(1),
            space(),
            new_owner(),
            pair(&new_dest),
            pair(&newer_dest),
            epoch(),
            pv(),
            op(3),
            2,
            200,
            at(1030),
            at(1130),
        );
        let system_new = snap(SnapAxes {
            owner: new_owner(),
            ..system_axes()
        });
        agg.report_progress(op(3), &system_new, progress_new, policy(), at(1030))
            .unwrap();
        let verify_new = VerifiedMigrationVerificationAssertion::from_server_verification(
            mig(1),
            space(),
            new_owner(),
            pair(&new_dest),
            pair(&newer_dest),
            epoch(),
            pv(),
            op(4),
            MigrationVerificationConclusion::Verified,
            at(1040),
            at(1140),
        );
        agg.verify(op(4), &system_new, verify_new, policy(), at(1040))
            .unwrap();
        agg.commit(op(5), mig(1), &system_new, &newer_dest, policy(), at(1050))
            .unwrap();
        assert_eq!(
            agg.destination().storage_connection_id(),
            newer_dest.storage_connection_id()
        );
        let cleanup_new = VerifiedMigrationCleanupAssertion::from_server_verification(
            mig(1),
            space(),
            new_owner(),
            pair(&new_dest),
            pair(&newer_dest),
            epoch(),
            pv(),
            op(6),
            pair(&new_dest),
            MigrationCleanupKind::SourceCopy,
            MigrationCleanupConclusion::Confirmed,
            at(1060),
            at(1160),
        );
        agg.confirm_cleanup(op(6), &system_new, cleanup_new, policy(), at(1060))
            .unwrap();
        assert_eq!(agg.owner(), new_owner());
        assert_eq!(agg.destination(), pair(&newer_dest));
        rehydrate_round_trip(&agg);

        // Chuỗi tự động đầy đủ: nguồn suy giảm -> chép -> kiểm chứng
        // -> commit -> dọn nguồn -> Idle ở đích.
        let (mut agg, _s, dest) = genesis();
        let degraded_source = degraded(source_conn());
        agg.begin(
            op(1),
            mig(1),
            &system_snap(),
            SpaceCloudMigrationBeginAuthority::Automatic(consent(
                op(1),
                pair(&degraded_source),
                pair(&dest),
                1010,
            )),
            inventory(op(1), pair(&degraded_source), 4, 1000, 1010),
            free_assertion(
                op(1),
                pair(&dest),
                DestinationFreeSpace::Known { free_bytes: 1000 },
                1010,
            ),
            &quota(pair(&dest), 0, 0, 1000),
            &degraded_source,
            &dest,
            policy(),
            at(1010),
        )
        .unwrap();
        progress_ok(&mut agg, 2, 4, 1000, 1020);
        let assertion =
            verify_assertion(op(3), &agg, MigrationVerificationConclusion::Verified, 1030);
        agg.verify(op(3), &system_snap(), assertion, policy(), at(1030))
            .unwrap();
        agg.commit(op(4), mig(1), &system_snap(), &dest, policy(), at(1040))
            .unwrap();
        confirm_cleanup_ok(&mut agg, 5, 1050);
        assert_eq!(agg.destination(), pair(&dest));
        assert!(!agg.write_freeze());
    }

    #[test]
    fn qa_rehydrate_generation_floor_conditioned_on_copied_and_history() {
        // Đã chép khác 0 đòi một ghi tiến trình: hạ generation
        // xuống sàn cũ (không tính tiến trình) là bản ghi bất khả
        // thi dù mọi trục khác nhất quán.
        let lower = |agg: &SpaceCloudStorage, generation: u64| {
            qa_expect_invalid_record(agg, |record| {
                record.generation = generation;
                let last = record.last_operation.as_mut().unwrap();
                last.fingerprint.base_generation = generation - 1;
                last.fingerprint.resulting_generation = generation;
            });
        };
        // Verified chép đủ tổng khác 0: sàn 4, không phải 3.
        let (agg, _s, _d) = verified();
        assert_eq!(agg.generation(), 4);
        rehydrate_round_trip(&agg);
        lower(&agg, 3);
        // Verify Missing sau tiến trình: sàn 4.
        let (mut agg, _s, _d) = copying();
        progress_ok(&mut agg, 2, 4, 1000, 1020);
        let assertion =
            verify_assertion(op(3), &agg, MigrationVerificationConclusion::Missing, 1030);
        agg.verify(op(3), &system_snap(), assertion, policy(), at(1030))
            .unwrap();
        lower(&agg, 3);
        // Abort sau tiến trình: sàn 4.
        let (mut agg, _s, _d) = copying();
        progress_ok(&mut agg, 2, 1, 100, 1020);
        agg.abort(
            op(3),
            mig(1),
            &system_snap(),
            MigrationAborter::System,
            policy(),
            at(1030),
        )
        .unwrap();
        lower(&agg, 3);
        // Observe mất ủy quyền sau tiến trình: sàn 4.
        let (mut agg, _s, dest) = copying();
        progress_ok(&mut agg, 2, 1, 100, 1020);
        let locked_source = auth_lost(source_conn());
        agg.observe_authorization_lost(
            op(3),
            mig(1),
            &system_snap(),
            &locked_source,
            &dest,
            policy(),
            at(1030),
        )
        .unwrap();
        lower(&agg, 3);
        // Commit tổng khác 0: sàn 5, không phải 4.
        let (agg, _s, _d) = committed();
        assert_eq!(agg.generation(), 5);
        lower(&agg, 4);
        // Cleanup AuthorizationLost bản đích dở sau tiến trình:
        // sàn 5; loại nguồn tổng khác 0: sàn 6.
        let (mut agg, _s, _d) = copying();
        progress_ok(&mut agg, 2, 1, 100, 1020);
        agg.abort(
            op(3),
            mig(1),
            &system_snap(),
            MigrationAborter::System,
            policy(),
            at(1030),
        )
        .unwrap();
        let assertion = cleanup_assertion(
            op(4),
            &agg,
            MigrationCleanupConclusion::AuthorizationLost,
            1040,
        );
        agg.confirm_cleanup(op(4), &system_snap(), assertion, policy(), at(1040))
            .unwrap();
        lower(&agg, 4);
        let (mut agg, _s, _d) = committed();
        let assertion = cleanup_assertion(
            op(5),
            &agg,
            MigrationCleanupConclusion::AuthorizationLost,
            1050,
        );
        agg.confirm_cleanup(op(5), &system_snap(), assertion, policy(), at(1050))
            .unwrap();
        lower(&agg, 5);

        // Đối chứng tổng 0/0: sàn cũ vẫn hợp lệ (không ghi tiến
        // trình nào cần thiết).
        let (mut agg, _s, dest) = qa_begin_totals(0, 0, 0, 0, 0, 0).unwrap();
        let assertion =
            verify_assertion(op(2), &agg, MigrationVerificationConclusion::Verified, 1020);
        agg.verify(op(2), &system_snap(), assertion, policy(), at(1020))
            .unwrap();
        assert_eq!(agg.generation(), 3);
        rehydrate_round_trip(&agg);
        agg.commit(op(3), mig(1), &system_snap(), &dest, policy(), at(1030))
            .unwrap();
        assert_eq!(agg.generation(), 4);
        rehydrate_round_trip(&agg);

        // Quan sát chuyển chủ còn dấu lần chuyển trước ở
        // generation 2 là bất khả thi; sau hủy + dọn + chuyển chủ
        // thật ở generation 5 thì hợp lệ.
        let (mut agg, _s, _d) = genesis();
        let new_dest = conn(new_owner(), 80, 81, CloudProvider::OneDrive, 82, 900);
        agg.observe_ownership_transfer_commit(
            op(1),
            &qa_transfer_snap(new_owner()),
            qa_transfer_assertion(op(1), owner(), new_owner(), &new_dest, 1010),
            &new_dest,
            policy(),
            at(1010),
        )
        .unwrap();
        assert_eq!(agg.generation(), 2);
        qa_expect_invalid_record(&agg, |record| {
            record.last_migration_id = Some(mig(9));
        });
        let (mut agg, _s, _d) = qa_agg_for_phase(4);
        confirm_cleanup_ok(&mut agg, 9, 1100);
        agg.observe_ownership_transfer_commit(
            op(10),
            &qa_transfer_snap(new_owner()),
            qa_transfer_assertion(op(10), owner(), new_owner(), &new_dest, 1110),
            &new_dest,
            policy(),
            at(1110),
        )
        .unwrap();
        assert_eq!(agg.generation(), 5);
        assert_eq!(agg.last_migration_id(), Some(mig(1)));
        rehydrate_round_trip(&agg);
    }

    #[test]
    fn qa_retry_authority_gates_and_nochange_window_gates() {
        use SpaceCloudMigrationError as E;
        // Thử lại begin khi tài khoản chờ đổi email: thẩm quyền
        // kiểm trước nhận diện thử lại, không AlreadyApplied.
        let (mut agg, source, dest) = copying();
        let restricted = snap(SnapAxes {
            restriction: AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Unknown,
            },
            ..manual_axes()
        });
        let parts = begin_parts(op(1), &source, &dest, 1012);
        assert_eq!(
            begin_with_parts(
                &mut agg,
                op(1),
                mig(1),
                &restricted,
                parts,
                &source,
                &dest,
                1012,
            )
            .unwrap_err(),
            E::AccountRestricted
        );
        // Thử lại commit khi vòng đời không còn đủ điều kiện.
        let (mut agg, _s, dest) = committed();
        let ineligible = snap(SnapAxes {
            phase: SpaceCloudMigrationLifecyclePhase::RecoveryHold,
            ..system_axes()
        });
        assert_eq!(
            agg.commit(op(4), mig(1), &ineligible, &dest, policy(), at(1041))
                .unwrap_err(),
            E::LifecycleNotEligible
        );
        assert_eq!(
            agg.commit(op(4), mig(1), &system_snap(), &dest, policy(), at(1041))
                .unwrap(),
            SpaceCloudMigrationOutcome::AlreadyApplied
        );
        // Thử lại chuyển chủ khi chủ mới bị hạn chế.
        let (mut agg, _s, _d) = genesis();
        let new_dest = conn(new_owner(), 80, 81, CloudProvider::OneDrive, 82, 900);
        agg.observe_ownership_transfer_commit(
            op(1),
            &qa_transfer_snap(new_owner()),
            qa_transfer_assertion(op(1), owner(), new_owner(), &new_dest, 1010),
            &new_dest,
            policy(),
            at(1010),
        )
        .unwrap();
        let restricted_new = snap(SnapAxes {
            owner: new_owner(),
            restriction: AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Unknown,
            },
            ..system_axes()
        });
        assert_eq!(
            agg.observe_ownership_transfer_commit(
                op(1),
                &restricted_new,
                qa_transfer_assertion(op(1), owner(), new_owner(), &new_dest, 1011),
                &new_dest,
                policy(),
                at(1011),
            )
            .unwrap_err(),
            E::AccountRestricted
        );

        // Progress NoChange vẫn phải qua cửa sổ tươi: khẳng định
        // hết hạn bị từ chối thay vì NoChange.
        let (mut agg, _s, _d) = copying();
        let mut assertion = progress_assertion(op(2), &agg, 0, 0, 1020);
        assertion.valid_until = at(1020);
        assert_eq!(
            agg.report_progress(op(2), &system_snap(), assertion, policy(), at(1020))
                .unwrap_err(),
            E::AssertionOutsideValidityWindow
        );
        // Observe NoChange khi chờ dọn nhưng cả hai phía còn phục
        // vụ: quan sát không khớp, không phải NoChange.
        let (mut agg, source, dest) = qa_agg_for_phase(4);
        assert_eq!(
            agg.observe_authorization_lost(
                op(9),
                mig(1),
                &system_snap(),
                &source,
                &dest,
                policy(),
                at(1030),
            )
            .unwrap_err(),
            E::ObservationMismatch
        );
        assert!(agg.cleanup_obligation().is_some());
        // Cleanup AuthorizationLost lặp lại nhiều lần: mỗi lần ghi
        // audit + tăng generation, nghĩa vụ không mất, cuối cùng
        // Confirmed terminal hóa.
        let (mut agg, _s, _d) = qa_agg_for_phase(3);
        let start_generation = agg.generation();
        for step in 0..5u128 {
            let assertion = cleanup_assertion(
                op(20 + step),
                &agg,
                MigrationCleanupConclusion::AuthorizationLost,
                1100 + step as i64 * 10,
            );
            agg.confirm_cleanup(
                op(20 + step),
                &system_snap(),
                assertion,
                policy(),
                at(1100 + step as i64 * 10),
            )
            .unwrap();
            assert_eq!(agg.generation(), start_generation + step as u64 + 1);
            assert!(agg.cleanup_obligation().is_some());
            assert!(agg.write_freeze());
            rehydrate_round_trip(&agg);
        }
        confirm_cleanup_ok(&mut agg, 30, 1200);
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Idle);
        assert!(!agg.write_freeze());
    }

    // ---- Hết TTL miễn trừ bản sao di chuyển ----

    fn expiry_effects(dest: &AccountCloudConnection) -> Vec<SpaceCloudMigrationEffect> {
        vec![
            audit(SpaceCloudMigrationAuditKind::Failed {
                cause: MigrationFailureCause::ExemptionExpired,
            }),
            SpaceCloudMigrationEffect::CleanupDestinationCopy {
                migration_id: mig(1),
                destination: pair(dest),
            },
            SpaceCloudMigrationEffect::NotifySpaceMembers {
                kind: SpaceCloudMigrationNotificationKind::Failed {
                    cause: MigrationFailureCause::ExemptionExpired,
                },
            },
        ]
    }

    #[test]
    fn expiry_copying_verified_boundary_effect_order_and_zero_bytes() {
        // Copying: trước deadline 1 giây từ chối không đổi trạng
        // thái/không tiêu hao định danh; đúng deadline Applied đúng
        // thứ tự hiệu ứng, con trỏ giữ nguồn, ghi vẫn đóng băng.
        let (mut agg, source, dest) = copying();
        let generation = agg.generation();
        let assertion = expiry_assertion(op(10), &agg, EXPIRY_DEADLINE - 1);
        assert_eq!(
            agg.observe_copy_exemption_expiry(
                op(10),
                &system_snap(),
                assertion,
                policy(),
                at(EXPIRY_DEADLINE - 1),
            ),
            Err(SpaceCloudMigrationError::ObservationMismatch)
        );
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Copying);
        assert_eq!(agg.generation(), generation);
        assert_eq!(agg.cleanup_obligation(), None);
        let assertion = expiry_assertion(op(10), &agg, EXPIRY_DEADLINE);
        assert_eq!(
            agg.observe_copy_exemption_expiry(
                op(10),
                &system_snap(),
                assertion,
                policy(),
                at(EXPIRY_DEADLINE),
            )
            .unwrap(),
            SpaceCloudMigrationOutcome::Applied {
                effects: expiry_effects(&dest)
            }
        );
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::FailedCleanupPending);
        assert_eq!(agg.destination(), pair(&source));
        assert!(agg.write_freeze());
        assert_eq!(agg.generation(), generation + 1);
        assert_eq!(
            agg.cleanup_obligation(),
            Some(obligation(
                mig(1),
                MigrationCleanupKind::PartialDestinationCopy,
                pair(&dest)
            ))
        );
        rehydrate_round_trip(&agg);

        // Verified hết TTL cũng thất bại dọn bản đích, không commit.
        let (mut agg, source, dest) = verified();
        let assertion = expiry_assertion(op(10), &agg, EXPIRY_DEADLINE);
        assert_eq!(
            agg.observe_copy_exemption_expiry(
                op(10),
                &system_snap(),
                assertion,
                policy(),
                at(EXPIRY_DEADLINE),
            )
            .unwrap(),
            SpaceCloudMigrationOutcome::Applied {
                effects: expiry_effects(&dest)
            }
        );
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::FailedCleanupPending);
        assert_eq!(agg.destination(), pair(&source));

        // Space rỗng total_bytes = 0 vẫn có mục Held và hết hạn như
        // thường.
        let (mut agg, _source, dest) = genesis();
        let parts = BeginParts {
            reauth: reauth(op(1), pair(&_source), pair(&dest), 1010),
            inventory: inventory(op(1), pair(&_source), 0, 0, 1010),
            free: free_assertion(
                op(1),
                pair(&dest),
                DestinationFreeSpace::Known { free_bytes: 0 },
                1010,
            ),
            quota: quota(pair(&dest), 0, 0, 0),
        };
        begin_with_parts(
            &mut agg,
            op(1),
            mig(1),
            &manual_snap(),
            parts,
            &_source,
            &dest,
            1010,
        )
        .unwrap();
        let assertion = expiry_assertion(op(10), &agg, EXPIRY_DEADLINE);
        assert_eq!(assertion.total_bytes(), 0);
        assert!(matches!(
            agg.observe_copy_exemption_expiry(
                op(10),
                &system_snap(),
                assertion,
                policy(),
                at(EXPIRY_DEADLINE),
            )
            .unwrap(),
            SpaceCloudMigrationOutcome::Applied { .. }
        ));
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::FailedCleanupPending);
    }

    #[test]
    fn expiry_nochange_cleanup_pending_source_and_idle_rejected() {
        // Đã Failed (kiểm chứng Missing) trước TTL: nghĩa vụ dọn đến
        // hạn ngay; quan sát hết hạn là NoChange không ghi/không hiệu
        // ứng lần hai, lặp lại vẫn NoChange.
        let (mut agg, _source, dest) = copying();
        let assertion =
            verify_assertion(op(2), &agg, MigrationVerificationConclusion::Missing, 1020);
        agg.verify(op(2), &system_snap(), assertion, policy(), at(1020))
            .unwrap();
        assert_eq!(
            agg.cleanup_obligation(),
            Some(obligation(
                mig(1),
                MigrationCleanupKind::PartialDestinationCopy,
                pair(&dest)
            ))
        );
        // Quan sát sai sự thật trước deadline vẫn bị từ chối.
        let assertion = expiry_assertion(op(9), &agg, EXPIRY_DEADLINE - 1);
        assert_eq!(
            agg.observe_copy_exemption_expiry(
                op(9),
                &system_snap(),
                assertion,
                policy(),
                at(EXPIRY_DEADLINE - 1),
            ),
            Err(SpaceCloudMigrationError::ObservationMismatch)
        );
        for operation in [10_u128, 11] {
            let generation = agg.generation();
            let last_operation = agg.last_operation().id;
            let assertion = expiry_assertion(op(operation), &agg, EXPIRY_DEADLINE);
            assert_eq!(
                agg.observe_copy_exemption_expiry(
                    op(operation),
                    &system_snap(),
                    assertion,
                    policy(),
                    at(EXPIRY_DEADLINE),
                )
                .unwrap(),
                SpaceCloudMigrationOutcome::NoChange
            );
            assert_eq!(agg.generation(), generation);
            assert_eq!(agg.last_operation().id, last_operation);
            assert_eq!(agg.phase(), SpaceCloudMigrationPhase::FailedCleanupPending);
        }
        // NoChange không tiêu hao định danh: dùng lại op(10) cho dọn
        // Confirmed terminal được.
        confirm_cleanup_ok(&mut agg, 10, EXPIRY_DEADLINE + 10);
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Idle);
        // Idle + khẳng định mục Held trình vào: fail-closed.
        let assertion = VerifiedCopyExemptionExpiryAssertion::from_server_verification(
            mig(1),
            space(),
            owner(),
            pair(&_source),
            pair(&dest),
            epoch(),
            pv(),
            1000,
            at(HELD_AT),
            op(12),
            at(EXPIRY_DEADLINE + 20),
            at(EXPIRY_DEADLINE + 120),
        );
        assert_eq!(
            agg.observe_copy_exemption_expiry(
                op(12),
                &system_snap(),
                assertion,
                policy(),
                at(EXPIRY_DEADLINE + 20),
            ),
            Err(SpaceCloudMigrationError::InvalidPhase)
        );

        // Đã Aborted chờ dọn bản đích: NoChange.
        let (mut agg, _source, _dest) = copying();
        agg.abort(
            op(2),
            mig(1),
            &system_snap(),
            MigrationAborter::System,
            policy(),
            at(1020),
        )
        .unwrap();
        let generation = agg.generation();
        let assertion = expiry_assertion(op(10), &agg, EXPIRY_DEADLINE);
        assert_eq!(
            agg.observe_copy_exemption_expiry(
                op(10),
                &system_snap(),
                assertion,
                policy(),
                at(EXPIRY_DEADLINE),
            )
            .unwrap(),
            SpaceCloudMigrationOutcome::NoChange
        );
        assert_eq!(agg.generation(), generation);
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::AbortedCleanupPending);

        // Đã commit chờ dọn bản nguồn: NoChange, chỉ dọn nguồn, đích
        // đang sống không bị xóa, con trỏ ở đích.
        let (mut agg, source, dest) = committed();
        let generation = agg.generation();
        let assertion = expiry_assertion(op(10), &agg, EXPIRY_DEADLINE);
        assert_eq!(
            agg.observe_copy_exemption_expiry(
                op(10),
                &system_snap(),
                assertion,
                policy(),
                at(EXPIRY_DEADLINE),
            )
            .unwrap(),
            SpaceCloudMigrationOutcome::NoChange
        );
        assert_eq!(agg.generation(), generation);
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::SourceCleanupPending);
        assert_eq!(agg.destination(), pair(&dest));
        assert_eq!(
            agg.cleanup_obligation(),
            Some(obligation(
                mig(1),
                MigrationCleanupKind::SourceCopy,
                pair(&source)
            ))
        );

        // Genesis Idle chưa từng chuyển: từ chối.
        let (mut agg, source, dest) = genesis();
        let assertion = VerifiedCopyExemptionExpiryAssertion::from_server_verification(
            mig(1),
            space(),
            owner(),
            pair(&source),
            pair(&dest),
            epoch(),
            pv(),
            1000,
            at(1000),
            op(10),
            at(1000 + crate::cto_policy::MIGRATION_COPY_EXEMPTION_TTL_SECS),
            at(1100 + crate::cto_policy::MIGRATION_COPY_EXEMPTION_TTL_SECS),
        );
        assert_eq!(
            agg.observe_copy_exemption_expiry(
                op(10),
                &system_snap(),
                assertion,
                policy(),
                at(1000 + crate::cto_policy::MIGRATION_COPY_EXEMPTION_TTL_SECS),
            ),
            Err(SpaceCloudMigrationError::InvalidPhase)
        );
    }

    #[test]
    fn expiry_assertion_transplant_every_axis_and_authority() {
        use SpaceCloudMigrationError as E;
        struct Axes {
            migration_id: SpaceCloudMigrationId,
            space_id: SpaceId,
            owner: AccountId,
            from: SpaceCloudDestination,
            to: SpaceCloudDestination,
            epoch: Epoch,
            policy_version: PolicyVersion,
            total_bytes: u64,
            held_at: i64,
            operation_id: SpaceCloudMigrationOperationId,
            observed_at: i64,
            valid_until: i64,
        }
        let build = |axes: Axes| {
            VerifiedCopyExemptionExpiryAssertion::from_server_verification(
                axes.migration_id,
                axes.space_id,
                axes.owner,
                axes.from,
                axes.to,
                axes.epoch,
                axes.policy_version,
                axes.total_bytes,
                at(axes.held_at),
                axes.operation_id,
                at(axes.observed_at),
                at(axes.valid_until),
            )
        };
        let base = |agg: &SpaceCloudStorage| {
            let (from, to) = agg.migration_route().unwrap();
            Axes {
                migration_id: mig(1),
                space_id: space(),
                owner: owner(),
                from,
                to,
                epoch: epoch(),
                policy_version: pv(),
                total_bytes: 1000,
                held_at: HELD_AT,
                operation_id: op(10),
                observed_at: EXPIRY_DEADLINE,
                valid_until: EXPIRY_DEADLINE + 100,
            }
        };
        let mutators: Vec<(Mutator<Axes>, E)> = vec![
            (Box::new(|a| a.migration_id = mig(2)), E::AssertionMismatch),
            (
                Box::new(|a| a.space_id = id(21, SpaceId::from_uuid)),
                E::AssertionMismatch,
            ),
            (Box::new(|a| a.owner = member()), E::AssertionMismatch),
            (
                Box::new(|a| std::mem::swap(&mut a.from, &mut a.to)),
                E::AssertionMismatch,
            ),
            (
                Box::new(|a| a.epoch = Epoch::from_raw(2).unwrap()),
                E::AssertionMismatch,
            ),
            (
                Box::new(|a| a.policy_version = PolicyVersion::new(2)),
                E::AssertionMismatch,
            ),
            (Box::new(|a| a.total_bytes = 999), E::AssertionMismatch),
            (Box::new(|a| a.total_bytes = 1001), E::AssertionMismatch),
            // held_at trước genesis / sau mốc sự kiện cuối: không
            // thể là mục Held của lần chuyển này.
            (Box::new(|a| a.held_at = 999), E::AssertionMismatch),
            (
                Box::new(|a| a.held_at = EXPIRY_DEADLINE),
                E::AssertionMismatch,
            ),
            (Box::new(|a| a.operation_id = op(11)), E::AssertionMismatch),
            // Cửa sổ: quá trần 300, hết hiệu lực đúng now, quan sát
            // tương lai, quan sát trước mốc sự kiện cuối.
            (
                Box::new(|a| a.valid_until = EXPIRY_DEADLINE + 301),
                E::AssertionWindowTooLong,
            ),
            (
                Box::new(|a| {
                    a.observed_at = EXPIRY_DEADLINE - 100;
                    a.valid_until = EXPIRY_DEADLINE;
                }),
                E::AssertionOutsideValidityWindow,
            ),
            (
                Box::new(|a| {
                    a.observed_at = EXPIRY_DEADLINE + 1;
                    a.valid_until = EXPIRY_DEADLINE + 101;
                }),
                E::AssertionOutsideValidityWindow,
            ),
            (
                Box::new(|a| {
                    a.observed_at = 1009;
                    a.valid_until = 1109;
                }),
                E::AssertionOutsideValidityWindow,
            ),
        ];
        for (mutate, expected) in mutators {
            let (mut agg, _source, _dest) = copying();
            let generation = agg.generation();
            let mut axes = base(&agg);
            mutate(&mut axes);
            assert_eq!(
                agg.observe_copy_exemption_expiry(
                    op(10),
                    &system_snap(),
                    build(axes),
                    policy(),
                    at(EXPIRY_DEADLINE),
                ),
                Err(expected)
            );
            assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Copying);
            assert_eq!(agg.generation(), generation);
        }
        // Chính sách cửa sổ: trần nhỏ hơn cửa sổ trình, chính sách
        // không dương/vượt trần CTO.
        for (max_window, expected) in [
            (99, E::AssertionWindowTooLong),
            (0, E::InvalidPolicy),
            (301, E::InvalidPolicy),
        ] {
            let (mut agg, _source, _dest) = copying();
            let assertion = expiry_assertion(op(10), &agg, EXPIRY_DEADLINE);
            assert_eq!(
                agg.observe_copy_exemption_expiry(
                    op(10),
                    &system_snap(),
                    assertion,
                    SpaceCloudMigrationPolicy {
                        max_assertion_window_secs: max_window,
                    },
                    at(EXPIRY_DEADLINE),
                ),
                Err(expected)
            );
        }
        // Thẩm quyền ảnh chụp: actor người dùng, chủ/space lệch,
        // tài khoản/hạn chế Unknown fail-closed; Inactive và chờ đổi
        // email vẫn dọn được như các đường tiếp tục khác.
        let (mut agg, _source, _dest) = copying();
        let assertion = expiry_assertion(op(10), &agg, EXPIRY_DEADLINE);
        assert_eq!(
            agg.observe_copy_exemption_expiry(
                op(10),
                &manual_snap(),
                assertion,
                policy(),
                at(EXPIRY_DEADLINE),
            ),
            Err(E::ActorNotOwner)
        );
        let (mut agg, _source, _dest) = copying();
        let assertion = expiry_assertion(op(10), &agg, EXPIRY_DEADLINE);
        assert_eq!(
            agg.observe_copy_exemption_expiry(
                op(10),
                &snap(SnapAxes {
                    owner: member(),
                    ..system_axes()
                }),
                assertion,
                policy(),
                at(EXPIRY_DEADLINE),
            ),
            Err(E::SnapshotMismatch)
        );
        let (mut agg, _source, _dest) = copying();
        let assertion = expiry_assertion(op(10), &agg, EXPIRY_DEADLINE);
        let wrong_space = SpaceCloudMigrationSnapshot::new(
            id(21, SpaceId::from_uuid),
            owner(),
            None,
            None,
            DeviceTrustState::Untrusted,
            SessionAuthentication::Unknown,
            epoch(),
            pv(),
            SpaceCloudMigrationLifecyclePhase::Open,
            Some(SpaceStatus::Active),
            false,
            false,
            AccountState::Active,
            AccountRestriction::None,
        );
        assert_eq!(
            agg.observe_copy_exemption_expiry(
                op(10),
                &wrong_space,
                assertion,
                policy(),
                at(EXPIRY_DEADLINE),
            ),
            Err(E::SnapshotMismatch)
        );
        for (axes, expected) in [
            (
                SnapAxes {
                    account: AccountState::Unknown,
                    ..system_axes()
                },
                E::AccountStateUnknown,
            ),
            (
                SnapAxes {
                    restriction: AccountRestriction::Unknown,
                    ..system_axes()
                },
                E::RestrictionUnknown,
            ),
        ] {
            let (mut agg, _source, _dest) = copying();
            let assertion = expiry_assertion(op(10), &agg, EXPIRY_DEADLINE);
            assert_eq!(
                agg.observe_copy_exemption_expiry(
                    op(10),
                    &snap(axes),
                    assertion,
                    policy(),
                    at(EXPIRY_DEADLINE),
                ),
                Err(expected)
            );
            assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Copying);
        }
        for axes in [
            SnapAxes {
                account: AccountState::Inactive,
                ..system_axes()
            },
            SnapAxes {
                restriction: AccountRestriction::PendingEmailChangeWithoutOldEmail {
                    initiator: RestrictionInitiator::Unknown,
                },
                ..system_axes()
            },
        ] {
            let (mut agg, _source, _dest) = copying();
            let assertion = expiry_assertion(op(10), &agg, EXPIRY_DEADLINE);
            assert!(matches!(
                agg.observe_copy_exemption_expiry(
                    op(10),
                    &snap(axes),
                    assertion,
                    policy(),
                    at(EXPIRY_DEADLINE),
                )
                .unwrap(),
                SpaceCloudMigrationOutcome::Applied { .. }
            ));
        }
        // Ảnh chụp đã đổi epoch/policy so hàng rào: vẫn quan sát
        // được (khẳng định gắn hàng rào), như hủy/dọn.
        let (mut agg, _source, _dest) = copying();
        let assertion = expiry_assertion(op(10), &agg, EXPIRY_DEADLINE);
        assert!(matches!(
            agg.observe_copy_exemption_expiry(
                op(10),
                &snap(SnapAxes {
                    epoch: Epoch::from_raw(2).unwrap(),
                    policy_version: PolicyVersion::new(2),
                    ..system_axes()
                }),
                assertion,
                policy(),
                at(EXPIRY_DEADLINE),
            )
            .unwrap(),
            SpaceCloudMigrationOutcome::Applied { .. }
        ));
        // Đồng hồ lùi bị từ chối kể cả trước mọi kiểm khác.
        let (mut agg, _source, _dest) = copying();
        let assertion = expiry_assertion(op(10), &agg, 1009);
        assert_eq!(
            agg.observe_copy_exemption_expiry(
                op(10),
                &system_snap(),
                assertion,
                policy(),
                at(1009)
            ),
            Err(E::ClockRollback)
        );
    }

    #[test]
    fn expiry_exact_retry_conflict_clock_and_generation_max() {
        use SpaceCloudMigrationError as E;
        let (mut agg, _source, _dest) = copying();
        let assertion = expiry_assertion(op(10), &agg, EXPIRY_DEADLINE);
        agg.observe_copy_exemption_expiry(
            op(10),
            &system_snap(),
            assertion,
            policy(),
            at(EXPIRY_DEADLINE),
        )
        .unwrap();
        let generation = agg.generation();
        // Thử lại exact với khẳng định tươi (cửa sổ mới) tại mốc sau:
        // AlreadyApplied, không hiệu ứng/tăng generation.
        let assertion = expiry_assertion(op(10), &agg, EXPIRY_DEADLINE + 10);
        assert_eq!(
            agg.observe_copy_exemption_expiry(
                op(10),
                &system_snap(),
                assertion,
                policy(),
                at(EXPIRY_DEADLINE + 10),
            )
            .unwrap(),
            SpaceCloudMigrationOutcome::AlreadyApplied
        );
        assert_eq!(agg.generation(), generation);
        // Cùng UUID khác bất kỳ trục fingerprint nào: xung đột.
        for (held_at, total_bytes, migration_id) in [
            (HELD_AT - 1, 1000, mig(1)),
            (HELD_AT, 999, mig(1)),
            (HELD_AT, 1000, mig(2)),
        ] {
            let (from, to) = agg.migration_route().unwrap();
            let assertion = VerifiedCopyExemptionExpiryAssertion::from_server_verification(
                migration_id,
                space(),
                owner(),
                from,
                to,
                epoch(),
                pv(),
                total_bytes,
                at(held_at),
                op(10),
                at(EXPIRY_DEADLINE + 20),
                at(EXPIRY_DEADLINE + 120),
            );
            assert_eq!(
                agg.observe_copy_exemption_expiry(
                    op(10),
                    &system_snap(),
                    assertion,
                    policy(),
                    at(EXPIRY_DEADLINE + 20),
                ),
                Err(E::OperationConflict)
            );
        }
        // Đồng hồ lùi từ chối kể cả thử lại exact.
        let assertion = expiry_assertion(op(10), &agg, EXPIRY_DEADLINE - 1);
        assert_eq!(
            agg.observe_copy_exemption_expiry(
                op(10),
                &system_snap(),
                assertion,
                policy(),
                at(EXPIRY_DEADLINE - 1),
            ),
            Err(E::ClockRollback)
        );
        // Generation cực đại: ghi mới tràn không đổi pha, NoChange và
        // thử lại exact vẫn qua vì không ghi.
        let (agg, _source, _dest) = copying();
        let mut agg = qa_rehydrate_at_generation(&agg, u64::MAX);
        let assertion = expiry_assertion(op(10), &agg, EXPIRY_DEADLINE);
        assert_eq!(
            agg.observe_copy_exemption_expiry(
                op(10),
                &system_snap(),
                assertion,
                policy(),
                at(EXPIRY_DEADLINE),
            ),
            Err(E::Overflow)
        );
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Copying);
        let (mut agg, _source, _dest) = copying();
        let assertion = expiry_assertion(op(10), &agg, EXPIRY_DEADLINE);
        agg.observe_copy_exemption_expiry(
            op(10),
            &system_snap(),
            assertion,
            policy(),
            at(EXPIRY_DEADLINE),
        )
        .unwrap();
        let mut agg = qa_rehydrate_at_generation(&agg, u64::MAX);
        let assertion = expiry_assertion(op(10), &agg, EXPIRY_DEADLINE + 10);
        assert_eq!(
            agg.observe_copy_exemption_expiry(
                op(10),
                &system_snap(),
                assertion,
                policy(),
                at(EXPIRY_DEADLINE + 10),
            )
            .unwrap(),
            SpaceCloudMigrationOutcome::AlreadyApplied
        );
        let assertion = expiry_assertion(op(11), &agg, EXPIRY_DEADLINE + 20);
        assert_eq!(
            agg.observe_copy_exemption_expiry(
                op(11),
                &system_snap(),
                assertion,
                policy(),
                at(EXPIRY_DEADLINE + 20),
            )
            .unwrap(),
            SpaceCloudMigrationOutcome::NoChange
        );
        assert_eq!(agg.generation(), u64::MAX);
    }

    #[test]
    fn expiry_race_commit_linearization_both_orders() {
        // Hết hạn ghi trước: commit sau bị từ chối, con trỏ ở nguồn.
        let (mut agg, source, dest) = verified();
        let assertion = expiry_assertion(op(10), &agg, EXPIRY_DEADLINE);
        agg.observe_copy_exemption_expiry(
            op(10),
            &system_snap(),
            assertion,
            policy(),
            at(EXPIRY_DEADLINE),
        )
        .unwrap();
        assert_eq!(
            agg.commit(
                op(11),
                mig(1),
                &system_snap(),
                &dest,
                policy(),
                at(EXPIRY_DEADLINE + 10),
            ),
            Err(SpaceCloudMigrationError::InvalidPhase)
        );
        assert_eq!(agg.destination(), pair(&source));
        // Commit ghi trước tại đúng deadline: quan sát hết hạn sau là
        // NoChange, chỉ nghĩa vụ dọn nguồn.
        let (mut agg, source, dest) = verified();
        agg.commit(
            op(10),
            mig(1),
            &system_snap(),
            &dest,
            policy(),
            at(EXPIRY_DEADLINE),
        )
        .unwrap();
        let assertion = expiry_assertion(op(11), &agg, EXPIRY_DEADLINE + 10);
        assert_eq!(
            agg.observe_copy_exemption_expiry(
                op(11),
                &system_snap(),
                assertion,
                policy(),
                at(EXPIRY_DEADLINE + 10),
            )
            .unwrap(),
            SpaceCloudMigrationOutcome::NoChange
        );
        assert_eq!(agg.destination(), pair(&dest));
        assert_eq!(
            agg.cleanup_obligation(),
            Some(obligation(
                mig(1),
                MigrationCleanupKind::SourceCopy,
                pair(&source)
            ))
        );
    }

    #[test]
    fn expiry_quota_released_only_at_confirmed_terminal_once() {
        use crate::ids::QuotaOperationId;
        use crate::quota_ledger::{
            AccountQuotaLedger, AccountQuotaLedgerPolicy, QuotaLedgerOutcome,
            QuotaMigrationEntryState, VerifiedQuotaMigrationHoldAssertion,
            VerifiedQuotaReleaseAssertion, VerifiedQuotaReleaseCause,
        };
        let (mut agg, source, dest) = copying();
        let mut ledger = AccountQuotaLedger::create(
            owner(),
            AccountQuotaLedgerPolicy {
                max_tracked_entries: 100,
                terminal_retention_seconds: 100,
            },
            at(1000),
        )
        .unwrap();
        ledger
            .hold_migration_copy(
                VerifiedQuotaMigrationHoldAssertion::from_server_verification(
                    owner(),
                    mig(1),
                    space(),
                    pair(&source).storage_connection_id(),
                    pair(&dest).storage_connection_id(),
                    ByteCount::new(1000),
                    ByteCount::new(100_000),
                    at(HELD_AT),
                ),
                id(9001, QuotaOperationId::from_uuid),
                at(HELD_AT),
            )
            .unwrap();
        // Chiếu tới hạn của sổ khớp khẳng định quan sát hết hạn.
        let due = ledger.expired_migration_copies_at(at(EXPIRY_DEADLINE));
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].migration_id(), mig(1));
        assert_eq!(due[0].held_at(), at(HELD_AT));
        assert_eq!(due[0].bytes(), ByteCount::new(1000));
        let assertion = expiry_assertion(op(10), &agg, EXPIRY_DEADLINE);
        agg.observe_copy_exemption_expiry(
            op(10),
            &system_snap(),
            assertion,
            policy(),
            at(EXPIRY_DEADLINE),
        )
        .unwrap();
        // Hết TTL + thất bại chưa nhả quota.
        assert_eq!(
            ledger.migration_entry_state(mig(1)),
            Some(QuotaMigrationEntryState::Held)
        );
        assert_eq!(ledger.totals().migration_held_bytes, 1000);
        // Dọn AuthorizationLost giữ pha/quota; Unknown bị từ chối.
        let assertion = cleanup_assertion(
            op(11),
            &agg,
            MigrationCleanupConclusion::AuthorizationLost,
            EXPIRY_DEADLINE + 10,
        );
        agg.confirm_cleanup(
            op(11),
            &system_snap(),
            assertion,
            policy(),
            at(EXPIRY_DEADLINE + 10),
        )
        .unwrap();
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::FailedCleanupPending);
        assert_eq!(
            ledger.migration_entry_state(mig(1)),
            Some(QuotaMigrationEntryState::Held)
        );
        let assertion = cleanup_assertion(
            op(12),
            &agg,
            MigrationCleanupConclusion::Unknown,
            EXPIRY_DEADLINE + 20,
        );
        assert_eq!(
            agg.confirm_cleanup(
                op(12),
                &system_snap(),
                assertion,
                policy(),
                at(EXPIRY_DEADLINE + 20),
            ),
            Err(SpaceCloudMigrationError::UnknownConclusion)
        );
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::FailedCleanupPending);
        assert_eq!(
            ledger.migration_entry_state(mig(1)),
            Some(QuotaMigrationEntryState::Held)
        );
        // Chỉ Confirmed terminal Idle mới nhả đúng byte một lần.
        confirm_cleanup_ok(&mut agg, 13, EXPIRY_DEADLINE + 30);
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Idle);
        assert!(!agg.write_freeze());
        let release = |ledger: &mut AccountQuotaLedger, operation: u128, now: i64| {
            ledger.release_migration_copy(
                VerifiedQuotaReleaseAssertion::from_server_verification(
                    owner(),
                    VerifiedQuotaReleaseCause::MigrationTerminal {
                        migration_id: mig(1),
                        space_id: space(),
                        bytes: ByteCount::new(1000),
                    },
                    at(now),
                ),
                id(operation, QuotaOperationId::from_uuid),
                at(now),
            )
        };
        assert!(matches!(
            release(&mut ledger, 9002, EXPIRY_DEADLINE + 30).unwrap(),
            QuotaLedgerOutcome::Applied { .. }
        ));
        assert_eq!(ledger.totals().migration_held_bytes, 0);
        assert_eq!(
            release(&mut ledger, 9002, EXPIRY_DEADLINE + 30).unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        assert!(release(&mut ledger, 9003, EXPIRY_DEADLINE + 31).is_err());
        assert_eq!(ledger.totals().migration_held_bytes, 0);
    }

    #[test]
    fn expiry_rehydrate_tamper_and_old_records() {
        use SpaceCloudMigrationError as E;
        let (mut agg, _source, _dest) = verified();
        let assertion = expiry_assertion(op(10), &agg, EXPIRY_DEADLINE);
        agg.observe_copy_exemption_expiry(
            op(10),
            &system_snap(),
            assertion,
            policy(),
            at(EXPIRY_DEADLINE),
        )
        .unwrap();
        rehydrate_round_trip(&agg);
        let expect_invalid = |record: SpaceCloudStorageRecord| {
            let expected = ExpectedSpaceCloudStorageBinding {
                space_id: record.space_id,
                owner: record.owner,
                destination: record.destination,
                generation: record.generation,
            };
            assert_eq!(
                SpaceCloudStorage::rehydrate(record, &expected, policy()).err(),
                Some(E::InvalidRecord)
            );
        };
        // Pha khác FailedCleanupPending dù fingerprint kết quả đã sửa
        // khớp pha đó.
        for phase in [
            SpaceCloudMigrationPhase::Copying,
            SpaceCloudMigrationPhase::Verified,
            SpaceCloudMigrationPhase::AbortedCleanupPending,
        ] {
            let mut record = agg.to_record();
            record.phase = phase;
            record
                .last_operation
                .as_mut()
                .unwrap()
                .fingerprint
                .resulting_phase = phase;
            expect_invalid(record);
        }
        // SourceCleanupPending với con trỏ/kết quả đã sửa sang đích.
        let mut record = agg.to_record();
        record.phase = SpaceCloudMigrationPhase::SourceCleanupPending;
        record.destination = record.to.unwrap();
        let fingerprint = &mut record.last_operation.as_mut().unwrap().fingerprint;
        fingerprint.resulting_phase = SpaceCloudMigrationPhase::SourceCleanupPending;
        fingerprint.resulting_destination = record.destination;
        expect_invalid(record);
        // Từng trục fingerprint lệch lần chuyển đang chạy/deadline.
        let tamperers: Vec<Mutator<SpaceCloudStorageRecord>> = vec![
            Box::new(|r| {
                if let SpaceCloudMigrationFingerprintKind::ObserveCopyExemptionExpiry {
                    migration_id,
                    ..
                } = &mut r.last_operation.as_mut().unwrap().fingerprint.kind
                {
                    *migration_id = mig(2);
                }
            }),
            Box::new(|r| {
                if let SpaceCloudMigrationFingerprintKind::ObserveCopyExemptionExpiry {
                    space_id,
                    ..
                } = &mut r.last_operation.as_mut().unwrap().fingerprint.kind
                {
                    *space_id = id(21, SpaceId::from_uuid);
                }
            }),
            Box::new(|r| {
                if let SpaceCloudMigrationFingerprintKind::ObserveCopyExemptionExpiry {
                    owner: kind_owner,
                    ..
                } = &mut r.last_operation.as_mut().unwrap().fingerprint.kind
                {
                    *kind_owner = member();
                }
            }),
            Box::new(|r| {
                if let SpaceCloudMigrationFingerprintKind::ObserveCopyExemptionExpiry {
                    from,
                    to,
                    ..
                } = &mut r.last_operation.as_mut().unwrap().fingerprint.kind
                {
                    std::mem::swap(from, to);
                }
            }),
            Box::new(|r| {
                if let SpaceCloudMigrationFingerprintKind::ObserveCopyExemptionExpiry {
                    epoch: kind_epoch,
                    ..
                } = &mut r.last_operation.as_mut().unwrap().fingerprint.kind
                {
                    *kind_epoch = Epoch::from_raw(2).unwrap();
                }
            }),
            Box::new(|r| {
                if let SpaceCloudMigrationFingerprintKind::ObserveCopyExemptionExpiry {
                    policy_version,
                    ..
                } = &mut r.last_operation.as_mut().unwrap().fingerprint.kind
                {
                    *policy_version = PolicyVersion::new(2);
                }
            }),
            Box::new(|r| {
                if let SpaceCloudMigrationFingerprintKind::ObserveCopyExemptionExpiry {
                    total_bytes,
                    ..
                } = &mut r.last_operation.as_mut().unwrap().fingerprint.kind
                {
                    *total_bytes = 999;
                }
            }),
            // held_at lùi tới mức recorded_at chưa tới deadline, và
            // held_at trước genesis.
            Box::new(|r| {
                if let SpaceCloudMigrationFingerprintKind::ObserveCopyExemptionExpiry {
                    held_at,
                    ..
                } = &mut r.last_operation.as_mut().unwrap().fingerprint.kind
                {
                    *held_at = at(EXPIRY_DEADLINE);
                }
            }),
            Box::new(|r| {
                if let SpaceCloudMigrationFingerprintKind::ObserveCopyExemptionExpiry {
                    held_at,
                    ..
                } = &mut r.last_operation.as_mut().unwrap().fingerprint.kind
                {
                    *held_at = at(999);
                }
            }),
            // recorded_at trước deadline.
            Box::new(|r| {
                r.last_event_at = at(EXPIRY_DEADLINE - 1);
                r.last_operation.as_mut().unwrap().recorded_at = at(EXPIRY_DEADLINE - 1);
            }),
            // Generation dưới sàn lịch sử tối thiểu.
            Box::new(|r| {
                r.generation = 2;
                let fingerprint = &mut r.last_operation.as_mut().unwrap().fingerprint;
                fingerprint.base_generation = 1;
                fingerprint.resulting_generation = 2;
            }),
            // Generation kết quả lệch generation bản ghi.
            Box::new(|r| {
                r.generation += 1;
            }),
        ];
        for tamper in tamperers {
            let mut record = agg.to_record();
            tamper(&mut record);
            expect_invalid(record);
        }
        // Bản ghi cũ không fingerprint hết TTL vẫn dựng lại: Failed
        // qua kiểm chứng, Aborted, SourceCleanup, Idle terminal.
        let (mut old, _s, _d) = copying();
        let assertion =
            verify_assertion(op(2), &old, MigrationVerificationConclusion::Missing, 1020);
        old.verify(op(2), &system_snap(), assertion, policy(), at(1020))
            .unwrap();
        rehydrate_round_trip(&old);
        let (old, _s, _d) = committed();
        rehydrate_round_trip(&old);
    }

    #[test]
    fn expiry_debug_redacted() {
        let (agg, _source, dest) = copying();
        let assertion = expiry_assertion(op(10), &agg, EXPIRY_DEADLINE);
        assert_eq!(
            format!("{assertion:?}"),
            "VerifiedCopyExemptionExpiryAssertion(..)"
        );
        assert_eq!(assertion.migration_id(), mig(1));
        assert_eq!(assertion.held_at(), at(HELD_AT));
        let obligation = obligation(
            mig(1),
            MigrationCleanupKind::PartialDestinationCopy,
            pair(&dest),
        );
        assert_eq!(format!("{obligation:?}"), "MigrationCleanupObligation(..)");
        assert_eq!(
            format!("{:?}", MigrationFailureCause::ExemptionExpired),
            "MigrationFailureCause(..)"
        );
        let kind = SpaceCloudMigrationFingerprintKind::ObserveCopyExemptionExpiry {
            migration_id: mig(1),
            space_id: space(),
            owner: owner(),
            from: agg.migration_route().unwrap().0,
            to: agg.migration_route().unwrap().1,
            epoch: epoch(),
            policy_version: pv(),
            total_bytes: 1000,
            held_at: at(HELD_AT),
        };
        assert_eq!(
            format!("{kind:?}"),
            "SpaceCloudMigrationFingerprintKind(..)"
        );
    }

    /// QA biên: quan sát lần đầu tại deadline + 1 vẫn `Applied`;
    /// `held_at` chỉ bind theo khoảng `[created_at, last_event_at]`
    /// ở domain (finding Low đã biết: mint exact từ mục `Held` là
    /// bất biến tầng gọi) nên hai đầu khoảng qua, ngoài khoảng một
    /// giây bị từ chối và không tiêu hao định danh/đồng hồ.
    #[test]
    fn qa_expiry_deadline_plus_one_and_held_at_interval_edges() {
        use SpaceCloudMigrationError as E;
        let ttl = crate::cto_policy::MIGRATION_COPY_EXEMPTION_TTL_SECS;
        // held_at = last_event_at + 1 (1011) bị từ chối; dùng lại
        // đúng định danh đó tại deadline + 1 với held_at exact qua.
        let (mut agg, _source, dest) = copying();
        let generation = agg.generation();
        let mut assertion = expiry_assertion(op(10), &agg, 1011 + ttl);
        assertion.held_at = at(1011);
        assert_eq!(
            agg.observe_copy_exemption_expiry(
                op(10),
                &system_snap(),
                assertion,
                policy(),
                at(1011 + ttl),
            ),
            Err(E::AssertionMismatch)
        );
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Copying);
        assert_eq!(agg.generation(), generation);
        let assertion = expiry_assertion(op(10), &agg, EXPIRY_DEADLINE + 1);
        assert_eq!(
            agg.observe_copy_exemption_expiry(
                op(10),
                &system_snap(),
                assertion,
                policy(),
                at(EXPIRY_DEADLINE + 1),
            )
            .unwrap(),
            SpaceCloudMigrationOutcome::Applied {
                effects: expiry_effects(&dest)
            }
        );
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::FailedCleanupPending);
        assert_eq!(agg.generation(), generation + 1);

        // Đầu dưới khoảng: held_at = created_at (1000) qua tại
        // deadline suy từ chính mốc trình đó.
        let (mut agg, _source, _dest) = copying();
        let mut assertion = expiry_assertion(op(10), &agg, 1000 + ttl);
        assertion.held_at = at(1000);
        assert!(matches!(
            agg.observe_copy_exemption_expiry(
                op(10),
                &system_snap(),
                assertion,
                policy(),
                at(1000 + ttl),
            )
            .unwrap(),
            SpaceCloudMigrationOutcome::Applied { .. }
        ));

        // Đầu trên khoảng ở Verified (last_event_at = 1030):
        // 1031 bị từ chối, 1030 qua tại deadline của nó, cùng một
        // định danh dùng lại sau lần từ chối.
        let (mut agg, _source, _dest) = verified();
        let mut assertion = expiry_assertion(op(10), &agg, 1031 + ttl);
        assertion.held_at = at(1031);
        assert_eq!(
            agg.observe_copy_exemption_expiry(
                op(10),
                &system_snap(),
                assertion,
                policy(),
                at(1031 + ttl),
            ),
            Err(E::AssertionMismatch)
        );
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Verified);
        let mut assertion = expiry_assertion(op(10), &agg, 1030 + ttl);
        assertion.held_at = at(1030);
        assert!(matches!(
            agg.observe_copy_exemption_expiry(
                op(10),
                &system_snap(),
                assertion,
                policy(),
                at(1030 + ttl),
            )
            .unwrap(),
            SpaceCloudMigrationOutcome::Applied { .. }
        ));
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::FailedCleanupPending);
    }

    /// QA biên: cùng định danh với thao tác cuối khác loại là xung
    /// đột; thử lại hết TTL sau một thao tác dọn chen giữa là
    /// `NoChange` (không hiệu ứng lần hai); từ chối ở `Idle` không
    /// tiêu hao định danh cho lần bắt đầu kế tiếp.
    #[test]
    fn qa_expiry_retry_after_intervening_cleanup_and_id_reuse() {
        use SpaceCloudMigrationError as E;
        let (mut agg, source, dest) = copying();
        let assertion = expiry_assertion(op(10), &agg, EXPIRY_DEADLINE);
        agg.observe_copy_exemption_expiry(
            op(10),
            &system_snap(),
            assertion,
            policy(),
            at(EXPIRY_DEADLINE),
        )
        .unwrap();
        let obligation = agg.cleanup_obligation();
        // Dọn Confirmed trùng định danh quan sát hết TTL: xung đột,
        // pha/nghĩa vụ nguyên vẹn.
        let assertion = cleanup_assertion(
            op(10),
            &agg,
            MigrationCleanupConclusion::Confirmed,
            EXPIRY_DEADLINE + 10,
        );
        assert_eq!(
            agg.confirm_cleanup(
                op(10),
                &system_snap(),
                assertion,
                policy(),
                at(EXPIRY_DEADLINE + 10),
            ),
            Err(E::OperationConflict)
        );
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::FailedCleanupPending);
        assert_eq!(agg.cleanup_obligation(), obligation);
        // Dọn AuthorizationLost chen giữa ghi thao tác cuối mới;
        // trình lại quan sát hết TTL gốc sau đó là NoChange, không
        // tăng generation/không phát hiệu ứng lần hai.
        let assertion = cleanup_assertion(
            op(11),
            &agg,
            MigrationCleanupConclusion::AuthorizationLost,
            EXPIRY_DEADLINE + 20,
        );
        agg.confirm_cleanup(
            op(11),
            &system_snap(),
            assertion,
            policy(),
            at(EXPIRY_DEADLINE + 20),
        )
        .unwrap();
        let generation = agg.generation();
        let assertion = expiry_assertion(op(10), &agg, EXPIRY_DEADLINE + 30);
        assert_eq!(
            agg.observe_copy_exemption_expiry(
                op(10),
                &system_snap(),
                assertion,
                policy(),
                at(EXPIRY_DEADLINE + 30),
            )
            .unwrap(),
            SpaceCloudMigrationOutcome::NoChange
        );
        assert_eq!(agg.generation(), generation);
        assert_eq!(agg.cleanup_obligation(), obligation);
        // Nhưng định danh của thao tác dọn chen giữa trình cho hết
        // TTL là xung đột, không phải NoChange.
        let assertion = expiry_assertion(op(11), &agg, EXPIRY_DEADLINE + 40);
        assert_eq!(
            agg.observe_copy_exemption_expiry(
                op(11),
                &system_snap(),
                assertion,
                policy(),
                at(EXPIRY_DEADLINE + 40),
            ),
            Err(E::OperationConflict)
        );
        // Terminal rồi trình hết TTL ở Idle bị từ chối; định danh
        // đó dùng lại cho lần bắt đầu mới được.
        confirm_cleanup_ok(&mut agg, 12, EXPIRY_DEADLINE + 50);
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Idle);
        let assertion = VerifiedCopyExemptionExpiryAssertion::from_server_verification(
            mig(1),
            space(),
            owner(),
            pair(&source),
            pair(&dest),
            epoch(),
            pv(),
            1000,
            at(HELD_AT),
            op(13),
            at(EXPIRY_DEADLINE + 60),
            at(EXPIRY_DEADLINE + 160),
        );
        assert_eq!(
            agg.observe_copy_exemption_expiry(
                op(13),
                &system_snap(),
                assertion,
                policy(),
                at(EXPIRY_DEADLINE + 60),
            ),
            Err(E::InvalidPhase)
        );
        let parts = begin_parts(op(13), &source, &dest, EXPIRY_DEADLINE + 70);
        begin_with_parts(
            &mut agg,
            op(13),
            mig(2),
            &manual_snap(),
            parts,
            &source,
            &dest,
            EXPIRY_DEADLINE + 70,
        )
        .unwrap();
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Copying);
        assert_eq!(agg.active_migration_id(), Some(mig(2)));
    }

    /// QA biên: generation `MAX - 1` hết TTL ghi đúng tới `MAX`;
    /// dọn terminal sau đó tràn không đổi pha/nghĩa vụ, còn thử lại
    /// exact và `NoChange` (kể cả dùng lại định danh vừa tràn) qua.
    #[test]
    fn qa_expiry_generation_max_minus_one_then_cleanup_overflow() {
        use SpaceCloudMigrationError as E;
        let (agg, _source, _dest) = copying();
        let mut agg = qa_rehydrate_at_generation(&agg, u64::MAX - 1);
        let assertion = expiry_assertion(op(10), &agg, EXPIRY_DEADLINE);
        assert!(matches!(
            agg.observe_copy_exemption_expiry(
                op(10),
                &system_snap(),
                assertion,
                policy(),
                at(EXPIRY_DEADLINE),
            )
            .unwrap(),
            SpaceCloudMigrationOutcome::Applied { .. }
        ));
        assert_eq!(agg.generation(), u64::MAX);
        let obligation = agg.cleanup_obligation();
        let assertion = cleanup_assertion(
            op(11),
            &agg,
            MigrationCleanupConclusion::Confirmed,
            EXPIRY_DEADLINE + 10,
        );
        assert_eq!(
            agg.confirm_cleanup(
                op(11),
                &system_snap(),
                assertion,
                policy(),
                at(EXPIRY_DEADLINE + 10),
            ),
            Err(E::Overflow)
        );
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::FailedCleanupPending);
        assert_eq!(agg.cleanup_obligation(), obligation);
        assert_eq!(agg.generation(), u64::MAX);
        // Không ghi nên vẫn qua ở MAX: thử lại exact, rồi NoChange
        // dùng lại định danh dọn vừa bị tràn từ chối.
        let assertion = expiry_assertion(op(10), &agg, EXPIRY_DEADLINE + 20);
        assert_eq!(
            agg.observe_copy_exemption_expiry(
                op(10),
                &system_snap(),
                assertion,
                policy(),
                at(EXPIRY_DEADLINE + 20),
            )
            .unwrap(),
            SpaceCloudMigrationOutcome::AlreadyApplied
        );
        let assertion = expiry_assertion(op(11), &agg, EXPIRY_DEADLINE + 30);
        assert_eq!(
            agg.observe_copy_exemption_expiry(
                op(11),
                &system_snap(),
                assertion,
                policy(),
                at(EXPIRY_DEADLINE + 30),
            )
            .unwrap(),
            SpaceCloudMigrationOutcome::NoChange
        );
        assert_eq!(agg.generation(), u64::MAX);
    }

    /// QA biên cực trị thời gian: `held_at = i64::MIN` hết hạn
    /// đúng `MIN + TTL`; deadline đúng `i64::MAX - 1` ghi được với
    /// cửa sổ một giây; deadline vượt `i64::MAX` so trên `i128`
    /// nên chưa tới hạn chứ không tràn/tới hạn giả.
    #[test]
    fn qa_expiry_held_at_time_extremes_min_and_beyond_max() {
        use SpaceCloudMigrationError as E;
        let ttl = crate::cto_policy::MIGRATION_COPY_EXEMPTION_TTL_SECS;
        // Đầu miền: genesis/begin tại MIN, held_at = MIN.
        let source = source_conn();
        let dest = dest_conn();
        let mut agg =
            SpaceCloudStorage::create(op(0), space(), owner(), &source, at(i64::MIN)).unwrap();
        let mut parts = begin_parts(op(1), &source, &dest, i64::MIN + 1000);
        parts.reauth.observed_at = at(i64::MIN);
        parts.reauth.valid_until = at(i64::MIN + 100);
        parts.inventory.observed_at = at(i64::MIN);
        parts.inventory.valid_until = at(i64::MIN + 100);
        parts.free.observed_at = at(i64::MIN);
        parts.free.valid_until = at(i64::MIN + 100);
        begin_with_parts(
            &mut agg,
            op(1),
            mig(1),
            &manual_snap(),
            parts,
            &source,
            &dest,
            i64::MIN,
        )
        .unwrap();
        let deadline = i64::MIN + ttl;
        let mut assertion = expiry_assertion(op(10), &agg, deadline - 1);
        assertion.held_at = at(i64::MIN);
        assert_eq!(
            agg.observe_copy_exemption_expiry(
                op(10),
                &system_snap(),
                assertion,
                policy(),
                at(deadline - 1),
            ),
            Err(E::ObservationMismatch)
        );
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Copying);
        let mut assertion = expiry_assertion(op(10), &agg, deadline);
        assertion.held_at = at(i64::MIN);
        assert!(matches!(
            agg.observe_copy_exemption_expiry(
                op(10),
                &system_snap(),
                assertion,
                policy(),
                at(deadline),
            )
            .unwrap(),
            SpaceCloudMigrationOutcome::Applied { .. }
        ));
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::FailedCleanupPending);

        // Deadline đúng MAX - 1: cửa sổ [MAX - 1, MAX) một giây.
        let source = source_conn();
        let dest = dest_conn();
        let begin_now = i64::MAX - 1 - ttl;
        let mut agg =
            SpaceCloudStorage::create(op(0), space(), owner(), &source, at(begin_now - 1000))
                .unwrap();
        let parts = begin_parts(op(1), &source, &dest, begin_now);
        begin_with_parts(
            &mut agg,
            op(1),
            mig(1),
            &manual_snap(),
            parts,
            &source,
            &dest,
            begin_now,
        )
        .unwrap();
        let mut assertion = expiry_assertion(op(10), &agg, i64::MAX - 101);
        assertion.held_at = at(begin_now);
        assertion.observed_at = at(i64::MAX - 1);
        assertion.valid_until = at(i64::MAX);
        assert!(matches!(
            agg.observe_copy_exemption_expiry(
                op(10),
                &system_snap(),
                assertion,
                policy(),
                at(i64::MAX - 1),
            )
            .unwrap(),
            SpaceCloudMigrationOutcome::Applied { .. }
        ));
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::FailedCleanupPending);
        assert!(agg.cleanup_obligation().is_some());

        // Deadline ngoài miền: held_at sát MAX chưa tới hạn tại
        // MAX - 1; held_at = MAX ngoài khoảng bind bị từ chối;
        // định danh dùng lại cho hủy tại MAX được.
        let source = source_conn();
        let dest = dest_conn();
        let mut agg =
            SpaceCloudStorage::create(op(0), space(), owner(), &source, at(i64::MAX - 1000))
                .unwrap();
        let begin_now = i64::MAX - 500;
        let parts = begin_parts(op(1), &source, &dest, begin_now);
        begin_with_parts(
            &mut agg,
            op(1),
            mig(1),
            &manual_snap(),
            parts,
            &source,
            &dest,
            begin_now,
        )
        .unwrap();
        let generation = agg.generation();
        let mut assertion = expiry_assertion(op(10), &agg, i64::MAX - 101);
        assertion.held_at = at(i64::MAX);
        assertion.observed_at = at(i64::MAX - 1);
        assertion.valid_until = at(i64::MAX);
        assert_eq!(
            agg.observe_copy_exemption_expiry(
                op(10),
                &system_snap(),
                assertion,
                policy(),
                at(i64::MAX - 1),
            ),
            Err(E::AssertionMismatch)
        );
        let mut assertion = expiry_assertion(op(10), &agg, i64::MAX - 101);
        assertion.held_at = at(begin_now);
        assertion.observed_at = at(i64::MAX - 1);
        assertion.valid_until = at(i64::MAX);
        assert_eq!(
            agg.observe_copy_exemption_expiry(
                op(10),
                &system_snap(),
                assertion,
                policy(),
                at(i64::MAX - 1),
            ),
            Err(E::ObservationMismatch)
        );
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::Copying);
        assert_eq!(agg.generation(), generation);
        agg.abort(
            op(10),
            mig(1),
            &system_snap(),
            MigrationAborter::System,
            policy(),
            at(i64::MAX),
        )
        .unwrap();
        assert_eq!(agg.phase(), SpaceCloudMigrationPhase::AbortedCleanupPending);
    }
}
