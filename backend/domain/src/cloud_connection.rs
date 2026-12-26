//! Kết nối cloud của chủ space (FR-11, trạng thái FR-12, ngắt kết nối
//! §4.4): aggregate [`AccountCloudConnection`] sở hữu đúng một câu hỏi —
//! kết nối cloud nào của chủ đang phục vụ được, suy giảm, mất ủy quyền
//! hay đã bị chủ ngắt — và phát hiệu ứng khóa/mở khóa space cho tầng gọi
//! thực thi cùng giao dịch. AC-38/51/57 là phạm vi chính; AC-36/54/55
//! chỉ là biên liên quan, module này **không** tuyên bố các AC đó đạt.
//! OAuth thật, lưu token phía broker, DB/HTTP/push/email, quota/giá và
//! mật mã đều ngoài phạm vi (không mật mã sản phẩm trước G2).
//!
//! Domain **cấm** nhận token/mã OAuth, email/tên tài khoản provider hay
//! đường dẫn provider vào aggregate, bản ghi, hiệu ứng, lỗi hay log:
//! tài khoản provider và tập phạm vi OAuth chỉ xuất hiện dưới dạng định
//! danh mờ phía server ([`ProviderAccountRefId`],
//! [`OAuthScopeBindingId`]). Token refresh do broker giữ ngoài domain;
//! hiệu ứng [`CloudConnectionEffect::DestroyStoredRefreshToken`] chỉ là
//! nghĩa vụ broker hủy vật liệu đã lưu, không mang vật liệu nào.
//!
//! # Cặp đích bất biến và trạng thái đóng
//!
//! Aggregate giữ cặp bất biến ([`CloudConnectionId`] đích của grant
//! §4.4, [`StorageConnectionId`] đích của upload) không bao giờ ghép lại
//! với đối tác khác, cùng chủ, loại provider,
//! [`ProviderAccountRefId`] và [`OAuthScopeBindingId`] bất biến. Trạng
//! thái đóng, không terminal: `Connected`; `Degraded { since }` (vẫn
//! phục vụ); `AuthorizationLost { since, cause }` với nguyên nhân đóng
//! `RevokedAtProvider`/`RefreshTokenInvalid`; `DisconnectedByOwner
//! { since }`. Truy vấn phục vụ
//! ([`AccountCloudConnection::serving_state`]) đóng ba giá trị
//! `Usable`/`UsableDegraded`/`LockedCloud`, không biến thể không rõ:
//! suy giảm vẫn phục vụ, mất ủy quyền/đã ngắt khóa cloud.
//!
//! # Chuyển trạng thái đóng
//!
//! - [`AccountCloudConnection::create`][]: genesis `Connected`,
//!   `generation` 1, chỉ từ [`VerifiedCloudConnectAssertion`] khẳng định
//!   broker đã xong OAuth + lưu token phía broker; chủ `Active`, thiết
//!   bị chính tin cậy, provider đóng `GoogleDrive`/`OneDrive`
//!   (`Unknown` bị từ chối). Genesis ghi thao tác cuối loại tạo; tầng gọi
//!   audit genesis cùng giao dịch, domain không phát hiệu ứng genesis.
//! - [`AccountCloudConnection::observe_broker_health`][]: đường hệ thống
//!   nội bộ, **cấm endpoint người dùng**, kết luận đóng
//!   `Healthy`/`RefreshFailing`/`AuthorizationRevoked`/
//!   `RefreshTokenInvalid`/`Unknown`. `Connected` + `RefreshFailing` →
//!   `Degraded`; `Degraded` + `Healthy` → `Connected`;
//!   `Connected`|`Degraded` + thu hồi/token không hợp lệ →
//!   `AuthorizationLost` đúng nguyên nhân; cùng kết luận với trạng thái
//!   hiện tại là `NoChange` **có ghi bản ghi** (tăng `generation`, tiến
//!   mốc sự kiện), không hiệu ứng/thông báo lại; `Unknown` bị từ chối
//!   ở bước pha (sau thử lại/gắn kết/cửa sổ) không đổi trạng thái;
//!   `Healthy`/`RefreshFailing` trên
//!   `AuthorizationLost`/`DisconnectedByOwner` bị từ chối (bằng chứng
//!   cũ/sai pha — không tự hồi sinh), trừ thử lại exact thao tác cuối.
//!   Nguyên nhân mất ủy quyền khác nguyên nhân đã ghi cũng sai pha,
//!   không ghi đè nguyên nhân/`since`.
//! - [`AccountCloudConnection::disconnect`][]: từ
//!   `Connected`|`Degraded`|`AuthorizationLost` →
//!   `DisconnectedByOwner`, **chỉ** qua grant §4.4 `DisconnectCloud`
//!   exact kết nối này (đích suy từ grant, không tham số đích tự do),
//!   đúng tài khoản, `device_id` thiết bị chính trong ảnh chụp, phương
//!   thức mật khẩu két/sinh trắc tập hiện tại, nghĩa vụ rỗng, cờ thử
//!   lại đổi email `false`, UUID grant trùng thao tác, cửa sổ chứa
//!   `now` không vượt trần nhỏ hơn trong hai trần chính sách.
//! - [`AccountCloudConnection::reconnect`][]: từ
//!   `Degraded`|`AuthorizationLost`|`DisconnectedByOwner` →
//!   `Connected`, chỉ từ khẳng định broker gắn exact mọi trục bất biến
//!   kèm thiết bị chính, thao tác, `expected_generation`, cửa sổ; lệch
//!   tài khoản provider/phạm vi OAuth bị từ chối toàn bộ, không mở khóa
//!   một phần. `Connected` + kết nối lại là sai pha trừ thử lại exact.
//!
//! # Hiệu ứng đóng, thứ tự cố định, đúng một lần
//!
//! Vào `Degraded`: `Audit(RefreshFailing)`,
//! `NotifyOwner(ReconnectAdvised)` — đúng một lần mỗi đợt suy giảm, đợt
//! mới sau khôi phục mới thông báo lại. `Degraded` → `Connected` qua
//! sức khỏe: `Audit(Recovered)`, không thông báo. Vào
//! `AuthorizationLost`: `Audit(AuthorizationLost)`,
//! `LockSpacesUsingConnection`, `DestroyStoredRefreshToken`,
//! `NotifyOwner(ConnectionLost)`. Ngắt bởi chủ:
//! `Audit(DisconnectedByOwner)`, `LockSpacesUsingConnection`,
//! `DestroyStoredRefreshToken`,
//! `NotifyOwnerSecurityEvent(DisconnectedByOwner)`. Kết nối lại:
//! `Audit(Reconnected)`, `UnlockSpacesUsingConnection`,
//! `NotifyOwner(ConnectionRestored)`. Khóa/mở khóa là nghĩa vụ tầng gọi
//! áp vòng đời ([`crate::lifecycle`]) trong cùng giao dịch cho chỉ
//! những space còn gắn cặp đích của kết nối này và ở pha khóa được
//! (`Deleted`/`DeletePendingProvider` không liệt kê, xem mục Bất biến
//! phía tầng gọi); audit/thông báo từng space do vòng đời phát,
//! không trùng với audit/thông báo chủ ở đây. Riêng
//! `UnlockSpacesUsingConnection` khi kết nối lại từ `Degraded` không
//! tự nó cho phép gỡ khóa: tầng gọi chỉ mint bằng chứng `Restored`/gỡ
//! khóa khi không còn lý do quota/chính sách khác, không gỡ mù theo
//! hiệu ứng (khóa vòng đời là bool gộp cloud/quota/chính sách).
//! Phi-hiệu-ứng tường minh:
//! không xóa đối tượng cloud, không đụng sao lưu két FR-13, không hủy
//! lời mời/thiết bị/passkey/gói.
//!
//! # Thứ tự kiểm cố định
//!
//! Mọi mutation kiểm đúng thứ tự: chính sách dương → đồng hồ đơn điệu
//! (`now` không trước mốc sự kiện cuối, kể cả thử lại) → ảnh chụp khớp
//! aggregate → thẩm quyền đường (chủ `Active` + thiết bị chính cho
//! tạo/ngắt/kết nối lại; sức khỏe là đường hệ thống nội bộ chấp nhận
//! `Active`|`Inactive`, `Unknown` fail-closed) → nhận diện thử
//! lại/xung đột → gắn kết exact grant/khẳng định/bằng chứng **trước**
//! cửa sổ → độ dài cửa sổ checked không vượt trần chính sách →
//! `observed_at <= now < valid_until` và không quan sát trước mốc sự
//! kiện cuối → pha trạng thái. Kết luận sức khỏe `Unknown` cũng chỉ bị
//! từ chối ở bước pha cuối này, sau nhận diện thử lại/xung đột + gắn
//! kết + cửa sổ: thử lại cùng operation-id khác trục trả
//! `OperationConflict`, bằng chứng lệch gắn kết/cửa sổ trả lỗi gắn
//! kết/cửa sổ trước, và `Unknown` qua được các bước trước vẫn bị từ
//! chối không đổi trạng thái/không hiệu ứng. `generation`/độ dài cửa
//! sổ đều checked, tràn fail-closed. [`CloudConnectionPolicy`] truyền
//! tường minh, không `Default`; trần áp khẳng định/sức khỏe/grant
//! không vượt [`crate::cto_policy::PROVIDER_ASSERTION_WINDOW_SECS`]
//! 900 giây (constructor `CloudConnectionPolicy::cto()`, `validate`
//! ở mọi mutation kể cả thử lại exact), riêng grant lấy trần nhỏ
//! hơn với [`crate::sensitive_action::SensitiveActionPolicy`].
//!
//! # Idempotency và ngoại lệ tiêu hao thứ tư
//!
//! Mọi mutation mang [`CloudConnectionOperationId`]; aggregate nhớ một
//! thao tác cuối + fingerprint đóng mọi trục (loại, chủ thể/thiết
//! bị/phương thức grant hoặc kết luận sức khỏe, cặp định danh,
//! provider/tham chiếu/phạm vi, trạng thái kết quả kỳ vọng,
//! `generation` kết quả). Thử lại exact còn là thao tác cuối nhận
//! `AlreadyApplied` (hoặc `NoChange` nếu lần đầu là `NoChange`), không
//! hiệu ứng, chỉ sau ảnh chụp hiện tại + grant/khẳng định/bằng chứng
//! tươi đúng mọi trục (khẳng định/bằng chứng tươi mang
//! `expected_generation` bằng `generation` hiện tại); khác trục là
//! xung đột. Tầng gọi khử trùng lặp vĩnh viễn `(account_id, UUID)`
//! chặn A-B-A trước khi mint và không tái dùng UUID giữa các không
//! gian định danh thao tác cùng tài khoản. Bằng chứng đã trình bị cháy
//! kể cả khi bị từ chối; bị từ chối không tiêu hao định danh thao tác,
//! thử lại tươi cùng UUID được. Ngoại lệ tiêu hao thứ tư (trong năm
//! ngoại lệ; thứ năm là tắt sao lưu két FR-13
//! [`crate::vault_backup`]): thử lại ngắt
//! exact còn là thao tác cuối trình grant tươi cùng UUID nhận
//! `AlreadyApplied` không tiêu hao lại [`crate::ids::SensitiveOperationId`], không
//! hiệu ứng (đồng bộ ở [`crate::ids`],
//! [`crate::sensitive_action`] và doc crate).
//!
//! Khẳng định/bằng chứng sức khỏe mang `expected_generation`, lệch là
//! `SnapshotMismatch`; quan sát trước mốc sự kiện cuối bị từ chối kể cả
//! cùng giây nhưng lệch `generation` (bằng chứng cũ không hồi sinh
//! trạng thái).
//!
//! # Dựng lại từ bản ghi
//!
//! [`AccountCloudConnection::to_record`]/
//! `AccountCloudConnection::rehydrate` đối chiếu hàng rào kỳ vọng độc
//! lập [`ExpectedCloudConnectionBinding`] suy từ hàng kết nối + sổ
//! broker trong CSDL (tài khoản, cặp định danh, provider, tham chiếu,
//! phạm vi, `generation`), không chép từ bản ghi/request. Bản ghi bất
//! khả thi fail-closed: `generation` 0, `since` trước `created_at`/sau
//! mốc sự kiện cuối, `Connected` mang `since`/nguyên nhân, cặp (trạng
//! thái, loại thao tác cuối, kết quả ghi) không đạt được, fingerprint
//! lệch trục bất biến, `generation` kết quả của fingerprint khác
//! `generation` bản ghi, sàn `generation` dưới số lần ghi tối thiểu
//! suy từ lịch sử đã ghi. Thao tác cuối đã ghi chính là lần ghi tạo
//! `generation` hiện tại nên hai giá trị đó phải bằng nhau exact:
//! `generation` bản ghi cao hơn fingerprint không được chấp nhận chỉ
//! vì nằm trên sàn. Equality đó làm sàn xét đúng `generation` của
//! thao tác cuối và không lách được bằng cách nâng `generation` bản
//! ghi (ví dụ khôi phục `Healthy`/`Reconnect`/`NoChange` sau khi đã
//! vào trạng thái với fingerprint kết quả 2 vẫn bất khả thi dù bản
//! ghi khai `generation` 10); dựng lại vẫn không chứng minh toàn bộ
//! lịch sử ngoài các nhất quán đó.
//!
//! Đích tiêu thụ khử trùng lặp: sổ
//! [`crate::operation_ledger::AccountOperationLedger`] của tài
//! khoản, họ `CloudConnection` (ngắt cặp `DisconnectCloud`; sức
//! khỏe `NoChange` có ghi bản ghi cũng ghi sổ) — tra trước thao
//! tác, ghi sau kết cục đã ghi trong cùng giao dịch; ngoại lệ ngắt
//! exact trình grant tươi nhận `ExactRetry` từ sổ, không ghi lại.
//! Module này không đổi hành vi/API vì đích đó.
//!
//! # Bất biến phía tầng gọi
//!
//! Mọi giá trị thẩm quyền (ảnh chụp, độ tin cậy thiết bị qua
//! [`crate::device_registry::AccountDeviceRegistry::trust_state`] là
//! nguồn duy nhất, hạn chế, `now`, hàng rào kỳ vọng) suy từ CSDL/server
//! cùng giao dịch, không từ request/đồng hồ khách; phiên chỉ-OTP không
//! bao giờ thành thiết bị chính. Ghi CAS `generation` + audit + outbox
//! kèm khóa/mở khóa space và nghĩa vụ broker trong một giao dịch: chỉ
//! liệt kê trong giao dịch những space còn gắn cặp đích
//! (`CloudConnectionId`, `StorageConnectionId`) của kết nối này và ở
//! pha vòng đời khóa được, một space trong danh sách lỗi hủy toàn bộ.
//! Space `Deleted`/`DeletePendingProvider` không liệt kê cho khóa lẫn
//! mở khóa: quyền đã bị chặn sẵn ở các pha đó và vòng đời từ chối
//! đặt/gỡ khóa ở đó, nên đưa vào chỉ làm hỏng giao dịch chứ không
//! thêm bảo vệ. Không liệt kê không hủy nghĩa vụ xóa provider đang
//! chờ của `DeletePendingProvider`: `DestroyStoredRefreshToken` khi
//! mất ủy quyền/ngắt có thể làm tác vụ xóa provider đó mất ủy quyền
//! truy cập provider và không tiến triển/xác nhận xóa được nữa; tầng
//! gọi/broker phải giữ tác vụ ở trạng thái chờ (không tuyên bố
//! `Deleted`, không bỏ nghĩa vụ) tới khi có ủy quyền hợp lệ trở lại
//! hoặc đường xóa thay thế được chốt, và không để hủy token kết nối
//! âm thầm nuốt token giữ riêng cho xóa provider nếu broker dùng
//! chung vật liệu. Kết nối lại từ `Degraded` vẫn phát
//! `UnlockSpacesUsingConnection` dù suy giảm chưa từng khóa space vì
//! cloud; vì khóa vòng đời là một bool gộp cloud/quota/chính sách,
//! tầng gọi không gỡ mù theo hiệu ứng: chỉ mint bằng chứng `Restored`
//! và gỡ khóa cho từng space khi đã kiểm tra trong cùng giao dịch
//! không còn lý do quota/chính sách nào khác giữ khóa, còn lý do
//! khác thì giữ nguyên khóa. Người nhận thông báo chốt lúc sự kiện,
//! khử trùng lặp thông báo chủ theo (kết nối, thao tác, loại). CSDL
//! duy nhất cặp
//! (`CloudConnectionId`, `StorageConnectionId`) 1-1 vĩnh viễn và một
//! kết nối hiệu lực mỗi (tài khoản, provider, `ProviderAccountRefId`);
//! định danh sinh CSPRNG phía server, không nhận từ request, không tái
//! dùng sau ngắt. Chỉ mint khẳng định sau khi broker xác minh thật
//! (rủi ro tồn dư: domain không tự thẩm định OAuth/token, tầng gọi
//! mint sai là kết nối giả — aggregate chỉ kiểm gắn kết/cửa sổ/pha);
//! broker vẫn tự kiểm ủy quyền từng thao tác ở G1. Token của một lần
//! tạo/kết nối lại chỉ được **dàn dựng** (staged) phía broker trước
//! khi trình khẳng định: không kích hoạt/thay thế token đang hiệu lực
//! của kết nối trước khi domain chấp nhận + giao dịch commit, và
//! khẳng định bị từ chối (transplant tài khoản provider/phạm vi, sai
//! pha, hết cửa sổ, chờ đổi email…) thì broker hủy token đã dàn dựng
//! đó — từ chối ở domain không tự hoàn tác vật liệu broker đã lưu, và
//! token tài khoản khác không được âm thầm thay token đang phục vụ
//! trong lúc trạng thái domain giữ nguyên. Ngược lại
//! `DestroyStoredRefreshToken` phải idempotent phía broker: ngắt từ
//! `AuthorizationLost` phát lại nghĩa vụ hủy/khóa đã phát khi mất ủy
//! quyền, hủy lần hai trên vật liệu đã hủy là thành công không hiệu
//! ứng phụ, không làm hỏng giao dịch ngắt. Upload/tạo
//! space/chuyển chủ suy sẵn sàng đích từ trạng thái aggregate
//! `Usable`|`UsableDegraded` + cặp đích khớp chủ
//! ([`AccountCloudConnection::destination_serving_state`]), không
//! boolean tự khai. Rate-limit endpoint tạo/ngắt/kết nối lại/nộp bằng
//! chứng; sức khỏe chỉ nộp khi phân loại đổi. Aggregate/bản ghi/khẳng
//! định/bằng chứng/hiệu ứng/kết cục/fingerprint không
//! `Clone`/`Copy`/`Default`/`Serialize`, `Debug` che toàn bộ (aggregate
//! chỉ tên kiểu + `generation`), lỗi ra ngoài chỉ `public_code` generic
//! duy nhất `cloud.connection_not_available`.
//!
//! # Điểm chờ Smith, đóng fail-closed
//!
//! Chỉ `GoogleDrive`/`OneDrive` (iCloud O13/S3, cloud ứng dụng
//! O11/O12 + đồng ý trả phí chưa chốt); phạm vi kết nối lại exact (rộng
//! hơn/tương đương chờ G1); `Degraded` vẫn phục vụ, ngưỡng/phân loại
//! suy giảm thuộc broker/S1-S2 — domain không đếm lỗi, không tự khóa
//! theo thời gian; tạo/kết nối lại chỉ thiết bị chính (thiết bị phụ chờ
//! Smith); chờ đổi email mất email cũ: ngắt kiểm trục khởi tạo lúc
//! tiêu thụ grant (phía khởi tạo chặn, thiết bị chính khác qua), còn
//! tạo/kết nối lại chặn fail-closed chờ Smith; tập người nhận/nội dung
//! thông báo chờ Smith, khôi phục qua sức khỏe không thông báo; đóng
//! tài khoản không chuyển trạng thái ở aggregate này, token giữ
//! riêng/`CloudDeletionTask` 7/30 ngày nay thuộc aggregate
//! [`crate::account_closure`] sở hữu (hủy token kết nối không tham
//! chiếu ngay lúc đóng, kết nối tham chiếu chỉ hủy khi nghĩa vụ chờ
//! cuối terminal, đúng một lần; vật liệu broker dùng chung chỉ hủy
//! khi cả vòng đời lẫn aggregate đóng tài khoản hết nghĩa vụ trên kết
//! nối đó), diễn giải mốc 30 ngày từ `closed_at` không gia hạn chờ
//! Smith; thu hồi
//! access token proxy G1/G2 chỉ là nghĩa vụ broker hủy vật liệu; giá
//! trị trần cửa sổ đã chốt CTO 900 giây (xem [`CloudConnectionPolicy`]).
//!
//!
//! Liên aggregate chuyển cloud FR-12
//! ([`crate::space_cloud_migration::SpaceCloudStorage`]): cặp đích
//! bất biến + [`AccountCloudConnection::destination_serving_state`]
//! của aggregate này là nguồn duy nhất cho sẵn sàng nguồn/đích khi
//! bắt đầu/commit/quan sát chuyển chủ; nguồn suy giảm kích hoạt
//! đường tự động (đồng ý dự phòng exact), nguồn/đích mất ủy quyền
//! giữa lần chuyển đưa lần chuyển vào chờ dọn bản đích dở không đổi
//! con trỏ, và `referenced_connections` của aggregate chuyển giữ
//! kết nối nguồn + đích khỏi hủy vật liệu broker khi còn tham
//! chiếu. Ngắt kết nối đang được tham chiếu phải qua cùng giao dịch
//! với quan sát mất ủy quyền của lần chuyển, không ngắt mù.
//! ```compile_fail
//! use duovault_domain::cloud_connection::AccountCloudConnection;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<AccountCloudConnection>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::cloud_connection::AccountCloudConnectionRecord;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<AccountCloudConnectionRecord>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::cloud_connection::VerifiedCloudConnectAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VerifiedCloudConnectAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::cloud_connection::VerifiedBrokerHealthEvidence;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VerifiedBrokerHealthEvidence>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::cloud_connection::CloudConnectionEffect;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<CloudConnectionEffect>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::cloud_connection::CloudConnectionOutcome;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<CloudConnectionOutcome>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::cloud_connection::CloudConnectionOperationFingerprint;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<CloudConnectionOperationFingerprint>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::cloud_connection::AccountCloudConnection;
//! fn needs_copy<T: Copy>() {}
//! needs_copy::<AccountCloudConnection>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::cloud_connection::CloudConnectionSnapshot;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<CloudConnectionSnapshot>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::cloud_connection::AccountCloudConnection;
//! let _connection = AccountCloudConnection::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::cloud_connection::AccountCloudConnectionRecord;
//! let _record = AccountCloudConnectionRecord::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::cloud_connection::VerifiedCloudConnectAssertion;
//! let _assertion = VerifiedCloudConnectAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::cloud_connection::VerifiedBrokerHealthEvidence;
//! let _evidence = VerifiedBrokerHealthEvidence::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::cloud_connection::CloudConnectionEffect;
//! let _effect = CloudConnectionEffect::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::cloud_connection::CloudConnectionOutcome;
//! let _outcome = CloudConnectionOutcome::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::cloud_connection::CloudConnectionOperationFingerprint;
//! let _fingerprint = CloudConnectionOperationFingerprint::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::cloud_connection::CloudConnectionSnapshot;
//! let _snapshot = CloudConnectionSnapshot::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::cloud_connection::CloudConnectionPolicy;
//! let _policy = CloudConnectionPolicy::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::cloud_connection::AccountCloudConnection;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<AccountCloudConnection>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::cloud_connection::AccountCloudConnectionRecord;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<AccountCloudConnectionRecord>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::cloud_connection::VerifiedCloudConnectAssertion;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<VerifiedCloudConnectAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::cloud_connection::VerifiedBrokerHealthEvidence;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<VerifiedBrokerHealthEvidence>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::cloud_connection::CloudConnectionEffect;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<CloudConnectionEffect>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::cloud_connection::CloudConnectionOutcome;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<CloudConnectionOutcome>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::cloud_connection::CloudConnectionOperationFingerprint;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<CloudConnectionOperationFingerprint>();
//! ```
//!
//! # Tripwire visibility `rehydrate`/`from_storage` đã thu hẹp
//!
//! `AccountCloudConnectionRecord::from_storage` (arity 13),
//! `AccountCloudConnection::rehydrate` (arity 2)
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
//! use duovault_domain::cloud_connection::AccountCloudConnectionRecord;
//! let _ = AccountCloudConnectionRecord::from_storage(
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(),
//! );
//! ```
//!
//! ```compile_fail
//! use duovault_domain::cloud_connection::AccountCloudConnection;
//! let _ = AccountCloudConnection::rehydrate(todo!(), todo!());
//! ```
//!
//! # Tripwire visibility mint đã thu hẹp (đợt narrow 48 hàm, Tier B)
//!
//! `VerifiedBrokerHealthEvidence::from_server_verification` đã thu
//! xuống `pub(crate)`: caller hợp lệ ngoài crate hiện không có; chỉ nội
//! bộ domain (gồm domain test) gọi. Không blanket-seal, không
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
//! Residual: `VerifiedCloudConnectAssertion::from_server_verification`
//! vẫn `pub` (caller ngoài crate), không thuộc đợt narrow này.
//!
//! ```compile_fail
//! let _ = duovault_domain::cloud_connection::VerifiedBrokerHealthEvidence::from_server_verification;
//! ```

use std::fmt;

use thiserror::Error;

use crate::ids::{
    AccountId, CloudConnectionId, CloudConnectionOperationId, DeviceId, OAuthScopeBindingId,
    ProviderAccountRefId, StorageConnectionId,
};
use crate::invite::UnixSeconds;
use crate::lease::AccountState;
use crate::sensitive_action::{
    AccountRestriction, DeviceTrustState, GrantSessionBinding, ReauthenticationMethod,
    SensitiveAction, SensitiveActionDenial, SensitiveActionGrant, SensitiveActionPolicy,
    check_restriction_at_consume,
};

const PUBLIC_CODE: &str = "cloud.connection_not_available";

macro_rules! redacted_debug {
    ($($name:ident),+ $(,)?) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    )+};
}

/// Getter của năm trục gắn kết bất biến dùng chung giữa khẳng định,
/// bằng chứng sức khỏe, aggregate và bản ghi lưu trữ: một nguồn duy
/// nhất để các phía không lệch nhau. Định nghĩa trường vẫn tường minh
/// ở từng struct; chữ ký/`must_use`/`const` giữ nguyên như getter viết
/// tay.
macro_rules! binding_getters {
    ($($name:ident),+ $(,)?) => {$(
        impl $name {
            #[must_use]
            pub const fn cloud_connection_id(&self) -> CloudConnectionId {
                self.cloud_connection_id
            }

            #[must_use]
            pub const fn storage_connection_id(&self) -> StorageConnectionId {
                self.storage_connection_id
            }

            #[must_use]
            pub const fn provider(&self) -> CloudProvider {
                self.provider
            }

            #[must_use]
            pub const fn provider_account_ref(&self) -> ProviderAccountRefId {
                self.provider_account_ref
            }

            #[must_use]
            pub const fn oauth_scope_binding(&self) -> OAuthScopeBindingId {
                self.oauth_scope_binding
            }
        }
    )+};
}

/// Chính sách cửa sổ khẳng định/bằng chứng/grant do tầng gọi truyền
/// tường minh: trần độ dài cửa sổ (giây) của khẳng định provider/
/// sức khỏe/grant dùng chung một trường, đã chốt
/// [`crate::cto_policy::PROVIDER_ASSERTION_WINDOW_SECS`] 900 giây
/// (CTO-AUTH-01; constructor `CloudConnectionPolicy::cto()`), không
/// `Default`. Mọi mutation kiểm `1..=900` đầu tiên (`validate`),
/// phủ struct-literal/gán lại trường `pub`/thử lại exact. Trần này
/// phối hợp với trần [`SensitiveActionPolicy`] ở grant ngắt: cửa sổ
/// grant phải qua cả hai nên trần hiệu dụng là trần nhỏ hơn.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CloudConnectionPolicy {
    pub max_assertion_window_secs: i64,
}

impl CloudConnectionPolicy {
    fn validate(self) -> Result<(), CloudConnectionError> {
        if self.max_assertion_window_secs <= 0
            || self.max_assertion_window_secs > crate::cto_policy::PROVIDER_ASSERTION_WINDOW_SECS
        {
            return Err(CloudConnectionError::InvalidPolicy);
        }
        Ok(())
    }
}

/// Loại provider cloud đóng. Chỉ hai provider đã chốt; `Unknown` là
/// đầu vào không khẳng định được và luôn bị từ chối fail-closed
/// (iCloud/cloud ứng dụng chờ Smith, không có biến thể ở đây).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum CloudProvider {
    GoogleDrive,
    OneDrive,
    Unknown,
}

/// Nguyên nhân đóng của mất ủy quyền cloud.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthorizationLostCause {
    /// Chủ thu hồi ủy quyền tại provider.
    RevokedAtProvider,
    /// Refresh token phía broker không còn hợp lệ.
    RefreshTokenInvalid,
}

/// Trạng thái đóng của kết nối cloud, không terminal: mọi trạng thái
/// đều kết nối lại được bằng khẳng định broker exact (trừ `Connected`
/// đã phục vụ). `since` là mốc vào trạng thái hiện tại phía server.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum CloudConnectionState {
    Connected,
    /// Refresh đang lỗi theo phân loại broker nhưng vẫn phục vụ.
    Degraded {
        since: UnixSeconds,
    },
    AuthorizationLost {
        since: UnixSeconds,
        cause: AuthorizationLostCause,
    },
    DisconnectedByOwner {
        since: UnixSeconds,
    },
}

/// Loại trạng thái phẳng cho bản ghi lưu trữ: tách `since`/nguyên nhân
/// thành trường riêng để bản ghi hỏng (ví dụ `Connected` mang `since`)
/// biểu diễn được và bị `AccountCloudConnection::rehydrate` từ chối.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum CloudConnectionStateKind {
    Connected,
    Degraded,
    AuthorizationLost,
    DisconnectedByOwner,
}

/// Truy vấn phục vụ đóng, không biến thể không rõ: đích upload/tạo
/// space/chuyển chủ chỉ sẵn sàng ở `Usable`/`UsableDegraded`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum CloudServingState {
    Usable,
    UsableDegraded,
    LockedCloud,
}

/// Kết luận sức khỏe đóng do broker phân loại. Domain không đếm lỗi,
/// không tự đặt ngưỡng refresh lỗi/thời gian suy giảm/retry: phân loại
/// thuộc broker/S1-S2, domain chỉ áp chuyển trạng thái theo kết luận.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum BrokerHealthConclusion {
    Healthy,
    RefreshFailing,
    AuthorizationRevoked,
    RefreshTokenInvalid,
    /// Không phân loại được. Fail-closed: bị từ chối, không đổi trạng
    /// thái.
    Unknown,
}

/// Ảnh chụp thẩm quyền tại thời điểm xét, do server suy độc lập từ
/// hàng tài khoản/sổ thiết bị/hạn chế trong cùng giao dịch; không
/// trường nào lấy từ request hay chép từ bản ghi kết nối. Trường riêng
/// tư, không `Default`/`Clone`: `device_trust` chỉ suy qua
/// [`crate::device_registry::AccountDeviceRegistry::trust_state`],
/// phiên chỉ-OTP là `Untrusted` với `device_id` có thể `None`, không
/// bao giờ ánh xạ thành thiết bị chính.
pub struct CloudConnectionSnapshot {
    account_id: AccountId,
    account_state: AccountState,
    device_id: Option<DeviceId>,
    device_trust: DeviceTrustState,
    restriction: AccountRestriction,
}

impl CloudConnectionSnapshot {
    #[must_use]
    pub const fn new(
        account_id: AccountId,
        account_state: AccountState,
        device_id: Option<DeviceId>,
        device_trust: DeviceTrustState,
        restriction: AccountRestriction,
    ) -> Self {
        Self {
            account_id,
            account_state,
            device_id,
            device_trust,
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

    #[must_use]
    pub const fn restriction(&self) -> AccountRestriction {
        self.restriction
    }
}

/// Khẳng định kết nối cloud đã được **broker/server xác minh**: OAuth
/// đã xong và token đã lưu phía broker cho đúng tài khoản provider +
/// tập phạm vi mà hai định danh mờ đại diện, gắn chặt chủ/thiết bị
/// chính/cặp đích/provider/tham chiếu/phạm vi/thao tác/
/// `expected_generation` (0 khi tạo, `generation` hiện tại khi kết nối
/// lại/thử lại) trong cửa sổ `observed_at <= now < valid_until`.
///
/// Trường riêng tư, không `Clone`/`Copy`/`Serialize`, `Debug` đã che,
/// đường dựng duy nhất
/// [`VerifiedCloudConnectAssertion::from_server_verification`]. Không
/// chứa token/mã OAuth/email/tên tài khoản/đường dẫn provider. Khẳng
/// định tiêu hao theo giá trị khi trình, kể cả khi bị từ chối — không
/// trình lại cho kết nối/tài khoản provider khác.
pub struct VerifiedCloudConnectAssertion {
    account_id: AccountId,
    device_id: DeviceId,
    cloud_connection_id: CloudConnectionId,
    storage_connection_id: StorageConnectionId,
    provider: CloudProvider,
    provider_account_ref: ProviderAccountRefId,
    oauth_scope_binding: OAuthScopeBindingId,
    operation_id: CloudConnectionOperationId,
    expected_generation: u64,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedCloudConnectAssertion {
    /// Dựng khẳng định từ kết quả **broker/server đã xác minh** kết nối
    /// (OAuth + lưu token phía broker xong). Đây là khẳng định của tầng
    /// gọi, không phải kiểm chứng của domain: chỉ gọi sau xác minh thật
    /// ở broker, với `observed_at` là giờ server xác minh, không bao
    /// giờ từ cờ/bool máy khách. Rủi ro tồn dư: domain không tự thẩm
    /// định được OAuth/token; tầng gọi mint sai là kết nối giả —
    /// aggregate chỉ kiểm gắn kết exact, thẩm quyền chủ/thiết bị chính
    /// và cửa sổ. Broker vẫn tự kiểm ủy quyền từng thao tác ở G1.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn from_server_verification(
        account_id: AccountId,
        device_id: DeviceId,
        cloud_connection_id: CloudConnectionId,
        storage_connection_id: StorageConnectionId,
        provider: CloudProvider,
        provider_account_ref: ProviderAccountRefId,
        oauth_scope_binding: OAuthScopeBindingId,
        operation_id: CloudConnectionOperationId,
        expected_generation: u64,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            account_id,
            device_id,
            cloud_connection_id,
            storage_connection_id,
            provider,
            provider_account_ref,
            oauth_scope_binding,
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

    const fn binding(&self) -> InvariantBinding {
        InvariantBinding {
            owner: self.account_id,
            cloud_connection_id: self.cloud_connection_id,
            storage_connection_id: self.storage_connection_id,
            provider: self.provider,
            provider_account_ref: self.provider_account_ref,
            oauth_scope_binding: self.oauth_scope_binding,
        }
    }

    #[must_use]
    pub const fn operation_id(&self) -> CloudConnectionOperationId {
        self.operation_id
    }

    #[must_use]
    pub const fn expected_generation(&self) -> u64 {
        self.expected_generation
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

/// Bằng chứng sức khỏe broker đã xác minh phía server, gắn chặt
/// chủ/cặp đích/provider/tham chiếu/phạm vi/thao tác/
/// `expected_generation`/kết luận trong cửa sổ
/// `observed_at <= now < valid_until`. Đường nội bộ tin cậy: chỉ job/
/// flow broker phía server nộp khi phân loại đổi, cấm endpoint người
/// dùng. Trường riêng tư, không `Clone`/`Copy`/`Serialize`, `Debug` đã
/// che, tiêu hao theo giá trị kể cả khi bị từ chối. Không chứa token/
/// mã OAuth/email/tên tài khoản/đường dẫn provider.
pub struct VerifiedBrokerHealthEvidence {
    account_id: AccountId,
    cloud_connection_id: CloudConnectionId,
    storage_connection_id: StorageConnectionId,
    provider: CloudProvider,
    provider_account_ref: ProviderAccountRefId,
    oauth_scope_binding: OAuthScopeBindingId,
    operation_id: CloudConnectionOperationId,
    expected_generation: u64,
    conclusion: BrokerHealthConclusion,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedBrokerHealthEvidence {
    /// Dựng bằng chứng từ phân loại **broker/server đã xác minh**. Chỉ
    /// gọi sau khi broker thật sự phân loại sức khỏe refresh/ủy quyền
    /// của đúng kết nối này, `observed_at` là giờ server ghi nhận phân
    /// loại, không bao giờ từ request/đồng hồ khách/boolean tự khai.
    /// Rủi ro tồn dư: domain không tự thẩm định được phân loại; tầng
    /// gọi mint sai là trạng thái giả — aggregate chỉ kiểm gắn kết
    /// exact, `expected_generation`, cửa sổ và pha.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        account_id: AccountId,
        cloud_connection_id: CloudConnectionId,
        storage_connection_id: StorageConnectionId,
        provider: CloudProvider,
        provider_account_ref: ProviderAccountRefId,
        oauth_scope_binding: OAuthScopeBindingId,
        operation_id: CloudConnectionOperationId,
        expected_generation: u64,
        conclusion: BrokerHealthConclusion,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            account_id,
            cloud_connection_id,
            storage_connection_id,
            provider,
            provider_account_ref,
            oauth_scope_binding,
            operation_id,
            expected_generation,
            conclusion,
            observed_at,
            valid_until,
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    const fn binding(&self) -> InvariantBinding {
        InvariantBinding {
            owner: self.account_id,
            cloud_connection_id: self.cloud_connection_id,
            storage_connection_id: self.storage_connection_id,
            provider: self.provider,
            provider_account_ref: self.provider_account_ref,
            oauth_scope_binding: self.oauth_scope_binding,
        }
    }

    #[must_use]
    pub const fn operation_id(&self) -> CloudConnectionOperationId {
        self.operation_id
    }

    #[must_use]
    pub const fn expected_generation(&self) -> u64 {
        self.expected_generation
    }

    #[must_use]
    pub const fn conclusion(&self) -> BrokerHealthConclusion {
        self.conclusion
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

/// Loại sự kiện audit của kết nối cloud. Không mang token/email/tên
/// tài khoản/đường dẫn provider.
/// Đích tiêu thụ là sổ nhật ký bảo mật cấp tài khoản
/// [`crate::account_audit_log::AccountAuditLog`]: tầng gọi mint khẳng
/// định append từ kết cục `Applied` phát hiệu ứng audit này trong
/// cùng giao dịch, actor/chủ thể/mốc của chính thao tác nguồn.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum CloudConnectionAuditKind {
    RefreshFailing,
    Recovered,
    AuthorizationLost,
    DisconnectedByOwner,
    Reconnected,
}

/// Loại thông báo cho chủ kết nối. Người nhận/nội dung cụ thể do outbox
/// tầng gọi chốt lúc sự kiện; tập người nhận chờ Smith. Đích tiêu
/// thụ giao push/email là sổ
/// [`crate::notification_delivery::NotificationDelivery`], mỗi
/// người nhận × kênh một bản ghi giao.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum CloudConnectionNotificationKind {
    ReconnectAdvised,
    ConnectionLost,
    DisconnectedByOwner,
    ConnectionRestored,
}

/// Hiệu ứng tầng gọi phải thực thi đúng một lần, cùng giao dịch/CAS
/// `generation`, theo đúng thứ tự phát ra (thứ tự đóng ở doc module).
/// Enum đóng, không token/mã OAuth/email/tên tài khoản/đường dẫn
/// provider. Phi-hiệu-ứng tường minh: không biến thể nào xóa đối tượng
/// cloud, đụng sao lưu két FR-13 hay hủy lời mời/thiết bị/passkey/gói.
#[derive(PartialEq, Eq)]
pub enum CloudConnectionEffect {
    Audit(CloudConnectionAuditKind),
    NotifyOwner(CloudConnectionNotificationKind),
    /// Cảnh báo sự kiện bảo mật cho chủ (ngắt kết nối bởi chủ, AC-51).
    NotifyOwnerSecurityEvent(CloudConnectionNotificationKind),
    /// Nghĩa vụ khóa các space còn gắn cặp đích này và ở pha khóa
    /// được qua vòng đời cùng giao dịch; không liệt kê
    /// `Deleted`/`DeletePendingProvider` (đã chặn quyền sẵn);
    /// audit/thông báo từng space do vòng đời phát.
    LockSpacesUsingConnection,
    /// Nghĩa vụ xét mở khóa các space còn gắn cặp đích này và ở pha
    /// khóa được qua vòng đời cùng giao dịch; không liệt kê
    /// `Deleted`/`DeletePendingProvider`, và không gỡ mù theo hiệu
    /// ứng — chỉ mint bằng chứng `Restored`/gỡ khi không còn lý do
    /// quota/chính sách khác (bool khóa gộp cloud/quota/chính sách),
    /// đặc biệt khi kết nối lại từ `Degraded` chưa từng khóa vì
    /// cloud; audit/thông báo từng space do vòng đời phát.
    UnlockSpacesUsingConnection,
    /// Nghĩa vụ broker hủy refresh token đã lưu của kết nối này; thu
    /// hồi access token proxy G1/G2 cũng chỉ là nghĩa vụ broker hủy vật
    /// liệu, domain không giữ vật liệu nào.
    DestroyStoredRefreshToken,
}

/// Kết cục một thao tác kết nối cloud. `NoChange` lần đầu vẫn ghi bản
/// ghi (tăng `generation`); thử lại exact của `NoChange` cũng trả
/// `NoChange` nhưng không tăng `generation`/không hiệu ứng — tầng gọi
/// phân biệt bằng delta `generation` quanh lời gọi và chỉ ghi/thực thi
/// khi `generation` tiến. `AlreadyApplied` là thử lại exact thao tác
/// cuối: không hiệu ứng, không tăng `generation`.
#[derive(PartialEq, Eq)]
pub enum CloudConnectionOutcome {
    Applied { effects: Vec<CloudConnectionEffect> },
    NoChange,
    AlreadyApplied,
}

/// Fingerprint đóng của thao tác cuối đã ghi, cho thử lại/xung đột và
/// đối chiếu khi dựng lại: loại thao tác, mọi trục chủ thể/thiết
/// bị/phương thức grant hoặc kết luận sức khỏe, cặp định danh đích,
/// provider/tham chiếu/phạm vi bất biến, trạng thái kết quả kỳ vọng và
/// `generation` nền/kết quả (kết quả = nền + 1 checked). Cửa sổ bằng
/// chứng không nằm trong fingerprint: thử lại trình bằng chứng tươi
/// mang `expected_generation` bằng `generation` hiện tại.
#[derive(PartialEq, Eq)]
pub enum CloudConnectionOperationFingerprint {
    Create {
        owner: AccountId,
        device_id: DeviceId,
        cloud_connection_id: CloudConnectionId,
        storage_connection_id: StorageConnectionId,
        provider: CloudProvider,
        provider_account_ref: ProviderAccountRefId,
        oauth_scope_binding: OAuthScopeBindingId,
        base_generation: u64,
        resulting_generation: u64,
        resulting_state: CloudConnectionState,
    },
    Health {
        owner: AccountId,
        conclusion: BrokerHealthConclusion,
        cloud_connection_id: CloudConnectionId,
        storage_connection_id: StorageConnectionId,
        provider: CloudProvider,
        provider_account_ref: ProviderAccountRefId,
        oauth_scope_binding: OAuthScopeBindingId,
        base_generation: u64,
        resulting_generation: u64,
        resulting_state: CloudConnectionState,
    },
    Disconnect {
        owner: AccountId,
        device_id: DeviceId,
        method: ReauthenticationMethod,
        cloud_connection_id: CloudConnectionId,
        storage_connection_id: StorageConnectionId,
        provider: CloudProvider,
        provider_account_ref: ProviderAccountRefId,
        oauth_scope_binding: OAuthScopeBindingId,
        base_generation: u64,
        resulting_generation: u64,
        resulting_state: CloudConnectionState,
    },
    Reconnect {
        owner: AccountId,
        device_id: DeviceId,
        cloud_connection_id: CloudConnectionId,
        storage_connection_id: StorageConnectionId,
        provider: CloudProvider,
        provider_account_ref: ProviderAccountRefId,
        oauth_scope_binding: OAuthScopeBindingId,
        base_generation: u64,
        resulting_generation: u64,
        resulting_state: CloudConnectionState,
    },
}

/// Getter một trường fingerprint có mặt ở cả bốn biến thể thao tác.
macro_rules! fingerprint_field {
    ($($name:ident: $ty:ty),+ $(,)?) => {$(
        const fn $name(&self) -> $ty {
            match self {
                Self::Create { $name, .. }
                | Self::Health { $name, .. }
                | Self::Disconnect { $name, .. }
                | Self::Reconnect { $name, .. } => *$name,
            }
        }
    )+};
}
use fingerprint_field;

/// Sáu trục gắn kết bất biến của một kết nối (chủ, cặp đích, provider,
/// tham chiếu tài khoản provider, gắn kết phạm vi OAuth), gom một chỗ
/// để mọi so sánh gắn kết exact — thử lại đối chiếu fingerprint,
/// bằng chứng/khẳng định đối chiếu aggregate, bản ghi đối chiếu hàng
/// rào kỳ vọng/fingerprint — dùng cùng một định nghĩa trục, không
/// lệch nhau khi sửa. Kiểu nội bộ, không lộ ra API: chỉ là bản sao
/// các định danh `Copy` đã có trong từng struct, không mang token/
/// email/tên tài khoản/đường dẫn provider. Đối tượng so sánh ở từng
/// cổng giữ nguyên như trước (ví dụ thử lại vẫn đối chiếu fingerprint
/// đã ghi, không đối chiếu aggregate).
#[derive(Clone, Copy, PartialEq, Eq)]
struct InvariantBinding {
    owner: AccountId,
    cloud_connection_id: CloudConnectionId,
    storage_connection_id: StorageConnectionId,
    provider: CloudProvider,
    provider_account_ref: ProviderAccountRefId,
    oauth_scope_binding: OAuthScopeBindingId,
}

impl CloudConnectionOperationFingerprint {
    const fn binding(&self) -> InvariantBinding {
        match self {
            Self::Create {
                owner,
                cloud_connection_id,
                storage_connection_id,
                provider,
                provider_account_ref,
                oauth_scope_binding,
                ..
            }
            | Self::Health {
                owner,
                cloud_connection_id,
                storage_connection_id,
                provider,
                provider_account_ref,
                oauth_scope_binding,
                ..
            }
            | Self::Disconnect {
                owner,
                cloud_connection_id,
                storage_connection_id,
                provider,
                provider_account_ref,
                oauth_scope_binding,
                ..
            }
            | Self::Reconnect {
                owner,
                cloud_connection_id,
                storage_connection_id,
                provider,
                provider_account_ref,
                oauth_scope_binding,
                ..
            } => InvariantBinding {
                owner: *owner,
                cloud_connection_id: *cloud_connection_id,
                storage_connection_id: *storage_connection_id,
                provider: *provider,
                provider_account_ref: *provider_account_ref,
                oauth_scope_binding: *oauth_scope_binding,
            },
        }
    }

    // Ba trục còn lại của fingerprint có cùng tên ở cả bốn biến thể:
    // một macro sinh getter thay bốn match viết tay từng trục.
    fingerprint_field!(
        base_generation: u64,
        resulting_generation: u64,
        resulting_state: CloudConnectionState
    );
}

/// Kết cục đã ghi của thao tác cuối, phải khớp loại fingerprint/trạng
/// thái kết quả.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum CloudConnectionRecordedOutcome {
    Applied,
    NoChange,
}

/// Thao tác cuối đã ghi, cho idempotency thử lại ngay sau nó. Tầng gọi
/// vẫn khử trùng lặp định danh vĩnh viễn (A-B-A) theo khóa ở doc
/// module.
#[derive(PartialEq, Eq)]
pub struct CloudConnectionLastOperation {
    pub id: CloudConnectionOperationId,
    pub fingerprint: CloudConnectionOperationFingerprint,
    pub outcome: CloudConnectionRecordedOutcome,
    pub recorded_at: UnixSeconds,
}

/// Lỗi kết nối cloud phía server. Phân biệt lý do cho nội bộ; ra ngoài
/// chỉ [`CloudConnectionError::public_code`] generic duy nhất và
/// `Display`/`Debug` đã che, cấm đưa ra API hay log — nhất là không lộ
/// kết nối/tài khoản provider/trạng thái có tồn tại hay không.
#[derive(Clone, Copy, PartialEq, Eq, Error)]
pub enum CloudConnectionError {
    #[error("cloud connection not available")]
    InvalidPolicy,
    #[error("cloud connection not available")]
    ClockRollback,
    #[error("cloud connection not available")]
    SnapshotMismatch,
    #[error("cloud connection not available")]
    AccountNotActive,
    #[error("cloud connection not available")]
    AccountStateUnknown,
    #[error("cloud connection not available")]
    AccountRestricted,
    #[error("cloud connection not available")]
    RestrictionUnknown,
    #[error("cloud connection not available")]
    DeviceNotPrimary,
    #[error("cloud connection not available")]
    DeviceNotTrusted,
    #[error("cloud connection not available")]
    DeviceUnavailable,
    #[error("cloud connection not available")]
    DeviceUnknown,
    #[error("cloud connection not available")]
    OperationConflict,
    #[error("cloud connection not available")]
    AssertionMismatch,
    #[error("cloud connection not available")]
    AssertionWindowTooLong,
    #[error("cloud connection not available")]
    AssertionOutsideValidityWindow,
    #[error("cloud connection not available")]
    EvidenceMismatch,
    #[error("cloud connection not available")]
    EvidenceWindowTooLong,
    #[error("cloud connection not available")]
    EvidenceOutsideValidityWindow,
    #[error("cloud connection not available")]
    GrantMismatch,
    #[error("cloud connection not available")]
    ObligationsMismatch,
    #[error("cloud connection not available")]
    GrantMethodNotAllowed,
    #[error("cloud connection not available")]
    GrantWindowTooLong,
    #[error("cloud connection not available")]
    GrantOutsideValidityWindow,
    #[error("cloud connection not available")]
    UnsupportedProvider,
    #[error("cloud connection not available")]
    UnknownHealthConclusion,
    #[error("cloud connection not available")]
    InvalidPhase,
    #[error("cloud connection not available")]
    Overflow,
    #[error("cloud connection not available")]
    InvalidRecord,
}

impl CloudConnectionError {
    /// Mã lỗi công khai duy nhất được phép trả ra ngoài, giống nhau cho
    /// mọi lý do.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        PUBLIC_CODE
    }
}

redacted_debug!(
    CloudConnectionPolicy,
    CloudProvider,
    AuthorizationLostCause,
    CloudConnectionState,
    CloudConnectionStateKind,
    CloudServingState,
    BrokerHealthConclusion,
    CloudConnectionSnapshot,
    VerifiedCloudConnectAssertion,
    VerifiedBrokerHealthEvidence,
    CloudConnectionAuditKind,
    CloudConnectionNotificationKind,
    CloudConnectionEffect,
    CloudConnectionOutcome,
    CloudConnectionOperationFingerprint,
    CloudConnectionRecordedOutcome,
    CloudConnectionLastOperation,
    CloudConnectionError,
    ExpectedCloudConnectionBinding,
    AccountCloudConnectionRecord,
);

/// Aggregate kết nối cloud của một chủ space. Không `Clone`, không
/// `Default`: genesis qua [`AccountCloudConnection::create`] từ khẳng
/// định broker, hoặc `AccountCloudConnection::rehydrate` từ bản ghi
/// CSDL trong giao dịch của thao tác. Không chứa token/mã OAuth/email/
/// tên tài khoản/đường dẫn provider. `Debug` chỉ tên kiểu +
/// `generation`.
pub struct AccountCloudConnection {
    owner: AccountId,
    cloud_connection_id: CloudConnectionId,
    storage_connection_id: StorageConnectionId,
    provider: CloudProvider,
    provider_account_ref: ProviderAccountRefId,
    oauth_scope_binding: OAuthScopeBindingId,
    state: CloudConnectionState,
    created_at: UnixSeconds,
    generation: u64,
    last_event_at: UnixSeconds,
    last_operation: CloudConnectionLastOperation,
}

impl fmt::Debug for AccountCloudConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AccountCloudConnection(generation={})", self.generation)
    }
}

/// Hàng rào kỳ vọng độc lập khi dựng lại từ bản ghi, suy từ hàng kết
/// nối + sổ broker trong CSDL (không chép từ bản ghi hay request):
/// tài khoản, cặp định danh đích, provider, tham chiếu tài khoản
/// provider, gắn kết phạm vi và `generation` hiện tại của hàng.
#[derive(PartialEq, Eq)]
pub struct ExpectedCloudConnectionBinding {
    pub account_id: AccountId,
    pub cloud_connection_id: CloudConnectionId,
    pub storage_connection_id: StorageConnectionId,
    pub provider: CloudProvider,
    pub provider_account_ref: ProviderAccountRefId,
    pub oauth_scope_binding: OAuthScopeBindingId,
    pub generation: u64,
}

impl ExpectedCloudConnectionBinding {
    const fn binding(&self) -> InvariantBinding {
        InvariantBinding {
            owner: self.account_id,
            cloud_connection_id: self.cloud_connection_id,
            storage_connection_id: self.storage_connection_id,
            provider: self.provider,
            provider_account_ref: self.provider_account_ref,
            oauth_scope_binding: self.oauth_scope_binding,
        }
    }
}

/// Đường thẩm quyền của một mutation: tạo/kết nối lại chặn trong chờ
/// đổi email mất email cũ (fail-closed chờ Smith), ngắt theo §4.4 hiện
/// hành (cho phép trong chờ), sức khỏe là hệ thống nội bộ.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AuthorityPath {
    CreateOrReconnect,
    Disconnect,
    BrokerHealth,
}

impl AccountCloudConnection {
    /// Genesis kết nối `Connected`, `generation` 1, từ khẳng định
    /// broker đã xong OAuth + lưu token phía broker. Chủ `Active`,
    /// thiết bị chính tin cậy, provider đóng; chờ đổi email mất email
    /// cũ chặn tạo fail-closed chờ Smith. Khẳng định gắn exact
    /// thao tác/chủ/thiết bị chính, `expected_generation` 0, cửa sổ
    /// chứa `now` không vượt trần chính sách; tiêu hao theo giá trị kể
    /// cả khi bị từ chối. Tầng gọi chặn thử lại tạo trước khi gọi (sổ
    /// khử trùng lặp + ràng buộc duy nhất cặp đích/một kết nối hiệu
    /// lực) và audit genesis cùng giao dịch; domain không phát hiệu
    /// ứng genesis.
    ///
    /// # Errors
    ///
    /// [`CloudConnectionError`] phân biệt lý do cho phía server theo
    /// thứ tự kiểm ở doc module; ra ngoài chỉ trả `public_code`
    /// generic.
    pub fn create(
        operation_id: CloudConnectionOperationId,
        snapshot: &CloudConnectionSnapshot,
        assertion: VerifiedCloudConnectAssertion,
        policy: CloudConnectionPolicy,
        now: UnixSeconds,
    ) -> Result<Self, CloudConnectionError> {
        policy.validate()?;
        if snapshot.account_id != assertion.account_id {
            return Err(CloudConnectionError::SnapshotMismatch);
        }
        Self::check_authority(snapshot, AuthorityPath::CreateOrReconnect)?;
        if assertion.operation_id != operation_id
            || assertion.device_id != snapshot.device_id.expect("primary checked")
        {
            return Err(CloudConnectionError::AssertionMismatch);
        }
        if assertion.provider == CloudProvider::Unknown {
            return Err(CloudConnectionError::UnsupportedProvider);
        }
        if assertion.expected_generation != 0 {
            return Err(CloudConnectionError::SnapshotMismatch);
        }
        check_window(
            assertion.observed_at,
            assertion.valid_until,
            policy.max_assertion_window_secs,
            now,
            None,
            CloudConnectionError::AssertionWindowTooLong,
            CloudConnectionError::AssertionOutsideValidityWindow,
        )?;
        let InvariantBinding {
            owner,
            cloud_connection_id,
            storage_connection_id,
            provider,
            provider_account_ref,
            oauth_scope_binding,
        } = assertion.binding();
        let fingerprint = CloudConnectionOperationFingerprint::Create {
            owner,
            device_id: assertion.device_id,
            cloud_connection_id,
            storage_connection_id,
            provider,
            provider_account_ref,
            oauth_scope_binding,
            base_generation: 0,
            resulting_generation: 1,
            resulting_state: CloudConnectionState::Connected,
        };
        Ok(Self {
            owner,
            cloud_connection_id,
            storage_connection_id,
            provider,
            provider_account_ref,
            oauth_scope_binding,
            state: CloudConnectionState::Connected,
            created_at: now,
            generation: 1,
            last_event_at: now,
            last_operation: CloudConnectionLastOperation {
                id: operation_id,
                fingerprint,
                outcome: CloudConnectionRecordedOutcome::Applied,
                recorded_at: now,
            },
        })
    }

    #[must_use]
    pub const fn owner(&self) -> AccountId {
        self.owner
    }

    #[must_use]
    pub const fn state(&self) -> CloudConnectionState {
        self.state
    }

    /// Truy vấn phục vụ đóng từ trạng thái aggregate: `Connected` →
    /// `Usable`, `Degraded` → `UsableDegraded` (vẫn phục vụ),
    /// `AuthorizationLost`/`DisconnectedByOwner` → `LockedCloud`.
    #[must_use]
    pub const fn serving_state(&self) -> CloudServingState {
        match self.state {
            CloudConnectionState::Connected => CloudServingState::Usable,
            CloudConnectionState::Degraded { .. } => CloudServingState::UsableDegraded,
            CloudConnectionState::AuthorizationLost { .. }
            | CloudConnectionState::DisconnectedByOwner { .. } => CloudServingState::LockedCloud,
        }
    }

    /// Sẵn sàng của đúng đích upload này: chỉ `Usable`/`UsableDegraded`
    /// khi đích lưu trữ + chủ đích khớp cặp bất biến của aggregate;
    /// lệch cặp/chủ là `LockedCloud` fail-closed, không boolean tự
    /// khai. Upload/tạo space/chuyển chủ suy sẵn sàng từ đây cùng
    /// giao dịch.
    #[must_use]
    pub fn destination_serving_state(
        &self,
        storage_connection_id: StorageConnectionId,
        destination_owner: AccountId,
    ) -> CloudServingState {
        if storage_connection_id != self.storage_connection_id || destination_owner != self.owner {
            return CloudServingState::LockedCloud;
        }
        self.serving_state()
    }

    #[must_use]
    pub const fn created_at(&self) -> UnixSeconds {
        self.created_at
    }

    /// Phiên bản bản ghi cho CAS: genesis 1, tăng checked mỗi lần ghi
    /// (kể cả `NoChange` lần đầu).
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub const fn last_event_at(&self) -> UnixSeconds {
        self.last_event_at
    }

    #[must_use]
    pub const fn last_operation(&self) -> &CloudConnectionLastOperation {
        &self.last_operation
    }

    const fn binding(&self) -> InvariantBinding {
        InvariantBinding {
            owner: self.owner,
            cloud_connection_id: self.cloud_connection_id,
            storage_connection_id: self.storage_connection_id,
            provider: self.provider,
            provider_account_ref: self.provider_account_ref,
            oauth_scope_binding: self.oauth_scope_binding,
        }
    }

    fn check_preamble(
        &self,
        snapshot: &CloudConnectionSnapshot,
        policy: CloudConnectionPolicy,
        now: UnixSeconds,
    ) -> Result<(), CloudConnectionError> {
        policy.validate()?;
        self.check_clock_and_snapshot(snapshot, now)
    }

    /// Đồng hồ đơn điệu rồi ảnh chụp khớp chủ aggregate. Tách riêng để
    /// đường ngắt chèn kiểm chính sách grant vào giữa kiểm chính sách
    /// kết nối và hai kiểm này mà không đổi thứ tự lỗi.
    fn check_clock_and_snapshot(
        &self,
        snapshot: &CloudConnectionSnapshot,
        now: UnixSeconds,
    ) -> Result<(), CloudConnectionError> {
        if now < self.last_event_at {
            return Err(CloudConnectionError::ClockRollback);
        }
        if snapshot.account_id != self.owner {
            return Err(CloudConnectionError::SnapshotMismatch);
        }
        Ok(())
    }

    /// Thẩm quyền đường: tài khoản, hạn chế, thiết bị — đúng thứ tự
    /// con này. Sức khỏe chấp nhận `Active`|`Inactive` (đóng tài khoản
    /// không chuyển trạng thái ở aggregate, nhưng broker vẫn ghi nhận
    /// mất ủy quyền), không xét thiết bị; đường chủ đòi `Active` +
    /// thiết bị chính tin cậy có `device_id`.
    fn check_authority(
        snapshot: &CloudConnectionSnapshot,
        path: AuthorityPath,
    ) -> Result<(), CloudConnectionError> {
        match (path, snapshot.account_state) {
            (_, AccountState::Unknown) => {
                return Err(CloudConnectionError::AccountStateUnknown);
            }
            (AuthorityPath::BrokerHealth, AccountState::Active | AccountState::Inactive) => {}
            (_, AccountState::Active) => {}
            (_, AccountState::Inactive) => {
                return Err(CloudConnectionError::AccountNotActive);
            }
        }
        match snapshot.restriction {
            AccountRestriction::Unknown => {
                return Err(CloudConnectionError::RestrictionUnknown);
            }
            AccountRestriction::PendingEmailChangeWithoutOldEmail { .. }
                if path == AuthorityPath::CreateOrReconnect =>
            {
                return Err(CloudConnectionError::AccountRestricted);
            }
            // Đang khóa phòng thủ: tạo/kết nối lại/ngắt cloud đều
            // chặn; chỉ sức khỏe broker phía hệ thống đi tiếp.
            AccountRestriction::Locked { .. } if path != AuthorityPath::BrokerHealth => {
                return Err(CloudConnectionError::AccountRestricted);
            }
            AccountRestriction::None
            | AccountRestriction::PendingEmailChangeWithoutOldEmail { .. }
            | AccountRestriction::Locked { .. } => {}
        }
        if path == AuthorityPath::BrokerHealth {
            return Ok(());
        }
        match snapshot.device_trust {
            DeviceTrustState::TrustedPrimary => {
                if snapshot.device_id.is_none() {
                    return Err(CloudConnectionError::SnapshotMismatch);
                }
                Ok(())
            }
            DeviceTrustState::TrustedSecondary => Err(CloudConnectionError::DeviceNotPrimary),
            DeviceTrustState::Untrusted => Err(CloudConnectionError::DeviceNotTrusted),
            DeviceTrustState::Revoked => Err(CloudConnectionError::DeviceUnavailable),
            DeviceTrustState::Unknown => Err(CloudConnectionError::DeviceUnknown),
        }
    }

    fn next_generation(&self) -> Result<u64, CloudConnectionError> {
        self.generation
            .checked_add(1)
            .ok_or(CloudConnectionError::Overflow)
    }

    /// Ghi kết cục một thao tác đã qua mọi cổng. Chỉ gọi sau khi mọi
    /// kiểm tra/overflow đã xong để từ chối không đổi trạng thái.
    fn commit(
        &mut self,
        operation_id: CloudConnectionOperationId,
        fingerprint: CloudConnectionOperationFingerprint,
        recorded: CloudConnectionRecordedOutcome,
        new_state: CloudConnectionState,
        generation: u64,
        now: UnixSeconds,
    ) {
        self.state = new_state;
        self.generation = generation;
        self.last_event_at = now;
        self.last_operation = CloudConnectionLastOperation {
            id: operation_id,
            fingerprint,
            outcome: recorded,
            recorded_at: now,
        };
    }

    /// Kết cục thử lại exact thao tác cuối sau khi gắn kết/cửa sổ tươi
    /// đã qua: trạng thái hiện tại phải đúng trạng thái kết quả đã ghi.
    fn retry_outcome(&self) -> Result<CloudConnectionOutcome, CloudConnectionError> {
        if self.state != self.last_operation.fingerprint.resulting_state() {
            return Err(CloudConnectionError::SnapshotMismatch);
        }
        Ok(match self.last_operation.outcome {
            CloudConnectionRecordedOutcome::Applied => CloudConnectionOutcome::AlreadyApplied,
            CloudConnectionRecordedOutcome::NoChange => CloudConnectionOutcome::NoChange,
        })
    }

    fn is_last_operation(&self, operation_id: CloudConnectionOperationId) -> bool {
        self.last_operation.id == operation_id
    }

    /// Quan sát sức khỏe broker (đường hệ thống nội bộ, cấm endpoint
    /// người dùng): áp ma trận trạng thái × kết luận ở doc module.
    /// Cùng kết luận là `NoChange` có ghi bản ghi, không hiệu ứng;
    /// `Unknown` bị từ chối ở bước pha sau nhận diện thử lại/xung
    /// đột, gắn kết và cửa sổ (thử lại cùng operation-id khác trục là
    /// `OperationConflict`, lệch gắn kết/cửa sổ trả lỗi đó trước),
    /// không đổi trạng thái/không hiệu ứng; bằng chứng cũ/sai pha
    /// không hồi sinh `AuthorizationLost`/`DisconnectedByOwner`. Thử
    /// lại exact thao tác cuối nhận kết cục đã ghi chỉ sau ảnh chụp
    /// hiện tại + bằng chứng tươi (`expected_generation` bằng
    /// `generation` hiện tại); khác trục là xung đột. Bằng chứng tiêu
    /// hao theo giá trị kể cả khi bị từ chối.
    ///
    /// # Errors
    ///
    /// [`CloudConnectionError`] theo thứ tự kiểm ở doc module; ra
    /// ngoài chỉ trả `public_code` generic.
    pub fn observe_broker_health(
        &mut self,
        operation_id: CloudConnectionOperationId,
        snapshot: &CloudConnectionSnapshot,
        evidence: VerifiedBrokerHealthEvidence,
        policy: CloudConnectionPolicy,
        now: UnixSeconds,
    ) -> Result<CloudConnectionOutcome, CloudConnectionError> {
        self.check_preamble(snapshot, policy, now)?;
        Self::check_authority(snapshot, AuthorityPath::BrokerHealth)?;
        let is_retry = if self.is_last_operation(operation_id) {
            let exact = match &self.last_operation.fingerprint {
                CloudConnectionOperationFingerprint::Health { conclusion, .. } => {
                    evidence.operation_id == operation_id
                        && evidence.binding() == self.last_operation.fingerprint.binding()
                        && evidence.conclusion == *conclusion
                }
                _ => false,
            };
            if !exact {
                return Err(CloudConnectionError::OperationConflict);
            }
            true
        } else {
            false
        };
        if evidence.operation_id != operation_id || evidence.binding() != self.binding() {
            return Err(CloudConnectionError::EvidenceMismatch);
        }
        if evidence.expected_generation != self.generation {
            return Err(CloudConnectionError::SnapshotMismatch);
        }
        check_window(
            evidence.observed_at,
            evidence.valid_until,
            policy.max_assertion_window_secs,
            now,
            Some(self.last_event_at),
            CloudConnectionError::EvidenceWindowTooLong,
            CloudConnectionError::EvidenceOutsideValidityWindow,
        )?;
        if is_retry {
            return self.retry_outcome();
        }
        // Bước pha: `Unknown` chỉ bị từ chối tại đây, sau thử
        // lại/xung đột + gắn kết + cửa sổ ở trên; không đổi trạng
        // thái, không hiệu ứng, không ghi bản ghi.
        if evidence.conclusion == BrokerHealthConclusion::Unknown {
            return Err(CloudConnectionError::UnknownHealthConclusion);
        }
        let (new_state, recorded, effects) =
            health_transition(self.state, evidence.conclusion, now)
                .ok_or(CloudConnectionError::InvalidPhase)?;
        let generation = self.next_generation()?;
        let InvariantBinding {
            owner,
            cloud_connection_id,
            storage_connection_id,
            provider,
            provider_account_ref,
            oauth_scope_binding,
        } = self.binding();
        let fingerprint = CloudConnectionOperationFingerprint::Health {
            owner,
            conclusion: evidence.conclusion,
            cloud_connection_id,
            storage_connection_id,
            provider,
            provider_account_ref,
            oauth_scope_binding,
            base_generation: self.generation,
            resulting_generation: generation,
            resulting_state: new_state,
        };
        self.commit(
            operation_id,
            fingerprint,
            recorded,
            new_state,
            generation,
            now,
        );
        Ok(match recorded {
            CloudConnectionRecordedOutcome::Applied => CloudConnectionOutcome::Applied { effects },
            CloudConnectionRecordedOutcome::NoChange => CloudConnectionOutcome::NoChange,
        })
    }

    /// Ngắt kết nối bởi chủ qua grant §4.4 `DisconnectCloud` exact kết
    /// nối này: đích suy từ grant, đúng tài khoản/thiết bị chính trong
    /// ảnh chụp/phương thức mật khẩu két hoặc sinh trắc tập hiện
    /// tại/nghĩa vụ rỗng/cờ thử lại đổi email `false`/UUID trùng thao
    /// tác, cửa sổ chứa `now` không vượt trần nhỏ hơn trong hai trần
    /// chính sách. Chờ đổi email mất email cũ kiểm lại trục khởi tạo
    /// lúc tiêu thụ: phía khởi tạo (kể cả initiator `Unknown`) bị
    /// `AccountRestricted` kể cả grant mint trước hạn chế và thử lại
    /// exact, thiết bị chính khác ngắt được; khóa phòng thủ chặn
    /// ngắt mọi presenter. Thử lại exact còn là thao tác cuối trình grant tươi
    /// cùng UUID nhận `AlreadyApplied` không tiêu hao lại
    /// [`crate::ids::SensitiveOperationId`] (ngoại lệ tiêu hao thứ tư), không hiệu
    /// ứng; khác trục là xung đột. Grant tiêu hao theo giá trị kể cả
    /// khi bị từ chối.
    ///
    /// # Errors
    ///
    /// [`CloudConnectionError`] theo thứ tự kiểm ở doc module; ra
    /// ngoài chỉ trả `public_code` generic.
    /// `expected_session_binding` là phiên presenter đang sống do server
    /// phân giải độc lập. Grant không bind hoặc sai phiên bị từ chối
    /// kể cả exact-retry; không suy binding kỳ vọng từ grant.
    // Keep the independent presenter session and both policies explicit.
    #[allow(clippy::too_many_arguments)]
    pub fn disconnect(
        &mut self,
        operation_id: CloudConnectionOperationId,
        snapshot: &CloudConnectionSnapshot,
        grant: SensitiveActionGrant,
        expected_session_binding: GrantSessionBinding,
        policy: CloudConnectionPolicy,
        sensitive_policy: SensitiveActionPolicy,
        now: UnixSeconds,
    ) -> Result<CloudConnectionOutcome, CloudConnectionError> {
        policy.validate()?;
        sensitive_policy
            .validate()
            .map_err(|_| CloudConnectionError::InvalidPolicy)?;
        self.check_clock_and_snapshot(snapshot, now)?;
        Self::check_authority(snapshot, AuthorityPath::Disconnect)?;
        // Kiểm lại trục hạn chế/khởi tạo lúc tiêu thụ (Part A):
        // grant mint trước khi chờ đổi email xuất hiện không lách
        // được phía khởi tạo, kể cả thử lại exact; presenter là
        // thiết bị trình grant. Trước nhận diện thử lại/gắn kết/
        // cửa sổ và mọi mutate nên từ chối không đổi trạng thái/
        // generation/mốc sự kiện, không tiêu hao định danh. Đường
        // tạo/kết nối lại không nới: chờ vẫn chặn thô ở
        // `check_authority`, khóa vẫn chặn ngắt ở đó.
        check_restriction_at_consume(
            snapshot.restriction,
            SensitiveAction::DisconnectCloud {
                connection: self.cloud_connection_id,
            },
            grant.device_id(),
        )
        .map_err(|denial| match denial {
            SensitiveActionDenial::RestrictionUnknown => CloudConnectionError::RestrictionUnknown,
            _ => CloudConnectionError::AccountRestricted,
        })?;
        let target = match grant.action() {
            SensitiveAction::DisconnectCloud { connection } => Some(connection),
            _ => None,
        };
        let is_retry = if self.is_last_operation(operation_id) {
            let exact = match &self.last_operation.fingerprint {
                CloudConnectionOperationFingerprint::Disconnect {
                    owner,
                    device_id,
                    method,
                    cloud_connection_id,
                    ..
                } => {
                    grant.operation_id().as_uuid() == operation_id.as_uuid()
                        && grant.account_id() == *owner
                        && snapshot.device_id == Some(*device_id)
                        && grant.method() == *method
                        && target == Some(*cloud_connection_id)
                }
                _ => false,
            };
            if !exact {
                return Err(CloudConnectionError::OperationConflict);
            }
            true
        } else {
            false
        };
        if target != Some(self.cloud_connection_id)
            || grant.account_id() != self.owner
            || grant.device_id() != snapshot.device_id
            || grant.operation_id().as_uuid() != operation_id.as_uuid()
            || grant.is_pending_email_change_retry()
            || !grant.is_bound_to_session(expected_session_binding)
        {
            return Err(CloudConnectionError::GrantMismatch);
        }
        if !grant.obligations().is_empty() {
            return Err(CloudConnectionError::ObligationsMismatch);
        }
        if !disconnect_method_allowed(grant.method()) {
            return Err(CloudConnectionError::GrantMethodNotAllowed);
        }
        let cap = policy
            .max_assertion_window_secs
            .min(sensitive_policy.max_reauthentication_window_secs);
        check_window(
            grant.observed_at(),
            grant.valid_until(),
            cap,
            now,
            Some(self.last_event_at),
            CloudConnectionError::GrantWindowTooLong,
            CloudConnectionError::GrantOutsideValidityWindow,
        )?;
        if is_retry {
            return self.retry_outcome();
        }
        match self.state {
            CloudConnectionState::Connected
            | CloudConnectionState::Degraded { .. }
            | CloudConnectionState::AuthorizationLost { .. } => {}
            CloudConnectionState::DisconnectedByOwner { .. } => {
                return Err(CloudConnectionError::InvalidPhase);
            }
        }
        let generation = self.next_generation()?;
        let new_state = CloudConnectionState::DisconnectedByOwner { since: now };
        let InvariantBinding {
            owner,
            cloud_connection_id,
            storage_connection_id,
            provider,
            provider_account_ref,
            oauth_scope_binding,
        } = self.binding();
        let fingerprint = CloudConnectionOperationFingerprint::Disconnect {
            owner,
            device_id: snapshot.device_id.expect("primary checked"),
            method: grant.method(),
            cloud_connection_id,
            storage_connection_id,
            provider,
            provider_account_ref,
            oauth_scope_binding,
            base_generation: self.generation,
            resulting_generation: generation,
            resulting_state: new_state,
        };
        self.commit(
            operation_id,
            fingerprint,
            CloudConnectionRecordedOutcome::Applied,
            new_state,
            generation,
            now,
        );
        Ok(CloudConnectionOutcome::Applied {
            effects: vec![
                CloudConnectionEffect::Audit(CloudConnectionAuditKind::DisconnectedByOwner),
                CloudConnectionEffect::LockSpacesUsingConnection,
                CloudConnectionEffect::DestroyStoredRefreshToken,
                CloudConnectionEffect::NotifyOwnerSecurityEvent(
                    CloudConnectionNotificationKind::DisconnectedByOwner,
                ),
            ],
        })
    }

    /// Kết nối lại từ `Degraded`/`AuthorizationLost`/
    /// `DisconnectedByOwner` qua khẳng định broker gắn exact mọi trục
    /// bất biến + thiết bị chính + thao tác + `expected_generation`
    /// bằng `generation` hiện tại + cửa sổ. Lệch tài khoản
    /// provider/phạm vi OAuth bị từ chối toàn bộ, không mở khóa một
    /// phần; chờ đổi email mất email cũ chặn kết nối lại fail-closed
    /// chờ Smith. `Connected` + kết nối lại là sai pha trừ thử lại
    /// exact thao tác cuối (khẳng định tươi đúng mọi trục). Hiệu ứng
    /// `UnlockSpacesUsingConnection` (kể cả từ `Degraded`, nơi suy
    /// giảm chưa từng khóa space vì cloud) không cho phép gỡ mù khóa
    /// vòng đời bool gộp cloud/quota/chính sách: tầng gọi chỉ mint
    /// bằng chứng `Restored`/gỡ cho space còn gắn cặp đích, ở pha
    /// khóa được và không còn lý do quota/chính sách khác. Khẳng định
    /// tiêu hao theo giá trị kể cả khi bị từ chối.
    ///
    /// # Errors
    ///
    /// [`CloudConnectionError`] theo thứ tự kiểm ở doc module; ra
    /// ngoài chỉ trả `public_code` generic.
    pub fn reconnect(
        &mut self,
        operation_id: CloudConnectionOperationId,
        snapshot: &CloudConnectionSnapshot,
        assertion: VerifiedCloudConnectAssertion,
        policy: CloudConnectionPolicy,
        now: UnixSeconds,
    ) -> Result<CloudConnectionOutcome, CloudConnectionError> {
        self.check_preamble(snapshot, policy, now)?;
        Self::check_authority(snapshot, AuthorityPath::CreateOrReconnect)?;
        let is_retry = if self.is_last_operation(operation_id) {
            let exact = match &self.last_operation.fingerprint {
                CloudConnectionOperationFingerprint::Reconnect { device_id, .. } => {
                    assertion.operation_id == operation_id
                        && assertion.binding() == self.last_operation.fingerprint.binding()
                        && assertion.device_id == *device_id
                        && snapshot.device_id == Some(*device_id)
                }
                _ => false,
            };
            if !exact {
                return Err(CloudConnectionError::OperationConflict);
            }
            true
        } else {
            false
        };
        if assertion.operation_id != operation_id
            || assertion.binding() != self.binding()
            || assertion.device_id != snapshot.device_id.expect("primary checked")
        {
            return Err(CloudConnectionError::AssertionMismatch);
        }
        if assertion.expected_generation != self.generation {
            return Err(CloudConnectionError::SnapshotMismatch);
        }
        check_window(
            assertion.observed_at,
            assertion.valid_until,
            policy.max_assertion_window_secs,
            now,
            Some(self.last_event_at),
            CloudConnectionError::AssertionWindowTooLong,
            CloudConnectionError::AssertionOutsideValidityWindow,
        )?;
        if is_retry {
            return self.retry_outcome();
        }
        match self.state {
            CloudConnectionState::Degraded { .. }
            | CloudConnectionState::AuthorizationLost { .. }
            | CloudConnectionState::DisconnectedByOwner { .. } => {}
            CloudConnectionState::Connected => {
                return Err(CloudConnectionError::InvalidPhase);
            }
        }
        let generation = self.next_generation()?;
        let InvariantBinding {
            owner,
            cloud_connection_id,
            storage_connection_id,
            provider,
            provider_account_ref,
            oauth_scope_binding,
        } = self.binding();
        let fingerprint = CloudConnectionOperationFingerprint::Reconnect {
            owner,
            device_id: assertion.device_id,
            cloud_connection_id,
            storage_connection_id,
            provider,
            provider_account_ref,
            oauth_scope_binding,
            base_generation: self.generation,
            resulting_generation: generation,
            resulting_state: CloudConnectionState::Connected,
        };
        self.commit(
            operation_id,
            fingerprint,
            CloudConnectionRecordedOutcome::Applied,
            CloudConnectionState::Connected,
            generation,
            now,
        );
        Ok(CloudConnectionOutcome::Applied {
            effects: vec![
                CloudConnectionEffect::Audit(CloudConnectionAuditKind::Reconnected),
                CloudConnectionEffect::UnlockSpacesUsingConnection,
                CloudConnectionEffect::NotifyOwner(
                    CloudConnectionNotificationKind::ConnectionRestored,
                ),
            ],
        })
    }
}

/// Nguyên nhân mất ủy quyền tương ứng một kết luận sức khỏe, `None`
/// cho kết luận không phải mất ủy quyền. Nguồn duy nhất cho ánh xạ
/// kết luận ↔ nguyên nhân ở chuyển trạng thái sức khỏe và kiểm sàn
/// bản ghi, để hai phía không lệch nhau.
const fn lost_cause(conclusion: BrokerHealthConclusion) -> Option<AuthorizationLostCause> {
    match conclusion {
        BrokerHealthConclusion::AuthorizationRevoked => {
            Some(AuthorizationLostCause::RevokedAtProvider)
        }
        BrokerHealthConclusion::RefreshTokenInvalid => {
            Some(AuthorizationLostCause::RefreshTokenInvalid)
        }
        BrokerHealthConclusion::Healthy
        | BrokerHealthConclusion::RefreshFailing
        | BrokerHealthConclusion::Unknown => None,
    }
}

/// Phương thức xác thực lại được phép ngắt kết nối theo §4.4: mật
/// khẩu két hoặc sinh trắc tập hiện tại. Nguồn duy nhất cho cổng
/// grant khi ngắt và kiểm sàn bản ghi thao tác ngắt đã ghi.
const fn disconnect_method_allowed(method: ReauthenticationMethod) -> bool {
    matches!(
        method,
        ReauthenticationMethod::VaultPassword | ReauthenticationMethod::BiometricCurrentSet
    )
}

/// Ma trận trạng thái × kết luận sức khỏe đóng: `None` là sai pha
/// (bằng chứng cũ không hồi sinh, nguyên nhân khác không ghi đè).
/// `NoChange` giữ nguyên trạng thái/`since`/nguyên nhân, không hiệu
/// ứng; caller vẫn ghi bản ghi qua `commit`.
fn health_transition(
    state: CloudConnectionState,
    conclusion: BrokerHealthConclusion,
    now: UnixSeconds,
) -> Option<(
    CloudConnectionState,
    CloudConnectionRecordedOutcome,
    Vec<CloudConnectionEffect>,
)> {
    use BrokerHealthConclusion as Health;
    use CloudConnectionState as State;
    let degraded_effects = || {
        vec![
            CloudConnectionEffect::Audit(CloudConnectionAuditKind::RefreshFailing),
            CloudConnectionEffect::NotifyOwner(CloudConnectionNotificationKind::ReconnectAdvised),
        ]
    };
    let lost_effects = || {
        vec![
            CloudConnectionEffect::Audit(CloudConnectionAuditKind::AuthorizationLost),
            CloudConnectionEffect::LockSpacesUsingConnection,
            CloudConnectionEffect::DestroyStoredRefreshToken,
            CloudConnectionEffect::NotifyOwner(CloudConnectionNotificationKind::ConnectionLost),
        ]
    };
    match (state, conclusion) {
        (State::Connected, Health::Healthy) => {
            Some((state, CloudConnectionRecordedOutcome::NoChange, Vec::new()))
        }
        (State::Connected, Health::RefreshFailing) => Some((
            State::Degraded { since: now },
            CloudConnectionRecordedOutcome::Applied,
            degraded_effects(),
        )),
        (State::Degraded { .. }, Health::Healthy) => Some((
            State::Connected,
            CloudConnectionRecordedOutcome::Applied,
            vec![CloudConnectionEffect::Audit(
                CloudConnectionAuditKind::Recovered,
            )],
        )),
        (State::Degraded { .. }, Health::RefreshFailing) => {
            Some((state, CloudConnectionRecordedOutcome::NoChange, Vec::new()))
        }
        // Còn lại ở hai trạng thái này chỉ kết luận mất ủy quyền
        // (vào `AuthorizationLost` đúng nguyên nhân) hoặc `Unknown`
        // (`lost_cause` trả `None`, sai pha như trước).
        (State::Connected | State::Degraded { .. }, _) => lost_cause(conclusion).map(|cause| {
            (
                State::AuthorizationLost { since: now, cause },
                CloudConnectionRecordedOutcome::Applied,
                lost_effects(),
            )
        }),
        (State::AuthorizationLost { cause, .. }, _) if lost_cause(conclusion) == Some(cause) => {
            Some((state, CloudConnectionRecordedOutcome::NoChange, Vec::new()))
        }
        _ => None,
    }
}

/// Cửa sổ bằng chứng dùng chung khẳng định/sức khỏe/grant: độ dài
/// checked không vượt trần (đúng trần được chấp nhận), chứa `now`,
/// không quan sát trước mốc sự kiện cuối đã ghi (`floor`, `None` ở
/// genesis). Chỉ biến thể lỗi khác nhau theo loại bằng chứng.
fn check_window(
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
    cap_secs: i64,
    now: UnixSeconds,
    floor: Option<UnixSeconds>,
    too_long: CloudConnectionError,
    outside: CloudConnectionError,
) -> Result<(), CloudConnectionError> {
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

/// Bản ghi lưu trữ của aggregate kết nối cloud. Không `Clone`: một bản
/// sao trong bộ nhớ là một kết nối song song sau khi bản gốc đã đổi.
/// Chỉ đến từ CSDL, không bao giờ nhận từ request, không chứa token/
/// mã OAuth/email/tên tài khoản/đường dẫn provider. Trạng thái phẳng
/// (`state_kind` + `since` + nguyên nhân) để bản ghi hỏng biểu diễn
/// được và bị dựng lại từ chối.
pub struct AccountCloudConnectionRecord {
    owner: AccountId,
    cloud_connection_id: CloudConnectionId,
    storage_connection_id: StorageConnectionId,
    provider: CloudProvider,
    provider_account_ref: ProviderAccountRefId,
    oauth_scope_binding: OAuthScopeBindingId,
    state_kind: CloudConnectionStateKind,
    since: Option<UnixSeconds>,
    authorization_lost_cause: Option<AuthorizationLostCause>,
    created_at: UnixSeconds,
    generation: u64,
    last_event_at: UnixSeconds,
    last_operation: Option<CloudConnectionLastOperation>,
}

impl AccountCloudConnectionRecord {
    /// Dựng bản ghi từ một hàng CSDL. Tính nhất quán kiểm ở
    /// `AccountCloudConnection::rehydrate`, không ở đây.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_storage(
        owner: AccountId,
        cloud_connection_id: CloudConnectionId,
        storage_connection_id: StorageConnectionId,
        provider: CloudProvider,
        provider_account_ref: ProviderAccountRefId,
        oauth_scope_binding: OAuthScopeBindingId,
        state_kind: CloudConnectionStateKind,
        since: Option<UnixSeconds>,
        authorization_lost_cause: Option<AuthorizationLostCause>,
        created_at: UnixSeconds,
        generation: u64,
        last_event_at: UnixSeconds,
        last_operation: Option<CloudConnectionLastOperation>,
    ) -> Self {
        Self {
            owner,
            cloud_connection_id,
            storage_connection_id,
            provider,
            provider_account_ref,
            oauth_scope_binding,
            state_kind,
            since,
            authorization_lost_cause,
            created_at,
            generation,
            last_event_at,
            last_operation,
        }
    }

    #[must_use]
    pub const fn owner(&self) -> AccountId {
        self.owner
    }

    const fn binding(&self) -> InvariantBinding {
        InvariantBinding {
            owner: self.owner,
            cloud_connection_id: self.cloud_connection_id,
            storage_connection_id: self.storage_connection_id,
            provider: self.provider,
            provider_account_ref: self.provider_account_ref,
            oauth_scope_binding: self.oauth_scope_binding,
        }
    }

    #[must_use]
    pub const fn state_kind(&self) -> CloudConnectionStateKind {
        self.state_kind
    }

    #[must_use]
    pub const fn since(&self) -> Option<UnixSeconds> {
        self.since
    }

    #[must_use]
    pub const fn authorization_lost_cause(&self) -> Option<AuthorizationLostCause> {
        self.authorization_lost_cause
    }

    #[must_use]
    pub const fn created_at(&self) -> UnixSeconds {
        self.created_at
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub const fn last_event_at(&self) -> UnixSeconds {
        self.last_event_at
    }

    #[must_use]
    pub const fn last_operation(&self) -> Option<&CloudConnectionLastOperation> {
        self.last_operation.as_ref()
    }
}

binding_getters!(
    VerifiedCloudConnectAssertion,
    VerifiedBrokerHealthEvidence,
    AccountCloudConnection,
    AccountCloudConnectionRecord
);

impl AccountCloudConnection {
    /// Bản ghi để tầng lưu trữ ghi CSDL trong cùng giao dịch/CAS
    /// `generation` với hiệu ứng đã phát. Không dùng để sao chép/cache
    /// aggregate qua request. Thao tác cuối được dựng lại từ
    /// fingerprint đã ghi (aggregate không `Clone` nên bản ghi mang
    /// bản sao logic của thao tác cuối, không phải bản sao aggregate).
    #[must_use]
    pub fn to_record(&self) -> AccountCloudConnectionRecord {
        let (state_kind, since, authorization_lost_cause) = match self.state {
            CloudConnectionState::Connected => (CloudConnectionStateKind::Connected, None, None),
            CloudConnectionState::Degraded { since } => {
                (CloudConnectionStateKind::Degraded, Some(since), None)
            }
            CloudConnectionState::AuthorizationLost { since, cause } => (
                CloudConnectionStateKind::AuthorizationLost,
                Some(since),
                Some(cause),
            ),
            CloudConnectionState::DisconnectedByOwner { since } => (
                CloudConnectionStateKind::DisconnectedByOwner,
                Some(since),
                None,
            ),
        };
        let InvariantBinding {
            owner,
            cloud_connection_id,
            storage_connection_id,
            provider,
            provider_account_ref,
            oauth_scope_binding,
        } = self.binding();
        AccountCloudConnectionRecord {
            owner,
            cloud_connection_id,
            storage_connection_id,
            provider,
            provider_account_ref,
            oauth_scope_binding,
            state_kind,
            since,
            authorization_lost_cause,
            created_at: self.created_at,
            generation: self.generation,
            last_event_at: self.last_event_at,
            last_operation: Some(copy_last_operation(&self.last_operation)),
        }
    }

    /// Dựng lại aggregate từ bản ghi CSDL, đối chiếu hàng rào kỳ vọng
    /// độc lập và kiểm bản ghi bất khả thi fail-closed:
    ///
    /// - hàng rào (tài khoản, cặp định danh, provider, tham chiếu,
    ///   phạm vi, `generation`) khớp bản ghi exact, lệch là
    ///   `SnapshotMismatch`;
    /// - provider đóng, `generation` >= 1, `created_at <=
    ///   last_event_at`, hình dạng trạng thái nhất quán (`Connected`
    ///   không `since`/nguyên nhân, `Degraded`/`DisconnectedByOwner`
    ///   có `since` không nguyên nhân, `AuthorizationLost` có cả hai),
    ///   `since` trong [`created_at`, `last_event_at`];
    /// - thao tác cuối tồn tại, `recorded_at = last_event_at` không
    ///   trước `created_at`, fingerprint khớp exact mọi trục bất biến
    ///   của bản ghi, `generation` kết quả = nền + 1 checked và bằng
    ///   exact `generation` bản ghi (cao hơn/thấp hơn đều
    ///   `InvalidRecord`: thao tác cuối đã ghi chính là lần ghi tạo
    ///   `generation` hiện tại), trạng thái kết quả fingerprint bằng
    ///   trạng thái bản ghi exact;
    /// - cặp (trạng thái, loại thao tác cuối, kết quả ghi, kết luận/
    ///   phương thức) đạt được theo ma trận chuyển trạng thái, gồm
    ///   `since = recorded_at` khi vào trạng thái mới và `since <=
    ///   recorded_at` ở `NoChange`;
    /// - sàn `generation` theo số lần ghi tối thiểu suy từ lịch sử đã
    ///   ghi (genesis 1; suy giảm/mất ủy quyền/ngắt đầu tiên 2;
    ///   `NoChange` sau khi đã vào trạng thái, khôi phục qua sức khỏe
    ///   và kết nối lại ít nhất 3). Equality ở trên làm sàn xét đúng
    ///   `generation` của thao tác cuối: không lách sàn bằng cách
    ///   nâng `generation` bản ghi lên trên `generation` kết quả của
    ///   fingerprint, và cặp không đạt được ở đúng `generation` đó
    ///   vẫn bị sàn từ chối. Sàn vẫn **không** chứng minh toàn bộ
    ///   lịch sử ngoài số lần ghi tối thiểu đó.
    ///
    /// # Errors
    ///
    /// [`CloudConnectionError::SnapshotMismatch`] khi hàng rào kỳ vọng
    /// lệch; [`CloudConnectionError::InvalidRecord`] khi bất biến bản
    /// ghi vỡ.
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) fn rehydrate(
        record: AccountCloudConnectionRecord,
        expected_binding: &ExpectedCloudConnectionBinding,
    ) -> Result<Self, CloudConnectionError> {
        if record.binding() != expected_binding.binding()
            || record.generation != expected_binding.generation
        {
            return Err(CloudConnectionError::SnapshotMismatch);
        }
        let invalid = CloudConnectionError::InvalidRecord;
        if record.provider == CloudProvider::Unknown
            || record.generation == 0
            || record.created_at > record.last_event_at
        {
            return Err(invalid);
        }
        let state = match (
            record.state_kind,
            record.since,
            record.authorization_lost_cause,
        ) {
            (CloudConnectionStateKind::Connected, None, None) => CloudConnectionState::Connected,
            (CloudConnectionStateKind::Degraded, Some(since), None) => {
                CloudConnectionState::Degraded { since }
            }
            (CloudConnectionStateKind::AuthorizationLost, Some(since), Some(cause)) => {
                CloudConnectionState::AuthorizationLost { since, cause }
            }
            (CloudConnectionStateKind::DisconnectedByOwner, Some(since), None) => {
                CloudConnectionState::DisconnectedByOwner { since }
            }
            _ => return Err(invalid),
        };
        if let Some(since) = record.since
            && (since < record.created_at || since > record.last_event_at)
        {
            return Err(invalid);
        }
        let record_binding = record.binding();
        let InvariantBinding {
            owner,
            cloud_connection_id,
            storage_connection_id,
            provider,
            provider_account_ref,
            oauth_scope_binding,
        } = record_binding;
        let Some(last) = record.last_operation else {
            return Err(invalid);
        };
        if last.recorded_at != record.last_event_at || last.recorded_at < record.created_at {
            return Err(invalid);
        }
        let fingerprint = &last.fingerprint;
        if fingerprint.binding() != record_binding
            || fingerprint.resulting_state() != state
            || fingerprint.base_generation().checked_add(1)
                != Some(fingerprint.resulting_generation())
            || fingerprint.resulting_generation() != record.generation
        {
            return Err(invalid);
        }
        let floor = recorded_floor(
            fingerprint,
            last.outcome,
            last.recorded_at,
            record.created_at,
        )
        .ok_or(invalid)?;
        if record.generation < floor {
            return Err(invalid);
        }
        Ok(Self {
            owner,
            cloud_connection_id,
            storage_connection_id,
            provider,
            provider_account_ref,
            oauth_scope_binding,
            state,
            created_at: record.created_at,
            generation: record.generation,
            last_event_at: record.last_event_at,
            last_operation: last,
        })
    }
}

/// Sàn `generation` + tính đạt được của cặp (loại thao tác cuối, kết
/// quả ghi, trạng thái kết quả): `None` là cặp không đạt được. Sàn là
/// số lần ghi tối thiểu của lịch sử ngắn nhất tới đúng thao tác cuối
/// đó (genesis tính 1); caller đã đòi `generation` kết quả của
/// fingerprint bằng exact `generation` bản ghi nên sàn xét đúng
/// `generation` của thao tác cuối, không lách bằng bản ghi khai cao
/// hơn.
fn recorded_floor(
    fingerprint: &CloudConnectionOperationFingerprint,
    outcome: CloudConnectionRecordedOutcome,
    recorded_at: UnixSeconds,
    created_at: UnixSeconds,
) -> Option<u64> {
    use BrokerHealthConclusion as Health;
    use CloudConnectionRecordedOutcome as Recorded;
    use CloudConnectionState as State;
    match fingerprint {
        CloudConnectionOperationFingerprint::Create {
            base_generation,
            resulting_generation,
            resulting_state,
            ..
        } => (outcome == Recorded::Applied
            && *base_generation == 0
            && *resulting_generation == 1
            && *resulting_state == State::Connected
            && recorded_at == created_at)
            .then_some(1),
        CloudConnectionOperationFingerprint::Health {
            conclusion,
            resulting_state,
            ..
        } => match (conclusion, outcome, resulting_state) {
            (Health::Healthy, Recorded::NoChange, State::Connected) => Some(2),
            (Health::Healthy, Recorded::Applied, State::Connected) => Some(3),
            (Health::RefreshFailing, Recorded::Applied, State::Degraded { since })
                if *since == recorded_at =>
            {
                Some(2)
            }
            (Health::RefreshFailing, Recorded::NoChange, State::Degraded { since })
                if *since <= recorded_at =>
            {
                Some(3)
            }
            (
                Health::AuthorizationRevoked | Health::RefreshTokenInvalid,
                Recorded::Applied,
                State::AuthorizationLost { since, cause },
            ) if *since == recorded_at && lost_cause(*conclusion) == Some(*cause) => Some(2),
            (
                Health::AuthorizationRevoked | Health::RefreshTokenInvalid,
                Recorded::NoChange,
                State::AuthorizationLost { since, cause },
            ) if *since <= recorded_at && lost_cause(*conclusion) == Some(*cause) => Some(3),
            _ => None,
        },
        CloudConnectionOperationFingerprint::Disconnect {
            method,
            resulting_state,
            ..
        } => (outcome == Recorded::Applied
            && disconnect_method_allowed(*method)
            && matches!(
                resulting_state,
                State::DisconnectedByOwner { since } if *since == recorded_at
            ))
        .then_some(2),
        CloudConnectionOperationFingerprint::Reconnect {
            resulting_state, ..
        } => (outcome == Recorded::Applied && *resulting_state == State::Connected).then_some(3),
    }
}

/// Dựng lại thao tác cuối cho bản ghi từ fingerprint đã ghi: mọi trường
/// fingerprint là định danh/giá trị đóng sao chép được từng trường,
/// nhưng kiểu fingerprint cố ý không `Clone`/`Copy` để không ai nhân
/// bản thao tác cuối ngoài đường ghi bản ghi này.
fn copy_last_operation(last: &CloudConnectionLastOperation) -> CloudConnectionLastOperation {
    let InvariantBinding {
        owner,
        cloud_connection_id,
        storage_connection_id,
        provider,
        provider_account_ref,
        oauth_scope_binding,
    } = last.fingerprint.binding();
    let base_generation = last.fingerprint.base_generation();
    let resulting_generation = last.fingerprint.resulting_generation();
    let resulting_state = last.fingerprint.resulting_state();
    let fingerprint = match &last.fingerprint {
        CloudConnectionOperationFingerprint::Create { device_id, .. } => {
            CloudConnectionOperationFingerprint::Create {
                owner,
                device_id: *device_id,
                cloud_connection_id,
                storage_connection_id,
                provider,
                provider_account_ref,
                oauth_scope_binding,
                base_generation,
                resulting_generation,
                resulting_state,
            }
        }
        CloudConnectionOperationFingerprint::Health { conclusion, .. } => {
            CloudConnectionOperationFingerprint::Health {
                owner,
                conclusion: *conclusion,
                cloud_connection_id,
                storage_connection_id,
                provider,
                provider_account_ref,
                oauth_scope_binding,
                base_generation,
                resulting_generation,
                resulting_state,
            }
        }
        CloudConnectionOperationFingerprint::Disconnect {
            device_id, method, ..
        } => CloudConnectionOperationFingerprint::Disconnect {
            owner,
            device_id: *device_id,
            method: *method,
            cloud_connection_id,
            storage_connection_id,
            provider,
            provider_account_ref,
            oauth_scope_binding,
            base_generation,
            resulting_generation,
            resulting_state,
        },
        CloudConnectionOperationFingerprint::Reconnect { device_id, .. } => {
            CloudConnectionOperationFingerprint::Reconnect {
                owner,
                device_id: *device_id,
                cloud_connection_id,
                storage_connection_id,
                provider,
                provider_account_ref,
                oauth_scope_binding,
                base_generation,
                resulting_generation,
                resulting_state,
            }
        }
    };
    CloudConnectionLastOperation {
        id: last.id,
        fingerprint,
        outcome: last.outcome,
        recorded_at: last.recorded_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device_registry::{
        AccountDeviceRegistry, DeviceRegistryPolicy, DeviceRegistrySnapshot, EnrollmentEvidence,
        VerifiedPrimaryDeviceApprovalAssertion,
    };
    use crate::ids::{DeviceOperationId, LifecycleOperationId, SensitiveOperationId, SpaceId};
    use crate::lease::PolicyVersion;
    use crate::lifecycle::{
        CloudPolicyEvidence, CloudPolicyState, DeleteMode, SpaceLifecycle, TransitionOutcome,
    };
    use crate::quota::ByteCount;
    use crate::sensitive_action::{
        RestrictionInitiator, SensitiveActionContext, SessionAuthentication,
        VerifiedReauthentication, authorize_sensitive_action,
    };
    use crate::space::Epoch;
    use crate::upload::UploadQuotaSnapshot;
    use uuid::Uuid;

    fn id<T>(raw: u128, from: fn(Uuid) -> Option<T>) -> T {
        from(Uuid::from_u128(raw)).unwrap()
    }

    fn owner() -> AccountId {
        id(1, AccountId::from_uuid)
    }
    fn other() -> AccountId {
        id(2, AccountId::from_uuid)
    }
    fn primary() -> DeviceId {
        id(3, DeviceId::from_uuid)
    }
    fn secondary() -> DeviceId {
        id(4, DeviceId::from_uuid)
    }
    fn cloud() -> CloudConnectionId {
        id(5, CloudConnectionId::from_uuid)
    }
    fn storage() -> StorageConnectionId {
        id(6, StorageConnectionId::from_uuid)
    }
    fn provider_ref() -> ProviderAccountRefId {
        id(7, ProviderAccountRefId::from_uuid)
    }
    fn scope() -> OAuthScopeBindingId {
        id(8, OAuthScopeBindingId::from_uuid)
    }
    fn op(raw: u128) -> CloudConnectionOperationId {
        id(100 + raw, CloudConnectionOperationId::from_uuid)
    }
    fn at(secs: i64) -> UnixSeconds {
        UnixSeconds::new(secs)
    }
    fn policy() -> CloudConnectionPolicy {
        CloudConnectionPolicy {
            max_assertion_window_secs: 300,
        }
    }
    fn sensitive_policy() -> SensitiveActionPolicy {
        SensitiveActionPolicy {
            max_reauthentication_window_secs: 300,
        }
    }

    fn snapshot_with(
        account_id: AccountId,
        account_state: AccountState,
        device_id: Option<DeviceId>,
        device_trust: DeviceTrustState,
        restriction: AccountRestriction,
    ) -> CloudConnectionSnapshot {
        CloudConnectionSnapshot::new(
            account_id,
            account_state,
            device_id,
            device_trust,
            restriction,
        )
    }

    fn primary_snapshot() -> CloudConnectionSnapshot {
        snapshot_with(
            owner(),
            AccountState::Active,
            Some(primary()),
            DeviceTrustState::TrustedPrimary,
            AccountRestriction::None,
        )
    }

    fn health_snapshot() -> CloudConnectionSnapshot {
        snapshot_with(
            owner(),
            AccountState::Active,
            None,
            DeviceTrustState::Untrusted,
            AccountRestriction::None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn assertion_axes(
        operation_id: CloudConnectionOperationId,
        account_id: AccountId,
        device_id: DeviceId,
        cloud_connection_id: CloudConnectionId,
        storage_connection_id: StorageConnectionId,
        provider: CloudProvider,
        provider_account_ref: ProviderAccountRefId,
        oauth_scope_binding: OAuthScopeBindingId,
        expected_generation: u64,
        observed_at: i64,
        valid_until: i64,
    ) -> VerifiedCloudConnectAssertion {
        VerifiedCloudConnectAssertion::from_server_verification(
            account_id,
            device_id,
            cloud_connection_id,
            storage_connection_id,
            provider,
            provider_account_ref,
            oauth_scope_binding,
            operation_id,
            expected_generation,
            at(observed_at),
            at(valid_until),
        )
    }

    fn assertion(
        operation_id: CloudConnectionOperationId,
        expected_generation: u64,
        now: i64,
    ) -> VerifiedCloudConnectAssertion {
        assertion_axes(
            operation_id,
            owner(),
            primary(),
            cloud(),
            storage(),
            CloudProvider::GoogleDrive,
            provider_ref(),
            scope(),
            expected_generation,
            now,
            now + 100,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn health_axes(
        operation_id: CloudConnectionOperationId,
        account_id: AccountId,
        cloud_connection_id: CloudConnectionId,
        storage_connection_id: StorageConnectionId,
        provider: CloudProvider,
        provider_account_ref: ProviderAccountRefId,
        oauth_scope_binding: OAuthScopeBindingId,
        expected_generation: u64,
        conclusion: BrokerHealthConclusion,
        observed_at: i64,
        valid_until: i64,
    ) -> VerifiedBrokerHealthEvidence {
        VerifiedBrokerHealthEvidence::from_server_verification(
            account_id,
            cloud_connection_id,
            storage_connection_id,
            provider,
            provider_account_ref,
            oauth_scope_binding,
            operation_id,
            expected_generation,
            conclusion,
            at(observed_at),
            at(valid_until),
        )
    }

    fn health_evidence(
        operation_id: CloudConnectionOperationId,
        expected_generation: u64,
        conclusion: BrokerHealthConclusion,
        now: i64,
    ) -> VerifiedBrokerHealthEvidence {
        health_axes(
            operation_id,
            owner(),
            cloud(),
            storage(),
            CloudProvider::GoogleDrive,
            provider_ref(),
            scope(),
            expected_generation,
            conclusion,
            now,
            now + 100,
        )
    }

    /// Binding phiên presenter fixture cho sổ thiết bị: bằng chứng
    /// trình cho `AccountDeviceRegistry` bind exact binding này và
    /// caller truyền nó làm `expected_session_binding`.
    fn presenter_session_binding() -> crate::sensitive_action::GrantSessionBinding {
        crate::sensitive_action::GrantSessionBinding::from_server_session(uuid::Uuid::from_u128(
            0x5052_4553_454e_5431,
        ))
        .unwrap()
    }

    fn grant_axes(
        operation_id: CloudConnectionOperationId,
        account_id: AccountId,
        device_id: DeviceId,
        action: SensitiveAction,
        method: ReauthenticationMethod,
        observed_at: i64,
        valid_until: i64,
    ) -> SensitiveActionGrant {
        grant_axes_in_session(
            operation_id,
            account_id,
            device_id,
            action,
            method,
            observed_at,
            valid_until,
            Some(presenter_session_binding()),
        )
    }

    /// Fixture linh hoạt để thử grant đúng phiên, sai phiên và grant
    /// cũ không bind; các đường happy path đều truyền binding riêng.
    #[allow(clippy::too_many_arguments)]
    fn grant_axes_in_session(
        operation_id: CloudConnectionOperationId,
        account_id: AccountId,
        device_id: DeviceId,
        action: SensitiveAction,
        method: ReauthenticationMethod,
        observed_at: i64,
        valid_until: i64,
        session_binding: Option<crate::sensitive_action::GrantSessionBinding>,
    ) -> SensitiveActionGrant {
        let context = SensitiveActionContext {
            account_id,
            account_state: AccountState::Active,
            device_id: Some(device_id),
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
            Some(session_binding) => {
                VerifiedReauthentication::from_server_verification_with_binding_and_session(
                    account_id,
                    Some(device_id),
                    id(
                        operation_id.as_uuid().as_u128(),
                        SensitiveOperationId::from_uuid,
                    ),
                    action,
                    method,
                    at(observed_at),
                    at(valid_until),
                    binding,
                    session_binding,
                )
            }
            None => VerifiedReauthentication::from_server_verification_with_binding(
                account_id,
                Some(device_id),
                id(
                    operation_id.as_uuid().as_u128(),
                    SensitiveOperationId::from_uuid,
                ),
                action,
                method,
                at(observed_at),
                at(valid_until),
                binding,
            ),
        };
        authorize_sensitive_action(
            context,
            action,
            Some(evidence),
            SensitiveActionPolicy {
                max_reauthentication_window_secs: 300,
            },
            at(observed_at),
        )
        .unwrap()
    }

    fn grant(operation_id: CloudConnectionOperationId, now: i64) -> SensitiveActionGrant {
        grant_axes(
            operation_id,
            owner(),
            primary(),
            SensitiveAction::DisconnectCloud {
                connection: cloud(),
            },
            ReauthenticationMethod::VaultPassword,
            now,
            now + 100,
        )
    }

    fn created() -> AccountCloudConnection {
        AccountCloudConnection::create(
            op(1),
            &primary_snapshot(),
            assertion(op(1), 0, 1000),
            policy(),
            at(1000),
        )
        .unwrap()
    }

    fn health(
        agg: &mut AccountCloudConnection,
        operation: u128,
        conclusion: BrokerHealthConclusion,
        now: i64,
    ) -> Result<CloudConnectionOutcome, CloudConnectionError> {
        let generation = agg.generation();
        agg.observe_broker_health(
            op(operation),
            &health_snapshot(),
            health_evidence(op(operation), generation, conclusion, now),
            policy(),
            at(now),
        )
    }

    fn degraded() -> AccountCloudConnection {
        let mut agg = created();
        health(&mut agg, 2, BrokerHealthConclusion::RefreshFailing, 1010).unwrap();
        agg
    }

    fn auth_lost() -> AccountCloudConnection {
        let mut agg = created();
        health(
            &mut agg,
            2,
            BrokerHealthConclusion::AuthorizationRevoked,
            1010,
        )
        .unwrap();
        agg
    }

    #[test]
    fn disconnect_cloud_requires_presenter_session_binding() {
        let mut connection = created();
        let before = qa_unchanged(&connection);
        let make_grant = |session_binding| {
            grant_axes_in_session(
                op(2),
                owner(),
                primary(),
                SensitiveAction::DisconnectCloud {
                    connection: cloud(),
                },
                ReauthenticationMethod::VaultPassword,
                1010,
                1110,
                session_binding,
            )
        };
        for session in [
            None,
            Some(GrantSessionBinding::from_server_session(uuid::Uuid::from_u128(99)).unwrap()),
        ] {
            assert_eq!(
                connection
                    .disconnect(
                        op(2),
                        &primary_snapshot(),
                        make_grant(session),
                        presenter_session_binding(),
                        policy(),
                        sensitive_policy(),
                        at(1010)
                    )
                    .unwrap_err(),
                CloudConnectionError::GrantMismatch
            );
            assert_eq!(qa_unchanged(&connection), before);
        }
        connection
            .disconnect(
                op(2),
                &primary_snapshot(),
                grant(op(2), 1010),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1010),
            )
            .unwrap();
        let after = qa_unchanged(&connection);
        assert_eq!(
            connection
                .disconnect(
                    op(2),
                    &primary_snapshot(),
                    make_grant(None),
                    presenter_session_binding(),
                    policy(),
                    sensitive_policy(),
                    at(1011)
                )
                .unwrap_err(),
            CloudConnectionError::GrantMismatch
        );
        assert_eq!(qa_unchanged(&connection), after);
        assert_eq!(
            connection
                .disconnect(
                    op(2),
                    &primary_snapshot(),
                    grant(op(2), 1011),
                    presenter_session_binding(),
                    policy(),
                    sensitive_policy(),
                    at(1011)
                )
                .unwrap(),
            CloudConnectionOutcome::AlreadyApplied
        );
    }

    fn disconnected() -> AccountCloudConnection {
        let mut agg = created();
        agg.disconnect(
            op(2),
            &primary_snapshot(),
            grant(op(2), 1010),
            presenter_session_binding(),
            policy(),
            sensitive_policy(),
            at(1010),
        )
        .unwrap();
        agg
    }

    fn degraded_effects() -> Vec<CloudConnectionEffect> {
        vec![
            CloudConnectionEffect::Audit(CloudConnectionAuditKind::RefreshFailing),
            CloudConnectionEffect::NotifyOwner(CloudConnectionNotificationKind::ReconnectAdvised),
        ]
    }

    fn lost_effects() -> Vec<CloudConnectionEffect> {
        vec![
            CloudConnectionEffect::Audit(CloudConnectionAuditKind::AuthorizationLost),
            CloudConnectionEffect::LockSpacesUsingConnection,
            CloudConnectionEffect::DestroyStoredRefreshToken,
            CloudConnectionEffect::NotifyOwner(CloudConnectionNotificationKind::ConnectionLost),
        ]
    }

    fn disconnect_effects() -> Vec<CloudConnectionEffect> {
        vec![
            CloudConnectionEffect::Audit(CloudConnectionAuditKind::DisconnectedByOwner),
            CloudConnectionEffect::LockSpacesUsingConnection,
            CloudConnectionEffect::DestroyStoredRefreshToken,
            CloudConnectionEffect::NotifyOwnerSecurityEvent(
                CloudConnectionNotificationKind::DisconnectedByOwner,
            ),
        ]
    }

    fn reconnect_effects() -> Vec<CloudConnectionEffect> {
        vec![
            CloudConnectionEffect::Audit(CloudConnectionAuditKind::Reconnected),
            CloudConnectionEffect::UnlockSpacesUsingConnection,
            CloudConnectionEffect::NotifyOwner(CloudConnectionNotificationKind::ConnectionRestored),
        ]
    }

    #[test]
    fn create_genesis_connected_generation_one_and_serving() {
        let agg = created();
        assert_eq!(agg.state(), CloudConnectionState::Connected);
        assert_eq!(agg.serving_state(), CloudServingState::Usable);
        assert_eq!(agg.generation(), 1);
        assert_eq!(agg.created_at(), at(1000));
        assert_eq!(agg.last_event_at(), at(1000));
        assert_eq!(agg.owner(), owner());
        assert_eq!(agg.cloud_connection_id(), cloud());
        assert_eq!(agg.storage_connection_id(), storage());
        assert_eq!(agg.provider(), CloudProvider::GoogleDrive);
        assert_eq!(agg.provider_account_ref(), provider_ref());
        assert_eq!(agg.oauth_scope_binding(), scope());
        // OneDrive cũng là provider đóng hợp lệ.
        let onedrive = AccountCloudConnection::create(
            op(9),
            &primary_snapshot(),
            assertion_axes(
                op(9),
                owner(),
                primary(),
                cloud(),
                storage(),
                CloudProvider::OneDrive,
                provider_ref(),
                scope(),
                0,
                1000,
                1100,
            ),
            policy(),
            at(1000),
        )
        .unwrap();
        assert_eq!(onedrive.provider(), CloudProvider::OneDrive);
    }

    #[test]
    fn create_authority_and_provider_rejections() {
        let cases: Vec<(CloudConnectionSnapshot, CloudConnectionError)> = vec![
            (
                snapshot_with(
                    other(),
                    AccountState::Active,
                    Some(primary()),
                    DeviceTrustState::TrustedPrimary,
                    AccountRestriction::None,
                ),
                CloudConnectionError::SnapshotMismatch,
            ),
            (
                snapshot_with(
                    owner(),
                    AccountState::Inactive,
                    Some(primary()),
                    DeviceTrustState::TrustedPrimary,
                    AccountRestriction::None,
                ),
                CloudConnectionError::AccountNotActive,
            ),
            (
                snapshot_with(
                    owner(),
                    AccountState::Unknown,
                    Some(primary()),
                    DeviceTrustState::TrustedPrimary,
                    AccountRestriction::None,
                ),
                CloudConnectionError::AccountStateUnknown,
            ),
            (
                snapshot_with(
                    owner(),
                    AccountState::Active,
                    Some(primary()),
                    DeviceTrustState::TrustedPrimary,
                    AccountRestriction::PendingEmailChangeWithoutOldEmail {
                        initiator: RestrictionInitiator::Unknown,
                    },
                ),
                CloudConnectionError::AccountRestricted,
            ),
            (
                snapshot_with(
                    owner(),
                    AccountState::Active,
                    Some(primary()),
                    DeviceTrustState::TrustedPrimary,
                    AccountRestriction::Unknown,
                ),
                CloudConnectionError::RestrictionUnknown,
            ),
            (
                snapshot_with(
                    owner(),
                    AccountState::Active,
                    Some(secondary()),
                    DeviceTrustState::TrustedSecondary,
                    AccountRestriction::None,
                ),
                CloudConnectionError::DeviceNotPrimary,
            ),
            (
                snapshot_with(
                    owner(),
                    AccountState::Active,
                    None,
                    DeviceTrustState::Untrusted,
                    AccountRestriction::None,
                ),
                CloudConnectionError::DeviceNotTrusted,
            ),
            (
                snapshot_with(
                    owner(),
                    AccountState::Active,
                    Some(primary()),
                    DeviceTrustState::Revoked,
                    AccountRestriction::None,
                ),
                CloudConnectionError::DeviceUnavailable,
            ),
            (
                snapshot_with(
                    owner(),
                    AccountState::Active,
                    Some(primary()),
                    DeviceTrustState::Unknown,
                    AccountRestriction::None,
                ),
                CloudConnectionError::DeviceUnknown,
            ),
            (
                snapshot_with(
                    owner(),
                    AccountState::Active,
                    None,
                    DeviceTrustState::TrustedPrimary,
                    AccountRestriction::None,
                ),
                CloudConnectionError::SnapshotMismatch,
            ),
        ];
        for (snapshot, expected) in cases {
            assert_eq!(
                AccountCloudConnection::create(
                    op(1),
                    &snapshot,
                    assertion(op(1), 0, 1000),
                    policy(),
                    at(1000),
                )
                .err(),
                Some(expected)
            );
        }
        // Provider Unknown bị từ chối; gắn kết lệch thắng provider.
        assert_eq!(
            AccountCloudConnection::create(
                op(1),
                &primary_snapshot(),
                assertion_axes(
                    op(1),
                    owner(),
                    primary(),
                    cloud(),
                    storage(),
                    CloudProvider::Unknown,
                    provider_ref(),
                    scope(),
                    0,
                    1000,
                    1100,
                ),
                policy(),
                at(1000),
            )
            .err(),
            Some(CloudConnectionError::UnsupportedProvider)
        );
    }

    #[test]
    fn create_assertion_binding_before_window_and_boundaries() {
        // Lệch thao tác/thiết bị/expected_generation: gắn kết trước cửa sổ.
        for bad in [
            assertion_axes(
                op(2),
                owner(),
                primary(),
                cloud(),
                storage(),
                CloudProvider::GoogleDrive,
                provider_ref(),
                scope(),
                0,
                0,
                10,
            ),
            assertion_axes(
                op(1),
                owner(),
                secondary(),
                cloud(),
                storage(),
                CloudProvider::GoogleDrive,
                provider_ref(),
                scope(),
                0,
                0,
                10,
            ),
        ] {
            assert_eq!(
                AccountCloudConnection::create(
                    op(1),
                    &primary_snapshot(),
                    bad,
                    policy(),
                    at(1000),
                )
                .err(),
                Some(CloudConnectionError::AssertionMismatch)
            );
        }
        assert_eq!(
            AccountCloudConnection::create(
                op(1),
                &primary_snapshot(),
                assertion(op(1), 1, 1000),
                policy(),
                at(1000),
            )
            .err(),
            Some(CloudConnectionError::SnapshotMismatch)
        );
        // Cửa sổ dài hơn trần, tương lai, now == valid_until.
        assert_eq!(
            AccountCloudConnection::create(
                op(1),
                &primary_snapshot(),
                assertion_axes(
                    op(1),
                    owner(),
                    primary(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    0,
                    1000,
                    1301,
                ),
                policy(),
                at(1000),
            )
            .err(),
            Some(CloudConnectionError::AssertionWindowTooLong)
        );
        for (observed, valid, now) in [(1100, 1200, 1000), (900, 1000, 1000)] {
            assert_eq!(
                AccountCloudConnection::create(
                    op(1),
                    &primary_snapshot(),
                    assertion_axes(
                        op(1),
                        owner(),
                        primary(),
                        cloud(),
                        storage(),
                        CloudProvider::GoogleDrive,
                        provider_ref(),
                        scope(),
                        0,
                        observed,
                        valid,
                    ),
                    policy(),
                    at(now),
                )
                .err(),
                Some(CloudConnectionError::AssertionOutsideValidityWindow)
            );
        }
        // Đúng trần được chấp nhận.
        assert!(
            AccountCloudConnection::create(
                op(1),
                &primary_snapshot(),
                assertion_axes(
                    op(1),
                    owner(),
                    primary(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    0,
                    1000,
                    1300,
                ),
                policy(),
                at(1000),
            )
            .is_ok()
        );
    }

    #[test]
    fn cto_window_cap_matrix_entry_and_boundaries() {
        // Ma trận trần CTO 900 qua entry thật create (cửa sổ dài
        // 100): 899/900 qua, 901/0/-1/i64::MAX InvalidPolicy;
        // struct-literal và gán lại trường pub đều bị chặn.
        let create = |observed: i64, valid: i64, now: i64, policy_value: CloudConnectionPolicy| {
            AccountCloudConnection::create(
                op(900),
                &primary_snapshot(),
                assertion_axes(
                    op(900),
                    owner(),
                    primary(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    0,
                    observed,
                    valid,
                ),
                policy_value,
                at(now),
            )
        };
        for cap in [899, 900] {
            assert!(
                create(
                    1000,
                    1100,
                    1000,
                    CloudConnectionPolicy {
                        max_assertion_window_secs: cap,
                    },
                )
                .is_ok(),
                "cap={cap}"
            );
        }
        let mut pub_policy = CloudConnectionPolicy::cto();
        pub_policy.max_assertion_window_secs = 901;
        for policy_value in [
            CloudConnectionPolicy {
                max_assertion_window_secs: 901,
            },
            CloudConnectionPolicy {
                max_assertion_window_secs: 0,
            },
            CloudConnectionPolicy {
                max_assertion_window_secs: -1,
            },
            CloudConnectionPolicy {
                max_assertion_window_secs: i64::MAX,
            },
            pub_policy,
        ] {
            assert_eq!(
                create(1000, 1100, 1000, policy_value).err(),
                Some(CloudConnectionError::InvalidPolicy)
            );
        }
        // Biên độ dài đúng trần/quá 1, now = valid-1/valid,
        // observed > now, tràn MIN..MAX không panic.
        let cap_policy = CloudConnectionPolicy::cto();
        assert!(create(1000, 1900, 1000, cap_policy).is_ok());
        assert_eq!(
            create(1000, 1901, 1000, cap_policy).err(),
            Some(CloudConnectionError::AssertionWindowTooLong)
        );
        assert!(create(1000, 1100, 1099, cap_policy).is_ok());
        for (observed, valid, now) in [(1000, 1100, 1100), (1001, 1100, 1000)] {
            assert_eq!(
                create(observed, valid, now, cap_policy).err(),
                Some(CloudConnectionError::AssertionOutsideValidityWindow)
            );
        }
        assert_eq!(
            create(i64::MIN, i64::MAX, 1000, cap_policy).err(),
            Some(CloudConnectionError::AssertionWindowTooLong)
        );
    }

    #[test]
    fn policy_zero_negative_extreme_and_window_overflow() {
        for bad in [0, -1, i64::MIN] {
            assert_eq!(
                AccountCloudConnection::create(
                    op(1),
                    &primary_snapshot(),
                    assertion(op(1), 0, 1000),
                    CloudConnectionPolicy {
                        max_assertion_window_secs: bad,
                    },
                    at(1000),
                )
                .err(),
                Some(CloudConnectionError::InvalidPolicy)
            );
        }
        // Trần vượt CTO 900 (kể cả i64::MAX) bị InvalidPolicy;
        // tràn độ dài checked MIN..MAX vẫn fail TooLong ở trần 900.
        assert_eq!(
            AccountCloudConnection::create(
                op(1),
                &primary_snapshot(),
                assertion(op(1), 0, 1000),
                CloudConnectionPolicy {
                    max_assertion_window_secs: 901,
                },
                at(1000),
            )
            .err(),
            Some(CloudConnectionError::InvalidPolicy)
        );
        assert_eq!(
            AccountCloudConnection::create(
                op(1),
                &primary_snapshot(),
                assertion_axes(
                    op(1),
                    owner(),
                    primary(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    0,
                    0,
                    i64::MAX,
                ),
                CloudConnectionPolicy {
                    max_assertion_window_secs: i64::MAX,
                },
                at(1000),
            )
            .err(),
            Some(CloudConnectionError::InvalidPolicy)
        );
        assert_eq!(
            AccountCloudConnection::create(
                op(1),
                &primary_snapshot(),
                assertion_axes(
                    op(1),
                    owner(),
                    primary(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    0,
                    i64::MIN,
                    i64::MAX,
                ),
                CloudConnectionPolicy {
                    max_assertion_window_secs: 900,
                },
                at(1000),
            )
            .err(),
            Some(CloudConnectionError::AssertionWindowTooLong)
        );
    }

    #[test]
    #[allow(clippy::type_complexity)]
    fn health_matrix_every_state_times_conclusion() {
        use AuthorizationLostCause as Cause;
        use BrokerHealthConclusion as Health;
        use CloudConnectionState as State;
        // (trạng thái đầu, kết luận, kết quả kỳ vọng)
        type Expected = Result<(State, CloudConnectionOutcome), CloudConnectionError>;
        let cases: Vec<(fn() -> AccountCloudConnection, Health, Expected)> = vec![
            (
                created,
                Health::Healthy,
                Ok((State::Connected, CloudConnectionOutcome::NoChange)),
            ),
            (
                created,
                Health::RefreshFailing,
                Ok((
                    State::Degraded { since: at(1020) },
                    CloudConnectionOutcome::Applied {
                        effects: degraded_effects(),
                    },
                )),
            ),
            (
                created,
                Health::AuthorizationRevoked,
                Ok((
                    State::AuthorizationLost {
                        since: at(1020),
                        cause: Cause::RevokedAtProvider,
                    },
                    CloudConnectionOutcome::Applied {
                        effects: lost_effects(),
                    },
                )),
            ),
            (
                created,
                Health::RefreshTokenInvalid,
                Ok((
                    State::AuthorizationLost {
                        since: at(1020),
                        cause: Cause::RefreshTokenInvalid,
                    },
                    CloudConnectionOutcome::Applied {
                        effects: lost_effects(),
                    },
                )),
            ),
            (
                degraded,
                Health::Healthy,
                Ok((
                    State::Connected,
                    CloudConnectionOutcome::Applied {
                        effects: vec![CloudConnectionEffect::Audit(
                            CloudConnectionAuditKind::Recovered,
                        )],
                    },
                )),
            ),
            (
                degraded,
                Health::RefreshFailing,
                Ok((
                    State::Degraded { since: at(1010) },
                    CloudConnectionOutcome::NoChange,
                )),
            ),
            (
                degraded,
                Health::AuthorizationRevoked,
                Ok((
                    State::AuthorizationLost {
                        since: at(1020),
                        cause: Cause::RevokedAtProvider,
                    },
                    CloudConnectionOutcome::Applied {
                        effects: lost_effects(),
                    },
                )),
            ),
            (
                degraded,
                Health::RefreshTokenInvalid,
                Ok((
                    State::AuthorizationLost {
                        since: at(1020),
                        cause: Cause::RefreshTokenInvalid,
                    },
                    CloudConnectionOutcome::Applied {
                        effects: lost_effects(),
                    },
                )),
            ),
            (
                auth_lost,
                Health::Healthy,
                Err(CloudConnectionError::InvalidPhase),
            ),
            (
                auth_lost,
                Health::RefreshFailing,
                Err(CloudConnectionError::InvalidPhase),
            ),
            (
                auth_lost,
                Health::AuthorizationRevoked,
                Ok((
                    State::AuthorizationLost {
                        since: at(1010),
                        cause: Cause::RevokedAtProvider,
                    },
                    CloudConnectionOutcome::NoChange,
                )),
            ),
            (
                auth_lost,
                Health::RefreshTokenInvalid,
                Err(CloudConnectionError::InvalidPhase),
            ),
            (
                disconnected,
                Health::Healthy,
                Err(CloudConnectionError::InvalidPhase),
            ),
            (
                disconnected,
                Health::RefreshFailing,
                Err(CloudConnectionError::InvalidPhase),
            ),
            (
                disconnected,
                Health::AuthorizationRevoked,
                Err(CloudConnectionError::InvalidPhase),
            ),
            (
                disconnected,
                Health::RefreshTokenInvalid,
                Err(CloudConnectionError::InvalidPhase),
            ),
        ];
        for (build, conclusion, expected) in cases {
            let mut agg = build();
            let before_generation = agg.generation();
            let before_state = agg.state();
            let result = health(&mut agg, 3, conclusion, 1020);
            match expected {
                Ok((state, outcome)) => {
                    assert_eq!(result, Ok(outcome));
                    assert_eq!(agg.state(), state);
                    assert_eq!(agg.generation(), before_generation + 1);
                    assert_eq!(agg.last_event_at(), at(1020));
                }
                Err(error) => {
                    assert_eq!(result, Err(error));
                    assert_eq!(agg.state(), before_state);
                    assert_eq!(agg.generation(), before_generation);
                }
            }
            // Unknown luôn bị từ chối không đổi trạng thái ở mọi pha.
            let mut agg = build();
            let before = (agg.state(), agg.generation());
            assert_eq!(
                health(&mut agg, 3, Health::Unknown, 1020),
                Err(CloudConnectionError::UnknownHealthConclusion)
            );
            assert_eq!((agg.state(), agg.generation()), before);
        }
    }

    #[test]
    fn health_unknown_rejected_at_phase_step_after_retry_binding_window() {
        // Thứ tự cố định: Unknown chỉ bị từ chối ở bước pha, sau
        // nhận diện thử lại/xung đột + gắn kết + cửa sổ. Mọi từ chối
        // đều không đổi trạng thái/generation/mốc sự kiện, không
        // hiệu ứng.
        let unchanged =
            |agg: &AccountCloudConnection| (agg.state(), agg.generation(), agg.last_event_at());
        // Thử lại cùng operation-id với thao tác cuối nhưng khác trục
        // kết luận (Unknown thay RefreshFailing): xung đột thắng
        // Unknown.
        let mut agg = degraded();
        let before = unchanged(&agg);
        assert_eq!(
            health(&mut agg, 2, BrokerHealthConclusion::Unknown, 1020),
            Err(CloudConnectionError::OperationConflict)
        );
        assert_eq!(unchanged(&agg), before);
        // Bằng chứng Unknown lệch gắn kết: lỗi gắn kết thắng Unknown.
        let mut agg = degraded();
        let before = unchanged(&agg);
        assert_eq!(
            agg.observe_broker_health(
                op(3),
                &health_snapshot(),
                health_axes(
                    op(3),
                    owner(),
                    id(15, CloudConnectionId::from_uuid),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    2,
                    BrokerHealthConclusion::Unknown,
                    1020,
                    1120,
                ),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::EvidenceMismatch)
        );
        assert_eq!(unchanged(&agg), before);
        // expected_generation lệch và cửa sổ hết hạn cũng thắng
        // Unknown.
        let mut agg = degraded();
        let before = unchanged(&agg);
        assert_eq!(
            agg.observe_broker_health(
                op(3),
                &health_snapshot(),
                health_evidence(op(3), 1, BrokerHealthConclusion::Unknown, 1020),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::SnapshotMismatch)
        );
        assert_eq!(unchanged(&agg), before);
        let mut agg = degraded();
        let before = unchanged(&agg);
        assert_eq!(
            agg.observe_broker_health(
                op(3),
                &health_snapshot(),
                health_axes(
                    op(3),
                    owner(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    2,
                    BrokerHealthConclusion::Unknown,
                    900,
                    1000,
                ),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::EvidenceOutsideValidityWindow)
        );
        assert_eq!(unchanged(&agg), before);
        // Unknown sạch qua mọi bước trước vẫn bị từ chối ở bước pha.
        let mut agg = degraded();
        let before = unchanged(&agg);
        assert_eq!(
            health(&mut agg, 3, BrokerHealthConclusion::Unknown, 1020),
            Err(CloudConnectionError::UnknownHealthConclusion)
        );
        assert_eq!(unchanged(&agg), before);
    }

    #[test]
    fn degraded_notify_once_per_episode_and_new_episode_after_recovery() {
        let mut agg = created();
        assert_eq!(
            health(&mut agg, 2, BrokerHealthConclusion::RefreshFailing, 1010),
            Ok(CloudConnectionOutcome::Applied {
                effects: degraded_effects(),
            })
        );
        assert_eq!(agg.serving_state(), CloudServingState::UsableDegraded);
        // Cùng đợt: NoChange ghi bản ghi, không thông báo lại, since giữ.
        assert_eq!(
            health(&mut agg, 3, BrokerHealthConclusion::RefreshFailing, 1020),
            Ok(CloudConnectionOutcome::NoChange)
        );
        assert_eq!(
            agg.state(),
            CloudConnectionState::Degraded { since: at(1010) }
        );
        assert_eq!(agg.generation(), 3);
        // Khôi phục qua sức khỏe: audit, không thông báo.
        assert_eq!(
            health(&mut agg, 4, BrokerHealthConclusion::Healthy, 1030),
            Ok(CloudConnectionOutcome::Applied {
                effects: vec![CloudConnectionEffect::Audit(
                    CloudConnectionAuditKind::Recovered,
                )],
            })
        );
        // Đợt suy giảm mới: thông báo lại đúng một lần.
        assert_eq!(
            health(&mut agg, 5, BrokerHealthConclusion::RefreshFailing, 1040),
            Ok(CloudConnectionOutcome::Applied {
                effects: degraded_effects(),
            })
        );
    }

    #[test]
    fn health_authority_inactive_accepted_unknown_and_restriction() {
        let mut agg = created();
        let inactive = snapshot_with(
            owner(),
            AccountState::Inactive,
            None,
            DeviceTrustState::Untrusted,
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Unknown,
            },
        );
        assert_eq!(
            agg.observe_broker_health(
                op(2),
                &inactive,
                health_evidence(op(2), 1, BrokerHealthConclusion::AuthorizationRevoked, 1010,),
                policy(),
                at(1010),
            ),
            Ok(CloudConnectionOutcome::Applied {
                effects: lost_effects(),
            })
        );
        for (snapshot, expected) in [
            (
                snapshot_with(
                    owner(),
                    AccountState::Unknown,
                    None,
                    DeviceTrustState::Untrusted,
                    AccountRestriction::None,
                ),
                CloudConnectionError::AccountStateUnknown,
            ),
            (
                snapshot_with(
                    owner(),
                    AccountState::Active,
                    None,
                    DeviceTrustState::Untrusted,
                    AccountRestriction::Unknown,
                ),
                CloudConnectionError::RestrictionUnknown,
            ),
            (
                snapshot_with(
                    other(),
                    AccountState::Active,
                    None,
                    DeviceTrustState::Untrusted,
                    AccountRestriction::None,
                ),
                CloudConnectionError::SnapshotMismatch,
            ),
        ] {
            let mut agg = created();
            assert_eq!(
                agg.observe_broker_health(
                    op(2),
                    &snapshot,
                    health_evidence(op(2), 1, BrokerHealthConclusion::Healthy, 1010),
                    policy(),
                    at(1010),
                ),
                Err(expected)
            );
        }
    }

    #[test]
    fn health_binding_each_axis_before_window_and_stale_evidence() {
        let other_cloud = id(15, CloudConnectionId::from_uuid);
        let other_storage = id(16, StorageConnectionId::from_uuid);
        let other_ref = id(17, ProviderAccountRefId::from_uuid);
        let other_scope = id(18, OAuthScopeBindingId::from_uuid);
        // Mọi trục lệch + cửa sổ đã hết hạn: gắn kết thắng cửa sổ.
        let bad_evidence = vec![
            health_axes(
                op(3),
                owner(),
                cloud(),
                storage(),
                CloudProvider::GoogleDrive,
                provider_ref(),
                scope(),
                1,
                BrokerHealthConclusion::Healthy,
                0,
                10,
            ),
            health_axes(
                op(2),
                other(),
                cloud(),
                storage(),
                CloudProvider::GoogleDrive,
                provider_ref(),
                scope(),
                1,
                BrokerHealthConclusion::Healthy,
                0,
                10,
            ),
            health_axes(
                op(2),
                owner(),
                other_cloud,
                storage(),
                CloudProvider::GoogleDrive,
                provider_ref(),
                scope(),
                1,
                BrokerHealthConclusion::Healthy,
                0,
                10,
            ),
            health_axes(
                op(2),
                owner(),
                cloud(),
                other_storage,
                CloudProvider::GoogleDrive,
                provider_ref(),
                scope(),
                1,
                BrokerHealthConclusion::Healthy,
                0,
                10,
            ),
            health_axes(
                op(2),
                owner(),
                cloud(),
                storage(),
                CloudProvider::OneDrive,
                provider_ref(),
                scope(),
                1,
                BrokerHealthConclusion::Healthy,
                0,
                10,
            ),
            health_axes(
                op(2),
                owner(),
                cloud(),
                storage(),
                CloudProvider::Unknown,
                provider_ref(),
                scope(),
                1,
                BrokerHealthConclusion::Healthy,
                0,
                10,
            ),
            health_axes(
                op(2),
                owner(),
                cloud(),
                storage(),
                CloudProvider::GoogleDrive,
                other_ref,
                scope(),
                1,
                BrokerHealthConclusion::Healthy,
                0,
                10,
            ),
            health_axes(
                op(2),
                owner(),
                cloud(),
                storage(),
                CloudProvider::GoogleDrive,
                provider_ref(),
                other_scope,
                1,
                BrokerHealthConclusion::Healthy,
                0,
                10,
            ),
        ];
        for evidence in bad_evidence {
            let mut agg = created();
            assert_eq!(
                agg.observe_broker_health(op(2), &health_snapshot(), evidence, policy(), at(1010),),
                Err(CloudConnectionError::EvidenceMismatch)
            );
            assert_eq!(agg.generation(), 1);
        }
        // expected_generation lệch là SnapshotMismatch, kể cả cùng giây.
        let mut agg = degraded();
        assert_eq!(
            agg.observe_broker_health(
                op(3),
                &health_snapshot(),
                health_evidence(op(3), 1, BrokerHealthConclusion::Healthy, 1010),
                policy(),
                at(1010),
            ),
            Err(CloudConnectionError::SnapshotMismatch)
        );
        // Quan sát trước mốc sự kiện cuối bị từ chối.
        assert_eq!(
            agg.observe_broker_health(
                op(3),
                &health_snapshot(),
                health_axes(
                    op(3),
                    owner(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    2,
                    BrokerHealthConclusion::Healthy,
                    1005,
                    1105,
                ),
                policy(),
                at(1010),
            ),
            Err(CloudConnectionError::EvidenceOutsideValidityWindow)
        );
        // Cửa sổ quá trần thắng ngoài cửa sổ; now == valid_until ngoài.
        assert_eq!(
            agg.observe_broker_health(
                op(3),
                &health_snapshot(),
                health_axes(
                    op(3),
                    owner(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    2,
                    BrokerHealthConclusion::Healthy,
                    1010,
                    1400,
                ),
                policy(),
                at(1010),
            ),
            Err(CloudConnectionError::EvidenceWindowTooLong)
        );
        assert_eq!(
            agg.observe_broker_health(
                op(3),
                &health_snapshot(),
                health_axes(
                    op(3),
                    owner(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    2,
                    BrokerHealthConclusion::Healthy,
                    1010,
                    1020,
                ),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::EvidenceOutsideValidityWindow)
        );
    }

    #[test]
    fn disconnect_every_state_effects_and_disconnected_phase() {
        for build in [created, degraded, auth_lost] {
            let mut agg = build();
            let before = agg.generation();
            assert_eq!(
                agg.disconnect(
                    op(3),
                    &primary_snapshot(),
                    grant(op(3), 1020),
                    presenter_session_binding(),
                    policy(),
                    sensitive_policy(),
                    at(1020),
                ),
                Ok(CloudConnectionOutcome::Applied {
                    effects: disconnect_effects(),
                })
            );
            assert_eq!(
                agg.state(),
                CloudConnectionState::DisconnectedByOwner { since: at(1020) }
            );
            assert_eq!(agg.serving_state(), CloudServingState::LockedCloud);
            assert_eq!(agg.generation(), before + 1);
        }
        let mut agg = disconnected();
        assert_eq!(
            agg.disconnect(
                op(3),
                &primary_snapshot(),
                grant(op(3), 1020),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            ),
            Err(CloudConnectionError::InvalidPhase)
        );
        // Sinh trắc tập hiện tại cũng ngắt được; chờ đổi email do
        // thiết bị khác khởi tạo vẫn ngắt được (phía khởi tạo chặn
        // ở test trục khởi tạo lúc tiêu thụ).
        let mut agg = created();
        let pending = snapshot_with(
            owner(),
            AccountState::Active,
            Some(primary()),
            DeviceTrustState::TrustedPrimary,
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Known(Some(secondary())),
            },
        );
        assert_eq!(
            agg.disconnect(
                op(2),
                &pending,
                grant_axes(
                    op(2),
                    owner(),
                    primary(),
                    SensitiveAction::DisconnectCloud {
                        connection: cloud(),
                    },
                    ReauthenticationMethod::BiometricCurrentSet,
                    1010,
                    1110,
                ),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1010),
            ),
            Ok(CloudConnectionOutcome::Applied {
                effects: disconnect_effects(),
            })
        );
    }

    /// PoC Security Bug Hunter: `disconnect` kiểm tay
    /// `sensitive_policy` chỉ chặn `<= 0` nên trần vượt CTO
    /// (301/i64::MAX) qua được entry point dù mọi đường mint grant
    /// và `VaultBackup::disable` đều dùng `validate()`. Trần hiệu
    /// dụng phải bị từ chối `InvalidPolicy` trước mọi mutate, kể cả
    /// khi grant trình bày có cửa sổ hợp lệ.
    #[test]
    fn security_poc_disconnect_sensitive_policy_above_cto_cap_rejected() {
        for cap in [301_i64, i64::MAX] {
            let mut agg = created();
            let generation = agg.generation();
            assert_eq!(
                agg.disconnect(
                    op(3),
                    &primary_snapshot(),
                    grant(op(3), 1020),
                    presenter_session_binding(),
                    policy(),
                    SensitiveActionPolicy {
                        max_reauthentication_window_secs: cap,
                    },
                    at(1020),
                ),
                Err(CloudConnectionError::InvalidPolicy),
                "cap={cap}"
            );
            assert_eq!(agg.generation(), generation);
            assert_eq!(agg.state(), CloudConnectionState::Connected);
        }
        // Biên đúng trần CTO vẫn ngắt được.
        let mut agg = created();
        assert!(matches!(
            agg.disconnect(
                op(3),
                &primary_snapshot(),
                grant(op(3), 1020),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            ),
            Ok(CloudConnectionOutcome::Applied { .. })
        ));
    }

    #[test]
    fn disconnect_grant_each_axis_before_window_and_cap_min() {
        let other_cloud = id(15, CloudConnectionId::from_uuid);
        // Grant lệch từng trục + đã hết hạn: gắn kết thắng cửa sổ.
        let bad_grants = vec![
            grant_axes(
                op(2),
                owner(),
                primary(),
                SensitiveAction::DisconnectCloud {
                    connection: other_cloud,
                },
                ReauthenticationMethod::VaultPassword,
                0,
                10,
            ),
            grant_axes(
                op(2),
                other(),
                primary(),
                SensitiveAction::DisconnectCloud {
                    connection: cloud(),
                },
                ReauthenticationMethod::VaultPassword,
                0,
                10,
            ),
            grant_axes(
                op(2),
                owner(),
                secondary(),
                SensitiveAction::DisconnectCloud {
                    connection: cloud(),
                },
                ReauthenticationMethod::VaultPassword,
                0,
                10,
            ),
            grant_axes(
                op(3),
                owner(),
                primary(),
                SensitiveAction::DisconnectCloud {
                    connection: cloud(),
                },
                ReauthenticationMethod::VaultPassword,
                0,
                10,
            ),
            grant_axes(
                op(2),
                owner(),
                primary(),
                SensitiveAction::DeleteAccount,
                ReauthenticationMethod::VaultPassword,
                0,
                10,
            ),
        ];
        for bad in bad_grants {
            let mut agg = created();
            assert_eq!(
                agg.disconnect(
                    op(2),
                    &primary_snapshot(),
                    bad,
                    presenter_session_binding(),
                    policy(),
                    sensitive_policy(),
                    at(1010),
                ),
                Err(CloudConnectionError::GrantMismatch)
            );
            assert_eq!(agg.state(), CloudConnectionState::Connected);
        }
        // Thiết bị phụ / phiên chỉ-OTP bị chặn ở thẩm quyền đường.
        for (snapshot, expected) in [
            (
                snapshot_with(
                    owner(),
                    AccountState::Active,
                    Some(secondary()),
                    DeviceTrustState::TrustedSecondary,
                    AccountRestriction::None,
                ),
                CloudConnectionError::DeviceNotPrimary,
            ),
            (
                snapshot_with(
                    owner(),
                    AccountState::Active,
                    None,
                    DeviceTrustState::Untrusted,
                    AccountRestriction::None,
                ),
                CloudConnectionError::DeviceNotTrusted,
            ),
            (
                snapshot_with(
                    owner(),
                    AccountState::Inactive,
                    Some(primary()),
                    DeviceTrustState::TrustedPrimary,
                    AccountRestriction::None,
                ),
                CloudConnectionError::AccountNotActive,
            ),
        ] {
            let mut agg = created();
            assert_eq!(
                agg.disconnect(
                    op(2),
                    &snapshot,
                    grant(op(2), 1010),
                    presenter_session_binding(),
                    policy(),
                    sensitive_policy(),
                    at(1010),
                ),
                Err(expected)
            );
        }
        // Trần grant là trần nhỏ hơn: cả hai hướng.
        for (cloud_cap, sensitive_cap) in [(50, 300), (300, 50)] {
            let mut agg = created();
            assert_eq!(
                agg.disconnect(
                    op(2),
                    &primary_snapshot(),
                    grant(op(2), 1010),
                    presenter_session_binding(),
                    CloudConnectionPolicy {
                        max_assertion_window_secs: cloud_cap,
                    },
                    SensitiveActionPolicy {
                        max_reauthentication_window_secs: sensitive_cap,
                    },
                    at(1010),
                ),
                Err(CloudConnectionError::GrantWindowTooLong)
            );
        }
        // Chính sách nhạy cảm không dương bị từ chối ở bước chính sách.
        let mut agg = created();
        assert_eq!(
            agg.disconnect(
                op(2),
                &primary_snapshot(),
                grant(op(2), 1010),
                presenter_session_binding(),
                policy(),
                SensitiveActionPolicy {
                    max_reauthentication_window_secs: 0,
                },
                at(1010),
            ),
            Err(CloudConnectionError::InvalidPolicy)
        );
        // Grant hết hạn/tương lai/quan sát trước mốc sự kiện cuối.
        for (observed, valid, now) in [(900, 1000, 1010), (1100, 1200, 1010), (1005, 1105, 1010)] {
            let mut agg = degraded();
            assert_eq!(
                agg.disconnect(
                    op(3),
                    &primary_snapshot(),
                    grant_axes(
                        op(3),
                        owner(),
                        primary(),
                        SensitiveAction::DisconnectCloud {
                            connection: cloud(),
                        },
                        ReauthenticationMethod::VaultPassword,
                        observed,
                        valid,
                    ),
                    presenter_session_binding(),
                    policy(),
                    sensitive_policy(),
                    at(now),
                ),
                Err(CloudConnectionError::GrantOutsideValidityWindow)
            );
        }
    }

    #[test]
    fn reconnect_every_state_effects_and_connected_phase() {
        for build in [degraded, auth_lost, disconnected] {
            let mut agg = build();
            let generation = agg.generation();
            assert_eq!(
                agg.reconnect(
                    op(3),
                    &primary_snapshot(),
                    assertion(op(3), generation, 1020),
                    policy(),
                    at(1020),
                ),
                Ok(CloudConnectionOutcome::Applied {
                    effects: reconnect_effects(),
                })
            );
            assert_eq!(agg.state(), CloudConnectionState::Connected);
            assert_eq!(agg.serving_state(), CloudServingState::Usable);
            assert_eq!(agg.generation(), generation + 1);
        }
        let mut agg = created();
        assert_eq!(
            agg.reconnect(
                op(2),
                &primary_snapshot(),
                assertion(op(2), 1, 1010),
                policy(),
                at(1010),
            ),
            Err(CloudConnectionError::InvalidPhase)
        );
    }

    #[test]
    fn reconnect_mismatched_axes_rejected_wholly_no_unlock() {
        let other_cloud = id(15, CloudConnectionId::from_uuid);
        let other_storage = id(16, StorageConnectionId::from_uuid);
        let other_ref = id(17, ProviderAccountRefId::from_uuid);
        let other_scope = id(18, OAuthScopeBindingId::from_uuid);
        // Khác tài khoản provider/phạm vi/provider/cặp/thiết bị/chủ/
        // thao tác: từ chối toàn bộ, trạng thái khóa giữ nguyên.
        let bad = vec![
            assertion_axes(
                op(3),
                owner(),
                primary(),
                cloud(),
                storage(),
                CloudProvider::GoogleDrive,
                other_ref,
                scope(),
                2,
                1020,
                1120,
            ),
            assertion_axes(
                op(3),
                owner(),
                primary(),
                cloud(),
                storage(),
                CloudProvider::GoogleDrive,
                provider_ref(),
                other_scope,
                2,
                1020,
                1120,
            ),
            assertion_axes(
                op(3),
                owner(),
                primary(),
                cloud(),
                storage(),
                CloudProvider::OneDrive,
                provider_ref(),
                scope(),
                2,
                1020,
                1120,
            ),
            assertion_axes(
                op(3),
                owner(),
                primary(),
                other_cloud,
                storage(),
                CloudProvider::GoogleDrive,
                provider_ref(),
                scope(),
                2,
                1020,
                1120,
            ),
            assertion_axes(
                op(3),
                owner(),
                primary(),
                cloud(),
                storage(),
                CloudProvider::Unknown,
                provider_ref(),
                scope(),
                2,
                1020,
                1120,
            ),
            assertion_axes(
                op(3),
                owner(),
                primary(),
                cloud(),
                other_storage,
                CloudProvider::GoogleDrive,
                provider_ref(),
                scope(),
                2,
                1020,
                1120,
            ),
            assertion_axes(
                op(3),
                owner(),
                secondary(),
                cloud(),
                storage(),
                CloudProvider::GoogleDrive,
                provider_ref(),
                scope(),
                2,
                1020,
                1120,
            ),
            assertion_axes(
                op(3),
                other(),
                primary(),
                cloud(),
                storage(),
                CloudProvider::GoogleDrive,
                provider_ref(),
                scope(),
                2,
                1020,
                1120,
            ),
            assertion_axes(
                op(4),
                owner(),
                primary(),
                cloud(),
                storage(),
                CloudProvider::GoogleDrive,
                provider_ref(),
                scope(),
                2,
                1020,
                1120,
            ),
        ];
        for assertion in bad {
            let mut agg = auth_lost();
            assert_eq!(
                agg.reconnect(op(3), &primary_snapshot(), assertion, policy(), at(1020)),
                Err(CloudConnectionError::AssertionMismatch)
            );
            assert_eq!(agg.serving_state(), CloudServingState::LockedCloud);
            assert_eq!(agg.generation(), 2);
        }
        // expected_generation cũ, chờ đổi email, thiết bị phụ.
        let mut agg = auth_lost();
        assert_eq!(
            agg.reconnect(
                op(3),
                &primary_snapshot(),
                assertion(op(3), 1, 1020),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::SnapshotMismatch)
        );
        let pending = snapshot_with(
            owner(),
            AccountState::Active,
            Some(primary()),
            DeviceTrustState::TrustedPrimary,
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Unknown,
            },
        );
        assert_eq!(
            agg.reconnect(
                op(3),
                &pending,
                assertion(op(3), 2, 1020),
                policy(),
                at(1020)
            ),
            Err(CloudConnectionError::AccountRestricted)
        );
        let secondary_snapshot = snapshot_with(
            owner(),
            AccountState::Active,
            Some(secondary()),
            DeviceTrustState::TrustedSecondary,
            AccountRestriction::None,
        );
        assert_eq!(
            agg.reconnect(
                op(3),
                &secondary_snapshot,
                assertion(op(3), 2, 1020),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::DeviceNotPrimary)
        );
        assert_eq!(agg.serving_state(), CloudServingState::LockedCloud);
    }

    #[test]
    fn idempotency_health_applied_and_no_change_retry_and_conflict() {
        let mut agg = degraded();
        // Thử lại exact sức khỏe đã áp dụng: bằng chứng tươi
        // expected_generation = generation hiện tại.
        assert_eq!(
            agg.observe_broker_health(
                op(2),
                &health_snapshot(),
                health_evidence(op(2), 2, BrokerHealthConclusion::RefreshFailing, 1020),
                policy(),
                at(1020),
            ),
            Ok(CloudConnectionOutcome::AlreadyApplied)
        );
        assert_eq!(agg.generation(), 2);
        // Bằng chứng cũ expected_generation nền bị từ chối.
        assert_eq!(
            agg.observe_broker_health(
                op(2),
                &health_snapshot(),
                health_evidence(op(2), 1, BrokerHealthConclusion::RefreshFailing, 1020),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::SnapshotMismatch)
        );
        // Khác kết luận/tham chiếu cùng định danh là xung đột, trước
        // cả gắn kết/cửa sổ.
        assert_eq!(
            agg.observe_broker_health(
                op(2),
                &health_snapshot(),
                health_evidence(op(2), 2, BrokerHealthConclusion::Healthy, 0),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::OperationConflict)
        );
        assert_eq!(
            agg.observe_broker_health(
                op(2),
                &health_snapshot(),
                health_axes(
                    op(2),
                    owner(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    id(17, ProviderAccountRefId::from_uuid),
                    scope(),
                    2,
                    BrokerHealthConclusion::RefreshFailing,
                    1020,
                    1120,
                ),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::OperationConflict)
        );
        // NoChange lần đầu ghi bản ghi; thử lại exact NoChange không ghi.
        let mut agg = created();
        assert_eq!(
            health(&mut agg, 2, BrokerHealthConclusion::Healthy, 1010),
            Ok(CloudConnectionOutcome::NoChange)
        );
        assert_eq!(agg.generation(), 2);
        assert_eq!(
            agg.observe_broker_health(
                op(2),
                &health_snapshot(),
                health_evidence(op(2), 2, BrokerHealthConclusion::Healthy, 1020),
                policy(),
                at(1020),
            ),
            Ok(CloudConnectionOutcome::NoChange)
        );
        assert_eq!(agg.generation(), 2);
        assert_eq!(agg.last_event_at(), at(1010));
    }

    #[test]
    fn idempotency_disconnect_retry_fourth_exception_and_conflict() {
        let mut agg = disconnected();
        // Ngoại lệ tiêu hao thứ tư: grant tươi cùng UUID, AlreadyApplied,
        // không hiệu ứng/generation (tầng gọi không tiêu hao lại
        // SensitiveOperationId).
        assert_eq!(
            agg.disconnect(
                op(2),
                &primary_snapshot(),
                grant(op(2), 1020),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            ),
            Ok(CloudConnectionOutcome::AlreadyApplied)
        );
        assert_eq!(agg.generation(), 2);
        // Khác phương thức/đích cùng định danh là xung đột.
        assert_eq!(
            agg.disconnect(
                op(2),
                &primary_snapshot(),
                grant_axes(
                    op(2),
                    owner(),
                    primary(),
                    SensitiveAction::DisconnectCloud {
                        connection: cloud(),
                    },
                    ReauthenticationMethod::BiometricCurrentSet,
                    1020,
                    1120,
                ),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            ),
            Err(CloudConnectionError::OperationConflict)
        );
        assert_eq!(
            agg.disconnect(
                op(2),
                &primary_snapshot(),
                grant_axes(
                    op(2),
                    owner(),
                    primary(),
                    SensitiveAction::DisconnectCloud {
                        connection: id(15, CloudConnectionId::from_uuid),
                    },
                    ReauthenticationMethod::VaultPassword,
                    1020,
                    1120,
                ),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            ),
            Err(CloudConnectionError::OperationConflict)
        );
        // Grant thử lại hết hạn bị từ chối; mất thẩm quyền thiết bị
        // chính cũng bị từ chối thay vì nhận kết cục đã ghi.
        assert_eq!(
            agg.disconnect(
                op(2),
                &primary_snapshot(),
                grant_axes(
                    op(2),
                    owner(),
                    primary(),
                    SensitiveAction::DisconnectCloud {
                        connection: cloud(),
                    },
                    ReauthenticationMethod::VaultPassword,
                    900,
                    1000,
                ),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            ),
            Err(CloudConnectionError::GrantOutsideValidityWindow)
        );
        let secondary_snapshot = snapshot_with(
            owner(),
            AccountState::Active,
            Some(secondary()),
            DeviceTrustState::TrustedSecondary,
            AccountRestriction::None,
        );
        assert_eq!(
            agg.disconnect(
                op(2),
                &secondary_snapshot,
                grant(op(2), 1020),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            ),
            Err(CloudConnectionError::DeviceNotPrimary)
        );
    }

    #[test]
    fn idempotency_reconnect_retry_conflict_and_create_op_reuse() {
        let mut agg = disconnected();
        agg.reconnect(
            op(3),
            &primary_snapshot(),
            assertion(op(3), 2, 1020),
            policy(),
            at(1020),
        )
        .unwrap();
        assert_eq!(
            agg.reconnect(
                op(3),
                &primary_snapshot(),
                assertion(op(3), 3, 1030),
                policy(),
                at(1030),
            ),
            Ok(CloudConnectionOutcome::AlreadyApplied)
        );
        assert_eq!(agg.generation(), 3);
        assert_eq!(
            agg.reconnect(
                op(3),
                &primary_snapshot(),
                assertion_axes(
                    op(3),
                    owner(),
                    primary(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    id(18, OAuthScopeBindingId::from_uuid),
                    3,
                    1030,
                    1130,
                ),
                policy(),
                at(1030),
            ),
            Err(CloudConnectionError::OperationConflict)
        );
        // Định danh genesis không tái dùng cho thao tác sau.
        let mut agg = created();
        assert_eq!(
            health(&mut agg, 1, BrokerHealthConclusion::Healthy, 1010),
            Err(CloudConnectionError::OperationConflict)
        );
        // Thử lại sau khi trạng thái đã tiến qua NoChange: thao tác
        // cuối mới thử lại exact nhận NoChange, không hiệu ứng.
        let mut agg = degraded();
        assert_eq!(
            health(&mut agg, 3, BrokerHealthConclusion::RefreshFailing, 1020),
            Ok(CloudConnectionOutcome::NoChange)
        );
        assert_eq!(
            agg.observe_broker_health(
                op(3),
                &health_snapshot(),
                health_evidence(op(3), 3, BrokerHealthConclusion::RefreshFailing, 1030),
                policy(),
                at(1030),
            ),
            Ok(CloudConnectionOutcome::NoChange)
        );
        assert_eq!(agg.generation(), 3);
    }

    #[test]
    fn rejected_does_not_consume_operation_id_but_evidence_burns() {
        // Sức khỏe lệch tham chiếu bị từ chối; cùng định danh + bằng
        // chứng tươi đúng trục thành công (bằng chứng cũ đã cháy theo
        // giá trị, không trình lại được).
        let mut agg = created();
        assert_eq!(
            agg.observe_broker_health(
                op(2),
                &health_snapshot(),
                health_axes(
                    op(2),
                    owner(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    id(17, ProviderAccountRefId::from_uuid),
                    scope(),
                    1,
                    BrokerHealthConclusion::RefreshFailing,
                    1010,
                    1110,
                ),
                policy(),
                at(1010),
            ),
            Err(CloudConnectionError::EvidenceMismatch)
        );
        assert_eq!(
            health(&mut agg, 2, BrokerHealthConclusion::RefreshFailing, 1010),
            Ok(CloudConnectionOutcome::Applied {
                effects: degraded_effects(),
            })
        );
        // Ngắt grant sai đích bị từ chối; cùng định danh grant đúng đích ok.
        let mut agg = created();
        assert_eq!(
            agg.disconnect(
                op(2),
                &primary_snapshot(),
                grant_axes(
                    op(2),
                    owner(),
                    primary(),
                    SensitiveAction::DisconnectCloud {
                        connection: id(15, CloudConnectionId::from_uuid),
                    },
                    ReauthenticationMethod::VaultPassword,
                    1010,
                    1110,
                ),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1010),
            ),
            Err(CloudConnectionError::GrantMismatch)
        );
        assert_eq!(
            agg.disconnect(
                op(2),
                &primary_snapshot(),
                grant(op(2), 1010),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1010),
            ),
            Ok(CloudConnectionOutcome::Applied {
                effects: disconnect_effects(),
            })
        );
        // Kết nối lại sai phạm vi bị từ chối; cùng định danh đúng phạm vi ok.
        let mut agg = auth_lost();
        assert_eq!(
            agg.reconnect(
                op(3),
                &primary_snapshot(),
                assertion_axes(
                    op(3),
                    owner(),
                    primary(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    id(18, OAuthScopeBindingId::from_uuid),
                    2,
                    1020,
                    1120,
                ),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::AssertionMismatch)
        );
        assert_eq!(
            agg.reconnect(
                op(3),
                &primary_snapshot(),
                assertion(op(3), 2, 1020),
                policy(),
                at(1020),
            ),
            Ok(CloudConnectionOutcome::Applied {
                effects: reconnect_effects(),
            })
        );
    }

    #[test]
    fn check_order_policy_clock_snapshot_authority_conflict_binding_window_phase() {
        let mut agg = degraded();
        // Chính sách thắng đồng hồ rollback.
        assert_eq!(
            agg.observe_broker_health(
                op(3),
                &health_snapshot(),
                health_evidence(op(3), 2, BrokerHealthConclusion::Healthy, 1000),
                CloudConnectionPolicy {
                    max_assertion_window_secs: 0,
                },
                at(1000),
            ),
            Err(CloudConnectionError::InvalidPolicy)
        );
        // Đồng hồ thắng ảnh chụp lệch, kể cả thử lại.
        let other_snapshot = snapshot_with(
            other(),
            AccountState::Active,
            None,
            DeviceTrustState::Untrusted,
            AccountRestriction::None,
        );
        assert_eq!(
            agg.observe_broker_health(
                op(2),
                &other_snapshot,
                health_evidence(op(2), 2, BrokerHealthConclusion::RefreshFailing, 1000),
                policy(),
                at(1005),
            ),
            Err(CloudConnectionError::ClockRollback)
        );
        // Ảnh chụp thắng thẩm quyền.
        let other_inactive = snapshot_with(
            other(),
            AccountState::Inactive,
            Some(primary()),
            DeviceTrustState::TrustedPrimary,
            AccountRestriction::None,
        );
        assert_eq!(
            agg.disconnect(
                op(3),
                &other_inactive,
                grant(op(3), 1020),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            ),
            Err(CloudConnectionError::SnapshotMismatch)
        );
        // Thẩm quyền thắng xung đột: thử lại ngắt trên thiết bị phụ.
        let mut agg = disconnected();
        let secondary_snapshot = snapshot_with(
            owner(),
            AccountState::Active,
            Some(secondary()),
            DeviceTrustState::TrustedSecondary,
            AccountRestriction::None,
        );
        assert_eq!(
            agg.disconnect(
                op(2),
                &secondary_snapshot,
                grant_axes(
                    op(2),
                    owner(),
                    primary(),
                    SensitiveAction::DisconnectCloud {
                        connection: cloud(),
                    },
                    ReauthenticationMethod::BiometricCurrentSet,
                    1020,
                    1120,
                ),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            ),
            Err(CloudConnectionError::DeviceNotPrimary)
        );
        // Cửa sổ thắng pha: kết nối lại khi Connected + khẳng định hết hạn.
        let mut agg = created();
        assert_eq!(
            agg.reconnect(
                op(2),
                &primary_snapshot(),
                assertion_axes(
                    op(2),
                    owner(),
                    primary(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    1,
                    900,
                    1000,
                ),
                policy(),
                at(1010),
            ),
            Err(CloudConnectionError::AssertionOutsideValidityWindow)
        );
    }

    #[test]
    fn boundaries_same_second_since_created_and_observed_floor() {
        // Suy giảm cùng giây genesis: since == created_at hợp lệ.
        let mut agg = created();
        assert_eq!(
            health(&mut agg, 2, BrokerHealthConclusion::RefreshFailing, 1000),
            Ok(CloudConnectionOutcome::Applied {
                effects: degraded_effects(),
            })
        );
        assert_eq!(
            agg.state(),
            CloudConnectionState::Degraded { since: at(1000) }
        );
        assert_eq!(agg.created_at(), at(1000));
        // Kết nối lại đúng mốc since/mốc sự kiện cuối.
        assert_eq!(
            agg.reconnect(
                op(3),
                &primary_snapshot(),
                assertion(op(3), 2, 1000),
                policy(),
                at(1000),
            ),
            Ok(CloudConnectionOutcome::Applied {
                effects: reconnect_effects(),
            })
        );
    }

    fn binding(agg: &AccountCloudConnection) -> ExpectedCloudConnectionBinding {
        ExpectedCloudConnectionBinding {
            account_id: agg.owner(),
            cloud_connection_id: agg.cloud_connection_id(),
            storage_connection_id: agg.storage_connection_id(),
            provider: agg.provider(),
            provider_account_ref: agg.provider_account_ref(),
            oauth_scope_binding: agg.oauth_scope_binding(),
            generation: agg.generation(),
        }
    }

    #[test]
    fn rehydrate_roundtrip_every_state_and_binding_each_axis() {
        for build in [created, degraded, auth_lost, disconnected] {
            let agg = build();
            let expected = binding(&agg);
            let restored = AccountCloudConnection::rehydrate(agg.to_record(), &expected).unwrap();
            assert_eq!(restored.state(), agg.state());
            assert_eq!(restored.generation(), agg.generation());
            assert_eq!(restored.created_at(), agg.created_at());
            assert_eq!(restored.last_event_at(), agg.last_event_at());
            assert_eq!(restored.last_operation().id, agg.last_operation().id);
            assert_eq!(
                restored.last_operation().fingerprint,
                agg.last_operation().fingerprint
            );
        }
        // Hàng rào lệch từng trục là SnapshotMismatch.
        let agg = degraded();
        for mutate in 0_usize..7 {
            let mut expected = binding(&agg);
            match mutate {
                0 => expected.account_id = other(),
                1 => expected.cloud_connection_id = id(15, CloudConnectionId::from_uuid),
                2 => expected.storage_connection_id = id(16, StorageConnectionId::from_uuid),
                3 => expected.provider = CloudProvider::OneDrive,
                4 => expected.provider_account_ref = id(17, ProviderAccountRefId::from_uuid),
                5 => expected.oauth_scope_binding = id(18, OAuthScopeBindingId::from_uuid),
                _ => expected.generation += 1,
            }
            assert_eq!(
                AccountCloudConnection::rehydrate(agg.to_record(), &expected).err(),
                Some(CloudConnectionError::SnapshotMismatch)
            );
        }
    }

    #[test]
    fn rehydrate_corrupt_record_each_isolated_invariant() {
        // Mỗi hỏng cô lập trên bản ghi suy giảm hợp lệ (generation 2,
        // since/recorded/last_event 1010, created 1000).
        type Corrupt = fn(&mut AccountCloudConnectionRecord);
        let corruptions: Vec<Corrupt> = vec![
            |r| r.since = Some(at(999)),
            |r| r.since = Some(at(1011)),
            |r| r.since = None,
            |r| r.authorization_lost_cause = Some(AuthorizationLostCause::RevokedAtProvider),
            |r| r.created_at = at(1011),
            |r| r.last_operation = None,
            |r| {
                r.last_operation.as_mut().unwrap().recorded_at = at(1009);
            },
            |r| {
                r.last_operation.as_mut().unwrap().outcome =
                    CloudConnectionRecordedOutcome::NoChange;
            },
        ];
        for corrupt in corruptions {
            let agg = degraded();
            let expected = binding(&agg);
            let mut record = agg.to_record();
            corrupt(&mut record);
            assert_eq!(
                AccountCloudConnection::rehydrate(record, &expected).err(),
                Some(CloudConnectionError::InvalidRecord)
            );
        }
        // Connected mang since/nguyên nhân.
        for corrupt in [
            (|r: &mut AccountCloudConnectionRecord| r.since = Some(at(1000))) as Corrupt,
            |r| r.authorization_lost_cause = Some(AuthorizationLostCause::RefreshTokenInvalid),
        ] {
            let agg = created();
            let expected = binding(&agg);
            let mut record = agg.to_record();
            corrupt(&mut record);
            assert_eq!(
                AccountCloudConnection::rehydrate(record, &expected).err(),
                Some(CloudConnectionError::InvalidRecord)
            );
        }
        // generation 0 với hàng rào 0; provider Unknown cả hai phía.
        let agg = created();
        let mut record = agg.to_record();
        record.generation = 0;
        let mut expected = binding(&agg);
        expected.generation = 0;
        assert_eq!(
            AccountCloudConnection::rehydrate(record, &expected).err(),
            Some(CloudConnectionError::InvalidRecord)
        );
        let agg = created();
        let mut record = agg.to_record();
        record.provider = CloudProvider::Unknown;
        let mut expected = binding(&agg);
        expected.provider = CloudProvider::Unknown;
        assert_eq!(
            AccountCloudConnection::rehydrate(record, &expected).err(),
            Some(CloudConnectionError::InvalidRecord)
        );
        // AuthorizationLost thiếu nguyên nhân.
        let agg = auth_lost();
        let expected = binding(&agg);
        let mut record = agg.to_record();
        record.authorization_lost_cause = None;
        assert_eq!(
            AccountCloudConnection::rehydrate(record, &expected).err(),
            Some(CloudConnectionError::InvalidRecord)
        );
    }

    fn fingerprint_axes(
        resulting_state: CloudConnectionState,
        base_generation: u64,
        resulting_generation: u64,
    ) -> (
        AccountId,
        CloudConnectionId,
        StorageConnectionId,
        CloudProvider,
        ProviderAccountRefId,
        OAuthScopeBindingId,
        u64,
        u64,
        CloudConnectionState,
    ) {
        (
            owner(),
            cloud(),
            storage(),
            CloudProvider::GoogleDrive,
            provider_ref(),
            scope(),
            base_generation,
            resulting_generation,
            resulting_state,
        )
    }

    #[test]
    fn rehydrate_unreachable_combinations_fingerprint_axes_and_floor() {
        // Cặp (trạng thái, loại thao tác cuối, kết quả ghi) không đạt
        // được + fingerprint lệch trục bất biến + sàn generation.
        let degraded_state = CloudConnectionState::Degraded { since: at(1010) };
        let cases: Vec<CloudConnectionOperationFingerprint> = vec![
            // Connected nhưng thao tác cuối ngắt.
            {
                let (o, c, s, p, r, sc, b, g, st) =
                    fingerprint_axes(CloudConnectionState::Connected, 1, 2);
                CloudConnectionOperationFingerprint::Disconnect {
                    owner: o,
                    device_id: primary(),
                    method: ReauthenticationMethod::VaultPassword,
                    cloud_connection_id: c,
                    storage_connection_id: s,
                    provider: p,
                    provider_account_ref: r,
                    oauth_scope_binding: sc,
                    base_generation: b,
                    resulting_generation: g,
                    resulting_state: st,
                }
            },
            // Degraded nhưng thao tác cuối kết nối lại.
            {
                let (o, c, s, p, r, sc, b, g, st) = fingerprint_axes(degraded_state, 1, 2);
                CloudConnectionOperationFingerprint::Reconnect {
                    owner: o,
                    device_id: primary(),
                    cloud_connection_id: c,
                    storage_connection_id: s,
                    provider: p,
                    provider_account_ref: r,
                    oauth_scope_binding: sc,
                    base_generation: b,
                    resulting_generation: g,
                    resulting_state: st,
                }
            },
            // Fingerprint lệch tham chiếu tài khoản provider.
            {
                let (o, c, s, p, _r, sc, b, g, st) = fingerprint_axes(degraded_state, 1, 2);
                CloudConnectionOperationFingerprint::Health {
                    owner: o,
                    conclusion: BrokerHealthConclusion::RefreshFailing,
                    cloud_connection_id: c,
                    storage_connection_id: s,
                    provider: p,
                    provider_account_ref: id(17, ProviderAccountRefId::from_uuid),
                    oauth_scope_binding: sc,
                    base_generation: b,
                    resulting_generation: g,
                    resulting_state: st,
                }
            },
            // Kết luận Unknown trong fingerprint.
            {
                let (o, c, s, p, r, sc, b, g, st) = fingerprint_axes(degraded_state, 1, 2);
                CloudConnectionOperationFingerprint::Health {
                    owner: o,
                    conclusion: BrokerHealthConclusion::Unknown,
                    cloud_connection_id: c,
                    storage_connection_id: s,
                    provider: p,
                    provider_account_ref: r,
                    oauth_scope_binding: sc,
                    base_generation: b,
                    resulting_generation: g,
                    resulting_state: st,
                }
            },
            // generation kết quả khác bản ghi / nền + 1 lệch.
            {
                let (o, c, s, p, r, sc, b, g, st) = fingerprint_axes(degraded_state, 2, 3);
                CloudConnectionOperationFingerprint::Health {
                    owner: o,
                    conclusion: BrokerHealthConclusion::RefreshFailing,
                    cloud_connection_id: c,
                    storage_connection_id: s,
                    provider: p,
                    provider_account_ref: r,
                    oauth_scope_binding: sc,
                    base_generation: b,
                    resulting_generation: g,
                    resulting_state: st,
                }
            },
            {
                let (o, c, s, p, r, sc, b, g, st) = fingerprint_axes(degraded_state, 0, 2);
                CloudConnectionOperationFingerprint::Health {
                    owner: o,
                    conclusion: BrokerHealthConclusion::RefreshFailing,
                    cloud_connection_id: c,
                    storage_connection_id: s,
                    provider: p,
                    provider_account_ref: r,
                    oauth_scope_binding: sc,
                    base_generation: b,
                    resulting_generation: g,
                    resulting_state: st,
                }
            },
            // Trạng thái kết quả fingerprint lệch trạng thái bản ghi.
            {
                let (o, c, s, p, r, sc, b, g, st) =
                    fingerprint_axes(CloudConnectionState::Degraded { since: at(1005) }, 1, 2);
                CloudConnectionOperationFingerprint::Health {
                    owner: o,
                    conclusion: BrokerHealthConclusion::RefreshFailing,
                    cloud_connection_id: c,
                    storage_connection_id: s,
                    provider: p,
                    provider_account_ref: r,
                    oauth_scope_binding: sc,
                    base_generation: b,
                    resulting_generation: g,
                    resulting_state: st,
                }
            },
        ];
        for fingerprint in cases {
            let agg = degraded();
            let expected = binding(&agg);
            let mut record = agg.to_record();
            record.last_operation.as_mut().unwrap().fingerprint = fingerprint;
            assert_eq!(
                AccountCloudConnection::rehydrate(record, &expected).err(),
                Some(CloudConnectionError::InvalidRecord)
            );
        }
        // Sàn generation: khôi phục qua sức khỏe/kết nối lại/NoChange
        // sau vào trạng thái cần ít nhất 3 lần ghi.
        let mut agg = degraded();
        health(&mut agg, 3, BrokerHealthConclusion::Healthy, 1020).unwrap();
        let mut expected = binding(&agg);
        let mut record = agg.to_record();
        record.generation = 2;
        expected.generation = 2;
        // Fingerprint kết quả 3 > generation 2 cũng bất khả thi.
        assert_eq!(
            AccountCloudConnection::rehydrate(record, &expected).err(),
            Some(CloudConnectionError::InvalidRecord)
        );
        // generation bản ghi 10 với fingerprint kết quả 2 là bất khả
        // thi: thao tác cuối đã ghi phải là lần ghi tạo generation
        // hiện tại, không chấp nhận chỉ vì 10 nằm trên sàn.
        let agg = degraded();
        let mut record = agg.to_record();
        record.generation = 10;
        let mut expected = binding(&agg);
        expected.generation = 10;
        assert_eq!(
            AccountCloudConnection::rehydrate(record, &expected).err(),
            Some(CloudConnectionError::InvalidRecord)
        );
        // Phương thức khóa khôi phục trong fingerprint ngắt là hỏng.
        let agg = disconnected();
        let expected = binding(&agg);
        let mut record = agg.to_record();
        if let CloudConnectionOperationFingerprint::Disconnect { method, .. } =
            &mut record.last_operation.as_mut().unwrap().fingerprint
        {
            *method = ReauthenticationMethod::RecoveryKey;
        }
        assert_eq!(
            AccountCloudConnection::rehydrate(record, &expected).err(),
            Some(CloudConnectionError::InvalidRecord)
        );
        // Kết quả NoChange cho ngắt là cặp không đạt được.
        let agg = disconnected();
        let expected = binding(&agg);
        let mut record = agg.to_record();
        record.last_operation.as_mut().unwrap().outcome = CloudConnectionRecordedOutcome::NoChange;
        assert_eq!(
            AccountCloudConnection::rehydrate(record, &expected).err(),
            Some(CloudConnectionError::InvalidRecord)
        );
    }

    #[test]
    fn rehydrate_floor_cannot_be_bypassed_by_inflating_record_generation() {
        // Lách sàn: Healthy-Applied (khôi phục qua sức khỏe),
        // Reconnect và NoChange sau khi đã vào trạng thái đều cần ít
        // nhất 3 lần ghi, nên fingerprint kết quả 2 là bất khả thi ở
        // generation 2 (sàn) và vẫn bất khả thi khi bản ghi khai
        // generation 10 (kết quả fingerprint phải bằng exact
        // generation bản ghi).
        for case in 0_usize..3 {
            for generation in [2_u64, 10] {
                let (mut record, mut expected) = match case {
                    0 => {
                        let agg = created();
                        let expected = binding(&agg);
                        let mut record = agg.to_record();
                        record.last_event_at = at(1010);
                        let (o, c, s, p, r, sc, b, g, st) =
                            fingerprint_axes(CloudConnectionState::Connected, 1, 2);
                        let last = record.last_operation.as_mut().unwrap();
                        last.fingerprint = CloudConnectionOperationFingerprint::Health {
                            owner: o,
                            conclusion: BrokerHealthConclusion::Healthy,
                            cloud_connection_id: c,
                            storage_connection_id: s,
                            provider: p,
                            provider_account_ref: r,
                            oauth_scope_binding: sc,
                            base_generation: b,
                            resulting_generation: g,
                            resulting_state: st,
                        };
                        last.outcome = CloudConnectionRecordedOutcome::Applied;
                        last.recorded_at = at(1010);
                        (record, expected)
                    }
                    1 => {
                        let agg = created();
                        let expected = binding(&agg);
                        let mut record = agg.to_record();
                        record.last_event_at = at(1010);
                        let (o, c, s, p, r, sc, b, g, st) =
                            fingerprint_axes(CloudConnectionState::Connected, 1, 2);
                        let last = record.last_operation.as_mut().unwrap();
                        last.fingerprint = CloudConnectionOperationFingerprint::Reconnect {
                            owner: o,
                            device_id: primary(),
                            cloud_connection_id: c,
                            storage_connection_id: s,
                            provider: p,
                            provider_account_ref: r,
                            oauth_scope_binding: sc,
                            base_generation: b,
                            resulting_generation: g,
                            resulting_state: st,
                        };
                        last.outcome = CloudConnectionRecordedOutcome::Applied;
                        last.recorded_at = at(1010);
                        (record, expected)
                    }
                    _ => {
                        let agg = degraded();
                        let expected = binding(&agg);
                        let mut record = agg.to_record();
                        record.last_operation.as_mut().unwrap().outcome =
                            CloudConnectionRecordedOutcome::NoChange;
                        (record, expected)
                    }
                };
                record.generation = generation;
                expected.generation = generation;
                assert_eq!(
                    AccountCloudConnection::rehydrate(record, &expected).err(),
                    Some(CloudConnectionError::InvalidRecord),
                    "case {case} generation {generation}"
                );
            }
        }
    }

    #[test]
    fn generation_near_max_retry_ok_new_operation_overflow() {
        // Dựng fingerprint nền MAX-1/kết quả MAX khớp generation bản
        // ghi MAX (không bump record lệch fingerprint).
        let agg = degraded();
        let mut record = agg.to_record();
        record.generation = u64::MAX;
        if let CloudConnectionOperationFingerprint::Health {
            base_generation,
            resulting_generation,
            ..
        } = &mut record.last_operation.as_mut().unwrap().fingerprint
        {
            *base_generation = u64::MAX - 1;
            *resulting_generation = u64::MAX;
        }
        let mut expected = binding(&agg);
        expected.generation = u64::MAX;
        let mut agg = AccountCloudConnection::rehydrate(record, &expected).unwrap();
        // Thử lại exact ở generation cực đại không tràn.
        assert_eq!(
            agg.observe_broker_health(
                op(2),
                &health_snapshot(),
                health_evidence(
                    op(2),
                    u64::MAX,
                    BrokerHealthConclusion::RefreshFailing,
                    1020,
                ),
                policy(),
                at(1020),
            ),
            Ok(CloudConnectionOutcome::AlreadyApplied)
        );
        // Thao tác mới tràn generation fail-closed, không đổi trạng thái.
        assert_eq!(
            agg.observe_broker_health(
                op(3),
                &health_snapshot(),
                health_evidence(
                    op(3),
                    u64::MAX,
                    BrokerHealthConclusion::RefreshFailing,
                    1020,
                ),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::Overflow)
        );
        assert_eq!(
            agg.state(),
            CloudConnectionState::Degraded { since: at(1010) }
        );
        assert_eq!(agg.generation(), u64::MAX);
        // Sai pha thắng tràn: Healthy trên mất ủy quyền ở MAX (cũng
        // dựng fingerprint nền MAX-1/kết quả MAX).
        let agg = auth_lost();
        let mut record = agg.to_record();
        record.generation = u64::MAX;
        if let CloudConnectionOperationFingerprint::Health {
            base_generation,
            resulting_generation,
            ..
        } = &mut record.last_operation.as_mut().unwrap().fingerprint
        {
            *base_generation = u64::MAX - 1;
            *resulting_generation = u64::MAX;
        }
        let mut expected = binding(&agg);
        expected.generation = u64::MAX;
        let mut agg = AccountCloudConnection::rehydrate(record, &expected).unwrap();
        assert_eq!(
            agg.observe_broker_health(
                op(3),
                &health_snapshot(),
                health_evidence(op(3), u64::MAX, BrokerHealthConclusion::Healthy, 1020),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::InvalidPhase)
        );
    }

    #[test]
    fn debug_redacted_exact_and_public_code_unique() {
        let agg = degraded();
        assert_eq!(format!("{agg:?}"), "AccountCloudConnection(generation=2)");
        assert_eq!(
            format!("{:?}", agg.to_record()),
            "AccountCloudConnectionRecord(..)"
        );
        assert_eq!(
            format!("{:?}", assertion(op(9), 0, 1000)),
            "VerifiedCloudConnectAssertion(..)"
        );
        assert_eq!(
            format!(
                "{:?}",
                health_evidence(op(9), 1, BrokerHealthConclusion::Healthy, 1000)
            ),
            "VerifiedBrokerHealthEvidence(..)"
        );
        assert_eq!(
            format!("{:?}", CloudConnectionEffect::LockSpacesUsingConnection),
            "CloudConnectionEffect(..)"
        );
        assert_eq!(
            format!("{:?}", CloudConnectionOutcome::NoChange),
            "CloudConnectionOutcome(..)"
        );
        assert_eq!(
            format!("{:?}", agg.last_operation().fingerprint),
            "CloudConnectionOperationFingerprint(..)"
        );
        assert_eq!(
            format!("{:?}", agg.last_operation()),
            "CloudConnectionLastOperation(..)"
        );
        assert_eq!(
            format!("{:?}", primary_snapshot()),
            "CloudConnectionSnapshot(..)"
        );
        assert_eq!(format!("{:?}", policy()), "CloudConnectionPolicy(..)");
        assert_eq!(format!("{:?}", agg.state()), "CloudConnectionState(..)");
        let errors = [
            CloudConnectionError::InvalidPolicy,
            CloudConnectionError::ClockRollback,
            CloudConnectionError::SnapshotMismatch,
            CloudConnectionError::AccountNotActive,
            CloudConnectionError::AccountStateUnknown,
            CloudConnectionError::AccountRestricted,
            CloudConnectionError::RestrictionUnknown,
            CloudConnectionError::DeviceNotPrimary,
            CloudConnectionError::DeviceNotTrusted,
            CloudConnectionError::DeviceUnavailable,
            CloudConnectionError::DeviceUnknown,
            CloudConnectionError::OperationConflict,
            CloudConnectionError::AssertionMismatch,
            CloudConnectionError::AssertionWindowTooLong,
            CloudConnectionError::AssertionOutsideValidityWindow,
            CloudConnectionError::EvidenceMismatch,
            CloudConnectionError::EvidenceWindowTooLong,
            CloudConnectionError::EvidenceOutsideValidityWindow,
            CloudConnectionError::GrantMismatch,
            CloudConnectionError::ObligationsMismatch,
            CloudConnectionError::GrantMethodNotAllowed,
            CloudConnectionError::GrantWindowTooLong,
            CloudConnectionError::GrantOutsideValidityWindow,
            CloudConnectionError::UnsupportedProvider,
            CloudConnectionError::UnknownHealthConclusion,
            CloudConnectionError::InvalidPhase,
            CloudConnectionError::Overflow,
            CloudConnectionError::InvalidRecord,
        ];
        for error in errors {
            assert_eq!(error.public_code(), "cloud.connection_not_available");
            assert_eq!(format!("{error}"), "cloud connection not available");
            assert_eq!(format!("{error:?}"), "CloudConnectionError(..)");
        }
    }

    #[test]
    fn destination_serving_state_pair_and_owner_exact() {
        let agg = degraded();
        assert_eq!(
            agg.destination_serving_state(storage(), owner()),
            CloudServingState::UsableDegraded
        );
        assert_eq!(
            agg.destination_serving_state(id(16, StorageConnectionId::from_uuid), owner()),
            CloudServingState::LockedCloud
        );
        assert_eq!(
            agg.destination_serving_state(storage(), other()),
            CloudServingState::LockedCloud
        );
        assert_eq!(
            auth_lost().destination_serving_state(storage(), owner()),
            CloudServingState::LockedCloud
        );
        assert_eq!(
            disconnected().destination_serving_state(storage(), owner()),
            CloudServingState::LockedCloud
        );
        assert_eq!(
            created().destination_serving_state(storage(), owner()),
            CloudServingState::Usable
        );
    }

    #[test]
    fn integration_lifecycle_lock_unlock_and_degraded_no_lock() {
        let space_id = id(19, SpaceId::from_uuid);
        let member = id(20, AccountId::from_uuid);
        let mut lifecycle = SpaceLifecycle::new(
            space_id,
            owner(),
            Some(member),
            DeleteMode::Recovery24h,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            at(1000),
        )
        .unwrap();
        // Suy giảm vẫn phục vụ: không hiệu ứng khóa, space không khóa.
        let mut agg = created();
        let outcome = health(&mut agg, 2, BrokerHealthConclusion::RefreshFailing, 1010).unwrap();
        assert_eq!(
            outcome,
            CloudConnectionOutcome::Applied {
                effects: degraded_effects(),
            }
        );
        assert!(!lifecycle.cloud_quota_policy_lock());
        // Mất ủy quyền: nghĩa vụ khóa áp vòng đời cùng giao dịch.
        let outcome = health(
            &mut agg,
            3,
            BrokerHealthConclusion::AuthorizationRevoked,
            1020,
        )
        .unwrap();
        assert_eq!(
            outcome,
            CloudConnectionOutcome::Applied {
                effects: lost_effects(),
            }
        );
        let lock_evidence = CloudPolicyEvidence {
            space_id,
            owner: owner(),
            state: CloudPolicyState::Locked,
            observed_at: at(1020),
            valid_until: at(1120),
        };
        assert!(matches!(
            lifecycle.set_cloud_quota_policy_lock(
                id(201, LifecycleOperationId::from_uuid),
                &lock_evidence,
                at(1020),
            ),
            Ok(TransitionOutcome::Applied { .. })
        ));
        assert!(lifecycle.cloud_quota_policy_lock());
        // Kết nối lại exact: nghĩa vụ mở khóa áp vòng đời cùng giao dịch.
        let generation = agg.generation();
        assert_eq!(
            agg.reconnect(
                op(4),
                &primary_snapshot(),
                assertion(op(4), generation, 1030),
                policy(),
                at(1030),
            ),
            Ok(CloudConnectionOutcome::Applied {
                effects: reconnect_effects(),
            })
        );
        let restore_evidence = CloudPolicyEvidence {
            space_id,
            owner: owner(),
            state: CloudPolicyState::Restored,
            observed_at: at(1030),
            valid_until: at(1130),
        };
        assert!(matches!(
            lifecycle.clear_cloud_quota_policy_lock_by_system(
                id(202, LifecycleOperationId::from_uuid),
                &restore_evidence,
                at(1030),
            ),
            Ok(TransitionOutcome::Applied { .. })
        ));
        assert!(!lifecycle.cloud_quota_policy_lock());
    }

    #[test]
    fn integration_upload_destination_matches_pair_and_owner() {
        let quota = UploadQuotaSnapshot {
            owner: owner(),
            destination: storage(),
            destination_owner: owner(),
            used: ByteCount::ZERO,
            reserved_other: ByteCount::ZERO,
            limit: ByteCount::new(1_000),
            provider_available: None,
            provider_reserved_other: ByteCount::ZERO,
            observed_at: at(1010),
            valid_until: at(1110),
        };
        // Đích upload khớp cặp + chủ: suy giảm vẫn đặt chỗ được, mất
        // ủy quyền khóa đích.
        assert_eq!(
            degraded().destination_serving_state(quota.destination, quota.destination_owner),
            CloudServingState::UsableDegraded
        );
        assert_eq!(
            auth_lost().destination_serving_state(quota.destination, quota.destination_owner),
            CloudServingState::LockedCloud
        );
        // Đích khác/chủ đích khác không mượn được sẵn sàng của kết nối này.
        assert_eq!(
            created().destination_serving_state(
                id(16, StorageConnectionId::from_uuid),
                quota.destination_owner,
            ),
            CloudServingState::LockedCloud
        );
        assert_eq!(
            created().destination_serving_state(quota.destination, other()),
            CloudServingState::LockedCloud
        );
    }

    #[test]
    fn integration_grant_mint_real_44_and_trust_state_sole_source() {
        // Sổ thiết bị là nguồn duy nhất của độ tin cậy trong ảnh chụp.
        let mut registry = AccountDeviceRegistry::create(owner(), primary(), at(900));
        let registry_snapshot = DeviceRegistrySnapshot {
            account_id: owner(),
            account_state: AccountState::Active,
            restriction: AccountRestriction::None,
            primary_device_id: primary(),
        };
        let pending_id =
            crate::ids::PendingDeviceEnrollmentId::from_uuid(secondary().as_uuid()).unwrap();
        let pending_binding = crate::device_registry::PendingDeviceBinding {
            fingerprint_digest: [7; 32],
            platform_digest: [8; 32],
            digest_version: 1,
        };
        registry
            .begin_pending_device(
                &registry_snapshot,
                crate::device_registry::VerifiedPendingDeviceRequestAssertion::from_server_verification_with_session(
                    owner(),
                    pending_id,
                    secondary(),
                    pending_binding,
                    at(950),
                    at(1050),
                    presenter_session_binding(),
                ),
                presenter_session_binding(),
                DeviceRegistryPolicy {
                    max_assertion_window_secs: 300,
                },
                at(950),
            )
            .unwrap();
        registry
            .enroll_device(
                id(301, DeviceOperationId::from_uuid),
                secondary(),
                &registry_snapshot,
                EnrollmentEvidence::PrimaryDeviceApproval {
                    assertion: VerifiedPrimaryDeviceApprovalAssertion::from_server_verification_with_session(
                        owner(),
                        id(301, DeviceOperationId::from_uuid),
                        primary(),
                        secondary(),
                        pending_id,
                        pending_binding,
                        at(950),
                        at(1050),
                        presenter_session_binding(),
                    ),
                    grant: grant_axes_in_session(
                        id(301, CloudConnectionOperationId::from_uuid),
                        owner(),
                        primary(),
                        SensitiveAction::AddDevice {
                            new_device: secondary(),
                        },
                        ReauthenticationMethod::VaultPassword,
                        950,
                        1050,
                        Some(presenter_session_binding()),
                    ),
                },
                presenter_session_binding(),
                DeviceRegistryPolicy {
                    max_assertion_window_secs: 300,
                },
                at(950),
            )
            .unwrap();
        assert_eq!(
            registry.trust_state(Some(primary())),
            DeviceTrustState::TrustedPrimary
        );
        assert_eq!(
            registry.trust_state(Some(secondary())),
            DeviceTrustState::TrustedSecondary
        );
        assert_eq!(registry.trust_state(None), DeviceTrustState::Untrusted);
        assert_eq!(
            registry.trust_state(Some(id(99, DeviceId::from_uuid))),
            DeviceTrustState::Unknown
        );
        // Ảnh chụp suy từ trust_state: thiết bị phụ bị chặn ngắt, máy
        // chính ngắt qua grant mint thật ở cổng §4.4.
        let mut agg = created();
        let secondary_snapshot = snapshot_with(
            owner(),
            AccountState::Active,
            Some(secondary()),
            registry.trust_state(Some(secondary())),
            AccountRestriction::None,
        );
        assert_eq!(
            agg.disconnect(
                op(2),
                &secondary_snapshot,
                grant(op(2), 1010),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1010),
            ),
            Err(CloudConnectionError::DeviceNotPrimary)
        );
        let primary_from_registry = snapshot_with(
            owner(),
            AccountState::Active,
            Some(primary()),
            registry.trust_state(Some(primary())),
            AccountRestriction::None,
        );
        assert_eq!(
            agg.disconnect(
                op(2),
                &primary_from_registry,
                grant(op(2), 1010),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1010),
            ),
            Ok(CloudConnectionOutcome::Applied {
                effects: disconnect_effects(),
            })
        );
        // Phiên chỉ-OTP (không thiết bị) không thành thiết bị chính.
        let otp_snapshot = snapshot_with(
            owner(),
            AccountState::Active,
            None,
            registry.trust_state(None),
            AccountRestriction::None,
        );
        let mut agg = auth_lost();
        assert_eq!(
            agg.reconnect(
                op(3),
                &otp_snapshot,
                assertion(op(3), 2, 1020),
                policy(),
                at(1020)
            ),
            Err(CloudConnectionError::DeviceNotTrusted)
        );
    }

    #[test]
    fn security_poc_disconnect_grant_mint_otp_secondary_recovery_and_member_blocked() {
        use crate::sensitive_action::SensitiveActionDenial;
        // AC-51: kẻ chiếm email chỉ có phiên OTP/passkey, thiết bị phụ
        // và khóa khôi phục đều không mint được grant DisconnectCloud
        // ở cổng §4.4 thật, nên không có grant nào để trình aggregate.
        let action = SensitiveAction::DisconnectCloud {
            connection: cloud(),
        };
        let mint = |context: SensitiveActionContext, method: Option<ReauthenticationMethod>| {
            let evidence = method.map(|method| {
                VerifiedReauthentication::from_server_verification_with_binding(
                    context.account_id,
                    context.device_id,
                    id(102, SensitiveOperationId::from_uuid),
                    action,
                    method,
                    at(1010),
                    at(1110),
                    crate::sensitive_action::SensitiveGrantBinding {
                        param_digest: [1; 32],
                        fence_digest: [2; 32],
                        audience_digest: [3; 32],
                        digest_version: 1,
                    },
                )
            });
            authorize_sensitive_action(context, action, evidence, sensitive_policy(), at(1010))
                .err()
        };
        let context = |device_id, device_trust, session_authentication| SensitiveActionContext {
            account_id: owner(),
            account_state: AccountState::Active,
            device_id,
            device_trust,
            session_authentication,
            restriction: AccountRestriction::None,
        };
        assert_eq!(
            mint(
                context(
                    None,
                    DeviceTrustState::Untrusted,
                    SessionAuthentication::OtpOnly
                ),
                None,
            ),
            Some(SensitiveActionDenial::DeviceNotTrusted)
        );
        assert_eq!(
            mint(
                context(
                    None,
                    DeviceTrustState::Untrusted,
                    SessionAuthentication::PasskeyOnly,
                ),
                None,
            ),
            Some(SensitiveActionDenial::DeviceNotTrusted)
        );
        assert_eq!(
            mint(
                context(
                    Some(secondary()),
                    DeviceTrustState::TrustedSecondary,
                    SessionAuthentication::TrustedDevice,
                ),
                Some(ReauthenticationMethod::VaultPassword),
            ),
            Some(SensitiveActionDenial::DeviceTrustInsufficient)
        );
        assert_eq!(
            mint(
                context(
                    Some(primary()),
                    DeviceTrustState::TrustedPrimary,
                    SessionAuthentication::TrustedDevice,
                ),
                Some(ReauthenticationMethod::RecoveryKey),
            ),
            Some(SensitiveActionDenial::ReauthenticationMethodNotAllowed)
        );
        assert_eq!(
            mint(
                context(
                    Some(primary()),
                    DeviceTrustState::TrustedPrimary,
                    SessionAuthentication::TrustedDevice,
                ),
                Some(ReauthenticationMethod::Unknown),
            ),
            Some(SensitiveActionDenial::ReauthenticationMethodUnknown)
        );
        assert_eq!(
            mint(
                context(
                    Some(primary()),
                    DeviceTrustState::TrustedPrimary,
                    SessionAuthentication::TrustedDevice,
                ),
                None,
            ),
            Some(SensitiveActionDenial::ReauthenticationRequired)
        );
        // Thành viên/kẻ khác: ảnh chụp khác chủ bị chặn trước grant;
        // grant mint cho tài khoản khác trình dưới ảnh chụp chủ cũng
        // bị chặn; grant máy chính cũ sau chuyển máy chính bị chặn.
        let mut agg = created();
        let member_snapshot = snapshot_with(
            other(),
            AccountState::Active,
            Some(primary()),
            DeviceTrustState::TrustedPrimary,
            AccountRestriction::None,
        );
        assert_eq!(
            agg.disconnect(
                op(2),
                &member_snapshot,
                grant(op(2), 1010),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1010),
            ),
            Err(CloudConnectionError::SnapshotMismatch)
        );
        assert_eq!(
            agg.disconnect(
                op(2),
                &primary_snapshot(),
                grant_axes(
                    op(2),
                    other(),
                    primary(),
                    action,
                    ReauthenticationMethod::VaultPassword,
                    1010,
                    1110,
                ),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1010),
            ),
            Err(CloudConnectionError::GrantMismatch)
        );
        let new_primary_snapshot = snapshot_with(
            owner(),
            AccountState::Active,
            Some(secondary()),
            DeviceTrustState::TrustedPrimary,
            AccountRestriction::None,
        );
        assert_eq!(
            agg.disconnect(
                op(2),
                &new_primary_snapshot,
                grant(op(2), 1010),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1010),
            ),
            Err(CloudConnectionError::GrantMismatch)
        );
        assert_eq!(agg.state(), CloudConnectionState::Connected);
        assert_eq!(agg.generation(), 1);
        // Thử lại ngắt sau chuyển máy chính: fingerprint khóa thiết
        // bị cũ, grant tươi từ máy chính mới cùng UUID là xung đột,
        // không nhận AlreadyApplied.
        let mut agg = disconnected();
        assert_eq!(
            agg.disconnect(
                op(2),
                &new_primary_snapshot,
                grant_axes(
                    op(2),
                    owner(),
                    secondary(),
                    action,
                    ReauthenticationMethod::VaultPassword,
                    1020,
                    1120,
                ),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            ),
            Err(CloudConnectionError::OperationConflict)
        );
        assert_eq!(agg.generation(), 2);
    }

    #[test]
    fn security_poc_stale_assertion_and_health_replay_across_disconnect_reconnect_cycle() {
        // Bằng chứng Healthy cũ không hồi sinh kết nối đã ngắt, kể cả
        // khi sửa expected_generation cho khớp nhưng observed_at còn
        // trước mốc ngắt; bằng chứng tươi đúng mọi trục vẫn sai pha.
        let mut agg = degraded();
        agg.disconnect(
            op(3),
            &primary_snapshot(),
            grant(op(3), 1020),
            presenter_session_binding(),
            policy(),
            sensitive_policy(),
            at(1020),
        )
        .unwrap();
        assert_eq!(
            agg.observe_broker_health(
                op(4),
                &health_snapshot(),
                health_evidence(op(4), 2, BrokerHealthConclusion::Healthy, 1010),
                policy(),
                at(1030),
            ),
            Err(CloudConnectionError::SnapshotMismatch)
        );
        assert_eq!(
            agg.observe_broker_health(
                op(4),
                &health_snapshot(),
                health_axes(
                    op(4),
                    owner(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    3,
                    BrokerHealthConclusion::Healthy,
                    1015,
                    1115,
                ),
                policy(),
                at(1030),
            ),
            Err(CloudConnectionError::EvidenceOutsideValidityWindow)
        );
        assert_eq!(
            health(&mut agg, 4, BrokerHealthConclusion::Healthy, 1030),
            Err(CloudConnectionError::InvalidPhase)
        );
        assert_eq!(agg.serving_state(), CloudServingState::LockedCloud);
        // Sau kết nối lại, bằng chứng RefreshFailing của đợt cũ không
        // khóa lại được: generation cũ lệch, observed_at cũ dưới sàn.
        agg.reconnect(
            op(5),
            &primary_snapshot(),
            assertion(op(5), 3, 1040),
            policy(),
            at(1040),
        )
        .unwrap();
        assert_eq!(
            agg.observe_broker_health(
                op(6),
                &health_snapshot(),
                health_evidence(op(6), 2, BrokerHealthConclusion::RefreshFailing, 1010),
                policy(),
                at(1050),
            ),
            Err(CloudConnectionError::SnapshotMismatch)
        );
        assert_eq!(
            agg.observe_broker_health(
                op(6),
                &health_snapshot(),
                health_axes(
                    op(6),
                    owner(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    4,
                    BrokerHealthConclusion::RefreshFailing,
                    1030,
                    1130,
                ),
                policy(),
                at(1050),
            ),
            Err(CloudConnectionError::EvidenceOutsideValidityWindow)
        );
        assert_eq!(agg.state(), CloudConnectionState::Connected);
        // Khẳng định kết nối lại cũ phát lại sau lần ngắt thứ hai:
        // expected_generation cũ lệch; sửa generation nhưng giữ
        // observed_at trước lần ngắt cũng bị sàn cửa sổ chặn.
        agg.disconnect(
            op(7),
            &primary_snapshot(),
            grant(op(7), 1060),
            presenter_session_binding(),
            policy(),
            sensitive_policy(),
            at(1060),
        )
        .unwrap();
        assert_eq!(
            agg.reconnect(
                op(5),
                &primary_snapshot(),
                assertion(op(5), 4, 1040),
                policy(),
                at(1070),
            ),
            Err(CloudConnectionError::SnapshotMismatch)
        );
        assert_eq!(
            agg.reconnect(
                op(8),
                &primary_snapshot(),
                assertion_axes(
                    op(8),
                    owner(),
                    primary(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    5,
                    1050,
                    1150,
                ),
                policy(),
                at(1070),
            ),
            Err(CloudConnectionError::AssertionOutsideValidityWindow)
        );
        assert_eq!(agg.serving_state(), CloudServingState::LockedCloud);
        assert_eq!(agg.generation(), 5);
    }

    #[test]
    fn security_poc_cross_connection_transplant_same_owner_blocked() {
        // Cùng chủ, hai kết nối khác cặp/tham chiếu/phạm vi: grant,
        // bằng chứng sức khỏe và khẳng định của kết nối A đều không
        // trình được cho kết nối B, đích upload không mượn chéo cặp.
        let cloud_b = id(15, CloudConnectionId::from_uuid);
        let storage_b = id(16, StorageConnectionId::from_uuid);
        let ref_b = id(17, ProviderAccountRefId::from_uuid);
        let scope_b = id(18, OAuthScopeBindingId::from_uuid);
        let mut agg_b = AccountCloudConnection::create(
            op(1),
            &primary_snapshot(),
            assertion_axes(
                op(1),
                owner(),
                primary(),
                cloud_b,
                storage_b,
                CloudProvider::GoogleDrive,
                ref_b,
                scope_b,
                0,
                1000,
                1100,
            ),
            policy(),
            at(1000),
        )
        .unwrap();
        assert_eq!(
            agg_b.disconnect(
                op(2),
                &primary_snapshot(),
                grant(op(2), 1010),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1010),
            ),
            Err(CloudConnectionError::GrantMismatch)
        );
        assert_eq!(
            agg_b.observe_broker_health(
                op(2),
                &health_snapshot(),
                health_evidence(op(2), 1, BrokerHealthConclusion::RefreshFailing, 1010),
                policy(),
                at(1010),
            ),
            Err(CloudConnectionError::EvidenceMismatch)
        );
        agg_b
            .observe_broker_health(
                op(2),
                &health_snapshot(),
                health_axes(
                    op(2),
                    owner(),
                    cloud_b,
                    storage_b,
                    CloudProvider::GoogleDrive,
                    ref_b,
                    scope_b,
                    1,
                    BrokerHealthConclusion::RefreshFailing,
                    1010,
                    1110,
                ),
                policy(),
                at(1010),
            )
            .unwrap();
        assert_eq!(
            agg_b.reconnect(
                op(3),
                &primary_snapshot(),
                assertion(op(3), 2, 1020),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::AssertionMismatch)
        );
        assert_eq!(
            agg_b.state(),
            CloudConnectionState::Degraded { since: at(1010) }
        );
        assert_eq!(
            created().destination_serving_state(storage_b, owner()),
            CloudServingState::LockedCloud
        );
        assert_eq!(
            agg_b.destination_serving_state(storage(), owner()),
            CloudServingState::LockedCloud
        );
        assert_eq!(
            agg_b.destination_serving_state(storage_b, other()),
            CloudServingState::LockedCloud
        );
        assert_eq!(
            agg_b.destination_serving_state(storage_b, owner()),
            CloudServingState::UsableDegraded
        );
    }

    #[test]
    fn security_poc_rejected_reconnect_no_state_change_and_disconnect_from_lost_obligations_once() {
        // Khẳng định transplant bị từ chối toàn bộ: trạng thái,
        // generation và phục vụ giữ nguyên (token broker đã dàn dựng
        // cho khẳng định này phải bị hủy phía broker, xem bất biến
        // tầng gọi ở doc module — domain không phát hiệu ứng nào).
        let mut agg = auth_lost();
        assert_eq!(
            agg.reconnect(
                op(3),
                &primary_snapshot(),
                assertion_axes(
                    op(3),
                    owner(),
                    primary(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    id(17, ProviderAccountRefId::from_uuid),
                    scope(),
                    2,
                    1020,
                    1120,
                ),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::AssertionMismatch)
        );
        assert_eq!(agg.generation(), 2);
        assert_eq!(agg.serving_state(), CloudServingState::LockedCloud);
        // Ngắt từ AuthorizationLost phát lại Lock/Destroy đúng một
        // lần trong hiệu ứng ngắt (broker hủy token phải idempotent);
        // thử lại exact không phát lại, ngắt mới sai pha.
        assert_eq!(
            agg.disconnect(
                op(3),
                &primary_snapshot(),
                grant(op(3), 1020),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            ),
            Ok(CloudConnectionOutcome::Applied {
                effects: disconnect_effects(),
            })
        );
        assert_eq!(
            agg.disconnect(
                op(3),
                &primary_snapshot(),
                grant(op(3), 1030),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1030),
            ),
            Ok(CloudConnectionOutcome::AlreadyApplied)
        );
        assert_eq!(
            agg.disconnect(
                op(4),
                &primary_snapshot(),
                grant(op(4), 1040),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1040),
            ),
            Err(CloudConnectionError::InvalidPhase)
        );
        assert_eq!(agg.generation(), 3);
    }

    #[test]
    fn security_poc_rehydrate_forged_fingerprint_axes_and_impossible_histories() {
        // Fingerprint lệch từng trục bất biến còn lại (chủ/cặp/
        // provider/phạm vi) đều bị dựng lại từ chối.
        for mutate in 0_usize..5 {
            let agg = degraded();
            let expected = binding(&agg);
            let mut record = agg.to_record();
            if let CloudConnectionOperationFingerprint::Health {
                owner: fp_owner,
                cloud_connection_id: fp_cloud,
                storage_connection_id: fp_storage,
                provider: fp_provider,
                oauth_scope_binding: fp_scope,
                ..
            } = &mut record.last_operation.as_mut().unwrap().fingerprint
            {
                match mutate {
                    0 => *fp_owner = other(),
                    1 => *fp_cloud = id(15, CloudConnectionId::from_uuid),
                    2 => *fp_storage = id(16, StorageConnectionId::from_uuid),
                    3 => *fp_provider = CloudProvider::OneDrive,
                    _ => *fp_scope = id(18, OAuthScopeBindingId::from_uuid),
                }
            }
            assert_eq!(
                AccountCloudConnection::rehydrate(record, &expected).err(),
                Some(CloudConnectionError::InvalidRecord),
                "mutate {mutate}"
            );
        }
        // Lịch sử bất khả thi: Connected nhưng fingerprint ngắt kết
        // quả Disconnected; mất ủy quyền nguyên nhân lệch kết luận
        // NoChange; Disconnected nhưng thao tác cuối sức khỏe; genesis
        // nền 1/kết quả 2; nền MAX/kết quả MAX tràn.
        let agg = created();
        let mut expected = binding(&agg);
        let mut record = agg.to_record();
        record.generation = 2;
        record.last_event_at = at(1010);
        expected.generation = 2;
        let (o, c, s, p, r, sc, b, g, st) = fingerprint_axes(
            CloudConnectionState::DisconnectedByOwner { since: at(1010) },
            1,
            2,
        );
        let last = record.last_operation.as_mut().unwrap();
        last.fingerprint = CloudConnectionOperationFingerprint::Disconnect {
            owner: o,
            device_id: primary(),
            method: ReauthenticationMethod::VaultPassword,
            cloud_connection_id: c,
            storage_connection_id: s,
            provider: p,
            provider_account_ref: r,
            oauth_scope_binding: sc,
            base_generation: b,
            resulting_generation: g,
            resulting_state: st,
        };
        last.recorded_at = at(1010);
        assert_eq!(
            AccountCloudConnection::rehydrate(record, &expected).err(),
            Some(CloudConnectionError::InvalidRecord)
        );
        let agg = auth_lost();
        let expected = binding(&agg);
        let mut record = agg.to_record();
        if let CloudConnectionOperationFingerprint::Health { conclusion, .. } =
            &mut record.last_operation.as_mut().unwrap().fingerprint
        {
            *conclusion = BrokerHealthConclusion::RefreshTokenInvalid;
        }
        record.last_operation.as_mut().unwrap().outcome = CloudConnectionRecordedOutcome::NoChange;
        assert_eq!(
            AccountCloudConnection::rehydrate(record, &expected).err(),
            Some(CloudConnectionError::InvalidRecord)
        );
        let agg = disconnected();
        let expected = binding(&agg);
        let mut record = agg.to_record();
        let (o, c, s, p, r, sc, b, g, st) = fingerprint_axes(
            CloudConnectionState::DisconnectedByOwner { since: at(1010) },
            1,
            2,
        );
        record.last_operation.as_mut().unwrap().fingerprint =
            CloudConnectionOperationFingerprint::Health {
                owner: o,
                conclusion: BrokerHealthConclusion::Healthy,
                cloud_connection_id: c,
                storage_connection_id: s,
                provider: p,
                provider_account_ref: r,
                oauth_scope_binding: sc,
                base_generation: b,
                resulting_generation: g,
                resulting_state: st,
            };
        assert_eq!(
            AccountCloudConnection::rehydrate(record, &expected).err(),
            Some(CloudConnectionError::InvalidRecord)
        );
        let agg = created();
        let mut expected = binding(&agg);
        let mut record = agg.to_record();
        record.generation = 2;
        expected.generation = 2;
        if let CloudConnectionOperationFingerprint::Create {
            base_generation,
            resulting_generation,
            ..
        } = &mut record.last_operation.as_mut().unwrap().fingerprint
        {
            *base_generation = 1;
            *resulting_generation = 2;
        }
        assert_eq!(
            AccountCloudConnection::rehydrate(record, &expected).err(),
            Some(CloudConnectionError::InvalidRecord)
        );
        let agg = degraded();
        let mut expected = binding(&agg);
        let mut record = agg.to_record();
        record.generation = u64::MAX;
        expected.generation = u64::MAX;
        if let CloudConnectionOperationFingerprint::Health {
            base_generation,
            resulting_generation,
            ..
        } = &mut record.last_operation.as_mut().unwrap().fingerprint
        {
            *base_generation = u64::MAX;
            *resulting_generation = u64::MAX;
        }
        assert_eq!(
            AccountCloudConnection::rehydrate(record, &expected).err(),
            Some(CloudConnectionError::InvalidRecord)
        );
    }

    #[test]
    fn security_poc_cross_kind_conflict_and_aba_requires_fresh_authority_caller_ledger() {
        // Cùng UUID xuyên loại thao tác còn là thao tác cuối: xung
        // đột, không mượn kết cục loại khác.
        let mut agg = disconnected();
        assert_eq!(
            agg.reconnect(
                op(2),
                &primary_snapshot(),
                assertion(op(2), 2, 1020),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::OperationConflict)
        );
        assert_eq!(
            agg.observe_broker_health(
                op(2),
                &health_snapshot(),
                health_evidence(op(2), 2, BrokerHealthConclusion::Healthy, 1020),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::OperationConflict)
        );
        let mut agg = degraded();
        assert_eq!(
            agg.disconnect(
                op(2),
                &primary_snapshot(),
                grant(op(2), 1020),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            ),
            Err(CloudConnectionError::OperationConflict)
        );
        // A-B-A ở domain thuần: bằng chứng cũ của A bị chặn bởi
        // generation/sàn, nhưng bằng chứng tươi đúng mọi trục với
        // cùng UUID A áp dụng lại — sổ khử trùng lặp vĩnh viễn
        // (account_id, UUID) của tầng gọi là hàng rào chịu lực chặn
        // A-B-A trước khi mint, như doc module/ids đã khóa.
        let mut agg = created();
        health(&mut agg, 2, BrokerHealthConclusion::RefreshFailing, 1010).unwrap();
        health(&mut agg, 3, BrokerHealthConclusion::Healthy, 1020).unwrap();
        assert_eq!(
            agg.observe_broker_health(
                op(2),
                &health_snapshot(),
                health_evidence(op(2), 1, BrokerHealthConclusion::RefreshFailing, 1010),
                policy(),
                at(1030),
            ),
            Err(CloudConnectionError::SnapshotMismatch)
        );
        assert_eq!(
            agg.observe_broker_health(
                op(2),
                &health_snapshot(),
                health_evidence(op(2), 3, BrokerHealthConclusion::RefreshFailing, 1030),
                policy(),
                at(1030),
            ),
            Ok(CloudConnectionOutcome::Applied {
                effects: degraded_effects(),
            })
        );
        // Genesis trùng cặp ở domain thuần cũng thành công hai lần:
        // ràng buộc duy nhất cặp đích/một kết nối hiệu lực của CSDL
        // là hàng rào chịu lực, domain không tự biết kết nối đã có.
        let duplicate = created();
        assert_eq!(duplicate.cloud_connection_id(), cloud());
        assert_eq!(duplicate.storage_connection_id(), storage());
    }

    #[test]
    fn security_poc_generation_max_disconnect_reconnect_overflow_and_window_boundaries() {
        let agg = degraded();
        let mut record = agg.to_record();
        record.generation = u64::MAX;
        if let CloudConnectionOperationFingerprint::Health {
            base_generation,
            resulting_generation,
            ..
        } = &mut record.last_operation.as_mut().unwrap().fingerprint
        {
            *base_generation = u64::MAX - 1;
            *resulting_generation = u64::MAX;
        }
        let mut expected = binding(&agg);
        expected.generation = u64::MAX;
        let mut agg = AccountCloudConnection::rehydrate(record, &expected).unwrap();
        // Mọi mutation mới ở generation cực đại tràn fail-closed,
        // không đổi trạng thái/không hiệu ứng; Unknown vẫn bị từ
        // chối ở bước pha trước tràn.
        assert_eq!(
            agg.reconnect(
                op(3),
                &primary_snapshot(),
                assertion(op(3), u64::MAX, 1020),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::Overflow)
        );
        assert_eq!(
            agg.disconnect(
                op(3),
                &primary_snapshot(),
                grant(op(3), 1020),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            ),
            Err(CloudConnectionError::Overflow)
        );
        assert_eq!(
            agg.observe_broker_health(
                op(3),
                &health_snapshot(),
                health_evidence(op(3), u64::MAX, BrokerHealthConclusion::Unknown, 1020),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::UnknownHealthConclusion)
        );
        assert_eq!(
            agg.state(),
            CloudConnectionState::Degraded { since: at(1010) }
        );
        assert_eq!(agg.generation(), u64::MAX);
        // Biên cửa sổ: đúng trần được chấp nhận ở grant/khẳng định,
        // cửa sổ âm/rỗng bị từ chối ngoài cửa sổ.
        let mut agg = created();
        assert_eq!(
            agg.disconnect(
                op(2),
                &primary_snapshot(),
                grant_axes(
                    op(2),
                    owner(),
                    primary(),
                    SensitiveAction::DisconnectCloud {
                        connection: cloud(),
                    },
                    ReauthenticationMethod::VaultPassword,
                    1010,
                    1310,
                ),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1010),
            ),
            Ok(CloudConnectionOutcome::Applied {
                effects: disconnect_effects(),
            })
        );
        let mut agg = auth_lost();
        assert_eq!(
            agg.reconnect(
                op(3),
                &primary_snapshot(),
                assertion_axes(
                    op(3),
                    owner(),
                    primary(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    2,
                    1120,
                    1020,
                ),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::AssertionOutsideValidityWindow)
        );
        assert_eq!(
            agg.observe_broker_health(
                op(3),
                &health_snapshot(),
                health_axes(
                    op(3),
                    owner(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    2,
                    BrokerHealthConclusion::AuthorizationRevoked,
                    1020,
                    1020,
                ),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::EvidenceOutsideValidityWindow)
        );
        assert_eq!(
            agg.reconnect(
                op(3),
                &primary_snapshot(),
                assertion_axes(
                    op(3),
                    owner(),
                    primary(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    2,
                    1020,
                    1320,
                ),
                policy(),
                at(1319),
            ),
            Ok(CloudConnectionOutcome::Applied {
                effects: reconnect_effects(),
            })
        );
    }

    #[test]
    fn security_poc_debug_and_public_code_no_oracle_extra_types() {
        let agg = degraded();
        assert_eq!(
            format!("{:?}", binding(&agg)),
            "ExpectedCloudConnectionBinding(..)"
        );
        assert_eq!(
            format!("{:?}", CloudProvider::GoogleDrive),
            "CloudProvider(..)"
        );
        assert_eq!(
            format!("{:?}", AuthorizationLostCause::RevokedAtProvider),
            "AuthorizationLostCause(..)"
        );
        assert_eq!(
            format!("{:?}", CloudConnectionStateKind::Degraded),
            "CloudConnectionStateKind(..)"
        );
        assert_eq!(
            format!("{:?}", CloudServingState::UsableDegraded),
            "CloudServingState(..)"
        );
        assert_eq!(
            format!("{:?}", BrokerHealthConclusion::RefreshFailing),
            "BrokerHealthConclusion(..)"
        );
        assert_eq!(
            format!("{:?}", CloudConnectionAuditKind::RefreshFailing),
            "CloudConnectionAuditKind(..)"
        );
        assert_eq!(
            format!("{:?}", CloudConnectionNotificationKind::ReconnectAdvised),
            "CloudConnectionNotificationKind(..)"
        );
        assert_eq!(
            format!("{:?}", CloudConnectionRecordedOutcome::Applied),
            "CloudConnectionRecordedOutcome(..)"
        );
        // Debug aggregate/lỗi không chứa định danh nào của chủ/cặp/
        // tham chiếu/phạm vi/thiết bị.
        let debug = format!("{agg:?}");
        for raw in [1_u128, 3, 5, 6, 7, 8] {
            assert!(!debug.contains(&Uuid::from_u128(raw).to_string()));
        }
    }
    // ===== QA độc lập: kiểm thử biên `qa_*` (Tester/QA) =====
    // Các test dưới đây mã hóa lại hợp đồng ở doc module một cách độc
    // lập (bảng kỳ vọng tường minh), không suy kỳ vọng từ chính logic
    // đang kiểm. Mọi từ chối đều phải giữ nguyên trạng thái,
    // generation, mốc sự kiện cuối và thao tác cuối.

    fn qa_auth_lost_invalid() -> AccountCloudConnection {
        let mut agg = created();
        health(
            &mut agg,
            2,
            BrokerHealthConclusion::RefreshTokenInvalid,
            1010,
        )
        .unwrap();
        agg
    }

    fn qa_no_change_connected() -> AccountCloudConnection {
        let mut agg = created();
        health(&mut agg, 2, BrokerHealthConclusion::Healthy, 1010).unwrap();
        agg
    }

    fn qa_reconnected() -> AccountCloudConnection {
        let mut agg = degraded();
        let generation = agg.generation();
        agg.reconnect(
            op(3),
            &primary_snapshot(),
            assertion(op(3), generation, 1020),
            policy(),
            at(1020),
        )
        .unwrap();
        agg
    }

    fn qa_unchanged(
        agg: &AccountCloudConnection,
    ) -> (
        CloudConnectionState,
        u64,
        UnixSeconds,
        CloudConnectionOperationId,
    ) {
        (
            agg.state(),
            agg.generation(),
            agg.last_event_at(),
            agg.last_operation().id,
        )
    }

    /// Dựng lại aggregate ở `generation` đích qua rehydrate thật:
    /// fingerprint thao tác cuối được nâng nền/kết quả khớp exact.
    /// Chỉ dùng cho builder mà thao tác cuối không phải genesis
    /// (genesis khóa nền 0/kết quả 1 ở sàn rehydrate).
    fn qa_at_generation(agg: AccountCloudConnection, generation: u64) -> AccountCloudConnection {
        assert!(generation >= 2);
        let mut expected = binding(&agg);
        expected.generation = generation;
        let mut record = agg.to_record();
        record.generation = generation;
        let last = record.last_operation.as_mut().unwrap();
        match &mut last.fingerprint {
            CloudConnectionOperationFingerprint::Create {
                base_generation,
                resulting_generation,
                ..
            }
            | CloudConnectionOperationFingerprint::Health {
                base_generation,
                resulting_generation,
                ..
            }
            | CloudConnectionOperationFingerprint::Disconnect {
                base_generation,
                resulting_generation,
                ..
            }
            | CloudConnectionOperationFingerprint::Reconnect {
                base_generation,
                resulting_generation,
                ..
            } => {
                *base_generation = generation - 1;
                *resulting_generation = generation;
            }
        }
        AccountCloudConnection::rehydrate(record, &expected).unwrap()
    }

    #[test]
    #[allow(clippy::type_complexity)]
    fn qa_health_matrix_full_cross_cause_exact_effects_and_generation() {
        use AuthorizationLostCause as Cause;
        use BrokerHealthConclusion as Health;
        use CloudConnectionState as State;
        // 5 biến thể trạng thái (mất ủy quyền tách hai nguyên nhân)
        // × 5 kết luận = 25 ô, kỳ vọng tường minh từng ô: trạng thái
        // kết quả (kèm since/nguyên nhân), kết cục + hiệu ứng exact
        // thứ tự, hoặc lỗi exact. `since` của trạng thái mới là `now`
        // (1020), không phải `observed_at`; NoChange giữ `since` cũ
        // (1010) và nguyên nhân cũ, kể cả nguyên nhân chéo bị từ chối.
        type Expected = Result<(State, CloudConnectionOutcome), CloudConnectionError>;
        let lost_revoked = State::AuthorizationLost {
            since: at(1010),
            cause: Cause::RevokedAtProvider,
        };
        let lost_invalid = State::AuthorizationLost {
            since: at(1010),
            cause: Cause::RefreshTokenInvalid,
        };
        let cases: Vec<(fn() -> AccountCloudConnection, Health, Expected)> = vec![
            // Connected (genesis, generation 1, mốc 1000).
            (
                created,
                Health::Healthy,
                Ok((State::Connected, CloudConnectionOutcome::NoChange)),
            ),
            (
                created,
                Health::RefreshFailing,
                Ok((
                    State::Degraded { since: at(1020) },
                    CloudConnectionOutcome::Applied {
                        effects: degraded_effects(),
                    },
                )),
            ),
            (
                created,
                Health::AuthorizationRevoked,
                Ok((
                    State::AuthorizationLost {
                        since: at(1020),
                        cause: Cause::RevokedAtProvider,
                    },
                    CloudConnectionOutcome::Applied {
                        effects: lost_effects(),
                    },
                )),
            ),
            (
                created,
                Health::RefreshTokenInvalid,
                Ok((
                    State::AuthorizationLost {
                        since: at(1020),
                        cause: Cause::RefreshTokenInvalid,
                    },
                    CloudConnectionOutcome::Applied {
                        effects: lost_effects(),
                    },
                )),
            ),
            (
                created,
                Health::Unknown,
                Err(CloudConnectionError::UnknownHealthConclusion),
            ),
            // Degraded since 1010.
            (
                degraded,
                Health::Healthy,
                Ok((
                    State::Connected,
                    CloudConnectionOutcome::Applied {
                        effects: vec![CloudConnectionEffect::Audit(
                            CloudConnectionAuditKind::Recovered,
                        )],
                    },
                )),
            ),
            (
                degraded,
                Health::RefreshFailing,
                Ok((
                    State::Degraded { since: at(1010) },
                    CloudConnectionOutcome::NoChange,
                )),
            ),
            (
                degraded,
                Health::AuthorizationRevoked,
                Ok((
                    State::AuthorizationLost {
                        since: at(1020),
                        cause: Cause::RevokedAtProvider,
                    },
                    CloudConnectionOutcome::Applied {
                        effects: lost_effects(),
                    },
                )),
            ),
            (
                degraded,
                Health::RefreshTokenInvalid,
                Ok((
                    State::AuthorizationLost {
                        since: at(1020),
                        cause: Cause::RefreshTokenInvalid,
                    },
                    CloudConnectionOutcome::Applied {
                        effects: lost_effects(),
                    },
                )),
            ),
            (
                degraded,
                Health::Unknown,
                Err(CloudConnectionError::UnknownHealthConclusion),
            ),
            // AuthorizationLost/RevokedAtProvider since 1010: nguyên
            // nhân chéo RefreshTokenInvalid không ghi đè.
            (
                auth_lost,
                Health::Healthy,
                Err(CloudConnectionError::InvalidPhase),
            ),
            (
                auth_lost,
                Health::RefreshFailing,
                Err(CloudConnectionError::InvalidPhase),
            ),
            (
                auth_lost,
                Health::AuthorizationRevoked,
                Ok((lost_revoked, CloudConnectionOutcome::NoChange)),
            ),
            (
                auth_lost,
                Health::RefreshTokenInvalid,
                Err(CloudConnectionError::InvalidPhase),
            ),
            (
                auth_lost,
                Health::Unknown,
                Err(CloudConnectionError::UnknownHealthConclusion),
            ),
            // AuthorizationLost/RefreshTokenInvalid since 1010:
            // nguyên nhân chéo AuthorizationRevoked không ghi đè.
            (
                qa_auth_lost_invalid,
                Health::Healthy,
                Err(CloudConnectionError::InvalidPhase),
            ),
            (
                qa_auth_lost_invalid,
                Health::RefreshFailing,
                Err(CloudConnectionError::InvalidPhase),
            ),
            (
                qa_auth_lost_invalid,
                Health::AuthorizationRevoked,
                Err(CloudConnectionError::InvalidPhase),
            ),
            (
                qa_auth_lost_invalid,
                Health::RefreshTokenInvalid,
                Ok((lost_invalid, CloudConnectionOutcome::NoChange)),
            ),
            (
                qa_auth_lost_invalid,
                Health::Unknown,
                Err(CloudConnectionError::UnknownHealthConclusion),
            ),
            // DisconnectedByOwner since 1010: sức khỏe không hồi sinh.
            (
                disconnected,
                Health::Healthy,
                Err(CloudConnectionError::InvalidPhase),
            ),
            (
                disconnected,
                Health::RefreshFailing,
                Err(CloudConnectionError::InvalidPhase),
            ),
            (
                disconnected,
                Health::AuthorizationRevoked,
                Err(CloudConnectionError::InvalidPhase),
            ),
            (
                disconnected,
                Health::RefreshTokenInvalid,
                Err(CloudConnectionError::InvalidPhase),
            ),
            (
                disconnected,
                Health::Unknown,
                Err(CloudConnectionError::UnknownHealthConclusion),
            ),
        ];
        assert_eq!(cases.len(), 25);
        for (build, conclusion, expected) in cases {
            let mut agg = build();
            let before = qa_unchanged(&agg);
            let result = health(&mut agg, 50, conclusion, 1020);
            match expected {
                Ok((state, outcome)) => {
                    assert_eq!(result, Ok(outcome), "conclusion {conclusion:?}");
                    assert_eq!(agg.state(), state);
                    // Cả Applied lẫn NoChange lần đầu đều ghi bản ghi.
                    assert_eq!(agg.generation(), before.1 + 1);
                    assert_eq!(agg.last_event_at(), at(1020));
                    assert_eq!(agg.last_operation().id, op(50));
                    let recorded = if matches!(result, Ok(CloudConnectionOutcome::NoChange)) {
                        CloudConnectionRecordedOutcome::NoChange
                    } else {
                        CloudConnectionRecordedOutcome::Applied
                    };
                    assert_eq!(agg.last_operation().outcome, recorded);
                    assert_eq!(agg.last_operation().recorded_at, at(1020));
                    assert_eq!(agg.last_operation().fingerprint.resulting_state(), state);
                    assert_eq!(agg.last_operation().fingerprint.base_generation(), before.1);
                    assert_eq!(
                        agg.last_operation().fingerprint.resulting_generation(),
                        before.1 + 1
                    );
                    let serving = match state {
                        State::Connected => CloudServingState::Usable,
                        State::Degraded { .. } => CloudServingState::UsableDegraded,
                        _ => CloudServingState::LockedCloud,
                    };
                    assert_eq!(agg.serving_state(), serving);
                    assert_eq!(agg.destination_serving_state(storage(), owner()), serving);
                }
                Err(error) => {
                    assert_eq!(result, Err(error), "conclusion {conclusion:?}");
                    assert_eq!(qa_unchanged(&agg), before);
                }
            }
        }
    }

    #[test]
    fn qa_disconnect_reconnect_each_state_cross_cause_and_cycles() {
        // Ngắt từ mọi trạng thái chưa ngắt (kể cả hai nguyên nhân mất
        // ủy quyền): hiệu ứng exact, since = now, khóa đích.
        for build in [created, degraded, auth_lost, qa_auth_lost_invalid] {
            let mut agg = build();
            let before = qa_unchanged(&agg);
            assert_eq!(
                agg.disconnect(
                    op(51),
                    &primary_snapshot(),
                    grant(op(51), 1020),
                    presenter_session_binding(),
                    policy(),
                    sensitive_policy(),
                    at(1020),
                ),
                Ok(CloudConnectionOutcome::Applied {
                    effects: disconnect_effects(),
                })
            );
            assert_eq!(
                agg.state(),
                CloudConnectionState::DisconnectedByOwner { since: at(1020) }
            );
            assert_eq!(agg.generation(), before.1 + 1);
            assert_eq!(agg.serving_state(), CloudServingState::LockedCloud);
            assert_eq!(
                agg.destination_serving_state(storage(), owner()),
                CloudServingState::LockedCloud
            );
        }
        // Ngắt khi đã ngắt (thao tác mới): sai pha, không phát lại
        // Lock/Destroy/thông báo bảo mật.
        let mut agg = disconnected();
        let before = qa_unchanged(&agg);
        assert_eq!(
            agg.disconnect(
                op(51),
                &primary_snapshot(),
                grant(op(51), 1020),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            ),
            Err(CloudConnectionError::InvalidPhase)
        );
        assert_eq!(qa_unchanged(&agg), before);
        // Sinh trắc tập hiện tại ngắt được như mật khẩu két.
        let mut agg = qa_auth_lost_invalid();
        assert_eq!(
            agg.disconnect(
                op(51),
                &primary_snapshot(),
                grant_axes(
                    op(51),
                    owner(),
                    primary(),
                    SensitiveAction::DisconnectCloud {
                        connection: cloud(),
                    },
                    ReauthenticationMethod::BiometricCurrentSet,
                    1020,
                    1120,
                ),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            ),
            Ok(CloudConnectionOutcome::Applied {
                effects: disconnect_effects(),
            })
        );
        // Kết nối lại từ Degraded/hai nguyên nhân mất ủy quyền/đã
        // ngắt: hiệu ứng exact (kể cả từ Degraded vẫn có Unlock),
        // phục vụ trở lại.
        for build in [degraded, auth_lost, qa_auth_lost_invalid, disconnected] {
            let mut agg = build();
            let generation = agg.generation();
            assert_eq!(
                agg.reconnect(
                    op(52),
                    &primary_snapshot(),
                    assertion(op(52), generation, 1020),
                    policy(),
                    at(1020),
                ),
                Ok(CloudConnectionOutcome::Applied {
                    effects: reconnect_effects(),
                })
            );
            assert_eq!(agg.state(), CloudConnectionState::Connected);
            assert_eq!(agg.generation(), generation + 1);
            assert_eq!(agg.serving_state(), CloudServingState::Usable);
        }
        // Kết nối lại khi đang Connected (thao tác mới): sai pha.
        for build in [created, qa_reconnected] {
            let mut agg = build();
            let before = qa_unchanged(&agg);
            assert_eq!(
                agg.reconnect(
                    op(52),
                    &primary_snapshot(),
                    assertion(op(52), agg.generation(), 1030),
                    policy(),
                    at(1030),
                ),
                Err(CloudConnectionError::InvalidPhase)
            );
            assert_eq!(qa_unchanged(&agg), before);
        }
        // Chu trình đầy đủ ngắt -> kết nối lại -> suy giảm -> mất ủy
        // quyền nguyên nhân còn lại -> ngắt -> kết nối lại: cặp đích
        // bất biến không đổi qua mọi vòng.
        let mut agg = created();
        agg.disconnect(
            op(53),
            &primary_snapshot(),
            grant(op(53), 1010),
            presenter_session_binding(),
            policy(),
            sensitive_policy(),
            at(1010),
        )
        .unwrap();
        agg.reconnect(
            op(54),
            &primary_snapshot(),
            assertion(op(54), agg.generation(), 1020),
            policy(),
            at(1020),
        )
        .unwrap();
        health(&mut agg, 55, BrokerHealthConclusion::RefreshFailing, 1030).unwrap();
        health(
            &mut agg,
            56,
            BrokerHealthConclusion::RefreshTokenInvalid,
            1040,
        )
        .unwrap();
        agg.disconnect(
            op(57),
            &primary_snapshot(),
            grant(op(57), 1050),
            presenter_session_binding(),
            policy(),
            sensitive_policy(),
            at(1050),
        )
        .unwrap();
        agg.reconnect(
            op(58),
            &primary_snapshot(),
            assertion(op(58), agg.generation(), 1060),
            policy(),
            at(1060),
        )
        .unwrap();
        assert_eq!(agg.state(), CloudConnectionState::Connected);
        assert_eq!(agg.generation(), 7);
        assert_eq!(agg.cloud_connection_id(), cloud());
        assert_eq!(agg.storage_connection_id(), storage());
        assert_eq!(agg.provider(), CloudProvider::GoogleDrive);
        assert_eq!(agg.provider_account_ref(), provider_ref());
        assert_eq!(agg.oauth_scope_binding(), scope());
        assert_eq!(agg.created_at(), at(1000));
    }

    #[test]
    fn qa_degraded_notify_once_per_episode_new_episode_after_each_recovery() {
        let mut agg = created();
        let mut advised = 0_usize;
        let count_advised = |outcome: &CloudConnectionOutcome| -> usize {
            if let CloudConnectionOutcome::Applied { effects } = outcome {
                effects
                    .iter()
                    .filter(|effect| {
                        **effect
                            == CloudConnectionEffect::NotifyOwner(
                                CloudConnectionNotificationKind::ReconnectAdvised,
                            )
                    })
                    .count()
            } else {
                0
            }
        };
        // Đợt 1: vào suy giảm thông báo một lần; hai lần RefreshFailing
        // tiếp trong cùng đợt là NoChange ghi bản ghi, không thông
        // báo lại, since giữ nguyên mốc vào đợt.
        let outcome = health(&mut agg, 60, BrokerHealthConclusion::RefreshFailing, 1010).unwrap();
        advised += count_advised(&outcome);
        for (operation, now) in [(61, 1020), (62, 1030)] {
            let outcome = health(
                &mut agg,
                operation,
                BrokerHealthConclusion::RefreshFailing,
                now,
            )
            .unwrap();
            assert_eq!(outcome, CloudConnectionOutcome::NoChange);
            advised += count_advised(&outcome);
            assert_eq!(
                agg.state(),
                CloudConnectionState::Degraded { since: at(1010) }
            );
        }
        assert_eq!(advised, 1);
        assert_eq!(agg.generation(), 4);
        // Khôi phục qua sức khỏe: audit Recovered, không thông báo.
        assert_eq!(
            health(&mut agg, 63, BrokerHealthConclusion::Healthy, 1040),
            Ok(CloudConnectionOutcome::Applied {
                effects: vec![CloudConnectionEffect::Audit(
                    CloudConnectionAuditKind::Recovered,
                )],
            })
        );
        // Đợt 2 sau khôi phục: thông báo lại đúng một lần, since mới.
        let outcome = health(&mut agg, 64, BrokerHealthConclusion::RefreshFailing, 1050).unwrap();
        advised += count_advised(&outcome);
        assert_eq!(
            agg.state(),
            CloudConnectionState::Degraded { since: at(1050) }
        );
        assert_eq!(advised, 2);
        // Khôi phục qua kết nối lại (không qua sức khỏe): đợt 3 vẫn
        // thông báo lại.
        agg.reconnect(
            op(65),
            &primary_snapshot(),
            assertion(op(65), agg.generation(), 1060),
            policy(),
            at(1060),
        )
        .unwrap();
        let outcome = health(&mut agg, 66, BrokerHealthConclusion::RefreshFailing, 1070).unwrap();
        advised += count_advised(&outcome);
        assert_eq!(advised, 3);
        // Suy giảm -> mất ủy quyền -> kết nối lại -> suy giảm: đợt mới
        // thông báo nữa; tổng đúng một lần mỗi đợt, không hơn.
        health(
            &mut agg,
            67,
            BrokerHealthConclusion::AuthorizationRevoked,
            1080,
        )
        .unwrap();
        agg.reconnect(
            op(68),
            &primary_snapshot(),
            assertion(op(68), agg.generation(), 1090),
            policy(),
            at(1090),
        )
        .unwrap();
        let outcome = health(&mut agg, 69, BrokerHealthConclusion::RefreshFailing, 1100).unwrap();
        advised += count_advised(&outcome);
        assert_eq!(advised, 4);
    }

    #[test]
    fn qa_no_change_generation_effects_since_and_retry_distinction() {
        // Bốn ô NoChange: lần đầu ghi bản ghi (generation +1, mốc sự
        // kiện tiến, trạng thái/since/nguyên nhân giữ nguyên, không
        // hiệu ứng); thử lại exact trả NoChange nhưng không ghi;
        // thao tác mới cùng kết luận lại là NoChange có ghi.
        let cases: [(fn() -> AccountCloudConnection, BrokerHealthConclusion); 4] = [
            (created, BrokerHealthConclusion::Healthy),
            (degraded, BrokerHealthConclusion::RefreshFailing),
            (auth_lost, BrokerHealthConclusion::AuthorizationRevoked),
            (
                qa_auth_lost_invalid,
                BrokerHealthConclusion::RefreshTokenInvalid,
            ),
        ];
        for (build, conclusion) in cases {
            let mut agg = build();
            let before = qa_unchanged(&agg);
            assert_eq!(
                health(&mut agg, 70, conclusion, 1020),
                Ok(CloudConnectionOutcome::NoChange)
            );
            assert_eq!(agg.state(), before.0);
            assert_eq!(agg.generation(), before.1 + 1);
            assert_eq!(agg.last_event_at(), at(1020));
            assert_eq!(
                agg.last_operation().outcome,
                CloudConnectionRecordedOutcome::NoChange
            );
            // Thử lại exact bằng chứng tươi, expected_generation bằng
            // generation hiện tại: NoChange, không ghi, mốc không tiến
            // dù now muộn hơn.
            let recorded = qa_unchanged(&agg);
            assert_eq!(
                agg.observe_broker_health(
                    op(70),
                    &health_snapshot(),
                    health_evidence(op(70), agg.generation(), conclusion, 1030),
                    policy(),
                    at(1030),
                ),
                Ok(CloudConnectionOutcome::NoChange)
            );
            assert_eq!(qa_unchanged(&agg), recorded);
            // Thao tác mới cùng kết luận: NoChange có ghi lần nữa.
            assert_eq!(
                health(&mut agg, 71, conclusion, 1040),
                Ok(CloudConnectionOutcome::NoChange)
            );
            assert_eq!(agg.state(), before.0);
            assert_eq!(agg.generation(), before.1 + 2);
            assert_eq!(agg.last_event_at(), at(1040));
        }
    }

    #[test]
    fn qa_unknown_precedence_after_policy_clock_snapshot_authority_conflict_binding_window() {
        use BrokerHealthConclusion as Health;
        // Unknown sạch bị từ chối ở bước pha trên mọi trạng thái,
        // không tiêu hao định danh: cùng UUID + bằng chứng tươi hợp
        // lệ sau đó vẫn áp dụng được (ở trạng thái cho phép).
        for build in [
            created,
            degraded,
            auth_lost,
            qa_auth_lost_invalid,
            disconnected,
        ] {
            let mut agg = build();
            let before = qa_unchanged(&agg);
            assert_eq!(
                health(&mut agg, 80, Health::Unknown, 1020),
                Err(CloudConnectionError::UnknownHealthConclusion)
            );
            assert_eq!(qa_unchanged(&agg), before);
        }
        let mut agg = created();
        assert_eq!(
            health(&mut agg, 80, Health::Unknown, 1010),
            Err(CloudConnectionError::UnknownHealthConclusion)
        );
        assert_eq!(
            health(&mut agg, 80, Health::RefreshFailing, 1010),
            Ok(CloudConnectionOutcome::Applied {
                effects: degraded_effects(),
            })
        );
        // Thứ tự cố định: chính sách -> đồng hồ -> ảnh chụp -> thẩm
        // quyền -> xung đột -> gắn kết -> expected_generation -> cửa
        // sổ -> pha (Unknown). Mỗi ca dưới đây hỏng ở đúng một bước
        // sớm hơn Unknown và phải trả lỗi của bước đó.
        let mut agg = degraded();
        let before = qa_unchanged(&agg);
        assert_eq!(
            agg.observe_broker_health(
                op(81),
                &health_snapshot(),
                health_evidence(op(81), 2, Health::Unknown, 1020),
                CloudConnectionPolicy {
                    max_assertion_window_secs: 0,
                },
                at(1009),
            ),
            Err(CloudConnectionError::InvalidPolicy)
        );
        assert_eq!(
            agg.observe_broker_health(
                op(81),
                &snapshot_with(
                    other(),
                    AccountState::Unknown,
                    None,
                    DeviceTrustState::Unknown,
                    AccountRestriction::Unknown,
                ),
                health_evidence(op(81), 2, Health::Unknown, 1020),
                policy(),
                at(1009),
            ),
            Err(CloudConnectionError::ClockRollback)
        );
        assert_eq!(
            agg.observe_broker_health(
                op(81),
                &snapshot_with(
                    other(),
                    AccountState::Unknown,
                    None,
                    DeviceTrustState::Unknown,
                    AccountRestriction::Unknown,
                ),
                health_evidence(op(81), 2, Health::Unknown, 1020),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::SnapshotMismatch)
        );
        for (snapshot, expected) in [
            (
                snapshot_with(
                    owner(),
                    AccountState::Unknown,
                    None,
                    DeviceTrustState::Untrusted,
                    AccountRestriction::Unknown,
                ),
                CloudConnectionError::AccountStateUnknown,
            ),
            (
                snapshot_with(
                    owner(),
                    AccountState::Inactive,
                    None,
                    DeviceTrustState::Untrusted,
                    AccountRestriction::Unknown,
                ),
                CloudConnectionError::RestrictionUnknown,
            ),
        ] {
            assert_eq!(
                agg.observe_broker_health(
                    op(81),
                    &snapshot,
                    health_evidence(op(81), 2, Health::Unknown, 1020),
                    policy(),
                    at(1020),
                ),
                Err(expected)
            );
        }
        // Cùng định danh thao tác cuối (op 2 RefreshFailing) nhưng kết
        // luận Unknown: xung đột thắng Unknown và thắng cả gắn kết.
        assert_eq!(
            agg.observe_broker_health(
                op(2),
                &health_snapshot(),
                health_axes(
                    op(2),
                    other(),
                    id(15, CloudConnectionId::from_uuid),
                    id(16, StorageConnectionId::from_uuid),
                    CloudProvider::Unknown,
                    id(17, ProviderAccountRefId::from_uuid),
                    id(18, OAuthScopeBindingId::from_uuid),
                    999,
                    Health::Unknown,
                    0,
                    10,
                ),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::OperationConflict)
        );
        // Gắn kết lệch từng trục thắng Unknown và thắng cửa sổ hết hạn.
        let bad_axes = [
            health_axes(
                op(82),
                owner(),
                cloud(),
                storage(),
                CloudProvider::GoogleDrive,
                provider_ref(),
                scope(),
                2,
                Health::Unknown,
                0,
                10,
            ),
            health_axes(
                op(81),
                other(),
                cloud(),
                storage(),
                CloudProvider::GoogleDrive,
                provider_ref(),
                scope(),
                2,
                Health::Unknown,
                0,
                10,
            ),
            health_axes(
                op(81),
                owner(),
                id(15, CloudConnectionId::from_uuid),
                storage(),
                CloudProvider::GoogleDrive,
                provider_ref(),
                scope(),
                2,
                Health::Unknown,
                0,
                10,
            ),
            health_axes(
                op(81),
                owner(),
                cloud(),
                id(16, StorageConnectionId::from_uuid),
                CloudProvider::GoogleDrive,
                provider_ref(),
                scope(),
                2,
                Health::Unknown,
                0,
                10,
            ),
            health_axes(
                op(81),
                owner(),
                cloud(),
                storage(),
                CloudProvider::OneDrive,
                provider_ref(),
                scope(),
                2,
                Health::Unknown,
                0,
                10,
            ),
            health_axes(
                op(81),
                owner(),
                cloud(),
                storage(),
                CloudProvider::Unknown,
                provider_ref(),
                scope(),
                2,
                Health::Unknown,
                0,
                10,
            ),
            health_axes(
                op(81),
                owner(),
                cloud(),
                storage(),
                CloudProvider::GoogleDrive,
                id(17, ProviderAccountRefId::from_uuid),
                scope(),
                2,
                Health::Unknown,
                0,
                10,
            ),
            health_axes(
                op(81),
                owner(),
                cloud(),
                storage(),
                CloudProvider::GoogleDrive,
                provider_ref(),
                id(18, OAuthScopeBindingId::from_uuid),
                2,
                Health::Unknown,
                0,
                10,
            ),
        ];
        for evidence in bad_axes {
            assert_eq!(
                agg.observe_broker_health(op(81), &health_snapshot(), evidence, policy(), at(1020)),
                Err(CloudConnectionError::EvidenceMismatch)
            );
        }
        // expected_generation lệch (cả 0, cũ, tương lai, MAX) thắng
        // Unknown; cửa sổ quá trần/ngoài hạn/dưới sàn cũng thắng.
        for expected_generation in [0_u64, 1, 3, u64::MAX] {
            assert_eq!(
                agg.observe_broker_health(
                    op(81),
                    &health_snapshot(),
                    health_evidence(op(81), expected_generation, Health::Unknown, 1020),
                    policy(),
                    at(1020),
                ),
                Err(CloudConnectionError::SnapshotMismatch)
            );
        }
        for (observed, valid, now, expected) in [
            (
                1020,
                1321,
                1020,
                CloudConnectionError::EvidenceWindowTooLong,
            ),
            (
                1010,
                1020,
                1020,
                CloudConnectionError::EvidenceOutsideValidityWindow,
            ),
            (
                1009,
                1109,
                1020,
                CloudConnectionError::EvidenceOutsideValidityWindow,
            ),
            (
                1030,
                1130,
                1020,
                CloudConnectionError::EvidenceOutsideValidityWindow,
            ),
        ] {
            assert_eq!(
                agg.observe_broker_health(
                    op(81),
                    &health_snapshot(),
                    health_axes(
                        op(81),
                        owner(),
                        cloud(),
                        storage(),
                        CloudProvider::GoogleDrive,
                        provider_ref(),
                        scope(),
                        2,
                        Health::Unknown,
                        observed,
                        valid,
                    ),
                    policy(),
                    at(now),
                ),
                Err(expected)
            );
        }
        assert_eq!(qa_unchanged(&agg), before);
    }

    #[test]
    #[allow(clippy::type_complexity)]
    fn qa_time_boundaries_window_cap_floor_rollback_and_extremes_each_path() {
        // Genesis: đúng trần, trần+1, cửa sổ 1/0/âm, observed == now,
        // observed tương lai, now == valid_until, now == valid_until-1.
        let create_cases: [(i64, i64, i64, i64, Result<(), CloudConnectionError>); 10] = [
            (1000, 1300, 1000, 300, Ok(())),
            (
                1000,
                1301,
                1000,
                300,
                Err(CloudConnectionError::AssertionWindowTooLong),
            ),
            (1000, 1001, 1000, 1, Ok(())),
            (
                1000,
                1002,
                1000,
                1,
                Err(CloudConnectionError::AssertionWindowTooLong),
            ),
            (
                1000,
                1000,
                1000,
                300,
                Err(CloudConnectionError::AssertionOutsideValidityWindow),
            ),
            (
                1000,
                999,
                1000,
                300,
                Err(CloudConnectionError::AssertionOutsideValidityWindow),
            ),
            (
                1001,
                1101,
                1000,
                300,
                Err(CloudConnectionError::AssertionOutsideValidityWindow),
            ),
            (
                900,
                1000,
                1000,
                300,
                Err(CloudConnectionError::AssertionOutsideValidityWindow),
            ),
            (900, 1001, 1000, 300, Ok(())),
            (700, 1000, 999, 300, Ok(())),
        ];
        for (observed, valid, now, cap, expected) in create_cases {
            let result = AccountCloudConnection::create(
                op(90),
                &primary_snapshot(),
                assertion_axes(
                    op(90),
                    owner(),
                    primary(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    0,
                    observed,
                    valid,
                ),
                CloudConnectionPolicy {
                    max_assertion_window_secs: cap,
                },
                at(now),
            );
            match expected {
                Ok(()) => {
                    let agg = result.unwrap();
                    assert_eq!(agg.created_at(), at(now));
                    assert_eq!(agg.last_event_at(), at(now));
                    assert_eq!(agg.generation(), 1);
                }
                Err(error) => assert_eq!(result.err(), Some(error)),
            }
        }
        // Sức khỏe trên Degraded (mốc cuối 1010): observed == mốc cuối
        // == now được; observed = mốc cuối - 1 bị sàn chặn dù cửa sổ
        // chứa now; now = mốc cuối - 1 là rollback kể cả thử lại exact.
        let health_cases: [(i64, i64, i64, i64, Result<(), CloudConnectionError>); 9] = [
            (1010, 1310, 1010, 300, Ok(())),
            (
                1010,
                1311,
                1010,
                300,
                Err(CloudConnectionError::EvidenceWindowTooLong),
            ),
            (1010, 1011, 1010, 1, Ok(())),
            (
                1009,
                1309,
                1010,
                300,
                Err(CloudConnectionError::EvidenceOutsideValidityWindow),
            ),
            (
                1010,
                1010,
                1010,
                300,
                Err(CloudConnectionError::EvidenceOutsideValidityWindow),
            ),
            (
                1010,
                1009,
                1010,
                300,
                Err(CloudConnectionError::EvidenceOutsideValidityWindow),
            ),
            (
                1021,
                1121,
                1020,
                300,
                Err(CloudConnectionError::EvidenceOutsideValidityWindow),
            ),
            (
                1010,
                1020,
                1020,
                300,
                Err(CloudConnectionError::EvidenceOutsideValidityWindow),
            ),
            (1010, 1021, 1020, 300, Ok(())),
        ];
        for (observed, valid, now, cap, expected) in health_cases {
            let mut agg = degraded();
            let before = qa_unchanged(&agg);
            let result = agg.observe_broker_health(
                op(91),
                &health_snapshot(),
                health_axes(
                    op(91),
                    owner(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    2,
                    BrokerHealthConclusion::Healthy,
                    observed,
                    valid,
                ),
                CloudConnectionPolicy {
                    max_assertion_window_secs: cap,
                },
                at(now),
            );
            match expected {
                Ok(()) => assert!(matches!(result, Ok(CloudConnectionOutcome::Applied { .. }))),
                Err(error) => {
                    assert_eq!(result, Err(error));
                    assert_eq!(qa_unchanged(&agg), before);
                }
            }
        }
        let mut agg = degraded();
        let before = qa_unchanged(&agg);
        assert_eq!(
            agg.observe_broker_health(
                op(91),
                &health_snapshot(),
                health_evidence(op(91), 2, BrokerHealthConclusion::Healthy, 1009),
                policy(),
                at(1009),
            ),
            Err(CloudConnectionError::ClockRollback)
        );
        // Thử lại exact cũng không qua được rollback 1 giây.
        assert_eq!(
            agg.observe_broker_health(
                op(2),
                &health_snapshot(),
                health_evidence(op(2), 2, BrokerHealthConclusion::RefreshFailing, 1009),
                policy(),
                at(1009),
            ),
            Err(CloudConnectionError::ClockRollback)
        );
        assert_eq!(qa_unchanged(&agg), before);
        // Kết nối lại: cùng bộ biên trên AuthorizationLost.
        for (observed, valid, now, cap, expected) in [
            (1010, 1310, 1010, 300, Ok(())),
            (
                1010,
                1311,
                1010,
                300,
                Err(CloudConnectionError::AssertionWindowTooLong),
            ),
            (
                1009,
                1109,
                1010,
                300,
                Err(CloudConnectionError::AssertionOutsideValidityWindow),
            ),
            (
                1010,
                1020,
                1020,
                300,
                Err(CloudConnectionError::AssertionOutsideValidityWindow),
            ),
            (1010, 1021, 1020, 300, Ok(())),
            (
                1010,
                1010,
                1010,
                300,
                Err(CloudConnectionError::AssertionOutsideValidityWindow),
            ),
            (
                1010,
                999,
                1010,
                300,
                Err(CloudConnectionError::AssertionOutsideValidityWindow),
            ),
        ] {
            let mut agg = auth_lost();
            let before = qa_unchanged(&agg);
            let result = agg.reconnect(
                op(92),
                &primary_snapshot(),
                assertion_axes(
                    op(92),
                    owner(),
                    primary(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    2,
                    observed,
                    valid,
                ),
                CloudConnectionPolicy {
                    max_assertion_window_secs: cap,
                },
                at(now),
            );
            match expected {
                Ok(()) => assert!(matches!(result, Ok(CloudConnectionOutcome::Applied { .. }))),
                Err(error) => {
                    assert_eq!(result, Err(error));
                    assert_eq!(qa_unchanged(&agg), before);
                }
            }
        }
        // Grant ngắt: đúng trần nhỏ hơn, trần+1, dưới sàn, now ==
        // valid_until, observed tương lai; cửa sổ 0/âm không mint
        // được grant ở cổng §4.4 thật nên không có grant để trình.
        for (observed, valid, now, cap, expected) in [
            (1010, 1310, 1010, 300, Ok(())),
            (
                1010,
                1111,
                1010,
                100,
                Err(CloudConnectionError::GrantWindowTooLong),
            ),
            (
                1009,
                1109,
                1010,
                300,
                Err(CloudConnectionError::GrantOutsideValidityWindow),
            ),
            (
                1010,
                1020,
                1020,
                300,
                Err(CloudConnectionError::GrantOutsideValidityWindow),
            ),
            (1010, 1021, 1020, 300, Ok(())),
            (
                1100,
                1200,
                1010,
                300,
                Err(CloudConnectionError::GrantOutsideValidityWindow),
            ),
        ] {
            let mut agg = degraded();
            let before = qa_unchanged(&agg);
            let result = agg.disconnect(
                op(93),
                &primary_snapshot(),
                grant_axes(
                    op(93),
                    owner(),
                    primary(),
                    SensitiveAction::DisconnectCloud {
                        connection: cloud(),
                    },
                    ReauthenticationMethod::VaultPassword,
                    observed,
                    valid,
                ),
                presenter_session_binding(),
                CloudConnectionPolicy {
                    max_assertion_window_secs: cap,
                },
                sensitive_policy(),
                at(now),
            );
            match expected {
                Ok(()) => assert!(matches!(result, Ok(CloudConnectionOutcome::Applied { .. }))),
                Err(error) => {
                    assert_eq!(result, Err(error));
                    assert_eq!(qa_unchanged(&agg), before);
                }
            }
        }
        for (observed, valid) in [(1010, 1010), (1010, 1009)] {
            let context = SensitiveActionContext {
                account_id: owner(),
                account_state: AccountState::Active,
                device_id: Some(primary()),
                device_trust: DeviceTrustState::TrustedPrimary,
                session_authentication: SessionAuthentication::TrustedDevice,
                restriction: AccountRestriction::None,
            };
            let evidence = VerifiedReauthentication::from_server_verification_with_binding(
                owner(),
                Some(primary()),
                id(193, SensitiveOperationId::from_uuid),
                SensitiveAction::DisconnectCloud {
                    connection: cloud(),
                },
                ReauthenticationMethod::VaultPassword,
                at(observed),
                at(valid),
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
                    SensitiveAction::DisconnectCloud {
                        connection: cloud(),
                    },
                    Some(evidence),
                    sensitive_policy(),
                    at(observed),
                )
                .is_err()
            );
        }
        // since == created_at == mốc sự kiện cuối cùng một giây cho
        // suy giảm/mất ủy quyền/ngắt; kết nối lại ngay tại since đó.
        let mut agg = created();
        health(&mut agg, 94, BrokerHealthConclusion::RefreshFailing, 1000).unwrap();
        assert_eq!(
            agg.state(),
            CloudConnectionState::Degraded { since: at(1000) }
        );
        assert_eq!(agg.created_at(), at(1000));
        agg.reconnect(
            op(95),
            &primary_snapshot(),
            assertion(op(95), agg.generation(), 1000),
            policy(),
            at(1000),
        )
        .unwrap();
        let mut agg = created();
        agg.disconnect(
            op(94),
            &primary_snapshot(),
            grant(op(94), 1000),
            presenter_session_binding(),
            policy(),
            sensitive_policy(),
            at(1000),
        )
        .unwrap();
        assert_eq!(
            agg.state(),
            CloudConnectionState::DisconnectedByOwner { since: at(1000) }
        );
        // Cực trị thời gian: genesis tại i64::MIN và i64::MAX-1 với
        // cửa sổ 1 giây; tại i64::MAX không cửa sổ nào chứa now được
        // (valid_until > now bất khả thi) nên fail-closed ngoài cửa sổ.
        let cap_one = CloudConnectionPolicy {
            max_assertion_window_secs: 1,
        };
        let mut agg = AccountCloudConnection::create(
            op(96),
            &primary_snapshot(),
            assertion_axes(
                op(96),
                owner(),
                primary(),
                cloud(),
                storage(),
                CloudProvider::GoogleDrive,
                provider_ref(),
                scope(),
                0,
                i64::MIN,
                i64::MIN + 1,
            ),
            cap_one,
            at(i64::MIN),
        )
        .unwrap();
        assert_eq!(
            agg.observe_broker_health(
                op(97),
                &health_snapshot(),
                health_axes(
                    op(97),
                    owner(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    1,
                    BrokerHealthConclusion::RefreshFailing,
                    i64::MIN + 1,
                    i64::MIN + 2,
                ),
                cap_one,
                at(i64::MIN + 1),
            ),
            Ok(CloudConnectionOutcome::Applied {
                effects: degraded_effects(),
            })
        );
        let mut agg = AccountCloudConnection::create(
            op(96),
            &primary_snapshot(),
            assertion_axes(
                op(96),
                owner(),
                primary(),
                cloud(),
                storage(),
                CloudProvider::GoogleDrive,
                provider_ref(),
                scope(),
                0,
                i64::MAX - 1,
                i64::MAX,
            ),
            cap_one,
            at(i64::MAX - 1),
        )
        .unwrap();
        let before = qa_unchanged(&agg);
        assert_eq!(
            agg.observe_broker_health(
                op(97),
                &health_snapshot(),
                health_axes(
                    op(97),
                    owner(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    1,
                    BrokerHealthConclusion::Healthy,
                    i64::MAX,
                    i64::MAX,
                ),
                cap_one,
                at(i64::MAX),
            ),
            Err(CloudConnectionError::EvidenceOutsideValidityWindow)
        );
        assert_eq!(qa_unchanged(&agg), before);
    }

    #[test]
    fn qa_policy_extremes_each_path_and_grant_cap_min_both_directions() {
        // Chính sách không dương (0/-1/i64::MIN) bị từ chối đầu tiên
        // ở mọi đường, thắng rollback/ảnh chụp/thẩm quyền/xung đột/
        // gắn kết/cửa sổ/pha.
        for bad_cap in [0_i64, -1, i64::MIN] {
            let bad = CloudConnectionPolicy {
                max_assertion_window_secs: bad_cap,
            };
            assert_eq!(
                AccountCloudConnection::create(
                    op(100),
                    &snapshot_with(
                        other(),
                        AccountState::Unknown,
                        None,
                        DeviceTrustState::Unknown,
                        AccountRestriction::Unknown,
                    ),
                    assertion(op(101), 999, 0),
                    bad,
                    at(0),
                )
                .err(),
                Some(CloudConnectionError::InvalidPolicy)
            );
            let mut agg = degraded();
            let before = qa_unchanged(&agg);
            assert_eq!(
                agg.observe_broker_health(
                    op(2),
                    &snapshot_with(
                        other(),
                        AccountState::Unknown,
                        None,
                        DeviceTrustState::Unknown,
                        AccountRestriction::Unknown,
                    ),
                    health_evidence(op(102), 999, BrokerHealthConclusion::Unknown, 0),
                    bad,
                    at(0),
                ),
                Err(CloudConnectionError::InvalidPolicy)
            );
            assert_eq!(
                agg.disconnect(
                    op(2),
                    &snapshot_with(
                        other(),
                        AccountState::Unknown,
                        None,
                        DeviceTrustState::Unknown,
                        AccountRestriction::Unknown,
                    ),
                    grant(op(102), 0),
                    presenter_session_binding(),
                    bad,
                    sensitive_policy(),
                    at(0),
                ),
                Err(CloudConnectionError::InvalidPolicy)
            );
            assert_eq!(
                agg.reconnect(
                    op(2),
                    &snapshot_with(
                        other(),
                        AccountState::Unknown,
                        None,
                        DeviceTrustState::Unknown,
                        AccountRestriction::Unknown,
                    ),
                    assertion(op(102), 999, 0),
                    bad,
                    at(0),
                ),
                Err(CloudConnectionError::InvalidPolicy)
            );
            // Trần nhạy cảm không dương cũng InvalidPolicy ở bước
            // chính sách, kể cả khi trần cloud hợp lệ/cực lớn.
            assert_eq!(
                agg.disconnect(
                    op(103),
                    &primary_snapshot(),
                    grant(op(103), 1020),
                    presenter_session_binding(),
                    CloudConnectionPolicy {
                        max_assertion_window_secs: i64::MAX,
                    },
                    SensitiveActionPolicy {
                        max_reauthentication_window_secs: bad_cap,
                    },
                    at(1020),
                ),
                Err(CloudConnectionError::InvalidPolicy)
            );
            assert_eq!(qa_unchanged(&agg), before);
        }
        // Trần grant là trần nhỏ hơn hai phía, đúng trần được, trần+1
        // bị GrantWindowTooLong (kể cả 1 so với trần CTO 300 phía
        // nhạy cảm; trần nhạy cảm vượt CTO bị InvalidPolicy, xem
        // PoC disconnect riêng).
        for (cloud_cap, sensitive_cap, window, ok) in [
            (1_i64, 300, 1_i64, true),
            (1, 300, 2, false),
            (900, 1, 1, true),
            (900, 1, 2, false),
            (50, 300, 50, true),
            (50, 300, 51, false),
            (300, 50, 50, true),
            (300, 50, 51, false),
        ] {
            let mut agg = created();
            let before = qa_unchanged(&agg);
            let result = agg.disconnect(
                op(104),
                &primary_snapshot(),
                grant_axes(
                    op(104),
                    owner(),
                    primary(),
                    SensitiveAction::DisconnectCloud {
                        connection: cloud(),
                    },
                    ReauthenticationMethod::VaultPassword,
                    1010,
                    1010 + window,
                ),
                presenter_session_binding(),
                CloudConnectionPolicy {
                    max_assertion_window_secs: cloud_cap,
                },
                SensitiveActionPolicy {
                    max_reauthentication_window_secs: sensitive_cap,
                },
                at(1010),
            );
            if ok {
                assert!(matches!(result, Ok(CloudConnectionOutcome::Applied { .. })));
            } else {
                assert_eq!(result, Err(CloudConnectionError::GrantWindowTooLong));
                assert_eq!(qa_unchanged(&agg), before);
            }
        }
        // Trần đúng CTO 900: cửa sổ đúng 900 qua được độ dài,
        // nhưng độ dài tràn checked (observed i64::MIN, valid
        // i64::MAX) vẫn fail-closed quá trần ở mọi loại bằng
        // chứng; chính sách i64::MAX bị InvalidPolicy (xem trên).
        let max_policy = CloudConnectionPolicy {
            max_assertion_window_secs: 900,
        };
        let agg = AccountCloudConnection::create(
            op(105),
            &primary_snapshot(),
            assertion_axes(
                op(105),
                owner(),
                primary(),
                cloud(),
                storage(),
                CloudProvider::GoogleDrive,
                provider_ref(),
                scope(),
                0,
                0,
                900,
            ),
            max_policy,
            at(0),
        )
        .unwrap();
        assert_eq!(agg.generation(), 1);
        assert_eq!(
            AccountCloudConnection::create(
                op(105),
                &primary_snapshot(),
                assertion_axes(
                    op(105),
                    owner(),
                    primary(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    0,
                    i64::MIN,
                    i64::MAX,
                ),
                max_policy,
                at(0),
            )
            .err(),
            Some(CloudConnectionError::AssertionWindowTooLong)
        );
        let mut agg = degraded();
        let before = qa_unchanged(&agg);
        assert_eq!(
            agg.observe_broker_health(
                op(106),
                &health_snapshot(),
                health_axes(
                    op(106),
                    owner(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    2,
                    BrokerHealthConclusion::Healthy,
                    i64::MIN,
                    i64::MAX,
                ),
                max_policy,
                at(1020),
            ),
            Err(CloudConnectionError::EvidenceWindowTooLong)
        );
        assert_eq!(
            agg.reconnect(
                op(106),
                &primary_snapshot(),
                assertion_axes(
                    op(106),
                    owner(),
                    primary(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    2,
                    i64::MIN,
                    i64::MAX,
                ),
                max_policy,
                at(1020),
            ),
            Err(CloudConnectionError::AssertionWindowTooLong)
        );
        assert_eq!(qa_unchanged(&agg), before);
        // Grant cửa sổ đúng trần CTO 300 mint thật và trình với trần
        // cloud đúng CTO 900: qua (trần nhỏ hơn 300).
        let context = SensitiveActionContext {
            account_id: owner(),
            account_state: AccountState::Active,
            device_id: Some(primary()),
            device_trust: DeviceTrustState::TrustedPrimary,
            session_authentication: SessionAuthentication::TrustedDevice,
            restriction: AccountRestriction::None,
        };
        let evidence = VerifiedReauthentication::from_server_verification_with_binding_and_session(
            owner(),
            Some(primary()),
            id(204, SensitiveOperationId::from_uuid),
            SensitiveAction::DisconnectCloud {
                connection: cloud(),
            },
            ReauthenticationMethod::VaultPassword,
            at(1010),
            at(1310),
            crate::sensitive_action::SensitiveGrantBinding {
                param_digest: [1; 32],
                fence_digest: [2; 32],
                audience_digest: [3; 32],
                digest_version: 1,
            },
            presenter_session_binding(),
        );
        let big_grant = authorize_sensitive_action(
            context,
            SensitiveAction::DisconnectCloud {
                connection: cloud(),
            },
            Some(evidence),
            SensitiveActionPolicy {
                max_reauthentication_window_secs: 300,
            },
            at(1010),
        )
        .unwrap();
        let mut agg = created();
        assert!(matches!(
            agg.disconnect(
                op(104),
                &primary_snapshot(),
                big_grant,
                presenter_session_binding(),
                max_policy,
                SensitiveActionPolicy {
                    max_reauthentication_window_secs: 300,
                },
                at(1010),
            ),
            Ok(CloudConnectionOutcome::Applied { .. })
        ));
    }

    #[test]
    fn qa_generation_max_minus_one_and_max_each_operation_retry_and_precedence() {
        // generation MAX-1: mỗi loại thao tác mới ghi đúng tới MAX.
        let mut agg = qa_at_generation(degraded(), u64::MAX - 1);
        assert_eq!(
            agg.observe_broker_health(
                op(110),
                &health_snapshot(),
                health_evidence(op(110), u64::MAX - 1, BrokerHealthConclusion::Healthy, 1020,),
                policy(),
                at(1020),
            ),
            Ok(CloudConnectionOutcome::Applied {
                effects: vec![CloudConnectionEffect::Audit(
                    CloudConnectionAuditKind::Recovered,
                )],
            })
        );
        assert_eq!(agg.generation(), u64::MAX);
        let mut agg = qa_at_generation(degraded(), u64::MAX - 1);
        assert_eq!(
            agg.observe_broker_health(
                op(110),
                &health_snapshot(),
                health_evidence(
                    op(110),
                    u64::MAX - 1,
                    BrokerHealthConclusion::RefreshFailing,
                    1020,
                ),
                policy(),
                at(1020),
            ),
            Ok(CloudConnectionOutcome::NoChange)
        );
        assert_eq!(agg.generation(), u64::MAX);
        let mut agg = qa_at_generation(qa_no_change_connected(), u64::MAX - 1);
        assert!(matches!(
            agg.disconnect(
                op(110),
                &primary_snapshot(),
                grant(op(110), 1020),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            ),
            Ok(CloudConnectionOutcome::Applied { .. })
        ));
        assert_eq!(agg.generation(), u64::MAX);
        let mut agg = qa_at_generation(qa_auth_lost_invalid(), u64::MAX - 1);
        assert!(matches!(
            agg.reconnect(
                op(110),
                &primary_snapshot(),
                assertion(op(110), u64::MAX - 1, 1020),
                policy(),
                at(1020),
            ),
            Ok(CloudConnectionOutcome::Applied { .. })
        ));
        assert_eq!(agg.generation(), u64::MAX);
        // generation MAX: thử lại exact từng loại không tràn, không
        // hiệu ứng, không ghi (kể cả ngoại lệ tiêu hao thứ tư ngắt).
        let mut agg = qa_at_generation(degraded(), u64::MAX);
        assert_eq!(
            agg.observe_broker_health(
                op(2),
                &health_snapshot(),
                health_evidence(
                    op(2),
                    u64::MAX,
                    BrokerHealthConclusion::RefreshFailing,
                    1020
                ),
                policy(),
                at(1020),
            ),
            Ok(CloudConnectionOutcome::AlreadyApplied)
        );
        let mut agg = qa_at_generation(qa_no_change_connected(), u64::MAX);
        assert_eq!(
            agg.observe_broker_health(
                op(2),
                &health_snapshot(),
                health_evidence(op(2), u64::MAX, BrokerHealthConclusion::Healthy, 1020),
                policy(),
                at(1020),
            ),
            Ok(CloudConnectionOutcome::NoChange)
        );
        assert_eq!(agg.generation(), u64::MAX);
        assert_eq!(agg.last_event_at(), at(1010));
        let mut agg = qa_at_generation(disconnected(), u64::MAX);
        assert_eq!(
            agg.disconnect(
                op(2),
                &primary_snapshot(),
                grant(op(2), 1020),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            ),
            Ok(CloudConnectionOutcome::AlreadyApplied)
        );
        let mut agg = qa_at_generation(qa_reconnected(), u64::MAX);
        assert_eq!(
            agg.reconnect(
                op(3),
                &primary_snapshot(),
                assertion(op(3), u64::MAX, 1030),
                policy(),
                at(1030),
            ),
            Ok(CloudConnectionOutcome::AlreadyApplied)
        );
        // generation MAX: thao tác mới từng loại tràn fail-closed,
        // trạng thái/generation/mốc/thao tác cuối giữ nguyên.
        let mut agg = qa_at_generation(degraded(), u64::MAX);
        let before = qa_unchanged(&agg);
        for conclusion in [
            BrokerHealthConclusion::Healthy,
            BrokerHealthConclusion::RefreshFailing,
            BrokerHealthConclusion::AuthorizationRevoked,
        ] {
            assert_eq!(
                agg.observe_broker_health(
                    op(111),
                    &health_snapshot(),
                    health_evidence(op(111), u64::MAX, conclusion, 1020),
                    policy(),
                    at(1020),
                ),
                Err(CloudConnectionError::Overflow)
            );
        }
        assert_eq!(
            agg.disconnect(
                op(111),
                &primary_snapshot(),
                grant(op(111), 1020),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            ),
            Err(CloudConnectionError::Overflow)
        );
        assert_eq!(
            agg.reconnect(
                op(111),
                &primary_snapshot(),
                assertion(op(111), u64::MAX, 1020),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::Overflow)
        );
        assert_eq!(qa_unchanged(&agg), before);
        // Thứ tự trước tràn: Unknown/sai pha/xung đột/gắn kết/cửa sổ
        // đều thắng Overflow ở generation MAX.
        assert_eq!(
            agg.observe_broker_health(
                op(111),
                &health_snapshot(),
                health_evidence(op(111), u64::MAX, BrokerHealthConclusion::Unknown, 1020),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::UnknownHealthConclusion)
        );
        assert_eq!(
            agg.observe_broker_health(
                op(2),
                &health_snapshot(),
                health_evidence(op(2), u64::MAX, BrokerHealthConclusion::Healthy, 1020),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::OperationConflict)
        );
        assert_eq!(
            agg.observe_broker_health(
                op(111),
                &health_snapshot(),
                health_axes(
                    op(111),
                    owner(),
                    id(15, CloudConnectionId::from_uuid),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    u64::MAX,
                    BrokerHealthConclusion::Healthy,
                    1020,
                    1120,
                ),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::EvidenceMismatch)
        );
        assert_eq!(
            agg.observe_broker_health(
                op(111),
                &health_snapshot(),
                health_axes(
                    op(111),
                    owner(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    u64::MAX,
                    BrokerHealthConclusion::Healthy,
                    900,
                    1000,
                ),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::EvidenceOutsideValidityWindow)
        );
        assert_eq!(qa_unchanged(&agg), before);
        let mut agg = qa_at_generation(auth_lost(), u64::MAX);
        assert_eq!(
            agg.observe_broker_health(
                op(111),
                &health_snapshot(),
                health_evidence(op(111), u64::MAX, BrokerHealthConclusion::Healthy, 1020),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::InvalidPhase)
        );
        let mut agg = qa_at_generation(qa_no_change_connected(), u64::MAX);
        assert_eq!(
            agg.reconnect(
                op(111),
                &primary_snapshot(),
                assertion(op(111), u64::MAX, 1020),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::InvalidPhase)
        );
        let mut agg = qa_at_generation(disconnected(), u64::MAX);
        assert_eq!(
            agg.disconnect(
                op(111),
                &primary_snapshot(),
                grant(op(111), 1020),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            ),
            Err(CloudConnectionError::InvalidPhase)
        );
    }

    #[test]
    fn qa_idempotency_retry_conflict_cross_kind_aba_and_rejected_not_consumed() {
        // Thử lại exact hai lần liên tiếp từng loại: kết cục đã ghi,
        // không hiệu ứng/generation/mốc tiến.
        let mut agg = degraded();
        for _ in 0..2 {
            assert_eq!(
                agg.observe_broker_health(
                    op(2),
                    &health_snapshot(),
                    health_evidence(op(2), 2, BrokerHealthConclusion::RefreshFailing, 1020),
                    policy(),
                    at(1020),
                ),
                Ok(CloudConnectionOutcome::AlreadyApplied)
            );
        }
        assert_eq!(agg.generation(), 2);
        assert_eq!(agg.last_event_at(), at(1010));
        let mut agg = disconnected();
        for _ in 0..2 {
            assert_eq!(
                agg.disconnect(
                    op(2),
                    &primary_snapshot(),
                    grant(op(2), 1020),
                    presenter_session_binding(),
                    policy(),
                    sensitive_policy(),
                    at(1020),
                ),
                Ok(CloudConnectionOutcome::AlreadyApplied)
            );
        }
        let mut agg = qa_reconnected();
        for _ in 0..2 {
            assert_eq!(
                agg.reconnect(
                    op(3),
                    &primary_snapshot(),
                    assertion(op(3), 3, 1030),
                    policy(),
                    at(1030),
                ),
                Ok(CloudConnectionOutcome::AlreadyApplied)
            );
        }
        assert_eq!(agg.generation(), 3);
        // Thử lại sau rehydrate vẫn nhận kết cục đã ghi.
        let expected = binding(&agg);
        let mut agg = AccountCloudConnection::rehydrate(agg.to_record(), &expected).unwrap();
        assert_eq!(
            agg.reconnect(
                op(3),
                &primary_snapshot(),
                assertion(op(3), 3, 1040),
                policy(),
                at(1040),
            ),
            Ok(CloudConnectionOutcome::AlreadyApplied)
        );
        // Xung đột cùng định danh khác trục từng loại + xuyên loại:
        // định danh thao tác cuối không mượn được kết cục loại khác,
        // kể cả định danh genesis.
        let mut agg = degraded();
        let before = qa_unchanged(&agg);
        assert_eq!(
            agg.observe_broker_health(
                op(2),
                &health_snapshot(),
                health_evidence(op(2), 2, BrokerHealthConclusion::Healthy, 1020),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::OperationConflict)
        );
        assert_eq!(
            agg.disconnect(
                op(2),
                &primary_snapshot(),
                grant(op(2), 1020),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            ),
            Err(CloudConnectionError::OperationConflict)
        );
        assert_eq!(
            agg.reconnect(
                op(2),
                &primary_snapshot(),
                assertion(op(2), 2, 1020),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::OperationConflict)
        );
        assert_eq!(qa_unchanged(&agg), before);
        let mut agg = disconnected();
        assert_eq!(
            agg.observe_broker_health(
                op(2),
                &health_snapshot(),
                health_evidence(op(2), 2, BrokerHealthConclusion::Healthy, 1020),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::OperationConflict)
        );
        assert_eq!(
            agg.reconnect(
                op(2),
                &primary_snapshot(),
                assertion(op(2), 2, 1020),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::OperationConflict)
        );
        // Cùng UUID ngắt nhưng khác phương thức/đích/thiết bị: xung đột.
        assert_eq!(
            agg.disconnect(
                op(2),
                &primary_snapshot(),
                grant_axes(
                    op(2),
                    owner(),
                    primary(),
                    SensitiveAction::DisconnectCloud {
                        connection: cloud(),
                    },
                    ReauthenticationMethod::BiometricCurrentSet,
                    1020,
                    1120,
                ),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            ),
            Err(CloudConnectionError::OperationConflict)
        );
        assert_eq!(
            agg.disconnect(
                op(2),
                &primary_snapshot(),
                grant_axes(
                    op(2),
                    owner(),
                    primary(),
                    SensitiveAction::DisconnectCloud {
                        connection: id(15, CloudConnectionId::from_uuid),
                    },
                    ReauthenticationMethod::VaultPassword,
                    1020,
                    1120,
                ),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            ),
            Err(CloudConnectionError::OperationConflict)
        );
        let mut agg = qa_reconnected();
        assert_eq!(
            agg.observe_broker_health(
                op(3),
                &health_snapshot(),
                health_evidence(op(3), 3, BrokerHealthConclusion::Healthy, 1030),
                policy(),
                at(1030),
            ),
            Err(CloudConnectionError::OperationConflict)
        );
        assert_eq!(
            agg.disconnect(
                op(3),
                &primary_snapshot(),
                grant(op(3), 1030),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1030),
            ),
            Err(CloudConnectionError::OperationConflict)
        );
        // Cùng UUID kết nối lại nhưng khác thiết bị/tham chiếu: xung đột.
        assert_eq!(
            agg.reconnect(
                op(3),
                &primary_snapshot(),
                assertion_axes(
                    op(3),
                    owner(),
                    secondary(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    3,
                    1030,
                    1130,
                ),
                policy(),
                at(1030),
            ),
            Err(CloudConnectionError::OperationConflict)
        );
        let mut agg = created();
        assert_eq!(
            agg.observe_broker_health(
                op(1),
                &health_snapshot(),
                health_evidence(op(1), 1, BrokerHealthConclusion::Healthy, 1010),
                policy(),
                at(1010),
            ),
            Err(CloudConnectionError::OperationConflict)
        );
        assert_eq!(
            agg.disconnect(
                op(1),
                &primary_snapshot(),
                grant(op(1), 1010),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1010),
            ),
            Err(CloudConnectionError::OperationConflict)
        );
        assert_eq!(
            agg.reconnect(
                op(1),
                &primary_snapshot(),
                assertion(op(1), 1, 1010),
                policy(),
                at(1010),
            ),
            Err(CloudConnectionError::OperationConflict)
        );
        // Thử lại không phải đường tắt qua thẩm quyền/cửa sổ/generation:
        // bằng chứng cũ (expected_generation nền) hoặc hết hạn bị từ
        // chối; mất thẩm quyền bị từ chối; nhưng đường được phép
        // (sức khỏe Inactive/chờ đổi email, ngắt chờ đổi email) vẫn
        // nhận kết cục đã ghi.
        let mut agg = degraded();
        assert_eq!(
            agg.observe_broker_health(
                op(2),
                &health_snapshot(),
                health_evidence(op(2), 1, BrokerHealthConclusion::RefreshFailing, 1020),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::SnapshotMismatch)
        );
        assert_eq!(
            agg.observe_broker_health(
                op(2),
                &snapshot_with(
                    owner(),
                    AccountState::Inactive,
                    None,
                    DeviceTrustState::Untrusted,
                    AccountRestriction::PendingEmailChangeWithoutOldEmail {
                        initiator: RestrictionInitiator::Unknown,
                    },
                ),
                health_evidence(op(2), 2, BrokerHealthConclusion::RefreshFailing, 1020),
                policy(),
                at(1020),
            ),
            Ok(CloudConnectionOutcome::AlreadyApplied)
        );
        let mut agg = disconnected();
        assert_eq!(
            agg.disconnect(
                op(2),
                &primary_snapshot(),
                grant_axes(
                    op(2),
                    owner(),
                    primary(),
                    SensitiveAction::DisconnectCloud {
                        connection: cloud(),
                    },
                    ReauthenticationMethod::VaultPassword,
                    1010,
                    1020,
                ),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            ),
            Err(CloudConnectionError::GrantOutsideValidityWindow)
        );
        assert_eq!(
            agg.disconnect(
                op(2),
                &snapshot_with(
                    owner(),
                    AccountState::Active,
                    Some(primary()),
                    DeviceTrustState::TrustedPrimary,
                    AccountRestriction::PendingEmailChangeWithoutOldEmail {
                        initiator: RestrictionInitiator::Known(Some(secondary())),
                    },
                ),
                grant(op(2), 1020),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            ),
            Ok(CloudConnectionOutcome::AlreadyApplied)
        );
        let mut agg = qa_reconnected();
        assert_eq!(
            agg.reconnect(
                op(3),
                &snapshot_with(
                    owner(),
                    AccountState::Active,
                    Some(primary()),
                    DeviceTrustState::TrustedPrimary,
                    AccountRestriction::PendingEmailChangeWithoutOldEmail {
                        initiator: RestrictionInitiator::Unknown,
                    },
                ),
                assertion(op(3), 3, 1030),
                policy(),
                at(1030),
            ),
            Err(CloudConnectionError::AccountRestricted)
        );
        // A-B-A ở domain thuần áp dụng lại bằng bằng chứng tươi đúng
        // mọi trục: hàng rào chịu lực là sổ khử trùng lặp vĩnh viễn
        // (account_id, UUID) của tầng gọi trước khi mint, như doc
        // module đã khóa — khóa hành vi này để không ai tưởng domain
        // tự chặn A-B-A.
        let mut agg = created();
        health(&mut agg, 120, BrokerHealthConclusion::RefreshFailing, 1010).unwrap();
        health(&mut agg, 121, BrokerHealthConclusion::Healthy, 1020).unwrap();
        assert!(matches!(
            health(&mut agg, 120, BrokerHealthConclusion::RefreshFailing, 1030),
            Ok(CloudConnectionOutcome::Applied { .. })
        ));
        let mut agg = created();
        agg.disconnect(
            op(120),
            &primary_snapshot(),
            grant(op(120), 1010),
            presenter_session_binding(),
            policy(),
            sensitive_policy(),
            at(1010),
        )
        .unwrap();
        agg.reconnect(
            op(121),
            &primary_snapshot(),
            assertion(op(121), agg.generation(), 1020),
            policy(),
            at(1020),
        )
        .unwrap();
        assert!(matches!(
            agg.disconnect(
                op(120),
                &primary_snapshot(),
                grant(op(120), 1030),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1030),
            ),
            Ok(CloudConnectionOutcome::Applied { .. })
        ));
        // Bị từ chối không tiêu hao định danh thao tác ở mọi đường:
        // cùng UUID + bằng chứng tươi đúng trục sau đó thành công.
        let mut agg = created();
        assert_eq!(
            agg.observe_broker_health(
                op(122),
                &health_snapshot(),
                health_axes(
                    op(122),
                    owner(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    id(17, ProviderAccountRefId::from_uuid),
                    scope(),
                    1,
                    BrokerHealthConclusion::RefreshFailing,
                    1010,
                    1110,
                ),
                policy(),
                at(1010),
            ),
            Err(CloudConnectionError::EvidenceMismatch)
        );
        assert!(matches!(
            health(&mut agg, 122, BrokerHealthConclusion::RefreshFailing, 1010),
            Ok(CloudConnectionOutcome::Applied { .. })
        ));
        let mut agg = created();
        assert_eq!(
            agg.disconnect(
                op(122),
                &primary_snapshot(),
                grant_axes(
                    op(122),
                    owner(),
                    primary(),
                    SensitiveAction::DisconnectCloud {
                        connection: id(15, CloudConnectionId::from_uuid),
                    },
                    ReauthenticationMethod::VaultPassword,
                    1010,
                    1110,
                ),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1010),
            ),
            Err(CloudConnectionError::GrantMismatch)
        );
        assert!(matches!(
            agg.disconnect(
                op(122),
                &primary_snapshot(),
                grant(op(122), 1010),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1010),
            ),
            Ok(CloudConnectionOutcome::Applied { .. })
        ));
        let mut agg = auth_lost();
        assert_eq!(
            agg.reconnect(
                op(122),
                &primary_snapshot(),
                assertion_axes(
                    op(122),
                    owner(),
                    primary(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    id(18, OAuthScopeBindingId::from_uuid),
                    2,
                    1020,
                    1120,
                ),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::AssertionMismatch)
        );
        assert!(matches!(
            agg.reconnect(
                op(122),
                &primary_snapshot(),
                assertion(op(122), 2, 1020),
                policy(),
                at(1020),
            ),
            Ok(CloudConnectionOutcome::Applied { .. })
        ));
    }

    #[test]
    fn qa_authority_matrix_account_restriction_device_each_path() {
        // Ma trận thẩm quyền độc lập: trạng thái tài khoản × hạn chế
        // × (độ tin cậy, device_id) cho cả bốn đường. Thứ tự con:
        // tài khoản -> hạn chế -> thiết bị; sức khỏe là đường hệ
        // thống (Inactive + chờ đổi email được, thiết bị bị bỏ qua,
        // Unknown vẫn fail-closed); tạo/kết nối lại chặn chờ đổi
        // email thô, ngắt kiểm trục khởi tạo lúc tiêu thụ (initiator
        // Unknown trong ma trận này chặn sau cổng thiết bị chính).
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Path {
            Create,
            Health,
            Disconnect,
            Reconnect,
        }
        let account_states = [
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
        let devices: [(DeviceTrustState, Option<DeviceId>); 9] = [
            (DeviceTrustState::TrustedPrimary, Some(primary())),
            (DeviceTrustState::TrustedPrimary, Some(secondary())),
            (DeviceTrustState::TrustedPrimary, None),
            (DeviceTrustState::TrustedSecondary, Some(secondary())),
            (DeviceTrustState::TrustedSecondary, Some(primary())),
            (DeviceTrustState::Untrusted, None),
            (DeviceTrustState::Untrusted, Some(secondary())),
            (DeviceTrustState::Revoked, Some(primary())),
            (DeviceTrustState::Unknown, Some(primary())),
        ];
        for path in [
            Path::Create,
            Path::Health,
            Path::Disconnect,
            Path::Reconnect,
        ] {
            for account_state in account_states {
                for restriction in restrictions {
                    for (trust, device_id) in devices {
                        let snapshot =
                            snapshot_with(owner(), account_state, device_id, trust, restriction);
                        let expected: Result<(), CloudConnectionError> = if account_state
                            == AccountState::Unknown
                        {
                            Err(CloudConnectionError::AccountStateUnknown)
                        } else if path != Path::Health && account_state == AccountState::Inactive {
                            Err(CloudConnectionError::AccountNotActive)
                        } else if restriction == AccountRestriction::Unknown {
                            Err(CloudConnectionError::RestrictionUnknown)
                        } else if matches!(path, Path::Create | Path::Reconnect)
                            && matches!(
                                restriction,
                                AccountRestriction::PendingEmailChangeWithoutOldEmail { .. }
                            )
                        {
                            Err(CloudConnectionError::AccountRestricted)
                        } else if path == Path::Health {
                            Ok(())
                        } else {
                            match (trust, device_id) {
                                (DeviceTrustState::TrustedPrimary, Some(device))
                                    if device == primary() =>
                                {
                                    // Ngắt dưới chờ initiator Unknown:
                                    // trục khởi tạo lúc tiêu thụ chặn.
                                    if path == Path::Disconnect
                                        && matches!(
                                            restriction,
                                            AccountRestriction::PendingEmailChangeWithoutOldEmail { .. }
                                        )
                                    {
                                        Err(CloudConnectionError::AccountRestricted)
                                    } else {
                                        Ok(())
                                    }
                                }
                                (DeviceTrustState::TrustedPrimary, Some(_)) => Err(match path {
                                    Path::Disconnect
                                        if matches!(
                                            restriction,
                                            AccountRestriction::PendingEmailChangeWithoutOldEmail { .. }
                                        ) =>
                                    {
                                        CloudConnectionError::AccountRestricted
                                    }
                                    Path::Disconnect => CloudConnectionError::GrantMismatch,
                                    _ => CloudConnectionError::AssertionMismatch,
                                }),
                                (DeviceTrustState::TrustedPrimary, None) => {
                                    Err(CloudConnectionError::SnapshotMismatch)
                                }
                                (DeviceTrustState::TrustedSecondary, _) => {
                                    Err(CloudConnectionError::DeviceNotPrimary)
                                }
                                (DeviceTrustState::Untrusted, _) => {
                                    Err(CloudConnectionError::DeviceNotTrusted)
                                }
                                (DeviceTrustState::Revoked, _) => {
                                    Err(CloudConnectionError::DeviceUnavailable)
                                }
                                (DeviceTrustState::Unknown, _) => {
                                    Err(CloudConnectionError::DeviceUnknown)
                                }
                            }
                        };
                        let result: Result<(), CloudConnectionError> = match path {
                            Path::Create => AccountCloudConnection::create(
                                op(130),
                                &snapshot,
                                assertion(op(130), 0, 1000),
                                policy(),
                                at(1000),
                            )
                            .map(|_| ()),
                            Path::Health => {
                                let mut agg = degraded();
                                agg.observe_broker_health(
                                    op(130),
                                    &snapshot,
                                    health_evidence(
                                        op(130),
                                        2,
                                        BrokerHealthConclusion::RefreshFailing,
                                        1020,
                                    ),
                                    policy(),
                                    at(1020),
                                )
                                .map(|_| ())
                            }
                            Path::Disconnect => {
                                let mut agg = degraded();
                                agg.disconnect(
                                    op(130),
                                    &snapshot,
                                    grant(op(130), 1020),
                                    presenter_session_binding(),
                                    policy(),
                                    sensitive_policy(),
                                    at(1020),
                                )
                                .map(|_| ())
                            }
                            Path::Reconnect => {
                                let mut agg = degraded();
                                agg.reconnect(
                                    op(130),
                                    &snapshot,
                                    assertion(op(130), 2, 1020),
                                    policy(),
                                    at(1020),
                                )
                                .map(|_| ())
                            }
                        };
                        assert_eq!(
                            result,
                            expected,
                            "path {} account {account_state:?} restriction {restriction:?} trust {trust:?} device {device_id:?}",
                            match path {
                                Path::Create => "create",
                                Path::Health => "health",
                                Path::Disconnect => "disconnect",
                                Path::Reconnect => "reconnect",
                            }
                        );
                    }
                }
            }
        }
        // Ảnh chụp khác chủ thắng thẩm quyền ở aggregate có sẵn; ở
        // genesis, ảnh chụp + khẳng định cùng một chủ khác là genesis
        // hợp lệ của chủ đó (tầng gọi chịu trách nhiệm duy nhất cặp).
        let mut agg = degraded();
        let other_snapshot = snapshot_with(
            other(),
            AccountState::Unknown,
            None,
            DeviceTrustState::Unknown,
            AccountRestriction::Unknown,
        );
        assert_eq!(
            agg.observe_broker_health(
                op(131),
                &other_snapshot,
                health_evidence(op(131), 2, BrokerHealthConclusion::Healthy, 1020),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::SnapshotMismatch)
        );
        let genesis_other = AccountCloudConnection::create(
            op(131),
            &snapshot_with(
                other(),
                AccountState::Active,
                Some(primary()),
                DeviceTrustState::TrustedPrimary,
                AccountRestriction::None,
            ),
            assertion_axes(
                op(131),
                other(),
                primary(),
                cloud(),
                storage(),
                CloudProvider::OneDrive,
                provider_ref(),
                scope(),
                0,
                1000,
                1100,
            ),
            policy(),
            at(1000),
        )
        .unwrap();
        assert_eq!(genesis_other.owner(), other());
        assert_eq!(genesis_other.provider(), CloudProvider::OneDrive);
    }

    #[test]
    fn qa_grant_assertion_evidence_each_axis_mismatch_wholly_rejected() {
        use crate::ids::EmailIdentityId;
        use crate::sensitive_action::EmailChangeVariant;
        // Khẳng định kết nối lại lệch từng trục: từ chối toàn bộ,
        // trạng thái khóa giữ nguyên, không mở khóa một phần.
        let bad_assertions: Vec<(VerifiedCloudConnectAssertion, CloudConnectionError)> = vec![
            (
                assertion_axes(
                    op(141),
                    owner(),
                    primary(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    2,
                    1020,
                    1120,
                ),
                CloudConnectionError::AssertionMismatch,
            ),
            (
                assertion_axes(
                    op(140),
                    other(),
                    primary(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    2,
                    1020,
                    1120,
                ),
                CloudConnectionError::AssertionMismatch,
            ),
            (
                assertion_axes(
                    op(140),
                    owner(),
                    secondary(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    2,
                    1020,
                    1120,
                ),
                CloudConnectionError::AssertionMismatch,
            ),
            (
                assertion_axes(
                    op(140),
                    owner(),
                    primary(),
                    id(15, CloudConnectionId::from_uuid),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    2,
                    1020,
                    1120,
                ),
                CloudConnectionError::AssertionMismatch,
            ),
            (
                assertion_axes(
                    op(140),
                    owner(),
                    primary(),
                    cloud(),
                    id(16, StorageConnectionId::from_uuid),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    2,
                    1020,
                    1120,
                ),
                CloudConnectionError::AssertionMismatch,
            ),
            (
                assertion_axes(
                    op(140),
                    owner(),
                    primary(),
                    cloud(),
                    storage(),
                    CloudProvider::OneDrive,
                    provider_ref(),
                    scope(),
                    2,
                    1020,
                    1120,
                ),
                CloudConnectionError::AssertionMismatch,
            ),
            (
                assertion_axes(
                    op(140),
                    owner(),
                    primary(),
                    cloud(),
                    storage(),
                    CloudProvider::Unknown,
                    provider_ref(),
                    scope(),
                    2,
                    1020,
                    1120,
                ),
                CloudConnectionError::AssertionMismatch,
            ),
            (
                assertion_axes(
                    op(140),
                    owner(),
                    primary(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    id(17, ProviderAccountRefId::from_uuid),
                    scope(),
                    2,
                    1020,
                    1120,
                ),
                CloudConnectionError::AssertionMismatch,
            ),
            (
                assertion_axes(
                    op(140),
                    owner(),
                    primary(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    id(18, OAuthScopeBindingId::from_uuid),
                    2,
                    1020,
                    1120,
                ),
                CloudConnectionError::AssertionMismatch,
            ),
            (
                assertion(op(140), 0, 1020),
                CloudConnectionError::SnapshotMismatch,
            ),
            (
                assertion(op(140), 1, 1020),
                CloudConnectionError::SnapshotMismatch,
            ),
            (
                assertion(op(140), 3, 1020),
                CloudConnectionError::SnapshotMismatch,
            ),
            (
                assertion(op(140), u64::MAX, 1020),
                CloudConnectionError::SnapshotMismatch,
            ),
        ];
        for (bad, expected) in bad_assertions {
            let mut agg = auth_lost();
            let before = qa_unchanged(&agg);
            assert_eq!(
                agg.reconnect(op(140), &primary_snapshot(), bad, policy(), at(1020)),
                Err(expected)
            );
            assert_eq!(qa_unchanged(&agg), before);
            assert_eq!(agg.serving_state(), CloudServingState::LockedCloud);
        }
        // Genesis: trục định danh cặp/tham chiếu/phạm vi/provider đóng
        // là trục định nghĩa aggregate và được lưu exact; lệch thao
        // tác/thiết bị/provider Unknown/expected_generation bị từ chối.
        let genesis = AccountCloudConnection::create(
            op(142),
            &snapshot_with(
                owner(),
                AccountState::Active,
                Some(secondary()),
                DeviceTrustState::TrustedPrimary,
                AccountRestriction::None,
            ),
            assertion_axes(
                op(142),
                owner(),
                secondary(),
                id(15, CloudConnectionId::from_uuid),
                id(16, StorageConnectionId::from_uuid),
                CloudProvider::OneDrive,
                id(17, ProviderAccountRefId::from_uuid),
                id(18, OAuthScopeBindingId::from_uuid),
                0,
                1000,
                1100,
            ),
            policy(),
            at(1000),
        )
        .unwrap();
        assert_eq!(
            genesis.cloud_connection_id(),
            id(15, CloudConnectionId::from_uuid)
        );
        assert_eq!(
            genesis.storage_connection_id(),
            id(16, StorageConnectionId::from_uuid)
        );
        assert_eq!(genesis.provider(), CloudProvider::OneDrive);
        assert_eq!(
            genesis.provider_account_ref(),
            id(17, ProviderAccountRefId::from_uuid)
        );
        assert_eq!(
            genesis.oauth_scope_binding(),
            id(18, OAuthScopeBindingId::from_uuid)
        );
        for (bad, expected) in [
            (
                assertion_axes(
                    op(143),
                    owner(),
                    primary(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    0,
                    1000,
                    1100,
                ),
                CloudConnectionError::AssertionMismatch,
            ),
            (
                assertion_axes(
                    op(142),
                    owner(),
                    secondary(),
                    cloud(),
                    storage(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    0,
                    1000,
                    1100,
                ),
                CloudConnectionError::AssertionMismatch,
            ),
            (
                assertion_axes(
                    op(142),
                    owner(),
                    primary(),
                    cloud(),
                    storage(),
                    CloudProvider::Unknown,
                    provider_ref(),
                    scope(),
                    0,
                    1000,
                    1100,
                ),
                CloudConnectionError::UnsupportedProvider,
            ),
            (
                assertion(op(142), 1, 1000),
                CloudConnectionError::SnapshotMismatch,
            ),
            (
                assertion(op(142), u64::MAX, 1000),
                CloudConnectionError::SnapshotMismatch,
            ),
        ] {
            assert_eq!(
                AccountCloudConnection::create(
                    op(142),
                    &primary_snapshot(),
                    bad,
                    policy(),
                    at(1000),
                )
                .err(),
                Some(expected)
            );
        }
        // Bằng chứng sức khỏe kết luận sạch nhưng lệch từng trục:
        // EvidenceMismatch, không đổi trạng thái.
        for evidence in [
            health_axes(
                op(145),
                owner(),
                cloud(),
                storage(),
                CloudProvider::GoogleDrive,
                provider_ref(),
                scope(),
                2,
                BrokerHealthConclusion::Healthy,
                1020,
                1120,
            ),
            health_axes(
                op(144),
                other(),
                cloud(),
                storage(),
                CloudProvider::GoogleDrive,
                provider_ref(),
                scope(),
                2,
                BrokerHealthConclusion::Healthy,
                1020,
                1120,
            ),
            health_axes(
                op(144),
                owner(),
                cloud(),
                storage(),
                CloudProvider::Unknown,
                provider_ref(),
                scope(),
                2,
                BrokerHealthConclusion::Healthy,
                1020,
                1120,
            ),
            health_axes(
                op(144),
                owner(),
                cloud(),
                storage(),
                CloudProvider::GoogleDrive,
                provider_ref(),
                id(18, OAuthScopeBindingId::from_uuid),
                2,
                BrokerHealthConclusion::Healthy,
                1020,
                1120,
            ),
        ] {
            let mut agg = degraded();
            let before = qa_unchanged(&agg);
            assert_eq!(
                agg.observe_broker_health(
                    op(144),
                    &health_snapshot(),
                    evidence,
                    policy(),
                    at(1020)
                ),
                Err(CloudConnectionError::EvidenceMismatch)
            );
            assert_eq!(qa_unchanged(&agg), before);
        }
        // Grant ngắt lệch từng trục mint được ở cổng §4.4 thật: đích
        // khác, action khác (kể cả ChangeEmail mang nghĩa vụ), tài
        // khoản khác, thiết bị khác, UUID thao tác khác đều
        // GrantMismatch ở aggregate (gắn kết đích xét trước nghĩa vụ).
        let space_id = id(19, SpaceId::from_uuid);
        let bad_grants = vec![
            grant_axes(
                op(150),
                owner(),
                primary(),
                SensitiveAction::DisconnectCloud {
                    connection: id(15, CloudConnectionId::from_uuid),
                },
                ReauthenticationMethod::VaultPassword,
                1020,
                1120,
            ),
            grant_axes(
                op(150),
                owner(),
                primary(),
                SensitiveAction::DeleteAccount,
                ReauthenticationMethod::VaultPassword,
                1020,
                1120,
            ),
            grant_axes(
                op(150),
                owner(),
                primary(),
                SensitiveAction::DeleteSpace { space: space_id },
                ReauthenticationMethod::VaultPassword,
                1020,
                1120,
            ),
            grant_axes(
                op(150),
                owner(),
                primary(),
                SensitiveAction::DisableBackup,
                ReauthenticationMethod::BiometricCurrentSet,
                1020,
                1120,
            ),
            grant_axes(
                op(150),
                owner(),
                primary(),
                SensitiveAction::ChangeEmail {
                    variant: EmailChangeVariant::WithOldEmailAccess,
                    current_email: id(21, EmailIdentityId::from_uuid),
                    new_email: id(22, EmailIdentityId::from_uuid),
                },
                ReauthenticationMethod::VaultPassword,
                1020,
                1120,
            ),
            grant_axes(
                op(150),
                other(),
                primary(),
                SensitiveAction::DisconnectCloud {
                    connection: cloud(),
                },
                ReauthenticationMethod::VaultPassword,
                1020,
                1120,
            ),
            grant_axes(
                op(150),
                owner(),
                secondary(),
                SensitiveAction::DisconnectCloud {
                    connection: cloud(),
                },
                ReauthenticationMethod::VaultPassword,
                1020,
                1120,
            ),
            grant(op(151), 1020),
        ];
        for bad in bad_grants {
            // Grant thường: cờ thử lại đổi email false; nghĩa vụ chỉ
            // có ở ChangeEmail và vẫn bị GrantMismatch ở đích trước.
            assert!(!bad.is_pending_email_change_retry());
            let mut agg = degraded();
            let before = qa_unchanged(&agg);
            assert_eq!(
                agg.disconnect(
                    op(150),
                    &primary_snapshot(),
                    bad,
                    presenter_session_binding(),
                    policy(),
                    sensitive_policy(),
                    at(1020),
                ),
                Err(CloudConnectionError::GrantMismatch)
            );
            assert_eq!(qa_unchanged(&agg), before);
        }
        // Phương thức khóa khôi phục/không rõ không mint được grant
        // DisconnectCloud ở cổng thật, nên GrantMethodNotAllowed/
        // ObligationsMismatch ở aggregate là phòng thủ sâu không tới
        // được qua đường mint hợp lệ — khóa ở cổng mint.
        for method in [
            ReauthenticationMethod::RecoveryKey,
            ReauthenticationMethod::Unknown,
        ] {
            let context = SensitiveActionContext {
                account_id: owner(),
                account_state: AccountState::Active,
                device_id: Some(primary()),
                device_trust: DeviceTrustState::TrustedPrimary,
                session_authentication: SessionAuthentication::TrustedDevice,
                restriction: AccountRestriction::None,
            };
            let evidence = VerifiedReauthentication::from_server_verification_with_binding(
                owner(),
                Some(primary()),
                id(350, SensitiveOperationId::from_uuid),
                SensitiveAction::DisconnectCloud {
                    connection: cloud(),
                },
                method,
                at(1020),
                at(1120),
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
                    SensitiveAction::DisconnectCloud {
                        connection: cloud(),
                    },
                    Some(evidence),
                    sensitive_policy(),
                    at(1020),
                )
                .is_err()
            );
        }
        // Grant đúng mọi trục: nghĩa vụ rỗng, cờ false, ngắt được.
        let good = grant(op(152), 1020);
        assert!(good.obligations().is_empty());
        assert!(!good.is_pending_email_change_retry());
        assert_eq!(good.account_id(), owner());
        assert_eq!(good.device_id(), Some(primary()));
        assert_eq!(
            good.action(),
            SensitiveAction::DisconnectCloud {
                connection: cloud(),
            }
        );
        assert_eq!(good.method(), ReauthenticationMethod::VaultPassword);
        assert_eq!(good.observed_at(), at(1020));
        assert_eq!(good.valid_until(), at(1120));
    }

    #[test]
    fn qa_effects_exact_order_every_applied_transition_and_none_otherwise() {
        // Mọi chuyển Applied: vec hiệu ứng exact thứ tự và độ dài,
        // audit luôn đầu, thông báo luôn cuối, Lock trước Destroy.
        let mut transitions: Vec<CloudConnectionOutcome> = Vec::new();
        let mut agg = created();
        transitions
            .push(health(&mut agg, 160, BrokerHealthConclusion::RefreshFailing, 1010).unwrap());
        transitions.push(health(&mut agg, 161, BrokerHealthConclusion::Healthy, 1020).unwrap());
        transitions.push(
            health(
                &mut agg,
                162,
                BrokerHealthConclusion::AuthorizationRevoked,
                1030,
            )
            .unwrap(),
        );
        transitions.push(
            agg.reconnect(
                op(163),
                &primary_snapshot(),
                assertion(op(163), agg.generation(), 1040),
                policy(),
                at(1040),
            )
            .unwrap(),
        );
        transitions.push(
            health(
                &mut agg,
                164,
                BrokerHealthConclusion::RefreshTokenInvalid,
                1050,
            )
            .unwrap(),
        );
        transitions.push(
            agg.disconnect(
                op(165),
                &primary_snapshot(),
                grant(op(165), 1060),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1060),
            )
            .unwrap(),
        );
        transitions.push(
            agg.reconnect(
                op(166),
                &primary_snapshot(),
                assertion(op(166), agg.generation(), 1070),
                policy(),
                at(1070),
            )
            .unwrap(),
        );
        transitions.push(
            agg.disconnect(
                op(167),
                &primary_snapshot(),
                grant(op(167), 1080),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1080),
            )
            .unwrap(),
        );
        let expected: Vec<Vec<CloudConnectionEffect>> = vec![
            degraded_effects(),
            vec![CloudConnectionEffect::Audit(
                CloudConnectionAuditKind::Recovered,
            )],
            lost_effects(),
            reconnect_effects(),
            lost_effects(),
            disconnect_effects(),
            reconnect_effects(),
            disconnect_effects(),
        ];
        assert_eq!(transitions.len(), expected.len());
        for (outcome, effects) in transitions.into_iter().zip(expected) {
            assert_eq!(outcome, CloudConnectionOutcome::Applied { effects });
        }
        // Ngắt/kết nối lại từ từng trạng thái còn lại cũng exact vec
        // (không thừa/thiếu Lock/Unlock/Destroy/thông báo).
        for build in [degraded, auth_lost, qa_auth_lost_invalid] {
            let mut agg = build();
            assert_eq!(
                agg.disconnect(
                    op(168),
                    &primary_snapshot(),
                    grant(op(168), 1020),
                    presenter_session_binding(),
                    policy(),
                    sensitive_policy(),
                    at(1020),
                ),
                Ok(CloudConnectionOutcome::Applied {
                    effects: disconnect_effects(),
                })
            );
            let mut agg = build();
            assert_eq!(
                agg.reconnect(
                    op(168),
                    &primary_snapshot(),
                    assertion(op(168), agg.generation(), 1020),
                    policy(),
                    at(1020),
                ),
                Ok(CloudConnectionOutcome::Applied {
                    effects: reconnect_effects(),
                })
            );
        }
    }

    #[test]
    fn qa_onedrive_full_cycle_not_hardcoded_google() {
        // Provider đóng thứ hai chạy trọn chu trình với bằng chứng
        // gắn OneDrive; bằng chứng GoogleDrive trình cho kết nối
        // OneDrive bị từ chối gắn kết ở mọi đường.
        let onedrive_assertion = |operation: u128, generation: u64, now: i64| {
            assertion_axes(
                op(operation),
                owner(),
                primary(),
                cloud(),
                storage(),
                CloudProvider::OneDrive,
                provider_ref(),
                scope(),
                generation,
                now,
                now + 100,
            )
        };
        let mut agg = AccountCloudConnection::create(
            op(170),
            &primary_snapshot(),
            onedrive_assertion(170, 0, 1000),
            policy(),
            at(1000),
        )
        .unwrap();
        assert_eq!(
            agg.observe_broker_health(
                op(171),
                &health_snapshot(),
                health_evidence(op(171), 1, BrokerHealthConclusion::RefreshFailing, 1010),
                policy(),
                at(1010),
            ),
            Err(CloudConnectionError::EvidenceMismatch)
        );
        assert_eq!(
            agg.observe_broker_health(
                op(171),
                &health_snapshot(),
                health_axes(
                    op(171),
                    owner(),
                    cloud(),
                    storage(),
                    CloudProvider::OneDrive,
                    provider_ref(),
                    scope(),
                    1,
                    BrokerHealthConclusion::RefreshFailing,
                    1010,
                    1110,
                ),
                policy(),
                at(1010),
            ),
            Ok(CloudConnectionOutcome::Applied {
                effects: degraded_effects(),
            })
        );
        assert_eq!(
            agg.reconnect(
                op(172),
                &primary_snapshot(),
                assertion(op(172), 2, 1020),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::AssertionMismatch)
        );
        assert_eq!(
            agg.reconnect(
                op(172),
                &primary_snapshot(),
                onedrive_assertion(172, 2, 1020),
                policy(),
                at(1020),
            ),
            Ok(CloudConnectionOutcome::Applied {
                effects: reconnect_effects(),
            })
        );
        agg.disconnect(
            op(173),
            &primary_snapshot(),
            grant(op(173), 1030),
            presenter_session_binding(),
            policy(),
            sensitive_policy(),
            at(1030),
        )
        .unwrap();
        let expected = binding(&agg);
        let restored = AccountCloudConnection::rehydrate(agg.to_record(), &expected).unwrap();
        assert_eq!(restored.provider(), CloudProvider::OneDrive);
        assert_eq!(restored.state(), agg.state());
    }

    #[allow(clippy::too_many_arguments)]
    fn qa_storage_record(
        state_kind: CloudConnectionStateKind,
        since: Option<i64>,
        cause: Option<AuthorizationLostCause>,
        generation: u64,
        last_event_at: i64,
        fingerprint: CloudConnectionOperationFingerprint,
        outcome: CloudConnectionRecordedOutcome,
        recorded_at: i64,
    ) -> AccountCloudConnectionRecord {
        AccountCloudConnectionRecord::from_storage(
            owner(),
            cloud(),
            storage(),
            CloudProvider::GoogleDrive,
            provider_ref(),
            scope(),
            state_kind,
            since.map(at),
            cause,
            at(1000),
            generation,
            at(last_event_at),
            Some(CloudConnectionLastOperation {
                id: op(200),
                fingerprint,
                outcome,
                recorded_at: at(recorded_at),
            }),
        )
    }

    fn qa_binding_for(generation: u64) -> ExpectedCloudConnectionBinding {
        ExpectedCloudConnectionBinding {
            account_id: owner(),
            cloud_connection_id: cloud(),
            storage_connection_id: storage(),
            provider: CloudProvider::GoogleDrive,
            provider_account_ref: provider_ref(),
            oauth_scope_binding: scope(),
            generation,
        }
    }

    fn qa_fp_health(
        conclusion: BrokerHealthConclusion,
        state: CloudConnectionState,
        base: u64,
        resulting: u64,
    ) -> CloudConnectionOperationFingerprint {
        let (o, c, s, p, r, sc, b, g, st) = fingerprint_axes(state, base, resulting);
        CloudConnectionOperationFingerprint::Health {
            owner: o,
            conclusion,
            cloud_connection_id: c,
            storage_connection_id: s,
            provider: p,
            provider_account_ref: r,
            oauth_scope_binding: sc,
            base_generation: b,
            resulting_generation: g,
            resulting_state: st,
        }
    }

    #[test]
    fn qa_rehydrate_valid_every_state_last_op_kind_floor_exact_and_continue() {
        // Mọi trạng thái × loại thao tác cuối đạt được, ở đúng sàn
        // generation của lịch sử ngắn nhất: dựng lại giữ exact mọi
        // trường và tiếp tục mutation được.
        let recovered = || {
            let mut agg = degraded();
            health(&mut agg, 3, BrokerHealthConclusion::Healthy, 1020).unwrap();
            agg
        };
        let degraded_no_change = || {
            let mut agg = degraded();
            health(&mut agg, 3, BrokerHealthConclusion::RefreshFailing, 1020).unwrap();
            agg
        };
        let lost_no_change = || {
            let mut agg = auth_lost();
            health(
                &mut agg,
                3,
                BrokerHealthConclusion::AuthorizationRevoked,
                1020,
            )
            .unwrap();
            agg
        };
        let lost_invalid_no_change = || {
            let mut agg = qa_auth_lost_invalid();
            health(
                &mut agg,
                3,
                BrokerHealthConclusion::RefreshTokenInvalid,
                1020,
            )
            .unwrap();
            agg
        };
        let disconnected_biometric = || {
            let mut agg = created();
            agg.disconnect(
                op(2),
                &primary_snapshot(),
                grant_axes(
                    op(2),
                    owner(),
                    primary(),
                    SensitiveAction::DisconnectCloud {
                        connection: cloud(),
                    },
                    ReauthenticationMethod::BiometricCurrentSet,
                    1010,
                    1110,
                ),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1010),
            )
            .unwrap();
            agg
        };
        let builders: Vec<(fn() -> AccountCloudConnection, u64)> = vec![
            (created, 1),
            (qa_no_change_connected, 2),
            (recovered, 3),
            (qa_reconnected, 3),
            (degraded, 2),
            (degraded_no_change, 3),
            (auth_lost, 2),
            (lost_no_change, 3),
            (qa_auth_lost_invalid, 2),
            (lost_invalid_no_change, 3),
            (disconnected, 2),
            (disconnected_biometric, 2),
        ];
        for (build, floor_generation) in builders {
            let agg = build();
            assert_eq!(agg.generation(), floor_generation);
            let record = agg.to_record();
            assert_eq!(record.owner(), agg.owner());
            assert_eq!(record.cloud_connection_id(), agg.cloud_connection_id());
            assert_eq!(record.storage_connection_id(), agg.storage_connection_id());
            assert_eq!(record.provider(), agg.provider());
            assert_eq!(record.provider_account_ref(), agg.provider_account_ref());
            assert_eq!(record.oauth_scope_binding(), agg.oauth_scope_binding());
            assert_eq!(record.created_at(), agg.created_at());
            assert_eq!(record.generation(), agg.generation());
            assert_eq!(record.last_event_at(), agg.last_event_at());
            let (kind, since, cause) = match agg.state() {
                CloudConnectionState::Connected => {
                    (CloudConnectionStateKind::Connected, None, None)
                }
                CloudConnectionState::Degraded { since } => {
                    (CloudConnectionStateKind::Degraded, Some(since), None)
                }
                CloudConnectionState::AuthorizationLost { since, cause } => (
                    CloudConnectionStateKind::AuthorizationLost,
                    Some(since),
                    Some(cause),
                ),
                CloudConnectionState::DisconnectedByOwner { since } => (
                    CloudConnectionStateKind::DisconnectedByOwner,
                    Some(since),
                    None,
                ),
            };
            assert_eq!(record.state_kind(), kind);
            assert_eq!(record.since(), since);
            assert_eq!(record.authorization_lost_cause(), cause);
            assert_eq!(record.last_operation().unwrap().id, agg.last_operation().id);
            let expected = binding(&agg);
            let mut restored =
                AccountCloudConnection::rehydrate(agg.to_record(), &expected).unwrap();
            assert_eq!(restored.state(), agg.state());
            assert_eq!(restored.generation(), agg.generation());
            assert_eq!(restored.created_at(), agg.created_at());
            assert_eq!(restored.last_event_at(), agg.last_event_at());
            assert_eq!(
                restored.last_operation().fingerprint,
                agg.last_operation().fingerprint
            );
            assert_eq!(restored.serving_state(), agg.serving_state());
            // Tiếp tục được: Unknown vẫn bị từ chối không đổi trạng
            // thái trên bản dựng lại.
            let before = qa_unchanged(&restored);
            assert_eq!(
                restored.observe_broker_health(
                    op(210),
                    &health_snapshot(),
                    health_evidence(
                        op(210),
                        restored.generation(),
                        BrokerHealthConclusion::Unknown,
                        2000,
                    ),
                    policy(),
                    at(2000),
                ),
                Err(CloudConnectionError::UnknownHealthConclusion)
            );
            assert_eq!(qa_unchanged(&restored), before);
        }
        // Biên hợp lệ: since == created_at == recorded == mốc cuối
        // (nhiều thao tác cùng một giây), generation MAX dựng lại và
        // thử lại exact được.
        let mut agg = created();
        health(&mut agg, 2, BrokerHealthConclusion::RefreshFailing, 1000).unwrap();
        health(&mut agg, 3, BrokerHealthConclusion::RefreshFailing, 1000).unwrap();
        let expected = binding(&agg);
        let restored = AccountCloudConnection::rehydrate(agg.to_record(), &expected).unwrap();
        assert_eq!(
            restored.state(),
            CloudConnectionState::Degraded { since: at(1000) }
        );
        assert_eq!(restored.generation(), 3);
        let agg = qa_at_generation(degraded(), u64::MAX);
        assert_eq!(agg.generation(), u64::MAX);
        // Bản ghi dựng tay ở đúng sàn từng loại cũng hợp lệ (không
        // từ chối quá tay ở biên sàn).
        let valid_records = [
            qa_storage_record(
                CloudConnectionStateKind::Connected,
                None,
                None,
                2,
                1010,
                qa_fp_health(
                    BrokerHealthConclusion::Healthy,
                    CloudConnectionState::Connected,
                    1,
                    2,
                ),
                CloudConnectionRecordedOutcome::NoChange,
                1010,
            ),
            qa_storage_record(
                CloudConnectionStateKind::Connected,
                None,
                None,
                3,
                1010,
                qa_fp_health(
                    BrokerHealthConclusion::Healthy,
                    CloudConnectionState::Connected,
                    2,
                    3,
                ),
                CloudConnectionRecordedOutcome::Applied,
                1010,
            ),
            qa_storage_record(
                CloudConnectionStateKind::Degraded,
                Some(1000),
                None,
                3,
                1000,
                qa_fp_health(
                    BrokerHealthConclusion::RefreshFailing,
                    CloudConnectionState::Degraded { since: at(1000) },
                    2,
                    3,
                ),
                CloudConnectionRecordedOutcome::NoChange,
                1000,
            ),
        ];
        for record in valid_records {
            let generation = record.generation();
            assert!(AccountCloudConnection::rehydrate(record, &qa_binding_for(generation)).is_ok());
        }
    }

    #[test]
    fn qa_rehydrate_corrupt_each_field_isolated_and_binding_precedence() {
        type Corrupt = fn(&mut AccountCloudConnectionRecord);
        // Hàng rào lệch từng trục: SnapshotMismatch, và thắng cả bản
        // ghi đồng thời hỏng (hàng rào xét trước bất biến bản ghi).
        let agg = degraded();
        for mutate in 0_usize..7 {
            let mut expected = binding(&agg);
            match mutate {
                0 => expected.account_id = other(),
                1 => expected.cloud_connection_id = id(15, CloudConnectionId::from_uuid),
                2 => expected.storage_connection_id = id(16, StorageConnectionId::from_uuid),
                3 => expected.provider = CloudProvider::OneDrive,
                4 => expected.provider_account_ref = id(17, ProviderAccountRefId::from_uuid),
                5 => expected.oauth_scope_binding = id(18, OAuthScopeBindingId::from_uuid),
                _ => expected.generation = u64::MAX,
            }
            let mut record = agg.to_record();
            record.since = Some(at(1));
            record.last_operation = None;
            assert_eq!(
                AccountCloudConnection::rehydrate(record, &expected).err(),
                Some(CloudConnectionError::SnapshotMismatch)
            );
        }
        // Hỏng cô lập từng trường trên bản ghi Degraded hợp lệ
        // (created 1000, since/recorded/mốc cuối 1010, generation 2).
        let corruptions: Vec<Corrupt> = vec![
            |r| r.since = Some(at(999)),
            |r| r.since = Some(at(1011)),
            |r| r.since = None,
            |r| r.authorization_lost_cause = Some(AuthorizationLostCause::RevokedAtProvider),
            |r| r.created_at = at(1011),
            |r| r.last_event_at = at(1009),
            |r| r.last_event_at = at(1011),
            |r| r.last_operation = None,
            |r| r.last_operation.as_mut().unwrap().recorded_at = at(1009),
            |r| r.last_operation.as_mut().unwrap().recorded_at = at(1011),
            |r| {
                r.last_operation.as_mut().unwrap().outcome =
                    CloudConnectionRecordedOutcome::NoChange;
            },
            |r| r.state_kind = CloudConnectionStateKind::Connected,
            |r| r.state_kind = CloudConnectionStateKind::AuthorizationLost,
            |r| r.state_kind = CloudConnectionStateKind::DisconnectedByOwner,
        ];
        for corrupt in corruptions {
            let agg = degraded();
            let expected = binding(&agg);
            let mut record = agg.to_record();
            corrupt(&mut record);
            assert_eq!(
                AccountCloudConnection::rehydrate(record, &expected).err(),
                Some(CloudConnectionError::InvalidRecord)
            );
        }
        // Hình dạng trạng thái hỏng ở từng trạng thái còn lại.
        for (build, corrupt) in [
            (
                created as fn() -> AccountCloudConnection,
                (|r: &mut AccountCloudConnectionRecord| {
                    r.since = Some(at(1000));
                    r.authorization_lost_cause = Some(AuthorizationLostCause::RevokedAtProvider);
                }) as Corrupt,
            ),
            (auth_lost, |r| r.since = None),
            (auth_lost, |r| r.authorization_lost_cause = None),
            (auth_lost, |r| {
                r.authorization_lost_cause = Some(AuthorizationLostCause::RefreshTokenInvalid);
            }),
            (qa_auth_lost_invalid, |r| {
                r.authorization_lost_cause = Some(AuthorizationLostCause::RevokedAtProvider);
            }),
            (disconnected, |r| r.since = None),
            (disconnected, |r| {
                r.authorization_lost_cause = Some(AuthorizationLostCause::RefreshTokenInvalid);
            }),
        ] {
            let agg = build();
            let expected = binding(&agg);
            let mut record = agg.to_record();
            corrupt(&mut record);
            assert_eq!(
                AccountCloudConnection::rehydrate(record, &expected).err(),
                Some(CloudConnectionError::InvalidRecord)
            );
        }
        // generation/provider hỏng khi hàng rào khai khớp phía hỏng:
        // 0, phồng lên trên fingerprint, tụt dưới fingerprint,
        // provider Unknown cả hai phía.
        for (generation, provider) in [
            (0_u64, CloudProvider::GoogleDrive),
            (1, CloudProvider::GoogleDrive),
            (3, CloudProvider::GoogleDrive),
            (10, CloudProvider::GoogleDrive),
            (u64::MAX, CloudProvider::GoogleDrive),
            (2, CloudProvider::Unknown),
        ] {
            let agg = degraded();
            let mut record = agg.to_record();
            record.generation = generation;
            record.provider = provider;
            let mut expected = binding(&agg);
            expected.generation = generation;
            expected.provider = provider;
            assert_eq!(
                AccountCloudConnection::rehydrate(record, &expected).err(),
                Some(CloudConnectionError::InvalidRecord)
            );
        }
        // Fingerprint lệch từng trục bất biến + cặp nền/kết quả hỏng
        // + trạng thái kết quả lệch, trên bản ghi Degraded hợp lệ.
        let degraded_state = CloudConnectionState::Degraded { since: at(1010) };
        let mut bad_fingerprints: Vec<CloudConnectionOperationFingerprint> = Vec::new();
        for axis in 0_usize..6 {
            let (mut o, mut c, mut s, mut p, mut r, mut sc, b, g, st) =
                fingerprint_axes(degraded_state, 1, 2);
            match axis {
                0 => o = other(),
                1 => c = id(15, CloudConnectionId::from_uuid),
                2 => s = id(16, StorageConnectionId::from_uuid),
                3 => p = CloudProvider::OneDrive,
                4 => r = id(17, ProviderAccountRefId::from_uuid),
                _ => sc = id(18, OAuthScopeBindingId::from_uuid),
            }
            bad_fingerprints.push(CloudConnectionOperationFingerprint::Health {
                owner: o,
                conclusion: BrokerHealthConclusion::RefreshFailing,
                cloud_connection_id: c,
                storage_connection_id: s,
                provider: p,
                provider_account_ref: r,
                oauth_scope_binding: sc,
                base_generation: b,
                resulting_generation: g,
                resulting_state: st,
            });
        }
        for (base, resulting) in [
            (0_u64, 2_u64),
            (1, 3),
            (2, 2),
            (1, 1),
            (u64::MAX, u64::MAX),
            (u64::MAX - 1, u64::MAX),
            (u64::MAX, 0),
        ] {
            bad_fingerprints.push(qa_fp_health(
                BrokerHealthConclusion::RefreshFailing,
                degraded_state,
                base,
                resulting,
            ));
        }
        for state in [
            CloudConnectionState::Degraded { since: at(1009) },
            CloudConnectionState::Degraded { since: at(1011) },
            CloudConnectionState::Connected,
            CloudConnectionState::AuthorizationLost {
                since: at(1010),
                cause: AuthorizationLostCause::RevokedAtProvider,
            },
            CloudConnectionState::DisconnectedByOwner { since: at(1010) },
        ] {
            bad_fingerprints.push(qa_fp_health(
                BrokerHealthConclusion::RefreshFailing,
                state,
                1,
                2,
            ));
        }
        for fingerprint in bad_fingerprints {
            let agg = degraded();
            let expected = binding(&agg);
            let mut record = agg.to_record();
            record.last_operation.as_mut().unwrap().fingerprint = fingerprint;
            assert_eq!(
                AccountCloudConnection::rehydrate(record, &expected).err(),
                Some(CloudConnectionError::InvalidRecord)
            );
        }
    }

    #[test]
    fn qa_rehydrate_unreachable_last_op_combinations_and_floor_minus_one() {
        use AuthorizationLostCause as Cause;
        use BrokerHealthConclusion as Health;
        use CloudConnectionRecordedOutcome as Recorded;
        use CloudConnectionState as State;
        use CloudConnectionStateKind as Kind;
        // Cặp (loại thao tác cuối, kết quả ghi, trạng thái, kết luận/
        // phương thức, generation) không đạt được, gồm sàn trừ một
        // cho từng loại cần ít nhất 3 lần ghi và nguyên nhân chéo.
        let disconnect_fp =
            |method: ReauthenticationMethod, state: State, base: u64, resulting: u64| {
                let (o, c, s, p, r, sc, b, g, st) = fingerprint_axes(state, base, resulting);
                CloudConnectionOperationFingerprint::Disconnect {
                    owner: o,
                    device_id: primary(),
                    method,
                    cloud_connection_id: c,
                    storage_connection_id: s,
                    provider: p,
                    provider_account_ref: r,
                    oauth_scope_binding: sc,
                    base_generation: b,
                    resulting_generation: g,
                    resulting_state: st,
                }
            };
        let reconnect_fp = |state: State, base: u64, resulting: u64| {
            let (o, c, s, p, r, sc, b, g, st) = fingerprint_axes(state, base, resulting);
            CloudConnectionOperationFingerprint::Reconnect {
                owner: o,
                device_id: primary(),
                cloud_connection_id: c,
                storage_connection_id: s,
                provider: p,
                provider_account_ref: r,
                oauth_scope_binding: sc,
                base_generation: b,
                resulting_generation: g,
                resulting_state: st,
            }
        };
        let create_fp = |state: State, base: u64, resulting: u64| {
            let (o, c, s, p, r, sc, b, g, st) = fingerprint_axes(state, base, resulting);
            CloudConnectionOperationFingerprint::Create {
                owner: o,
                device_id: primary(),
                cloud_connection_id: c,
                storage_connection_id: s,
                provider: p,
                provider_account_ref: r,
                oauth_scope_binding: sc,
                base_generation: b,
                resulting_generation: g,
                resulting_state: st,
            }
        };
        let lost_revoked = State::AuthorizationLost {
            since: at(1010),
            cause: Cause::RevokedAtProvider,
        };
        let lost_invalid = State::AuthorizationLost {
            since: at(1010),
            cause: Cause::RefreshTokenInvalid,
        };
        let cases: Vec<AccountCloudConnectionRecord> = vec![
            // Genesis: trạng thái/kết quả/nền/recorded lệch.
            qa_storage_record(
                Kind::Degraded,
                Some(1000),
                None,
                1,
                1000,
                create_fp(State::Degraded { since: at(1000) }, 0, 1),
                Recorded::Applied,
                1000,
            ),
            qa_storage_record(
                Kind::Connected,
                None,
                None,
                1,
                1000,
                create_fp(State::Connected, 0, 1),
                Recorded::NoChange,
                1000,
            ),
            qa_storage_record(
                Kind::Connected,
                None,
                None,
                2,
                1000,
                create_fp(State::Connected, 1, 2),
                Recorded::Applied,
                1000,
            ),
            qa_storage_record(
                Kind::Connected,
                None,
                None,
                1,
                1010,
                create_fp(State::Connected, 0, 1),
                Recorded::Applied,
                1010,
            ),
            // Sức khỏe: sàn trừ một, kết luận/kết quả/trạng thái chéo,
            // since vào trạng thái mới khác recorded, Unknown.
            qa_storage_record(
                Kind::Connected,
                None,
                None,
                2,
                1010,
                qa_fp_health(Health::Healthy, State::Connected, 1, 2),
                Recorded::Applied,
                1010,
            ),
            qa_storage_record(
                Kind::Degraded,
                Some(1010),
                None,
                2,
                1010,
                qa_fp_health(
                    Health::RefreshFailing,
                    State::Degraded { since: at(1010) },
                    1,
                    2,
                ),
                Recorded::NoChange,
                1010,
            ),
            qa_storage_record(
                Kind::AuthorizationLost,
                Some(1010),
                Some(Cause::RevokedAtProvider),
                2,
                1010,
                qa_fp_health(Health::AuthorizationRevoked, lost_revoked, 1, 2),
                Recorded::NoChange,
                1010,
            ),
            qa_storage_record(
                Kind::AuthorizationLost,
                Some(1010),
                Some(Cause::RefreshTokenInvalid),
                2,
                1010,
                qa_fp_health(Health::RefreshTokenInvalid, lost_invalid, 1, 2),
                Recorded::NoChange,
                1010,
            ),
            qa_storage_record(
                Kind::Degraded,
                Some(1010),
                None,
                3,
                1020,
                qa_fp_health(Health::Healthy, State::Degraded { since: at(1010) }, 2, 3),
                Recorded::Applied,
                1020,
            ),
            qa_storage_record(
                Kind::Connected,
                None,
                None,
                3,
                1020,
                qa_fp_health(Health::RefreshFailing, State::Connected, 2, 3),
                Recorded::Applied,
                1020,
            ),
            qa_storage_record(
                Kind::Degraded,
                Some(1005),
                None,
                2,
                1010,
                qa_fp_health(
                    Health::RefreshFailing,
                    State::Degraded { since: at(1005) },
                    1,
                    2,
                ),
                Recorded::Applied,
                1010,
            ),
            qa_storage_record(
                Kind::AuthorizationLost,
                Some(1010),
                Some(Cause::RefreshTokenInvalid),
                2,
                1010,
                qa_fp_health(Health::AuthorizationRevoked, lost_invalid, 1, 2),
                Recorded::Applied,
                1010,
            ),
            qa_storage_record(
                Kind::AuthorizationLost,
                Some(1010),
                Some(Cause::RevokedAtProvider),
                3,
                1020,
                qa_fp_health(
                    Health::RefreshTokenInvalid,
                    State::AuthorizationLost {
                        since: at(1010),
                        cause: Cause::RevokedAtProvider,
                    },
                    2,
                    3,
                ),
                Recorded::NoChange,
                1020,
            ),
            qa_storage_record(
                Kind::DisconnectedByOwner,
                Some(1010),
                None,
                3,
                1020,
                qa_fp_health(
                    Health::Healthy,
                    State::DisconnectedByOwner { since: at(1010) },
                    2,
                    3,
                ),
                Recorded::Applied,
                1020,
            ),
            qa_storage_record(
                Kind::Connected,
                None,
                None,
                2,
                1010,
                qa_fp_health(Health::Unknown, State::Connected, 1, 2),
                Recorded::NoChange,
                1010,
            ),
            // Ngắt: trạng thái/kết quả/phương thức/since/sàn lệch.
            qa_storage_record(
                Kind::Connected,
                None,
                None,
                2,
                1010,
                disconnect_fp(
                    ReauthenticationMethod::VaultPassword,
                    State::Connected,
                    1,
                    2,
                ),
                Recorded::Applied,
                1010,
            ),
            qa_storage_record(
                Kind::DisconnectedByOwner,
                Some(1010),
                None,
                2,
                1010,
                disconnect_fp(
                    ReauthenticationMethod::VaultPassword,
                    State::DisconnectedByOwner { since: at(1010) },
                    1,
                    2,
                ),
                Recorded::NoChange,
                1010,
            ),
            qa_storage_record(
                Kind::DisconnectedByOwner,
                Some(1010),
                None,
                2,
                1010,
                disconnect_fp(
                    ReauthenticationMethod::RecoveryKey,
                    State::DisconnectedByOwner { since: at(1010) },
                    1,
                    2,
                ),
                Recorded::Applied,
                1010,
            ),
            qa_storage_record(
                Kind::DisconnectedByOwner,
                Some(1010),
                None,
                2,
                1010,
                disconnect_fp(
                    ReauthenticationMethod::Unknown,
                    State::DisconnectedByOwner { since: at(1010) },
                    1,
                    2,
                ),
                Recorded::Applied,
                1010,
            ),
            qa_storage_record(
                Kind::DisconnectedByOwner,
                Some(1005),
                None,
                2,
                1010,
                disconnect_fp(
                    ReauthenticationMethod::VaultPassword,
                    State::DisconnectedByOwner { since: at(1005) },
                    1,
                    2,
                ),
                Recorded::Applied,
                1010,
            ),
            qa_storage_record(
                Kind::DisconnectedByOwner,
                Some(1000),
                None,
                1,
                1000,
                disconnect_fp(
                    ReauthenticationMethod::VaultPassword,
                    State::DisconnectedByOwner { since: at(1000) },
                    0,
                    1,
                ),
                Recorded::Applied,
                1000,
            ),
            // Kết nối lại: trạng thái/kết quả/sàn lệch.
            qa_storage_record(
                Kind::Degraded,
                Some(1010),
                None,
                3,
                1020,
                reconnect_fp(State::Degraded { since: at(1010) }, 2, 3),
                Recorded::Applied,
                1020,
            ),
            qa_storage_record(
                Kind::Connected,
                None,
                None,
                3,
                1020,
                reconnect_fp(State::Connected, 2, 3),
                Recorded::NoChange,
                1020,
            ),
            qa_storage_record(
                Kind::Connected,
                None,
                None,
                2,
                1010,
                reconnect_fp(State::Connected, 1, 2),
                Recorded::Applied,
                1010,
            ),
        ];
        for record in cases {
            let generation = record.generation();
            assert_eq!(
                AccountCloudConnection::rehydrate(record, &qa_binding_for(generation)).err(),
                Some(CloudConnectionError::InvalidRecord)
            );
        }
    }

    #[test]
    fn qa_integration_lifecycle_upload_destination_grant_and_trust_state() {
        use crate::ids::{ItemId, UploadId, UploadOperationId};
        use crate::lease::{DeviceState, MembershipState};
        use crate::lifecycle::LifecycleSnapshot;
        use crate::permission::{Action, DeviceContext, MemberPermissions};
        use crate::space::Role;
        use crate::upload::{SpaceItemUpload, UploadBundle, UploadError, UploadPolicy};
        // trust_state là nguồn duy nhất: máy chính/phụ/chưa biết/không
        // thiết bị/đã thu hồi suy từ sổ thiết bị thật, ảnh chụp suy từ
        // đó bị aggregate chặn đúng lỗi từng mức.
        let mut registry = AccountDeviceRegistry::create(owner(), primary(), at(900));
        let registry_snapshot = DeviceRegistrySnapshot {
            account_id: owner(),
            account_state: AccountState::Active,
            restriction: AccountRestriction::None,
            primary_device_id: primary(),
        };
        let pending_id =
            crate::ids::PendingDeviceEnrollmentId::from_uuid(secondary().as_uuid()).unwrap();
        let pending_binding = crate::device_registry::PendingDeviceBinding {
            fingerprint_digest: [7; 32],
            platform_digest: [8; 32],
            digest_version: 1,
        };
        registry
            .begin_pending_device(
                &registry_snapshot,
                crate::device_registry::VerifiedPendingDeviceRequestAssertion::from_server_verification_with_session(
                    owner(),
                    pending_id,
                    secondary(),
                    pending_binding,
                    at(950),
                    at(1050),
                    presenter_session_binding(),
                ),
                presenter_session_binding(),
                DeviceRegistryPolicy {
                    max_assertion_window_secs: 300,
                },
                at(950),
            )
            .unwrap();
        registry
            .enroll_device(
                id(301, DeviceOperationId::from_uuid),
                secondary(),
                &registry_snapshot,
                EnrollmentEvidence::PrimaryDeviceApproval {
                    assertion: VerifiedPrimaryDeviceApprovalAssertion::from_server_verification_with_session(
                        owner(),
                        id(301, DeviceOperationId::from_uuid),
                        primary(),
                        secondary(),
                        pending_id,
                        pending_binding,
                        at(950),
                        at(1050),
                        presenter_session_binding(),
                    ),
                    grant: grant_axes_in_session(
                        id(301, CloudConnectionOperationId::from_uuid),
                        owner(),
                        primary(),
                        SensitiveAction::AddDevice {
                            new_device: secondary(),
                        },
                        ReauthenticationMethod::VaultPassword,
                        950,
                        1050,
                        Some(presenter_session_binding()),
                    ),
                },
                presenter_session_binding(),
                DeviceRegistryPolicy {
                    max_assertion_window_secs: 300,
                },
                at(950),
            )
            .unwrap();
        assert_eq!(
            registry.trust_state(Some(primary())),
            DeviceTrustState::TrustedPrimary
        );
        assert_eq!(
            registry.trust_state(Some(secondary())),
            DeviceTrustState::TrustedSecondary
        );
        assert_eq!(registry.trust_state(None), DeviceTrustState::Untrusted);
        assert_eq!(
            registry.trust_state(Some(id(99, DeviceId::from_uuid))),
            DeviceTrustState::Unknown
        );
        let snapshot_from_registry =
            |registry: &AccountDeviceRegistry, device_id: Option<DeviceId>| {
                snapshot_with(
                    owner(),
                    AccountState::Active,
                    device_id,
                    registry.trust_state(device_id),
                    AccountRestriction::None,
                )
            };
        let mut agg = created();
        for (device_id, expected) in [
            (Some(secondary()), CloudConnectionError::DeviceNotPrimary),
            (None, CloudConnectionError::DeviceNotTrusted),
            (
                Some(id(99, DeviceId::from_uuid)),
                CloudConnectionError::DeviceUnknown,
            ),
        ] {
            assert_eq!(
                agg.disconnect(
                    op(220),
                    &snapshot_from_registry(&registry, device_id),
                    grant(op(220), 1010),
                    presenter_session_binding(),
                    policy(),
                    sensitive_policy(),
                    at(1010),
                ),
                Err(expected)
            );
        }
        // Thu hồi thiết bị phụ qua grant §4.4 thật: trust_state đổi
        // thành Revoked và aggregate chặn DeviceUnavailable.
        registry
            .revoke_device(
                id(302, DeviceOperationId::from_uuid),
                secondary(),
                &registry_snapshot,
                grant_axes_in_session(
                    op(202),
                    owner(),
                    primary(),
                    SensitiveAction::RevokeDevice {
                        target_device: secondary(),
                    },
                    ReauthenticationMethod::VaultPassword,
                    960,
                    1060,
                    Some(presenter_session_binding()),
                ),
                presenter_session_binding(),
                DeviceRegistryPolicy {
                    max_assertion_window_secs: 300,
                },
                at(960),
            )
            .unwrap();
        assert_eq!(
            registry.trust_state(Some(secondary())),
            DeviceTrustState::Revoked
        );
        assert_eq!(
            agg.disconnect(
                op(220),
                &snapshot_from_registry(&registry, Some(secondary())),
                grant(op(220), 1010),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1010),
            ),
            Err(CloudConnectionError::DeviceUnavailable)
        );
        // Máy chính từ sổ + grant mint thật ở cổng §4.4: ngắt được.
        assert!(matches!(
            agg.disconnect(
                op(220),
                &snapshot_from_registry(&registry, Some(primary())),
                grant(op(220), 1010),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1010),
            ),
            Ok(CloudConnectionOutcome::Applied { .. })
        ));
        // Vòng đời + upload đích thật: suy giảm vẫn đặt chỗ được; mất
        // ủy quyền/ngắt khóa vòng đời thì upload bị chặn; kết nối lại
        // gỡ khóa (khi không còn lý do khác) thì đặt chỗ lại được;
        // kết nối lại từ Degraded không gỡ mù khóa lý do quota.
        let space_id = id(19, SpaceId::from_uuid);
        let member = id(20, AccountId::from_uuid);
        let mut lifecycle = SpaceLifecycle::new(
            space_id,
            owner(),
            Some(member),
            DeleteMode::Recovery24h,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            at(1000),
        )
        .unwrap();
        let lifecycle_snapshot = |lifecycle: &SpaceLifecycle| LifecycleSnapshot {
            space_id,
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
            device: DeviceState::Active(DeviceContext::Primary),
            expected_owner: lifecycle.owner(),
            expected_member: lifecycle.member(),
            epoch: lifecycle.epoch(),
            policy_version: lifecycle.policy_version(),
            restriction: AccountRestriction::None,
        };
        let reserve = |lifecycle: &SpaceLifecycle,
                       raw: u128,
                       destination: StorageConnectionId,
                       destination_owner: AccountId,
                       now: i64| {
            SpaceItemUpload::reserve(
                lifecycle,
                &lifecycle_snapshot(lifecycle),
                id(400 + raw, UploadOperationId::from_uuid),
                id(500 + raw, UploadId::from_uuid),
                id(600 + raw, ItemId::from_uuid),
                destination,
                UploadBundle {
                    original: Some(ByteCount::new(100)),
                    optimized: None,
                    preview: None,
                },
                UploadPolicy {
                    reservation_ttl_secs: 3600,
                    max_reservation_ttl_secs: 3600,
                    max_evidence_window_secs: 900,
                },
                &UploadQuotaSnapshot {
                    owner: owner(),
                    destination,
                    destination_owner,
                    used: ByteCount::ZERO,
                    reserved_other: ByteCount::ZERO,
                    limit: ByteCount::new(1000),
                    provider_available: Some(ByteCount::new(1000)),
                    provider_reserved_other: ByteCount::ZERO,
                    observed_at: at(now),
                    valid_until: at(now + 300),
                },
                at(now),
            )
            .map(|_| ())
        };
        let mut agg = created();
        health(&mut agg, 221, BrokerHealthConclusion::RefreshFailing, 1010).unwrap();
        assert_eq!(
            agg.destination_serving_state(storage(), owner()),
            CloudServingState::UsableDegraded
        );
        assert!(!lifecycle.cloud_quota_policy_lock());
        assert!(lifecycle.authorize_action(
            &lifecycle_snapshot(&lifecycle),
            Action::AddItem,
            at(1010)
        ));
        assert_eq!(reserve(&lifecycle, 1, storage(), owner(), 1010), Ok(()));
        // Mất ủy quyền: hiệu ứng Lock áp vòng đời cùng giao dịch.
        let outcome = health(
            &mut agg,
            222,
            BrokerHealthConclusion::AuthorizationRevoked,
            1020,
        )
        .unwrap();
        assert_eq!(
            outcome,
            CloudConnectionOutcome::Applied {
                effects: lost_effects(),
            }
        );
        lifecycle
            .set_cloud_quota_policy_lock(
                id(201, LifecycleOperationId::from_uuid),
                &CloudPolicyEvidence {
                    space_id,
                    owner: owner(),
                    state: CloudPolicyState::Locked,
                    observed_at: at(1020),
                    valid_until: at(1120),
                },
                at(1020),
            )
            .unwrap();
        assert!(lifecycle.cloud_quota_policy_lock());
        assert!(!lifecycle.authorize_action(
            &lifecycle_snapshot(&lifecycle),
            Action::AddItem,
            at(1020)
        ));
        assert_eq!(
            agg.destination_serving_state(storage(), owner()),
            CloudServingState::LockedCloud
        );
        assert_eq!(
            reserve(&lifecycle, 2, storage(), owner(), 1020),
            Err(UploadError::NotAuthorized)
        );
        // Kết nối lại exact: Unlock, gỡ khóa, upload lại được.
        agg.reconnect(
            op(223),
            &primary_snapshot(),
            assertion(op(223), agg.generation(), 1030),
            policy(),
            at(1030),
        )
        .unwrap();
        lifecycle
            .clear_cloud_quota_policy_lock_by_system(
                id(202, LifecycleOperationId::from_uuid),
                &CloudPolicyEvidence {
                    space_id,
                    owner: owner(),
                    state: CloudPolicyState::Restored,
                    observed_at: at(1030),
                    valid_until: at(1130),
                },
                at(1030),
            )
            .unwrap();
        assert_eq!(reserve(&lifecycle, 3, storage(), owner(), 1030), Ok(()));
        // Ngắt bởi chủ qua grant thật cũng khóa; kết nối lại mở.
        agg.disconnect(
            op(224),
            &primary_snapshot(),
            grant(op(224), 1040),
            presenter_session_binding(),
            policy(),
            sensitive_policy(),
            at(1040),
        )
        .unwrap();
        lifecycle
            .set_cloud_quota_policy_lock(
                id(203, LifecycleOperationId::from_uuid),
                &CloudPolicyEvidence {
                    space_id,
                    owner: owner(),
                    state: CloudPolicyState::Locked,
                    observed_at: at(1040),
                    valid_until: at(1140),
                },
                at(1040),
            )
            .unwrap();
        assert_eq!(
            reserve(&lifecycle, 4, storage(), owner(), 1040),
            Err(UploadError::NotAuthorized)
        );
        agg.reconnect(
            op(225),
            &primary_snapshot(),
            assertion(op(225), agg.generation(), 1050),
            policy(),
            at(1050),
        )
        .unwrap();
        lifecycle
            .clear_cloud_quota_policy_lock_by_system(
                id(204, LifecycleOperationId::from_uuid),
                &CloudPolicyEvidence {
                    space_id,
                    owner: owner(),
                    state: CloudPolicyState::Restored,
                    observed_at: at(1050),
                    valid_until: at(1150),
                },
                at(1050),
            )
            .unwrap();
        assert_eq!(reserve(&lifecycle, 5, storage(), owner(), 1050), Ok(()));
        // Suy giảm + khóa vì lý do quota khác: kết nối lại từ
        // Degraded phát Unlock nhưng tầng gọi không gỡ mù — khóa giữ
        // nguyên tới khi lý do khác hết.
        health(&mut agg, 226, BrokerHealthConclusion::RefreshFailing, 1060).unwrap();
        lifecycle
            .set_cloud_quota_policy_lock(
                id(205, LifecycleOperationId::from_uuid),
                &CloudPolicyEvidence {
                    space_id,
                    owner: owner(),
                    state: CloudPolicyState::Locked,
                    observed_at: at(1060),
                    valid_until: at(1160),
                },
                at(1060),
            )
            .unwrap();
        let outcome = agg
            .reconnect(
                op(227),
                &primary_snapshot(),
                assertion(op(227), agg.generation(), 1070),
                policy(),
                at(1070),
            )
            .unwrap();
        assert_eq!(
            outcome,
            CloudConnectionOutcome::Applied {
                effects: reconnect_effects(),
            }
        );
        assert!(lifecycle.cloud_quota_policy_lock());
        assert_eq!(
            reserve(&lifecycle, 6, storage(), owner(), 1070),
            Err(UploadError::NotAuthorized)
        );
        lifecycle
            .clear_cloud_quota_policy_lock_by_system(
                id(206, LifecycleOperationId::from_uuid),
                &CloudPolicyEvidence {
                    space_id,
                    owner: owner(),
                    state: CloudPolicyState::Restored,
                    observed_at: at(1080),
                    valid_until: at(1180),
                },
                at(1080),
            )
            .unwrap();
        assert_eq!(reserve(&lifecycle, 7, storage(), owner(), 1080), Ok(()));
        // Đích lệch cặp/chủ đích: sẵn sàng LockedCloud fail-closed;
        // quota chủ đích khác bị upload domain chặn SnapshotMismatch.
        assert_eq!(
            agg.destination_serving_state(id(16, StorageConnectionId::from_uuid), owner()),
            CloudServingState::LockedCloud
        );
        assert_eq!(
            agg.destination_serving_state(storage(), other()),
            CloudServingState::LockedCloud
        );
        assert_eq!(
            reserve(&lifecycle, 8, storage(), other(), 1080),
            Err(UploadError::SnapshotMismatch)
        );
    }

    #[test]
    fn qa_debug_redacted_all_variants_public_code_and_getters_exact() {
        // Debug mọi biến thể enum đóng + mọi kiểu mang định danh đều
        // che toàn bộ; aggregate chỉ lộ generation.
        let redacted: Vec<(String, &str)> = vec![
            (
                format!("{:?}", CloudProvider::GoogleDrive),
                "CloudProvider(..)",
            ),
            (
                format!("{:?}", CloudProvider::OneDrive),
                "CloudProvider(..)",
            ),
            (format!("{:?}", CloudProvider::Unknown), "CloudProvider(..)"),
            (
                format!("{:?}", AuthorizationLostCause::RevokedAtProvider),
                "AuthorizationLostCause(..)",
            ),
            (
                format!("{:?}", AuthorizationLostCause::RefreshTokenInvalid),
                "AuthorizationLostCause(..)",
            ),
            (
                format!("{:?}", CloudConnectionState::Connected),
                "CloudConnectionState(..)",
            ),
            (
                format!("{:?}", CloudConnectionState::Degraded { since: at(1010) }),
                "CloudConnectionState(..)",
            ),
            (
                format!(
                    "{:?}",
                    CloudConnectionState::AuthorizationLost {
                        since: at(1010),
                        cause: AuthorizationLostCause::RevokedAtProvider,
                    }
                ),
                "CloudConnectionState(..)",
            ),
            (
                format!(
                    "{:?}",
                    CloudConnectionState::DisconnectedByOwner { since: at(1010) }
                ),
                "CloudConnectionState(..)",
            ),
            (
                format!("{:?}", CloudConnectionStateKind::Connected),
                "CloudConnectionStateKind(..)",
            ),
            (
                format!("{:?}", CloudConnectionStateKind::Degraded),
                "CloudConnectionStateKind(..)",
            ),
            (
                format!("{:?}", CloudConnectionStateKind::AuthorizationLost),
                "CloudConnectionStateKind(..)",
            ),
            (
                format!("{:?}", CloudConnectionStateKind::DisconnectedByOwner),
                "CloudConnectionStateKind(..)",
            ),
            (
                format!("{:?}", CloudServingState::Usable),
                "CloudServingState(..)",
            ),
            (
                format!("{:?}", CloudServingState::UsableDegraded),
                "CloudServingState(..)",
            ),
            (
                format!("{:?}", CloudServingState::LockedCloud),
                "CloudServingState(..)",
            ),
            (
                format!("{:?}", BrokerHealthConclusion::Healthy),
                "BrokerHealthConclusion(..)",
            ),
            (
                format!("{:?}", BrokerHealthConclusion::RefreshFailing),
                "BrokerHealthConclusion(..)",
            ),
            (
                format!("{:?}", BrokerHealthConclusion::AuthorizationRevoked),
                "BrokerHealthConclusion(..)",
            ),
            (
                format!("{:?}", BrokerHealthConclusion::RefreshTokenInvalid),
                "BrokerHealthConclusion(..)",
            ),
            (
                format!("{:?}", BrokerHealthConclusion::Unknown),
                "BrokerHealthConclusion(..)",
            ),
            (
                format!("{:?}", CloudConnectionAuditKind::RefreshFailing),
                "CloudConnectionAuditKind(..)",
            ),
            (
                format!("{:?}", CloudConnectionAuditKind::Recovered),
                "CloudConnectionAuditKind(..)",
            ),
            (
                format!("{:?}", CloudConnectionAuditKind::AuthorizationLost),
                "CloudConnectionAuditKind(..)",
            ),
            (
                format!("{:?}", CloudConnectionAuditKind::DisconnectedByOwner),
                "CloudConnectionAuditKind(..)",
            ),
            (
                format!("{:?}", CloudConnectionAuditKind::Reconnected),
                "CloudConnectionAuditKind(..)",
            ),
            (
                format!("{:?}", CloudConnectionNotificationKind::ReconnectAdvised),
                "CloudConnectionNotificationKind(..)",
            ),
            (
                format!("{:?}", CloudConnectionNotificationKind::ConnectionLost),
                "CloudConnectionNotificationKind(..)",
            ),
            (
                format!("{:?}", CloudConnectionNotificationKind::DisconnectedByOwner),
                "CloudConnectionNotificationKind(..)",
            ),
            (
                format!("{:?}", CloudConnectionNotificationKind::ConnectionRestored),
                "CloudConnectionNotificationKind(..)",
            ),
            (
                format!(
                    "{:?}",
                    CloudConnectionEffect::Audit(CloudConnectionAuditKind::Recovered)
                ),
                "CloudConnectionEffect(..)",
            ),
            (
                format!(
                    "{:?}",
                    CloudConnectionEffect::NotifyOwner(
                        CloudConnectionNotificationKind::ConnectionLost
                    )
                ),
                "CloudConnectionEffect(..)",
            ),
            (
                format!(
                    "{:?}",
                    CloudConnectionEffect::NotifyOwnerSecurityEvent(
                        CloudConnectionNotificationKind::DisconnectedByOwner
                    )
                ),
                "CloudConnectionEffect(..)",
            ),
            (
                format!("{:?}", CloudConnectionEffect::LockSpacesUsingConnection),
                "CloudConnectionEffect(..)",
            ),
            (
                format!("{:?}", CloudConnectionEffect::UnlockSpacesUsingConnection),
                "CloudConnectionEffect(..)",
            ),
            (
                format!("{:?}", CloudConnectionEffect::DestroyStoredRefreshToken),
                "CloudConnectionEffect(..)",
            ),
            (
                format!("{:?}", CloudConnectionOutcome::Applied { effects: vec![] }),
                "CloudConnectionOutcome(..)",
            ),
            (
                format!("{:?}", CloudConnectionOutcome::NoChange),
                "CloudConnectionOutcome(..)",
            ),
            (
                format!("{:?}", CloudConnectionOutcome::AlreadyApplied),
                "CloudConnectionOutcome(..)",
            ),
            (
                format!("{:?}", CloudConnectionRecordedOutcome::Applied),
                "CloudConnectionRecordedOutcome(..)",
            ),
            (
                format!("{:?}", CloudConnectionRecordedOutcome::NoChange),
                "CloudConnectionRecordedOutcome(..)",
            ),
            (format!("{:?}", policy()), "CloudConnectionPolicy(..)"),
            (
                format!("{:?}", primary_snapshot()),
                "CloudConnectionSnapshot(..)",
            ),
            (
                format!("{:?}", assertion(op(230), 0, 1000)),
                "VerifiedCloudConnectAssertion(..)",
            ),
            (
                format!(
                    "{:?}",
                    health_evidence(op(230), 1, BrokerHealthConclusion::Healthy, 1000)
                ),
                "VerifiedBrokerHealthEvidence(..)",
            ),
        ];
        for (debug, expected) in redacted {
            assert_eq!(debug, expected);
        }
        for build in [created, degraded, disconnected, qa_reconnected] {
            let agg = build();
            assert_eq!(
                format!("{:?}", agg.last_operation().fingerprint),
                "CloudConnectionOperationFingerprint(..)"
            );
            assert_eq!(
                format!("{:?}", agg.last_operation()),
                "CloudConnectionLastOperation(..)"
            );
            assert_eq!(
                format!("{:?}", agg.to_record()),
                "AccountCloudConnectionRecord(..)"
            );
            assert_eq!(
                format!("{:?}", binding(&agg)),
                "ExpectedCloudConnectionBinding(..)"
            );
            let debug = format!("{agg:?}");
            assert_eq!(
                debug,
                format!("AccountCloudConnection(generation={})", agg.generation())
            );
            for raw in [1_u128, 3, 5, 6, 7, 8] {
                assert!(!debug.contains(&Uuid::from_u128(raw).to_string()));
            }
        }
        let agg = qa_at_generation(degraded(), u64::MAX);
        assert_eq!(
            format!("{agg:?}"),
            format!("AccountCloudConnection(generation={})", u64::MAX)
        );
        // Mọi lỗi: public_code duy nhất, Display/Debug không lộ lý do.
        let errors = [
            CloudConnectionError::InvalidPolicy,
            CloudConnectionError::ClockRollback,
            CloudConnectionError::SnapshotMismatch,
            CloudConnectionError::AccountNotActive,
            CloudConnectionError::AccountStateUnknown,
            CloudConnectionError::AccountRestricted,
            CloudConnectionError::RestrictionUnknown,
            CloudConnectionError::DeviceNotPrimary,
            CloudConnectionError::DeviceNotTrusted,
            CloudConnectionError::DeviceUnavailable,
            CloudConnectionError::DeviceUnknown,
            CloudConnectionError::OperationConflict,
            CloudConnectionError::AssertionMismatch,
            CloudConnectionError::AssertionWindowTooLong,
            CloudConnectionError::AssertionOutsideValidityWindow,
            CloudConnectionError::EvidenceMismatch,
            CloudConnectionError::EvidenceWindowTooLong,
            CloudConnectionError::EvidenceOutsideValidityWindow,
            CloudConnectionError::GrantMismatch,
            CloudConnectionError::ObligationsMismatch,
            CloudConnectionError::GrantMethodNotAllowed,
            CloudConnectionError::GrantWindowTooLong,
            CloudConnectionError::GrantOutsideValidityWindow,
            CloudConnectionError::UnsupportedProvider,
            CloudConnectionError::UnknownHealthConclusion,
            CloudConnectionError::InvalidPhase,
            CloudConnectionError::Overflow,
            CloudConnectionError::InvalidRecord,
        ];
        assert_eq!(errors.len(), 28);
        for error in errors {
            assert_eq!(error.public_code(), "cloud.connection_not_available");
            assert_eq!(format!("{error}"), "cloud connection not available");
            assert_eq!(format!("{error:?}"), "CloudConnectionError(..)");
        }
        // Getter ảnh chụp/khẳng định/bằng chứng exact từng trục.
        let snapshot = primary_snapshot();
        assert_eq!(snapshot.account_id(), owner());
        assert_eq!(snapshot.account_state(), AccountState::Active);
        assert_eq!(snapshot.device_id(), Some(primary()));
        assert_eq!(snapshot.device_trust(), DeviceTrustState::TrustedPrimary);
        assert_eq!(snapshot.restriction(), AccountRestriction::None);
        let assertion = assertion(op(231), 7, 1000);
        assert_eq!(assertion.account_id(), owner());
        assert_eq!(assertion.device_id(), primary());
        assert_eq!(assertion.cloud_connection_id(), cloud());
        assert_eq!(assertion.storage_connection_id(), storage());
        assert_eq!(assertion.provider(), CloudProvider::GoogleDrive);
        assert_eq!(assertion.provider_account_ref(), provider_ref());
        assert_eq!(assertion.oauth_scope_binding(), scope());
        assert_eq!(assertion.operation_id(), op(231));
        assert_eq!(assertion.expected_generation(), 7);
        assert_eq!(assertion.observed_at(), at(1000));
        assert_eq!(assertion.valid_until(), at(1100));
        let evidence = health_evidence(op(232), 7, BrokerHealthConclusion::RefreshFailing, 1000);
        assert_eq!(evidence.account_id(), owner());
        assert_eq!(evidence.cloud_connection_id(), cloud());
        assert_eq!(evidence.storage_connection_id(), storage());
        assert_eq!(evidence.provider(), CloudProvider::GoogleDrive);
        assert_eq!(evidence.provider_account_ref(), provider_ref());
        assert_eq!(evidence.oauth_scope_binding(), scope());
        assert_eq!(evidence.operation_id(), op(232));
        assert_eq!(evidence.expected_generation(), 7);
        assert_eq!(
            evidence.conclusion(),
            BrokerHealthConclusion::RefreshFailing
        );
        assert_eq!(evidence.observed_at(), at(1000));
        assert_eq!(evidence.valid_until(), at(1100));
    }
    #[test]
    fn disconnect_restriction_initiator_axis_enforced_at_consume() {
        // Part A: grant mint trước hạn chế (restriction None lúc
        // mint, helper `grant`) trình tiêu thụ khi đang chờ đổi
        // email/khóa: phía khởi tạo bị chặn kể cả thử lại exact,
        // thiết bị chính khác qua, khóa chặn mọi presenter, từ chối
        // không đổi trạng thái/generation/mốc sự kiện và không tiêu
        // hao định danh; tạo/kết nối lại không nới.
        let pending =
            |initiator| AccountRestriction::PendingEmailChangeWithoutOldEmail { initiator };
        let locked = |initiator| AccountRestriction::Locked {
            pending_email_change_initiator: initiator,
        };
        let snap = |restriction| {
            snapshot_with(
                owner(),
                AccountState::Active,
                Some(primary()),
                DeviceTrustState::TrustedPrimary,
                restriction,
            )
        };
        let state_of =
            |agg: &AccountCloudConnection| (agg.state(), agg.generation(), agg.last_event_at());

        // Initiator = presenter (máy chính): AccountRestricted,
        // không mutate; cùng định danh trình lại khi hết hạn chế
        // thì ngắt được (định danh chưa bị tiêu hao).
        let mut agg = created();
        let before = state_of(&agg);
        assert_eq!(
            agg.disconnect(
                op(2),
                &snap(pending(RestrictionInitiator::Known(Some(primary())))),
                grant(op(2), 1010),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1010),
            ),
            Err(CloudConnectionError::AccountRestricted)
        );
        assert_eq!(state_of(&agg), before);
        assert_eq!(
            agg.disconnect(
                op(2),
                &primary_snapshot(),
                grant(op(2), 1020),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            ),
            Ok(CloudConnectionOutcome::Applied {
                effects: disconnect_effects(),
            })
        );

        // Presenter khác phía khởi tạo (initiator thiết bị khác,
        // hoặc khóa khôi phục máy lạ Known(None)): ngắt qua.
        for initiator in [
            RestrictionInitiator::Known(Some(secondary())),
            RestrictionInitiator::Known(None),
        ] {
            let mut agg = created();
            assert_eq!(
                agg.disconnect(
                    op(2),
                    &snap(pending(initiator)),
                    grant(op(2), 1010),
                    presenter_session_binding(),
                    policy(),
                    sensitive_policy(),
                    at(1010),
                ),
                Ok(CloudConnectionOutcome::Applied {
                    effects: disconnect_effects(),
                }),
                "{initiator:?}"
            );
        }

        // Initiator Unknown/restriction Unknown fail-closed; khóa
        // (thuần, kèm trục chờ phía khởi tạo hay thiết bị khác) chặn
        // ngắt mọi presenter. Không mutate.
        for (restriction, expected) in [
            (
                pending(RestrictionInitiator::Unknown),
                CloudConnectionError::AccountRestricted,
            ),
            (
                AccountRestriction::Unknown,
                CloudConnectionError::RestrictionUnknown,
            ),
            (
                locked(Some(RestrictionInitiator::Known(Some(primary())))),
                CloudConnectionError::AccountRestricted,
            ),
            (
                locked(Some(RestrictionInitiator::Known(Some(secondary())))),
                CloudConnectionError::AccountRestricted,
            ),
            (locked(None), CloudConnectionError::AccountRestricted),
        ] {
            let mut agg = created();
            let before = state_of(&agg);
            assert_eq!(
                agg.disconnect(
                    op(2),
                    &snap(restriction),
                    grant(op(2), 1010),
                    presenter_session_binding(),
                    policy(),
                    sensitive_policy(),
                    at(1010),
                ),
                Err(expected),
                "{restriction:?}"
            );
            assert_eq!(state_of(&agg), before);
        }

        // Thử lại exact còn là thao tác cuối: trục khởi tạo áp cả
        // cho AlreadyApplied.
        let mut agg = disconnected();
        let before = state_of(&agg);
        for (restriction, expected) in [
            (
                pending(RestrictionInitiator::Known(Some(primary()))),
                Err(CloudConnectionError::AccountRestricted),
            ),
            (
                pending(RestrictionInitiator::Unknown),
                Err(CloudConnectionError::AccountRestricted),
            ),
            (
                locked(Some(RestrictionInitiator::Known(Some(primary())))),
                Err(CloudConnectionError::AccountRestricted),
            ),
            (
                pending(RestrictionInitiator::Known(Some(secondary()))),
                Ok(CloudConnectionOutcome::AlreadyApplied),
            ),
            (
                pending(RestrictionInitiator::Known(None)),
                Ok(CloudConnectionOutcome::AlreadyApplied),
            ),
            (
                AccountRestriction::None,
                Ok(CloudConnectionOutcome::AlreadyApplied),
            ),
        ] {
            assert_eq!(
                agg.disconnect(
                    op(2),
                    &snap(restriction),
                    grant(op(2), 1020),
                    presenter_session_binding(),
                    policy(),
                    sensitive_policy(),
                    at(1020),
                ),
                expected,
                "{restriction:?}"
            );
            assert_eq!(state_of(&agg), before);
        }

        // Không nới tạo/kết nối lại: chờ do thiết bị khác khởi tạo
        // vẫn chặn thô cả hai đường.
        assert_eq!(
            AccountCloudConnection::create(
                op(1),
                &snap(pending(RestrictionInitiator::Known(Some(secondary())))),
                assertion(op(1), 0, 1000),
                policy(),
                at(1000),
            )
            .err(),
            Some(CloudConnectionError::AccountRestricted)
        );
        let mut agg = disconnected();
        let generation = agg.generation();
        assert_eq!(
            agg.reconnect(
                op(3),
                &snap(pending(RestrictionInitiator::Known(Some(secondary())))),
                assertion(op(3), generation, 1020),
                policy(),
                at(1020),
            ),
            Err(CloudConnectionError::AccountRestricted)
        );
        assert_eq!(state_of(&agg), before);
    }

    #[test]
    fn disconnect_restriction_presenter_is_grant_device_qa() {
        // QA Part A bổ sung: presenter lúc tiêu thụ là thiết bị
        // trên grant, không phải thiết bị trong ảnh chụp. Grant
        // thiết bị phụ + ảnh chụp máy chính: initiator là thiết bị
        // phụ (grant) thì AccountRestricted trước gắn kết;
        // initiator là máy chính (ảnh chụp) thì trục khởi tạo qua
        // và gắn kết chặn GrantMismatch. Cả hai từ chối không
        // mutate/không tiêu hao định danh. Thử lại exact bị từ chối
        // vì hạn chế không phá bản ghi thao tác cuối.
        let pending =
            |initiator| AccountRestriction::PendingEmailChangeWithoutOldEmail { initiator };
        let snap = |restriction| {
            snapshot_with(
                owner(),
                AccountState::Active,
                Some(primary()),
                DeviceTrustState::TrustedPrimary,
                restriction,
            )
        };
        let secondary_grant = |now| {
            grant_axes(
                op(2),
                owner(),
                secondary(),
                SensitiveAction::DisconnectCloud {
                    connection: cloud(),
                },
                ReauthenticationMethod::VaultPassword,
                now,
                now + 100,
            )
        };
        let state_of =
            |agg: &AccountCloudConnection| (agg.state(), agg.generation(), agg.last_event_at());

        let mut agg = created();
        let before = state_of(&agg);
        assert_eq!(
            agg.disconnect(
                op(2),
                &snap(pending(RestrictionInitiator::Known(Some(secondary())))),
                secondary_grant(1010),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1010),
            ),
            Err(CloudConnectionError::AccountRestricted)
        );
        assert_eq!(state_of(&agg), before);
        assert_eq!(
            agg.disconnect(
                op(2),
                &snap(pending(RestrictionInitiator::Known(Some(primary())))),
                secondary_grant(1020),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1020),
            ),
            Err(CloudConnectionError::GrantMismatch)
        );
        assert_eq!(state_of(&agg), before);
        assert_eq!(
            agg.disconnect(
                op(2),
                &primary_snapshot(),
                grant(op(2), 1030),
                presenter_session_binding(),
                policy(),
                sensitive_policy(),
                at(1030),
            ),
            Ok(CloudConnectionOutcome::Applied {
                effects: disconnect_effects(),
            })
        );

        // Thử lại exact: khóa thuần/restriction Unknown cũng chặn
        // AlreadyApplied, và sau các từ chối đó thử lại sạch vẫn
        // AlreadyApplied (bản ghi thao tác cuối nguyên vẹn).
        let mut agg = disconnected();
        let before = state_of(&agg);
        for (restriction, expected) in [
            (
                AccountRestriction::Locked {
                    pending_email_change_initiator: None,
                },
                Err(CloudConnectionError::AccountRestricted),
            ),
            (
                AccountRestriction::Unknown,
                Err(CloudConnectionError::RestrictionUnknown),
            ),
            (
                AccountRestriction::None,
                Ok(CloudConnectionOutcome::AlreadyApplied),
            ),
        ] {
            assert_eq!(
                agg.disconnect(
                    op(2),
                    &snap(restriction),
                    grant(op(2), 1020),
                    presenter_session_binding(),
                    policy(),
                    sensitive_policy(),
                    at(1020),
                ),
                expected,
                "{restriction:?}"
            );
            assert_eq!(state_of(&agg), before);
        }
    }
}
