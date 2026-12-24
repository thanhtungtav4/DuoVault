//! Cấu hình space FR-04 và đổi cấu hình (hợp FR-06, FR-08, FR-09a,
//! FR-10, FR-14, §4.4, §11).
//!
//! Phạm vi đóng của module này là **giá trị cấu hình** và aggregate giữ
//! cấu hình hiện tại của một space: quyền thành viên
//! ([`MemberPermissions`]), chế độ truy cập ([`AccessMode`]), thời hạn
//! tùy chọn ([`SpaceExpiry`]), watermark, cache phía thành viên và
//! chính sách thiết bị lạ ([`UnknownDevicePolicy`]). Phần chế độ xóa
//! của FR-04 **đã ở vòng đời** ([`crate::lifecycle`]:
//! `change_delete_mode` với cổng nhạy cảm riêng `ChangeDeleteMode`);
//! vòng đời là nguồn sự thật duy nhất của chế độ xóa nên aggregate cấu
//! hình **không sao chép** `delete_mode` vào [`SpaceConfig`], tập
//! trường đã đổi hay hiệu ứng của module này.
//!
//! **`policy_version` duy nhất do vòng đời/hàng space sở hữu**; aggregate
//! cấu hình không lưu `policy_version`. Ảnh chụp và bằng chứng ủy quyền
//! mang `policy_version` hiện tại đọc từ vòng đời/hàng space. Tạo mới:
//! `policy_version` khởi đầu 1 do vòng đời/hàng space sở hữu,
//! `generation` của bản ghi cấu hình là 1. Đổi cấu hình thật qua
//! `SpaceConfiguration::change_configuration` trần (`pub(crate)`,
//! chỉ nội bộ crate) phát hiệu ứng
//! [`SpaceConfigEffect::AdvanceSpacePolicyVersion`] với
//! `from` = `policy_version` hiện tại, `to` = `from + 1` (checked,
//! không wrap); đường wiring tương lai phải dùng composite **năm
//! aggregate**
//! [`SpaceConfiguration::change_configuration_with_lifecycle_audit_and_ledgers`]
//! (cấu hình + vòng đời + sổ audit + sổ khử trùng lặp space + sổ
//! khử trùng lặp tài khoản của chủ), tự thực thi advance đó trên
//! vòng đời, append đúng một entry audit `ConfigurationChanged`
//! và ghi đúng một mục ở mỗi sổ (`Change` phía space,
//! `ChangeSpaceConfiguration` họ `Sensitive` phía tài khoản)
//! trong cùng lần gọi — mọi kiểm tra (thẩm quyền cấu hình trước
//! tra cứu hai sổ; đồng hồ/pha `Open`/trần làn thường của đích ở
//! đường tươi) xong trước mutation đầu tiên qua plan/commit nội
//! bộ của từng aggregate, commit tất cả vô điều kiện, lỗi là
//! nguyên trạng cả năm — và rút hiệu ứng `RecordAudit` + Advance
//! khỏi kết cục để
//! không thực thi hai lần. Composite năm aggregate là đường `pub`
//! duy nhất ngoài crate để đổi cấu hình; trần và composite hai
//! aggregate `change_configuration_with_lifecycle` đều
//! `pub(crate)`, không còn đường `pub` để tầng gọi tự
//! advance/append/record hay gọi trần. Cả năm bản ghi vẫn phải ghi
//! trong **cùng giao dịch**/CAS `generation` (hàng rào lease),
//! lệch là rollback toàn bộ. Đề xuất bằng cấu hình hiện tại là
//! `NoChange`: vẫn ghi thao tác cuối (kết cục
//! `resulting_policy_version` = `policy_version` hiện tại), tăng
//! `generation` (mọi lần ghi bản ghi đều tăng `generation` cho CAS)
//! và ghi mục `NoChangeRecorded` ở cả hai sổ, nhưng không advance
//! `policy_version`, không audit, không thông báo, không vô hiệu
//! lease, không hủy lời mời.
//!
//! Ngoài phạm vi, cố ý không có ở đây: cloud/provider/quota/giá
//! (O11/O12 chưa chốt), giới hạn/TTL cache (đề xuất FR-09a chưa chốt),
//! bí danh watermark, khóa chụp màn hình (vòng đời/thiết bị), DB/HTTP/
//! push thật và mọi vật liệu mật mã. Không hằng số mặc định nào cho cấu
//! hình: aggregate và [`SpaceConfig`] không có `Default`; tầng tạo
//! space preselect các mặc định của spec ở tầng tạo (giao diện/tầng
//! gọi) rồi truyền tường minh mọi lựa chọn vào domain, domain không
//! tự nhúng mặc định thay chủ.
//!
//! ```compile_fail
//! use duovault_domain::space_config::SpaceConfig;
//! let _config = SpaceConfig::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_config::SpaceConfiguration;
//! let _aggregate = SpaceConfiguration::default();
//! ```
//!
//! Bằng chứng không `Clone` (dùng đúng một lần xét):
//!
//! ```compile_fail
//! use duovault_domain::space_config::ConfigurationReauthenticationEvidence;
//! fn clone_it(evidence: ConfigurationReauthenticationEvidence) {
//!     let _copy = evidence.clone();
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_config::ConfigureAuthorizationEvidence;
//! fn clone_it(evidence: ConfigureAuthorizationEvidence) {
//!     let _copy = evidence.clone();
//! }
//! ```
//!
//! # Bất biến phía tầng gọi
//!
//! - **Tạo space không tự cấp quyền tạo**: [`SpaceConfiguration::create`]
//!   chỉ dựng aggregate từ cấu hình hợp lệ. Trước đó tầng gọi phải qua
//!   xét quota sở hữu (ownership admission), sẵn sàng cloud của chủ, và
//!   tạo space + vòng đời ([`crate::lifecycle::SpaceLifecycle`], sở hữu
//!   `policy_version` khởi đầu 1 và chế độ xóa) + ô lời mời + bản ghi
//!   cấu hình này trong **một giao dịch nguyên tử**; lỗi ở bất kỳ phần
//!   nào thì không phần nào được ghi.
//! - **Ảnh chụp và bằng chứng suy từ CSDL/server, không từ request**:
//!   [`SpaceConfigurationSnapshot`] (chủ/thành viên kỳ vọng, trạng thái
//!   tài khoản/tư cách/thiết bị, epoch, `policy_version`, mốc thành viên
//!   tham gia, hạn chế tài khoản của chủ) đọc trong cùng giao dịch/CAS
//!   với lần ghi. Hạn chế đó domain tự xét lại tại điểm tiêu thụ theo
//!   bảng phân loại `ChangeSpaceConfiguration` (lớp
//!   `InitiatorBlocked`: chờ đổi email mất email cũ chỉ chặn phía khởi
//!   tạo, presenter là thiết bị ảnh chụp; khóa phòng thủ và hạn chế
//!   `Unknown` chặn mọi presenter), phủ đường tươi, `NoChange` và thử
//!   lại exact qua cùng một điểm kiểm thẩm quyền, deny nguyên trạng
//!   mọi aggregate/audit/hai sổ và gộp vào lỗi sẵn có cùng
//!   `public_code` generic. Giá trị hạn chế vẫn là khẳng định
//!   server-asserted của tầng gọi: nguồn suy phía app vẫn là residual
//!   wiring, ảnh chụp không sealed, không tuyên bố đóng forge. Epoch,
//!   thành viên kỳ vọng và mốc thành viên tham gia neo ở ảnh chụp vòng
//!   đời;
//!   bằng chứng ủy quyền mang cùng epoch/thành viên kỳ vọng/mốc tham
//!   gia đó và domain đối chiếu chéo ảnh chụp ↔ bằng chứng (kèm
//!   space/chủ thể/thiết bị/`policy_version`/định danh thao tác/cấu
//!   hình đề xuất), hai nguồn của tầng gọi lệch nhau là từ chối
//!   fail-closed. Thao tác mới mà `policy_version` ảnh chụp thấp hơn
//!   kết cục thao tác cuối đã ghi là ảnh chụp stale/rollback, cũng bị
//!   từ chối (`policy_version` đơn điệu; tiến thêm ngoài cấu hình vẫn
//!   hợp lệ).
//!   [`ConfigureAuthorizationEvidence`] chỉ được mint qua
//!   [`crate::lifecycle::SpaceLifecycle::authorize_configuration`],
//!   tự kiểm [`crate::lifecycle::SpaceLifecycle::authorize_action`]
//!   với [`crate::permission::Action::RevokeOrConfigure`] trên ảnh
//!   chụp vòng đời đầy đủ hiện tại rồi mới mint (constructor vẫn
//!   `pub(crate)`, tripwire dưới giữ nguyên), trong cùng giao dịch,
//!   gắn đúng [`SpaceConfigOperationId`] của thao tác này và
//!   fingerprint là chính [`SpaceConfig`] đề xuất (so equality); cấm
//!   mint trước rồi dùng cho space/thiết bị/`policy_version`/thao tác/
//!   cấu hình đề xuất khác.
//! - **Cổng xác thực lại §4.4**: mọi lần đổi cấu hình qua composite
//!   (kể cả `NoChange` và
//!   thử lại) bắt buộc kèm [`ConfigurationReauthenticationEvidence`]
//!   không `Clone`, gắn space/chủ thể/thiết bị, định danh thao tác này
//!   và fingerprint cấu hình đề xuất, trong cửa sổ
//!   `observed_at <= now < valid_until` với `valid_until > observed_at`
//!   và `observed_at` không trước mốc sự kiện cuối đã ghi (cả hai bằng
//!   chứng: quan sát trước thao tác trung gian là bằng chứng trạng
//!   thái cũ, phát lại bị chặn kể cả cửa sổ còn dài). Độ dài cửa sổ cả
//!   hai bằng chứng bị trần đóng 300 giây từ [`crate::cto_policy`]
//!   kiểm tại điểm tiêu thụ (không trường policy): ủy quyền
//!   [`crate::cto_policy::AUTH_ASSERTION_WINDOW_SECS`], xác thực lại
//!   [`crate::cto_policy::REAUTHENTICATION_WINDOW_SECS`]; thứ tự kiểm
//!   gắn kết lệch trước, rồi độ dài cửa sổ, rồi độ tươi, kể cả ở thử
//!   lại exact. `create` không mang bằng chứng nên không đổi.
//!   Chỉ mint qua chuyển đổi tiêu hao grant
//!   [`crate::sensitive_action::SensitiveActionGrant::into_configuration_evidence`]
//!   sau khi cổng thao tác nhạy cảm ([`crate::sensitive_action`]) với
//!   `ChangeSpaceConfiguration` đúng space đã qua — máy chính + mật
//!   khẩu két/sinh trắc — trong cùng giao dịch; định danh thao tác
//!   cấu hình suy từ UUID grant và tầng gọi tiêu hao
//!   [`crate::ids::SensitiveOperationId`] nguyên tử trong giao dịch
//!   đó (sổ grant là residual wiring). Fingerprint `proposed` do tầng
//!   gọi trình tại chuyển đổi và gắn kết grant mờ không chứng minh
//!   cấu hình đề xuất đó — residual kỷ luật call-site, không tuyên bố
//!   đóng forge. Tự thân cả hai bằng chứng chỉ là biên nhận gắn kết;
//!   domain vẫn tự kiểm chủ hiện tại, thiết bị chính, mọi trạng thái
//!   fail-closed trên ảnh chụp của chính nó và đối chiếu chéo mọi
//!   trường gắn kết giữa ảnh chụp, hai bằng chứng và tham số thao tác.
//! - **CAS năm hàng rào**: ghi bản ghi
//!   ([`SpaceConfiguration::to_record`]) bằng CAS trên `generation` của
//!   bản ghi cấu hình, bản ghi vòng đời, sổ audit và cả hai sổ khử
//!   trùng lặp bằng CAS `generation` của từng bản ghi; outbox thông báo,
//!   hàng rào lease sau advance `policy_version` (composite năm
//!   aggregate đã thực thi advance + append audit + record hai sổ trong
//!   domain và rút hiệu ứng `RecordAudit`/Advance khỏi kết cục;
//!   trần/composite hai aggregate `pub(crate)` còn phát các hiệu
//!   ứng đó cho consumer nội bộ crate), hủy lời mời đang chờ
//!   ([`SpaceConfigEffect::InvalidatePendingInvite`]) và đồng bộ các
//!   bản sao cấu hình ở aggregate khác (chẳng hạn quyền/chế độ/hạn
//!   trong ảnh chụp lease) phải cùng giao dịch đó, hiệu ứng còn lại
//!   thực thi đúng một lần. Lệch một nơi là cấu hình hai nguồn sự
//!   thật. Residual wiring còn lại: đích directive/notify, tiêu thụ
//!   grant nguyên tử, nguồn suy account/restriction cho ảnh chụp
//!   (domain đã tự xét bảng phân loại hạn chế tại consume trên giá
//!   trị được trình; suy giá trị thật phía app chưa có), hằng
//!   rate-limit CTO — HTTP/wiring app vẫn BLOCK, slice này chỉ là
//!   tiền điều kiện domain.
//! - **Thông báo enqueue trước lần xem kế tiếp, người nhận chốt tại
//!   thời điểm sự kiện**: hiệu ứng
//!   [`SpaceConfigEffect::NotifyMemberBeforeNextView`] chỉ mang vai trò
//!   phía kia; outbox phải enqueue trong cùng giao dịch, trước khi
//!   thành viên có thể xem lần kế tiếp, chốt tài khoản thành viên cụ
//!   thể tại thời điểm sự kiện và dispatch đúng tài khoản đã chốt,
//!   không suy lại từ thành viên hiện tại lúc gửi. Hiệu ứng audit
//!   trần chỉ mang loại sự kiện + tập trường đã đổi; composite năm
//!   aggregate tự mint khẳng định append trong domain (nguồn
//!   `Config(operation_id)`, actor `Account(owner)`,
//!   `occurred_at = now`) và append vào sổ nhật ký
//!   [`crate::space_audit_log::SpaceAuditLog`] (§11) trong cùng lần
//!   gọi, tầng gọi không bổ sung trục audit nào. `SpaceCreated` là
//!   entry sequence 1 qua append thường trong giao dịch tạo space
//!   (genesis sổ nguyên tử cùng giao dịch đó); `create` không mang
//!   `SpaceConfigOperationId` nên tầng gọi mint đúng một định danh
//!   nguồn cho giao dịch tạo (xem doc [`crate::space_audit_log`]).
//! - **Lời mời đang chờ**: mọi thay đổi thật khi chưa có thành viên
//!   (`expected_member` là `None`) phát
//!   [`SpaceConfigEffect::InvalidatePendingInvite`]: tầng gọi hủy ô lời
//!   mời đang chờ (nếu có) trong cùng giao dịch, chủ phát lại lời mời
//!   theo điều khoản cấu hình mới; đã có thành viên hoặc `NoChange`
//!   thì không phát hiệu ứng này.
//! - **Thử lại**: cùng [`SpaceConfigOperationId`] + chủ thể + thiết bị +
//!   cấu hình đề xuất ngay sau thao tác cuối nhận lại kết cục đã ghi,
//!   không phát lại hiệu ứng/append/record, không bị chặn bởi đầy
//!   trần/đồng hồ đích, nhưng vẫn phải qua kiểm thẩm quyền + cả hai
//!   bằng chứng tươi như lần đầu, `policy_version` trên ảnh
//!   chụp/bằng chứng phải bằng đúng `resulting_policy_version` đã
//!   ghi (cả `Applied` lẫn `NoChange`), tra cứu **cả hai** sổ khử
//!   trùng lặp phải `ExactRetry` khớp kết cục +
//!   `recorded_at` mục mỗi sổ bằng đúng `recorded_at` thao tác
//!   cuối cấu hình + fingerprint exact (sổ space thêm
//!   `resulting_generation == generation` hiện tại, sổ tài khoản
//!   `resulting_generation == None`), và entry audit cùng UUID còn theo
//!   dõi phải exact (vắng do purge được phép ở `Applied`; có
//!   entry ở `NoChange` là xung đột); khác bất kỳ trục nào là
//!   xung đột fail-closed, cấm heal đích còn thiếu. Cùng định
//!   danh khác tham số là xung đột. Định danh cũ không còn là
//!   thao tác cuối nhưng đã có trong một sổ khử trùng lặp (A-B-A)
//!   là xung đột nguyên trạng — hai sổ là nơi khử trùng lặp
//!   **vĩnh viễn**, chỉ tra cứu `Unseen` ở cả hai mới đi đường
//!   tươi; divergence một sổ `ExactRetry`/`Conflict` một sổ
//!   `Unseen` cũng xung đột, cấm heal. Đồng hồ cấu hình không lùi: `now` trước mốc sự kiện cuối
//!   cấu hình bị từ chối kể cả khi thử lại (đồng hồ đích thì không
//!   chặn thử lại exact).
//! - **Hạn suy ra, không tự đoán**: hạn space lấy từ
//!   [`SpaceConfig::expiry_deadline`]/[`SpaceConfig::invite_deadline_mode`],
//!   không tự cộng duration ở tầng gọi. Chế độ
//!   [`AccessMode::TimeLimited`] đếm từ lúc tham gia mà thành viên chưa
//!   tham gia thì chưa có deadline: tầng gọi **không** cấp lease
//!   `TimeLimited` khi deadline là `None` (fail-closed ở ảnh chụp
//!   lease), và lời mời dùng [`InviteDeadlineMode::FromJoin`].
//! - **Lỗi generic, rate-limit**: ra ngoài chỉ trả
//!   [`SpaceConfigError::public_code`] duy nhất; cấm đưa `Display`/
//!   `Debug` của lỗi/aggregate/bản ghi/ảnh chụp/bằng chứng ra API hay
//!   log (đã che). Endpoint đổi cấu hình phải rate-limit như mọi
//!   endpoint nhạy cảm.
//! - Aggregate/bản ghi không `Clone`/cache qua request; dựng lại bằng
//!   `SpaceConfiguration::rehydrate` đối chiếu hàng rào kỳ vọng độc
//!   lập từ hàng space (space/chủ/`generation`, không có
//!   `policy_version` vì cấu hình không sở hữu nó). Chuyển chủ (FR-15)
//!   phải cập nhật chủ của bản ghi cấu hình trong cùng giao dịch
//!   commit, tăng `generation` cho CAS nhưng không đổi cấu hình/thao
//!   tác cuối/mốc sự kiện; `policy_version` vòng đời tự tăng ngoài cấu
//!   hình theo đường chuyển chủ của vòng đời. Thao tác cuối do chủ cũ
//!   thực hiện vẫn hợp lệ khi dựng lại, nhưng thử lại nó sau chuyển chủ
//!   sẽ lệch `policy_version` kết cục đã ghi nên bị từ chối fail-closed.
//!
//! Đích tiêu thụ khử trùng lặp: sổ
//! [`crate::space_operation_ledger::SpaceOperationLedger`] của
//! space, khóa `(space_id, operation UUID)`, **và** sổ
//! [`crate::operation_ledger::AccountOperationLedger`] của chủ,
//! khóa `(account_id, operation UUID)` — genesis cấu hình là mục
//! sequence 1 của sổ space trong bundle tạo space, đổi cấu hình
//! kể cả `NoChange` đều ghi mục `Change` phía space và mục họ
//! `Sensitive`/`ChangeSpaceConfiguration` phía tài khoản
//! (`Applied`/`NoChangeRecorded` theo kế hoạch,
//! `resulting_generation = None` phía tài khoản) qua composite
//! năm aggregate trong cùng lần gọi (khẳng định tra cứu/ghi mint
//! trong domain, trục suy từ aggregate, **một** fingerprint ý
//! định duy nhất dùng chung hai sổ do tầng gọi trình khác 0, ràng
//! buộc siêu tập trục gồm `account_id` + trục `Sensitive` —
//! domain không băm, residual kỷ luật call-site ở doc composite).
//! Ma trận sổ space không đổi vì đích này; ma trận sổ tài khoản
//! chỉ thêm đúng cặp (`ChangeSpaceConfiguration`,
//! `NoChangeRecorded`).
//!
//! Đích tiêu thụ chỉ thị thiết bị: hiệu ứng trần
//! [`SpaceConfigEffect::ClearMemberCacheOnNextConnect`] ghi vào
//! sổ [`crate::device_directive::DeviceDirectiveLedger`] của tài
//! khoản thành viên trong cùng giao dịch phát hiệu ứng (nguyên
//! nhân `CacheDisabled`), đích từng thiết bị của thành viên chốt
//! tại thời điểm sự kiện; sổ đó sở hữu giao/ack xóa cache.
//! [`SpaceConfigEffect::NotifyMemberBeforeNextView`] không vào sổ
//! đó (thông báo cấu hình trước lần xem chờ Smith). Module này
//! không đổi hành vi/API vì đích đó.
//!
//! # Điểm chờ Smith, đóng fail-closed
//!
//! - Thông báo thành viên: FR-04 liệt kê quyền/chế độ truy cập/thời
//!   hạn/watermark (chế độ xóa thông báo qua đường vòng đời). Module
//!   này đóng an toàn hơn: **mọi** thay đổi thật khi đã có thành viên
//!   đều phát [`SpaceConfigEffect::NotifyMemberBeforeNextView`], kể cả
//!   đổi chính sách thiết bị lạ và bật/tắt cache, chờ Smith chốt tập
//!   hẹp hơn. Tắt cache (`true -> false`) còn phát
//!   [`SpaceConfigEffect::ClearMemberCacheOnNextConnect`].
//! - Đổi thời hạn sau khi đã tới hạn không hồi sinh space: nếu deadline
//!   hiện tại đã `<= now` mà đề xuất sửa phần thời hạn (kéo dài, rút
//!   ngắn, bỏ hạn, đổi mốc đếm hay hành vi) thì bị từ chối
//!   (`ExtensionAfterExpiry`); gia hạn đi qua đường vòng đời
//!   ([`crate::lifecycle`]) chứ không qua đổi cấu hình. Riêng đề xuất
//!   [`AccessMode::TimeLimited`] mà deadline tính được đã `<= now` bị
//!   từ chối kể cả khi phần thời hạn không đổi (đổi trường khác hay đề
//!   xuất bằng cấu hình hiện tại): space giới hạn thời gian đã tới hạn
//!   không đổi cấu hình qua đường này nữa. Đổi trường khác giữ nguyên
//!   thời hạn ở chế độ không phải `TimeLimited` vẫn được xét bình
//!   thường (ủy quyền vòng đời vẫn là cổng trước đó).
//! - Đổi mốc đếm thời hạn ([`ExpiryStart`]) sau khi thành viên đã tham
//!   gia bị từ chối chờ Smith; bỏ hạn rồi thêm lại sau khi đã tham gia
//!   thì thời hạn mới chỉ được đếm từ lúc tham gia
//!   ([`ExpiryStart::FromJoin`]), đếm từ lúc tạo
//!   ([`ExpiryStart::FromCreation`]) bị chặn fail-closed chờ Smith, nên
//!   đường hai bước bỏ-rồi-thêm không lách được cổng đổi mốc đếm. Đổi
//!   duration/hành vi trước hạn được phép và deadline tính lại từ mốc
//!   gốc (tạo space hoặc tham gia). Đề xuất mà deadline tính lại đã
//!   `<= now` bị từ chối: hết hạn ngay tại chỗ, nhất là với hành vi xóa
//!   space, không được đi vòng qua cổng xóa/hết hạn của vòng đời.
//!
//! # Tripwire visibility `rehydrate`/`from_storage` đã thu hẹp
//!
//! `SpaceExpiry::from_storage` (arity 3),
//! `SpaceConfig::from_storage` (arity 6),
//! `SpaceConfigurationRecord::from_storage` (arity 7),
//! `SpaceConfiguration::rehydrate` (arity 3)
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
//! use duovault_domain::space_config::SpaceExpiry;
//! let _ = SpaceExpiry::from_storage(todo!(), todo!(), todo!());
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_config::SpaceConfig;
//! let _ = SpaceConfig::from_storage(
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(),
//! );
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_config::SpaceConfigurationRecord;
//! let _ = SpaceConfigurationRecord::from_storage(
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(),
//! );
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_config::SpaceConfiguration;
//! let _ = SpaceConfiguration::rehydrate(todo!(), todo!(), todo!());
//! ```
//!
//! # Tripwire visibility mint đã thu hẹp (đợt narrow 48 hàm, Tier C)
//!
//! `ConfigureAuthorizationEvidence::new`,
//! `ConfigurationReauthenticationEvidence::new`,
//! `ChangedFields::from_bits` đã thu xuống `pub(crate)`: caller hợp lệ
//! ngoài crate hiện không có; chỉ nội bộ domain (gồm domain test) gọi.
//! Không blanket-seal, không feature/re-export mở lại. Mỗi block
//! `compile_fail` dưới đây là một path-expression đúng tên hàm đó từ
//! crate ngoài (doctest là external crate nên bắt visibility): nếu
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
//! Residual: các constructor giá trị cấu hình khác vẫn `pub`; chỉ hai
//! evidence `new` và `ChangedFields::from_bits` đã thu.
//!
//! ```compile_fail
//! let _ = duovault_domain::space_config::ConfigureAuthorizationEvidence::new;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::space_config::ConfigurationReauthenticationEvidence::new;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::space_config::ChangedFields::from_bits;
//! ```
//!
//! # Tripwire visibility `change_configuration` trần/composite cũ/plan đã thu hẹp
//!
//! `SpaceConfiguration::change_configuration` trần (arity 6, không
//! kể receiver), composite hai aggregate
//! `change_configuration_with_lifecycle` (arity 7),
//! `plan_change_configuration` (arity 6),
//! `commit_change_configuration` (arity 1) và kiểu kế hoạch
//! `SpaceConfigChangePlan` đều `pub(crate)` opaque không `Clone`:
//! caller hợp lệ ngoài crate hiện không có (grep toàn repo),
//! composite năm aggregate
//! [`SpaceConfiguration::change_configuration_with_lifecycle_audit_and_ledgers`]
//! là đường `pub` duy nhất ngoài crate để đổi cấu hình, khẳng định
//! audit/sổ mint trong domain (constructor khẳng định vẫn
//! `pub(crate)`, tripwire ở doc module đích). Mỗi block
//! `compile_fail` dưới đây gọi đúng tên + arity đó từ crate ngoài
//! bằng `todo!()`; nó chỉ đỏ khi đúng tên/arity/receiver đó tái
//! xuất hiện gọi được từ ngoài crate. Disclaimer blindness ngắn:
//! doctest không phân biệt vắng mặt/private/`pub(crate)`/`cfg(test)`,
//! không chặn rename/arity khác/wrapper/trait method nơi khác và
//! không chứng minh không còn đường đổi cấu hình nào khác; mức thu
//! hẹp dựa vào visibility + review + grep inventory. Re-widen
//! protocol: chỉ mở lại `pub` khi adapter wiring thật có caller hợp
//! lệ ngoài crate, ghi rõ caller/lý do trong residual doc, gỡ/điều
//! chỉnh tripwire trong cùng thay đổi và cross-review; không mở vì
//! tiện test/fixture.
//!
//! ```compile_fail
//! use duovault_domain::space_config::SpaceConfiguration;
//! fn call(mut aggregate: SpaceConfiguration) {
//!     let _ = aggregate.change_configuration(
//!         todo!(), todo!(), todo!(), todo!(), todo!(), todo!(),
//!     );
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_config::SpaceConfiguration;
//! fn call(mut aggregate: SpaceConfiguration) {
//!     let _ = aggregate.change_configuration_with_lifecycle(
//!         todo!(), todo!(), todo!(), todo!(), todo!(), todo!(), todo!(),
//!     );
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_config::SpaceConfiguration;
//! fn call(aggregate: &SpaceConfiguration) {
//!     let _ = aggregate.plan_change_configuration(
//!         todo!(), todo!(), todo!(), todo!(), todo!(), todo!(),
//!     );
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_config::SpaceConfiguration;
//! fn call(mut aggregate: SpaceConfiguration) {
//!     let _ = aggregate.commit_change_configuration(todo!());
//! }
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::space_config::SpaceConfigChangePlan;
//! ```

use std::fmt;

use thiserror::Error;

use crate::ids::{AccountId, DeviceId, SpaceConfigOperationId, SpaceId};
use crate::invite::{InviteDeadlineMode, UnixSeconds};
use crate::lease::{AccessMode, AccountState, DeviceState, MembershipState, PolicyVersion};
use crate::lifecycle::{ExpiryBehavior, LifecycleError, RecordedOutcome, SpaceLifecycle};
use crate::operation_ledger::{
    AccountOperationLedger, AccountOperationLedgerError, OperationFamily,
    OperationIntentFingerprint, OperationKind, OperationLookupOutcome, OperationRecordedOutcome,
    OperationTarget, SensitiveOperationKind, SensitiveOperationTarget, SensitiveRecordedOutcome,
    VerifiedOperationRecordAssertion,
};
use crate::permission::{DeviceContext, MemberPermissions};
use crate::sensitive_action::{AccountRestriction, SensitiveAction, check_restriction_at_consume};
use crate::space::{Epoch, Role};
use crate::space_audit_log::{
    SpaceAuditActor, SpaceAuditKind, SpaceAuditLog, SpaceAuditLogError, SpaceAuditLogPhase,
    SpaceAuditOperationFingerprint, SpaceAuditSource, VerifiedSpaceAuditAppendAssertion,
};
use crate::space_operation_ledger::{
    SpaceConfigurationOperationKind, SpaceConfigurationRecordedOutcome, SpaceOperationFamily,
    SpaceOperationKind, SpaceOperationLedger, SpaceOperationLedgerError,
    SpaceOperationLookupAssertion, SpaceOperationLookupOutcome, SpaceOperationRecordedOutcome,
    SpaceOperationTarget, VerifiedSpaceOperationRecordAssertion,
};

const PUBLIC_CODE: &str = "space.configuration_not_available";

/// Chính sách khi thành viên xem từ thiết bị lạ/chưa được chủ biết
/// (FR-04). Tập đóng hai lựa chọn; không có lựa chọn "tự quyết theo
/// máy khách".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnknownDevicePolicy {
    /// Chặn xem từ thiết bị lạ.
    Block,
    /// Cảnh báo rồi cho phép.
    WarnAndAllow,
}

/// Mốc bắt đầu đếm thời hạn của space (FR-04).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExpiryStart {
    /// Đếm từ lúc thành viên tham gia: thời gian chờ lời mời không bị
    /// trừ, và trước khi tham gia thì chưa có deadline.
    FromJoin,
    /// Đếm từ lúc tạo space: deadline cố định ngay từ đầu và lời mời bị
    /// chặn trên bởi deadline đó.
    FromCreation,
}

/// Thời hạn của space: độ dài, mốc đếm và hành vi khi tới hạn.
///
/// Trường riêng tư; [`SpaceExpiry::new`] là đường dựng hợp lệ duy nhất
/// ngoài bản ghi lưu trữ (`SpaceExpiry::from_storage`, kiểm lại ở
/// `SpaceConfiguration::rehydrate`/[`SpaceConfiguration::create`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SpaceExpiry {
    duration_secs: i64,
    start: ExpiryStart,
    behavior: ExpiryBehavior,
}

impl SpaceExpiry {
    /// # Errors
    ///
    /// [`SpaceConfigError::InvalidConfiguration`] khi `duration_secs`
    /// không dương.
    pub fn new(
        duration_secs: i64,
        start: ExpiryStart,
        behavior: ExpiryBehavior,
    ) -> Result<Self, SpaceConfigError> {
        let expiry = Self::from_storage(duration_secs, start, behavior);
        expiry.validate()?;
        Ok(expiry)
    }

    /// Dựng từ một hàng CSDL mà chưa kiểm: tính hợp lệ kiểm ở
    /// `SpaceConfiguration::rehydrate`. Cấm dùng cho giá trị từ
    /// request.
    #[must_use]
    pub(crate) const fn from_storage(
        duration_secs: i64,
        start: ExpiryStart,
        behavior: ExpiryBehavior,
    ) -> Self {
        Self {
            duration_secs,
            start,
            behavior,
        }
    }

    fn validate(self) -> Result<(), SpaceConfigError> {
        if self.duration_secs <= 0 {
            return Err(SpaceConfigError::InvalidConfiguration);
        }
        Ok(())
    }

    /// Deadline tính checked từ mốc gốc đếm thời hạn.
    fn deadline_from(self, base: UnixSeconds) -> Result<UnixSeconds, SpaceConfigError> {
        base.get()
            .checked_add(self.duration_secs)
            .map(UnixSeconds::new)
            .ok_or(SpaceConfigError::Overflow)
    }

    #[must_use]
    pub const fn duration_secs(self) -> i64 {
        self.duration_secs
    }

    #[must_use]
    pub const fn start(self) -> ExpiryStart {
        self.start
    }

    #[must_use]
    pub const fn behavior(self) -> ExpiryBehavior {
        self.behavior
    }
}

/// Giá trị cấu hình đóng của một space (FR-04). Mọi trường tường minh,
/// không `Default`: lựa chọn nào chủ chưa chọn thì tầng gọi chưa được
/// dựng cấu hình thay chủ.
///
/// Nhất quán duy nhất ngoài từng trường: [`AccessMode::TimeLimited`]
/// bắt buộc có thời hạn; ngược lại thời hạn vẫn hợp lệ ở
/// [`AccessMode::Free`]/[`AccessMode::CoOnline`] (chủ đặt thêm hạn cho
/// space, FR-04). Không có trường chế độ xóa: phần đó của FR-04 đã ở
/// vòng đời (`change_delete_mode` + cổng nhạy cảm riêng), cấu hình
/// không sao chép để tránh hai nguồn sự thật.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpaceConfig {
    member_permissions: MemberPermissions,
    access_mode: AccessMode,
    expiry: Option<SpaceExpiry>,
    watermark_enabled: bool,
    cache_enabled: bool,
    unknown_device_policy: UnknownDevicePolicy,
}

impl SpaceConfig {
    /// # Errors
    ///
    /// [`SpaceConfigError::InvalidConfiguration`] khi thời hạn không
    /// dương hoặc chế độ giới hạn thời gian mà không có thời hạn.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        member_permissions: MemberPermissions,
        access_mode: AccessMode,
        expiry: Option<SpaceExpiry>,
        watermark_enabled: bool,
        cache_enabled: bool,
        unknown_device_policy: UnknownDevicePolicy,
    ) -> Result<Self, SpaceConfigError> {
        let config = Self::from_storage(
            member_permissions,
            access_mode,
            expiry,
            watermark_enabled,
            cache_enabled,
            unknown_device_policy,
        );
        config.validate()?;
        Ok(config)
    }

    /// Dựng từ một hàng CSDL mà chưa kiểm: tính hợp lệ kiểm ở
    /// `SpaceConfiguration::rehydrate` và mọi đường ghi. Cấm dùng cho
    /// giá trị từ request.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub(crate) const fn from_storage(
        member_permissions: MemberPermissions,
        access_mode: AccessMode,
        expiry: Option<SpaceExpiry>,
        watermark_enabled: bool,
        cache_enabled: bool,
        unknown_device_policy: UnknownDevicePolicy,
    ) -> Self {
        Self {
            member_permissions,
            access_mode,
            expiry,
            watermark_enabled,
            cache_enabled,
            unknown_device_policy,
        }
    }

    fn validate(self) -> Result<(), SpaceConfigError> {
        if let Some(expiry) = self.expiry {
            expiry.validate()?;
        }
        if self.access_mode == AccessMode::TimeLimited && self.expiry.is_none() {
            return Err(SpaceConfigError::InvalidConfiguration);
        }
        Ok(())
    }

    #[must_use]
    pub const fn member_permissions(self) -> MemberPermissions {
        self.member_permissions
    }

    #[must_use]
    pub const fn access_mode(self) -> AccessMode {
        self.access_mode
    }

    #[must_use]
    pub const fn expiry(self) -> Option<SpaceExpiry> {
        self.expiry
    }

    #[must_use]
    pub const fn watermark_enabled(self) -> bool {
        self.watermark_enabled
    }

    #[must_use]
    pub const fn cache_enabled(self) -> bool {
        self.cache_enabled
    }

    #[must_use]
    pub const fn unknown_device_policy(self) -> UnknownDevicePolicy {
        self.unknown_device_policy
    }

    /// Deadline của space suy từ cấu hình này, tính checked từ mốc gốc.
    ///
    /// `Ok(None)` khi không có thời hạn, hoặc đếm từ lúc tham gia mà
    /// thành viên chưa tham gia (`joined_at` là `None`): chưa có
    /// deadline không có nghĩa là không giới hạn — tầng gọi không cấp
    /// lease [`AccessMode::TimeLimited`] trong trạng thái đó.
    ///
    /// # Errors
    ///
    /// [`SpaceConfigError::SnapshotMismatch`] khi `joined_at` trước
    /// `created_at` (dữ liệu không nhất quán, fail-closed kể cả khi
    /// cấu hình không có thời hạn);
    /// [`SpaceConfigError::InvalidConfiguration`] khi cấu hình chưa
    /// hợp lệ (dựng từ lưu trữ chưa kiểm);
    /// [`SpaceConfigError::Overflow`] khi cộng duration tràn.
    pub fn expiry_deadline(
        self,
        created_at: UnixSeconds,
        joined_at: Option<UnixSeconds>,
    ) -> Result<Option<UnixSeconds>, SpaceConfigError> {
        self.validate()?;
        if let Some(joined_at) = joined_at
            && joined_at < created_at
        {
            return Err(SpaceConfigError::SnapshotMismatch);
        }
        let Some(expiry) = self.expiry else {
            return Ok(None);
        };
        let base = match expiry.start {
            ExpiryStart::FromCreation => Some(created_at),
            ExpiryStart::FromJoin => joined_at,
        };
        match base {
            None => Ok(None),
            Some(base) => expiry.deadline_from(base).map(Some),
        }
    }

    /// Chế độ deadline cho lời mời ([`crate::invite`]) suy từ cấu hình
    /// này, để tầng gọi không tự suy: không thời hạn hoặc đếm từ lúc
    /// tham gia đều là [`InviteDeadlineMode::FromJoin`] (lời mời chỉ
    /// chịu TTL của chính nó); đếm từ lúc tạo là
    /// [`InviteDeadlineMode::FromCreation`] với deadline của space chặn
    /// trên.
    ///
    /// # Errors
    ///
    /// Như [`SpaceConfig::expiry_deadline`] với `joined_at` là `None`.
    pub fn invite_deadline_mode(
        self,
        created_at: UnixSeconds,
    ) -> Result<InviteDeadlineMode, SpaceConfigError> {
        self.validate()?;
        match self.expiry {
            None
            | Some(SpaceExpiry {
                start: ExpiryStart::FromJoin,
                ..
            }) => Ok(InviteDeadlineMode::FromJoin),
            Some(expiry) => Ok(InviteDeadlineMode::FromCreation {
                space_deadline: expiry.deadline_from(created_at)?,
            }),
        }
    }

    /// Tập trường khác nhau giữa hai cấu hình, cho audit. Rỗng khi hai
    /// cấu hình bằng nhau.
    fn changed_fields(self, proposed: Self) -> ChangedFields {
        let mut changed = ChangedFields::EMPTY;
        for (differs, field) in [
            (
                self.member_permissions != proposed.member_permissions,
                ChangedFields::MEMBER_PERMISSIONS,
            ),
            (
                self.access_mode != proposed.access_mode,
                ChangedFields::ACCESS_MODE,
            ),
            (self.expiry != proposed.expiry, ChangedFields::EXPIRY),
            (
                self.watermark_enabled != proposed.watermark_enabled,
                ChangedFields::WATERMARK,
            ),
            (
                self.cache_enabled != proposed.cache_enabled,
                ChangedFields::CACHE_ENABLED,
            ),
            (
                self.unknown_device_policy != proposed.unknown_device_policy,
                ChangedFields::UNKNOWN_DEVICE_POLICY,
            ),
        ] {
            if differs {
                changed.insert(field);
            }
        }
        changed
    }
}

/// Tập trường cấu hình đã đổi trong một lần đổi cấu hình, cho audit.
/// Bitmask đóng: bit lạ khi dựng lại từ lưu trữ bị từ chối
/// (`ChangedFields::from_bits`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChangedFields(u16);

impl ChangedFields {
    pub const EMPTY: Self = Self(0);
    pub const MEMBER_PERMISSIONS: Self = Self(1 << 0);
    pub const ACCESS_MODE: Self = Self(1 << 1);
    pub const EXPIRY: Self = Self(1 << 2);
    pub const WATERMARK: Self = Self(1 << 3);
    pub const CACHE_ENABLED: Self = Self(1 << 4);
    pub const UNKNOWN_DEVICE_POLICY: Self = Self(1 << 5);

    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    const KNOWN_BITS: u16 = Self::MEMBER_PERMISSIONS.0
        | Self::ACCESS_MODE.0
        | Self::EXPIRY.0
        | Self::WATERMARK.0
        | Self::CACHE_ENABLED.0
        | Self::UNKNOWN_DEVICE_POLICY.0;

    /// Dựng lại từ bitmask đã lưu; bit ngoài tập đóng bị từ chối
    /// (`None`) thay vì âm thầm bỏ qua.
    #[must_use]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_bits(bits: u16) -> Option<Self> {
        if bits & !Self::KNOWN_BITS == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    #[must_use]
    pub const fn bits(self) -> u16 {
        self.0
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[must_use]
    pub const fn contains(self, field: Self) -> bool {
        self.0 & field.0 == field.0
    }

    fn insert(&mut self, field: Self) {
        self.0 |= field.0;
    }
}

/// Ảnh chụp thẩm quyền tại thời điểm đổi cấu hình, do tầng gọi đọc từ
/// CSDL/server trong cùng giao dịch/CAS. `expected_owner`/
/// `expected_member` là chủ/thành viên tầng gọi độc lập kỳ vọng;
/// `member_joined_at` phải có đúng khi `expected_member` có (mốc tham
/// gia của thành viên hiện tại, suy từ CSDL), lệch là fail-closed.
/// `epoch`/`expected_member`/`member_joined_at`/`policy_version` neo
/// ở ảnh chụp vòng đời/hàng space (nguồn sự thật duy nhất của
/// `policy_version`, cấu hình không lưu nó) và được đối chiếu chéo với
/// bằng chứng ủy quyền; mốc tham gia gắn vào bằng chứng vì nó quyết
/// định deadline đếm từ lúc tham gia. `restriction` là hạn chế tài
/// khoản của chủ tại thời điểm tiêu thụ, server suy trong cùng giao
/// dịch (cấm chép request, cấm mặc định `None` khi đang hạn chế
/// thật): domain tự xét lại nó theo bảng phân loại
/// `ChangeSpaceConfiguration` lúc tiêu thụ (kể cả `NoChange` và thử
/// lại exact), nhưng giá trị vẫn là khẳng định của tầng gọi — nguồn
/// suy phía app là residual wiring, ảnh chụp không sealed và không
/// tuyên bố đóng forge.
/// Quyền thành viên hiện tại không nằm ở đây: aggregate giữ cấu hình
/// hiện tại, và ủy quyền vòng đời đã xét trên quyền đó.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SpaceConfigurationSnapshot {
    pub space_id: SpaceId,
    pub actor: AccountId,
    pub device_id: DeviceId,
    pub account: AccountState,
    pub membership: MembershipState,
    pub device: DeviceState,
    pub expected_owner: AccountId,
    pub expected_member: Option<AccountId>,
    pub member_joined_at: Option<UnixSeconds>,
    pub epoch: Epoch,
    pub policy_version: PolicyVersion,
    pub restriction: AccountRestriction,
}

/// Phần gắn kết chung của cả hai bằng chứng đổi cấu hình: đúng
/// space/chủ thể/thiết bị, đúng định danh thao tác, fingerprint là
/// chính cấu hình đề xuất, và cửa sổ quan sát. Nội bộ thuần túy để
/// hai bằng chứng không sao chép cùng một kiểm tra; API mint công
/// khai của từng bằng chứng không đổi.
struct EvidenceBinding {
    space_id: SpaceId,
    actor: AccountId,
    device_id: DeviceId,
    operation_id: SpaceConfigOperationId,
    proposed: SpaceConfig,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl EvidenceBinding {
    const fn new(
        space_id: SpaceId,
        actor: AccountId,
        device_id: DeviceId,
        operation_id: SpaceConfigOperationId,
        proposed: SpaceConfig,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            space_id,
            actor,
            device_id,
            operation_id,
            proposed,
            observed_at,
            valid_until,
        }
    }

    fn matches(
        &self,
        space_id: SpaceId,
        snapshot: &SpaceConfigurationSnapshot,
        operation_id: SpaceConfigOperationId,
        proposed: SpaceConfig,
    ) -> bool {
        self.space_id == space_id
            && self.actor == snapshot.actor
            && self.device_id == snapshot.device_id
            && self.operation_id == operation_id
            && self.proposed == proposed
    }

    /// Độ dài cửa sổ phải dương và không vượt trần đóng
    /// `max_window_secs` theo loại bằng chứng (hằng
    /// [`crate::cto_policy`]; đúng trần được chấp nhận), xét trước độ
    /// tươi: cửa sổ không dương/tràn miền/trên trần là
    /// [`SpaceConfigError::EvidenceWindowTooLong`]. Bằng chứng mint
    /// trong cùng giao dịch với lần đổi nên không quan sát trước mốc
    /// sự kiện cuối đã ghi; cũ hơn là bằng chứng của trạng thái trước
    /// thao tác trung gian, phát lại bị chặn kể cả cửa sổ còn dài.
    fn check_window(
        &self,
        last_event_at: UnixSeconds,
        max_window_secs: i64,
        now: UnixSeconds,
    ) -> Result<(), SpaceConfigError> {
        if crate::cto_policy::evidence_window_too_long(
            self.observed_at,
            self.valid_until,
            max_window_secs,
        ) {
            return Err(SpaceConfigError::EvidenceWindowTooLong);
        }
        if last_event_at <= self.observed_at && self.observed_at <= now && now < self.valid_until {
            Ok(())
        } else {
            Err(SpaceConfigError::EvidenceExpired)
        }
    }
}

/// Biên nhận gắn kết rằng
/// [`crate::lifecycle::SpaceLifecycle::authorize_action`] với
/// [`crate::permission::Action::RevokeOrConfigure`] đã trả `true` cho
/// đúng space/chủ thể/thiết bị/epoch/`policy_version`/thành viên kỳ
/// vọng/mốc thành viên tham gia này, cho đúng
/// [`SpaceConfigOperationId`] của thao tác này và fingerprint là chính
/// [`SpaceConfig`] đề xuất (so equality), trong cửa sổ
/// `observed_at <= now < valid_until` với
/// `valid_until > observed_at` và `observed_at` không trước mốc sự
/// kiện cuối đã ghi của aggregate. Epoch/thành viên kỳ vọng/mốc tham
/// gia/`policy_version` neo ở ảnh chụp vòng đời/hàng space; domain
/// đối chiếu chéo chúng với [`SpaceConfigurationSnapshot`] để hai
/// nguồn của tầng gọi phải khớp nhau, lệch là từ chối.
///
/// Chỉ mint qua
/// [`crate::lifecycle::SpaceLifecycle::authorize_configuration`]
/// (tự kiểm ủy quyền vòng đời thật), trong cùng giao dịch với lần đổi
/// cấu hình (xem bất biến ở đầu module). Không `Clone`: một bằng
/// chứng dùng cho đúng một lần xét đổi cấu hình, thử lại phải mint
/// bằng chứng tươi sau khi ủy quyền lại. Trường riêng tư, không
/// getter: tầng gọi chỉ mint rồi nộp.
pub struct ConfigureAuthorizationEvidence {
    binding: EvidenceBinding,
    epoch: Epoch,
    policy_version: PolicyVersion,
    expected_member: Option<AccountId>,
    member_joined_at: Option<UnixSeconds>,
}

impl ConfigureAuthorizationEvidence {
    /// Mint biên nhận nội bộ crate; đường mint ngoài crate duy nhất là
    /// [`crate::lifecycle::SpaceLifecycle::authorize_configuration`],
    /// tự kiểm ủy quyền `RevokeOrConfigure` trước khi gọi hàm này.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub(crate) const fn new(
        space_id: SpaceId,
        actor: AccountId,
        device_id: DeviceId,
        epoch: Epoch,
        policy_version: PolicyVersion,
        expected_member: Option<AccountId>,
        member_joined_at: Option<UnixSeconds>,
        operation_id: SpaceConfigOperationId,
        proposed: SpaceConfig,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            binding: EvidenceBinding::new(
                space_id,
                actor,
                device_id,
                operation_id,
                proposed,
                observed_at,
                valid_until,
            ),
            epoch,
            policy_version,
            expected_member,
            member_joined_at,
        }
    }
}

/// Biên nhận gắn kết cổng xác thực lại §4.4 cho một lần đổi cấu hình:
/// đúng space/chủ thể/thiết bị, đúng [`SpaceConfigOperationId`] của
/// thao tác này và fingerprint là chính [`SpaceConfig`] đề xuất (so
/// equality), trong cửa sổ `observed_at <= now < valid_until` với
/// `valid_until > observed_at` và `observed_at` không trước mốc sự
/// kiện cuối đã ghi của aggregate.
///
/// Chỉ mint qua chuyển đổi tiêu hao grant
/// [`crate::sensitive_action::SensitiveActionGrant::into_configuration_evidence`]
/// sau khi cổng thao tác nhạy cảm ([`crate::sensitive_action`]) với
/// `ChangeSpaceConfiguration` đúng space đã qua — máy chính + mật
/// khẩu két/sinh trắc — trong cùng giao dịch với lần đổi cấu hình,
/// và tầng gọi tiêu hao [`crate::ids::SensitiveOperationId`] nguyên
/// tử trong giao dịch đó. Fingerprint đề xuất do tầng gọi trình tại
/// chuyển đổi, gắn kết grant mờ không chứng minh nó — residual kỷ
/// luật call-site (xem đầu module). Không `Clone`: một bằng chứng
/// dùng cho đúng một lần xét, thử lại phải qua cổng §4.4 tươi.
/// Trường riêng tư, không getter: tầng gọi chỉ mint rồi nộp.
pub struct ConfigurationReauthenticationEvidence {
    binding: EvidenceBinding,
}

impl ConfigurationReauthenticationEvidence {
    /// Mint biên nhận nội bộ crate; đường mint ngoài crate duy nhất là
    /// chuyển đổi tiêu hao grant
    /// [`crate::sensitive_action::SensitiveActionGrant::into_configuration_evidence`]
    /// sau cổng §4.4 `ChangeSpaceConfiguration` thật.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub(crate) const fn new(
        space_id: SpaceId,
        actor: AccountId,
        device_id: DeviceId,
        operation_id: SpaceConfigOperationId,
        proposed: SpaceConfig,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            binding: EvidenceBinding::new(
                space_id,
                actor,
                device_id,
                operation_id,
                proposed,
                observed_at,
                valid_until,
            ),
        }
    }
}

/// Loại sự kiện cấu hình cho nhật ký kiểm toán. Không mang nội dung,
/// tên tệp hay địa chỉ liên lạc; thay đổi mang tập trường đã đổi, không
/// mang giá trị cũ/mới. Chủ thể và mốc thời gian của bản ghi audit do
/// tầng gọi bổ sung trong cùng giao dịch (hiệu ứng không mang chúng).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpaceConfigAuditKind {
    SpaceCreated,
    ConfigurationChanged { changed_fields: ChangedFields },
}

/// Hiệu ứng tầng gọi phải thực thi đúng một lần, cùng giao dịch/CAS
/// `generation` của bản ghi cấu hình. Enum đóng, không chứa nội
/// dung/email/token.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SpaceConfigEffect {
    /// Ghi nhật ký kiểm toán sự kiện này. Chỉ đường trần/composite
    /// hai aggregate `pub(crate)` còn phát hiệu ứng này cho consumer
    /// nội bộ; composite năm aggregate tự append trong domain
    /// (actor/mốc suy từ aggregate) và rút hiệu ứng khỏi kết cục.
    RecordAudit { kind: SpaceConfigAuditKind },
    /// Tăng `policy_version` duy nhất của vòng đời/hàng space từ
    /// `from` lên `to` (`to = from + 1` checked): đây là hàng rào
    /// lease (FR-08/FR-11 xét lại ở mỗi request, lease mang
    /// `policy_version` cũ hơn `to` không còn dùng được) và tầng gọi
    /// thu hồi/đánh dấu vô hiệu lease trong cùng giao dịch ghi. Chỉ
    /// `change_configuration` trần `pub(crate)` còn phát hiệu ứng
    /// này; cả hai composite tự thực thi advance trên vòng đời và
    /// rút hiệu ứng khỏi kết cục, tầng gọi không thực thi lại.
    AdvanceSpacePolicyVersion {
        from: PolicyVersion,
        to: PolicyVersion,
    },
    /// Thông báo thành viên trước lần xem kế tiếp (FR-04). Chỉ phát khi
    /// đã có thành viên; outbox enqueue trong cùng giao dịch, trước
    /// khi thành viên có thể xem lần kế tiếp, chốt tài khoản người
    /// nhận tại thời điểm sự kiện và dispatch đúng tài khoản đã chốt.
    NotifyMemberBeforeNextView,
    /// Cache tắt (`true -> false`) khi đã có thành viên: xóa cache phía
    /// thành viên ở lần kết nối kế tiếp (FR-09a).
    ClearMemberCacheOnNextConnect,
    /// Thay đổi thật khi chưa có thành viên: hủy ô lời mời đang chờ
    /// (nếu có) trong cùng giao dịch; chủ phát lại lời mời theo điều
    /// khoản cấu hình mới, lời mời cũ không dùng tiếp được.
    InvalidatePendingInvite,
}

/// Kết cục một lần đổi cấu hình.
#[derive(Clone, PartialEq, Eq)]
pub enum SpaceConfigChangeOutcome {
    /// Cấu hình đổi thật: `generation` bản ghi cấu hình đã tăng, hiệu
    /// ứng còn lại phải thực thi đúng một lần cùng lần ghi (qua
    /// composite, advance `policy_version` vòng đời đã thực thi trong
    /// domain và không còn trong danh sách này).
    Applied { effects: Vec<SpaceConfigEffect> },
    /// Thử lại đúng thao tác đã áp dụng: không hiệu ứng mới, không tăng
    /// phiên bản.
    AlreadyApplied,
    /// Đề xuất bằng cấu hình hiện tại (hoặc thử lại đúng thao tác
    /// `NoChange` đã ghi): thao tác được ghi và `generation` tăng ở lần
    /// đầu, `policy_version` vòng đời không đổi (kết cục ghi
    /// `policy_version` hiện tại), không hiệu ứng tăng
    /// `policy_version`, không hiệu ứng nào khác.
    NoChange,
}

/// Kết cục composite nguyên tử năm aggregate
/// [`SpaceConfiguration::change_configuration_with_lifecycle_audit_and_ledgers`]:
/// như [`SpaceConfigChangeOutcome`] nhưng audit + cả hai sổ khử
/// trùng lặp (space + tài khoản) đã ghi trong domain nên hiệu ứng
/// `RecordAudit`/`AdvanceSpacePolicyVersion` đã bị rút (không thực
/// thi lần hai), và sequence của các đích đi kèm để tầng gọi ghi
/// bản ghi/outbox đối chiếu đúng mục đã ghi. Không `Clone`, `Debug`
/// che.
#[derive(PartialEq, Eq)]
pub enum SpaceConfigAuditedChangeOutcome {
    /// Đổi thật tươi: cấu hình + `policy_version` vòng đời đã tăng,
    /// đúng một entry audit `ConfigurationChanged` ở
    /// `audit_sequence`, đúng một mục sổ space `Change`/`Applied`
    /// ở `space_ledger_sequence` và đúng một mục sổ tài khoản họ
    /// `Sensitive`/`ChangeSpaceConfiguration`/`Applied` ở
    /// `account_ledger_sequence` đã ghi trong cùng lần gọi;
    /// `effects` chỉ còn thông báo/xóa cache/hủy lời mời cho tầng
    /// gọi thực thi đúng một lần cùng giao dịch ghi năm bản ghi.
    Applied {
        effects: Vec<SpaceConfigEffect>,
        audit_sequence: u64,
        space_ledger_sequence: u64,
        account_ledger_sequence: u64,
    },
    /// Thử lại exact thao tác `Applied` đã ghi: không append/record/
    /// advance/hiệu ứng mới. `space_ledger_sequence`/
    /// `account_ledger_sequence` là mục hai sổ đã ghi;
    /// `audit_sequence` là entry audit còn theo dõi (hoặc fingerprint
    /// thao tác cuối của sổ audit), `None` khi entry đã purge khỏi
    /// sổ audit — vắng do purge không chặn thử lại exact vì mục cả
    /// hai sổ khử trùng lặp exact đã chứng minh thao tác đã ghi.
    AlreadyApplied {
        audit_sequence: Option<u64>,
        space_ledger_sequence: u64,
        account_ledger_sequence: u64,
    },
    /// Đề xuất bằng cấu hình hiện tại (lần đầu hoặc thử lại exact):
    /// lần đầu ghi đúng một mục sổ space `Change`/`NoChangeRecorded`
    /// ở `space_ledger_sequence` và một mục sổ tài khoản
    /// `ChangeSpaceConfiguration`/`NoChangeRecorded` ở
    /// `account_ledger_sequence` + tăng `generation` cấu hình,
    /// không audit, không advance, không hiệu ứng nào khác; thử lại
    /// exact trả cùng hai sequence đã ghi, không ghi lại.
    NoChange {
        space_ledger_sequence: u64,
        account_ledger_sequence: u64,
    },
}

/// Kết quả tạo aggregate cấu hình cho space mới: aggregate cùng hiệu
/// ứng tạo space phải ghi/thực thi trong giao dịch tạo space nguyên tử.
pub struct CreatedSpaceConfiguration {
    pub configuration: SpaceConfiguration,
    pub effects: Vec<SpaceConfigEffect>,
}

/// Thao tác đổi cấu hình cuối đã ghi, cho idempotency thử lại ngay sau
/// nó. Tầng gọi vẫn phải khử trùng lặp định danh vĩnh viễn (A-B-A).
/// Fingerprint gồm chủ thể + thiết bị + cấu hình đề xuất;
/// `resulting_policy_version` giữ lại để thử lại đối chiếu:
/// `policy_version` hiện tại trên ảnh chụp/bằng chứng phải bằng đúng
/// giá trị này (cả `Applied` lẫn `NoChange`), khác là xung đột
/// fail-closed. Đây là bản sao kết cục cho idempotency, không phải
/// `policy_version` hiện tại — nguồn sự thật duy nhất của
/// `policy_version` hiện tại là vòng đời/hàng space.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SpaceConfigLastOperation {
    pub id: SpaceConfigOperationId,
    pub actor: AccountId,
    pub device_id: DeviceId,
    pub proposed: SpaceConfig,
    pub outcome: RecordedOutcome,
    pub resulting_policy_version: PolicyVersion,
    pub recorded_at: UnixSeconds,
}

/// Lỗi cấu hình space phía server. Phân biệt lý do cho nội bộ; ra ngoài
/// chỉ có [`SpaceConfigError::public_code`] generic duy nhất và
/// `Display`/`Debug` đã che, cấm đưa ra API hay log.
#[derive(Clone, Copy, PartialEq, Eq, Error)]
pub enum SpaceConfigError {
    #[error("space configuration not available")]
    InvalidConfiguration,
    #[error("space configuration not available")]
    SnapshotMismatch,
    #[error("space configuration not available")]
    AccountNotActive,
    #[error("space configuration not available")]
    AccountStateUnknown,
    #[error("space configuration not available")]
    MembershipMismatch,
    #[error("space configuration not available")]
    MembershipUnknown,
    #[error("space configuration not available")]
    DeviceUnavailable,
    #[error("space configuration not available")]
    DeviceUnknown,
    #[error("space configuration not available")]
    NotAuthorized,
    #[error("space configuration not available")]
    EvidenceMismatch,
    #[error("space configuration not available")]
    EvidenceExpired,
    #[error("space configuration not available")]
    EvidenceWindowTooLong,
    #[error("space configuration not available")]
    ClockRollback,
    #[error("space configuration not available")]
    OperationConflict,
    #[error("space configuration not available")]
    Overflow,
    #[error("space configuration not available")]
    InvalidRecord,
    /// Fingerprint ý định tầng gọi trình cho composite nguyên tử là
    /// toàn 0 (giá trị rỗng/chưa khởi tạo): domain không băm, không
    /// tự chế fingerprint thay tầng gọi.
    #[error("space configuration not available")]
    InvalidFingerprint,
    /// Sổ audit đầy trần entry theo dõi ở lần đổi thật tươi: không
    /// purge/evict trong composite, toàn bộ năm aggregate nguyên
    /// trạng.
    #[error("space configuration not available")]
    AuditLogFull,
    /// Một trong hai sổ khử trùng lặp đầy trần làn thường ở lần ghi
    /// tươi (kind `Change` phía space và
    /// `ChangeSpaceConfiguration` phía tài khoản đều làn thường,
    /// cấm reclassify sang làn khẩn cấp): toàn bộ năm aggregate
    /// nguyên trạng.
    #[error("space configuration not available")]
    OperationLedgerFull,
    /// Đích audit/sổ từ chối vì lý do cấu trúc/pha/chính sách/tràn
    /// sequence-`generation` không phân biệt thêm ra ngoài: cùng
    /// `public_code` generic và `Debug` che như mọi lỗi đích.
    #[error("space configuration not available")]
    DestinationUnavailable,
    /// Sửa phần thời hạn khi deadline hiện tại đã tới hạn: không hồi
    /// sinh qua đổi cấu hình, chờ Smith/đường gia hạn vòng đời.
    #[error("space configuration not available")]
    ExtensionAfterExpiry,
    /// Đổi mốc đếm thời hạn sau khi thành viên đã tham gia, chờ Smith.
    #[error("space configuration not available")]
    ExpiryStartChangeAfterJoin,
    /// Deadline của cấu hình đề xuất đã ở quá khứ tại `now`: hết hạn
    /// ngay tại chỗ không đi qua đổi cấu hình.
    #[error("space configuration not available")]
    ProposedExpiryAlreadyElapsed,
}

impl SpaceConfigError {
    /// Mã lỗi công khai duy nhất được phép trả ra ngoài, giống nhau cho
    /// mọi biến thể để không lộ lý do.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        PUBLIC_CODE
    }
}

macro_rules! redacted_debug {
    ($($name:ident),+ $(,)?) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    )+};
}

redacted_debug!(
    SpaceConfigurationSnapshot,
    ConfigureAuthorizationEvidence,
    ConfigurationReauthenticationEvidence,
    SpaceConfigEffect,
    SpaceConfigChangeOutcome,
    SpaceConfigAuditedChangeOutcome,
    CreatedSpaceConfiguration,
    SpaceConfigLastOperation,
    SpaceConfigError,
    SpaceConfigurationRecord,
    ExpectedSpaceConfigurationBinding,
);

/// Ánh xạ lỗi advance vòng đời sang lỗi cấu hình, dùng chung
/// composite hai/năm aggregate: đồng hồ lùi và tràn giữ nguyên phân
/// biệt nội bộ, còn lại lệch ảnh chụp.
fn map_lifecycle_advance_error(error: LifecycleError) -> SpaceConfigError {
    match error {
        LifecycleError::ClockRollback => SpaceConfigError::ClockRollback,
        LifecycleError::Overflow => SpaceConfigError::Overflow,
        _ => SpaceConfigError::SnapshotMismatch,
    }
}

/// Ánh xạ lỗi đích audit sang lỗi cấu hình: đầy trần/đồng hồ/xung
/// đột giữ phân biệt nội bộ cho tiền lệ kiểm, còn lại generic
/// `DestinationUnavailable`; mọi biến thể cùng một `public_code`.
fn map_audit_destination_error(error: SpaceAuditLogError) -> SpaceConfigError {
    match error {
        SpaceAuditLogError::LogFull => SpaceConfigError::AuditLogFull,
        SpaceAuditLogError::ClockRollback => SpaceConfigError::ClockRollback,
        SpaceAuditLogError::OperationConflict => SpaceConfigError::OperationConflict,
        _ => SpaceConfigError::DestinationUnavailable,
    }
}

/// Ánh xạ lỗi đích sổ khử trùng lặp space sang lỗi cấu hình: đầy
/// trần làn thường/đồng hồ/xung đột/fingerprint giữ phân biệt nội
/// bộ, còn lại generic `DestinationUnavailable`; cùng một
/// `public_code`.
fn map_space_ledger_destination_error(error: SpaceOperationLedgerError) -> SpaceConfigError {
    match error {
        SpaceOperationLedgerError::LedgerFull => SpaceConfigError::OperationLedgerFull,
        SpaceOperationLedgerError::ClockRollback => SpaceConfigError::ClockRollback,
        SpaceOperationLedgerError::OperationConflict => SpaceConfigError::OperationConflict,
        SpaceOperationLedgerError::InvalidFingerprint => SpaceConfigError::InvalidFingerprint,
        _ => SpaceConfigError::DestinationUnavailable,
    }
}

/// Ánh xạ lỗi đích sổ khử trùng lặp tài khoản sang lỗi cấu hình:
/// đầy trần làn thường/đồng hồ/xung đột/fingerprint giữ phân biệt
/// nội bộ, còn lại generic `DestinationUnavailable`; cùng một
/// `public_code` generic duy nhất như mọi lỗi đích.
fn map_account_ledger_destination_error(error: AccountOperationLedgerError) -> SpaceConfigError {
    match error {
        AccountOperationLedgerError::LedgerFull => SpaceConfigError::OperationLedgerFull,
        AccountOperationLedgerError::ClockRollback => SpaceConfigError::ClockRollback,
        AccountOperationLedgerError::OperationConflict => SpaceConfigError::OperationConflict,
        AccountOperationLedgerError::InvalidFingerprint => SpaceConfigError::InvalidFingerprint,
        _ => SpaceConfigError::DestinationUnavailable,
    }
}

/// Đối chiếu danh tính audit của một thao tác cấu hình với sổ audit,
/// theo loại kế hoạch đã kiểm thẩm quyền:
///
/// - Tươi hoặc thử lại `NoChange`: không entry còn theo dõi nào
///   trùng UUID và fingerprint thao tác cuối sổ audit không trùng
///   UUID (mọi loại append/purge/close) — có là xung đột, vì
///   `NoChange` không phát audit và đường tươi chưa từng append.
/// - Thử lại `Applied`: tối đa một entry còn theo dõi trùng UUID,
///   exact mọi trục suy được (nguồn `Config(operation_id)`, kind
///   `ConfigurationChanged` tập trường không rỗng, actor chủ thao
///   tác cuối, `occurred_at` bằng mốc ghi thao tác cuối, không
///   item/deadline); vắng entry do purge được phép. Fingerprint
///   thao tác cuối sổ audit trùng UUID phải là append exact cùng
///   các trục đó (kind khớp entry khi cả hai còn), purge/close
///   trùng UUID là xung đột. Trả sequence audit khi còn suy được.
///
/// Thuần đọc: không append/purge, không chặn bởi đầy trần/đồng hồ/
/// pha đích.
fn check_audit_identity(
    audit_log: &SpaceAuditLog,
    operation_id: SpaceConfigOperationId,
    plan: &SpaceConfigChangePlan,
) -> Result<Option<u64>, SpaceConfigError> {
    let tracked = audit_log.tracked_entries_for_source_uuid(operation_id.as_uuid());
    let last = audit_log
        .last_operation_fingerprint()
        .filter(|fingerprint| fingerprint.operation_uuid() == operation_id.as_uuid());
    let conflict = SpaceConfigError::OperationConflict;
    match &plan.kind {
        SpaceConfigChangePlanKind::Applied { .. }
        | SpaceConfigChangePlanKind::NoChange { .. }
        | SpaceConfigChangePlanKind::Retry {
            outcome: RecordedOutcome::NoChange,
            ..
        } => {
            if tracked.is_empty() && last.is_none() {
                Ok(None)
            } else {
                Err(conflict)
            }
        }
        SpaceConfigChangePlanKind::Retry {
            outcome: RecordedOutcome::Applied,
            actor,
            recorded_at,
            ..
        } => {
            let exact = |source: SpaceAuditSource,
                         kind: SpaceAuditKind,
                         entry_actor: SpaceAuditActor,
                         item_id: Option<crate::ids::ItemId>,
                         recovery_deadline: Option<UnixSeconds>,
                         occurred_at: UnixSeconds| {
                source == SpaceAuditSource::Config(operation_id)
                    && matches!(
                        kind,
                        SpaceAuditKind::Config(SpaceConfigAuditKind::ConfigurationChanged {
                            changed_fields
                        }) if !changed_fields.is_empty()
                    )
                    && entry_actor == SpaceAuditActor::Account(*actor)
                    && item_id.is_none()
                    && recovery_deadline.is_none()
                    && occurred_at == *recorded_at
            };
            let mut sequence = None;
            let mut tracked_kind = None;
            match tracked.as_slice() {
                [] => {}
                [entry]
                    if exact(
                        entry.source,
                        entry.kind,
                        entry.actor,
                        entry.item_id,
                        entry.recovery_deadline,
                        entry.occurred_at,
                    ) =>
                {
                    sequence = Some(entry.sequence);
                    tracked_kind = Some(entry.kind);
                }
                _ => return Err(conflict),
            }
            if let Some(fingerprint) = last {
                match fingerprint {
                    SpaceAuditOperationFingerprint::Append {
                        source,
                        kind,
                        actor: fingerprint_actor,
                        item_id,
                        recovery_deadline,
                        occurred_at,
                        sequence: fingerprint_sequence,
                        ..
                    } if exact(
                        *source,
                        *kind,
                        *fingerprint_actor,
                        *item_id,
                        *recovery_deadline,
                        *occurred_at,
                    ) && tracked_kind.is_none_or(|tracked| tracked == *kind)
                        && sequence.is_none_or(|tracked| tracked == *fingerprint_sequence) =>
                    {
                        sequence = Some(*fingerprint_sequence);
                    }
                    _ => return Err(conflict),
                }
            }
            Ok(sequence)
        }
    }
}

/// Deadline tính được đã tới hạn tại `now` hay chưa. Tràn số khi
/// cộng duration nghĩa là hạn ở ngoài miền biểu diễn được, tức chưa
/// tới hạn; lỗi khác giữ nguyên để nơi gọi từ chối fail-closed.
fn deadline_already_elapsed(
    deadline: Result<Option<UnixSeconds>, SpaceConfigError>,
    now: UnixSeconds,
) -> Result<bool, SpaceConfigError> {
    match deadline {
        Ok(Some(deadline)) => Ok(deadline <= now),
        Ok(None) | Err(SpaceConfigError::Overflow) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Kế hoạch đổi cấu hình đã qua **mọi** kiểm tra của
/// `change_configuration` trần mà chưa mutate aggregate: composite
/// nguyên tử lập kế hoạch cấu hình + vòng đời + audit + hai sổ khử
/// trùng lặp trước, rồi mới commit tất cả vô điều kiện, nên lỗi ở bất kỳ
/// đích nào cũng không để lại mutation dở. Chỉ nội bộ crate dựng/giữ
/// (`pub(crate)`, trường riêng tư, không `Clone`, `Debug` che);
/// commit qua `SpaceConfiguration::commit_change_configuration`
/// không trả `Result`, không panic vì mọi giá trị checked
/// (`generation`, `policy_version + 1`) đã tính sẵn trong kế hoạch
/// và caller giữ `&mut` aggregate suốt khoảng giữa.
pub(crate) struct SpaceConfigChangePlan {
    kind: SpaceConfigChangePlanKind,
}

enum SpaceConfigChangePlanKind {
    /// Đổi thật tươi: commit đặt cấu hình đề xuất, tăng
    /// `generation` tới giá trị này, ghi thao tác cuối kết cục
    /// `Applied`/`to`.
    Applied {
        operation_id: SpaceConfigOperationId,
        actor: AccountId,
        device_id: DeviceId,
        proposed: SpaceConfig,
        generation: u64,
        from: PolicyVersion,
        to: PolicyVersion,
        changed_fields: ChangedFields,
        effects: Vec<SpaceConfigEffect>,
        now: UnixSeconds,
    },
    /// Đề xuất bằng cấu hình hiện tại, lần đầu: commit chỉ tăng
    /// `generation` tới giá trị này + ghi thao tác cuối kết cục
    /// `NoChange`/`resulting_policy_version`, không hiệu ứng.
    NoChange {
        operation_id: SpaceConfigOperationId,
        actor: AccountId,
        device_id: DeviceId,
        proposed: SpaceConfig,
        generation: u64,
        resulting_policy_version: PolicyVersion,
        now: UnixSeconds,
    },
    /// Thử lại exact thao tác cuối đã ghi: commit không mutate gì,
    /// trả lại kết cục đã ghi. `generation` là `generation` cấu hình
    /// hiện tại tại lúc lập kế hoạch (kết cục đã ghi ở đúng
    /// generation này), `actor`/`recorded_at` là trục thao tác cuối
    /// để composite đối chiếu entry audit còn theo dõi.
    Retry {
        outcome: RecordedOutcome,
        generation: u64,
        actor: AccountId,
        recorded_at: UnixSeconds,
    },
}

impl SpaceConfigChangePlan {
    /// Kết cục đã ghi của kế hoạch (`Applied`/`NoChange`), kể cả ở
    /// thử lại exact.
    pub(crate) const fn recorded_outcome(&self) -> RecordedOutcome {
        match self.kind {
            SpaceConfigChangePlanKind::Applied { .. } => RecordedOutcome::Applied,
            SpaceConfigChangePlanKind::NoChange { .. } => RecordedOutcome::NoChange,
            SpaceConfigChangePlanKind::Retry { outcome, .. } => outcome,
        }
    }

    /// Kế hoạch có phải thử lại exact thao tác cuối đã ghi không
    /// (commit không mutate, composite không append/record).
    pub(crate) const fn is_retry(&self) -> bool {
        matches!(self.kind, SpaceConfigChangePlanKind::Retry { .. })
    }

    /// Kết cục + mốc ghi thao tác cuối của kế hoạch thử lại exact;
    /// `None` ở kế hoạch tươi. Composite đối chiếu hai trục này với
    /// tóm tắt mục hai sổ khử trùng lặp trước mọi commit: lệch loại kế
    /// hoạch hay lệch `recorded_at` đều xung đột fail-closed nguyên
    /// trạng, không map lặng kết cục commit không tới được.
    pub(crate) const fn retry_outcome_and_recorded_at(
        &self,
    ) -> Option<(RecordedOutcome, UnixSeconds)> {
        match self.kind {
            SpaceConfigChangePlanKind::Retry {
                outcome,
                recorded_at,
                ..
            } => Some((outcome, recorded_at)),
            SpaceConfigChangePlanKind::Applied { .. }
            | SpaceConfigChangePlanKind::NoChange { .. } => None,
        }
    }

    /// Kế hoạch có phải đổi thật tươi không (không phải thử lại
    /// `Applied` đã ghi, không phải `NoChange` tươi): composite
    /// kiểm exact loại này trước mọi commit ở nhánh `Applied` tươi,
    /// lệch là xung đột fail-closed nguyên trạng thay vì map lặng
    /// kết cục commit không tới được thành `Applied` rỗng hiệu ứng.
    pub(crate) const fn is_fresh_applied(&self) -> bool {
        matches!(self.kind, SpaceConfigChangePlanKind::Applied { .. })
    }

    /// `generation` cấu hình sau commit (tươi: giá trị đã tăng
    /// checked; thử lại: `generation` hiện tại không đổi). Đây là
    /// `resulting_generation` của mục sổ space (sổ tài khoản
    /// `None`).
    pub(crate) const fn resulting_generation(&self) -> u64 {
        match self.kind {
            SpaceConfigChangePlanKind::Applied { generation, .. }
            | SpaceConfigChangePlanKind::NoChange { generation, .. }
            | SpaceConfigChangePlanKind::Retry { generation, .. } => generation,
        }
    }

    /// Tập trường đã đổi ở lần đổi thật tươi; `None` ở
    /// `NoChange`/thử lại (không entry audit mới).
    pub(crate) const fn changed_fields(&self) -> Option<ChangedFields> {
        match self.kind {
            SpaceConfigChangePlanKind::Applied { changed_fields, .. } => Some(changed_fields),
            SpaceConfigChangePlanKind::NoChange { .. }
            | SpaceConfigChangePlanKind::Retry { .. } => None,
        }
    }

    /// Cặp advance `policy_version` vòng đời ở lần đổi thật tươi;
    /// `None` ở `NoChange`/thử lại (không advance).
    pub(crate) const fn policy_advance(&self) -> Option<(PolicyVersion, PolicyVersion)> {
        match self.kind {
            SpaceConfigChangePlanKind::Applied { from, to, .. } => Some((from, to)),
            SpaceConfigChangePlanKind::NoChange { .. }
            | SpaceConfigChangePlanKind::Retry { .. } => None,
        }
    }
}

impl fmt::Debug for SpaceConfigChangePlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SpaceConfigChangePlan(..)")
    }
}

/// Aggregate cấu hình hiện tại của một space. Không `Clone`, không
/// `Default`: dựng tường minh khi tạo space
/// ([`SpaceConfiguration::create`]) hoặc
/// `SpaceConfiguration::rehydrate` từ bản ghi CSDL trong giao dịch của
/// thao tác. Không lưu `policy_version` (vòng đời/hàng space sở hữu
/// duy nhất). `Debug` chỉ lộ tên kiểu + `generation`, không lộ chủ hay
/// chi tiết cấu hình.
pub struct SpaceConfiguration {
    space_id: SpaceId,
    owner: AccountId,
    config: SpaceConfig,
    generation: u64,
    created_at: UnixSeconds,
    last_event_at: UnixSeconds,
    last_operation: Option<SpaceConfigLastOperation>,
}

impl fmt::Debug for SpaceConfiguration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpaceConfiguration")
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

/// Hàng rào kỳ vọng độc lập khi dựng lại từ bản ghi: suy từ hàng space
/// hiện tại trong CSDL, không lấy từ chính bản ghi hay từ request.
/// Không có `policy_version`: bản ghi cấu hình không sở hữu nó (vòng
/// đời/hàng space là nguồn sự thật duy nhất).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExpectedSpaceConfigurationBinding {
    pub space_id: SpaceId,
    pub owner: AccountId,
    pub generation: u64,
}

impl SpaceConfiguration {
    /// Dựng aggregate cho space mới tạo: `generation = 1`, hiệu ứng duy
    /// nhất là audit tạo space (chưa có thành viên nên không thông
    /// báo). `policy_version` khởi đầu 1 do vòng đời/hàng space sở hữu
    /// trong cùng giao dịch tạo space, cấu hình không lưu nó. Cấu hình
    /// truyền vào là lựa chọn tường minh của chủ: tầng tạo preselect
    /// các mặc định của spec ở tầng tạo rồi truyền vào, domain không tự
    /// nhúng mặc định. Không tự cấp quyền tạo: quota sở hữu, sẵn sàng
    /// cloud và bundle genesis nguyên tử do kế hoạch
    /// [`crate::space_creation::plan_space_creation`] xét/dựng, tầng
    /// gọi ghi một giao dịch (bất biến ở đầu module).
    ///
    /// # Errors
    ///
    /// [`SpaceConfigError::InvalidConfiguration`] khi cấu hình không
    /// nhất quán (kể cả cấu hình dựng từ lưu trữ chưa kiểm).
    pub fn create(
        space_id: SpaceId,
        owner: AccountId,
        config: SpaceConfig,
        now: UnixSeconds,
    ) -> Result<CreatedSpaceConfiguration, SpaceConfigError> {
        config.validate()?;
        // Thời hạn đếm từ lúc tạo phải tính được deadline ngay từ đầu;
        // tràn ở đây là cấu hình không dùng được, không để lọt xuống
        // lời mời/lease. Đếm từ lúc tham gia chưa có deadline để kiểm.
        config.expiry_deadline(now, None)?;
        Ok(CreatedSpaceConfiguration {
            configuration: Self {
                space_id,
                owner,
                config,
                generation: 1,
                created_at: now,
                last_event_at: now,
                last_operation: None,
            },
            effects: vec![SpaceConfigEffect::RecordAudit {
                kind: SpaceConfigAuditKind::SpaceCreated,
            }],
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

    #[must_use]
    pub const fn config(&self) -> SpaceConfig {
        self.config
    }

    /// Phiên bản bản ghi cho CAS: tăng mỗi lần ghi, kể cả `NoChange`.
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
    pub const fn last_operation(&self) -> Option<SpaceConfigLastOperation> {
        self.last_operation
    }

    /// Deadline của space theo cấu hình hiện tại; xem
    /// [`SpaceConfig::expiry_deadline`].
    ///
    /// # Errors
    ///
    /// Như [`SpaceConfig::expiry_deadline`] với mốc tạo của aggregate.
    pub fn expiry_deadline(
        &self,
        joined_at: Option<UnixSeconds>,
    ) -> Result<Option<UnixSeconds>, SpaceConfigError> {
        self.config.expiry_deadline(self.created_at, joined_at)
    }

    /// Chế độ deadline cho lời mời theo cấu hình hiện tại; xem
    /// [`SpaceConfig::invite_deadline_mode`].
    ///
    /// # Errors
    ///
    /// Như [`SpaceConfig::invite_deadline_mode`] với mốc tạo của
    /// aggregate.
    pub fn invite_deadline_mode(&self) -> Result<InviteDeadlineMode, SpaceConfigError> {
        self.config.invite_deadline_mode(self.created_at)
    }

    /// Kiểm ảnh chụp + cả hai bằng chứng cho một lần đổi cấu hình (kể
    /// cả thử lại): mọi trường gắn kết phải khớp aggregate/ảnh chụp/
    /// tham số thao tác, hai nguồn epoch/thành viên kỳ vọng/
    /// `policy_version` của tầng gọi phải khớp nhau, chủ thể là chủ
    /// hiện tại trên thiết bị chính, mọi trạng thái `Unknown`/không
    /// hoạt động đều fail-closed. Cuối cùng, sau gắn kết + cửa sổ cả
    /// hai bằng chứng (thứ tự tiền lệ lỗi bằng chứng giữ nguyên;
    /// đồng hồ lùi của aggregate đã xét trước ở
    /// `plan_change_configuration`), hạn chế tài khoản trên ảnh chụp
    /// được xét lại lúc tiêu thụ theo bảng phân loại
    /// `ChangeSpaceConfiguration` (lớp `InitiatorBlocked`: chờ đổi
    /// email mất email cũ chỉ chặn phía khởi tạo — presenter là
    /// `snapshot.device_id` đã gắn exact với cả hai bằng chứng;
    /// khóa phòng thủ và hạn chế `Unknown` chặn mọi presenter) —
    /// một điểm kiểm này phủ đường tươi, `NoChange` và thử lại
    /// exact vì cả ba đều qua đây trước mọi mutate/kết cục đã ghi.
    /// Deny gộp vào [`SpaceConfigError::NotAuthorized`] sẵn có,
    /// không thêm variant lỗi lộ ra ngoài, `public_code` generic
    /// không đổi.
    #[allow(clippy::too_many_arguments)]
    fn validate_authorization(
        &self,
        operation_id: SpaceConfigOperationId,
        snapshot: &SpaceConfigurationSnapshot,
        evidence: &ConfigureAuthorizationEvidence,
        reauthentication: &ConfigurationReauthenticationEvidence,
        proposed: SpaceConfig,
        now: UnixSeconds,
    ) -> Result<(), SpaceConfigError> {
        if snapshot.space_id != self.space_id
            || snapshot.expected_owner != self.owner
            || snapshot.policy_version.get() == 0
            || snapshot.expected_member == Some(self.owner)
            || snapshot.expected_member.is_none() != snapshot.member_joined_at.is_none()
            || snapshot
                .member_joined_at
                .is_some_and(|joined_at| joined_at < self.created_at || joined_at > now)
        {
            return Err(SpaceConfigError::SnapshotMismatch);
        }
        match snapshot.account {
            AccountState::Active => {}
            AccountState::Inactive => return Err(SpaceConfigError::AccountNotActive),
            AccountState::Unknown => return Err(SpaceConfigError::AccountStateUnknown),
        }
        if snapshot.actor != self.owner {
            return Err(SpaceConfigError::NotAuthorized);
        }
        match snapshot.membership {
            MembershipState::Active(Role::Owner) => {}
            MembershipState::Active(Role::Member) | MembershipState::NotMember => {
                return Err(SpaceConfigError::MembershipMismatch);
            }
            MembershipState::Unknown => return Err(SpaceConfigError::MembershipUnknown),
        }
        match snapshot.device {
            DeviceState::Active(DeviceContext::Primary) => {}
            DeviceState::Active(DeviceContext::Secondary) => {
                return Err(SpaceConfigError::NotAuthorized);
            }
            DeviceState::Revoked => return Err(SpaceConfigError::DeviceUnavailable),
            DeviceState::Unknown => return Err(SpaceConfigError::DeviceUnknown),
        }
        if !evidence
            .binding
            .matches(self.space_id, snapshot, operation_id, proposed)
            || evidence.epoch != snapshot.epoch
            || evidence.policy_version != snapshot.policy_version
            || evidence.expected_member != snapshot.expected_member
            || evidence.member_joined_at != snapshot.member_joined_at
        {
            return Err(SpaceConfigError::EvidenceMismatch);
        }
        evidence.binding.check_window(
            self.last_event_at,
            crate::cto_policy::AUTH_ASSERTION_WINDOW_SECS,
            now,
        )?;
        if !reauthentication
            .binding
            .matches(self.space_id, snapshot, operation_id, proposed)
        {
            return Err(SpaceConfigError::EvidenceMismatch);
        }
        reauthentication.binding.check_window(
            self.last_event_at,
            crate::cto_policy::REAUTHENTICATION_WINDOW_SECS,
            now,
        )?;
        // Kiểm lại hạn chế lúc tiêu thụ: bằng chứng mint trước khi
        // hạn chế xuất hiện không lách được trục khởi tạo/khóa khi
        // trình tiêu thụ, kể cả thử lại exact còn là thao tác cuối.
        // Action do chính aggregate dựng cho space của nó, presenter
        // là thiết bị ảnh chụp đã gắn exact ở trên. Deny là nguyên
        // trạng: điểm này nằm trong plan, trước mọi commit.
        check_restriction_at_consume(
            snapshot.restriction,
            SensitiveAction::ChangeSpaceConfiguration {
                space: self.space_id,
            },
            Some(snapshot.device_id),
        )
        .map_err(|_denial| SpaceConfigError::NotAuthorized)
    }

    /// Ghi kết cục một thao tác đã qua mọi cổng: tăng `generation` đã
    /// tính checked ở nơi gọi, mốc sự kiện và thao tác cuối cho thử
    /// lại. Chỉ gọi sau khi mọi kiểm tra/overflow đã xong để từ chối
    /// không đổi trạng thái.
    #[allow(clippy::too_many_arguments)]
    fn record_operation(
        &mut self,
        generation: u64,
        operation_id: SpaceConfigOperationId,
        actor: AccountId,
        device_id: DeviceId,
        proposed: SpaceConfig,
        outcome: RecordedOutcome,
        resulting_policy_version: PolicyVersion,
        now: UnixSeconds,
    ) {
        self.generation = generation;
        self.last_event_at = now;
        self.last_operation = Some(SpaceConfigLastOperation {
            id: operation_id,
            actor,
            device_id,
            proposed,
            outcome,
            resulting_policy_version,
            recorded_at: now,
        });
    }

    /// Đổi cấu hình space (FR-04): chỉ chủ hiện tại, thiết bị chính,
    /// sau ủy quyền vòng đời `RevokeOrConfigure` (bằng chứng gắn kết)
    /// **và** cổng xác thực lại §4.4 `ChangeSpaceConfiguration` (máy
    /// chính + mật khẩu két/sinh trắc, bằng chứng gắn kết), với ảnh
    /// chụp thẩm quyền đầy đủ do server suy. Cả hai bằng chứng gắn
    /// đúng định danh thao tác này + fingerprint cấu hình đề xuất.
    ///
    /// Đề xuất bằng cấu hình hiện tại là `NoChange` (ghi thao tác cuối
    /// với kết cục `policy_version` hiện tại, tăng `generation`, không
    /// hiệu ứng tăng `policy_version`). Đổi thật tăng `generation`
    /// (checked) và phát audit kèm tập trường đã đổi, hiệu ứng tăng
    /// `policy_version` vòng đời/hàng space `from -> to = from + 1`
    /// checked (hàng rào lease, cùng giao dịch/CAS `generation`),
    /// thông báo thành viên trước lần xem kế tiếp khi đã có thành viên
    /// (mọi thay đổi, đóng fail-safe), xóa cache thành viên khi tắt
    /// cache, hoặc hủy lời mời đang chờ khi chưa có thành viên. Mọi từ
    /// chối không đổi trạng thái (kể cả mốc sự kiện/thao tác cuối).
    ///
    /// # Errors
    ///
    /// Lỗi generic qua [`SpaceConfigError::public_code`]; biến thể nội
    /// bộ phân biệt cấu hình không hợp lệ, lệch ảnh chụp/bằng chứng,
    /// trạng thái không hoạt động/`Unknown`, không phải chủ/thiết bị
    /// phụ, đồng hồ lùi, xung đột định danh thao tác (kể cả thử lại mà
    /// `policy_version` hiện tại khác kết cục đã ghi), tràn bộ đếm và
    /// các cổng thời hạn fail-closed (xem doc module).
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chỉ domain test/consumer nội bộ; đường pub là composite năm aggregate, xem tripwire doc module
    pub(crate) fn change_configuration(
        &mut self,
        operation_id: SpaceConfigOperationId,
        snapshot: &SpaceConfigurationSnapshot,
        evidence: ConfigureAuthorizationEvidence,
        reauthentication: ConfigurationReauthenticationEvidence,
        proposed: SpaceConfig,
        now: UnixSeconds,
    ) -> Result<SpaceConfigChangeOutcome, SpaceConfigError> {
        let plan = self.plan_change_configuration(
            operation_id,
            snapshot,
            evidence,
            reauthentication,
            proposed,
            now,
        )?;
        Ok(self.commit_change_configuration(plan))
    }

    /// Lập kế hoạch đổi cấu hình: **toàn bộ** kiểm tra của
    /// `change_configuration` trần (cùng thứ tự cố định, cùng lỗi —
    /// đồng hồ cấu hình, nhận diện thử lại thao tác cuối, thẩm quyền
    /// ảnh chụp + cả hai bằng chứng, `policy_version` đơn điệu, cấu
    /// hình đề xuất, cổng thời hạn, `generation`/`policy_version + 1`
    /// checked) mà không mutate aggregate. Chỉ nội bộ crate:
    /// composite nguyên tử lập kế hoạch mọi aggregate trước rồi
    /// commit tất cả; đường trần giữ nguyên hành vi qua đúng cặp
    /// plan/commit này.
    ///
    /// # Errors
    ///
    /// Như `change_configuration` trần; aggregate không đổi khi lỗi.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn plan_change_configuration(
        &self,
        operation_id: SpaceConfigOperationId,
        snapshot: &SpaceConfigurationSnapshot,
        evidence: ConfigureAuthorizationEvidence,
        reauthentication: ConfigurationReauthenticationEvidence,
        proposed: SpaceConfig,
        now: UnixSeconds,
    ) -> Result<SpaceConfigChangePlan, SpaceConfigError> {
        if now < self.last_event_at {
            return Err(SpaceConfigError::ClockRollback);
        }
        // Thử lại ngay sau thao tác cuối: cùng định danh + fingerprint
        // nhận lại kết cục đã ghi sau khi kiểm lại thẩm quyền + cả hai
        // bằng chứng tươi; khác fingerprint là xung đột. Biết định
        // danh + tham số không đủ để nhận kết cục thành công bằng phiên
        // đã mất quyền. `policy_version` hiện tại phải bằng đúng kết
        // cục đã ghi (cả Applied lẫn NoChange): đã tiến thêm nghĩa là
        // trạng thái đổi sau thao tác đó, xung đột fail-closed.
        if let Some(last) = self.last_operation
            && last.id == operation_id
        {
            if last.actor != snapshot.actor
                || last.device_id != snapshot.device_id
                || last.proposed != proposed
            {
                return Err(SpaceConfigError::OperationConflict);
            }
            self.validate_authorization(
                operation_id,
                snapshot,
                &evidence,
                &reauthentication,
                proposed,
                now,
            )?;
            if snapshot.policy_version != last.resulting_policy_version {
                return Err(SpaceConfigError::OperationConflict);
            }
            return Ok(SpaceConfigChangePlan {
                kind: SpaceConfigChangePlanKind::Retry {
                    outcome: last.outcome,
                    generation: self.generation,
                    actor: last.actor,
                    recorded_at: last.recorded_at,
                },
            });
        }
        self.validate_authorization(
            operation_id,
            snapshot,
            &evidence,
            &reauthentication,
            proposed,
            now,
        )?;
        // `policy_version` đơn điệu: snapshot pv thấp hơn kết cục thao
        // tác cuối đã ghi là ảnh chụp stale/rollback (hai nguồn của
        // tầng gọi nhất quán với nhau vẫn không cứu được), từ chối
        // fail-closed thay vì phát hiệu ứng tăng pv từ giá trị cũ hoặc
        // ghi đè thao tác cuối bằng kết cục pv cũ ở `NoChange`. Pv
        // tiến thêm ngoài cấu hình vẫn hợp lệ.
        if let Some(last) = self.last_operation
            && snapshot.policy_version < last.resulting_policy_version
        {
            return Err(SpaceConfigError::SnapshotMismatch);
        }
        proposed.validate()?;
        self.check_expiry_transition(snapshot, proposed, now)?;

        let changed_fields = self.config.changed_fields(proposed);
        let generation = self
            .generation
            .checked_add(1)
            .ok_or(SpaceConfigError::Overflow)?;
        if changed_fields.is_empty() {
            return Ok(SpaceConfigChangePlan {
                kind: SpaceConfigChangePlanKind::NoChange {
                    operation_id,
                    actor: snapshot.actor,
                    device_id: snapshot.device_id,
                    proposed,
                    generation,
                    resulting_policy_version: snapshot.policy_version,
                    now,
                },
            });
        }
        let from = snapshot.policy_version;
        let to = PolicyVersion::new(
            from.get()
                .checked_add(1)
                .ok_or(SpaceConfigError::Overflow)?,
        );
        let has_member = snapshot.expected_member.is_some();
        let mut effects = vec![
            SpaceConfigEffect::RecordAudit {
                kind: SpaceConfigAuditKind::ConfigurationChanged { changed_fields },
            },
            SpaceConfigEffect::AdvanceSpacePolicyVersion { from, to },
        ];
        if has_member {
            effects.push(SpaceConfigEffect::NotifyMemberBeforeNextView);
            if self.config.cache_enabled && !proposed.cache_enabled {
                effects.push(SpaceConfigEffect::ClearMemberCacheOnNextConnect);
            }
        } else {
            effects.push(SpaceConfigEffect::InvalidatePendingInvite);
        }
        Ok(SpaceConfigChangePlan {
            kind: SpaceConfigChangePlanKind::Applied {
                operation_id,
                actor: snapshot.actor,
                device_id: snapshot.device_id,
                proposed,
                generation,
                from,
                to,
                changed_fields,
                effects,
                now,
            },
        })
    }

    /// Commit kế hoạch đổi cấu hình đã tiền kiểm: đổi thật đặt cấu
    /// hình đề xuất + ghi thao tác cuối, `NoChange` chỉ ghi thao tác
    /// cuối + tăng `generation`, thử lại exact không mutate gì. Vô
    /// điều kiện, không `Result`, không panic: mọi điều kiện khả thi
    /// đã kiểm ở `plan_change_configuration` và caller giữ `&mut`
    /// aggregate suốt khoảng giữa nên kế hoạch không stale. Chỉ nội
    /// bộ crate.
    pub(crate) fn commit_change_configuration(
        &mut self,
        plan: SpaceConfigChangePlan,
    ) -> SpaceConfigChangeOutcome {
        match plan.kind {
            SpaceConfigChangePlanKind::Applied {
                operation_id,
                actor,
                device_id,
                proposed,
                generation,
                from: _,
                to,
                changed_fields: _,
                effects,
                now,
            } => {
                self.config = proposed;
                self.record_operation(
                    generation,
                    operation_id,
                    actor,
                    device_id,
                    proposed,
                    RecordedOutcome::Applied,
                    to,
                    now,
                );
                SpaceConfigChangeOutcome::Applied { effects }
            }
            SpaceConfigChangePlanKind::NoChange {
                operation_id,
                actor,
                device_id,
                proposed,
                generation,
                resulting_policy_version,
                now,
            } => {
                self.record_operation(
                    generation,
                    operation_id,
                    actor,
                    device_id,
                    proposed,
                    RecordedOutcome::NoChange,
                    resulting_policy_version,
                    now,
                );
                SpaceConfigChangeOutcome::NoChange
            }
            SpaceConfigChangePlanKind::Retry { outcome, .. } => match outcome {
                RecordedOutcome::Applied => SpaceConfigChangeOutcome::AlreadyApplied,
                RecordedOutcome::NoChange => SpaceConfigChangeOutcome::NoChange,
            },
        }
    }

    /// Đổi cấu hình nguyên tử cùng vòng đời sở hữu `policy_version`,
    /// **chỉ nội bộ crate** (`pub(crate)`): đường `pub` duy nhất
    /// ngoài crate để đổi cấu hình nay là composite năm aggregate
    /// [`SpaceConfiguration::change_configuration_with_lifecycle_audit_and_ledgers`]
    /// (cấu hình + vòng đời + audit + hai sổ khử trùng lặp trong cùng
    /// lần gọi). Composite hai aggregate này còn cho domain
    /// test/consumer nội bộ crate; residual của nó là caller nội bộ
    /// vẫn phải tự ghi audit/sổ đích, nên wiring ngoài crate cấm
    /// dùng nó thay composite năm aggregate. Tham số/kết cục như
    /// `change_configuration`, cộng `lifecycle` của đúng space này.
    ///
    /// Trước mọi mutation, composite đối chiếu vòng đời ↔ ảnh chụp ↔
    /// aggregate cấu hình (space/chủ/thành viên kỳ vọng/epoch/
    /// `policy_version` phải khớp cả ba nguồn), lệch là
    /// [`SpaceConfigError::SnapshotMismatch`] và cấu hình không đổi.
    /// Khi lần đổi có thể là `Applied` thật (đề xuất khác cấu hình
    /// hiện tại và không phải thử lại định danh thao tác cuối),
    /// composite còn tiền kiểm advance khả thi trọn vẹn — đồng hồ vòng
    /// đời không lùi, `policy_version + 1` và `generation` vòng đời
    /// tăng checked — rồi giữ kế hoạch advance đã tiền kiểm trong lúc
    /// gọi `change_configuration` đúng một lần. Kết cục `Applied` thì
    /// commit kế hoạch đó vô điều kiện (`policy_version` +1,
    /// `generation` vòng đời +1, mốc sự kiện tiến, thao tác cuối vòng
    /// đời không bị ghi đè) và hiệu ứng
    /// [`SpaceConfigEffect::AdvanceSpacePolicyVersion`] bị rút khỏi
    /// kết cục trả caller để không ai thực thi lần hai; các hiệu ứng
    /// còn lại (audit/thông báo/xóa cache/hủy lời mời) giữ nguyên cho
    /// tầng gọi thực thi đúng một lần cùng giao dịch ghi cả hai bản
    /// ghi. Advance sau tiền kiểm không thể thất bại: kế hoạch đã
    /// chứa mọi giá trị checked và composite giữ `&mut` vòng đời suốt
    /// khoảng giữa nên không mutation nào chen vào. `NoChange`/thử lại
    /// exact không advance và không bị chặn bởi `policy_version`/
    /// `generation` vòng đời ở trần hay đồng hồ vòng đời, vì không cần
    /// advance; đối chiếu khớp ba nguồn vẫn áp dụng mọi đường. Mọi từ
    /// chối không đổi cấu hình lẫn vòng đời.
    ///
    /// `change_configuration` trần và composite hai aggregate này
    /// đều `pub(crate)` cho domain test/consumer nội bộ crate;
    /// residual của chúng là caller nội bộ tự advance/ghi đích, còn
    /// wiring ngoài crate chỉ gọi composite năm aggregate.
    ///
    /// Residual pha tại điểm tiêu thụ: composite đối chiếu
    /// space/chủ/thành viên kỳ vọng/epoch/`policy_version` ba nguồn
    /// nhưng **không** tự re-check pha vòng đời
    /// (`authorize_action` với `RevokeOrConfigure`) khi tiêu thụ
    /// bằng chứng. Hàng rào `policy_version`/epoch đóng các chuyển
    /// pha nào đã tăng `policy_version`/epoch (bằng chứng/ảnh chụp
    /// cũ lệch và bị chặn), nhưng pha đổi mà không tăng hai hàng rào
    /// đó (chẳng hạn hết hạn theo thời gian) không tự bị composite
    /// phát hiện. Vì vậy bằng chứng ủy quyền phải mint tươi qua
    /// [`crate::lifecycle::SpaceLifecycle::authorize_configuration`]
    /// trong **cùng giao dịch** với lần gọi composite này (pha được
    /// kiểm tại mint). Account restriction thì domain **đã** tự xét
    /// lại tại consume trong kiểm thẩm quyền của kế hoạch cấu hình
    /// theo bảng phân loại `ChangeSpaceConfiguration` — kể cả đường
    /// thử lại exact, không miễn vì kết cục đã ghi — trên giá trị
    /// `restriction` của ảnh chụp; giá trị đó vẫn server-asserted,
    /// nguồn suy phía app là residual wiring (ảnh chụp không
    /// sealed, không tuyên bố đóng forge). Residual wiring còn lại
    /// (directive/notify đích, tiêu thụ grant nguyên tử, nguồn suy
    /// account/restriction, rate-limit) chưa có ở đây; HTTP/wiring
    /// app vẫn BLOCK.
    ///
    /// # Errors
    ///
    /// Như `change_configuration` trần, cộng
    /// [`SpaceConfigError::SnapshotMismatch`] khi vòng đời lệch ảnh
    /// chụp/aggregate, [`SpaceConfigError::ClockRollback`] khi đồng
    /// hồ vòng đời lùi ở lần đổi thật và
    /// [`SpaceConfigError::Overflow`] khi advance không khả thi ở trần
    /// `policy_version`/`generation` vòng đời — mọi lỗi tiền kiểm đều
    /// trước mutation.
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chỉ domain test/consumer nội bộ; đường pub là composite năm aggregate, xem tripwire doc module
    pub(crate) fn change_configuration_with_lifecycle(
        &mut self,
        lifecycle: &mut SpaceLifecycle,
        operation_id: SpaceConfigOperationId,
        snapshot: &SpaceConfigurationSnapshot,
        evidence: ConfigureAuthorizationEvidence,
        reauthentication: ConfigurationReauthenticationEvidence,
        proposed: SpaceConfig,
        now: UnixSeconds,
    ) -> Result<SpaceConfigChangeOutcome, SpaceConfigError> {
        if lifecycle.space_id() != self.space_id
            || lifecycle.space_id() != snapshot.space_id
            || lifecycle.owner() != self.owner
            || lifecycle.owner() != snapshot.expected_owner
            || lifecycle.member() != snapshot.expected_member
            || lifecycle.epoch() != snapshot.epoch
            || lifecycle.policy_version() != snapshot.policy_version
        {
            return Err(SpaceConfigError::SnapshotMismatch);
        }
        // Advance chỉ có thể cần khi đề xuất khác cấu hình hiện tại và
        // đây không phải thử lại định danh thao tác cuối (thử lại exact
        // nhận kết cục đã ghi, thử lại khác tham số là xung đột — cả
        // hai không advance). Ngoài tập đó không tiền kiểm trần/đồng
        // hồ vòng đời để `NoChange`/thử lại không bị chặn oan.
        let advance_may_be_needed = proposed != self.config
            && self
                .last_operation
                .is_none_or(|last| last.id != operation_id);
        let advance = if advance_may_be_needed {
            let from = snapshot.policy_version;
            let to = PolicyVersion::new(
                from.get()
                    .checked_add(1)
                    .ok_or(SpaceConfigError::Overflow)?,
            );
            Some(
                lifecycle
                    .plan_configuration_policy_advance(from, to, now)
                    .map_err(map_lifecycle_advance_error)?,
            )
        } else {
            None
        };
        let plan = self.plan_change_configuration(
            operation_id,
            snapshot,
            evidence,
            reauthentication,
            proposed,
            now,
        )?;
        // Ghép cặp kế hoạch trước mọi commit: `Applied` tươi bắt
        // buộc có kế hoạch advance đã tiền kiểm (đúng tập
        // `advance_may_be_needed` ở trên), thiếu là lệch nội bộ
        // fail-closed nguyên trạng, không panic/partial.
        if plan.recorded_outcome() == RecordedOutcome::Applied
            && !plan.is_retry()
            && advance.is_none()
        {
            return Err(SpaceConfigError::SnapshotMismatch);
        }
        let outcome = self.commit_change_configuration(plan);
        match outcome {
            SpaceConfigChangeOutcome::Applied { effects } => {
                if let Some(advance) = advance {
                    lifecycle.commit_configuration_policy_advance(advance);
                }
                let remaining = effects
                    .into_iter()
                    .filter(|effect| {
                        !matches!(effect, SpaceConfigEffect::AdvanceSpacePolicyVersion { .. })
                    })
                    .collect();
                Ok(SpaceConfigChangeOutcome::Applied { effects: remaining })
            }
            SpaceConfigChangeOutcome::AlreadyApplied | SpaceConfigChangeOutcome::NoChange => {
                Ok(outcome)
            }
        }
    }

    /// Đổi cấu hình nguyên tử **năm aggregate**: cấu hình này +
    /// vòng đời sở hữu `policy_version` + sổ audit
    /// ([`SpaceAuditLog`]) + sổ khử trùng lặp space
    /// ([`SpaceOperationLedger`]) + sổ khử trùng lặp tài khoản của
    /// chủ ([`AccountOperationLedger`]) trong cùng một lần gọi —
    /// đường `pub` duy nhất ngoài crate để đổi cấu hình. Tham số
    /// như `change_configuration` trần, cộng bốn aggregate đích
    /// (vòng đời/audit/sổ space của đúng space này, sổ tài khoản
    /// của đúng chủ) và `fingerprint` ý định do tầng gọi trình
    /// (xem residual fingerprint dưới đây). Khẳng định audit/hai
    /// sổ **mint trong domain**, mọi trục suy từ aggregate/ảnh
    /// chụp/kế hoạch đã kiểm: audit nguồn `Config(operation_id)`,
    /// kind `Config(ConfigurationChanged { changed_fields })`,
    /// actor `Account(owner)`, `occurred_at = now`; sổ space họ
    /// `SpaceConfig`, kind `Change`, đích `Space(space_id)`, actor
    /// `Some(owner)`, cặp nhạy cảm
    /// `ChangeSpaceConfiguration { space }`, kết cục
    /// `Applied`/`NoChangeRecorded` và `resulting_generation` là
    /// `generation` cấu hình sau tăng; sổ tài khoản họ `Sensitive`,
    /// kind `ChangeSpaceConfiguration`, đích
    /// `Sensitive(Space(space_id))`, cặp nhạy cảm
    /// `Some(ChangeSpaceConfiguration { space })`, kết cục
    /// `Applied`/`NoChangeRecorded` theo kế hoạch (không ghi
    /// `NoChange` thành `Applied`), `resulting_generation = None`,
    /// UUID là `operation_id`, tài khoản là chủ. Tầng gọi không
    /// trình trục đích nào khác ngoài fingerprint.
    ///
    /// # Nguyên tử và thứ tự kiểm
    ///
    /// Mọi kiểm tra xong trước mutation đầu tiên: đối chiếu cấu
    /// trúc năm aggregate + ảnh chụp (`space_id` vòng đời/audit/sổ
    /// space/ảnh chụp, `account_ledger.account_id() == owner` —
    /// lệch là [`SpaceConfigError::SnapshotMismatch`] trước mọi
    /// tra cứu/ghi, cộng chủ/thành viên kỳ vọng/epoch/
    /// `policy_version` vòng đời ↔ ảnh chụp ↔ cấu hình như
    /// composite hai aggregate) → kế hoạch cấu hình (đồng hồ cấu
    /// hình, nhận diện thử lại thao tác cuối, **thẩm quyền cấu
    /// hình**: ảnh chụp + bằng chứng ủy quyền + xác thực lại, cổng
    /// thời hạn, checked `generation`/`policy_version + 1`) →
    /// fingerprint khác 0 → tra cứu **cả hai** sổ khử trùng lặp →
    /// đối chiếu danh tính audit → kế hoạch từng đích sẽ ghi theo
    /// thứ tự audit → sổ space → sổ tài khoản (advance vòng đời
    /// tiền kiểm cùng nhánh đổi thật; `NoChange`: sổ space → sổ
    /// tài khoản). Thẩm quyền cấu hình xét **trước** tra cứu hai
    /// sổ: đầy trần/xung đột ở đích không thắng lỗi thẩm quyền.
    /// Chỉ khi mọi kế hoạch đã sẵn sàng mới commit tất cả vô điều
    /// kiện (commit không `Result`, không panic); bất kỳ lỗi nào
    /// cũng nguyên trạng cả năm aggregate
    /// (`generation`/`policy_version`/cấu hình/thao tác cuối/
    /// sequence audit + hai sổ không đổi). Cấm append/record sau
    /// khi đã mutate nguồn, cấm rollback bằng clone, cấm journal
    /// lặng lẽ: nguyên tử ở đây là tiền kiểm toàn bộ + commit
    /// không thể thất bại trong bộ nhớ; tầng gọi vẫn ghi năm bản
    /// ghi CAS `generation` trong **một giao dịch** CSDL.
    ///
    /// Đường tươi (`operation_id` chưa ghi ở **cả hai** sổ, tra
    /// cứu `Unseen` cả hai — chỉ vậy mới đi tươi; một sổ
    /// `ExactRetry`/`Conflict` còn sổ kia `Unseen` là divergence
    /// xung đột nguyên trạng, cấm heal đích còn thiếu): đổi thật
    /// ghi đúng một entry audit, đúng một mục sổ space
    /// `Change`/`Applied` và đúng một mục sổ tài khoản
    /// `ChangeSpaceConfiguration`/`Applied`, advance
    /// `policy_version`, rút `RecordAudit` + `Advance` khỏi hiệu
    /// ứng, giữ nguyên thông báo/xóa cache/hủy lời mời;
    /// `NoChange` lần đầu ghi mục `NoChangeRecorded` ở **cả hai**
    /// sổ + tăng `generation` cấu hình, không audit/advance/hiệu
    /// ứng khác. Pha `Open` của sổ audit tiền kiểm ở mọi đường
    /// tươi (sổ `Deleted` là tombstone space đã xóa); đồng
    /// hồ/trần entry audit tiền kiểm ở append của đổi thật, trần
    /// **làn thường** của cả hai sổ (`Change` và
    /// `ChangeSpaceConfiguration` đều không khẩn cấp) tiền kiểm ở
    /// record của cả hai đường tươi: đầy `cap - reserve` ở bất kỳ
    /// sổ nào là fail-closed cả `Applied` lẫn `NoChange`, cấm
    /// reclassify kind sang làn khẩn cấp, cấm purge audit hay
    /// evict mục sổ để lấy chỗ. Entry audit còn theo dõi (hoặc
    /// fingerprint thao tác cuối sổ audit) trùng UUID ở đường
    /// tươi là xung đột, không append đè/heal.
    ///
    /// Thử lại exact (cùng `operation_id` là thao tác cuối cấu
    /// hình, cùng chủ thể/thiết bị/cấu hình đề xuất, thẩm quyền +
    /// cả hai bằng chứng tươi, `policy_version` hiện tại bằng kết
    /// cục đã ghi): không append/record/advance/hiệu ứng mới và
    /// **không bị chặn bởi đầy trần/đồng hồ/pha đích**. Tra cứu
    /// **cả hai** sổ phải là `ExactRetry` khớp kết cục đã ghi +
    /// `recorded_at` mục mỗi sổ bằng đúng `recorded_at` thao tác
    /// cuối cấu hình + fingerprint exact (sổ space thêm
    /// `resulting_generation == generation` cấu hình hiện tại, sổ
    /// tài khoản `resulting_generation == None`); một sổ
    /// `Unseen`/lệch bất kỳ trục nào (kể cả transplant/thiếu/thừa
    /// mục, lệch kết cục/`recorded_at`/fingerprint, A-B-A) là
    /// xung đột fail-closed nguyên trạng, cấm heal bằng cách ghi
    /// bổ sung đích còn thiếu. Entry audit cùng UUID còn theo dõi
    /// phải exact mọi trục suy được (nguồn/kind
    /// `ConfigurationChanged` tập trường không rỗng/actor/mốc ghi
    /// thao tác cuối, không item/deadline; kind khớp fingerprint
    /// thao tác cuối sổ audit khi cả hai còn) — vắng do purge
    /// được phép ở thử lại `Applied`; thử lại `NoChange` mà có
    /// entry audit cùng UUID là xung đột. UUID đã có trong một sổ
    /// nhưng không còn là thao tác cuối cấu hình (A-B-A) là
    /// [`SpaceConfigError::OperationConflict`] nguyên trạng, kể
    /// cả fingerprint trình lại exact mục cũ.
    ///
    /// # Residual
    ///
    /// - Fingerprint: **một** fingerprint duy nhất dùng chung cả
    ///   hai sổ, tầng gọi tính và trình, domain **không băm**,
    ///   không chọn thuật toán, chỉ từ chối toàn 0 và so bằng ở
    ///   tra cứu/ghi; cấm fingerprint thứ hai cho sổ tài khoản.
    ///   Fingerprint phải ràng buộc **siêu tập** trục ý định của
    ///   cả hai sổ: ít nhất cấu hình đề xuất + space/chủ thể
    ///   (`account_id`)/thiết bị/định danh thao tác và trục
    ///   `Sensitive` (họ/kind `ChangeSpaceConfiguration`/đích
    ///   space/cặp nhạy cảm); fingerprint mờ không tự chứng minh
    ///   cấu hình đề xuất — kỷ luật call-site, như fingerprint
    ///   `proposed` của bằng chứng xác thực lại (doc module).
    /// - `changed_fields` của entry audit thử lại không suy lại
    ///   được từ aggregate cấu hình (cấu hình trước lần đổi không
    ///   lưu), nên đối chiếu exact ở thử lại phủ mọi trục còn lại +
    ///   kind `ConfigurationChanged` không rỗng (+ khớp kind với
    ///   fingerprint thao tác cuối sổ audit khi còn cả hai).
    /// - Pha vòng đời không re-check tại consume (như composite hai
    ///   aggregate): bằng chứng ủy quyền mint tươi cùng giao dịch
    ///   qua
    ///   [`crate::lifecycle::SpaceLifecycle::authorize_configuration`].
    ///   Account restriction domain tự xét lại tại consume theo
    ///   bảng phân loại `ChangeSpaceConfiguration` trên giá trị ảnh
    ///   chụp, kể cả thử lại exact; giá trị vẫn server-asserted,
    ///   nguồn suy phía app là residual wiring, ảnh chụp không
    ///   sealed và không tuyên bố đóng forge.
    /// - Tiêu hao grant §4.4 nguyên tử, đích directive/notify
    ///   (thông báo/xóa cache/hủy lời mời vẫn là hiệu ứng tầng gọi
    ///   thực thi đúng một lần), nguồn suy account/restriction,
    ///   rate-limit và HTTP/wiring app vẫn ngoài slice này (BLOCK
    ///   wiring); composite này là tiền điều kiện domain, không
    ///   tick gate/nâng AC/khóa crypto.
    ///
    /// # Errors
    ///
    /// Như `change_configuration` trần, cộng
    /// [`SpaceConfigError::SnapshotMismatch`] khi năm aggregate/ảnh
    /// chụp lệch nhau (gồm sổ tài khoản khác chủ),
    /// [`SpaceConfigError::InvalidFingerprint`] fingerprint toàn
    /// 0, [`SpaceConfigError::OperationConflict`] xung đột danh
    /// tính hai sổ/audit (gồm divergence một sổ, A-B-A và heal),
    /// [`SpaceConfigError::AuditLogFull`]/
    /// [`SpaceConfigError::OperationLedgerFull`] đầy trần đích ở
    /// đường tươi, [`SpaceConfigError::ClockRollback`] đồng hồ
    /// đích lùi ở đường tươi và
    /// [`SpaceConfigError::DestinationUnavailable`] đích từ chối
    /// cấu trúc/pha/chính sách/tràn còn lại — mọi biến thể cùng
    /// một `public_code` generic duy nhất, `Debug` che, và mọi
    /// lỗi đều nguyên trạng cả năm aggregate.
    #[allow(clippy::too_many_arguments)]
    pub fn change_configuration_with_lifecycle_audit_and_ledgers(
        &mut self,
        lifecycle: &mut SpaceLifecycle,
        audit_log: &mut SpaceAuditLog,
        space_ledger: &mut SpaceOperationLedger,
        account_ledger: &mut AccountOperationLedger,
        operation_id: SpaceConfigOperationId,
        snapshot: &SpaceConfigurationSnapshot,
        evidence: ConfigureAuthorizationEvidence,
        reauthentication: ConfigurationReauthenticationEvidence,
        proposed: SpaceConfig,
        fingerprint: OperationIntentFingerprint,
        now: UnixSeconds,
    ) -> Result<SpaceConfigAuditedChangeOutcome, SpaceConfigError> {
        // Đối chiếu cấu trúc năm aggregate + ảnh chụp trước mọi
        // thứ: transplant bất kỳ aggregate nào sang space/chủ khác
        // đều fail-closed nguyên trạng, không tra cứu/ghi đích
        // lệch; sổ tài khoản khác chủ là SnapshotMismatch trước
        // mọi lookup/record.
        if lifecycle.space_id() != self.space_id
            || audit_log.space_id() != self.space_id
            || space_ledger.space_id() != self.space_id
            || account_ledger.account_id() != self.owner
            || snapshot.space_id != self.space_id
            || lifecycle.owner() != self.owner
            || lifecycle.owner() != snapshot.expected_owner
            || lifecycle.member() != snapshot.expected_member
            || lifecycle.epoch() != snapshot.epoch
            || lifecycle.policy_version() != snapshot.policy_version
        {
            return Err(SpaceConfigError::SnapshotMismatch);
        }
        // Kế hoạch cấu hình trước tra cứu cả hai sổ: thẩm quyền cấu
        // hình (ảnh chụp + hai bằng chứng) xét xong ở đây, nên đầy
        // trần/xung đột đích không thắng lỗi thẩm quyền.
        let plan = self.plan_change_configuration(
            operation_id,
            snapshot,
            evidence,
            reauthentication,
            proposed,
            now,
        )?;
        if fingerprint.is_zero() {
            return Err(SpaceConfigError::InvalidFingerprint);
        }
        // Tra cứu cả hai sổ với trục mint trong domain suy từ
        // aggregate: một fingerprint duy nhất dùng chung hai sổ là
        // trục ý định duy nhất từ ngoài, còn lại đóng theo ma trận
        // từng sổ.
        let space_lookup =
            space_ledger.lookup(&SpaceOperationLookupAssertion::from_server_verification(
                self.space_id,
                operation_id.as_uuid(),
                SpaceOperationFamily::SpaceConfig,
                SpaceOperationKind::SpaceConfig(SpaceConfigurationOperationKind::Change),
                SpaceOperationTarget::Space(self.space_id),
                Some(self.owner),
                Some(SensitiveAction::ChangeSpaceConfiguration {
                    space: self.space_id,
                }),
                fingerprint,
            ));
        let account_lookup = account_ledger.lookup(
            operation_id.as_uuid(),
            OperationFamily::Sensitive,
            OperationKind::Sensitive(SensitiveOperationKind::ChangeSpaceConfiguration),
            OperationTarget::Sensitive(SensitiveOperationTarget::Space(self.space_id)),
            fingerprint,
            Some(SensitiveAction::ChangeSpaceConfiguration {
                space: self.space_id,
            }),
        );
        if plan.is_retry() {
            // Thử lại exact: cả hai sổ phải chứng minh đúng thao
            // tác đã ghi (kết cục + recorded_at mục mỗi sổ bằng
            // đúng recorded_at thao tác cuối cấu hình + fingerprint
            // exact qua tra cứu; sổ space thêm resulting_generation
            // == generation hiện tại, sổ tài khoản
            // resulting_generation None); một sổ Unseen/lệch bất kỳ
            // trục nào là xung đột nguyên trạng, cấm heal. Không kế
            // hoạch đích nào được lập nên đầy trần/đồng hồ/pha đích
            // không chặn đường này. Loại kế hoạch kiểm exact trước
            // commit: không phải Retry là xung đột fail-closed,
            // không map lặng kết cục commit không tới được (chẳng
            // hạn Applied tươi) thành ack.
            let Some((retry_outcome, retry_recorded_at)) = plan.retry_outcome_and_recorded_at()
            else {
                return Err(SpaceConfigError::OperationConflict);
            };
            let SpaceOperationLookupOutcome::ExactRetry(space_summary) = space_lookup else {
                return Err(SpaceConfigError::OperationConflict);
            };
            let OperationLookupOutcome::ExactRetry(account_summary) = account_lookup else {
                return Err(SpaceConfigError::OperationConflict);
            };
            let (expected_space_outcome, expected_account_outcome) = match retry_outcome {
                RecordedOutcome::Applied => (
                    SpaceOperationRecordedOutcome::SpaceConfig(
                        SpaceConfigurationRecordedOutcome::Applied,
                    ),
                    OperationRecordedOutcome::Sensitive(SensitiveRecordedOutcome::Applied),
                ),
                RecordedOutcome::NoChange => (
                    SpaceOperationRecordedOutcome::SpaceConfig(
                        SpaceConfigurationRecordedOutcome::NoChangeRecorded,
                    ),
                    OperationRecordedOutcome::Sensitive(SensitiveRecordedOutcome::NoChangeRecorded),
                ),
            };
            if space_summary.outcome() != expected_space_outcome
                || space_summary.resulting_generation() != self.generation
                || space_summary.recorded_at() != retry_recorded_at
                || account_summary.outcome() != expected_account_outcome
                || account_summary.resulting_generation().is_some()
                || account_summary.recorded_at() != retry_recorded_at
            {
                return Err(SpaceConfigError::OperationConflict);
            }
            let space_ledger_sequence = space_summary.sequence();
            let account_ledger_sequence = account_summary.sequence();
            let audit_sequence = check_audit_identity(audit_log, operation_id, &plan)?;
            let outcome = self.commit_change_configuration(plan);
            return match (retry_outcome, outcome) {
                (RecordedOutcome::Applied, SpaceConfigChangeOutcome::AlreadyApplied) => {
                    Ok(SpaceConfigAuditedChangeOutcome::AlreadyApplied {
                        audit_sequence,
                        space_ledger_sequence,
                        account_ledger_sequence,
                    })
                }
                (RecordedOutcome::NoChange, SpaceConfigChangeOutcome::NoChange) => {
                    Ok(SpaceConfigAuditedChangeOutcome::NoChange {
                        space_ledger_sequence,
                        account_ledger_sequence,
                    })
                }
                // Không tới được sau kiểm exact loại kế hoạch ở
                // trên (commit thử lại không mutate): lệch cặp kết
                // cục là xung đột fail-closed nguyên trạng, cấm map
                // lặng thành ack NoChange/AlreadyApplied.
                _ => Err(SpaceConfigError::OperationConflict),
            };
        }
        // Đường tươi: cả hai sổ Unseen mới đi tiếp. Một sổ
        // ExactRetry/Conflict còn sổ kia Unseen là divergence
        // (UUID đã ghi một sổ nhưng không còn là thao tác cuối cấu
        // hình A-B-A, sổ có mục mà nguồn chưa ghi heal, hoặc lệch
        // trục/fingerprint) — xung đột nguyên trạng, cấm heal đích
        // còn thiếu.
        if !matches!(space_lookup, SpaceOperationLookupOutcome::Unseen)
            || !matches!(account_lookup, OperationLookupOutcome::Unseen)
        {
            return Err(SpaceConfigError::OperationConflict);
        }
        // Danh tính audit đường tươi: UUID chưa từng append (entry
        // còn theo dõi hay fingerprint thao tác cuối trùng UUID đều
        // xung đột, không append đè/heal).
        check_audit_identity(audit_log, operation_id, &plan)?;
        // Pha sổ audit phải Open ở mọi đường tươi (kể cả NoChange
        // không append): sổ Deleted là tombstone space đã xóa, ghi
        // thao tác cấu hình mới vào hai sổ khử trùng lặp sau đó là
        // lệch liên aggregate fail-closed. Thử lại exact ở trên
        // không bị pha đích chặn.
        if audit_log.phase() != SpaceAuditLogPhase::Open {
            return Err(SpaceConfigError::DestinationUnavailable);
        }
        let resulting_generation = plan.resulting_generation();
        let (space_ledger_outcome, account_ledger_outcome) = match plan.recorded_outcome() {
            RecordedOutcome::Applied => (
                SpaceOperationRecordedOutcome::SpaceConfig(
                    SpaceConfigurationRecordedOutcome::Applied,
                ),
                OperationRecordedOutcome::Sensitive(SensitiveRecordedOutcome::Applied),
            ),
            RecordedOutcome::NoChange => (
                SpaceOperationRecordedOutcome::SpaceConfig(
                    SpaceConfigurationRecordedOutcome::NoChangeRecorded,
                ),
                OperationRecordedOutcome::Sensitive(SensitiveRecordedOutcome::NoChangeRecorded),
            ),
        };
        // Khẳng định hai sổ dùng chung hai đường tươi, cùng một
        // fingerprint; kế hoạch lập theo thứ tự audit → sổ space
        // → sổ tài khoản ở Applied (sổ space → sổ tài khoản ở
        // NoChange), cả hai đều trước mọi commit.
        let space_record_assertion = || {
            VerifiedSpaceOperationRecordAssertion::from_server_verification(
                self.space_id,
                operation_id.as_uuid(),
                SpaceOperationFamily::SpaceConfig,
                SpaceOperationKind::SpaceConfig(SpaceConfigurationOperationKind::Change),
                SpaceOperationTarget::Space(self.space_id),
                Some(self.owner),
                Some(SensitiveAction::ChangeSpaceConfiguration {
                    space: self.space_id,
                }),
                fingerprint,
                space_ledger_outcome,
                resulting_generation,
            )
        };
        let account_record_assertion = || {
            VerifiedOperationRecordAssertion::from_server_verification(
                self.owner,
                operation_id.as_uuid(),
                OperationFamily::Sensitive,
                OperationKind::Sensitive(SensitiveOperationKind::ChangeSpaceConfiguration),
                OperationTarget::Sensitive(SensitiveOperationTarget::Space(self.space_id)),
                Some(SensitiveAction::ChangeSpaceConfiguration {
                    space: self.space_id,
                }),
                fingerprint,
                account_ledger_outcome,
                None,
            )
        };
        match plan.recorded_outcome() {
            RecordedOutcome::Applied => {
                // Kiểm exact loại kế hoạch trước mọi commit: nhánh
                // này chỉ cho đổi thật tươi, thử lại Applied đã trả
                // ở trên; lệch loại là xung đột fail-closed nguyên
                // trạng, không map lặng kết cục commit không tới
                // được thành Applied rỗng hiệu ứng.
                if !plan.is_fresh_applied() {
                    return Err(SpaceConfigError::OperationConflict);
                }
                let (from, to) = plan
                    .policy_advance()
                    .ok_or(SpaceConfigError::SnapshotMismatch)?;
                let changed_fields = plan
                    .changed_fields()
                    .ok_or(SpaceConfigError::SnapshotMismatch)?;
                let advance = lifecycle
                    .plan_configuration_policy_advance(from, to, now)
                    .map_err(map_lifecycle_advance_error)?;
                let audit_plan = audit_log
                    .plan_append(
                        VerifiedSpaceAuditAppendAssertion::from_server_verification(
                            self.space_id,
                            SpaceAuditSource::Config(operation_id),
                            SpaceAuditKind::Config(SpaceConfigAuditKind::ConfigurationChanged {
                                changed_fields,
                            }),
                            SpaceAuditActor::Account(self.owner),
                            None,
                            None,
                            now,
                            None,
                            None,
                        ),
                        now,
                    )
                    .map_err(map_audit_destination_error)?;
                // Kế hoạch audit thử lại exact ở đường tươi nghĩa là
                // entry đã có sẵn mà đối chiếu danh tính trên không
                // thấy (lệch nội bộ): xung đột nguyên trạng, không
                // ack/heal.
                let audit_sequence = audit_plan
                    .sequence()
                    .ok_or(SpaceConfigError::OperationConflict)?;
                let space_ledger_plan = space_ledger
                    .plan_record(space_record_assertion(), now)
                    .map_err(map_space_ledger_destination_error)?;
                let space_ledger_sequence = space_ledger_plan
                    .sequence()
                    .ok_or(SpaceConfigError::OperationConflict)?;
                let account_ledger_plan = account_ledger
                    .plan_record(account_record_assertion(), now)
                    .map_err(map_account_ledger_destination_error)?;
                let account_ledger_sequence = account_ledger_plan
                    .sequence()
                    .ok_or(SpaceConfigError::OperationConflict)?;
                // Mọi kế hoạch đã sẵn sàng: commit tất cả vô điều
                // kiện, không append/record sau mutate nguồn theo
                // nghĩa kiểm tra — mọi kiểm tra đã xong ở trên.
                let outcome = self.commit_change_configuration(plan);
                // Kết cục commit phải là Applied tươi đã kiểm exact
                // loại kế hoạch trước commit; lệch cặp kết cục
                // (không tới được) là xung đột fail-closed trước
                // commit bốn đích còn lại, cấm map lặng thành
                // Applied rỗng hiệu ứng.
                let SpaceConfigChangeOutcome::Applied { effects } = outcome else {
                    return Err(SpaceConfigError::OperationConflict);
                };
                let effects = effects
                    .into_iter()
                    .filter(|effect| {
                        !matches!(
                            effect,
                            SpaceConfigEffect::RecordAudit { .. }
                                | SpaceConfigEffect::AdvanceSpacePolicyVersion { .. }
                        )
                    })
                    .collect();
                lifecycle.commit_configuration_policy_advance(advance);
                audit_log.commit_append(audit_plan);
                space_ledger.commit_record(space_ledger_plan);
                account_ledger.commit_record(account_ledger_plan);
                Ok(SpaceConfigAuditedChangeOutcome::Applied {
                    effects,
                    audit_sequence,
                    space_ledger_sequence,
                    account_ledger_sequence,
                })
            }
            RecordedOutcome::NoChange => {
                // NoChange tươi: hai sổ khử trùng lặp ghi
                // NoChangeRecorded, không audit/advance nên đầy/
                // đồng hồ audit và trần vòng đời không chặn (pha
                // audit Open đã tiền kiểm chung đường tươi ở trên);
                // đầy trần làn thường bất kỳ sổ nào fail-closed
                // nguyên trạng cả năm.
                let space_ledger_plan = space_ledger
                    .plan_record(space_record_assertion(), now)
                    .map_err(map_space_ledger_destination_error)?;
                let space_ledger_sequence = space_ledger_plan
                    .sequence()
                    .ok_or(SpaceConfigError::OperationConflict)?;
                let account_ledger_plan = account_ledger
                    .plan_record(account_record_assertion(), now)
                    .map_err(map_account_ledger_destination_error)?;
                let account_ledger_sequence = account_ledger_plan
                    .sequence()
                    .ok_or(SpaceConfigError::OperationConflict)?;
                self.commit_change_configuration(plan);
                space_ledger.commit_record(space_ledger_plan);
                account_ledger.commit_record(account_ledger_plan);
                Ok(SpaceConfigAuditedChangeOutcome::NoChange {
                    space_ledger_sequence,
                    account_ledger_sequence,
                })
            }
        }
    }

    /// Cổng chuyển thời hạn fail-closed (điểm chờ Smith, doc module):
    /// đề xuất `TimeLimited` mà deadline tính được đã tới hạn bị từ
    /// chối kể cả khi phần thời hạn không đổi; không sửa thời hạn sau
    /// khi đã tới hạn; không đổi mốc đếm sau khi thành viên đã tham
    /// gia và thời hạn thêm mới sau khi đã tham gia chỉ được đếm từ
    /// lúc tham gia; không đề xuất deadline đã ở quá khứ.
    fn check_expiry_transition(
        &self,
        snapshot: &SpaceConfigurationSnapshot,
        proposed: SpaceConfig,
        now: UnixSeconds,
    ) -> Result<(), SpaceConfigError> {
        // (B4a) TimeLimited mà deadline tính được <= now: từ chối kể cả
        // expiry không đổi (đổi trường khác/NoChange).
        if proposed.access_mode == AccessMode::TimeLimited
            && deadline_already_elapsed(
                proposed.expiry_deadline(self.created_at, snapshot.member_joined_at),
                now,
            )?
        {
            return Err(SpaceConfigError::ProposedExpiryAlreadyElapsed);
        }
        if self.config.expiry != proposed.expiry {
            // Deadline hiện tại tràn số không chặn đường sửa cấu hình
            // đó (xem `deadline_already_elapsed`); deadline đề xuất
            // vẫn bị kiểm tràn ở dưới.
            if deadline_already_elapsed(self.expiry_deadline(snapshot.member_joined_at), now)? {
                return Err(SpaceConfigError::ExtensionAfterExpiry);
            }
            // (B4b) Đã tham gia: đổi mốc đếm bị chặn cả hai chiều, và
            // thời hạn thêm mới (kể cả bỏ hạn rồi thêm lại) chỉ được
            // FromJoin — FromCreation chỉ hợp lệ khi nó đã là mốc đếm
            // hiện tại từ trước khi tham gia. Khóa đường hai bước
            // bỏ-rồi-thêm.
            if snapshot.member_joined_at.is_some()
                && let Some(next) = proposed.expiry
                && match self.config.expiry {
                    Some(current) => current.start != next.start,
                    None => next.start == ExpiryStart::FromCreation,
                }
            {
                return Err(SpaceConfigError::ExpiryStartChangeAfterJoin);
            }
            if let Some(deadline) =
                proposed.expiry_deadline(self.created_at, snapshot.member_joined_at)?
                && deadline <= now
            {
                return Err(SpaceConfigError::ProposedExpiryAlreadyElapsed);
            }
        }
        Ok(())
    }
}

/// Bản ghi lưu trữ của aggregate cấu hình. Không `Clone`: một bản sao
/// trong bộ nhớ là một cấu hình song song sau khi bản gốc đã đổi. Chỉ
/// đến từ CSDL, không bao giờ nhận từ request. Không lưu
/// `policy_version` hiện tại (vòng đời/hàng space sở hữu duy nhất);
/// chỉ thao tác cuối giữ `resulting_policy_version` cho thử lại.
pub struct SpaceConfigurationRecord {
    space_id: SpaceId,
    owner: AccountId,
    config: SpaceConfig,
    generation: u64,
    created_at: UnixSeconds,
    last_event_at: UnixSeconds,
    last_operation: Option<SpaceConfigLastOperation>,
}

impl SpaceConfigurationRecord {
    /// Dựng bản ghi từ một hàng CSDL. Tính nhất quán kiểm ở
    /// `SpaceConfiguration::rehydrate`, không ở đây.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) fn from_storage(
        space_id: SpaceId,
        owner: AccountId,
        config: SpaceConfig,
        generation: u64,
        created_at: UnixSeconds,
        last_event_at: UnixSeconds,
        last_operation: Option<SpaceConfigLastOperation>,
    ) -> Self {
        Self {
            space_id,
            owner,
            config,
            generation,
            created_at,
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
    pub const fn config(&self) -> SpaceConfig {
        self.config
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
    pub const fn last_operation(&self) -> Option<SpaceConfigLastOperation> {
        self.last_operation
    }
}

impl SpaceConfiguration {
    /// Bản ghi để tầng gọi lưu trong cùng giao dịch/CAS `generation`
    /// với hiệu ứng đã phát (gồm tăng `policy_version` vòng đời/hàng
    /// space khi đổi thật).
    #[must_use]
    pub fn to_record(&self) -> SpaceConfigurationRecord {
        SpaceConfigurationRecord {
            space_id: self.space_id,
            owner: self.owner,
            config: self.config,
            generation: self.generation,
            created_at: self.created_at,
            last_event_at: self.last_event_at,
            last_operation: self.last_operation,
        }
    }

    /// Dựng lại aggregate từ bản ghi CSDL, đối chiếu hàng rào kỳ vọng
    /// độc lập (space/chủ/`generation` phải bằng; không có
    /// `policy_version` vì cấu hình không sở hữu nó) và kiểm toàn bộ
    /// nhất quán: cấu hình trong bản ghi validate lại, `generation`
    /// khác 0, mốc thời gian đơn điệu và không ở tương lai so với
    /// `now`, và thao tác cuối khả thi: chưa có thao tác thì mốc sự
    /// kiện cuối là mốc tạo (nhưng `generation` có thể lớn hơn 1 do
    /// chuyển chủ cập nhật chủ, hàng rào kỳ vọng neo giá trị này); có
    /// thao tác thì `generation` ít nhất 2, cấu hình đề xuất của nó
    /// phải bằng cấu hình hiện tại (cả `Applied` lẫn `NoChange` đều
    /// kết thúc ở cấu hình đó và chưa thao tác nào sau nó),
    /// `resulting_policy_version` ít nhất 1 (`Applied` ít nhất 2 vì
    /// tăng checked từ `policy_version` hiện tại ít nhất 1),
    /// `recorded_at` bằng mốc sự kiện cuối. Chủ thể thao tác cuối có
    /// thể là chủ cũ trước chuyển chủ nên không đối chiếu với chủ hiện
    /// tại; `policy_version` vòng đời tự tăng ngoài cấu hình khi
    /// chuyển chủ nên không đối chiếu ở đây — thử lại thao tác cuối
    /// sau đó lệch kết cục đã ghi và bị từ chối ở
    /// `change_configuration` trần.
    ///
    /// # Errors
    ///
    /// [`SpaceConfigError::SnapshotMismatch`] khi hàng rào kỳ vọng
    /// lệch, [`SpaceConfigError::InvalidRecord`] khi bất kỳ bất biến
    /// nào khác vỡ.
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) fn rehydrate(
        record: SpaceConfigurationRecord,
        expected: &ExpectedSpaceConfigurationBinding,
        now: UnixSeconds,
    ) -> Result<Self, SpaceConfigError> {
        if record.space_id != expected.space_id
            || record.owner != expected.owner
            || record.generation != expected.generation
        {
            return Err(SpaceConfigError::SnapshotMismatch);
        }
        let invalid = SpaceConfigError::InvalidRecord;
        if record.config.validate().is_err()
            || record
                .config
                .expiry_deadline(record.created_at, None)
                .is_err()
            || record.generation == 0
            || record.created_at > record.last_event_at
            || record.last_event_at > now
        {
            return Err(invalid);
        }
        match record.last_operation {
            None => {
                if record.last_event_at != record.created_at {
                    return Err(invalid);
                }
            }
            Some(last) => {
                if record.generation < 2
                    || last.proposed.validate().is_err()
                    || last.proposed != record.config
                    || last.resulting_policy_version.get() == 0
                    || last.recorded_at != record.last_event_at
                    || last.recorded_at < record.created_at
                    || (last.outcome == RecordedOutcome::Applied
                        && last.resulting_policy_version.get() < 2)
                {
                    return Err(invalid);
                }
            }
        }
        Ok(Self {
            space_id: record.space_id,
            owner: record.owner,
            config: record.config,
            generation: record.generation,
            created_at: record.created_at,
            last_event_at: record.last_event_at,
            last_operation: record.last_operation,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::{
        CloudConnectionId, LifecycleOperationId, SpaceAuditOperationId, StorageConnectionId,
    };
    use crate::lease::CoOnlineRequirement;
    use crate::lifecycle::{DeleteMode, LifecycleEventKind};
    use crate::operation_ledger::AccountOperationLedgerPolicy;
    use crate::sensitive_action::RestrictionInitiator;
    use crate::space_audit_log::{SpaceAuditLogPhase, SpaceAuditLogPolicy};
    use crate::space_operation_ledger::SpaceOperationLedgerPolicy;

    const T0: UnixSeconds = UnixSeconds::new(1_700_000_000);

    fn at(offset_secs: i64) -> UnixSeconds {
        UnixSeconds::new(T0.get() + offset_secs)
    }

    struct Fx {
        space: SpaceId,
        owner: AccountId,
        member: AccountId,
        device: DeviceId,
        other_device: DeviceId,
    }

    fn fx() -> Fx {
        Fx {
            space: SpaceId::new(),
            owner: AccountId::new(),
            member: AccountId::new(),
            device: DeviceId::new(),
            other_device: DeviceId::new(),
        }
    }

    fn perms(can_view: bool, can_add: bool) -> MemberPermissions {
        MemberPermissions {
            can_view,
            can_add,
            can_delete_own_items: false,
            can_delete_space: false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn cfg(
        member_permissions: MemberPermissions,
        access_mode: AccessMode,
        expiry: Option<SpaceExpiry>,
        watermark_enabled: bool,
        cache_enabled: bool,
        unknown_device_policy: UnknownDevicePolicy,
    ) -> SpaceConfig {
        SpaceConfig::new(
            member_permissions,
            access_mode,
            expiry,
            watermark_enabled,
            cache_enabled,
            unknown_device_policy,
        )
        .unwrap()
    }

    fn base() -> SpaceConfig {
        cfg(
            perms(true, false),
            AccessMode::Free,
            None,
            true,
            true,
            UnknownDevicePolicy::Block,
        )
    }

    fn expiry(duration_secs: i64, start: ExpiryStart, behavior: ExpiryBehavior) -> SpaceExpiry {
        SpaceExpiry::new(duration_secs, start, behavior).unwrap()
    }

    fn agg_with(f: &Fx, config: SpaceConfig) -> SpaceConfiguration {
        SpaceConfiguration::create(f.space, f.owner, config, T0)
            .unwrap()
            .configuration
    }

    fn agg(f: &Fx) -> SpaceConfiguration {
        agg_with(f, base())
    }

    /// `policy_version` hiện tại phía vòng đời/hàng space trong test:
    /// khởi đầu 1, sau mỗi thao tác cấu hình bằng kết cục đã ghi (tầng
    /// gọi đã thực thi hiệu ứng tăng). Aggregate không lưu nó.
    fn current_policy_version(aggregate: &SpaceConfiguration) -> PolicyVersion {
        aggregate
            .last_operation()
            .map_or(PolicyVersion::new(1), |last| last.resulting_policy_version)
    }

    /// Ảnh chụp fixture nền: tài khoản chủ thật sự không hạn chế
    /// (`restriction: None`); ca hạn chế đặt giá trị thật tường minh
    /// trên bản sao ảnh chụp này.
    fn snapshot(
        f: &Fx,
        aggregate: &SpaceConfiguration,
        with_member: bool,
    ) -> SpaceConfigurationSnapshot {
        SpaceConfigurationSnapshot {
            space_id: f.space,
            actor: f.owner,
            device_id: f.device,
            account: AccountState::Active,
            membership: MembershipState::Active(Role::Owner),
            device: DeviceState::Active(DeviceContext::Primary),
            expected_owner: aggregate.owner(),
            expected_member: with_member.then_some(f.member),
            member_joined_at: with_member.then_some(at(10)),
            epoch: Epoch::INITIAL,
            policy_version: current_policy_version(aggregate),
            restriction: AccountRestriction::None,
        }
    }

    fn evidence(
        f: &Fx,
        aggregate: &SpaceConfiguration,
        operation_id: SpaceConfigOperationId,
        proposed: SpaceConfig,
        with_member: bool,
        now: UnixSeconds,
    ) -> ConfigureAuthorizationEvidence {
        ConfigureAuthorizationEvidence::new(
            f.space,
            f.owner,
            f.device,
            Epoch::INITIAL,
            current_policy_version(aggregate),
            with_member.then_some(f.member),
            with_member.then_some(at(10)),
            operation_id,
            proposed,
            now,
            UnixSeconds::new(now.get() + 300),
        )
    }

    fn reauthentication(
        f: &Fx,
        operation_id: SpaceConfigOperationId,
        proposed: SpaceConfig,
        now: UnixSeconds,
    ) -> ConfigurationReauthenticationEvidence {
        ConfigurationReauthenticationEvidence::new(
            f.space,
            f.owner,
            f.device,
            operation_id,
            proposed,
            now,
            UnixSeconds::new(now.get() + 300),
        )
    }

    fn change_with_id(
        f: &Fx,
        aggregate: &mut SpaceConfiguration,
        operation_id: SpaceConfigOperationId,
        proposed: SpaceConfig,
        now: UnixSeconds,
        with_member: bool,
    ) -> Result<SpaceConfigChangeOutcome, SpaceConfigError> {
        let snap = snapshot(f, aggregate, with_member);
        let ev = evidence(f, aggregate, operation_id, proposed, with_member, now);
        let reauth = reauthentication(f, operation_id, proposed, now);
        aggregate.change_configuration(operation_id, &snap, ev, reauth, proposed, now)
    }

    fn change(
        f: &Fx,
        aggregate: &mut SpaceConfiguration,
        proposed: SpaceConfig,
        now: UnixSeconds,
        with_member: bool,
    ) -> Result<SpaceConfigChangeOutcome, SpaceConfigError> {
        change_with_id(
            f,
            aggregate,
            SpaceConfigOperationId::new(),
            proposed,
            now,
            with_member,
        )
    }

    fn lifecycle_with(
        space: SpaceId,
        owner: AccountId,
        member: Option<AccountId>,
        epoch: Epoch,
        policy_version: PolicyVersion,
        now: UnixSeconds,
    ) -> SpaceLifecycle {
        SpaceLifecycle::new(
            space,
            owner,
            member,
            DeleteMode::Recovery24h,
            epoch,
            policy_version,
            now,
        )
        .unwrap()
    }

    fn lifecycle(f: &Fx, with_member: bool) -> SpaceLifecycle {
        lifecycle_with(
            f.space,
            f.owner,
            with_member.then_some(f.member),
            Epoch::INITIAL,
            PolicyVersion::new(1),
            T0,
        )
    }

    fn change_with_lifecycle_id(
        f: &Fx,
        aggregate: &mut SpaceConfiguration,
        lifecycle: &mut SpaceLifecycle,
        operation_id: SpaceConfigOperationId,
        proposed: SpaceConfig,
        now: UnixSeconds,
        with_member: bool,
    ) -> Result<SpaceConfigChangeOutcome, SpaceConfigError> {
        let snap = snapshot(f, aggregate, with_member);
        let ev = evidence(f, aggregate, operation_id, proposed, with_member, now);
        let reauth = reauthentication(f, operation_id, proposed, now);
        aggregate.change_configuration_with_lifecycle(
            lifecycle,
            operation_id,
            &snap,
            ev,
            reauth,
            proposed,
            now,
        )
    }

    fn changed_watermark() -> SpaceConfig {
        cfg(
            perms(true, false),
            AccessMode::Free,
            None,
            false,
            true,
            UnknownDevicePolicy::Block,
        )
    }

    /// (policy_version vòng đời hiện tại suy từ kết cục cuối/khởi đầu,
    /// generation, cấu hình) để assert trạng thái không đổi khi từ chối.
    fn state(aggregate: &SpaceConfiguration) -> (u64, u64, SpaceConfig) {
        (
            current_policy_version(aggregate).get(),
            aggregate.generation(),
            aggregate.config(),
        )
    }

    fn applied_effects(outcome: SpaceConfigChangeOutcome) -> Vec<SpaceConfigEffect> {
        match outcome {
            SpaceConfigChangeOutcome::Applied { effects } => effects,
            other => panic!("expected Applied, got {other:?}"),
        }
    }

    fn audit_changed_fields(effects: &[SpaceConfigEffect]) -> ChangedFields {
        effects
            .iter()
            .find_map(|effect| match effect {
                SpaceConfigEffect::RecordAudit {
                    kind: SpaceConfigAuditKind::ConfigurationChanged { changed_fields },
                } => Some(*changed_fields),
                _ => None,
            })
            .expect("audit effect")
    }

    fn fp(seed: u8) -> OperationIntentFingerprint {
        OperationIntentFingerprint::from_bytes([seed; 32])
    }

    /// Năm aggregate nhất quán genesis: cấu hình generation 1,
    /// vòng đời pv 1, audit `SpaceCreated` sequence 1 (generation
    /// 2), sổ space genesis config/storage sequence 1–2
    /// (generation 3), sổ tài khoản genesis sequence 1
    /// (generation 2), cùng một định danh genesis cấu hình cho
    /// audit + sổ space như bundle tạo space.
    struct Bundle {
        aggregate: SpaceConfiguration,
        lifecycle: SpaceLifecycle,
        audit: SpaceAuditLog,
        ledger: SpaceOperationLedger,
        account_ledger: AccountOperationLedger,
    }

    fn bundle_with(f: &Fx, with_member: bool, audit_cap: u64, ledger_cap: u64) -> Bundle {
        let genesis_id = SpaceConfigOperationId::new();
        let mut audit = SpaceAuditLog::create(
            f.space,
            SpaceAuditLogPolicy {
                max_tracked_entries: audit_cap,
            },
            T0,
        )
        .unwrap();
        audit
            .append(
                VerifiedSpaceAuditAppendAssertion::from_server_verification(
                    f.space,
                    SpaceAuditSource::Config(genesis_id),
                    SpaceAuditKind::Config(SpaceConfigAuditKind::SpaceCreated),
                    SpaceAuditActor::Account(f.owner),
                    None,
                    None,
                    T0,
                    None,
                    None,
                ),
                T0,
            )
            .unwrap();
        let (ledger, _) = SpaceOperationLedger::create_genesis(
            f.space,
            f.owner,
            SpaceOperationLedgerPolicy {
                max_tracked_entries: ledger_cap,
            },
            genesis_id.as_uuid(),
            fp(41),
            SpaceConfigOperationId::new().as_uuid(),
            fp(42),
            CloudConnectionId::new(),
            StorageConnectionId::new(),
            T0,
        )
        .unwrap();
        let (account_ledger, _) = AccountOperationLedger::create_genesis(
            f.owner,
            AccountOperationLedgerPolicy {
                max_tracked_entries: 100,
            },
            SpaceConfigOperationId::new().as_uuid(),
            fp(43),
            T0,
        )
        .unwrap();
        Bundle {
            aggregate: agg(f),
            lifecycle: lifecycle(f, with_member),
            audit,
            ledger,
            account_ledger,
        }
    }

    fn bundle(f: &Fx, with_member: bool) -> Bundle {
        bundle_with(f, with_member, 100, 100)
    }

    #[allow(clippy::too_many_arguments)]
    fn change_audited_id(
        f: &Fx,
        b: &mut Bundle,
        operation_id: SpaceConfigOperationId,
        proposed: SpaceConfig,
        now: UnixSeconds,
        with_member: bool,
        fingerprint: OperationIntentFingerprint,
    ) -> Result<SpaceConfigAuditedChangeOutcome, SpaceConfigError> {
        let snap = snapshot(f, &b.aggregate, with_member);
        let ev = evidence(f, &b.aggregate, operation_id, proposed, with_member, now);
        let reauth = reauthentication(f, operation_id, proposed, now);
        b.aggregate
            .change_configuration_with_lifecycle_audit_and_ledgers(
                &mut b.lifecycle,
                &mut b.audit,
                &mut b.ledger,
                &mut b.account_ledger,
                operation_id,
                &snap,
                ev,
                reauth,
                proposed,
                fingerprint,
                now,
            )
    }

    /// Như `change_audited_id` nhưng ảnh chụp mang `restriction`
    /// tường minh (giá trị thật của ca xét, không mặc định lén):
    /// bằng chứng vẫn tươi/đúng gắn kết như lần mint trước khi hạn
    /// chế xuất hiện.
    #[allow(clippy::too_many_arguments)]
    fn change_audited_restriction(
        f: &Fx,
        b: &mut Bundle,
        operation_id: SpaceConfigOperationId,
        proposed: SpaceConfig,
        now: UnixSeconds,
        restriction: AccountRestriction,
        fingerprint: OperationIntentFingerprint,
    ) -> Result<SpaceConfigAuditedChangeOutcome, SpaceConfigError> {
        let mut snap = snapshot(f, &b.aggregate, true);
        snap.restriction = restriction;
        let ev = evidence(f, &b.aggregate, operation_id, proposed, true, now);
        let reauth = reauthentication(f, operation_id, proposed, now);
        b.aggregate
            .change_configuration_with_lifecycle_audit_and_ledgers(
                &mut b.lifecycle,
                &mut b.audit,
                &mut b.ledger,
                &mut b.account_ledger,
                operation_id,
                &snap,
                ev,
                reauth,
                proposed,
                fingerprint,
                now,
            )
    }

    /// Trạng thái quan sát được của cả năm aggregate để assert
    /// nguyên trạng khi lỗi/thử lại: generation/pv/cấu hình/thao tác
    /// cuối/mốc sự kiện/sequence/pha/trần theo dõi.
    #[derive(Debug, PartialEq)]
    struct BundleState {
        config_generation: u64,
        config: SpaceConfig,
        config_last_operation: Option<SpaceConfigLastOperation>,
        config_last_event_at: UnixSeconds,
        policy_version: PolicyVersion,
        lifecycle_generation: u64,
        lifecycle_last_event_at: UnixSeconds,
        audit_generation: u64,
        audit_last_sequence: u64,
        audit_tracked: u64,
        audit_phase: SpaceAuditLogPhase,
        ledger_generation: u64,
        ledger_last_sequence: u64,
        ledger_tracked: u64,
        account_ledger_generation: u64,
        account_ledger_last_sequence: u64,
        account_ledger_tracked: u64,
    }

    /// Gọi composite năm aggregate với actor ảnh chụp là thành viên
    /// (không phải chủ): lỗi thẩm quyền `NotAuthorized` phải thắng
    /// mọi lỗi đích/fingerprint ở test tiền lệ.
    #[allow(clippy::too_many_arguments)]
    fn change_audited_not_owner(
        f: &Fx,
        b: &mut Bundle,
        operation_id: SpaceConfigOperationId,
        proposed: SpaceConfig,
        now: UnixSeconds,
        fingerprint: OperationIntentFingerprint,
    ) -> Result<SpaceConfigAuditedChangeOutcome, SpaceConfigError> {
        let mut snap = snapshot(f, &b.aggregate, true);
        snap.actor = f.member;
        let ev = evidence(f, &b.aggregate, operation_id, proposed, true, now);
        let reauth = reauthentication(f, operation_id, proposed, now);
        b.aggregate
            .change_configuration_with_lifecycle_audit_and_ledgers(
                &mut b.lifecycle,
                &mut b.audit,
                &mut b.ledger,
                &mut b.account_ledger,
                operation_id,
                &snap,
                ev,
                reauth,
                proposed,
                fingerprint,
                now,
            )
    }

    /// Ghi tay một mục sổ `Change` như consumer nội bộ cũ, để dựng
    /// trạng thái lệch đích (heal/A-B-A) cho composite năm aggregate
    /// đối chiếu.
    fn record_ledger_change(
        b: &mut Bundle,
        f: &Fx,
        operation_id: SpaceConfigOperationId,
        outcome: SpaceConfigurationRecordedOutcome,
        resulting_generation: u64,
        fingerprint: OperationIntentFingerprint,
        now: UnixSeconds,
    ) {
        b.ledger
            .record(
                VerifiedSpaceOperationRecordAssertion::from_server_verification(
                    f.space,
                    operation_id.as_uuid(),
                    SpaceOperationFamily::SpaceConfig,
                    SpaceOperationKind::SpaceConfig(SpaceConfigurationOperationKind::Change),
                    SpaceOperationTarget::Space(f.space),
                    Some(f.owner),
                    Some(SensitiveAction::ChangeSpaceConfiguration { space: f.space }),
                    fingerprint,
                    SpaceOperationRecordedOutcome::SpaceConfig(outcome),
                    resulting_generation,
                ),
                now,
            )
            .unwrap();
    }

    /// Ghi tay một mục sổ tài khoản họ `Sensitive`/
    /// `ChangeSpaceConfiguration` như consumer nội bộ cũ, để dựng
    /// trạng thái lệch đích (divergence/heal/A-B-A) cho composite
    /// năm aggregate đối chiếu.
    fn record_account_change(
        b: &mut Bundle,
        f: &Fx,
        operation_id: SpaceConfigOperationId,
        outcome: SensitiveRecordedOutcome,
        fingerprint: OperationIntentFingerprint,
        now: UnixSeconds,
    ) {
        b.account_ledger
            .record(
                VerifiedOperationRecordAssertion::from_server_verification(
                    f.owner,
                    operation_id.as_uuid(),
                    OperationFamily::Sensitive,
                    OperationKind::Sensitive(SensitiveOperationKind::ChangeSpaceConfiguration),
                    OperationTarget::Sensitive(SensitiveOperationTarget::Space(f.space)),
                    Some(SensitiveAction::ChangeSpaceConfiguration { space: f.space }),
                    fingerprint,
                    OperationRecordedOutcome::Sensitive(outcome),
                    None,
                ),
                now,
            )
            .unwrap();
    }

    /// Append tay một entry audit `ConfigurationChanged` như consumer
    /// nội bộ cũ, để dựng trạng thái lệch danh tính audit.
    fn append_config_audit(
        b: &mut Bundle,
        f: &Fx,
        operation_id: SpaceConfigOperationId,
        actor: AccountId,
        occurred_at: UnixSeconds,
        now: UnixSeconds,
    ) {
        b.audit
            .append(
                VerifiedSpaceAuditAppendAssertion::from_server_verification(
                    f.space,
                    SpaceAuditSource::Config(operation_id),
                    SpaceAuditKind::Config(SpaceConfigAuditKind::ConfigurationChanged {
                        changed_fields: ChangedFields::WATERMARK,
                    }),
                    SpaceAuditActor::Account(actor),
                    None,
                    None,
                    occurred_at,
                    None,
                    None,
                ),
                now,
            )
            .unwrap();
    }

    fn bundle_state(b: &Bundle) -> BundleState {
        BundleState {
            config_generation: b.aggregate.generation(),
            config: b.aggregate.config(),
            config_last_operation: b.aggregate.last_operation(),
            config_last_event_at: b.aggregate.last_event_at(),
            policy_version: b.lifecycle.policy_version(),
            lifecycle_generation: b.lifecycle.generation(),
            lifecycle_last_event_at: b.lifecycle.last_event_at(),
            audit_generation: b.audit.generation(),
            audit_last_sequence: b.audit.last_sequence(),
            audit_tracked: b.audit.tracked_count(),
            audit_phase: b.audit.phase(),
            ledger_generation: b.ledger.generation(),
            ledger_last_sequence: b.ledger.last_sequence(),
            ledger_tracked: b.ledger.tracked_count(),
            account_ledger_generation: b.account_ledger.generation(),
            account_ledger_last_sequence: b.account_ledger.last_sequence(),
            account_ledger_tracked: b.account_ledger.entry_count(),
        }
    }

    #[test]
    fn validation_matrix_duration_and_time_limited_consistency() {
        for duration in [0, -1, i64::MIN] {
            assert_eq!(
                SpaceExpiry::new(duration, ExpiryStart::FromJoin, ExpiryBehavior::CeaseAccess),
                Err(SpaceConfigError::InvalidConfiguration)
            );
        }
        let some = expiry(3600, ExpiryStart::FromJoin, ExpiryBehavior::CeaseAccess);
        // TimeLimited bắt buộc có thời hạn.
        assert_eq!(
            SpaceConfig::new(
                perms(true, false),
                AccessMode::TimeLimited,
                None,
                true,
                true,
                UnknownDevicePolicy::Block,
            ),
            Err(SpaceConfigError::InvalidConfiguration)
        );
        // Free/CoOnline đặt thêm hạn vẫn hợp lệ (FR-04); TimeLimited có
        // hạn hợp lệ.
        for mode in [
            AccessMode::Free,
            AccessMode::CoOnline(CoOnlineRequirement::BothInSpace),
            AccessMode::TimeLimited,
        ] {
            let config = cfg(
                perms(true, false),
                mode,
                Some(some),
                false,
                false,
                UnknownDevicePolicy::WarnAndAllow,
            );
            assert_eq!(config.access_mode(), mode);
            assert_eq!(config.expiry(), Some(some));
            assert!(!config.watermark_enabled());
            assert!(!config.cache_enabled());
            assert_eq!(
                config.unknown_device_policy(),
                UnknownDevicePolicy::WarnAndAllow
            );
        }
        assert_eq!(some.duration_secs(), 3600);
        assert_eq!(some.start(), ExpiryStart::FromJoin);
        assert_eq!(some.behavior(), ExpiryBehavior::CeaseAccess);
    }

    #[test]
    fn invalid_config_from_storage_rejected_at_create_and_change() {
        let f = fx();
        let invalid = SpaceConfig::from_storage(
            perms(true, false),
            AccessMode::TimeLimited,
            None,
            true,
            true,
            UnknownDevicePolicy::Block,
        );
        assert_eq!(
            SpaceConfiguration::create(f.space, f.owner, invalid, T0).map(|_| ()),
            Err(SpaceConfigError::InvalidConfiguration)
        );
        let bad_duration = SpaceConfig::from_storage(
            perms(true, false),
            AccessMode::Free,
            Some(SpaceExpiry::from_storage(
                0,
                ExpiryStart::FromCreation,
                ExpiryBehavior::DeleteSpace,
            )),
            true,
            true,
            UnknownDevicePolicy::Block,
        );
        let mut aggregate = agg(&f);
        let before = state(&aggregate);
        for proposed in [invalid, bad_duration] {
            assert_eq!(
                change(&f, &mut aggregate, proposed, at(20), false),
                Err(SpaceConfigError::InvalidConfiguration)
            );
            assert_eq!(state(&aggregate), before);
            assert_eq!(aggregate.last_event_at(), T0);
            assert_eq!(aggregate.last_operation(), None);
        }
    }

    #[test]
    fn creation_starts_generation_one_with_audit_only_policy_owned_by_lifecycle() {
        let f = fx();
        let created = SpaceConfiguration::create(f.space, f.owner, base(), T0).unwrap();
        let aggregate = created.configuration;
        assert_eq!(
            created.effects,
            vec![SpaceConfigEffect::RecordAudit {
                kind: SpaceConfigAuditKind::SpaceCreated
            }]
        );
        assert_eq!(aggregate.space_id(), f.space);
        assert_eq!(aggregate.owner(), f.owner);
        assert_eq!(aggregate.config(), base());
        // policy_version khởi đầu 1 do vòng đời/hàng space sở hữu, aggregate không lưu.
        assert_eq!(current_policy_version(&aggregate), PolicyVersion::new(1));
        assert_eq!(aggregate.generation(), 1);
        assert_eq!(aggregate.created_at(), T0);
        assert_eq!(aggregate.last_event_at(), T0);
        assert_eq!(aggregate.last_operation(), None);
    }

    #[test]
    fn composite_applied_advances_lifecycle_once_and_strips_advance_effect() {
        let f = fx();
        // Có thành viên: audit + notify giữ lại, Advance bị rút vì
        // composite đã thực thi; pv/generation hai aggregate cùng +1.
        let mut aggregate = agg(&f);
        let mut lc = lifecycle(&f, true);
        let proposed = changed_watermark();
        let effects = applied_effects(
            change_with_lifecycle_id(
                &f,
                &mut aggregate,
                &mut lc,
                SpaceConfigOperationId::new(),
                proposed,
                at(20),
                true,
            )
            .unwrap(),
        );
        assert_eq!(
            effects,
            vec![
                SpaceConfigEffect::RecordAudit {
                    kind: SpaceConfigAuditKind::ConfigurationChanged {
                        changed_fields: ChangedFields::WATERMARK
                    }
                },
                SpaceConfigEffect::NotifyMemberBeforeNextView,
            ]
        );
        assert_eq!(lc.policy_version(), PolicyVersion::new(2));
        assert_eq!(lc.generation(), 1);
        assert_eq!(lc.last_event_at(), at(20));
        assert!(lc.to_record().last_operation().is_none());
        assert_eq!(aggregate.generation(), 2);
        assert_eq!(aggregate.config(), proposed);
        // Chưa thành viên: audit + hủy lời mời giữ lại, Advance bị rút.
        let mut aggregate = agg(&f);
        let mut lc = lifecycle(&f, false);
        let effects = applied_effects(
            change_with_lifecycle_id(
                &f,
                &mut aggregate,
                &mut lc,
                SpaceConfigOperationId::new(),
                proposed,
                at(20),
                false,
            )
            .unwrap(),
        );
        assert_eq!(
            effects,
            vec![
                SpaceConfigEffect::RecordAudit {
                    kind: SpaceConfigAuditKind::ConfigurationChanged {
                        changed_fields: ChangedFields::WATERMARK
                    }
                },
                SpaceConfigEffect::InvalidatePendingInvite,
            ]
        );
        assert_eq!(lc.policy_version(), PolicyVersion::new(2));
        assert_eq!(lc.generation(), 1);
    }

    #[test]
    fn composite_exact_retry_and_no_change_do_not_advance() {
        let f = fx();
        let mut aggregate = agg(&f);
        let mut lc = lifecycle(&f, true);
        let operation_id = SpaceConfigOperationId::new();
        let proposed = changed_watermark();
        applied_effects(
            change_with_lifecycle_id(
                &f,
                &mut aggregate,
                &mut lc,
                operation_id,
                proposed,
                at(20),
                true,
            )
            .unwrap(),
        );
        // Thử lại exact sau advance (bằng chứng tươi, pv kết cục đã
        // ghi): AlreadyApplied, không advance lần hai, generation hai
        // phía nguyên trạng.
        let outcome = change_with_lifecycle_id(
            &f,
            &mut aggregate,
            &mut lc,
            operation_id,
            proposed,
            at(30),
            true,
        )
        .unwrap();
        assert_eq!(outcome, SpaceConfigChangeOutcome::AlreadyApplied);
        assert_eq!(lc.policy_version(), PolicyVersion::new(2));
        assert_eq!(lc.generation(), 1);
        assert_eq!(lc.last_event_at(), at(20));
        assert_eq!(aggregate.generation(), 2);
        // NoChange: ghi thao tác + generation cấu hình, vòng đời yên.
        let no_change_id = SpaceConfigOperationId::new();
        let outcome = change_with_lifecycle_id(
            &f,
            &mut aggregate,
            &mut lc,
            no_change_id,
            proposed,
            at(40),
            true,
        )
        .unwrap();
        assert_eq!(outcome, SpaceConfigChangeOutcome::NoChange);
        assert_eq!(lc.policy_version(), PolicyVersion::new(2));
        assert_eq!(lc.generation(), 1);
        assert_eq!(aggregate.generation(), 3);
        // Thử lại NoChange exact cũng không advance.
        let outcome = change_with_lifecycle_id(
            &f,
            &mut aggregate,
            &mut lc,
            no_change_id,
            proposed,
            at(50),
            true,
        )
        .unwrap();
        assert_eq!(outcome, SpaceConfigChangeOutcome::NoChange);
        assert_eq!(lc.policy_version(), PolicyVersion::new(2));
        assert_eq!(lc.generation(), 1);
        assert_eq!(aggregate.generation(), 3);
    }

    #[test]
    fn composite_lifecycle_mismatch_aborts_before_mutation() {
        let f = fx();
        let proposed = changed_watermark();
        // (vòng đời lệch, snapshot có thành viên) cho từng trường:
        // pv/space/owner/member/epoch.
        let cases: Vec<(SpaceLifecycle, bool)> = vec![
            (
                lifecycle_with(
                    f.space,
                    f.owner,
                    Some(f.member),
                    Epoch::INITIAL,
                    PolicyVersion::new(2),
                    T0,
                ),
                true,
            ),
            (
                lifecycle_with(
                    SpaceId::new(),
                    f.owner,
                    Some(f.member),
                    Epoch::INITIAL,
                    PolicyVersion::new(1),
                    T0,
                ),
                true,
            ),
            (
                lifecycle_with(
                    f.space,
                    f.member,
                    None,
                    Epoch::INITIAL,
                    PolicyVersion::new(1),
                    T0,
                ),
                false,
            ),
            (lifecycle(&f, true), false),
            (lifecycle(&f, false), true),
            (
                lifecycle_with(
                    f.space,
                    f.owner,
                    Some(f.member),
                    Epoch::from_raw(2).unwrap(),
                    PolicyVersion::new(1),
                    T0,
                ),
                true,
            ),
        ];
        for (index, (mut lc, with_member)) in cases.into_iter().enumerate() {
            let mut aggregate = agg(&f);
            let before = state(&aggregate);
            let lc_before = (lc.policy_version(), lc.generation(), lc.last_event_at());
            assert_eq!(
                change_with_lifecycle_id(
                    &f,
                    &mut aggregate,
                    &mut lc,
                    SpaceConfigOperationId::new(),
                    proposed,
                    at(20),
                    with_member,
                ),
                Err(SpaceConfigError::SnapshotMismatch),
                "case {index}"
            );
            assert_eq!(state(&aggregate), before, "case {index}");
            assert_eq!(aggregate.last_operation(), None, "case {index}");
            assert_eq!(
                (lc.policy_version(), lc.generation(), lc.last_event_at()),
                lc_before,
                "case {index}"
            );
        }
    }

    #[test]
    fn composite_policy_version_max_applied_aborts_no_change_still_works() {
        let f = fx();
        let max = PolicyVersion::new(u64::MAX);
        let mut aggregate = agg(&f);
        let mut lc = lifecycle_with(f.space, f.owner, Some(f.member), Epoch::INITIAL, max, T0);
        let proposed = changed_watermark();
        let operation_id = SpaceConfigOperationId::new();
        let mut snap = snapshot(&f, &aggregate, true);
        snap.policy_version = max;
        let ev = ConfigureAuthorizationEvidence::new(
            f.space,
            f.owner,
            f.device,
            Epoch::INITIAL,
            max,
            Some(f.member),
            Some(at(10)),
            operation_id,
            proposed,
            at(20),
            at(320),
        );
        let reauth = reauthentication(&f, operation_id, proposed, at(20));
        assert_eq!(
            aggregate.change_configuration_with_lifecycle(
                &mut lc,
                operation_id,
                &snap,
                ev,
                reauth,
                proposed,
                at(20),
            ),
            Err(SpaceConfigError::Overflow)
        );
        assert_eq!(aggregate.config(), base());
        assert_eq!(aggregate.generation(), 1);
        assert_eq!(aggregate.last_operation(), None);
        assert_eq!(lc.policy_version(), max);
        assert_eq!(lc.generation(), 0);
        // NoChange ở pv trần không cần advance nên không bị chặn.
        let operation_id = SpaceConfigOperationId::new();
        let ev = ConfigureAuthorizationEvidence::new(
            f.space,
            f.owner,
            f.device,
            Epoch::INITIAL,
            max,
            Some(f.member),
            Some(at(10)),
            operation_id,
            base(),
            at(20),
            at(320),
        );
        let reauth = reauthentication(&f, operation_id, base(), at(20));
        assert_eq!(
            aggregate.change_configuration_with_lifecycle(
                &mut lc,
                operation_id,
                &snap,
                ev,
                reauth,
                base(),
                at(20),
            ),
            Ok(SpaceConfigChangeOutcome::NoChange)
        );
        assert_eq!(lc.policy_version(), max);
        assert_eq!(lc.generation(), 0);
        assert_eq!(aggregate.generation(), 2);
    }

    #[test]
    fn composite_lifecycle_generation_max_applied_aborts_no_change_still_works() {
        use crate::lifecycle::{ExpectedLifecycleBinding, LifecyclePhase, SpaceLifecycleRecord};

        let f = fx();
        let record = SpaceLifecycleRecord::from_storage(
            f.space,
            f.owner,
            Some(f.member),
            DeleteMode::Recovery24h,
            LifecyclePhase::Open,
            false,
            false,
            None,
            false,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            u64::MAX,
            T0,
            None,
            None,
            None,
            Vec::new(),
            None,
        );
        let expected = ExpectedLifecycleBinding {
            space_id: f.space,
            owner: f.owner,
            member: Some(f.member),
            epoch: Epoch::INITIAL,
            policy_version: PolicyVersion::new(1),
        };
        let mut lc = SpaceLifecycle::rehydrate(record, &expected, at(20)).unwrap();
        assert_eq!(lc.generation(), u64::MAX);
        let mut aggregate = agg(&f);
        // Đổi thật cần generation vòng đời +1: tiền kiểm chặn trước
        // mutation, cấu hình nguyên trạng (không partial).
        assert_eq!(
            change_with_lifecycle_id(
                &f,
                &mut aggregate,
                &mut lc,
                SpaceConfigOperationId::new(),
                changed_watermark(),
                at(20),
                true,
            ),
            Err(SpaceConfigError::Overflow)
        );
        assert_eq!(aggregate.config(), base());
        assert_eq!(aggregate.generation(), 1);
        assert_eq!(aggregate.last_operation(), None);
        assert_eq!(lc.policy_version(), PolicyVersion::new(1));
        assert_eq!(lc.generation(), u64::MAX);
        // NoChange không cần advance nên vẫn qua ở generation trần.
        assert_eq!(
            change_with_lifecycle_id(
                &f,
                &mut aggregate,
                &mut lc,
                SpaceConfigOperationId::new(),
                base(),
                at(20),
                true,
            ),
            Ok(SpaceConfigChangeOutcome::NoChange)
        );
        assert_eq!(lc.generation(), u64::MAX);
        assert_eq!(aggregate.generation(), 2);
    }

    #[test]
    fn composite_lifecycle_clock_rollback_blocks_applied_not_no_change() {
        let f = fx();
        let mut aggregate = agg(&f);
        // Vòng đời đã quan sát tới at(100); đổi thật tại at(20) cần
        // advance nên đồng hồ lùi bị chặn trước mutation.
        let mut lc = lifecycle_with(
            f.space,
            f.owner,
            Some(f.member),
            Epoch::INITIAL,
            PolicyVersion::new(1),
            at(100),
        );
        assert_eq!(
            change_with_lifecycle_id(
                &f,
                &mut aggregate,
                &mut lc,
                SpaceConfigOperationId::new(),
                changed_watermark(),
                at(20),
                true,
            ),
            Err(SpaceConfigError::ClockRollback)
        );
        assert_eq!(aggregate.config(), base());
        assert_eq!(aggregate.generation(), 1);
        assert_eq!(lc.generation(), 0);
        // NoChange không chạm vòng đời nên không bị đồng hồ vòng đời
        // chặn (đồng hồ cấu hình vẫn đơn điệu riêng).
        assert_eq!(
            change_with_lifecycle_id(
                &f,
                &mut aggregate,
                &mut lc,
                SpaceConfigOperationId::new(),
                base(),
                at(20),
                true,
            ),
            Ok(SpaceConfigChangeOutcome::NoChange)
        );
        assert_eq!(lc.last_event_at(), at(100));
        assert_eq!(lc.generation(), 0);
    }

    /// Ma trận hạn chế tại consume cho `ChangeSpaceConfiguration`
    /// (lớp `InitiatorBlocked` trong bảng phân loại thật): `None`
    /// qua; chờ đổi email mất email cũ chỉ chặn presenter là phía
    /// khởi tạo (`Known(Some(presenter))` và initiator `Unknown`
    /// chặn, thiết bị khác/`Known(None)` qua vì presenter là thiết
    /// bị đăng ký); khóa phòng thủ chặn mọi presenter kể cả khi
    /// trục chờ kèm theo tự nó sẽ cho qua; hạn chế `Unknown`
    /// fail-closed. Phủ cả bốn đường qua cùng điểm kiểm thẩm quyền
    /// trên composite năm aggregate: đổi thật tươi, `NoChange`
    /// tươi, thử lại exact của `Applied` và của `NoChange`. Deny
    /// gộp `NotAuthorized` sẵn có, `public_code` generic không đổi,
    /// cả năm aggregate/audit/hai sổ nguyên trạng; allow ở thử lại
    /// nhận đúng kết cục đã ghi mà không ghi lại.
    #[test]
    fn restriction_recheck_at_consume_matrix_fresh_no_change_and_exact_retry() {
        let f = fx();
        let pending = |initiator: RestrictionInitiator| {
            AccountRestriction::PendingEmailChangeWithoutOldEmail { initiator }
        };
        let locked = |pending_email_change_initiator: Option<RestrictionInitiator>| {
            AccountRestriction::Locked {
                pending_email_change_initiator,
            }
        };
        let cases: Vec<(AccountRestriction, bool)> = vec![
            (AccountRestriction::None, true),
            (pending(RestrictionInitiator::Known(Some(f.device))), false),
            (
                pending(RestrictionInitiator::Known(Some(f.other_device))),
                true,
            ),
            (pending(RestrictionInitiator::Known(None)), true),
            (pending(RestrictionInitiator::Unknown), false),
            (locked(None), false),
            (
                locked(Some(RestrictionInitiator::Known(Some(f.other_device)))),
                false,
            ),
            (locked(Some(RestrictionInitiator::Known(None))), false),
            (AccountRestriction::Unknown, false),
        ];
        let assert_denied = |result: Result<SpaceConfigAuditedChangeOutcome, SpaceConfigError>,
                             b: &Bundle,
                             before: &BundleState| {
            let error = result.unwrap_err();
            assert_eq!(error, SpaceConfigError::NotAuthorized);
            assert_eq!(error.public_code(), "space.configuration_not_available");
            assert_eq!(&bundle_state(b), before);
        };

        for (restriction, allowed) in cases {
            // Đổi thật tươi.
            let mut b = bundle(&f, true);
            let before = bundle_state(&b);
            let result = change_audited_restriction(
                &f,
                &mut b,
                SpaceConfigOperationId::new(),
                changed_watermark(),
                at(20),
                restriction,
                fp(7),
            );
            if allowed {
                assert!(matches!(
                    result,
                    Ok(SpaceConfigAuditedChangeOutcome::Applied { .. })
                ));
                assert_eq!(b.aggregate.config(), changed_watermark());
                assert_eq!(b.lifecycle.policy_version(), PolicyVersion::new(2));
            } else {
                assert_denied(result, &b, &before);
            }

            // NoChange tươi: không miễn hạn chế vì không đổi thật.
            let mut b = bundle(&f, true);
            let before = bundle_state(&b);
            let result = change_audited_restriction(
                &f,
                &mut b,
                SpaceConfigOperationId::new(),
                base(),
                at(20),
                restriction,
                fp(7),
            );
            if allowed {
                assert!(matches!(
                    result,
                    Ok(SpaceConfigAuditedChangeOutcome::NoChange { .. })
                ));
                assert_eq!(b.aggregate.config(), base());
                assert_eq!(b.lifecycle.policy_version(), PolicyVersion::new(1));
            } else {
                assert_denied(result, &b, &before);
            }

            // Thử lại exact của Applied đã ghi (bằng chứng tươi mint
            // như trước khi hạn chế xuất hiện): deny không nhận kết
            // cục đã ghi, allow nhận AlreadyApplied không ghi lại.
            let mut b = bundle(&f, true);
            let operation_id = SpaceConfigOperationId::new();
            let setup = change_audited_restriction(
                &f,
                &mut b,
                operation_id,
                changed_watermark(),
                at(20),
                AccountRestriction::None,
                fp(7),
            );
            assert!(matches!(
                setup,
                Ok(SpaceConfigAuditedChangeOutcome::Applied { .. })
            ));
            let before = bundle_state(&b);
            let result = change_audited_restriction(
                &f,
                &mut b,
                operation_id,
                changed_watermark(),
                at(21),
                restriction,
                fp(7),
            );
            if allowed {
                assert!(matches!(
                    result,
                    Ok(SpaceConfigAuditedChangeOutcome::AlreadyApplied { .. })
                ));
                assert_eq!(bundle_state(&b), before);
            } else {
                assert_denied(result, &b, &before);
            }

            // Thử lại exact của NoChange đã ghi.
            let mut b = bundle(&f, true);
            let operation_id = SpaceConfigOperationId::new();
            let setup = change_audited_restriction(
                &f,
                &mut b,
                operation_id,
                base(),
                at(20),
                AccountRestriction::None,
                fp(7),
            );
            assert!(matches!(
                setup,
                Ok(SpaceConfigAuditedChangeOutcome::NoChange { .. })
            ));
            let before = bundle_state(&b);
            let result = change_audited_restriction(
                &f,
                &mut b,
                operation_id,
                base(),
                at(21),
                restriction,
                fp(7),
            );
            if allowed {
                assert!(matches!(
                    result,
                    Ok(SpaceConfigAuditedChangeOutcome::NoChange { .. })
                ));
                assert_eq!(bundle_state(&b), before);
            } else {
                assert_denied(result, &b, &before);
            }
        }
    }

    /// Tiền lệ lỗi giữ nguyên khi thêm kiểm hạn chế: đồng hồ cấu
    /// hình lùi thắng deny hạn chế (kiểm đồng hồ ở kế hoạch trước
    /// thẩm quyền), và lỗi cửa sổ bằng chứng (hết hạn/quá dài)
    /// thắng deny hạn chế (kiểm hạn chế sau gắn kết + cửa sổ cả hai
    /// bằng chứng). Mọi ca nguyên trạng cả năm aggregate.
    #[test]
    fn restriction_recheck_precedence_clock_rollback_and_evidence_window() {
        let f = fx();
        let locked = AccountRestriction::Locked {
            pending_email_change_initiator: None,
        };

        // Đồng hồ lùi: thao tác cuối ghi tại at(20), lần trình mới
        // tại at(19) kèm khóa phòng thủ vẫn là ClockRollback.
        let mut b = bundle(&f, true);
        let setup = change_audited_restriction(
            &f,
            &mut b,
            SpaceConfigOperationId::new(),
            changed_watermark(),
            at(20),
            AccountRestriction::None,
            fp(7),
        );
        assert!(matches!(
            setup,
            Ok(SpaceConfigAuditedChangeOutcome::Applied { .. })
        ));
        let before = bundle_state(&b);
        let result = change_audited_restriction(
            &f,
            &mut b,
            SpaceConfigOperationId::new(),
            base(),
            at(19),
            locked,
            fp(8),
        );
        assert_eq!(result.unwrap_err(), SpaceConfigError::ClockRollback);
        assert_eq!(bundle_state(&b), before);

        // Xác thực lại hết hạn + khóa phòng thủ: EvidenceExpired.
        let mut b = bundle(&f, true);
        let before = bundle_state(&b);
        let operation_id = SpaceConfigOperationId::new();
        let mut snap = snapshot(&f, &b.aggregate, true);
        snap.restriction = locked;
        let ev = evidence(
            &f,
            &b.aggregate,
            operation_id,
            changed_watermark(),
            true,
            at(21),
        );
        let reauth = ConfigurationReauthenticationEvidence::new(
            f.space,
            f.owner,
            f.device,
            operation_id,
            changed_watermark(),
            at(20),
            at(21),
        );
        let result = b
            .aggregate
            .change_configuration_with_lifecycle_audit_and_ledgers(
                &mut b.lifecycle,
                &mut b.audit,
                &mut b.ledger,
                &mut b.account_ledger,
                operation_id,
                &snap,
                ev,
                reauth,
                changed_watermark(),
                fp(7),
                at(21),
            );
        assert_eq!(result.unwrap_err(), SpaceConfigError::EvidenceExpired);
        assert_eq!(bundle_state(&b), before);

        // Cửa sổ ủy quyền quá trần 300 giây + khóa phòng thủ:
        // EvidenceWindowTooLong.
        let mut b = bundle(&f, true);
        let before = bundle_state(&b);
        let operation_id = SpaceConfigOperationId::new();
        let mut snap = snapshot(&f, &b.aggregate, true);
        snap.restriction = locked;
        let ev = ConfigureAuthorizationEvidence::new(
            f.space,
            f.owner,
            f.device,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            Some(f.member),
            Some(at(10)),
            operation_id,
            changed_watermark(),
            at(20),
            at(321),
        );
        let reauth = reauthentication(&f, operation_id, changed_watermark(), at(20));
        let result = b
            .aggregate
            .change_configuration_with_lifecycle_audit_and_ledgers(
                &mut b.lifecycle,
                &mut b.audit,
                &mut b.ledger,
                &mut b.account_ledger,
                operation_id,
                &snap,
                ev,
                reauth,
                changed_watermark(),
                fp(7),
                at(20),
            );
        assert_eq!(result.unwrap_err(), SpaceConfigError::EvidenceWindowTooLong);
        assert_eq!(bundle_state(&b), before);
    }

    #[test]
    fn audited_composite_applied_exact_axes_effects_sequences_generations() {
        let f = fx();
        let mut b = bundle(&f, true);
        let operation_id = SpaceConfigOperationId::new();
        // Tắt watermark + cache khi đã có thành viên: hiệu ứng còn
        // lại đúng [Notify, Clear], RecordAudit/Advance đã rút vì
        // composite tự append/advance trong domain.
        let proposed = cfg(
            perms(true, false),
            AccessMode::Free,
            None,
            false,
            false,
            UnknownDevicePolicy::Block,
        );
        let outcome =
            change_audited_id(&f, &mut b, operation_id, proposed, at(20), true, fp(7)).unwrap();
        assert_eq!(
            outcome,
            SpaceConfigAuditedChangeOutcome::Applied {
                effects: vec![
                    SpaceConfigEffect::NotifyMemberBeforeNextView,
                    SpaceConfigEffect::ClearMemberCacheOnNextConnect,
                ],
                audit_sequence: 2,
                space_ledger_sequence: 3,
                account_ledger_sequence: 2,
            }
        );
        assert_eq!(b.aggregate.generation(), 2);
        assert_eq!(b.aggregate.config(), proposed);
        assert_eq!(b.lifecycle.policy_version(), PolicyVersion::new(2));
        assert_eq!(b.lifecycle.generation(), 1);
        assert_eq!(b.lifecycle.last_event_at(), at(20));
        assert_eq!(b.audit.generation(), 3);
        assert_eq!(b.audit.last_sequence(), 2);
        assert_eq!(b.ledger.generation(), 4);
        assert_eq!(b.ledger.last_sequence(), 3);
        // Entry audit exact mọi trục: nguồn/kind changed_fields/
        // actor/occurred_at, không item/deadline.
        let audit_record = b.audit.to_record();
        assert_eq!(audit_record.entries().len(), 2);
        let entry = &audit_record.entries()[1];
        assert_eq!(entry.sequence, 2);
        assert_eq!(entry.source, SpaceAuditSource::Config(operation_id));
        assert_eq!(
            entry.kind,
            SpaceAuditKind::Config(SpaceConfigAuditKind::ConfigurationChanged {
                changed_fields: ChangedFields::from_bits(
                    ChangedFields::WATERMARK.bits() | ChangedFields::CACHE_ENABLED.bits(),
                )
                .unwrap(),
            })
        );
        assert_eq!(entry.actor, SpaceAuditActor::Account(f.owner));
        assert_eq!(entry.item_id, None);
        assert_eq!(entry.recovery_deadline, None);
        assert_eq!(entry.occurred_at, at(20));
        // Mục sổ exact mọi trục: Change/Applied, resulting_generation
        // là generation cấu hình sau tăng, cặp nhạy cảm đúng space,
        // fingerprint đúng giá trị tầng gọi trình.
        let ledger_record = b.ledger.to_record();
        assert_eq!(ledger_record.entries.len(), 3);
        let recorded = &ledger_record.entries[2];
        assert_eq!(recorded.sequence, 3);
        assert_eq!(recorded.operation_uuid, operation_id.as_uuid());
        assert_eq!(recorded.family, SpaceOperationFamily::SpaceConfig);
        assert_eq!(
            recorded.kind,
            SpaceOperationKind::SpaceConfig(SpaceConfigurationOperationKind::Change)
        );
        assert_eq!(recorded.target, SpaceOperationTarget::Space(f.space));
        assert_eq!(recorded.actor, Some(f.owner));
        assert_eq!(
            recorded.sensitive_action,
            Some(SensitiveAction::ChangeSpaceConfiguration { space: f.space })
        );
        assert_eq!(recorded.fingerprint, fp(7));
        assert_eq!(
            recorded.outcome,
            SpaceOperationRecordedOutcome::SpaceConfig(SpaceConfigurationRecordedOutcome::Applied)
        );
        assert_eq!(recorded.resulting_generation, 2);
        assert_eq!(recorded.recorded_at, at(20));
        // Mục sổ tài khoản exact mọi trục: họ Sensitive, kind
        // ChangeSpaceConfiguration, đích Sensitive(Space), cặp
        // Some(ChangeSpaceConfiguration{space}), cùng fingerprint
        // duy nhất, kết cục Applied, resulting_generation None.
        assert_eq!(b.account_ledger.generation(), 3);
        assert_eq!(b.account_ledger.last_sequence(), 2);
        let account_record = b.account_ledger.to_record();
        assert_eq!(account_record.entries.len(), 2);
        let account_entry = &account_record.entries[1];
        assert_eq!(account_entry.sequence, 2);
        assert_eq!(account_entry.operation_uuid, operation_id.as_uuid());
        assert_eq!(account_entry.family, OperationFamily::Sensitive);
        assert_eq!(
            account_entry.kind,
            OperationKind::Sensitive(SensitiveOperationKind::ChangeSpaceConfiguration)
        );
        assert_eq!(
            account_entry.target,
            OperationTarget::Sensitive(SensitiveOperationTarget::Space(f.space))
        );
        assert_eq!(
            account_entry.sensitive_action,
            Some(SensitiveAction::ChangeSpaceConfiguration { space: f.space })
        );
        assert_eq!(account_entry.fingerprint, fp(7));
        assert_eq!(
            account_entry.outcome,
            OperationRecordedOutcome::Sensitive(SensitiveRecordedOutcome::Applied)
        );
        assert_eq!(account_entry.resulting_generation, None);
        assert_eq!(account_entry.recorded_at, at(20));
        // Chưa thành viên: hiệu ứng còn lại đúng [Invalidate].
        let mut b = bundle(&f, false);
        let outcome = change_audited_id(
            &f,
            &mut b,
            SpaceConfigOperationId::new(),
            changed_watermark(),
            at(20),
            false,
            fp(7),
        )
        .unwrap();
        assert_eq!(
            outcome,
            SpaceConfigAuditedChangeOutcome::Applied {
                effects: vec![SpaceConfigEffect::InvalidatePendingInvite],
                audit_sequence: 2,
                space_ledger_sequence: 3,
                account_ledger_sequence: 2,
            }
        );
    }

    #[test]
    fn audited_composite_no_change_records_both_ledgers_only_and_retry_exact() {
        let f = fx();
        let mut b = bundle(&f, true);
        let operation_id = SpaceConfigOperationId::new();
        let outcome =
            change_audited_id(&f, &mut b, operation_id, base(), at(20), true, fp(7)).unwrap();
        assert_eq!(
            outcome,
            SpaceConfigAuditedChangeOutcome::NoChange {
                space_ledger_sequence: 3,
                account_ledger_sequence: 2,
            }
        );
        // Chỉ cấu hình generation + sổ ghi; vòng đời/audit nguyên.
        assert_eq!(b.aggregate.generation(), 2);
        assert_eq!(b.lifecycle.policy_version(), PolicyVersion::new(1));
        assert_eq!(b.lifecycle.generation(), 0);
        assert_eq!(b.audit.generation(), 2);
        assert_eq!(b.audit.last_sequence(), 1);
        assert_eq!(b.ledger.generation(), 4);
        let ledger_record = b.ledger.to_record();
        let recorded = &ledger_record.entries[2];
        assert_eq!(
            recorded.outcome,
            SpaceOperationRecordedOutcome::SpaceConfig(
                SpaceConfigurationRecordedOutcome::NoChangeRecorded
            )
        );
        assert_eq!(recorded.resulting_generation, 2);
        // Sổ tài khoản cũng NoChangeRecorded (không Applied),
        // resulting_generation None, cùng fingerprint.
        assert_eq!(b.account_ledger.generation(), 3);
        assert_eq!(b.account_ledger.last_sequence(), 2);
        let account_record = b.account_ledger.to_record();
        let account_entry = &account_record.entries[1];
        assert_eq!(
            account_entry.outcome,
            OperationRecordedOutcome::Sensitive(SensitiveRecordedOutcome::NoChangeRecorded)
        );
        assert_eq!(account_entry.resulting_generation, None);
        assert_eq!(account_entry.fingerprint, fp(7));
        assert_eq!(account_entry.operation_uuid, operation_id.as_uuid());
        // Thử lại exact: cùng hai sequence đã ghi, nguyên trạng cả năm.
        let before = bundle_state(&b);
        let outcome =
            change_audited_id(&f, &mut b, operation_id, base(), at(30), true, fp(7)).unwrap();
        assert_eq!(
            outcome,
            SpaceConfigAuditedChangeOutcome::NoChange {
                space_ledger_sequence: 3,
                account_ledger_sequence: 2,
            }
        );
        assert_eq!(bundle_state(&b), before);
        // Fingerprint lệch ở thử lại: xung đột nguyên trạng.
        assert_eq!(
            change_audited_id(&f, &mut b, operation_id, base(), at(40), true, fp(8)),
            Err(SpaceConfigError::OperationConflict)
        );
        assert_eq!(bundle_state(&b), before);
    }

    #[test]
    fn audited_composite_retry_applied_exact_and_fingerprint_gates() {
        let f = fx();
        let mut b = bundle(&f, true);
        let operation_id = SpaceConfigOperationId::new();
        let proposed = changed_watermark();
        // Fingerprint toàn 0 ở đường tươi: từ chối nguyên trạng.
        let genesis = bundle_state(&b);
        assert_eq!(
            change_audited_id(
                &f,
                &mut b,
                operation_id,
                proposed,
                at(20),
                true,
                OperationIntentFingerprint::from_bytes([0; 32]),
            ),
            Err(SpaceConfigError::InvalidFingerprint)
        );
        assert_eq!(bundle_state(&b), genesis);
        change_audited_id(&f, &mut b, operation_id, proposed, at(20), true, fp(7)).unwrap();
        let before = bundle_state(&b);
        // Thử lại exact: ack kèm sequence audit + hai sổ, không ghi lại.
        let outcome =
            change_audited_id(&f, &mut b, operation_id, proposed, at(30), true, fp(7)).unwrap();
        assert_eq!(
            outcome,
            SpaceConfigAuditedChangeOutcome::AlreadyApplied {
                audit_sequence: Some(2),
                space_ledger_sequence: 3,
                account_ledger_sequence: 2,
            }
        );
        assert_eq!(bundle_state(&b), before);
        // Fingerprint lệch/toàn 0 ở thử lại đều fail-closed.
        assert_eq!(
            change_audited_id(&f, &mut b, operation_id, proposed, at(40), true, fp(8)),
            Err(SpaceConfigError::OperationConflict)
        );
        assert_eq!(
            change_audited_id(
                &f,
                &mut b,
                operation_id,
                proposed,
                at(40),
                true,
                OperationIntentFingerprint::from_bytes([0; 32]),
            ),
            Err(SpaceConfigError::InvalidFingerprint)
        );
        assert_eq!(bundle_state(&b), before);
    }

    #[test]
    fn audited_composite_aba_and_heal_cases_conflict_zero_mutation() {
        let f = fx();
        // A-B-A: A đổi thật, B đổi ngược, trình lại A exact
        // fingerprint cũ vẫn xung đột vì A không còn thao tác cuối.
        let mut b = bundle(&f, true);
        let op_a = SpaceConfigOperationId::new();
        let op_b = SpaceConfigOperationId::new();
        change_audited_id(&f, &mut b, op_a, changed_watermark(), at(20), true, fp(7)).unwrap();
        change_audited_id(&f, &mut b, op_b, base(), at(30), true, fp(8)).unwrap();
        let before = bundle_state(&b);
        assert_eq!(
            change_audited_id(&f, &mut b, op_a, changed_watermark(), at(40), true, fp(7)),
            Err(SpaceConfigError::OperationConflict)
        );
        assert_eq!(bundle_state(&b), before);
        // Heal phía sổ: nguồn đã ghi (composite hai aggregate nội
        // bộ) nhưng sổ chưa có mục — thử lại qua composite năm
        // aggregate xung đột, không ghi bổ sung audit/sổ.
        let mut b = bundle(&f, true);
        let operation_id = SpaceConfigOperationId::new();
        change_with_lifecycle_id(
            &f,
            &mut b.aggregate,
            &mut b.lifecycle,
            operation_id,
            changed_watermark(),
            at(20),
            true,
        )
        .unwrap();
        let before = bundle_state(&b);
        assert_eq!(
            change_audited_id(
                &f,
                &mut b,
                operation_id,
                changed_watermark(),
                at(30),
                true,
                fp(7),
            ),
            Err(SpaceConfigError::OperationConflict)
        );
        assert_eq!(bundle_state(&b), before);
        // Heal phía nguồn: sổ đã có mục exact nhưng cấu hình chưa
        // ghi thao tác — đường tươi xung đột, không ack mục cũ.
        let mut b = bundle(&f, true);
        let operation_id = SpaceConfigOperationId::new();
        record_ledger_change(
            &mut b,
            &f,
            operation_id,
            SpaceConfigurationRecordedOutcome::Applied,
            2,
            fp(7),
            at(20),
        );
        let before = bundle_state(&b);
        assert_eq!(
            change_audited_id(
                &f,
                &mut b,
                operation_id,
                changed_watermark(),
                at(20),
                true,
                fp(7),
            ),
            Err(SpaceConfigError::OperationConflict)
        );
        assert_eq!(bundle_state(&b), before);
        // Audit đã có entry cùng UUID ở đường tươi: xung đột, không
        // append đè/heal.
        let mut b = bundle(&f, true);
        let operation_id = SpaceConfigOperationId::new();
        append_config_audit(&mut b, &f, operation_id, f.owner, at(20), at(20));
        let before = bundle_state(&b);
        assert_eq!(
            change_audited_id(
                &f,
                &mut b,
                operation_id,
                changed_watermark(),
                at(20),
                true,
                fp(7),
            ),
            Err(SpaceConfigError::OperationConflict)
        );
        assert_eq!(bundle_state(&b), before);
    }

    #[test]
    fn audited_composite_retry_audit_identity_and_purge_absence() {
        let f = fx();
        // Thử lại NoChange mà có entry audit cùng UUID: xung đột.
        let mut b = bundle(&f, true);
        let operation_id = SpaceConfigOperationId::new();
        change_audited_id(&f, &mut b, operation_id, base(), at(20), true, fp(7)).unwrap();
        append_config_audit(&mut b, &f, operation_id, f.owner, at(20), at(25));
        let before = bundle_state(&b);
        assert_eq!(
            change_audited_id(&f, &mut b, operation_id, base(), at(30), true, fp(7)),
            Err(SpaceConfigError::OperationConflict)
        );
        assert_eq!(bundle_state(&b), before);
        // Thử lại Applied mà entry audit còn theo dõi lệch actor:
        // xung đột dù sổ exact.
        let mut b = bundle(&f, true);
        let operation_id = SpaceConfigOperationId::new();
        change_with_lifecycle_id(
            &f,
            &mut b.aggregate,
            &mut b.lifecycle,
            operation_id,
            changed_watermark(),
            at(20),
            true,
        )
        .unwrap();
        record_ledger_change(
            &mut b,
            &f,
            operation_id,
            SpaceConfigurationRecordedOutcome::Applied,
            2,
            fp(7),
            at(20),
        );
        append_config_audit(&mut b, &f, operation_id, f.member, at(20), at(20));
        let before = bundle_state(&b);
        assert_eq!(
            change_audited_id(
                &f,
                &mut b,
                operation_id,
                changed_watermark(),
                at(30),
                true,
                fp(7),
            ),
            Err(SpaceConfigError::OperationConflict)
        );
        assert_eq!(bundle_state(&b), before);
        // Kết cục sổ lệch (NoChangeRecorded cho thao tác Applied)
        // và resulting_generation lệch generation hiện tại đều xung
        // đột ở thử lại.
        for (outcome, resulting_generation) in [
            (SpaceConfigurationRecordedOutcome::NoChangeRecorded, 2),
            (SpaceConfigurationRecordedOutcome::Applied, 3),
        ] {
            let mut b = bundle(&f, true);
            let operation_id = SpaceConfigOperationId::new();
            change_with_lifecycle_id(
                &f,
                &mut b.aggregate,
                &mut b.lifecycle,
                operation_id,
                changed_watermark(),
                at(20),
                true,
            )
            .unwrap();
            record_ledger_change(
                &mut b,
                &f,
                operation_id,
                outcome,
                resulting_generation,
                fp(7),
                at(20),
            );
            let before = bundle_state(&b);
            assert_eq!(
                change_audited_id(
                    &f,
                    &mut b,
                    operation_id,
                    changed_watermark(),
                    at(30),
                    true,
                    fp(7),
                ),
                Err(SpaceConfigError::OperationConflict)
            );
            assert_eq!(bundle_state(&b), before);
        }
        // Entry audit vắng do purge retention: thử lại Applied vẫn
        // ack exact qua sổ, audit_sequence None, nguyên trạng.
        let mut b = bundle(&f, true);
        let operation_id = SpaceConfigOperationId::new();
        change_audited_id(
            &f,
            &mut b,
            operation_id,
            changed_watermark(),
            at(20),
            true,
            fp(7),
        )
        .unwrap();
        let purge_now = UnixSeconds::new(at(20).get() + 90 * 86_400);
        b.audit
            .purge_expired(SpaceAuditOperationId::new(), &b.lifecycle, purge_now)
            .unwrap();
        assert_eq!(b.audit.tracked_count(), 0);
        let before = bundle_state(&b);
        let outcome = change_audited_id(
            &f,
            &mut b,
            operation_id,
            changed_watermark(),
            purge_now,
            true,
            fp(7),
        )
        .unwrap();
        assert_eq!(
            outcome,
            SpaceConfigAuditedChangeOutcome::AlreadyApplied {
                audit_sequence: None,
                space_ledger_sequence: 3,
                account_ledger_sequence: 2,
            }
        );
        assert_eq!(bundle_state(&b), before);
        // Sổ audit đã đóng (pha Deleted, entry bị xóa vào tombstone)
        // cũng không chặn thử lại exact: ack qua sổ khử trùng lặp,
        // không hồi sinh sổ audit.
        let mut b = bundle(&f, true);
        let operation_id = SpaceConfigOperationId::new();
        change_audited_id(
            &f,
            &mut b,
            operation_id,
            changed_watermark(),
            at(20),
            true,
            fp(7),
        )
        .unwrap();
        b.audit
            .close_with_final_entry(
                VerifiedSpaceAuditAppendAssertion::from_server_verification(
                    f.space,
                    SpaceAuditSource::Lifecycle(LifecycleOperationId::new()),
                    SpaceAuditKind::Lifecycle(LifecycleEventKind::SpaceDeleted),
                    SpaceAuditActor::Account(f.owner),
                    None,
                    None,
                    at(25),
                    None,
                    None,
                ),
                at(25),
            )
            .unwrap();
        let before = bundle_state(&b);
        let outcome = change_audited_id(
            &f,
            &mut b,
            operation_id,
            changed_watermark(),
            at(30),
            true,
            fp(7),
        )
        .unwrap();
        assert_eq!(
            outcome,
            SpaceConfigAuditedChangeOutcome::AlreadyApplied {
                audit_sequence: None,
                space_ledger_sequence: 3,
                account_ledger_sequence: 2,
            }
        );
        assert_eq!(bundle_state(&b), before);
    }

    #[test]
    fn audited_composite_retry_ledger_recorded_at_mismatch_conflicts_zero_mutation() {
        let f = fx();
        // Applied: mọi trục sổ/audit exact (kết cục, resulting_
        // generation, fingerprint, entry audit occurred_at bằng
        // mốc ghi thao tác cuối cấu hình at(20)) nhưng recorded_at
        // mục sổ lệch ±1 giây là xung đột nguyên trạng; đúng at(20)
        // mới ack AlreadyApplied — recorded_at là trục phân biệt
        // duy nhất giữa ba trường hợp.
        for ledger_recorded_offset in [19, 20, 21] {
            let mut b = bundle(&f, true);
            let operation_id = SpaceConfigOperationId::new();
            change_with_lifecycle_id(
                &f,
                &mut b.aggregate,
                &mut b.lifecycle,
                operation_id,
                changed_watermark(),
                at(20),
                true,
            )
            .unwrap();
            assert_eq!(b.aggregate.last_operation().unwrap().recorded_at, at(20));
            append_config_audit(&mut b, &f, operation_id, f.owner, at(20), at(20));
            record_ledger_change(
                &mut b,
                &f,
                operation_id,
                SpaceConfigurationRecordedOutcome::Applied,
                2,
                fp(7),
                at(ledger_recorded_offset),
            );
            record_account_change(
                &mut b,
                &f,
                operation_id,
                SensitiveRecordedOutcome::Applied,
                fp(7),
                at(ledger_recorded_offset),
            );
            let before = bundle_state(&b);
            let retry = change_audited_id(
                &f,
                &mut b,
                operation_id,
                changed_watermark(),
                at(30),
                true,
                fp(7),
            );
            if ledger_recorded_offset == 20 {
                assert_eq!(
                    retry.unwrap(),
                    SpaceConfigAuditedChangeOutcome::AlreadyApplied {
                        audit_sequence: Some(2),
                        space_ledger_sequence: 3,
                        account_ledger_sequence: 2,
                    }
                );
            } else {
                assert_eq!(retry, Err(SpaceConfigError::OperationConflict));
            }
            assert_eq!(bundle_state(&b), before);
        }
        // NoChange: cùng pin hai phía lệch và control exact, không
        // entry audit như thao tác NoChange thật.
        for ledger_recorded_offset in [19, 20, 21] {
            let mut b = bundle(&f, true);
            let operation_id = SpaceConfigOperationId::new();
            assert_eq!(
                change_with_lifecycle_id(
                    &f,
                    &mut b.aggregate,
                    &mut b.lifecycle,
                    operation_id,
                    base(),
                    at(20),
                    true,
                )
                .unwrap(),
                SpaceConfigChangeOutcome::NoChange
            );
            assert_eq!(b.aggregate.last_operation().unwrap().recorded_at, at(20));
            record_ledger_change(
                &mut b,
                &f,
                operation_id,
                SpaceConfigurationRecordedOutcome::NoChangeRecorded,
                2,
                fp(7),
                at(ledger_recorded_offset),
            );
            record_account_change(
                &mut b,
                &f,
                operation_id,
                SensitiveRecordedOutcome::NoChangeRecorded,
                fp(7),
                at(ledger_recorded_offset),
            );
            let before = bundle_state(&b);
            let retry = change_audited_id(&f, &mut b, operation_id, base(), at(30), true, fp(7));
            if ledger_recorded_offset == 20 {
                assert_eq!(
                    retry.unwrap(),
                    SpaceConfigAuditedChangeOutcome::NoChange {
                        space_ledger_sequence: 3,
                        account_ledger_sequence: 2,
                    }
                );
            } else {
                assert_eq!(retry, Err(SpaceConfigError::OperationConflict));
            }
            assert_eq!(bundle_state(&b), before);
        }
    }

    #[test]
    fn audited_composite_destination_full_phase_and_normal_lane_zero_mutation() {
        let f = fx();
        // Audit đầy (chỉ SpaceCreated): đổi thật fail-closed nguyên
        // trạng cả năm; NoChange không append nên vẫn ghi sổ được.
        let mut b = bundle_with(&f, true, 1, 100);
        let before = bundle_state(&b);
        assert_eq!(
            change_audited_id(
                &f,
                &mut b,
                SpaceConfigOperationId::new(),
                changed_watermark(),
                at(20),
                true,
                fp(7),
            ),
            Err(SpaceConfigError::AuditLogFull)
        );
        assert_eq!(bundle_state(&b), before);
        assert_eq!(
            change_audited_id(
                &f,
                &mut b,
                SpaceConfigOperationId::new(),
                base(),
                at(20),
                true,
                fp(7),
            )
            .unwrap(),
            SpaceConfigAuditedChangeOutcome::NoChange {
                space_ledger_sequence: 3,
                account_ledger_sequence: 2,
            }
        );
        assert_eq!(b.audit.tracked_count(), 1);
        // Audit đầy mà entry đã quá retention: composite không tự
        // purge để lấy chỗ.
        let mut b = bundle_with(&f, true, 1, 100);
        let later = UnixSeconds::new(T0.get() + 91 * 86_400);
        let before = bundle_state(&b);
        assert_eq!(
            change_audited_id(
                &f,
                &mut b,
                SpaceConfigOperationId::new(),
                changed_watermark(),
                later,
                true,
                fp(7),
            ),
            Err(SpaceConfigError::AuditLogFull)
        );
        assert_eq!(bundle_state(&b), before);
        assert_eq!(b.audit.to_record().entries().len(), 1);
        // Sổ đầy ngay genesis: cả Applied lẫn NoChange tươi đều
        // fail-closed nguyên trạng, không evict.
        for proposed in [changed_watermark(), base()] {
            let mut b = bundle_with(&f, true, 100, 2);
            let before = bundle_state(&b);
            assert_eq!(
                change_audited_id(
                    &f,
                    &mut b,
                    SpaceConfigOperationId::new(),
                    proposed,
                    at(20),
                    true,
                    fp(7),
                ),
                Err(SpaceConfigError::OperationLedgerFull)
            );
            assert_eq!(bundle_state(&b), before);
        }
        // Trần làn thường: cap 20 reserve 1, ghi thường dừng ở 19
        // mục dù cap chưa đầy — kind Change không reclassify khẩn
        // cấp để lách.
        let mut b = bundle_with(&f, true, 100, 20);
        for resulting_generation in 3..=19 {
            b.ledger
                .record(
                    VerifiedSpaceOperationRecordAssertion::from_server_verification(
                        f.space,
                        SpaceAuditOperationId::new().as_uuid(),
                        SpaceOperationFamily::SpaceAudit,
                        SpaceOperationKind::SpaceAudit(
                            crate::space_operation_ledger::SpaceAuditSpaceOperationKind::Purge,
                        ),
                        SpaceOperationTarget::Space(f.space),
                        None,
                        None,
                        fp(9),
                        SpaceOperationRecordedOutcome::SpaceAudit(
                            crate::space_operation_ledger::SpaceAuditSpaceRecordedOutcome::Applied,
                        ),
                        resulting_generation,
                    ),
                    T0,
                )
                .unwrap();
        }
        assert_eq!(b.ledger.tracked_count(), 19);
        let before = bundle_state(&b);
        assert_eq!(
            change_audited_id(
                &f,
                &mut b,
                SpaceConfigOperationId::new(),
                changed_watermark(),
                at(20),
                true,
                fp(7),
            ),
            Err(SpaceConfigError::OperationLedgerFull)
        );
        assert_eq!(bundle_state(&b), before);
        // Pha audit Deleted: mọi đường tươi (Applied lẫn NoChange)
        // fail-closed nguyên trạng.
        for proposed in [changed_watermark(), base()] {
            let mut b = bundle(&f, true);
            b.audit
                .close_with_final_entry(
                    VerifiedSpaceAuditAppendAssertion::from_server_verification(
                        f.space,
                        SpaceAuditSource::Lifecycle(LifecycleOperationId::new()),
                        SpaceAuditKind::Lifecycle(LifecycleEventKind::SpaceDeleted),
                        SpaceAuditActor::Account(f.owner),
                        None,
                        None,
                        at(15),
                        None,
                        None,
                    ),
                    at(15),
                )
                .unwrap();
            assert_eq!(b.audit.phase(), SpaceAuditLogPhase::Deleted);
            let before = bundle_state(&b);
            assert_eq!(
                change_audited_id(
                    &f,
                    &mut b,
                    SpaceConfigOperationId::new(),
                    proposed,
                    at(20),
                    true,
                    fp(7),
                ),
                Err(SpaceConfigError::DestinationUnavailable)
            );
            assert_eq!(bundle_state(&b), before);
        }
    }

    #[test]
    fn audited_composite_clock_rollback_each_aggregate_zero_mutation() {
        let f = fx();
        // Đồng hồ audit đã tới at(100): append tươi tại at(20) lùi.
        let mut b = bundle(&f, true);
        b.audit
            .append(
                VerifiedSpaceAuditAppendAssertion::from_server_verification(
                    f.space,
                    SpaceAuditSource::Lifecycle(LifecycleOperationId::new()),
                    SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberJoined),
                    SpaceAuditActor::Account(f.member),
                    None,
                    None,
                    at(100),
                    None,
                    None,
                ),
                at(100),
            )
            .unwrap();
        let before = bundle_state(&b);
        assert_eq!(
            change_audited_id(
                &f,
                &mut b,
                SpaceConfigOperationId::new(),
                changed_watermark(),
                at(20),
                true,
                fp(7),
            ),
            Err(SpaceConfigError::ClockRollback)
        );
        assert_eq!(bundle_state(&b), before);
        // Đồng hồ sổ đã tới at(100): record tươi tại at(20) lùi,
        // kế hoạch audit đã lập cũng không commit dở.
        let mut b = bundle(&f, true);
        b.ledger
            .record(
                VerifiedSpaceOperationRecordAssertion::from_server_verification(
                    f.space,
                    SpaceAuditOperationId::new().as_uuid(),
                    SpaceOperationFamily::SpaceAudit,
                    SpaceOperationKind::SpaceAudit(
                        crate::space_operation_ledger::SpaceAuditSpaceOperationKind::Purge,
                    ),
                    SpaceOperationTarget::Space(f.space),
                    None,
                    None,
                    fp(9),
                    SpaceOperationRecordedOutcome::SpaceAudit(
                        crate::space_operation_ledger::SpaceAuditSpaceRecordedOutcome::Applied,
                    ),
                    3,
                ),
                at(100),
            )
            .unwrap();
        let before = bundle_state(&b);
        assert_eq!(
            change_audited_id(
                &f,
                &mut b,
                SpaceConfigOperationId::new(),
                changed_watermark(),
                at(20),
                true,
                fp(7),
            ),
            Err(SpaceConfigError::ClockRollback)
        );
        assert_eq!(bundle_state(&b), before);
        // Đồng hồ sổ tài khoản (đích cuối) đã tới at(100): cả
        // Applied lẫn NoChange tươi tại at(20) đều lùi, kế hoạch
        // audit/sổ space đã lập cũng không commit dở.
        for proposed in [changed_watermark(), base()] {
            let mut b = bundle(&f, true);
            record_account_change(
                &mut b,
                &f,
                SpaceConfigOperationId::new(),
                SensitiveRecordedOutcome::Applied,
                fp(9),
                at(100),
            );
            let before = bundle_state(&b);
            assert_eq!(
                change_audited_id(
                    &f,
                    &mut b,
                    SpaceConfigOperationId::new(),
                    proposed,
                    at(20),
                    true,
                    fp(7),
                ),
                Err(SpaceConfigError::ClockRollback)
            );
            assert_eq!(bundle_state(&b), before);
        }
        // Đồng hồ vòng đời lùi chặn Applied tươi nhưng không chặn
        // NoChange tươi (không advance).
        let mut b = bundle(&f, true);
        b.lifecycle = lifecycle_with(
            f.space,
            f.owner,
            Some(f.member),
            Epoch::INITIAL,
            PolicyVersion::new(1),
            at(100),
        );
        let before = bundle_state(&b);
        assert_eq!(
            change_audited_id(
                &f,
                &mut b,
                SpaceConfigOperationId::new(),
                changed_watermark(),
                at(20),
                true,
                fp(7),
            ),
            Err(SpaceConfigError::ClockRollback)
        );
        assert_eq!(bundle_state(&b), before);
        assert_eq!(
            change_audited_id(
                &f,
                &mut b,
                SpaceConfigOperationId::new(),
                base(),
                at(20),
                true,
                fp(7),
            )
            .unwrap(),
            SpaceConfigAuditedChangeOutcome::NoChange {
                space_ledger_sequence: 3,
                account_ledger_sequence: 2,
            }
        );
        // Đồng hồ cấu hình lùi sau thao tác đã ghi: thao tác tươi
        // tại mốc cũ hơn bị từ chối nguyên trạng.
        let mut b = bundle(&f, true);
        change_audited_id(
            &f,
            &mut b,
            SpaceConfigOperationId::new(),
            changed_watermark(),
            at(20),
            true,
            fp(7),
        )
        .unwrap();
        let before = bundle_state(&b);
        assert_eq!(
            change_audited_id(
                &f,
                &mut b,
                SpaceConfigOperationId::new(),
                base(),
                at(10),
                true,
                fp(8),
            ),
            Err(SpaceConfigError::ClockRollback)
        );
        assert_eq!(bundle_state(&b), before);
    }

    #[test]
    fn audited_composite_retry_passes_when_destinations_full_and_clocks_ahead() {
        let f = fx();
        // Trần vừa đủ để sau Applied + một mục/entry đích khác, cả
        // hai sổ đầy và đồng hồ đích đã tới at(100).
        let mut b = bundle_with(&f, true, 3, 4);
        let operation_id = SpaceConfigOperationId::new();
        change_audited_id(
            &f,
            &mut b,
            operation_id,
            changed_watermark(),
            at(20),
            true,
            fp(7),
        )
        .unwrap();
        b.audit
            .append(
                VerifiedSpaceAuditAppendAssertion::from_server_verification(
                    f.space,
                    SpaceAuditSource::Lifecycle(LifecycleOperationId::new()),
                    SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberJoined),
                    SpaceAuditActor::Account(f.member),
                    None,
                    None,
                    at(100),
                    None,
                    None,
                ),
                at(100),
            )
            .unwrap();
        b.ledger
            .record(
                VerifiedSpaceOperationRecordAssertion::from_server_verification(
                    f.space,
                    SpaceAuditOperationId::new().as_uuid(),
                    SpaceOperationFamily::SpaceAudit,
                    SpaceOperationKind::SpaceAudit(
                        crate::space_operation_ledger::SpaceAuditSpaceOperationKind::Purge,
                    ),
                    SpaceOperationTarget::Space(f.space),
                    None,
                    None,
                    fp(9),
                    SpaceOperationRecordedOutcome::SpaceAudit(
                        crate::space_operation_ledger::SpaceAuditSpaceRecordedOutcome::Applied,
                    ),
                    3,
                ),
                at(100),
            )
            .unwrap();
        assert_eq!(b.audit.tracked_count(), 3);
        assert_eq!(b.ledger.tracked_count(), 4);
        // Thử lại exact tại at(30) — trước đồng hồ đích, sổ đầy —
        // vẫn ack, nguyên trạng cả năm.
        let before = bundle_state(&b);
        let outcome = change_audited_id(
            &f,
            &mut b,
            operation_id,
            changed_watermark(),
            at(30),
            true,
            fp(7),
        )
        .unwrap();
        assert_eq!(
            outcome,
            SpaceConfigAuditedChangeOutcome::AlreadyApplied {
                audit_sequence: Some(2),
                space_ledger_sequence: 3,
                account_ledger_sequence: 2,
            }
        );
        assert_eq!(bundle_state(&b), before);
    }

    #[test]
    fn audited_composite_auth_precedence_over_destination_full_conflict_fingerprint() {
        let f = fx();
        // Thẩm quyền cấu hình xét trước tra cứu/ghi đích: actor
        // không phải chủ thắng audit đầy, sổ đầy và fingerprint 0.
        for (audit_cap, ledger_cap, fingerprint) in [
            (1, 100, fp(7)),
            (100, 2, fp(7)),
            (100, 100, OperationIntentFingerprint::from_bytes([0; 32])),
        ] {
            let mut b = bundle_with(&f, true, audit_cap, ledger_cap);
            let before = bundle_state(&b);
            assert_eq!(
                change_audited_not_owner(
                    &f,
                    &mut b,
                    SpaceConfigOperationId::new(),
                    changed_watermark(),
                    at(20),
                    fingerprint,
                ),
                Err(SpaceConfigError::NotAuthorized)
            );
            assert_eq!(bundle_state(&b), before);
        }
        // Actor không phải chủ thắng xung đột A-B-A ở sổ: tra cứu
        // chỉ chạy sau kế hoạch cấu hình đã qua thẩm quyền.
        let mut b = bundle(&f, true);
        let op_a = SpaceConfigOperationId::new();
        change_audited_id(&f, &mut b, op_a, changed_watermark(), at(20), true, fp(7)).unwrap();
        change_audited_id(
            &f,
            &mut b,
            SpaceConfigOperationId::new(),
            base(),
            at(30),
            true,
            fp(8),
        )
        .unwrap();
        let before = bundle_state(&b);
        assert_eq!(
            change_audited_not_owner(&f, &mut b, op_a, changed_watermark(), at(40), fp(7)),
            Err(SpaceConfigError::NotAuthorized)
        );
        assert_eq!(bundle_state(&b), before);
        // Thẩm quyền hợp lệ: xung đột sổ (A-B-A) xét trước audit đầy
        // vì tra cứu/danh tính trước kế hoạch đích.
        let mut b = bundle_with(&f, true, 3, 100);
        let op_a = SpaceConfigOperationId::new();
        change_audited_id(&f, &mut b, op_a, changed_watermark(), at(20), true, fp(7)).unwrap();
        change_audited_id(
            &f,
            &mut b,
            SpaceConfigOperationId::new(),
            base(),
            at(30),
            true,
            fp(8),
        )
        .unwrap();
        assert_eq!(b.audit.tracked_count(), 3);
        let before = bundle_state(&b);
        assert_eq!(
            change_audited_id(&f, &mut b, op_a, changed_watermark(), at(40), true, fp(7)),
            Err(SpaceConfigError::OperationConflict)
        );
        assert_eq!(bundle_state(&b), before);
        // Audit + sổ space đầy ở đường tươi hợp lệ: lỗi audit xét trước
        // lỗi sổ (kế hoạch audit trước kế hoạch sổ), nguyên trạng.
        let mut b = bundle_with(&f, true, 1, 2);
        let before = bundle_state(&b);
        assert_eq!(
            change_audited_id(
                &f,
                &mut b,
                SpaceConfigOperationId::new(),
                changed_watermark(),
                at(20),
                true,
                fp(7),
            ),
            Err(SpaceConfigError::AuditLogFull)
        );
        assert_eq!(bundle_state(&b), before);
    }

    #[test]
    fn audited_composite_transplant_space_id_each_aggregate_zero_mutation() {
        let f = fx();
        let other_space = SpaceId::new();
        // Vòng đời transplant.
        let mut b = bundle(&f, true);
        b.lifecycle = lifecycle_with(
            other_space,
            f.owner,
            Some(f.member),
            Epoch::INITIAL,
            PolicyVersion::new(1),
            T0,
        );
        let before = bundle_state(&b);
        assert_eq!(
            change_audited_id(
                &f,
                &mut b,
                SpaceConfigOperationId::new(),
                changed_watermark(),
                at(20),
                true,
                fp(7),
            ),
            Err(SpaceConfigError::SnapshotMismatch)
        );
        assert_eq!(bundle_state(&b), before);
        // Audit transplant (genesis space khác).
        let mut b = bundle(&f, true);
        let mut other_audit = SpaceAuditLog::create(
            other_space,
            SpaceAuditLogPolicy {
                max_tracked_entries: 100,
            },
            T0,
        )
        .unwrap();
        other_audit
            .append(
                VerifiedSpaceAuditAppendAssertion::from_server_verification(
                    other_space,
                    SpaceAuditSource::Config(SpaceConfigOperationId::new()),
                    SpaceAuditKind::Config(SpaceConfigAuditKind::SpaceCreated),
                    SpaceAuditActor::Account(f.owner),
                    None,
                    None,
                    T0,
                    None,
                    None,
                ),
                T0,
            )
            .unwrap();
        b.audit = other_audit;
        let before = bundle_state(&b);
        assert_eq!(
            change_audited_id(
                &f,
                &mut b,
                SpaceConfigOperationId::new(),
                changed_watermark(),
                at(20),
                true,
                fp(7),
            ),
            Err(SpaceConfigError::SnapshotMismatch)
        );
        assert_eq!(bundle_state(&b), before);
        // Sổ transplant (genesis space khác).
        let mut b = bundle(&f, true);
        let (other_ledger, _) = SpaceOperationLedger::create_genesis(
            other_space,
            f.owner,
            SpaceOperationLedgerPolicy {
                max_tracked_entries: 100,
            },
            SpaceConfigOperationId::new().as_uuid(),
            fp(41),
            SpaceConfigOperationId::new().as_uuid(),
            fp(42),
            CloudConnectionId::new(),
            StorageConnectionId::new(),
            T0,
        )
        .unwrap();
        b.ledger = other_ledger;
        let before = bundle_state(&b);
        assert_eq!(
            change_audited_id(
                &f,
                &mut b,
                SpaceConfigOperationId::new(),
                changed_watermark(),
                at(20),
                true,
                fp(7),
            ),
            Err(SpaceConfigError::SnapshotMismatch)
        );
        assert_eq!(bundle_state(&b), before);
        // Ảnh chụp transplant.
        let mut b = bundle(&f, true);
        let operation_id = SpaceConfigOperationId::new();
        let proposed = changed_watermark();
        let mut snap = snapshot(&f, &b.aggregate, true);
        snap.space_id = other_space;
        let ev = evidence(&f, &b.aggregate, operation_id, proposed, true, at(20));
        let reauth = reauthentication(&f, operation_id, proposed, at(20));
        let before = bundle_state(&b);
        assert_eq!(
            b.aggregate
                .change_configuration_with_lifecycle_audit_and_ledgers(
                    &mut b.lifecycle,
                    &mut b.audit,
                    &mut b.ledger,
                    &mut b.account_ledger,
                    operation_id,
                    &snap,
                    ev,
                    reauth,
                    proposed,
                    fp(7),
                    at(20),
                ),
            Err(SpaceConfigError::SnapshotMismatch)
        );
        assert_eq!(bundle_state(&b), before);
    }

    #[test]
    fn audited_composite_destination_errors_one_public_code_redacted_debug() {
        for error in [
            SpaceConfigError::InvalidFingerprint,
            SpaceConfigError::AuditLogFull,
            SpaceConfigError::OperationLedgerFull,
            SpaceConfigError::DestinationUnavailable,
            SpaceConfigError::OperationConflict,
        ] {
            assert_eq!(error.public_code(), "space.configuration_not_available");
            assert_eq!(format!("{error:?}"), "SpaceConfigError(..)");
            assert_eq!(format!("{error}"), "space configuration not available");
        }
        let outcome = SpaceConfigAuditedChangeOutcome::Applied {
            effects: vec![SpaceConfigEffect::NotifyMemberBeforeNextView],
            audit_sequence: 2,
            space_ledger_sequence: 3,
            account_ledger_sequence: 2,
        };
        assert_eq!(
            format!("{outcome:?}"),
            "SpaceConfigAuditedChangeOutcome(..)"
        );
    }

    #[test]
    fn audited_composite_account_ledger_divergence_cases_conflict_zero_mutation() {
        let f = fx();
        // Thừa phía sổ tài khoản ở đường tươi (sổ space Unseen):
        // divergence xung đột nguyên trạng, cấm heal sổ space/audit.
        let mut b = bundle(&f, true);
        let operation_id = SpaceConfigOperationId::new();
        record_account_change(
            &mut b,
            &f,
            operation_id,
            SensitiveRecordedOutcome::Applied,
            fp(7),
            at(20),
        );
        let before = bundle_state(&b);
        assert_eq!(
            change_audited_id(
                &f,
                &mut b,
                operation_id,
                changed_watermark(),
                at(20),
                true,
                fp(7),
            ),
            Err(SpaceConfigError::OperationConflict)
        );
        assert_eq!(bundle_state(&b), before);
        // Entry sổ tài khoản transplant sang space khác cùng UUID:
        // tra cứu Conflict trong khi sổ space Unseen, xung đột.
        let mut b = bundle(&f, true);
        let operation_id = SpaceConfigOperationId::new();
        let other_space = SpaceId::new();
        b.account_ledger
            .record(
                VerifiedOperationRecordAssertion::from_server_verification(
                    f.owner,
                    operation_id.as_uuid(),
                    OperationFamily::Sensitive,
                    OperationKind::Sensitive(SensitiveOperationKind::ChangeSpaceConfiguration),
                    OperationTarget::Sensitive(SensitiveOperationTarget::Space(other_space)),
                    Some(SensitiveAction::ChangeSpaceConfiguration { space: other_space }),
                    fp(7),
                    OperationRecordedOutcome::Sensitive(SensitiveRecordedOutcome::Applied),
                    None,
                ),
                at(20),
            )
            .unwrap();
        let before = bundle_state(&b);
        assert_eq!(
            change_audited_id(
                &f,
                &mut b,
                operation_id,
                changed_watermark(),
                at(20),
                true,
                fp(7),
            ),
            Err(SpaceConfigError::OperationConflict)
        );
        assert_eq!(bundle_state(&b), before);
        // Thiếu một sổ ở thử lại exact: nguồn + sổ space đã ghi mà
        // sổ tài khoản chưa có mục, và ngược lại, đều xung đột cấm
        // heal đích còn thiếu.
        for with_space_entry in [true, false] {
            let mut b = bundle(&f, true);
            let operation_id = SpaceConfigOperationId::new();
            change_with_lifecycle_id(
                &f,
                &mut b.aggregate,
                &mut b.lifecycle,
                operation_id,
                changed_watermark(),
                at(20),
                true,
            )
            .unwrap();
            append_config_audit(&mut b, &f, operation_id, f.owner, at(20), at(20));
            if with_space_entry {
                record_ledger_change(
                    &mut b,
                    &f,
                    operation_id,
                    SpaceConfigurationRecordedOutcome::Applied,
                    2,
                    fp(7),
                    at(20),
                );
            } else {
                record_account_change(
                    &mut b,
                    &f,
                    operation_id,
                    SensitiveRecordedOutcome::Applied,
                    fp(7),
                    at(20),
                );
            }
            let before = bundle_state(&b);
            assert_eq!(
                change_audited_id(
                    &f,
                    &mut b,
                    operation_id,
                    changed_watermark(),
                    at(30),
                    true,
                    fp(7),
                ),
                Err(SpaceConfigError::OperationConflict),
                "with_space_entry={with_space_entry}"
            );
            assert_eq!(bundle_state(&b), before);
        }
        // Lệch kết cục giữa hai sổ ở thử lại: Applied phía space +
        // NoChangeRecorded phía tài khoản và ngược lại đều xung đột.
        for (proposed, space_outcome, account_outcome) in [
            (
                changed_watermark(),
                SpaceConfigurationRecordedOutcome::Applied,
                SensitiveRecordedOutcome::NoChangeRecorded,
            ),
            (
                base(),
                SpaceConfigurationRecordedOutcome::NoChangeRecorded,
                SensitiveRecordedOutcome::Applied,
            ),
        ] {
            let mut b = bundle(&f, true);
            let operation_id = SpaceConfigOperationId::new();
            change_with_lifecycle_id(
                &f,
                &mut b.aggregate,
                &mut b.lifecycle,
                operation_id,
                proposed,
                at(20),
                true,
            )
            .unwrap();
            if proposed != base() {
                append_config_audit(&mut b, &f, operation_id, f.owner, at(20), at(20));
            }
            record_ledger_change(&mut b, &f, operation_id, space_outcome, 2, fp(7), at(20));
            record_account_change(&mut b, &f, operation_id, account_outcome, fp(7), at(20));
            let before = bundle_state(&b);
            assert_eq!(
                change_audited_id(&f, &mut b, operation_id, proposed, at(30), true, fp(7)),
                Err(SpaceConfigError::OperationConflict)
            );
            assert_eq!(bundle_state(&b), before);
        }
        // Lệch recorded_at riêng sổ tài khoản (±1 giây, sổ space
        // exact) và lệch fingerprint mục hai sổ so với fingerprint
        // trình lại đều xung đột nguyên trạng.
        for account_recorded_offset in [19, 21] {
            let mut b = bundle(&f, true);
            let operation_id = SpaceConfigOperationId::new();
            change_with_lifecycle_id(
                &f,
                &mut b.aggregate,
                &mut b.lifecycle,
                operation_id,
                changed_watermark(),
                at(20),
                true,
            )
            .unwrap();
            append_config_audit(&mut b, &f, operation_id, f.owner, at(20), at(20));
            record_ledger_change(
                &mut b,
                &f,
                operation_id,
                SpaceConfigurationRecordedOutcome::Applied,
                2,
                fp(7),
                at(20),
            );
            record_account_change(
                &mut b,
                &f,
                operation_id,
                SensitiveRecordedOutcome::Applied,
                fp(7),
                at(account_recorded_offset),
            );
            let before = bundle_state(&b);
            assert_eq!(
                change_audited_id(
                    &f,
                    &mut b,
                    operation_id,
                    changed_watermark(),
                    at(30),
                    true,
                    fp(7),
                ),
                Err(SpaceConfigError::OperationConflict),
                "offset={account_recorded_offset}"
            );
            assert_eq!(bundle_state(&b), before);
        }
        let mut b = bundle(&f, true);
        let operation_id = SpaceConfigOperationId::new();
        change_with_lifecycle_id(
            &f,
            &mut b.aggregate,
            &mut b.lifecycle,
            operation_id,
            changed_watermark(),
            at(20),
            true,
        )
        .unwrap();
        append_config_audit(&mut b, &f, operation_id, f.owner, at(20), at(20));
        record_ledger_change(
            &mut b,
            &f,
            operation_id,
            SpaceConfigurationRecordedOutcome::Applied,
            2,
            fp(8),
            at(20),
        );
        record_account_change(
            &mut b,
            &f,
            operation_id,
            SensitiveRecordedOutcome::Applied,
            fp(8),
            at(20),
        );
        let before = bundle_state(&b);
        assert_eq!(
            change_audited_id(
                &f,
                &mut b,
                operation_id,
                changed_watermark(),
                at(30),
                true,
                fp(7),
            ),
            Err(SpaceConfigError::OperationConflict)
        );
        assert_eq!(bundle_state(&b), before);
        // A-B-A qua composite thật: A không còn thao tác cuối dù cả
        // hai sổ ExactRetry mục A, trình lại A xung đột nguyên trạng.
        let mut b = bundle(&f, true);
        let op_a = SpaceConfigOperationId::new();
        change_audited_id(&f, &mut b, op_a, changed_watermark(), at(20), true, fp(7)).unwrap();
        change_audited_id(
            &f,
            &mut b,
            SpaceConfigOperationId::new(),
            base(),
            at(30),
            true,
            fp(8),
        )
        .unwrap();
        let before = bundle_state(&b);
        assert_eq!(
            change_audited_id(&f, &mut b, op_a, changed_watermark(), at(40), true, fp(7)),
            Err(SpaceConfigError::OperationConflict)
        );
        assert_eq!(bundle_state(&b), before);
    }

    #[test]
    fn audited_composite_account_ledger_other_owner_full_lane_and_retry_ack() {
        let f = fx();
        // Sổ tài khoản của tài khoản khác: SnapshotMismatch cấu
        // trúc trước mọi lookup/record — kể cả UUID đã có trong sổ
        // đó và actor không phải chủ — nguyên trạng cả năm.
        let mut b = bundle(&f, true);
        let operation_id = SpaceConfigOperationId::new();
        let (mut other_ledger, _) = AccountOperationLedger::create_genesis(
            f.member,
            AccountOperationLedgerPolicy {
                max_tracked_entries: 100,
            },
            SpaceConfigOperationId::new().as_uuid(),
            fp(43),
            T0,
        )
        .unwrap();
        other_ledger
            .record(
                VerifiedOperationRecordAssertion::from_server_verification(
                    f.member,
                    operation_id.as_uuid(),
                    OperationFamily::Sensitive,
                    OperationKind::Sensitive(SensitiveOperationKind::ChangeSpaceConfiguration),
                    OperationTarget::Sensitive(SensitiveOperationTarget::Space(f.space)),
                    Some(SensitiveAction::ChangeSpaceConfiguration { space: f.space }),
                    fp(7),
                    OperationRecordedOutcome::Sensitive(SensitiveRecordedOutcome::Applied),
                    None,
                ),
                at(20),
            )
            .unwrap();
        b.account_ledger = other_ledger;
        let before = bundle_state(&b);
        assert_eq!(
            change_audited_id(
                &f,
                &mut b,
                operation_id,
                changed_watermark(),
                at(20),
                true,
                fp(7),
            ),
            Err(SpaceConfigError::SnapshotMismatch)
        );
        assert_eq!(
            change_audited_not_owner(&f, &mut b, operation_id, changed_watermark(), at(20), fp(7),),
            Err(SpaceConfigError::SnapshotMismatch)
        );
        assert_eq!(bundle_state(&b), before);
        // Đầy cap-reserve làn thường sổ tài khoản (cap 20 reserve
        // 1, dừng ở 19 mục): Applied lẫn NoChange tươi đều
        // fail-closed nguyên trạng, cấm reclassify/purge/evict;
        // thẩm quyền sai + sổ đầy thì lỗi thẩm quyền thắng.
        for proposed in [changed_watermark(), base()] {
            let mut b = bundle(&f, true);
            let (mut full_ledger, _) = AccountOperationLedger::create_genesis(
                f.owner,
                AccountOperationLedgerPolicy {
                    max_tracked_entries: 20,
                },
                SpaceConfigOperationId::new().as_uuid(),
                fp(43),
                T0,
            )
            .unwrap();
            for _ in 0..18 {
                full_ledger
                    .record(
                        VerifiedOperationRecordAssertion::from_server_verification(
                            f.owner,
                            SpaceConfigOperationId::new().as_uuid(),
                            OperationFamily::Sensitive,
                            OperationKind::Sensitive(
                                SensitiveOperationKind::ChangeSpaceConfiguration,
                            ),
                            OperationTarget::Sensitive(SensitiveOperationTarget::Space(f.space)),
                            Some(SensitiveAction::ChangeSpaceConfiguration { space: f.space }),
                            fp(9),
                            OperationRecordedOutcome::Sensitive(SensitiveRecordedOutcome::Applied),
                            None,
                        ),
                        T0,
                    )
                    .unwrap();
            }
            assert_eq!(full_ledger.entry_count(), 19);
            b.account_ledger = full_ledger;
            let before = bundle_state(&b);
            assert_eq!(
                change_audited_not_owner(
                    &f,
                    &mut b,
                    SpaceConfigOperationId::new(),
                    proposed,
                    at(20),
                    fp(7),
                ),
                Err(SpaceConfigError::NotAuthorized)
            );
            assert_eq!(
                change_audited_id(
                    &f,
                    &mut b,
                    SpaceConfigOperationId::new(),
                    proposed,
                    at(20),
                    true,
                    fp(7),
                ),
                Err(SpaceConfigError::OperationLedgerFull)
            );
            assert_eq!(bundle_state(&b), before);
        }
        // Thử lại exact Applied khi cả ba đích đầy + đồng hồ đích
        // đã tới at(100): vẫn ack hai sequence sổ, zero mutation.
        let mut b = bundle_with(&f, true, 3, 4);
        let (account_ledger, _) = AccountOperationLedger::create_genesis(
            f.owner,
            AccountOperationLedgerPolicy {
                max_tracked_entries: 3,
            },
            SpaceConfigOperationId::new().as_uuid(),
            fp(43),
            T0,
        )
        .unwrap();
        b.account_ledger = account_ledger;
        let operation_id = SpaceConfigOperationId::new();
        change_audited_id(
            &f,
            &mut b,
            operation_id,
            changed_watermark(),
            at(20),
            true,
            fp(7),
        )
        .unwrap();
        b.audit
            .append(
                VerifiedSpaceAuditAppendAssertion::from_server_verification(
                    f.space,
                    SpaceAuditSource::Lifecycle(LifecycleOperationId::new()),
                    SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberJoined),
                    SpaceAuditActor::Account(f.member),
                    None,
                    None,
                    at(100),
                    None,
                    None,
                ),
                at(100),
            )
            .unwrap();
        b.ledger
            .record(
                VerifiedSpaceOperationRecordAssertion::from_server_verification(
                    f.space,
                    SpaceAuditOperationId::new().as_uuid(),
                    SpaceOperationFamily::SpaceAudit,
                    SpaceOperationKind::SpaceAudit(
                        crate::space_operation_ledger::SpaceAuditSpaceOperationKind::Purge,
                    ),
                    SpaceOperationTarget::Space(f.space),
                    None,
                    None,
                    fp(9),
                    SpaceOperationRecordedOutcome::SpaceAudit(
                        crate::space_operation_ledger::SpaceAuditSpaceRecordedOutcome::Applied,
                    ),
                    3,
                ),
                at(100),
            )
            .unwrap();
        record_account_change(
            &mut b,
            &f,
            SpaceConfigOperationId::new(),
            SensitiveRecordedOutcome::Applied,
            fp(9),
            at(100),
        );
        assert_eq!(b.audit.tracked_count(), 3);
        assert_eq!(b.ledger.tracked_count(), 4);
        assert_eq!(b.account_ledger.entry_count(), 3);
        let before = bundle_state(&b);
        let outcome = change_audited_id(
            &f,
            &mut b,
            operation_id,
            changed_watermark(),
            at(30),
            true,
            fp(7),
        )
        .unwrap();
        assert_eq!(
            outcome,
            SpaceConfigAuditedChangeOutcome::AlreadyApplied {
                audit_sequence: Some(2),
                space_ledger_sequence: 3,
                account_ledger_sequence: 2,
            }
        );
        assert_eq!(bundle_state(&b), before);
    }

    #[test]
    fn composite_end_to_end_grant_and_lifecycle_minted_evidence() {
        use crate::ids::SensitiveOperationId;
        use crate::lifecycle::LifecycleSnapshot;
        use crate::sensitive_action::{
            AccountRestriction, DeviceTrustState, ReauthenticationMethod, SensitiveAction,
            SensitiveActionContext, SensitiveActionPolicy, SensitiveGrantBinding,
            SessionAuthentication, VerifiedReauthentication, authorize_sensitive_action,
        };

        let f = fx();
        let mut aggregate = agg(&f);
        let mut lc = lifecycle(&f, true);
        let proposed = changed_watermark();
        // Cổng §4.4 thật mint grant ChangeSpaceConfiguration, chuyển
        // đổi tiêu hao grant thành biên nhận xác thực lại + định danh
        // thao tác cùng UUID.
        let action = SensitiveAction::ChangeSpaceConfiguration { space: f.space };
        let sensitive_operation = SensitiveOperationId::new();
        let grant = authorize_sensitive_action(
            SensitiveActionContext {
                account_id: f.owner,
                account_state: AccountState::Active,
                device_id: Some(f.device),
                device_trust: DeviceTrustState::TrustedPrimary,
                session_authentication: SessionAuthentication::TrustedDevice,
                restriction: AccountRestriction::None,
            },
            action,
            Some(
                VerifiedReauthentication::from_server_verification_with_binding(
                    f.owner,
                    Some(f.device),
                    sensitive_operation,
                    action,
                    ReauthenticationMethod::VaultPassword,
                    at(20),
                    at(320),
                    SensitiveGrantBinding {
                        param_digest: [1; 32],
                        fence_digest: [2; 32],
                        audience_digest: [3; 32],
                        digest_version: 1,
                    },
                ),
            ),
            SensitiveActionPolicy {
                max_reauthentication_window_secs: 300,
            },
            at(20),
        )
        .unwrap();
        let (operation_id, reauth) = grant
            .into_configuration_evidence(f.space, proposed, at(20))
            .unwrap();
        assert_eq!(operation_id.as_uuid(), sensitive_operation.as_uuid());
        // Vòng đời tự kiểm RevokeOrConfigure rồi mint biên nhận ủy
        // quyền cho đúng thao tác/cấu hình đề xuất đó.
        let lifecycle_snapshot = LifecycleSnapshot {
            space_id: f.space,
            actor: f.owner,
            device_id: f.device,
            account: AccountState::Active,
            membership: MembershipState::Active(Role::Owner),
            member_permissions: perms(true, false),
            device: DeviceState::Active(DeviceContext::Primary),
            expected_owner: f.owner,
            expected_member: Some(f.member),
            epoch: Epoch::INITIAL,
            policy_version: PolicyVersion::new(1),
            restriction: AccountRestriction::None,
        };
        let evidence = lc
            .authorize_configuration(
                &lifecycle_snapshot,
                Some(at(10)),
                operation_id,
                proposed,
                at(20),
                at(320),
                at(20),
            )
            .unwrap();
        let snap = snapshot(&f, &aggregate, true);
        let effects = applied_effects(
            aggregate
                .change_configuration_with_lifecycle(
                    &mut lc,
                    operation_id,
                    &snap,
                    evidence,
                    reauth,
                    proposed,
                    at(20),
                )
                .unwrap(),
        );
        assert!(
            !effects.iter().any(|effect| matches!(
                effect,
                SpaceConfigEffect::AdvanceSpacePolicyVersion { .. }
            ))
        );
        assert_eq!(lc.policy_version(), PolicyVersion::new(2));
        assert_eq!(lc.generation(), 1);
        assert_eq!(aggregate.config(), proposed);
    }

    #[test]
    fn real_change_without_member_advances_policy_and_invalidates_pending_invite() {
        let f = fx();
        let mut aggregate = agg(&f);
        let proposed = cfg(
            perms(true, false),
            AccessMode::Free,
            None,
            false,
            true,
            UnknownDevicePolicy::Block,
        );
        let effects = applied_effects(change(&f, &mut aggregate, proposed, at(20), false).unwrap());
        assert_eq!(
            effects,
            vec![
                SpaceConfigEffect::RecordAudit {
                    kind: SpaceConfigAuditKind::ConfigurationChanged {
                        changed_fields: ChangedFields::WATERMARK
                    }
                },
                SpaceConfigEffect::AdvanceSpacePolicyVersion {
                    from: PolicyVersion::new(1),
                    to: PolicyVersion::new(2),
                },
                SpaceConfigEffect::InvalidatePendingInvite,
            ]
        );
        assert_eq!(state(&aggregate), (2, 2, proposed));
        let last = aggregate.last_operation().unwrap();
        assert_eq!(last.actor, f.owner);
        assert_eq!(last.device_id, f.device);
        assert_eq!(last.proposed, proposed);
        assert_eq!(last.outcome, RecordedOutcome::Applied);
        assert_eq!(last.resulting_policy_version, PolicyVersion::new(2));
        assert_eq!(last.recorded_at, at(20));
    }

    #[test]
    fn each_changed_field_is_reported_in_audit_bitmask_with_member_notify() {
        let cases: Vec<(SpaceConfig, ChangedFields)> = vec![
            (
                cfg(
                    perms(true, true),
                    AccessMode::Free,
                    None,
                    true,
                    true,
                    UnknownDevicePolicy::Block,
                ),
                ChangedFields::MEMBER_PERMISSIONS,
            ),
            (
                cfg(
                    perms(true, false),
                    AccessMode::CoOnline(CoOnlineRequirement::BothAppsOnline),
                    None,
                    true,
                    true,
                    UnknownDevicePolicy::Block,
                ),
                ChangedFields::ACCESS_MODE,
            ),
            (
                cfg(
                    perms(true, false),
                    AccessMode::Free,
                    Some(expiry(
                        86_400,
                        ExpiryStart::FromJoin,
                        ExpiryBehavior::CeaseAccess,
                    )),
                    true,
                    true,
                    UnknownDevicePolicy::Block,
                ),
                ChangedFields::EXPIRY,
            ),
            (
                cfg(
                    perms(true, false),
                    AccessMode::Free,
                    None,
                    false,
                    true,
                    UnknownDevicePolicy::Block,
                ),
                ChangedFields::WATERMARK,
            ),
            (
                cfg(
                    perms(true, false),
                    AccessMode::Free,
                    None,
                    true,
                    false,
                    UnknownDevicePolicy::Block,
                ),
                ChangedFields::CACHE_ENABLED,
            ),
            (
                cfg(
                    perms(true, false),
                    AccessMode::Free,
                    None,
                    true,
                    true,
                    UnknownDevicePolicy::WarnAndAllow,
                ),
                ChangedFields::UNKNOWN_DEVICE_POLICY,
            ),
        ];
        for (proposed, expected_field) in cases {
            let f = fx();
            let mut aggregate = agg(&f);
            let effects =
                applied_effects(change(&f, &mut aggregate, proposed, at(20), true).unwrap());
            assert_eq!(audit_changed_fields(&effects), expected_field);
            assert!(effects.contains(&SpaceConfigEffect::NotifyMemberBeforeNextView));
            assert!(
                effects.contains(&SpaceConfigEffect::AdvanceSpacePolicyVersion {
                    from: PolicyVersion::new(1),
                    to: PolicyVersion::new(2),
                })
            );
            // Đã có thành viên: không hủy lời mời đang chờ.
            assert!(!effects.contains(&SpaceConfigEffect::InvalidatePendingInvite));
            assert_eq!(
                effects.contains(&SpaceConfigEffect::ClearMemberCacheOnNextConnect),
                expected_field == ChangedFields::CACHE_ENABLED
            );
        }
    }

    #[test]
    fn multiple_fields_changed_union_bitmask() {
        let f = fx();
        let mut aggregate = agg(&f);
        let proposed = cfg(
            perms(false, false),
            AccessMode::TimeLimited,
            Some(expiry(
                3600,
                ExpiryStart::FromJoin,
                ExpiryBehavior::DeleteSpace,
            )),
            false,
            false,
            UnknownDevicePolicy::WarnAndAllow,
        );
        let effects = applied_effects(change(&f, &mut aggregate, proposed, at(20), true).unwrap());
        let changed = audit_changed_fields(&effects);
        for field in [
            ChangedFields::MEMBER_PERMISSIONS,
            ChangedFields::ACCESS_MODE,
            ChangedFields::EXPIRY,
            ChangedFields::WATERMARK,
            ChangedFields::CACHE_ENABLED,
            ChangedFields::UNKNOWN_DEVICE_POLICY,
        ] {
            assert!(changed.contains(field), "{field:?}");
        }
        assert!(!changed.is_empty());
        assert_eq!(ChangedFields::from_bits(changed.bits()), Some(changed));
    }

    #[test]
    fn cache_toggle_effects_depend_on_direction_and_member() {
        // Tắt cache khi có thành viên: thông báo + xóa cache lần kết nối kế.
        let f = fx();
        let mut aggregate = agg(&f);
        let cache_off = cfg(
            perms(true, false),
            AccessMode::Free,
            None,
            true,
            false,
            UnknownDevicePolicy::Block,
        );
        let effects = applied_effects(change(&f, &mut aggregate, cache_off, at(20), true).unwrap());
        assert_eq!(
            effects,
            vec![
                SpaceConfigEffect::RecordAudit {
                    kind: SpaceConfigAuditKind::ConfigurationChanged {
                        changed_fields: ChangedFields::CACHE_ENABLED
                    }
                },
                SpaceConfigEffect::AdvanceSpacePolicyVersion {
                    from: PolicyVersion::new(1),
                    to: PolicyVersion::new(2),
                },
                SpaceConfigEffect::NotifyMemberBeforeNextView,
                SpaceConfigEffect::ClearMemberCacheOnNextConnect,
            ]
        );
        // Bật lại: thông báo (fail-safe mọi thay đổi) nhưng không xóa cache.
        let effects = applied_effects(change(&f, &mut aggregate, base(), at(30), true).unwrap());
        assert!(effects.contains(&SpaceConfigEffect::NotifyMemberBeforeNextView));
        assert!(!effects.contains(&SpaceConfigEffect::ClearMemberCacheOnNextConnect));
        // Tắt cache khi chưa có thành viên: không thông báo, không xóa
        // cache, nhưng hủy lời mời đang chờ.
        let f = fx();
        let mut aggregate = agg(&f);
        let effects =
            applied_effects(change(&f, &mut aggregate, cache_off, at(20), false).unwrap());
        assert!(!effects.contains(&SpaceConfigEffect::NotifyMemberBeforeNextView));
        assert!(!effects.contains(&SpaceConfigEffect::ClearMemberCacheOnNextConnect));
        assert!(effects.contains(&SpaceConfigEffect::InvalidatePendingInvite));
    }

    #[test]
    fn pending_invite_invalidated_on_real_change_without_member_only() {
        // Đổi thật, chưa có thành viên: hủy lời mời đang chờ, exact effects.
        let f = fx();
        let mut aggregate = agg(&f);
        let proposed = cfg(
            perms(true, true),
            AccessMode::Free,
            None,
            true,
            true,
            UnknownDevicePolicy::Block,
        );
        let effects = applied_effects(change(&f, &mut aggregate, proposed, at(20), false).unwrap());
        assert_eq!(
            effects,
            vec![
                SpaceConfigEffect::RecordAudit {
                    kind: SpaceConfigAuditKind::ConfigurationChanged {
                        changed_fields: ChangedFields::MEMBER_PERMISSIONS
                    }
                },
                SpaceConfigEffect::AdvanceSpacePolicyVersion {
                    from: PolicyVersion::new(1),
                    to: PolicyVersion::new(2),
                },
                SpaceConfigEffect::InvalidatePendingInvite,
            ]
        );
        // Đổi thật tiếp theo khi đã có thành viên: thông báo, không hủy mời.
        let effects = applied_effects(change(&f, &mut aggregate, base(), at(30), true).unwrap());
        assert_eq!(
            effects,
            vec![
                SpaceConfigEffect::RecordAudit {
                    kind: SpaceConfigAuditKind::ConfigurationChanged {
                        changed_fields: ChangedFields::MEMBER_PERMISSIONS
                    }
                },
                SpaceConfigEffect::AdvanceSpacePolicyVersion {
                    from: PolicyVersion::new(2),
                    to: PolicyVersion::new(3),
                },
                SpaceConfigEffect::NotifyMemberBeforeNextView,
            ]
        );
        // NoChange khi chưa có thành viên: không hiệu ứng nào (kết cục
        // NoChange không mang effects), không hủy lời mời.
        let f = fx();
        let mut aggregate = agg(&f);
        assert_eq!(
            change(&f, &mut aggregate, base(), at(20), false).unwrap(),
            SpaceConfigChangeOutcome::NoChange
        );
        assert_eq!(state(&aggregate), (1, 2, base()));
    }

    #[test]
    fn no_change_records_operation_and_bumps_generation_not_policy() {
        let f = fx();
        let mut aggregate = agg(&f);
        let operation_id = SpaceConfigOperationId::new();
        assert_eq!(
            change_with_id(&f, &mut aggregate, operation_id, base(), at(20), true).unwrap(),
            SpaceConfigChangeOutcome::NoChange
        );
        assert_eq!(state(&aggregate), (1, 2, base()));
        let last = aggregate.last_operation().unwrap();
        assert_eq!(last.outcome, RecordedOutcome::NoChange);
        assert_eq!(last.resulting_policy_version, PolicyVersion::new(1));
        // Thử lại đúng thao tác: NoChange đã ghi, không tăng generation nữa.
        assert_eq!(
            change_with_id(&f, &mut aggregate, operation_id, base(), at(25), true).unwrap(),
            SpaceConfigChangeOutcome::NoChange
        );
        assert_eq!(state(&aggregate), (1, 2, base()));
        // Sau NoChange, đổi thật bằng định danh mới vẫn áp dụng bình thường.
        let proposed = cfg(
            perms(true, true),
            AccessMode::Free,
            None,
            true,
            true,
            UnknownDevicePolicy::Block,
        );
        let _ = applied_effects(change(&f, &mut aggregate, proposed, at(30), true).unwrap());
        assert_eq!(state(&aggregate), (2, 3, proposed));
    }

    #[test]
    fn retry_applied_returns_already_applied_without_effects_or_bumps() {
        let f = fx();
        let mut aggregate = agg(&f);
        let operation_id = SpaceConfigOperationId::new();
        let proposed = cfg(
            perms(true, false),
            AccessMode::Free,
            None,
            false,
            true,
            UnknownDevicePolicy::Block,
        );
        let _ = applied_effects(
            change_with_id(&f, &mut aggregate, operation_id, proposed, at(20), true).unwrap(),
        );
        assert_eq!(state(&aggregate), (2, 2, proposed));
        // Bằng chứng tươi gắn policy_version hiện tại (2) sau khi áp dụng.
        assert_eq!(
            change_with_id(&f, &mut aggregate, operation_id, proposed, at(21), true).unwrap(),
            SpaceConfigChangeOutcome::AlreadyApplied
        );
        assert_eq!(state(&aggregate), (2, 2, proposed));
    }

    #[test]
    fn retry_with_different_parameters_is_conflict_and_keeps_state() {
        let f = fx();
        let mut aggregate = agg(&f);
        let operation_id = SpaceConfigOperationId::new();
        let proposed = cfg(
            perms(true, false),
            AccessMode::Free,
            None,
            false,
            true,
            UnknownDevicePolicy::Block,
        );
        let _ = applied_effects(
            change_with_id(&f, &mut aggregate, operation_id, proposed, at(20), false).unwrap(),
        );
        let before = state(&aggregate);
        // Khác cấu hình đề xuất.
        assert_eq!(
            change_with_id(&f, &mut aggregate, operation_id, base(), at(21), false),
            Err(SpaceConfigError::OperationConflict)
        );
        // Khác thiết bị (ảnh chụp + bằng chứng cùng đổi thiết bị).
        let mut snap = snapshot(&f, &aggregate, false);
        snap.device_id = f.other_device;
        let ev = ConfigureAuthorizationEvidence::new(
            f.space,
            f.owner,
            f.other_device,
            Epoch::INITIAL,
            current_policy_version(&aggregate),
            None,
            None,
            operation_id,
            proposed,
            at(21),
            at(321),
        );
        let reauth = reauthentication(&f, operation_id, proposed, at(21));
        assert_eq!(
            aggregate.change_configuration(operation_id, &snap, ev, reauth, proposed, at(21)),
            Err(SpaceConfigError::OperationConflict)
        );
        // Khác chủ thể.
        let mut snap = snapshot(&f, &aggregate, true);
        snap.actor = f.member;
        let ev = ConfigureAuthorizationEvidence::new(
            f.space,
            f.member,
            f.device,
            Epoch::INITIAL,
            current_policy_version(&aggregate),
            Some(f.member),
            Some(at(10)),
            operation_id,
            proposed,
            at(21),
            at(321),
        );
        let reauth = reauthentication(&f, operation_id, proposed, at(21));
        assert_eq!(
            aggregate.change_configuration(operation_id, &snap, ev, reauth, proposed, at(21)),
            Err(SpaceConfigError::OperationConflict)
        );
        assert_eq!(state(&aggregate), before);
        assert_eq!(aggregate.last_event_at(), at(20));
    }

    #[test]
    fn retry_still_requires_current_authorization() {
        let f = fx();
        let mut aggregate = agg(&f);
        let operation_id = SpaceConfigOperationId::new();
        let proposed = cfg(
            perms(true, false),
            AccessMode::Free,
            None,
            false,
            true,
            UnknownDevicePolicy::Block,
        );
        let _ = applied_effects(
            change_with_id(&f, &mut aggregate, operation_id, proposed, at(20), true).unwrap(),
        );
        // Thiết bị phụ thử lại đúng thao tác: không nhận kết cục thành công.
        let mut snap = snapshot(&f, &aggregate, true);
        snap.device = DeviceState::Active(DeviceContext::Secondary);
        let ev = evidence(&f, &aggregate, operation_id, proposed, true, at(21));
        let reauth = reauthentication(&f, operation_id, proposed, at(21));
        assert_eq!(
            aggregate.change_configuration(operation_id, &snap, ev, reauth, proposed, at(21)),
            Err(SpaceConfigError::NotAuthorized)
        );
        // Bằng chứng hết hạn khi thử lại cũng bị từ chối.
        let snap = snapshot(&f, &aggregate, true);
        let ev = ConfigureAuthorizationEvidence::new(
            f.space,
            f.owner,
            f.device,
            Epoch::INITIAL,
            current_policy_version(&aggregate),
            Some(f.member),
            Some(at(10)),
            operation_id,
            proposed,
            at(0),
            at(21),
        );
        let reauth = reauthentication(&f, operation_id, proposed, at(21));
        assert_eq!(
            aggregate.change_configuration(operation_id, &snap, ev, reauth, proposed, at(21)),
            Err(SpaceConfigError::EvidenceExpired)
        );
        assert_eq!(aggregate.last_event_at(), at(20));
    }

    #[test]
    fn unauthorized_matrix_fails_closed_without_state_change() {
        type Mutate = fn(&Fx, &mut SpaceConfigurationSnapshot);
        let cases: Vec<(Mutate, SpaceConfigError)> = vec![
            (|f, s| s.actor = f.member, SpaceConfigError::NotAuthorized),
            (
                |_, s| s.device = DeviceState::Active(DeviceContext::Secondary),
                SpaceConfigError::NotAuthorized,
            ),
            (
                |_, s| s.device = DeviceState::Revoked,
                SpaceConfigError::DeviceUnavailable,
            ),
            (
                |_, s| s.device = DeviceState::Unknown,
                SpaceConfigError::DeviceUnknown,
            ),
            (
                |_, s| s.account = AccountState::Inactive,
                SpaceConfigError::AccountNotActive,
            ),
            (
                |_, s| s.account = AccountState::Unknown,
                SpaceConfigError::AccountStateUnknown,
            ),
            (
                |_, s| s.membership = MembershipState::Active(Role::Member),
                SpaceConfigError::MembershipMismatch,
            ),
            (
                |_, s| s.membership = MembershipState::NotMember,
                SpaceConfigError::MembershipMismatch,
            ),
            (
                |_, s| s.membership = MembershipState::Unknown,
                SpaceConfigError::MembershipUnknown,
            ),
            (
                |f, s| s.expected_owner = f.member,
                SpaceConfigError::SnapshotMismatch,
            ),
            (
                |_, s| s.space_id = SpaceId::new(),
                SpaceConfigError::SnapshotMismatch,
            ),
            // policy_version ảnh chụp lệch bằng chứng ủy quyền (hai
            // nguồn của tầng gọi không khớp): đối chiếu chéo từ chối.
            (
                |_, s| s.policy_version = PolicyVersion::new(99),
                SpaceConfigError::EvidenceMismatch,
            ),
            (
                |_, s| s.policy_version = PolicyVersion::new(0),
                SpaceConfigError::SnapshotMismatch,
            ),
            // Epoch ảnh chụp lệch bằng chứng ủy quyền.
            (
                |_, s| s.epoch = Epoch::from_raw(2).unwrap(),
                SpaceConfigError::EvidenceMismatch,
            ),
            (
                |f, s| s.expected_member = Some(f.owner),
                SpaceConfigError::SnapshotMismatch,
            ),
            (
                |_, s| s.member_joined_at = None,
                SpaceConfigError::SnapshotMismatch,
            ),
            (
                |_, s| {
                    s.expected_member = None;
                },
                SpaceConfigError::SnapshotMismatch,
            ),
            (
                |_, s| s.member_joined_at = Some(at(-1)),
                SpaceConfigError::SnapshotMismatch,
            ),
            (
                |_, s| s.member_joined_at = Some(at(21)),
                SpaceConfigError::SnapshotMismatch,
            ),
        ];
        let proposed = cfg(
            perms(true, false),
            AccessMode::Free,
            None,
            false,
            true,
            UnknownDevicePolicy::Block,
        );
        for (mutate, expected) in cases {
            let f = fx();
            let mut aggregate = agg(&f);
            let before = state(&aggregate);
            let mut snap = snapshot(&f, &aggregate, true);
            mutate(&f, &mut snap);
            let operation_id = SpaceConfigOperationId::new();
            let ev = evidence(&f, &aggregate, operation_id, proposed, true, at(20));
            let reauth = reauthentication(&f, operation_id, proposed, at(20));
            assert_eq!(
                aggregate.change_configuration(operation_id, &snap, ev, reauth, proposed, at(20)),
                Err(expected)
            );
            assert_eq!(state(&aggregate), before);
            assert_eq!(aggregate.last_event_at(), T0);
            assert_eq!(aggregate.last_operation(), None);
        }
    }

    #[test]
    fn evidence_binding_and_window_fail_closed() {
        let proposed = cfg(
            perms(true, false),
            AccessMode::Free,
            None,
            false,
            true,
            UnknownDevicePolicy::Block,
        );
        let f = fx();
        let mut aggregate = agg(&f);
        let before = state(&aggregate);
        let snap = snapshot(&f, &aggregate, false);
        let operation_id = SpaceConfigOperationId::new();
        // Mỗi trường gắn kết lệch một mình đều bị từ chối: space, chủ
        // thể, thiết bị, epoch, policy_version, thành viên kỳ vọng,
        // định danh thao tác, fingerprint cấu hình đề xuất.
        let mismatched = [
            ConfigureAuthorizationEvidence::new(
                SpaceId::new(),
                f.owner,
                f.device,
                Epoch::INITIAL,
                PolicyVersion::new(1),
                None,
                None,
                operation_id,
                proposed,
                at(20),
                at(320),
            ),
            ConfigureAuthorizationEvidence::new(
                f.space,
                f.member,
                f.device,
                Epoch::INITIAL,
                PolicyVersion::new(1),
                None,
                None,
                operation_id,
                proposed,
                at(20),
                at(320),
            ),
            ConfigureAuthorizationEvidence::new(
                f.space,
                f.owner,
                f.other_device,
                Epoch::INITIAL,
                PolicyVersion::new(1),
                None,
                None,
                operation_id,
                proposed,
                at(20),
                at(320),
            ),
            ConfigureAuthorizationEvidence::new(
                f.space,
                f.owner,
                f.device,
                Epoch::from_raw(2).unwrap(),
                PolicyVersion::new(1),
                None,
                None,
                operation_id,
                proposed,
                at(20),
                at(320),
            ),
            ConfigureAuthorizationEvidence::new(
                f.space,
                f.owner,
                f.device,
                Epoch::INITIAL,
                PolicyVersion::new(2),
                None,
                None,
                operation_id,
                proposed,
                at(20),
                at(320),
            ),
            ConfigureAuthorizationEvidence::new(
                f.space,
                f.owner,
                f.device,
                Epoch::INITIAL,
                PolicyVersion::new(1),
                Some(f.member),
                Some(at(10)),
                operation_id,
                proposed,
                at(20),
                at(320),
            ),
            ConfigureAuthorizationEvidence::new(
                f.space,
                f.owner,
                f.device,
                Epoch::INITIAL,
                PolicyVersion::new(1),
                None,
                None,
                SpaceConfigOperationId::new(),
                proposed,
                at(20),
                at(320),
            ),
            ConfigureAuthorizationEvidence::new(
                f.space,
                f.owner,
                f.device,
                Epoch::INITIAL,
                PolicyVersion::new(1),
                None,
                None,
                operation_id,
                base(),
                at(20),
                at(320),
            ),
        ];
        for ev in mismatched {
            let reauth = reauthentication(&f, operation_id, proposed, at(20));
            assert_eq!(
                aggregate.change_configuration(operation_id, &snap, ev, reauth, proposed, at(20)),
                Err(SpaceConfigError::EvidenceMismatch)
            );
        }
        // Ngoài cửa sổ: quan sát trong tương lai, now == valid_until,
        // valid_until <= observed_at.
        for (observed_at, valid_until, expected) in [
            (at(21), at(320), SpaceConfigError::EvidenceExpired),
            (at(0), at(20), SpaceConfigError::EvidenceExpired),
            (at(20), at(20), SpaceConfigError::EvidenceWindowTooLong),
            (at(20), at(19), SpaceConfigError::EvidenceWindowTooLong),
        ] {
            let ev = ConfigureAuthorizationEvidence::new(
                f.space,
                f.owner,
                f.device,
                Epoch::INITIAL,
                PolicyVersion::new(1),
                None,
                None,
                operation_id,
                proposed,
                observed_at,
                valid_until,
            );
            let reauth = reauthentication(&f, operation_id, proposed, at(20));
            assert_eq!(
                aggregate.change_configuration(operation_id, &snap, ev, reauth, proposed, at(20)),
                Err(expected)
            );
        }
        assert_eq!(state(&aggregate), before);
        assert_eq!(aggregate.last_event_at(), T0);
        assert_eq!(aggregate.last_operation(), None);
        // Biên cửa sổ hợp lệ: observed_at == now < valid_until.
        let ev = ConfigureAuthorizationEvidence::new(
            f.space,
            f.owner,
            f.device,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            None,
            None,
            operation_id,
            proposed,
            at(20),
            at(21),
        );
        let reauth = reauthentication(&f, operation_id, proposed, at(20));
        assert!(
            aggregate
                .change_configuration(operation_id, &snap, ev, reauth, proposed, at(20))
                .is_ok()
        );
    }

    #[test]
    fn reauthentication_evidence_binding_and_window_fail_closed() {
        let proposed = cfg(
            perms(true, false),
            AccessMode::Free,
            None,
            false,
            true,
            UnknownDevicePolicy::Block,
        );
        let f = fx();
        let mut aggregate = agg(&f);
        let before = state(&aggregate);
        let snap = snapshot(&f, &aggregate, false);
        let operation_id = SpaceConfigOperationId::new();
        // Mỗi trường gắn kết §4.4 lệch một mình đều bị từ chối: space,
        // chủ thể, thiết bị, định danh thao tác, fingerprint đề xuất.
        let mismatched = [
            ConfigurationReauthenticationEvidence::new(
                SpaceId::new(),
                f.owner,
                f.device,
                operation_id,
                proposed,
                at(20),
                at(320),
            ),
            ConfigurationReauthenticationEvidence::new(
                f.space,
                f.member,
                f.device,
                operation_id,
                proposed,
                at(20),
                at(320),
            ),
            ConfigurationReauthenticationEvidence::new(
                f.space,
                f.owner,
                f.other_device,
                operation_id,
                proposed,
                at(20),
                at(320),
            ),
            ConfigurationReauthenticationEvidence::new(
                f.space,
                f.owner,
                f.device,
                SpaceConfigOperationId::new(),
                proposed,
                at(20),
                at(320),
            ),
            ConfigurationReauthenticationEvidence::new(
                f.space,
                f.owner,
                f.device,
                operation_id,
                base(),
                at(20),
                at(320),
            ),
        ];
        for reauth in mismatched {
            let ev = evidence(&f, &aggregate, operation_id, proposed, false, at(20));
            assert_eq!(
                aggregate.change_configuration(operation_id, &snap, ev, reauth, proposed, at(20)),
                Err(SpaceConfigError::EvidenceMismatch)
            );
        }
        // Ngoài cửa sổ observed_at <= now < valid_until, valid > observed.
        for (observed_at, valid_until, expected) in [
            (at(21), at(320), SpaceConfigError::EvidenceExpired),
            (at(0), at(20), SpaceConfigError::EvidenceExpired),
            (at(20), at(20), SpaceConfigError::EvidenceWindowTooLong),
            (at(20), at(19), SpaceConfigError::EvidenceWindowTooLong),
        ] {
            let ev = evidence(&f, &aggregate, operation_id, proposed, false, at(20));
            let reauth = ConfigurationReauthenticationEvidence::new(
                f.space,
                f.owner,
                f.device,
                operation_id,
                proposed,
                observed_at,
                valid_until,
            );
            assert_eq!(
                aggregate.change_configuration(operation_id, &snap, ev, reauth, proposed, at(20)),
                Err(expected)
            );
        }
        assert_eq!(state(&aggregate), before);
        assert_eq!(aggregate.last_event_at(), T0);
        assert_eq!(aggregate.last_operation(), None);
        // Biên cửa sổ hợp lệ: observed_at == now < valid_until.
        let ev = evidence(&f, &aggregate, operation_id, proposed, false, at(20));
        let reauth = ConfigurationReauthenticationEvidence::new(
            f.space,
            f.owner,
            f.device,
            operation_id,
            proposed,
            at(20),
            at(21),
        );
        assert!(
            aggregate
                .change_configuration(operation_id, &snap, ev, reauth, proposed, at(20))
                .is_ok()
        );
    }

    #[test]
    fn retry_policy_version_must_equal_recorded_resulting() {
        // Applied: policy_version vòng đời đã tiến thêm sau thao tác
        // (chẳng hạn chuyển chủ/đổi chế độ xóa ở vòng đời) thì thử lại
        // lệch kết cục đã ghi, xung đột fail-closed.
        let f = fx();
        let mut aggregate = agg(&f);
        let operation_id = SpaceConfigOperationId::new();
        let proposed = cfg(
            perms(true, false),
            AccessMode::Free,
            None,
            false,
            true,
            UnknownDevicePolicy::Block,
        );
        let _ = applied_effects(
            change_with_id(&f, &mut aggregate, operation_id, proposed, at(20), true).unwrap(),
        );
        assert_eq!(state(&aggregate), (2, 2, proposed));
        let before_last = aggregate.last_operation();
        let mut snap = snapshot(&f, &aggregate, true);
        snap.policy_version = PolicyVersion::new(3);
        let ev = ConfigureAuthorizationEvidence::new(
            f.space,
            f.owner,
            f.device,
            Epoch::INITIAL,
            PolicyVersion::new(3),
            Some(f.member),
            Some(at(10)),
            operation_id,
            proposed,
            at(21),
            at(321),
        );
        let reauth = reauthentication(&f, operation_id, proposed, at(21));
        assert_eq!(
            aggregate.change_configuration(operation_id, &snap, ev, reauth, proposed, at(21)),
            Err(SpaceConfigError::OperationConflict)
        );
        assert_eq!(state(&aggregate), (2, 2, proposed));
        assert_eq!(aggregate.last_event_at(), at(20));
        assert_eq!(aggregate.last_operation(), before_last);
        // NoChange: kết cục ghi policy_version hiện tại lúc đó; tiến
        // thêm rồi thử lại cũng xung đột.
        let f = fx();
        let mut aggregate = agg(&f);
        let operation_id = SpaceConfigOperationId::new();
        assert_eq!(
            change_with_id(&f, &mut aggregate, operation_id, base(), at(20), false).unwrap(),
            SpaceConfigChangeOutcome::NoChange
        );
        let mut snap = snapshot(&f, &aggregate, false);
        snap.policy_version = PolicyVersion::new(2);
        let ev = ConfigureAuthorizationEvidence::new(
            f.space,
            f.owner,
            f.device,
            Epoch::INITIAL,
            PolicyVersion::new(2),
            None,
            None,
            operation_id,
            base(),
            at(21),
            at(321),
        );
        let reauth = reauthentication(&f, operation_id, base(), at(21));
        assert_eq!(
            aggregate.change_configuration(operation_id, &snap, ev, reauth, base(), at(21)),
            Err(SpaceConfigError::OperationConflict)
        );
        assert_eq!(state(&aggregate), (1, 2, base()));
        assert_eq!(aggregate.last_event_at(), at(20));
    }

    #[test]
    fn clock_rollback_rejected_for_new_and_retry_operations() {
        let f = fx();
        let mut aggregate = agg(&f);
        let operation_id = SpaceConfigOperationId::new();
        let proposed = cfg(
            perms(true, false),
            AccessMode::Free,
            None,
            false,
            true,
            UnknownDevicePolicy::Block,
        );
        let _ = applied_effects(
            change_with_id(&f, &mut aggregate, operation_id, proposed, at(20), false).unwrap(),
        );
        assert_eq!(
            change(&f, &mut aggregate, base(), at(19), false),
            Err(SpaceConfigError::ClockRollback)
        );
        assert_eq!(
            change_with_id(&f, &mut aggregate, operation_id, proposed, at(19), false),
            Err(SpaceConfigError::ClockRollback)
        );
        // Cùng mốc sự kiện cuối vẫn hợp lệ.
        assert_eq!(
            change_with_id(&f, &mut aggregate, operation_id, proposed, at(20), false).unwrap(),
            SpaceConfigChangeOutcome::AlreadyApplied
        );
    }

    fn record_of(
        aggregate: &SpaceConfiguration,
    ) -> (
        SpaceId,
        AccountId,
        SpaceConfig,
        u64,
        UnixSeconds,
        UnixSeconds,
        Option<SpaceConfigLastOperation>,
    ) {
        let record = aggregate.to_record();
        (
            record.space_id(),
            record.owner(),
            record.config(),
            record.generation(),
            record.created_at(),
            record.last_event_at(),
            record.last_operation(),
        )
    }

    fn binding(aggregate: &SpaceConfiguration) -> ExpectedSpaceConfigurationBinding {
        ExpectedSpaceConfigurationBinding {
            space_id: aggregate.space_id(),
            owner: aggregate.owner(),
            generation: aggregate.generation(),
        }
    }

    #[test]
    fn record_round_trip_and_rehydrate_then_change() {
        let f = fx();
        let mut aggregate = agg(&f);
        let proposed = cfg(
            perms(true, true),
            AccessMode::Free,
            None,
            true,
            true,
            UnknownDevicePolicy::Block,
        );
        let _ = applied_effects(change(&f, &mut aggregate, proposed, at(20), true).unwrap());
        let expected = binding(&aggregate);
        let mut restored =
            SpaceConfiguration::rehydrate(aggregate.to_record(), &expected, at(20)).unwrap();
        assert_eq!(state(&restored), state(&aggregate));
        assert_eq!(restored.last_operation(), aggregate.last_operation());
        // Thử lại thao tác cuối sau khi dựng lại vẫn nhận kết cục đã ghi.
        let last_id = aggregate.last_operation().unwrap().id;
        assert_eq!(
            change_with_id(&f, &mut restored, last_id, proposed, at(21), true).unwrap(),
            SpaceConfigChangeOutcome::AlreadyApplied
        );
        // Và đổi tiếp được.
        let _ = applied_effects(change(&f, &mut restored, base(), at(22), true).unwrap());
        assert_eq!(state(&restored), (3, 3, base()));
    }

    #[test]
    fn rehydrate_binding_mismatch_each_field() {
        let f = fx();
        let aggregate = agg(&f);
        let mut wrong = binding(&aggregate);
        wrong.space_id = SpaceId::new();
        assert_eq!(
            SpaceConfiguration::rehydrate(aggregate.to_record(), &wrong, at(0)).map(|_| ()),
            Err(SpaceConfigError::SnapshotMismatch)
        );
        let mut wrong = binding(&aggregate);
        wrong.owner = f.member;
        assert_eq!(
            SpaceConfiguration::rehydrate(aggregate.to_record(), &wrong, at(0)).map(|_| ()),
            Err(SpaceConfigError::SnapshotMismatch)
        );
        let mut wrong = binding(&aggregate);
        wrong.generation = 2;
        assert_eq!(
            SpaceConfiguration::rehydrate(aggregate.to_record(), &wrong, at(0)).map(|_| ()),
            Err(SpaceConfigError::SnapshotMismatch)
        );
    }

    #[test]
    fn rehydrate_corrupt_records_rejected() {
        let f = fx();
        let mut aggregate = agg(&f);
        let proposed = cfg(
            perms(true, false),
            AccessMode::Free,
            None,
            false,
            true,
            UnknownDevicePolicy::Block,
        );
        let _ = applied_effects(change(&f, &mut aggregate, proposed, at(20), false).unwrap());
        let (space, owner, config, generation, created, last_event, last) = record_of(&aggregate);
        let last = last.unwrap();

        type Parts = (
            SpaceConfig,
            u64,
            UnixSeconds,
            UnixSeconds,
            Option<SpaceConfigLastOperation>,
        );
        let valid: Parts = (config, generation, created, last_event, Some(last));
        let mut corrupt: Vec<Parts> = vec![
            // Cấu hình trong bản ghi không nhất quán.
            (
                SpaceConfig::from_storage(
                    perms(true, false),
                    AccessMode::TimeLimited,
                    None,
                    true,
                    true,
                    UnknownDevicePolicy::Block,
                ),
                generation,
                created,
                last_event,
                Some(last),
            ),
            // generation 0.
            (config, 0, created, last_event, Some(last)),
            // Mốc thời gian không đơn điệu.
            (config, generation, at(21), last_event, Some(last)),
            // Chưa thao tác mà mốc sự kiện đã tiến.
            (config, generation, created, last_event, None),
            (base(), 1, created, at(5), None),
            // Thao tác cuối không khả thi.
            (config, generation, created, last_event, {
                let mut l = last;
                l.proposed = base();
                Some(l)
            }),
            // resulting_policy_version 0 (cả Applied lẫn NoChange).
            (config, generation, created, last_event, {
                let mut l = last;
                l.resulting_policy_version = PolicyVersion::new(0);
                Some(l)
            }),
            (config, generation, created, last_event, {
                let mut l = last;
                l.outcome = RecordedOutcome::NoChange;
                l.resulting_policy_version = PolicyVersion::new(0);
                Some(l)
            }),
            (config, generation, created, last_event, {
                let mut l = last;
                l.recorded_at = at(19);
                Some(l)
            }),
            (config, 1, created, last_event, Some(last)),
            // Applied mà resulting_policy_version còn 1.
            (base(), 2, created, at(20), {
                Some(SpaceConfigLastOperation {
                    id: SpaceConfigOperationId::new(),
                    actor: owner,
                    device_id: f.device,
                    proposed: base(),
                    outcome: RecordedOutcome::Applied,
                    resulting_policy_version: PolicyVersion::new(1),
                    recorded_at: at(20),
                })
            }),
        ];
        // Bản ghi hợp lệ làm đối chứng.
        corrupt.push(valid);
        let total = corrupt.len();
        for (index, (config, generation, created, last_event, last)) in
            corrupt.into_iter().enumerate()
        {
            let record = SpaceConfigurationRecord::from_storage(
                space, owner, config, generation, created, last_event, last,
            );
            let expected = ExpectedSpaceConfigurationBinding {
                space_id: space,
                owner,
                generation,
            };
            let result = SpaceConfiguration::rehydrate(record, &expected, at(20));
            if index + 1 == total {
                assert!(result.is_ok(), "valid record must rehydrate");
            } else {
                assert_eq!(result.map(|_| ()), Err(SpaceConfigError::InvalidRecord));
            }
        }
        // resulting_policy_version không neo vào generation: vòng đời
        // có thể đã tăng policy_version nhiều lần ngoài cấu hình.
        let mut far = last;
        far.resulting_policy_version = PolicyVersion::new(99);
        let record = SpaceConfigurationRecord::from_storage(
            space,
            owner,
            config,
            generation,
            created,
            last_event,
            Some(far),
        );
        let expected = ExpectedSpaceConfigurationBinding {
            space_id: space,
            owner,
            generation,
        };
        assert!(SpaceConfiguration::rehydrate(record, &expected, at(20)).is_ok());
        // Mốc sự kiện cuối ở tương lai so với now.
        let record = aggregate.to_record();
        let expected = binding(&aggregate);
        assert_eq!(
            SpaceConfiguration::rehydrate(record, &expected, at(19)).map(|_| ()),
            Err(SpaceConfigError::InvalidRecord)
        );
    }

    #[test]
    fn rehydrate_after_transfer_owner_update_then_new_owner_changes() {
        let f = fx();
        let mut aggregate = agg(&f);
        let proposed = cfg(
            perms(true, false),
            AccessMode::Free,
            None,
            false,
            true,
            UnknownDevicePolicy::Block,
        );
        let _ = applied_effects(change(&f, &mut aggregate, proposed, at(20), true).unwrap());
        // Chuyển chủ: cập nhật chủ + tăng generation bản ghi cấu hình,
        // giữ nguyên còn lại; policy_version vòng đời tự tăng ngoài cấu
        // hình (2 -> 3) nên ảnh chụp/bằng chứng của chủ mới mang 3.
        let (space, _owner, config, generation, created, last_event, last) = record_of(&aggregate);
        let record = SpaceConfigurationRecord::from_storage(
            space,
            f.member,
            config,
            generation + 1,
            created,
            last_event,
            last,
        );
        let expected = ExpectedSpaceConfigurationBinding {
            space_id: space,
            owner: f.member,
            generation: generation + 1,
        };
        let mut restored = SpaceConfiguration::rehydrate(record, &expected, at(20)).unwrap();
        assert_eq!(restored.owner(), f.member);
        assert_eq!(restored.last_operation().unwrap().actor, f.owner);
        // Chủ mới đổi cấu hình được từ policy_version vòng đời hiện tại.
        let operation_id = SpaceConfigOperationId::new();
        let snap = SpaceConfigurationSnapshot {
            space_id: f.space,
            actor: f.member,
            device_id: f.other_device,
            account: AccountState::Active,
            membership: MembershipState::Active(Role::Owner),
            device: DeviceState::Active(DeviceContext::Primary),
            expected_owner: f.member,
            expected_member: None,
            member_joined_at: None,
            epoch: Epoch::from_raw(2).unwrap(),
            policy_version: PolicyVersion::new(3),
            restriction: AccountRestriction::None,
        };
        let ev = ConfigureAuthorizationEvidence::new(
            f.space,
            f.member,
            f.other_device,
            Epoch::from_raw(2).unwrap(),
            PolicyVersion::new(3),
            None,
            None,
            operation_id,
            base(),
            at(21),
            at(321),
        );
        let reauth = ConfigurationReauthenticationEvidence::new(
            f.space,
            f.member,
            f.other_device,
            operation_id,
            base(),
            at(21),
            at(321),
        );
        let effects = applied_effects(
            restored
                .change_configuration(operation_id, &snap, ev, reauth, base(), at(21))
                .unwrap(),
        );
        assert!(
            effects.contains(&SpaceConfigEffect::AdvanceSpacePolicyVersion {
                from: PolicyVersion::new(3),
                to: PolicyVersion::new(4),
            })
        );
        assert_eq!(
            restored.last_operation().unwrap().resulting_policy_version,
            PolicyVersion::new(4)
        );
    }

    #[test]
    fn policy_and_generation_overflow_rejected_without_wrap() {
        let f = fx();
        // policy_version vòng đời ở trần: đổi thật tràn checked khi
        // tính to = from + 1, trạng thái giữ nguyên; NoChange kết cục
        // bằng policy_version hiện tại nên không tràn.
        let last = SpaceConfigLastOperation {
            id: SpaceConfigOperationId::new(),
            actor: f.owner,
            device_id: f.device,
            proposed: base(),
            outcome: RecordedOutcome::Applied,
            resulting_policy_version: PolicyVersion::new(u64::MAX),
            recorded_at: at(20),
        };
        let record = SpaceConfigurationRecord::from_storage(
            f.space,
            f.owner,
            base(),
            2,
            T0,
            at(20),
            Some(last),
        );
        let expected = ExpectedSpaceConfigurationBinding {
            space_id: f.space,
            owner: f.owner,
            generation: 2,
        };
        let mut aggregate = SpaceConfiguration::rehydrate(record, &expected, at(20)).unwrap();
        let proposed = cfg(
            perms(true, false),
            AccessMode::Free,
            None,
            false,
            true,
            UnknownDevicePolicy::Block,
        );
        assert_eq!(
            change(&f, &mut aggregate, proposed, at(21), false),
            Err(SpaceConfigError::Overflow)
        );
        assert_eq!(state(&aggregate), (u64::MAX, 2, base()));
        assert_eq!(aggregate.last_event_at(), at(20));
        assert_eq!(aggregate.last_operation(), Some(last));
        assert_eq!(
            change(&f, &mut aggregate, base(), at(21), false).unwrap(),
            SpaceConfigChangeOutcome::NoChange
        );
        assert_eq!(state(&aggregate), (u64::MAX, 3, base()));
        // generation ở trần: cả đổi thật lẫn NoChange đều tràn vì mọi
        // ghi đều tăng generation.
        let last = SpaceConfigLastOperation {
            id: SpaceConfigOperationId::new(),
            actor: f.owner,
            device_id: f.device,
            proposed: base(),
            outcome: RecordedOutcome::Applied,
            resulting_policy_version: PolicyVersion::new(2),
            recorded_at: at(20),
        };
        let record = SpaceConfigurationRecord::from_storage(
            f.space,
            f.owner,
            base(),
            u64::MAX,
            T0,
            at(20),
            Some(last),
        );
        let expected = ExpectedSpaceConfigurationBinding {
            space_id: f.space,
            owner: f.owner,
            generation: u64::MAX,
        };
        let mut aggregate = SpaceConfiguration::rehydrate(record, &expected, at(20)).unwrap();
        assert_eq!(
            change(&f, &mut aggregate, proposed, at(21), false),
            Err(SpaceConfigError::Overflow)
        );
        assert_eq!(
            change(&f, &mut aggregate, base(), at(21), false),
            Err(SpaceConfigError::Overflow)
        );
        assert_eq!(state(&aggregate), (2, u64::MAX, base()));
        assert_eq!(aggregate.last_event_at(), at(20));
        assert_eq!(aggregate.last_operation(), Some(last));
    }

    fn timed(duration_secs: i64, start: ExpiryStart, behavior: ExpiryBehavior) -> SpaceConfig {
        cfg(
            perms(true, false),
            AccessMode::TimeLimited,
            Some(expiry(duration_secs, start, behavior)),
            true,
            true,
            UnknownDevicePolicy::Block,
        )
    }

    #[test]
    fn expiry_deadline_from_creation_join_and_none() {
        let from_creation = timed(3600, ExpiryStart::FromCreation, ExpiryBehavior::CeaseAccess);
        assert_eq!(from_creation.expiry_deadline(T0, None), Ok(Some(at(3600))));
        assert_eq!(
            from_creation.expiry_deadline(T0, Some(at(10))),
            Ok(Some(at(3600)))
        );
        let from_join = timed(3600, ExpiryStart::FromJoin, ExpiryBehavior::DeleteSpace);
        assert_eq!(from_join.expiry_deadline(T0, None), Ok(None));
        assert_eq!(
            from_join.expiry_deadline(T0, Some(at(10))),
            Ok(Some(at(3610)))
        );
        assert_eq!(base().expiry_deadline(T0, Some(at(10))), Ok(None));
        // Tham gia trước lúc tạo space: dữ liệu hỏng, fail-closed.
        assert_eq!(
            from_join.expiry_deadline(T0, Some(at(-1))),
            Err(SpaceConfigError::SnapshotMismatch)
        );
        assert_eq!(
            base().expiry_deadline(T0, Some(at(-1))),
            Err(SpaceConfigError::SnapshotMismatch)
        );
        // Cộng duration tràn.
        let huge = timed(
            i64::MAX,
            ExpiryStart::FromCreation,
            ExpiryBehavior::CeaseAccess,
        );
        assert_eq!(
            huge.expiry_deadline(T0, None),
            Err(SpaceConfigError::Overflow)
        );
        // Aggregate dùng mốc tạo của chính nó.
        let f = fx();
        let aggregate = agg_with(&f, from_join);
        assert_eq!(aggregate.expiry_deadline(None), Ok(None));
        assert_eq!(aggregate.expiry_deadline(Some(at(10))), Ok(Some(at(3610))));
    }

    #[test]
    fn invite_deadline_mode_mapping() {
        assert_eq!(
            base().invite_deadline_mode(T0),
            Ok(InviteDeadlineMode::FromJoin)
        );
        assert_eq!(
            timed(3600, ExpiryStart::FromJoin, ExpiryBehavior::CeaseAccess)
                .invite_deadline_mode(T0),
            Ok(InviteDeadlineMode::FromJoin)
        );
        assert_eq!(
            timed(3600, ExpiryStart::FromCreation, ExpiryBehavior::CeaseAccess)
                .invite_deadline_mode(T0),
            Ok(InviteDeadlineMode::FromCreation {
                space_deadline: at(3600)
            })
        );
        assert_eq!(
            timed(
                i64::MAX,
                ExpiryStart::FromCreation,
                ExpiryBehavior::CeaseAccess
            )
            .invite_deadline_mode(T0),
            Err(SpaceConfigError::Overflow)
        );
        let f = fx();
        let aggregate = agg_with(
            &f,
            timed(3600, ExpiryStart::FromCreation, ExpiryBehavior::CeaseAccess),
        );
        assert_eq!(
            aggregate.invite_deadline_mode(),
            Ok(InviteDeadlineMode::FromCreation {
                space_deadline: at(3600)
            })
        );
    }

    #[test]
    fn expiry_duration_and_behavior_change_before_deadline_recomputes_from_origin() {
        let f = fx();
        let mut aggregate = agg_with(
            &f,
            timed(3600, ExpiryStart::FromJoin, ExpiryBehavior::CeaseAccess),
        );
        // Kéo dài + đổi hành vi trước hạn: deadline tính lại từ mốc tham gia.
        let proposed = timed(7200, ExpiryStart::FromJoin, ExpiryBehavior::DeleteSpace);
        let effects = applied_effects(change(&f, &mut aggregate, proposed, at(100), true).unwrap());
        assert_eq!(audit_changed_fields(&effects), ChangedFields::EXPIRY);
        assert_eq!(aggregate.expiry_deadline(Some(at(10))), Ok(Some(at(7210))));
        // Rút ngắn nhưng deadline vẫn ở tương lai: được phép.
        let proposed = timed(3600, ExpiryStart::FromJoin, ExpiryBehavior::DeleteSpace);
        let _ = applied_effects(change(&f, &mut aggregate, proposed, at(200), true).unwrap());
        assert_eq!(aggregate.expiry_deadline(Some(at(10))), Ok(Some(at(3610))));
        // Bỏ thời hạn trước hạn (kèm đổi chế độ truy cập cho nhất quán).
        let _ = applied_effects(change(&f, &mut aggregate, base(), at(300), true).unwrap());
        assert_eq!(aggregate.expiry_deadline(Some(at(10))), Ok(None));
    }

    #[test]
    fn proposed_expiry_already_elapsed_rejected() {
        // Rút ngắn tới deadline đã qua.
        let f = fx();
        let mut aggregate = agg_with(
            &f,
            timed(3600, ExpiryStart::FromCreation, ExpiryBehavior::DeleteSpace),
        );
        let before = state(&aggregate);
        assert_eq!(
            change(
                &f,
                &mut aggregate,
                timed(100, ExpiryStart::FromCreation, ExpiryBehavior::DeleteSpace),
                at(200),
                false,
            ),
            Err(SpaceConfigError::ProposedExpiryAlreadyElapsed)
        );
        assert_eq!(state(&aggregate), before);
        // Thêm thời hạn đếm từ lúc tạo mà deadline đã qua.
        let f = fx();
        let mut aggregate = agg(&f);
        assert_eq!(
            change(
                &f,
                &mut aggregate,
                timed(100, ExpiryStart::FromCreation, ExpiryBehavior::CeaseAccess),
                at(200),
                false,
            ),
            Err(SpaceConfigError::ProposedExpiryAlreadyElapsed)
        );
        // Thêm thời hạn đếm từ tham gia, thành viên đã tham gia lâu:
        // deadline tính từ mốc tham gia đã qua.
        assert_eq!(
            change(
                &f,
                &mut aggregate,
                timed(5, ExpiryStart::FromJoin, ExpiryBehavior::CeaseAccess),
                at(200),
                true,
            ),
            Err(SpaceConfigError::ProposedExpiryAlreadyElapsed)
        );
        // Deadline đề xuất đúng bằng now cũng đã tới hạn.
        let f = fx();
        let mut aggregate = agg(&f);
        assert_eq!(
            change(
                &f,
                &mut aggregate,
                timed(100, ExpiryStart::FromCreation, ExpiryBehavior::CeaseAccess),
                at(100),
                false,
            ),
            Err(SpaceConfigError::ProposedExpiryAlreadyElapsed)
        );
        assert_eq!(state(&aggregate), (1, 1, base()));
        assert_eq!(aggregate.last_event_at(), T0);
        assert_eq!(aggregate.last_operation(), None);
        // Cùng đề xuất khi chưa có thành viên: chưa có deadline, hợp lệ.
        let _ = applied_effects(
            change(
                &f,
                &mut aggregate,
                timed(5, ExpiryStart::FromJoin, ExpiryBehavior::CeaseAccess),
                at(200),
                false,
            )
            .unwrap(),
        );
    }

    #[test]
    fn expiry_change_after_deadline_rejected_and_time_limited_unchanged_expiry_too() {
        let f = fx();
        let current = timed(100, ExpiryStart::FromCreation, ExpiryBehavior::CeaseAccess);
        let mut aggregate = agg_with(&f, current);
        // Tại đúng deadline: sửa thời hạn mọi kiểu đều bị từ chối.
        // Đề xuất TimeLimited mà deadline tính được <= now bị chặn ở
        // cổng deadline đề xuất trước; còn lại là sửa hạn sau khi tới hạn.
        for (proposed, expected) in [
            (
                timed(3600, ExpiryStart::FromCreation, ExpiryBehavior::CeaseAccess),
                SpaceConfigError::ExtensionAfterExpiry,
            ),
            (
                timed(50, ExpiryStart::FromCreation, ExpiryBehavior::CeaseAccess),
                SpaceConfigError::ProposedExpiryAlreadyElapsed,
            ),
            (
                timed(100, ExpiryStart::FromCreation, ExpiryBehavior::DeleteSpace),
                SpaceConfigError::ProposedExpiryAlreadyElapsed,
            ),
            (
                timed(3600, ExpiryStart::FromJoin, ExpiryBehavior::CeaseAccess),
                SpaceConfigError::ExtensionAfterExpiry,
            ),
            (base(), SpaceConfigError::ExtensionAfterExpiry),
        ] {
            assert_eq!(
                change(&f, &mut aggregate, proposed, at(100), false),
                Err(expected)
            );
        }
        assert_eq!(state(&aggregate), (1, 1, current));
        assert_eq!(aggregate.last_event_at(), T0);
        assert_eq!(aggregate.last_operation(), None);
        // (B4a) Giữ nguyên thời hạn, đổi trường khác, deadline đúng
        // bằng now: TimeLimited đã tới hạn vẫn bị từ chối.
        let watermark_off = cfg(
            perms(true, false),
            AccessMode::TimeLimited,
            Some(expiry(
                100,
                ExpiryStart::FromCreation,
                ExpiryBehavior::CeaseAccess,
            )),
            false,
            true,
            UnknownDevicePolicy::Block,
        );
        assert_eq!(
            change(&f, &mut aggregate, watermark_off, at(100), false),
            Err(SpaceConfigError::ProposedExpiryAlreadyElapsed)
        );
        // Đề xuất bằng cấu hình hiện tại (NoChange) sau hạn cũng vậy.
        assert_eq!(
            change(&f, &mut aggregate, current, at(101), false),
            Err(SpaceConfigError::ProposedExpiryAlreadyElapsed)
        );
        assert_eq!(state(&aggregate), (1, 1, current));
        assert_eq!(aggregate.last_event_at(), T0);
        assert_eq!(aggregate.last_operation(), None);
        // Chế độ không phải TimeLimited giữ nguyên thời hạn đã tới hạn,
        // đổi trường khác: vẫn xét bình thường.
        let f = fx();
        let free_with_expiry = cfg(
            perms(true, false),
            AccessMode::Free,
            Some(expiry(
                100,
                ExpiryStart::FromCreation,
                ExpiryBehavior::CeaseAccess,
            )),
            true,
            true,
            UnknownDevicePolicy::Block,
        );
        let mut aggregate = agg_with(&f, free_with_expiry);
        let watermark_off = cfg(
            perms(true, false),
            AccessMode::Free,
            Some(expiry(
                100,
                ExpiryStart::FromCreation,
                ExpiryBehavior::CeaseAccess,
            )),
            false,
            true,
            UnknownDevicePolicy::Block,
        );
        let _ = applied_effects(change(&f, &mut aggregate, watermark_off, at(100), false).unwrap());
        assert_eq!(
            change(&f, &mut aggregate, watermark_off, at(101), false).unwrap(),
            SpaceConfigChangeOutcome::NoChange
        );
    }

    #[test]
    fn expiry_start_change_after_join_rejected_before_join_allowed() {
        let f = fx();
        let mut aggregate = agg_with(
            &f,
            timed(3600, ExpiryStart::FromJoin, ExpiryBehavior::CeaseAccess),
        );
        assert_eq!(
            change(
                &f,
                &mut aggregate,
                timed(3600, ExpiryStart::FromCreation, ExpiryBehavior::CeaseAccess),
                at(100),
                true,
            ),
            Err(SpaceConfigError::ExpiryStartChangeAfterJoin)
        );
        // Chưa có thành viên: đổi mốc đếm được phép.
        let _ = applied_effects(
            change(
                &f,
                &mut aggregate,
                timed(3600, ExpiryStart::FromCreation, ExpiryBehavior::CeaseAccess),
                at(100),
                false,
            )
            .unwrap(),
        );
        assert_eq!(aggregate.expiry_deadline(None), Ok(Some(at(3600))));
        // Thêm thời hạn mới sau khi đã tham gia (chưa từng có hạn):
        // chỉ FromJoin được phép, FromCreation bị chặn fail-closed.
        let f = fx();
        let mut aggregate = agg(&f);
        assert_eq!(
            change(
                &f,
                &mut aggregate,
                timed(3600, ExpiryStart::FromCreation, ExpiryBehavior::CeaseAccess),
                at(100),
                true,
            ),
            Err(SpaceConfigError::ExpiryStartChangeAfterJoin)
        );
        assert_eq!(state(&aggregate), (1, 1, base()));
        assert_eq!(aggregate.last_event_at(), T0);
        assert_eq!(aggregate.last_operation(), None);
        let _ = applied_effects(
            change(
                &f,
                &mut aggregate,
                timed(3600, ExpiryStart::FromJoin, ExpiryBehavior::CeaseAccess),
                at(100),
                true,
            )
            .unwrap(),
        );
        // (B4b) Đường hai bước: bỏ hạn rồi thêm lại FromCreation sau
        // khi đã tham gia vẫn bị chặn; thêm lại FromJoin thì được.
        let f = fx();
        let mut aggregate = agg_with(
            &f,
            timed(3600, ExpiryStart::FromJoin, ExpiryBehavior::CeaseAccess),
        );
        let _ = applied_effects(change(&f, &mut aggregate, base(), at(100), true).unwrap());
        let before = state(&aggregate);
        let before_last = aggregate.last_operation();
        assert_eq!(
            change(
                &f,
                &mut aggregate,
                timed(3600, ExpiryStart::FromCreation, ExpiryBehavior::CeaseAccess),
                at(110),
                true,
            ),
            Err(SpaceConfigError::ExpiryStartChangeAfterJoin)
        );
        assert_eq!(state(&aggregate), before);
        assert_eq!(aggregate.last_event_at(), at(100));
        assert_eq!(aggregate.last_operation(), before_last);
        let _ = applied_effects(
            change(
                &f,
                &mut aggregate,
                timed(3600, ExpiryStart::FromJoin, ExpiryBehavior::CeaseAccess),
                at(110),
                true,
            )
            .unwrap(),
        );
        // Giữ nguyên mốc FromCreation đã đặt từ trước khi tham gia, đổi
        // duration sau khi tham gia vẫn được phép.
        let f = fx();
        let mut aggregate = agg_with(
            &f,
            timed(3600, ExpiryStart::FromCreation, ExpiryBehavior::CeaseAccess),
        );
        let _ = applied_effects(
            change(
                &f,
                &mut aggregate,
                timed(7200, ExpiryStart::FromCreation, ExpiryBehavior::CeaseAccess),
                at(100),
                true,
            )
            .unwrap(),
        );
    }

    #[test]
    fn overflowing_from_creation_expiry_rejected_at_create_and_rehydrate() {
        let f = fx();
        let huge = timed(
            i64::MAX,
            ExpiryStart::FromCreation,
            ExpiryBehavior::CeaseAccess,
        );
        assert_eq!(
            SpaceConfiguration::create(f.space, f.owner, huge, T0).map(|_| ()),
            Err(SpaceConfigError::Overflow)
        );
        let record =
            SpaceConfigurationRecord::from_storage(f.space, f.owner, huge, 1, T0, T0, None);
        let expected = ExpectedSpaceConfigurationBinding {
            space_id: f.space,
            owner: f.owner,
            generation: 1,
        };
        assert_eq!(
            SpaceConfiguration::rehydrate(record, &expected, T0).map(|_| ()),
            Err(SpaceConfigError::InvalidRecord)
        );
        // Thời hạn đếm từ tham gia cực lớn chưa có deadline lúc tạo;
        // khi thành viên đã tham gia, đổi sang thời hạn tính được vẫn
        // được phép (deadline hiện tại tràn không chặn đường sửa).
        let mut aggregate = agg_with(
            &f,
            timed(i64::MAX, ExpiryStart::FromJoin, ExpiryBehavior::CeaseAccess),
        );
        let _ = applied_effects(
            change(
                &f,
                &mut aggregate,
                timed(3600, ExpiryStart::FromJoin, ExpiryBehavior::CeaseAccess),
                at(100),
                true,
            )
            .unwrap(),
        );
        assert_eq!(aggregate.expiry_deadline(Some(at(10))), Ok(Some(at(3610))));
    }

    #[test]
    fn changed_fields_bits_reject_unknown_bits() {
        assert_eq!(ChangedFields::EMPTY.bits(), 0);
        assert!(ChangedFields::EMPTY.is_empty());
        assert_eq!(ChangedFields::from_bits(0), Some(ChangedFields::EMPTY));
        assert_eq!(ChangedFields::from_bits(1 << 6), None);
        assert_eq!(ChangedFields::from_bits(1 << 7), None);
        assert_eq!(ChangedFields::from_bits(u16::MAX), None);
        let all = ChangedFields::from_bits(
            ChangedFields::MEMBER_PERMISSIONS.bits()
                | ChangedFields::ACCESS_MODE.bits()
                | ChangedFields::EXPIRY.bits()
                | ChangedFields::WATERMARK.bits()
                | ChangedFields::CACHE_ENABLED.bits()
                | ChangedFields::UNKNOWN_DEVICE_POLICY.bits(),
        )
        .unwrap();
        assert!(all.contains(ChangedFields::EXPIRY));
        assert!(!ChangedFields::EXPIRY.contains(ChangedFields::WATERMARK));
    }

    #[test]
    fn debug_redacted_and_public_code_unique() {
        let f = fx();
        let aggregate = agg(&f);
        let debug = format!("{aggregate:?}");
        assert!(debug.contains("SpaceConfiguration"), "{debug}");
        assert!(debug.contains("generation: 1"), "{debug}");
        assert!(!debug.contains(&f.owner.to_string()), "{debug}");
        assert!(!debug.contains(&f.space.to_string()), "{debug}");

        let snap = snapshot(&f, &aggregate, true);
        assert_eq!(format!("{snap:?}"), "SpaceConfigurationSnapshot(..)");
        let operation_id = SpaceConfigOperationId::new();
        let ev = evidence(&f, &aggregate, operation_id, base(), true, at(20));
        assert_eq!(format!("{ev:?}"), "ConfigureAuthorizationEvidence(..)");
        let reauth = reauthentication(&f, operation_id, base(), at(20));
        assert_eq!(
            format!("{reauth:?}"),
            "ConfigurationReauthenticationEvidence(..)"
        );
        assert_eq!(
            format!("{:?}", aggregate.to_record()),
            "SpaceConfigurationRecord(..)"
        );
        assert_eq!(
            format!("{:?}", binding(&aggregate)),
            "ExpectedSpaceConfigurationBinding(..)"
        );

        let errors = [
            SpaceConfigError::InvalidConfiguration,
            SpaceConfigError::SnapshotMismatch,
            SpaceConfigError::AccountNotActive,
            SpaceConfigError::AccountStateUnknown,
            SpaceConfigError::MembershipMismatch,
            SpaceConfigError::MembershipUnknown,
            SpaceConfigError::DeviceUnavailable,
            SpaceConfigError::DeviceUnknown,
            SpaceConfigError::NotAuthorized,
            SpaceConfigError::EvidenceMismatch,
            SpaceConfigError::EvidenceExpired,
            SpaceConfigError::ClockRollback,
            SpaceConfigError::OperationConflict,
            SpaceConfigError::Overflow,
            SpaceConfigError::InvalidRecord,
            SpaceConfigError::ExtensionAfterExpiry,
            SpaceConfigError::ExpiryStartChangeAfterJoin,
            SpaceConfigError::ProposedExpiryAlreadyElapsed,
        ];
        for error in errors {
            assert_eq!(error.public_code(), "space.configuration_not_available");
            assert_eq!(error.to_string(), "space configuration not available");
            assert_eq!(format!("{error:?}"), "SpaceConfigError(..)");
        }
    }

    /// PoC (security hunt FR-04): ảnh chụp/bằng chứng nhất quán với nhau
    /// nhưng `policy_version` đã rollback xuống dưới kết cục thao tác
    /// cuối (đọc stale replica/tách nguồn) không được áp dụng thao tác
    /// mới: đổi thật sẽ phát `AdvanceSpacePolicyVersion` từ pv cũ
    /// (hàng rào lease dùng lại pv đã qua), `NoChange` sẽ ghi đè thao
    /// tác cuối bằng kết cục pv cũ. `policy_version` đơn điệu nên
    /// snapshot pv thấp hơn kết cục đã ghi không bao giờ hợp lệ; pv
    /// tiến thêm ngoài cấu hình (vòng đời) vẫn hợp lệ.
    #[test]
    fn poc_policy_version_rollback_below_last_resulting_rejected_for_new_operation() {
        let f = fx();
        let mut aggregate = agg(&f);
        let proposed = cfg(
            perms(true, false),
            AccessMode::Free,
            None,
            false,
            true,
            UnknownDevicePolicy::Block,
        );
        let _ = applied_effects(change(&f, &mut aggregate, proposed, at(20), true).unwrap());
        assert_eq!(state(&aggregate), (2, 2, proposed));
        let before_last = aggregate.last_operation();

        // Thao tác mới đổi thật với snapshot + bằng chứng cùng pv=1
        // (rollback dưới kết cục 2): phải từ chối, trạng thái nguyên.
        let operation_id = SpaceConfigOperationId::new();
        let mut snap = snapshot(&f, &aggregate, true);
        snap.policy_version = PolicyVersion::new(1);
        let ev = ConfigureAuthorizationEvidence::new(
            f.space,
            f.owner,
            f.device,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            Some(f.member),
            Some(at(10)),
            operation_id,
            base(),
            at(21),
            at(321),
        );
        let reauth = reauthentication(&f, operation_id, base(), at(21));
        assert_eq!(
            aggregate.change_configuration(operation_id, &snap, ev, reauth, base(), at(21)),
            Err(SpaceConfigError::SnapshotMismatch)
        );
        assert_eq!(state(&aggregate), (2, 2, proposed));
        assert_eq!(aggregate.last_event_at(), at(20));
        assert_eq!(aggregate.last_operation(), before_last);

        // NoChange với pv rollback cũng không được ghi đè thao tác cuối.
        let operation_id = SpaceConfigOperationId::new();
        let mut snap = snapshot(&f, &aggregate, true);
        snap.policy_version = PolicyVersion::new(1);
        let ev = ConfigureAuthorizationEvidence::new(
            f.space,
            f.owner,
            f.device,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            Some(f.member),
            Some(at(10)),
            operation_id,
            proposed,
            at(21),
            at(321),
        );
        let reauth = reauthentication(&f, operation_id, proposed, at(21));
        assert_eq!(
            aggregate.change_configuration(operation_id, &snap, ev, reauth, proposed, at(21)),
            Err(SpaceConfigError::SnapshotMismatch)
        );
        assert_eq!(state(&aggregate), (2, 2, proposed));
        assert_eq!(aggregate.last_event_at(), at(20));
        assert_eq!(aggregate.last_operation(), before_last);

        // Pv tiến thêm ngoài cấu hình vẫn hợp lệ: NoChange ở pv=5 ghi
        // kết cục 5, sau đó pv=2 (dưới kết cục NoChange) bị chặn.
        let operation_id = SpaceConfigOperationId::new();
        let mut snap = snapshot(&f, &aggregate, true);
        snap.policy_version = PolicyVersion::new(5);
        let ev = ConfigureAuthorizationEvidence::new(
            f.space,
            f.owner,
            f.device,
            Epoch::INITIAL,
            PolicyVersion::new(5),
            Some(f.member),
            Some(at(10)),
            operation_id,
            proposed,
            at(22),
            at(322),
        );
        let reauth = reauthentication(&f, operation_id, proposed, at(22));
        assert_eq!(
            aggregate
                .change_configuration(operation_id, &snap, ev, reauth, proposed, at(22))
                .unwrap(),
            SpaceConfigChangeOutcome::NoChange
        );
        assert_eq!(
            aggregate.last_operation().unwrap().resulting_policy_version,
            PolicyVersion::new(5)
        );
        let operation_id = SpaceConfigOperationId::new();
        let mut snap = snapshot(&f, &aggregate, true);
        snap.policy_version = PolicyVersion::new(2);
        let ev = ConfigureAuthorizationEvidence::new(
            f.space,
            f.owner,
            f.device,
            Epoch::INITIAL,
            PolicyVersion::new(2),
            Some(f.member),
            Some(at(10)),
            operation_id,
            base(),
            at(23),
            at(323),
        );
        let reauth = reauthentication(&f, operation_id, base(), at(23));
        assert_eq!(
            aggregate.change_configuration(operation_id, &snap, ev, reauth, base(), at(23)),
            Err(SpaceConfigError::SnapshotMismatch)
        );
        assert_eq!(aggregate.config(), proposed);
        assert_eq!(aggregate.last_event_at(), at(22));
    }

    /// Khóa ca tấn công vòng qua hạn bằng đổi chế độ: `TimeLimited` đã
    /// tới hạn đổi sang `Free` giữ nguyên thời hạn không hồi sinh được
    /// space — deadline không đổi và vẫn ở quá khứ, sửa/kéo dài/bỏ hạn
    /// sau đó vẫn bị chặn, chế độ deadline lời mời vẫn neo deadline đã
    /// qua. (Lease/vòng đời chặn theo deadline đó ở tầng của chúng.)
    #[test]
    fn poc_time_limited_to_free_after_deadline_does_not_revive_expiry() {
        let f = fx();
        let current = timed(100, ExpiryStart::FromCreation, ExpiryBehavior::CeaseAccess);
        let mut aggregate = agg_with(&f, current);
        let free_same_expiry = cfg(
            perms(true, false),
            AccessMode::Free,
            Some(expiry(
                100,
                ExpiryStart::FromCreation,
                ExpiryBehavior::CeaseAccess,
            )),
            true,
            false,
            UnknownDevicePolicy::Block,
        );
        // Đổi chế độ + tắt cache sau hạn: deadline giữ nguyên quá khứ.
        let effects =
            applied_effects(change(&f, &mut aggregate, free_same_expiry, at(100), true).unwrap());
        assert!(effects.contains(&SpaceConfigEffect::ClearMemberCacheOnNextConnect));
        assert_eq!(
            aggregate.expiry_deadline(Some(at(10))),
            Ok(Some(at(100))),
            "deadline must not move"
        );
        assert_eq!(
            aggregate.invite_deadline_mode(),
            Ok(InviteDeadlineMode::FromCreation {
                space_deadline: at(100)
            })
        );
        // Mọi đường sửa hạn sau đó vẫn đóng: kéo dài, bỏ hạn, đổi mốc.
        for proposed in [
            timed(3600, ExpiryStart::FromCreation, ExpiryBehavior::CeaseAccess),
            base(),
            cfg(
                perms(true, false),
                AccessMode::Free,
                Some(expiry(
                    3600,
                    ExpiryStart::FromJoin,
                    ExpiryBehavior::CeaseAccess,
                )),
                true,
                false,
                UnknownDevicePolicy::Block,
            ),
        ] {
            assert_eq!(
                change(&f, &mut aggregate, proposed, at(101), true),
                Err(SpaceConfigError::ExtensionAfterExpiry)
            );
        }
        assert_eq!(aggregate.config(), free_same_expiry);
    }

    /// PoC (security hunt FR-04): `member_joined_at` quyết định
    /// deadline `FromJoin` nhưng chỉ nằm ở ảnh chụp; bằng chứng ủy
    /// quyền gắn thành viên kỳ vọng mà không gắn mốc tham gia, nên ảnh
    /// chụp dịch mốc tham gia muộn hơn (nguồn tách/stale) kéo dài
    /// deadline và qua cổng sửa hạn sau khi đã tới hạn. Bằng chứng
    /// phải gắn mốc tham gia để hai nguồn đối chiếu chéo như
    /// epoch/thành viên/`policy_version`.
    #[test]
    fn poc_shifted_member_joined_at_must_not_extend_from_join_deadline() {
        let f = fx();
        // Tham gia thật at(10), hạn 100s FromJoin: deadline at(110).
        let mut aggregate = agg_with(
            &f,
            timed(100, ExpiryStart::FromJoin, ExpiryBehavior::CeaseAccess),
        );
        let proposed = timed(3600, ExpiryStart::FromJoin, ExpiryBehavior::CeaseAccess);
        let operation_id = SpaceConfigOperationId::new();
        // Ảnh chụp dịch mốc tham gia tới at(150): deadline hiện tại
        // tính thành at(250) nên cổng hết hạn bị qua mặt nếu domain
        // không đối chiếu mốc này với bằng chứng (mốc thật at(10)).
        let mut snap = snapshot(&f, &aggregate, true);
        snap.member_joined_at = Some(at(150));
        let ev = evidence(&f, &aggregate, operation_id, proposed, true, at(200));
        let reauth = reauthentication(&f, operation_id, proposed, at(200));
        assert_eq!(
            aggregate.change_configuration(operation_id, &snap, ev, reauth, proposed, at(200)),
            Err(SpaceConfigError::EvidenceMismatch)
        );
        assert_eq!(
            aggregate.config(),
            timed(100, ExpiryStart::FromJoin, ExpiryBehavior::CeaseAccess)
        );
        assert_eq!(aggregate.last_operation(), None);
    }

    /// PoC (security hunt FR-04): bằng chứng quan sát trước thao tác
    /// cuối đã ghi là bằng chứng của trạng thái cũ; dùng nó cho thao
    /// tác mới sau một thao tác trung gian là phát lại ủy quyền/xác
    /// thực lại cũ qua thay đổi trạng thái (cửa sổ dài không cứu).
    /// Bằng chứng mint trong cùng giao dịch với lần đổi nên
    /// `observed_at` không bao giờ trước mốc sự kiện cuối hợp lệ.
    #[test]
    fn poc_evidence_observed_before_last_event_rejected() {
        // Cả hai bằng chứng đều cũ.
        let f = fx();
        let mut aggregate = agg(&f);
        let proposed = cfg(
            perms(true, false),
            AccessMode::Free,
            None,
            false,
            true,
            UnknownDevicePolicy::Block,
        );
        let _ = applied_effects(change(&f, &mut aggregate, proposed, at(20), true).unwrap());
        let operation_id = SpaceConfigOperationId::new();
        let snap = snapshot(&f, &aggregate, true);
        let ev = ConfigureAuthorizationEvidence::new(
            f.space,
            f.owner,
            f.device,
            Epoch::INITIAL,
            PolicyVersion::new(2),
            Some(f.member),
            Some(at(10)),
            operation_id,
            base(),
            at(10),
            at(310),
        );
        let reauth = ConfigurationReauthenticationEvidence::new(
            f.space,
            f.owner,
            f.device,
            operation_id,
            base(),
            at(10),
            at(310),
        );
        assert_eq!(
            aggregate.change_configuration(operation_id, &snap, ev, reauth, base(), at(30)),
            Err(SpaceConfigError::EvidenceExpired)
        );
        assert_eq!(state(&aggregate), (2, 2, proposed));
        assert_eq!(aggregate.last_event_at(), at(20));

        // Chỉ bằng chứng xác thực lại cũ, ủy quyền tươi: vẫn từ chối.
        let operation_id = SpaceConfigOperationId::new();
        let snap = snapshot(&f, &aggregate, true);
        let ev = evidence(&f, &aggregate, operation_id, base(), true, at(30));
        let reauth = ConfigurationReauthenticationEvidence::new(
            f.space,
            f.owner,
            f.device,
            operation_id,
            base(),
            at(10),
            at(310),
        );
        assert_eq!(
            aggregate.change_configuration(operation_id, &snap, ev, reauth, base(), at(30)),
            Err(SpaceConfigError::EvidenceExpired)
        );
        assert_eq!(state(&aggregate), (2, 2, proposed));
        assert_eq!(aggregate.last_event_at(), at(20));
    }

    /// QA: doc module đóng fail-closed "đổi mốc đếm thời hạn sau khi
    /// thành viên đã tham gia bị từ chối" — cả hai chiều. Chiều
    /// `FromJoin -> FromCreation` đã khóa ở test trên; chiều ngược
    /// `FromCreation -> FromJoin` (chỉ đổi mốc, duration/hành vi giữ
    /// nguyên, cả hai deadline đều ở tương lai) cũng phải bị từ chối
    /// khi đã có thành viên, ở cả `TimeLimited` lẫn `Free` có hạn.
    #[test]
    fn qa_expiry_start_change_after_join_rejected_both_directions() {
        for mode in [AccessMode::TimeLimited, AccessMode::Free] {
            let f = fx();
            let current = cfg(
                perms(true, false),
                mode,
                Some(expiry(
                    3600,
                    ExpiryStart::FromCreation,
                    ExpiryBehavior::CeaseAccess,
                )),
                true,
                true,
                UnknownDevicePolicy::Block,
            );
            let proposed = cfg(
                perms(true, false),
                mode,
                Some(expiry(
                    3600,
                    ExpiryStart::FromJoin,
                    ExpiryBehavior::CeaseAccess,
                )),
                true,
                true,
                UnknownDevicePolicy::Block,
            );
            let mut aggregate = agg_with(&f, current);
            assert_eq!(
                change(&f, &mut aggregate, proposed, at(100), true),
                Err(SpaceConfigError::ExpiryStartChangeAfterJoin),
                "{mode:?}"
            );
            assert_eq!(state(&aggregate), (1, 1, current));
            assert_eq!(aggregate.last_event_at(), T0);
            assert_eq!(aggregate.last_operation(), None);
            // Chưa có thành viên: đổi mốc chiều này vẫn được phép.
            let f = fx();
            let mut aggregate = agg_with(&f, current);
            let _ = applied_effects(change(&f, &mut aggregate, proposed, at(100), false).unwrap());
            assert_eq!(aggregate.config(), proposed);
        }
    }

    /// QA: biên validation/deadline chưa khóa — duration 1 và cực đại,
    /// mọi `CoOnlineRequirement`, cấu hình hỏng từ lưu trữ qua đường
    /// suy deadline/lời mời, `joined == created`, deadline chạm đúng
    /// `i64::MAX` và tràn ở `MAX + 1`.
    #[test]
    fn qa_validation_and_deadline_boundaries() {
        assert_eq!(
            expiry(1, ExpiryStart::FromJoin, ExpiryBehavior::CeaseAccess).duration_secs(),
            1
        );
        assert!(
            SpaceExpiry::new(i64::MAX, ExpiryStart::FromJoin, ExpiryBehavior::DeleteSpace).is_ok()
        );
        for requirement in [
            CoOnlineRequirement::BothAppsOnline,
            CoOnlineRequirement::BothInSpace,
            CoOnlineRequirement::OwnerApprovedSession,
        ] {
            for expiry_value in [
                None,
                Some(expiry(
                    1,
                    ExpiryStart::FromCreation,
                    ExpiryBehavior::CeaseAccess,
                )),
            ] {
                let config = cfg(
                    perms(false, true),
                    AccessMode::CoOnline(requirement),
                    expiry_value,
                    true,
                    false,
                    UnknownDevicePolicy::WarnAndAllow,
                );
                assert_eq!(config.member_permissions(), perms(false, true));
                assert_eq!(config.expiry(), expiry_value);
            }
        }
        // joined == created là biên hợp lệ (chỉ joined < created hỏng).
        let from_join_one = timed(1, ExpiryStart::FromJoin, ExpiryBehavior::CeaseAccess);
        assert_eq!(from_join_one.expiry_deadline(T0, Some(T0)), Ok(Some(at(1))));
        assert_eq!(base().expiry_deadline(T0, Some(T0)), Ok(None));
        assert_eq!(
            timed(1, ExpiryStart::FromCreation, ExpiryBehavior::DeleteSpace)
                .expiry_deadline(T0, Some(T0)),
            Ok(Some(at(1)))
        );
        // Cấu hình hỏng từ lưu trữ: đường suy deadline/lời mời cũng
        // fail-closed, không chỉ create/change/rehydrate.
        for invalid in [
            SpaceConfig::from_storage(
                perms(true, false),
                AccessMode::TimeLimited,
                None,
                true,
                true,
                UnknownDevicePolicy::Block,
            ),
            SpaceConfig::from_storage(
                perms(true, false),
                AccessMode::Free,
                Some(SpaceExpiry::from_storage(
                    -5,
                    ExpiryStart::FromCreation,
                    ExpiryBehavior::CeaseAccess,
                )),
                true,
                true,
                UnknownDevicePolicy::Block,
            ),
        ] {
            assert_eq!(
                invalid.expiry_deadline(T0, None),
                Err(SpaceConfigError::InvalidConfiguration)
            );
            assert_eq!(
                invalid.invite_deadline_mode(T0),
                Err(SpaceConfigError::InvalidConfiguration)
            );
        }
        // Deadline chạm đúng i64::MAX hợp lệ, hơn 1 giây là tràn — ở cả
        // expiry_deadline (FromCreation/FromJoin) lẫn invite mode.
        let to_max = i64::MAX - T0.get();
        let exact = timed(
            to_max,
            ExpiryStart::FromCreation,
            ExpiryBehavior::CeaseAccess,
        );
        assert_eq!(
            exact.expiry_deadline(T0, None),
            Ok(Some(UnixSeconds::new(i64::MAX)))
        );
        assert_eq!(
            exact.invite_deadline_mode(T0),
            Ok(InviteDeadlineMode::FromCreation {
                space_deadline: UnixSeconds::new(i64::MAX)
            })
        );
        let over = timed(
            to_max + 1,
            ExpiryStart::FromCreation,
            ExpiryBehavior::CeaseAccess,
        );
        assert_eq!(
            over.expiry_deadline(T0, None),
            Err(SpaceConfigError::Overflow)
        );
        assert_eq!(
            over.invite_deadline_mode(T0),
            Err(SpaceConfigError::Overflow)
        );
        assert_eq!(
            timed(i64::MAX, ExpiryStart::FromJoin, ExpiryBehavior::CeaseAccess)
                .expiry_deadline(T0, Some(at(10))),
            Err(SpaceConfigError::Overflow)
        );
        // Invite mode không phụ thuộc chế độ truy cập ngoài mốc đếm.
        assert_eq!(
            cfg(
                perms(true, false),
                AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession),
                Some(expiry(
                    60,
                    ExpiryStart::FromCreation,
                    ExpiryBehavior::CeaseAccess
                )),
                true,
                true,
                UnknownDevicePolicy::Block,
            )
            .invite_deadline_mode(T0),
            Ok(InviteDeadlineMode::FromCreation {
                space_deadline: at(60)
            })
        );
        // Tạo space: duration 1 FromCreation và hạn FromJoin cực lớn
        // (chưa có deadline) đều hợp lệ; duration 0 từ lưu trữ bị chặn.
        let f = fx();
        let aggregate = agg_with(
            &f,
            timed(1, ExpiryStart::FromCreation, ExpiryBehavior::CeaseAccess),
        );
        assert_eq!(aggregate.expiry_deadline(None), Ok(Some(at(1))));
        let _ = agg_with(
            &f,
            timed(i64::MAX, ExpiryStart::FromJoin, ExpiryBehavior::CeaseAccess),
        );
        assert_eq!(
            SpaceConfiguration::create(
                f.space,
                f.owner,
                SpaceConfig::from_storage(
                    perms(true, false),
                    AccessMode::Free,
                    Some(SpaceExpiry::from_storage(
                        0,
                        ExpiryStart::FromJoin,
                        ExpiryBehavior::CeaseAccess,
                    )),
                    true,
                    true,
                    UnknownDevicePolicy::Block,
                ),
                T0,
            )
            .map(|_| ()),
            Err(SpaceConfigError::InvalidConfiguration)
        );
    }

    /// QA: bitmask audit là định dạng lưu trữ — khóa giá trị số từng
    /// bit, `contains` với tập rỗng/hợp, và mọi trường con đổi một
    /// mình (từng quyền thành viên, từng `CoOnlineRequirement`, từng
    /// thành phần thời hạn, chiều ngược watermark/cache/policy).
    #[test]
    fn qa_changed_fields_subfield_matrix_and_bit_values() {
        assert_eq!(ChangedFields::MEMBER_PERMISSIONS.bits(), 1);
        assert_eq!(ChangedFields::ACCESS_MODE.bits(), 2);
        assert_eq!(ChangedFields::EXPIRY.bits(), 4);
        assert_eq!(ChangedFields::WATERMARK.bits(), 8);
        assert_eq!(ChangedFields::CACHE_ENABLED.bits(), 16);
        assert_eq!(ChangedFields::UNKNOWN_DEVICE_POLICY.bits(), 32);
        let pair = ChangedFields::from_bits(1 | 8).unwrap();
        assert!(pair.contains(ChangedFields::EMPTY));
        assert!(pair.contains(ChangedFields::MEMBER_PERMISSIONS));
        assert!(!pair.contains(ChangedFields::from_bits(1 | 2).unwrap()));
        assert!(ChangedFields::EMPTY.contains(ChangedFields::EMPTY));
        for bits in [1_u16, 2, 4, 8, 16, 32, 63] {
            assert_eq!(
                ChangedFields::from_bits(bits).map(ChangedFields::bits),
                Some(bits)
            );
        }

        fn assert_bit(
            current: SpaceConfig,
            proposed: SpaceConfig,
            with_member: bool,
            expected: ChangedFields,
        ) {
            let f = fx();
            let mut aggregate = agg_with(&f, current);
            let effects =
                applied_effects(change(&f, &mut aggregate, proposed, at(20), with_member).unwrap());
            assert_eq!(audit_changed_fields(&effects), expected);
        }
        // Từng quyền con của MemberPermissions.
        for flipped in [
            MemberPermissions {
                can_view: false,
                ..perms(true, false)
            },
            MemberPermissions {
                can_add: true,
                ..perms(true, false)
            },
            MemberPermissions {
                can_delete_own_items: true,
                ..perms(true, false)
            },
            MemberPermissions {
                can_delete_space: true,
                ..perms(true, false)
            },
        ] {
            assert_bit(
                base(),
                cfg(
                    flipped,
                    AccessMode::Free,
                    None,
                    true,
                    true,
                    UnknownDevicePolicy::Block,
                ),
                true,
                ChangedFields::MEMBER_PERMISSIONS,
            );
        }
        // Đổi yêu cầu CoOnline trong cùng chế độ vẫn là ACCESS_MODE.
        for requirement in [
            CoOnlineRequirement::BothAppsOnline,
            CoOnlineRequirement::OwnerApprovedSession,
        ] {
            assert_bit(
                cfg(
                    perms(true, false),
                    AccessMode::CoOnline(CoOnlineRequirement::BothInSpace),
                    None,
                    true,
                    true,
                    UnknownDevicePolicy::Block,
                ),
                cfg(
                    perms(true, false),
                    AccessMode::CoOnline(requirement),
                    None,
                    true,
                    true,
                    UnknownDevicePolicy::Block,
                ),
                true,
                ChangedFields::ACCESS_MODE,
            );
        }
        // Từng thành phần thời hạn đổi một mình: duration, hành vi,
        // mốc đếm (chưa có thành viên).
        let timed_base = timed(3600, ExpiryStart::FromJoin, ExpiryBehavior::CeaseAccess);
        assert_bit(
            timed_base,
            timed(3601, ExpiryStart::FromJoin, ExpiryBehavior::CeaseAccess),
            true,
            ChangedFields::EXPIRY,
        );
        assert_bit(
            timed_base,
            timed(3600, ExpiryStart::FromJoin, ExpiryBehavior::DeleteSpace),
            true,
            ChangedFields::EXPIRY,
        );
        assert_bit(
            timed_base,
            timed(3600, ExpiryStart::FromCreation, ExpiryBehavior::CeaseAccess),
            false,
            ChangedFields::EXPIRY,
        );
        // Chiều ngược của các trường bool/policy so với test gốc.
        let all_off = cfg(
            perms(true, false),
            AccessMode::Free,
            None,
            false,
            false,
            UnknownDevicePolicy::WarnAndAllow,
        );
        assert_bit(
            all_off,
            base(),
            true,
            ChangedFields::from_bits(8 | 16 | 32).unwrap(),
        );
    }

    /// QA: hiệu ứng exact (thứ tự + tập) cho mọi tổ hợp
    /// thành viên × chiều cache còn thiếu, gồm cache giữ nguyên tắt
    /// (không xóa cache) và đổi mọi trường khi có thành viên.
    #[test]
    fn qa_effects_exact_member_cache_matrix() {
        fn exact(
            current: SpaceConfig,
            proposed: SpaceConfig,
            with_member: bool,
        ) -> Vec<SpaceConfigEffect> {
            let f = fx();
            let mut aggregate = agg_with(&f, current);
            applied_effects(change(&f, &mut aggregate, proposed, at(20), with_member).unwrap())
        }
        let audit = |bits: u16| SpaceConfigEffect::RecordAudit {
            kind: SpaceConfigAuditKind::ConfigurationChanged {
                changed_fields: ChangedFields::from_bits(bits).unwrap(),
            },
        };
        let advance = SpaceConfigEffect::AdvanceSpacePolicyVersion {
            from: PolicyVersion::new(1),
            to: PolicyVersion::new(2),
        };
        let cache_off = cfg(
            perms(true, false),
            AccessMode::Free,
            None,
            true,
            false,
            UnknownDevicePolicy::Block,
        );
        // Có thành viên, cache tắt -> tắt, đổi watermark: thông báo
        // nhưng không xóa cache (chỉ chuyển true -> false mới xóa).
        let cache_off_watermark_off = cfg(
            perms(true, false),
            AccessMode::Free,
            None,
            false,
            false,
            UnknownDevicePolicy::Block,
        );
        assert_eq!(
            exact(cache_off, cache_off_watermark_off, true),
            vec![
                audit(8),
                advance,
                SpaceConfigEffect::NotifyMemberBeforeNextView
            ]
        );
        // Có thành viên, cache tắt -> bật: thông báo, không xóa cache.
        assert_eq!(
            exact(cache_off, base(), true),
            vec![
                audit(16),
                advance,
                SpaceConfigEffect::NotifyMemberBeforeNextView
            ]
        );
        // Chưa thành viên, cache bật -> tắt và tắt -> bật: chỉ hủy lời
        // mời, không thông báo/xóa cache ở cả hai chiều.
        for (current, proposed) in [(base(), cache_off), (cache_off, base())] {
            assert_eq!(
                exact(current, proposed, false),
                vec![
                    audit(16),
                    advance,
                    SpaceConfigEffect::InvalidatePendingInvite
                ]
            );
        }
        // Có thành viên, đổi mọi trường: đúng bốn hiệu ứng theo thứ tự.
        let everything = cfg(
            perms(false, true),
            AccessMode::TimeLimited,
            Some(expiry(
                3600,
                ExpiryStart::FromJoin,
                ExpiryBehavior::DeleteSpace,
            )),
            false,
            false,
            UnknownDevicePolicy::WarnAndAllow,
        );
        assert_eq!(
            exact(base(), everything, true),
            vec![
                audit(63),
                advance,
                SpaceConfigEffect::NotifyMemberBeforeNextView,
                SpaceConfigEffect::ClearMemberCacheOnNextConnect,
            ]
        );
    }

    /// QA: biên cửa sổ bằng chứng quanh mốc sự kiện cuối —
    /// `observed_at == last_event_at` hợp lệ cho thao tác mới lẫn thử
    /// lại (cả hai bằng chứng), `last_event_at - 1` bị chặn ở từng
    /// bằng chứng một mình; đổi cấu hình ngay tại mốc tạo; thành viên
    /// tham gia đúng mốc tạo / đúng `now`; bằng chứng lệch thành viên
    /// kỳ vọng hoặc mốc tham gia từng trường một.
    #[test]
    fn qa_evidence_observed_at_last_event_and_joined_boundaries() {
        let watermark_off = cfg(
            perms(true, false),
            AccessMode::Free,
            None,
            false,
            true,
            UnknownDevicePolicy::Block,
        );
        // Đổi ngay tại mốc tạo (now == created == last_event).
        let f = fx();
        let mut aggregate = agg(&f);
        let _ = applied_effects(change(&f, &mut aggregate, watermark_off, at(0), false).unwrap());
        assert_eq!(aggregate.generation(), 2);
        assert_eq!(aggregate.last_event_at(), T0);
        let f = fx();
        let mut aggregate = agg(&f);
        assert_eq!(
            change(&f, &mut aggregate, base(), at(0), false).unwrap(),
            SpaceConfigChangeOutcome::NoChange
        );

        // Sau thao tác tại at(20): observed == at(20) cho cả hai bằng
        // chứng vẫn hợp lệ ở thao tác mới tại at(30).
        let f = fx();
        let mut aggregate = agg(&f);
        let operation_id = SpaceConfigOperationId::new();
        let _ = applied_effects(
            change_with_id(
                &f,
                &mut aggregate,
                operation_id,
                watermark_off,
                at(20),
                true,
            )
            .unwrap(),
        );
        // Thử lại với observed == last_event_at cũng hợp lệ.
        let snap = snapshot(&f, &aggregate, true);
        let ev = ConfigureAuthorizationEvidence::new(
            f.space,
            f.owner,
            f.device,
            Epoch::INITIAL,
            PolicyVersion::new(2),
            Some(f.member),
            Some(at(10)),
            operation_id,
            watermark_off,
            at(20),
            at(26),
        );
        let reauth = ConfigurationReauthenticationEvidence::new(
            f.space,
            f.owner,
            f.device,
            operation_id,
            watermark_off,
            at(20),
            at(26),
        );
        assert_eq!(
            aggregate
                .change_configuration(operation_id, &snap, ev, reauth, watermark_off, at(25))
                .unwrap(),
            SpaceConfigChangeOutcome::AlreadyApplied
        );
        // observed == last_event_at - 1 ở từng bằng chứng một mình.
        for stale_authorization in [true, false] {
            let next_id = SpaceConfigOperationId::new();
            let snap = snapshot(&f, &aggregate, true);
            let (ev_observed, reauth_observed) = if stale_authorization {
                (at(19), at(30))
            } else {
                (at(30), at(19))
            };
            let ev = ConfigureAuthorizationEvidence::new(
                f.space,
                f.owner,
                f.device,
                Epoch::INITIAL,
                PolicyVersion::new(2),
                Some(f.member),
                Some(at(10)),
                next_id,
                base(),
                ev_observed,
                UnixSeconds::new(ev_observed.get() + 300),
            );
            let reauth = ConfigurationReauthenticationEvidence::new(
                f.space,
                f.owner,
                f.device,
                next_id,
                base(),
                reauth_observed,
                UnixSeconds::new(reauth_observed.get() + 300),
            );
            assert_eq!(
                aggregate.change_configuration(next_id, &snap, ev, reauth, base(), at(30)),
                Err(SpaceConfigError::EvidenceExpired)
            );
            assert_eq!(state(&aggregate), (2, 2, watermark_off));
            assert_eq!(aggregate.last_event_at(), at(20));
        }
        // observed == last_event_at ở thao tác mới: hợp lệ.
        let next_id = SpaceConfigOperationId::new();
        let snap = snapshot(&f, &aggregate, true);
        let ev = ConfigureAuthorizationEvidence::new(
            f.space,
            f.owner,
            f.device,
            Epoch::INITIAL,
            PolicyVersion::new(2),
            Some(f.member),
            Some(at(10)),
            next_id,
            base(),
            at(20),
            at(31),
        );
        let reauth = ConfigurationReauthenticationEvidence::new(
            f.space,
            f.owner,
            f.device,
            next_id,
            base(),
            at(20),
            at(31),
        );
        let _ = applied_effects(
            aggregate
                .change_configuration(next_id, &snap, ev, reauth, base(), at(30))
                .unwrap(),
        );
        assert_eq!(state(&aggregate), (3, 3, base()));

        // joined == created và joined == now đều hợp lệ khi ảnh chụp
        // và bằng chứng cùng mang mốc đó.
        for joined_at in [T0, at(20)] {
            let f = fx();
            let mut aggregate = agg(&f);
            let operation_id = SpaceConfigOperationId::new();
            let mut snap = snapshot(&f, &aggregate, true);
            snap.member_joined_at = Some(joined_at);
            let ev = ConfigureAuthorizationEvidence::new(
                f.space,
                f.owner,
                f.device,
                Epoch::INITIAL,
                PolicyVersion::new(1),
                Some(f.member),
                Some(joined_at),
                operation_id,
                watermark_off,
                at(20),
                at(320),
            );
            let reauth = reauthentication(&f, operation_id, watermark_off, at(20));
            let _ = applied_effects(
                aggregate
                    .change_configuration(operation_id, &snap, ev, reauth, watermark_off, at(20))
                    .unwrap(),
            );
        }

        // Bằng chứng lệch thành viên/mốc tham gia từng trường một so
        // với ảnh chụp (thành viên f.member, tham gia at(10)).
        let f = fx();
        let mut aggregate = agg(&f);
        let snap = snapshot(&f, &aggregate, true);
        let operation_id = SpaceConfigOperationId::new();
        let other = AccountId::new();
        for (expected_member, member_joined_at) in [
            (None, None),
            (Some(other), Some(at(10))),
            (Some(f.member), None),
            (Some(f.member), Some(at(9))),
            (Some(f.member), Some(at(11))),
            (None, Some(at(10))),
        ] {
            let ev = ConfigureAuthorizationEvidence::new(
                f.space,
                f.owner,
                f.device,
                Epoch::INITIAL,
                PolicyVersion::new(1),
                expected_member,
                member_joined_at,
                operation_id,
                watermark_off,
                at(20),
                at(320),
            );
            let reauth = reauthentication(&f, operation_id, watermark_off, at(20));
            assert_eq!(
                aggregate.change_configuration(
                    operation_id,
                    &snap,
                    ev,
                    reauth,
                    watermark_off,
                    at(20)
                ),
                Err(SpaceConfigError::EvidenceMismatch)
            );
        }
        assert_eq!(state(&aggregate), (1, 1, base()));
        assert_eq!(aggregate.last_operation(), None);
    }

    /// QA: `policy_version` tiến ngoài cấu hình ngay từ thao tác đầu
    /// (chưa có thao tác cuối), thử lại với pv thấp hơn kết cục, lặp
    /// `NoChange` bằng định danh mới, A-B-A ở mức domain (domain
    /// không nhận ra định danh cũ — tầng gọi khử trùng lặp vĩnh
    /// viễn), thử lại khi thành viên/epoch đã đổi, và cổng thẩm
    /// quyền tươi cho thử lại `NoChange`/bằng chứng xác thực lại.
    #[test]
    fn qa_retry_conflict_aba_and_policy_advanced_outside_config() {
        let watermark_off = cfg(
            perms(true, false),
            AccessMode::Free,
            None,
            false,
            true,
            UnknownDevicePolicy::Block,
        );
        // Pv vòng đời đã tiến tới 7 trước thao tác cấu hình đầu tiên:
        // đổi thật phát advance 7 -> 8, NoChange ghi kết cục 7.
        for (proposed, expected) in [(watermark_off, Some(8_u64)), (base(), None)] {
            let f = fx();
            let mut aggregate = agg(&f);
            let operation_id = SpaceConfigOperationId::new();
            let mut snap = snapshot(&f, &aggregate, false);
            snap.policy_version = PolicyVersion::new(7);
            let ev = ConfigureAuthorizationEvidence::new(
                f.space,
                f.owner,
                f.device,
                Epoch::INITIAL,
                PolicyVersion::new(7),
                None,
                None,
                operation_id,
                proposed,
                at(20),
                at(320),
            );
            let reauth = reauthentication(&f, operation_id, proposed, at(20));
            let outcome = aggregate
                .change_configuration(operation_id, &snap, ev, reauth, proposed, at(20))
                .unwrap();
            match expected {
                Some(to) => {
                    let effects = applied_effects(outcome);
                    assert!(
                        effects.contains(&SpaceConfigEffect::AdvanceSpacePolicyVersion {
                            from: PolicyVersion::new(7),
                            to: PolicyVersion::new(to),
                        })
                    );
                }
                None => assert_eq!(outcome, SpaceConfigChangeOutcome::NoChange),
            }
            assert_eq!(
                aggregate.last_operation().unwrap().resulting_policy_version,
                PolicyVersion::new(expected.unwrap_or(7))
            );
            assert_eq!(aggregate.generation(), 2);
        }

        // Thử lại Applied với pv thấp hơn kết cục đã ghi: xung đột.
        let f = fx();
        let mut aggregate = agg(&f);
        let operation_id = SpaceConfigOperationId::new();
        let _ = applied_effects(
            change_with_id(
                &f,
                &mut aggregate,
                operation_id,
                watermark_off,
                at(20),
                true,
            )
            .unwrap(),
        );
        let mut snap = snapshot(&f, &aggregate, true);
        snap.policy_version = PolicyVersion::new(1);
        let ev = ConfigureAuthorizationEvidence::new(
            f.space,
            f.owner,
            f.device,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            Some(f.member),
            Some(at(10)),
            operation_id,
            watermark_off,
            at(21),
            at(321),
        );
        let reauth = reauthentication(&f, operation_id, watermark_off, at(21));
        assert_eq!(
            aggregate.change_configuration(operation_id, &snap, ev, reauth, watermark_off, at(21)),
            Err(SpaceConfigError::OperationConflict)
        );
        assert_eq!(state(&aggregate), (2, 2, watermark_off));

        // Thử lại khi thành viên đã rời và epoch đã tiến (ảnh chụp +
        // bằng chứng nhất quán với trạng thái mới, pv bằng kết cục):
        // vẫn nhận kết cục đã ghi, không hiệu ứng mới.
        let snap = SpaceConfigurationSnapshot {
            epoch: Epoch::from_raw(2).unwrap(),
            ..snapshot(&f, &aggregate, false)
        };
        let ev = ConfigureAuthorizationEvidence::new(
            f.space,
            f.owner,
            f.device,
            Epoch::from_raw(2).unwrap(),
            PolicyVersion::new(2),
            None,
            None,
            operation_id,
            watermark_off,
            at(22),
            at(322),
        );
        let reauth = reauthentication(&f, operation_id, watermark_off, at(22));
        assert_eq!(
            aggregate
                .change_configuration(operation_id, &snap, ev, reauth, watermark_off, at(22))
                .unwrap(),
            SpaceConfigChangeOutcome::AlreadyApplied
        );
        assert_eq!(state(&aggregate), (2, 2, watermark_off));
        assert_eq!(aggregate.last_event_at(), at(20));

        // A-B-A ở mức domain: định danh A không còn là thao tác cuối
        // thì domain xét như thao tác mới và áp dụng lại (phát hiệu
        // ứng, tăng pv) — khử trùng lặp vĩnh viễn là nghĩa vụ tầng gọi.
        let f = fx();
        let mut aggregate = agg(&f);
        let op_a = SpaceConfigOperationId::new();
        let _ = applied_effects(
            change_with_id(&f, &mut aggregate, op_a, watermark_off, at(20), false).unwrap(),
        );
        let _ = applied_effects(change(&f, &mut aggregate, base(), at(21), false).unwrap());
        assert_eq!(state(&aggregate), (3, 3, base()));
        let effects = applied_effects(
            change_with_id(&f, &mut aggregate, op_a, watermark_off, at(22), false).unwrap(),
        );
        assert!(
            effects.contains(&SpaceConfigEffect::AdvanceSpacePolicyVersion {
                from: PolicyVersion::new(3),
                to: PolicyVersion::new(4),
            })
        );
        assert_eq!(state(&aggregate), (4, 4, watermark_off));

        // Lặp NoChange bằng định danh mới: mỗi lần ghi tăng generation,
        // pv giữ nguyên, thao tác cuối cập nhật theo định danh mới.
        let f = fx();
        let mut aggregate = agg(&f);
        for (index, now) in [at(20), at(21), at(22)].into_iter().enumerate() {
            let operation_id = SpaceConfigOperationId::new();
            assert_eq!(
                change_with_id(&f, &mut aggregate, operation_id, base(), now, true).unwrap(),
                SpaceConfigChangeOutcome::NoChange
            );
            assert_eq!(state(&aggregate), (1, 2 + index as u64, base()));
            assert_eq!(aggregate.last_operation().unwrap().id, operation_id);
            assert_eq!(aggregate.last_operation().unwrap().recorded_at, now);
        }

        // Thử lại NoChange từ thiết bị phụ và thử lại Applied với bằng
        // chứng xác thực lại hết hạn đều không nhận kết cục đã ghi.
        let f = fx();
        let mut aggregate = agg(&f);
        let operation_id = SpaceConfigOperationId::new();
        assert_eq!(
            change_with_id(&f, &mut aggregate, operation_id, base(), at(20), true).unwrap(),
            SpaceConfigChangeOutcome::NoChange
        );
        let mut snap = snapshot(&f, &aggregate, true);
        snap.device = DeviceState::Active(DeviceContext::Secondary);
        let ev = evidence(&f, &aggregate, operation_id, base(), true, at(21));
        let reauth = reauthentication(&f, operation_id, base(), at(21));
        assert_eq!(
            aggregate.change_configuration(operation_id, &snap, ev, reauth, base(), at(21)),
            Err(SpaceConfigError::NotAuthorized)
        );
        let f = fx();
        let mut aggregate = agg(&f);
        let operation_id = SpaceConfigOperationId::new();
        let _ = applied_effects(
            change_with_id(
                &f,
                &mut aggregate,
                operation_id,
                watermark_off,
                at(20),
                true,
            )
            .unwrap(),
        );
        let snap = snapshot(&f, &aggregate, true);
        let ev = evidence(&f, &aggregate, operation_id, watermark_off, true, at(21));
        let reauth = ConfigurationReauthenticationEvidence::new(
            f.space,
            f.owner,
            f.device,
            operation_id,
            watermark_off,
            at(20),
            at(21),
        );
        assert_eq!(
            aggregate.change_configuration(operation_id, &snap, ev, reauth, watermark_off, at(21)),
            Err(SpaceConfigError::EvidenceExpired)
        );
        assert_eq!(state(&aggregate), (2, 2, watermark_off));
        assert_eq!(aggregate.last_event_at(), at(20));
    }

    /// QA: sau chuyển chủ, thử lại thao tác của chủ cũ bị từ chối ở
    /// cả hai phía — chủ mới cùng định danh/thiết bị/đề xuất là xung
    /// đột fingerprint (khác chủ thể), chủ cũ không còn là chủ hiện
    /// tại nên không qua thẩm quyền; trạng thái giữ nguyên.
    #[test]
    fn qa_retry_old_operation_after_transfer_rejected_both_sides() {
        let f = fx();
        let mut aggregate = agg(&f);
        let operation_id = SpaceConfigOperationId::new();
        let watermark_off = cfg(
            perms(true, false),
            AccessMode::Free,
            None,
            false,
            true,
            UnknownDevicePolicy::Block,
        );
        let _ = applied_effects(
            change_with_id(
                &f,
                &mut aggregate,
                operation_id,
                watermark_off,
                at(20),
                true,
            )
            .unwrap(),
        );
        let (space, _owner, config, generation, created, last_event, last) = record_of(&aggregate);
        let record = SpaceConfigurationRecord::from_storage(
            space,
            f.member,
            config,
            generation + 1,
            created,
            last_event,
            last,
        );
        let expected = ExpectedSpaceConfigurationBinding {
            space_id: space,
            owner: f.member,
            generation: generation + 1,
        };
        let mut restored = SpaceConfiguration::rehydrate(record, &expected, at(20)).unwrap();
        // Chủ mới thử lại định danh cũ (pv vòng đời đã tiến 2 -> 3 khi
        // chuyển chủ): xung đột, không nhận AlreadyApplied.
        let snap = SpaceConfigurationSnapshot {
            space_id: f.space,
            actor: f.member,
            device_id: f.device,
            account: AccountState::Active,
            membership: MembershipState::Active(Role::Owner),
            device: DeviceState::Active(DeviceContext::Primary),
            expected_owner: f.member,
            expected_member: None,
            member_joined_at: None,
            epoch: Epoch::from_raw(2).unwrap(),
            policy_version: PolicyVersion::new(3),
            restriction: AccountRestriction::None,
        };
        let ev = ConfigureAuthorizationEvidence::new(
            f.space,
            f.member,
            f.device,
            Epoch::from_raw(2).unwrap(),
            PolicyVersion::new(3),
            None,
            None,
            operation_id,
            watermark_off,
            at(21),
            at(321),
        );
        let reauth = ConfigurationReauthenticationEvidence::new(
            f.space,
            f.member,
            f.device,
            operation_id,
            watermark_off,
            at(21),
            at(321),
        );
        assert_eq!(
            restored.change_configuration(operation_id, &snap, ev, reauth, watermark_off, at(21)),
            Err(SpaceConfigError::OperationConflict)
        );
        // Chủ cũ thử lại: fingerprint khớp nhưng không còn là chủ.
        let snap = SpaceConfigurationSnapshot {
            actor: f.owner,
            ..snap
        };
        let ev = ConfigureAuthorizationEvidence::new(
            f.space,
            f.owner,
            f.device,
            Epoch::from_raw(2).unwrap(),
            PolicyVersion::new(3),
            None,
            None,
            operation_id,
            watermark_off,
            at(21),
            at(321),
        );
        let reauth = reauthentication(&f, operation_id, watermark_off, at(21));
        assert_eq!(
            restored.change_configuration(operation_id, &snap, ev, reauth, watermark_off, at(21)),
            Err(SpaceConfigError::NotAuthorized)
        );
        assert_eq!(restored.config(), watermark_off);
        assert_eq!(restored.generation(), generation + 1);
        assert_eq!(restored.last_event_at(), at(20));
        assert_eq!(restored.last_operation(), last);
    }

    /// QA: ma trận chuyển thời hạn ở biên ±1 quanh deadline (đề xuất,
    /// hiện tại, giữ nguyên ở `TimeLimited`), chuyển chế độ truy cập
    /// giữ nguyên hạn đã tới hạn, sửa hạn `FromJoin` đã tới hạn khi có
    /// thành viên, thêm hạn `Free` đã qua/tràn, và deadline tràn giữ
    /// nguyên so với đổi sang deadline tràn.
    #[test]
    fn qa_expiry_transition_deadline_boundaries() {
        // Deadline đề xuất = now + 1 được phép, = now bị từ chối
        // (FromJoin, tham gia at(10), xét tại at(100)).
        let f = fx();
        let mut aggregate = agg(&f);
        let _ = applied_effects(
            change(
                &f,
                &mut aggregate,
                timed(91, ExpiryStart::FromJoin, ExpiryBehavior::CeaseAccess),
                at(100),
                true,
            )
            .unwrap(),
        );
        assert_eq!(aggregate.expiry_deadline(Some(at(10))), Ok(Some(at(101))));
        let f = fx();
        let mut aggregate = agg(&f);
        assert_eq!(
            change(
                &f,
                &mut aggregate,
                timed(90, ExpiryStart::FromJoin, ExpiryBehavior::CeaseAccess),
                at(100),
                true,
            ),
            Err(SpaceConfigError::ProposedExpiryAlreadyElapsed)
        );
        assert_eq!(state(&aggregate), (1, 1, base()));

        // Deadline hiện tại = now + 1: kéo dài được; = now: sửa hạn bị
        // chặn ExtensionAfterExpiry dù đề xuất ở tương lai xa.
        for (now, allowed) in [(at(100), true), (at(101), false)] {
            let f = fx();
            let current = timed(101, ExpiryStart::FromCreation, ExpiryBehavior::CeaseAccess);
            let mut aggregate = agg_with(&f, current);
            let result = change(
                &f,
                &mut aggregate,
                timed(3600, ExpiryStart::FromCreation, ExpiryBehavior::CeaseAccess),
                now,
                false,
            );
            if allowed {
                let _ = applied_effects(result.unwrap());
            } else {
                assert_eq!(result, Err(SpaceConfigError::ExtensionAfterExpiry));
                assert_eq!(state(&aggregate), (1, 1, current));
                assert_eq!(aggregate.last_operation(), None);
            }
        }

        // TimeLimited giữ nguyên hạn, deadline = now + 1: đổi trường
        // khác được phép (biên dưới của ca bị chặn tại deadline).
        let f = fx();
        let current = timed(101, ExpiryStart::FromCreation, ExpiryBehavior::CeaseAccess);
        let mut aggregate = agg_with(&f, current);
        let watermark_off = cfg(
            perms(true, false),
            AccessMode::TimeLimited,
            Some(expiry(
                101,
                ExpiryStart::FromCreation,
                ExpiryBehavior::CeaseAccess,
            )),
            false,
            true,
            UnknownDevicePolicy::Block,
        );
        let _ = applied_effects(change(&f, &mut aggregate, watermark_off, at(100), false).unwrap());

        // Chuyển chế độ giữ nguyên hạn đã tới hạn tại at(100):
        // Free/CoOnline -> TimeLimited bị chặn; TimeLimited ->
        // CoOnline được phép nhưng deadline không nhúc nhích.
        let elapsed_expiry = expiry(100, ExpiryStart::FromCreation, ExpiryBehavior::CeaseAccess);
        for mode in [
            AccessMode::Free,
            AccessMode::CoOnline(CoOnlineRequirement::BothInSpace),
        ] {
            let f = fx();
            let current = cfg(
                perms(true, false),
                mode,
                Some(elapsed_expiry),
                true,
                true,
                UnknownDevicePolicy::Block,
            );
            let mut aggregate = agg_with(&f, current);
            let proposed = cfg(
                perms(true, false),
                AccessMode::TimeLimited,
                Some(elapsed_expiry),
                true,
                true,
                UnknownDevicePolicy::Block,
            );
            assert_eq!(
                change(&f, &mut aggregate, proposed, at(100), false),
                Err(SpaceConfigError::ProposedExpiryAlreadyElapsed),
                "{mode:?}"
            );
            assert_eq!(state(&aggregate), (1, 1, current));
        }
        let f = fx();
        let mut aggregate = agg_with(
            &f,
            timed(100, ExpiryStart::FromCreation, ExpiryBehavior::CeaseAccess),
        );
        let co_online = cfg(
            perms(true, false),
            AccessMode::CoOnline(CoOnlineRequirement::BothAppsOnline),
            Some(elapsed_expiry),
            true,
            true,
            UnknownDevicePolicy::Block,
        );
        let _ = applied_effects(change(&f, &mut aggregate, co_online, at(100), true).unwrap());
        assert_eq!(aggregate.expiry_deadline(Some(at(10))), Ok(Some(at(100))));

        // Free có hạn đã tới hạn: đổi hành vi một mình hay bỏ hạn đều
        // là sửa hạn sau hạn, bị chặn ExtensionAfterExpiry.
        for proposed in [
            cfg(
                perms(true, false),
                AccessMode::Free,
                Some(expiry(
                    100,
                    ExpiryStart::FromCreation,
                    ExpiryBehavior::DeleteSpace,
                )),
                true,
                true,
                UnknownDevicePolicy::Block,
            ),
            base(),
        ] {
            let f = fx();
            let current = cfg(
                perms(true, false),
                AccessMode::Free,
                Some(elapsed_expiry),
                true,
                true,
                UnknownDevicePolicy::Block,
            );
            let mut aggregate = agg_with(&f, current);
            assert_eq!(
                change(&f, &mut aggregate, proposed, at(100), false),
                Err(SpaceConfigError::ExtensionAfterExpiry)
            );
            assert_eq!(state(&aggregate), (1, 1, current));
        }

        // Hạn FromJoin đã tới hạn khi có thành viên (tham gia at(10),
        // deadline at(110)): kéo dài tại at(109) được, tại at(110) bị
        // chặn.
        for (now, allowed) in [(at(109), true), (at(110), false)] {
            let f = fx();
            let current = timed(100, ExpiryStart::FromJoin, ExpiryBehavior::CeaseAccess);
            let mut aggregate = agg_with(&f, current);
            let result = change(
                &f,
                &mut aggregate,
                timed(3600, ExpiryStart::FromJoin, ExpiryBehavior::CeaseAccess),
                now,
                true,
            );
            if allowed {
                let _ = applied_effects(result.unwrap());
            } else {
                assert_eq!(result, Err(SpaceConfigError::ExtensionAfterExpiry));
                assert_eq!(state(&aggregate), (1, 1, current));
            }
        }

        // Thêm hạn ở Free (không qua cổng TimeLimited): deadline đã
        // qua bị chặn ProposedExpiryAlreadyElapsed, deadline tràn bị
        // chặn Overflow, trạng thái giữ nguyên.
        let f = fx();
        let mut aggregate = agg(&f);
        let free_past = cfg(
            perms(true, false),
            AccessMode::Free,
            Some(expiry(
                100,
                ExpiryStart::FromCreation,
                ExpiryBehavior::CeaseAccess,
            )),
            true,
            true,
            UnknownDevicePolicy::Block,
        );
        assert_eq!(
            change(&f, &mut aggregate, free_past, at(100), false),
            Err(SpaceConfigError::ProposedExpiryAlreadyElapsed)
        );
        let free_huge = cfg(
            perms(true, false),
            AccessMode::Free,
            Some(expiry(
                i64::MAX,
                ExpiryStart::FromCreation,
                ExpiryBehavior::CeaseAccess,
            )),
            true,
            true,
            UnknownDevicePolicy::Block,
        );
        assert_eq!(
            change(&f, &mut aggregate, free_huge, at(100), false),
            Err(SpaceConfigError::Overflow)
        );
        assert_eq!(state(&aggregate), (1, 1, base()));
        assert_eq!(aggregate.last_operation(), None);

        // Deadline hiện tại tràn (FromJoin cực lớn, đã tham gia) giữ
        // nguyên hạn đổi trường khác được phép; đổi sang một duration
        // khác mà deadline đề xuất vẫn tràn thì Overflow.
        let f = fx();
        let current = timed(i64::MAX, ExpiryStart::FromJoin, ExpiryBehavior::CeaseAccess);
        let mut aggregate = agg_with(&f, current);
        let watermark_off = cfg(
            perms(true, false),
            AccessMode::TimeLimited,
            Some(expiry(
                i64::MAX,
                ExpiryStart::FromJoin,
                ExpiryBehavior::CeaseAccess,
            )),
            false,
            true,
            UnknownDevicePolicy::Block,
        );
        let _ = applied_effects(change(&f, &mut aggregate, watermark_off, at(100), true).unwrap());
        assert_eq!(
            change(
                &f,
                &mut aggregate,
                timed(
                    i64::MAX - 1,
                    ExpiryStart::FromJoin,
                    ExpiryBehavior::CeaseAccess
                ),
                at(101),
                true,
            ),
            Err(SpaceConfigError::Overflow)
        );
        assert_eq!(aggregate.config(), watermark_off);
        assert_eq!(aggregate.last_event_at(), at(100));
    }

    /// QA: biên tràn bộ đếm — pv `MAX - 1 -> MAX` hợp lệ và thử lại
    /// ở trần, generation `MAX - 1 -> MAX` hợp lệ, thử lại ở
    /// generation trần không tràn (không ghi), thao tác mới sau đó
    /// mới tràn.
    #[test]
    fn qa_overflow_boundaries_policy_and_generation() {
        let watermark_off = cfg(
            perms(true, false),
            AccessMode::Free,
            None,
            false,
            true,
            UnknownDevicePolicy::Block,
        );
        fn rehydrated(
            f: &Fx,
            generation: u64,
            resulting: u64,
        ) -> (SpaceConfiguration, SpaceConfigOperationId) {
            let operation_id = SpaceConfigOperationId::new();
            let last = SpaceConfigLastOperation {
                id: operation_id,
                actor: f.owner,
                device_id: f.device,
                proposed: base(),
                outcome: RecordedOutcome::Applied,
                resulting_policy_version: PolicyVersion::new(resulting),
                recorded_at: at(20),
            };
            let record = SpaceConfigurationRecord::from_storage(
                f.space,
                f.owner,
                base(),
                generation,
                T0,
                at(20),
                Some(last),
            );
            let expected = ExpectedSpaceConfigurationBinding {
                space_id: f.space,
                owner: f.owner,
                generation,
            };
            (
                SpaceConfiguration::rehydrate(record, &expected, at(20)).unwrap(),
                operation_id,
            )
        }
        // pv MAX - 1: đổi thật chạm đúng trần, thử lại ở trần hợp lệ.
        let f = fx();
        let (mut aggregate, _last_id) = rehydrated(&f, 2, u64::MAX - 1);
        let operation_id = SpaceConfigOperationId::new();
        let effects = applied_effects(
            change_with_id(
                &f,
                &mut aggregate,
                operation_id,
                watermark_off,
                at(21),
                false,
            )
            .unwrap(),
        );
        assert!(
            effects.contains(&SpaceConfigEffect::AdvanceSpacePolicyVersion {
                from: PolicyVersion::new(u64::MAX - 1),
                to: PolicyVersion::new(u64::MAX),
            })
        );
        assert_eq!(state(&aggregate), (u64::MAX, 3, watermark_off));
        assert_eq!(
            change_with_id(
                &f,
                &mut aggregate,
                operation_id,
                watermark_off,
                at(22),
                false
            )
            .unwrap(),
            SpaceConfigChangeOutcome::AlreadyApplied
        );
        // generation MAX - 1: ghi chạm đúng trần; thử lại ở trần vẫn
        // nhận kết cục (không ghi nên không tràn); thao tác mới tràn.
        let f = fx();
        let (mut aggregate, _last_id) = rehydrated(&f, u64::MAX - 1, 2);
        let operation_id = SpaceConfigOperationId::new();
        let _ = applied_effects(
            change_with_id(
                &f,
                &mut aggregate,
                operation_id,
                watermark_off,
                at(21),
                false,
            )
            .unwrap(),
        );
        assert_eq!(state(&aggregate), (3, u64::MAX, watermark_off));
        assert_eq!(
            change_with_id(
                &f,
                &mut aggregate,
                operation_id,
                watermark_off,
                at(22),
                false
            )
            .unwrap(),
            SpaceConfigChangeOutcome::AlreadyApplied
        );
        assert_eq!(
            change(&f, &mut aggregate, base(), at(23), false),
            Err(SpaceConfigError::Overflow)
        );
        assert_eq!(state(&aggregate), (3, u64::MAX, watermark_off));
        assert_eq!(aggregate.last_event_at(), at(21));
        // Cả hai trần cùng lúc: thử lại thao tác cuối vẫn hợp lệ.
        let f = fx();
        let (mut aggregate, last_id) = rehydrated(&f, u64::MAX, u64::MAX);
        assert_eq!(
            change_with_id(&f, &mut aggregate, last_id, base(), at(21), false).unwrap(),
            SpaceConfigChangeOutcome::AlreadyApplied
        );
        assert_eq!(state(&aggregate), (u64::MAX, u64::MAX, base()));
        assert_eq!(aggregate.last_event_at(), at(20));
    }

    /// QA: bản ghi/dựng lại ở biên còn thiếu — vòng tròn `NoChange`,
    /// corrupt `generation 0` chưa thao tác, `recorded_at` lệch +1,
    /// `NoChange` mà đề xuất khác cấu hình, hàng rào generation lệch
    /// -1 và ưu tiên lệch hàng rào hơn corrupt, các bản ghi hợp lệ ở
    /// biên (generation trần chưa thao tác, kết cục pv trần, deadline
    /// đúng `i64::MAX`, thao tác ghi ngay mốc tạo).
    #[test]
    fn qa_rehydrate_corrupt_boundaries_and_nochange_round_trip() {
        // Vòng tròn NoChange: dựng lại rồi thử lại vẫn NoChange đã ghi.
        let f = fx();
        let mut aggregate = agg(&f);
        let operation_id = SpaceConfigOperationId::new();
        assert_eq!(
            change_with_id(&f, &mut aggregate, operation_id, base(), at(20), true).unwrap(),
            SpaceConfigChangeOutcome::NoChange
        );
        let expected = binding(&aggregate);
        let mut restored =
            SpaceConfiguration::rehydrate(aggregate.to_record(), &expected, at(20)).unwrap();
        assert_eq!(
            change_with_id(&f, &mut restored, operation_id, base(), at(21), true).unwrap(),
            SpaceConfigChangeOutcome::NoChange
        );
        assert_eq!(state(&restored), (1, 2, base()));

        let last = aggregate.last_operation().unwrap();
        let corrupt: Vec<(
            SpaceConfig,
            u64,
            UnixSeconds,
            UnixSeconds,
            Option<SpaceConfigLastOperation>,
        )> = vec![
            // generation 0, chưa thao tác.
            (base(), 0, T0, T0, None),
            // recorded_at lệch +1 so với mốc sự kiện cuối.
            (base(), 2, T0, at(20), {
                let mut l = last;
                l.recorded_at = at(21);
                Some(l)
            }),
            // NoChange mà đề xuất khác cấu hình hiện tại.
            (base(), 2, T0, at(20), {
                let mut l = last;
                l.proposed = cfg(
                    perms(true, false),
                    AccessMode::Free,
                    None,
                    false,
                    true,
                    UnknownDevicePolicy::Block,
                );
                Some(l)
            }),
            // created sau last_event, chưa thao tác.
            (base(), 1, at(5), T0, None),
        ];
        for (config, generation, created, last_event, last_op) in corrupt {
            let record = SpaceConfigurationRecord::from_storage(
                f.space, f.owner, config, generation, created, last_event, last_op,
            );
            let expected = ExpectedSpaceConfigurationBinding {
                space_id: f.space,
                owner: f.owner,
                generation,
            };
            assert_eq!(
                SpaceConfiguration::rehydrate(record, &expected, at(21)).map(|_| ()),
                Err(SpaceConfigError::InvalidRecord)
            );
        }
        // Hàng rào generation lệch -1; và lệch hàng rào được báo
        // SnapshotMismatch kể cả khi bản ghi cũng corrupt.
        for (record_generation, binding_generation) in [(2_u64, 1_u64), (0, 1)] {
            let record = SpaceConfigurationRecord::from_storage(
                f.space,
                f.owner,
                base(),
                record_generation,
                T0,
                T0,
                None,
            );
            let expected = ExpectedSpaceConfigurationBinding {
                space_id: f.space,
                owner: f.owner,
                generation: binding_generation,
            };
            assert_eq!(
                SpaceConfiguration::rehydrate(record, &expected, T0).map(|_| ()),
                Err(SpaceConfigError::SnapshotMismatch)
            );
        }
        // Hợp lệ ở biên: chưa thao tác generation trần (chuyển chủ
        // nhiều lần), NoChange kết cục pv trần, thao tác ghi ngay mốc
        // tạo, deadline FromCreation chạm đúng i64::MAX.
        let record = SpaceConfigurationRecord::from_storage(
            f.space,
            f.owner,
            base(),
            u64::MAX,
            T0,
            T0,
            None,
        );
        let expected = ExpectedSpaceConfigurationBinding {
            space_id: f.space,
            owner: f.owner,
            generation: u64::MAX,
        };
        assert!(SpaceConfiguration::rehydrate(record, &expected, T0).is_ok());
        for (outcome, resulting, recorded_at, last_event) in [
            (RecordedOutcome::NoChange, u64::MAX, at(20), at(20)),
            (RecordedOutcome::Applied, 2, T0, T0),
        ] {
            let last_op = SpaceConfigLastOperation {
                id: SpaceConfigOperationId::new(),
                actor: f.owner,
                device_id: f.device,
                proposed: base(),
                outcome,
                resulting_policy_version: PolicyVersion::new(resulting),
                recorded_at,
            };
            let record = SpaceConfigurationRecord::from_storage(
                f.space,
                f.owner,
                base(),
                2,
                T0,
                last_event,
                Some(last_op),
            );
            let expected = ExpectedSpaceConfigurationBinding {
                space_id: f.space,
                owner: f.owner,
                generation: 2,
            };
            assert!(SpaceConfiguration::rehydrate(record, &expected, at(20)).is_ok());
        }
        let to_max = i64::MAX - T0.get();
        let exact = timed(
            to_max,
            ExpiryStart::FromCreation,
            ExpiryBehavior::CeaseAccess,
        );
        let record =
            SpaceConfigurationRecord::from_storage(f.space, f.owner, exact, 1, T0, T0, None);
        let expected = ExpectedSpaceConfigurationBinding {
            space_id: f.space,
            owner: f.owner,
            generation: 1,
        };
        let restored = SpaceConfiguration::rehydrate(record, &expected, T0).unwrap();
        assert_eq!(
            restored.invite_deadline_mode(),
            Ok(InviteDeadlineMode::FromCreation {
                space_deadline: UnixSeconds::new(i64::MAX)
            })
        );
    }

    /// QA: `Debug` che cho các kiểu còn thiếu trong test gốc — mọi
    /// hiệu ứng, mọi kết cục, kết quả tạo và thao tác cuối — không lộ
    /// pv/trường đã đổi/định danh.
    #[test]
    fn qa_debug_redacted_remaining_types() {
        for effect in [
            SpaceConfigEffect::RecordAudit {
                kind: SpaceConfigAuditKind::SpaceCreated,
            },
            SpaceConfigEffect::RecordAudit {
                kind: SpaceConfigAuditKind::ConfigurationChanged {
                    changed_fields: ChangedFields::from_bits(63).unwrap(),
                },
            },
            SpaceConfigEffect::AdvanceSpacePolicyVersion {
                from: PolicyVersion::new(41),
                to: PolicyVersion::new(42),
            },
            SpaceConfigEffect::NotifyMemberBeforeNextView,
            SpaceConfigEffect::ClearMemberCacheOnNextConnect,
            SpaceConfigEffect::InvalidatePendingInvite,
        ] {
            assert_eq!(format!("{effect:?}"), "SpaceConfigEffect(..)");
        }
        for outcome in [
            SpaceConfigChangeOutcome::Applied {
                effects: vec![SpaceConfigEffect::NotifyMemberBeforeNextView],
            },
            SpaceConfigChangeOutcome::AlreadyApplied,
            SpaceConfigChangeOutcome::NoChange,
        ] {
            assert_eq!(format!("{outcome:?}"), "SpaceConfigChangeOutcome(..)");
        }
        let f = fx();
        let created = SpaceConfiguration::create(f.space, f.owner, base(), T0).unwrap();
        assert_eq!(format!("{created:?}"), "CreatedSpaceConfiguration(..)");
        let mut aggregate = created.configuration;
        assert_eq!(
            change(&f, &mut aggregate, base(), at(20), false).unwrap(),
            SpaceConfigChangeOutcome::NoChange
        );
        let last = aggregate.last_operation().unwrap();
        assert_eq!(format!("{last:?}"), "SpaceConfigLastOperation(..)");
        let debug = format!("{aggregate:?}");
        assert!(debug.contains("generation: 2"), "{debug}");
        assert!(!debug.contains(&f.owner.to_string()), "{debug}");
    }

    #[test]
    fn evidence_window_caps_each_evidence_independently() {
        let f = fx();
        let proposed = cfg(
            perms(true, false),
            AccessMode::Free,
            None,
            false,
            true,
            UnknownDevicePolicy::Block,
        );
        // Từng bằng chứng mang cửa sổ biên, bằng chứng còn lại đúng
        // trần 300: đúng trần qua; 301/rỗng/ngược/cực trị đều
        // EvidenceWindowTooLong và trạng thái không đổi.
        for which in 0..2 {
            for (observed, valid_until, ok) in [
                (at(20), at(320), true),
                (at(20), at(321), false),
                (at(20), at(20), false),
                (at(20), at(19), false),
                (
                    UnixSeconds::new(i64::MIN),
                    UnixSeconds::new(i64::MAX),
                    false,
                ),
            ] {
                let mut aggregate = agg(&f);
                let before = state(&aggregate);
                let snap = snapshot(&f, &aggregate, false);
                let operation_id = SpaceConfigOperationId::new();
                let (auth_observed, auth_valid) = if which == 0 {
                    (observed, valid_until)
                } else {
                    (at(20), at(320))
                };
                let (reauth_observed, reauth_valid) = if which == 1 {
                    (observed, valid_until)
                } else {
                    (at(20), at(320))
                };
                let ev = ConfigureAuthorizationEvidence::new(
                    f.space,
                    f.owner,
                    f.device,
                    Epoch::INITIAL,
                    PolicyVersion::new(1),
                    None,
                    None,
                    operation_id,
                    proposed,
                    auth_observed,
                    auth_valid,
                );
                let reauth = ConfigurationReauthenticationEvidence::new(
                    f.space,
                    f.owner,
                    f.device,
                    operation_id,
                    proposed,
                    reauth_observed,
                    reauth_valid,
                );
                let result = aggregate.change_configuration(
                    operation_id,
                    &snap,
                    ev,
                    reauth,
                    proposed,
                    at(20),
                );
                assert_eq!(
                    result.is_ok(),
                    ok,
                    "evidence {which} {observed:?} {valid_until:?}"
                );
                if !ok {
                    assert_eq!(result.err(), Some(SpaceConfigError::EvidenceWindowTooLong));
                    assert_eq!(state(&aggregate), before);
                }
            }
        }
        // Binding mismatch + cửa sổ 301 vẫn là lỗi gắn kết của chính
        // bằng chứng đó.
        let mut aggregate = agg(&f);
        let snap = snapshot(&f, &aggregate, false);
        let operation_id = SpaceConfigOperationId::new();
        let ev = ConfigureAuthorizationEvidence::new(
            SpaceId::new(),
            f.owner,
            f.device,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            None,
            None,
            operation_id,
            proposed,
            at(20),
            at(321),
        );
        let reauth = reauthentication(&f, operation_id, proposed, at(20));
        assert_eq!(
            aggregate
                .change_configuration(operation_id, &snap, ev, reauth, proposed, at(20))
                .err(),
            Some(SpaceConfigError::EvidenceMismatch)
        );
        let operation_id = SpaceConfigOperationId::new();
        let ev = evidence(&f, &aggregate, operation_id, proposed, false, at(20));
        let reauth = ConfigurationReauthenticationEvidence::new(
            f.space,
            f.owner,
            f.other_device,
            operation_id,
            proposed,
            at(20),
            at(321),
        );
        assert_eq!(
            aggregate
                .change_configuration(operation_id, &snap, ev, reauth, proposed, at(20))
                .err(),
            Some(SpaceConfigError::EvidenceMismatch)
        );
        // Exact-retry với một bằng chứng quá dài: lỗi, không
        // AlreadyApplied, trạng thái không đổi.
        let mut aggregate = agg(&f);
        let operation_id = SpaceConfigOperationId::new();
        applied_effects(
            change_with_id(&f, &mut aggregate, operation_id, proposed, at(20), false).unwrap(),
        );
        let before = state(&aggregate);
        for which in 0..2 {
            let snap = snapshot(&f, &aggregate, false);
            let (auth_valid, reauth_valid) = if which == 0 {
                (at(322), at(321))
            } else {
                (at(321), at(322))
            };
            let ev = ConfigureAuthorizationEvidence::new(
                f.space,
                f.owner,
                f.device,
                Epoch::INITIAL,
                current_policy_version(&aggregate),
                None,
                None,
                operation_id,
                proposed,
                at(21),
                auth_valid,
            );
            let reauth = ConfigurationReauthenticationEvidence::new(
                f.space,
                f.owner,
                f.device,
                operation_id,
                proposed,
                at(21),
                reauth_valid,
            );
            assert_eq!(
                aggregate
                    .change_configuration(operation_id, &snap, ev, reauth, proposed, at(21))
                    .err(),
                Some(SpaceConfigError::EvidenceWindowTooLong),
                "retry evidence {which}"
            );
            assert_eq!(state(&aggregate), before);
        }
    }

    /// QA độc lập: biên tuổi/cap-1 hai bằng chứng, phát lại quan sát
    /// trước mốc sự kiện cuối (độ dài xét trước độ tươi/phát lại),
    /// thứ tự chéo hai bằng chứng, deadline expiry nghiệp vụ dài
    /// không bị trần, và cửa sổ đúng trần ở cực trị i64 ngoài miền tươi.
    #[test]
    fn qa_evidence_window_age_replay_cross_precedence_and_expiry_deadline() {
        let f = fx();
        let proposed = cfg(
            perms(true, false),
            AccessMode::Free,
            None,
            false,
            true,
            UnknownDevicePolicy::Block,
        );
        // Tuổi 299 (auth cửa sổ 300) + reauth cap-1 299 tại now=1000.
        let mut aggregate = agg(&f);
        let snap = snapshot(&f, &aggregate, false);
        let operation_id = SpaceConfigOperationId::new();
        let ev = ConfigureAuthorizationEvidence::new(
            f.space,
            f.owner,
            f.device,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            None,
            None,
            operation_id,
            proposed,
            at(701),
            at(1001),
        );
        let reauth = ConfigurationReauthenticationEvidence::new(
            f.space,
            f.owner,
            f.device,
            operation_id,
            proposed,
            at(702),
            at(1001),
        );
        assert!(
            aggregate
                .change_configuration(operation_id, &snap, ev, reauth, proposed, at(1000))
                .is_ok()
        );
        // Sau thao tác tại at(20): bằng chứng quan sát at(19) cửa sổ
        // 300 còn tươi nhưng trước mốc sự kiện cuối là EvidenceExpired
        // (phát lại); cửa sổ 301 là EvidenceWindowTooLong trước.
        for (valid_until, expected) in [
            (at(319), SpaceConfigError::EvidenceExpired),
            (at(320), SpaceConfigError::EvidenceWindowTooLong),
        ] {
            let mut aggregate = agg(&f);
            change(&f, &mut aggregate, proposed, at(20), false).unwrap();
            let before = state(&aggregate);
            let snap = snapshot(&f, &aggregate, false);
            let operation_id = SpaceConfigOperationId::new();
            let ev = ConfigureAuthorizationEvidence::new(
                f.space,
                f.owner,
                f.device,
                Epoch::INITIAL,
                current_policy_version(&aggregate),
                None,
                None,
                operation_id,
                proposed,
                at(19),
                valid_until,
            );
            let reauth = reauthentication(&f, operation_id, proposed, at(21));
            assert_eq!(
                aggregate
                    .change_configuration(operation_id, &snap, ev, reauth, proposed, at(21))
                    .err(),
                Some(expected),
                "replay {valid_until:?}"
            );
            assert_eq!(state(&aggregate), before);
        }
        // Thứ tự chéo: auth xét trọn (binding rồi cửa sổ) trước reauth
        // — auth quá dài thắng reauth lệch; auth lệch thắng reauth quá dài.
        let mut aggregate = agg(&f);
        let snap = snapshot(&f, &aggregate, false);
        let operation_id = SpaceConfigOperationId::new();
        let ev = ConfigureAuthorizationEvidence::new(
            f.space,
            f.owner,
            f.device,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            None,
            None,
            operation_id,
            proposed,
            at(20),
            at(321),
        );
        let reauth = ConfigurationReauthenticationEvidence::new(
            f.space,
            f.owner,
            f.other_device,
            operation_id,
            proposed,
            at(20),
            at(320),
        );
        assert_eq!(
            aggregate
                .change_configuration(operation_id, &snap, ev, reauth, proposed, at(20))
                .err(),
            Some(SpaceConfigError::EvidenceWindowTooLong)
        );
        let operation_id = SpaceConfigOperationId::new();
        let ev = ConfigureAuthorizationEvidence::new(
            SpaceId::new(),
            f.owner,
            f.device,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            None,
            None,
            operation_id,
            proposed,
            at(20),
            at(320),
        );
        let reauth = ConfigurationReauthenticationEvidence::new(
            f.space,
            f.owner,
            f.device,
            operation_id,
            proposed,
            at(20),
            at(321),
        );
        assert_eq!(
            aggregate
                .change_configuration(operation_id, &snap, ev, reauth, proposed, at(20))
                .err(),
            Some(SpaceConfigError::EvidenceMismatch)
        );
        // Deadline expiry nghiệp vụ 30 ngày không bị trần cửa sổ 300:
        // đổi sang TimeLimited bằng bằng chứng đúng trần vẫn đạt và
        // deadline giữ nguyên 30 ngày từ lúc tạo.
        let mut aggregate = agg(&f);
        let timed = cfg(
            perms(true, false),
            AccessMode::TimeLimited,
            Some(expiry(
                30 * 24 * 3600,
                ExpiryStart::FromCreation,
                ExpiryBehavior::CeaseAccess,
            )),
            true,
            true,
            UnknownDevicePolicy::Block,
        );
        change(&f, &mut aggregate, timed, at(20), false).unwrap();
        assert_eq!(
            aggregate.expiry_deadline(None).unwrap(),
            Some(at(30 * 24 * 3600))
        );
        // Cửa sổ đúng trần ở cực trị i64 nhưng ngoài miền tươi/phát lại
        // là EvidenceExpired, không panic/wrap thành quá dài.
        for (observed, valid_until) in [
            (UnixSeconds::new(i64::MAX - 300), UnixSeconds::new(i64::MAX)),
            (UnixSeconds::new(i64::MIN), UnixSeconds::new(i64::MIN + 300)),
        ] {
            let mut aggregate = agg(&f);
            let snap = snapshot(&f, &aggregate, false);
            let operation_id = SpaceConfigOperationId::new();
            let ev = ConfigureAuthorizationEvidence::new(
                f.space,
                f.owner,
                f.device,
                Epoch::INITIAL,
                PolicyVersion::new(1),
                None,
                None,
                operation_id,
                proposed,
                observed,
                valid_until,
            );
            let reauth = reauthentication(&f, operation_id, proposed, at(20));
            assert_eq!(
                aggregate
                    .change_configuration(operation_id, &snap, ev, reauth, proposed, at(20))
                    .err(),
                Some(SpaceConfigError::EvidenceExpired),
                "extremes {observed:?} {valid_until:?}"
            );
        }
    }
}
