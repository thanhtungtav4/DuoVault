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
//! không wrap); đường wiring tương lai phải dùng composite
//! [`SpaceConfiguration::change_configuration_with_lifecycle`], tự
//! thực thi advance đó trên vòng đời trong cùng lần gọi (tiền kiểm
//! trước mutation, commit không thể thất bại sau `Applied`) và rút
//! hiệu ứng Advance khỏi kết cục để không thực thi hai lần — composite
//! là đường `pub` duy nhất ngoài crate để đổi cấu hình, không còn
//! đường `pub` để tầng gọi tự advance vòng đời hay gọi trần. Cả hai bản ghi vẫn
//! phải ghi trong **cùng giao dịch**/CAS `generation` (hàng rào
//! lease), lệch là rollback toàn bộ. Đề xuất bằng cấu hình
//! hiện tại là `NoChange`: vẫn ghi thao tác cuối (kết cục
//! `resulting_policy_version` = `policy_version` hiện tại) và tăng
//! `generation` (mọi lần ghi bản ghi đều tăng `generation` cho CAS)
//! nhưng không phát hiệu ứng tăng `policy_version`, không audit, không
//! thông báo, không vô hiệu lease, không hủy lời mời.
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
//!   tham gia) đọc trong cùng giao dịch/CAS với lần ghi. Epoch, thành
//!   viên kỳ vọng và mốc thành viên tham gia neo ở ảnh chụp vòng đời;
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
//! - **CAS hai hàng rào**: ghi bản ghi
//!   ([`SpaceConfiguration::to_record`]) bằng CAS trên `generation` của
//!   bản ghi cấu hình và bản ghi vòng đời bằng CAS `generation` của
//!   nó; audit, outbox thông báo, hàng rào lease sau advance
//!   `policy_version` (composite
//!   [`SpaceConfiguration::change_configuration_with_lifecycle`] đã
//!   thực thi advance trong domain và rút hiệu ứng Advance khỏi kết
//!   cục; `change_configuration` trần `pub(crate)` còn phát hiệu ứng
//!   đó cho consumer nội bộ crate), hủy lời mời đang chờ
//!   ([`SpaceConfigEffect::InvalidatePendingInvite`]) và đồng bộ các
//!   bản sao cấu hình ở aggregate khác (chẳng hạn quyền/chế độ/hạn
//!   trong ảnh chụp lease) phải cùng giao dịch đó, hiệu ứng còn lại
//!   thực thi đúng một lần. Lệch một nơi là cấu hình hai nguồn sự
//!   thật. Residual wiring còn lại: đích audit/space-ledger/
//!   directive/notify, tiêu thụ grant nguyên tử, nguồn account/
//!   restriction cho ảnh chụp, hằng rate-limit CTO — HTTP/wiring app
//!   vẫn BLOCK, slice này chỉ là tiền điều kiện domain.
//! - **Thông báo enqueue trước lần xem kế tiếp, người nhận chốt tại
//!   thời điểm sự kiện**: hiệu ứng
//!   [`SpaceConfigEffect::NotifyMemberBeforeNextView`] chỉ mang vai trò
//!   phía kia; outbox phải enqueue trong cùng giao dịch, trước khi
//!   thành viên có thể xem lần kế tiếp, chốt tài khoản thành viên cụ
//!   thể tại thời điểm sự kiện và dispatch đúng tài khoản đã chốt,
//!   không suy lại từ thành viên hiện tại lúc gửi. Hiệu ứng audit chỉ
//!   mang loại sự kiện + tập trường đã đổi; tầng gọi bổ sung chủ thể và
//!   mốc thời gian vào bản ghi audit trong cùng giao dịch. Đích tiêu
//!   thụ là aggregate sổ nhật ký
//!   [`crate::space_audit_log::SpaceAuditLog`] (§11): `SpaceCreated`
//!   là entry sequence 1 qua append thường trong giao dịch tạo space
//!   (genesis sổ nguyên tử cùng giao dịch đó), `ConfigurationChanged`
//!   append cùng giao dịch đổi cấu hình; `create` không mang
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
//!   không phát lại hiệu ứng, nhưng vẫn phải qua kiểm thẩm quyền + cả
//!   hai bằng chứng tươi như lần đầu, và `policy_version` trên ảnh
//!   chụp/bằng chứng phải bằng đúng `resulting_policy_version` đã ghi
//!   (cả `Applied` lẫn `NoChange`); khác là xung đột fail-closed, vì
//!   `policy_version` đã tiến thêm nghĩa là trạng thái đã đổi sau thao
//!   tác đó. Cùng định danh khác tham số là xung đột. Định danh cũ
//!   không còn là thao tác cuối thì domain không nhận ra: tầng gọi khử
//!   trùng lặp định danh **vĩnh viễn** (A-B-A) trong cùng giao dịch với
//!   lần ghi. Đồng hồ không lùi: `now` trước mốc sự kiện cuối bị từ
//!   chối kể cả khi thử lại.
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
//! space, khóa `(space_id, operation UUID)` — genesis cấu hình là
//! mục sequence 1 trong bundle tạo space, đổi cấu hình kể cả
//! `NoChange` có ghi phía nguồn đều ghi sổ sau kết cục trong cùng
//! giao dịch. Module này không đổi hành vi/API vì đích đó.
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
//! # Tripwire visibility `change_configuration` trần đã thu hẹp
//!
//! `SpaceConfiguration::change_configuration` (arity 6, không kể
//! receiver) đã thu xuống `pub(crate)`: caller hợp lệ ngoài crate
//! hiện không có (grep toàn repo), composite
//! [`SpaceConfiguration::change_configuration_with_lifecycle`] là
//! đường `pub` duy nhất ngoài crate để đổi cấu hình. Block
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

use std::fmt;

use thiserror::Error;

use crate::ids::{AccountId, DeviceId, SpaceConfigOperationId, SpaceId};
use crate::invite::{InviteDeadlineMode, UnixSeconds};
use crate::lease::{AccessMode, AccountState, DeviceState, MembershipState, PolicyVersion};
use crate::lifecycle::{ExpiryBehavior, LifecycleError, RecordedOutcome, SpaceLifecycle};
use crate::permission::{DeviceContext, MemberPermissions};
use crate::space::{Epoch, Role};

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
/// định deadline đếm từ lúc tham gia.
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
    /// Ghi nhật ký kiểm toán sự kiện này; tầng gọi bổ sung chủ thể +
    /// mốc thời gian vào bản ghi audit trong cùng giao dịch.
    RecordAudit { kind: SpaceConfigAuditKind },
    /// Tăng `policy_version` duy nhất của vòng đời/hàng space từ
    /// `from` lên `to` (`to = from + 1` checked): đây là hàng rào
    /// lease (FR-08/FR-11 xét lại ở mỗi request, lease mang
    /// `policy_version` cũ hơn `to` không còn dùng được) và tầng gọi
    /// thu hồi/đánh dấu vô hiệu lease trong cùng giao dịch ghi. Chỉ
    /// `change_configuration` trần `pub(crate)` còn phát hiệu ứng
    /// này; composite `change_configuration_with_lifecycle` tự thực thi advance trên
    /// vòng đời và rút hiệu ứng khỏi kết cục, tầng gọi không thực thi
    /// lại.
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
    CreatedSpaceConfiguration,
    SpaceConfigLastOperation,
    SpaceConfigError,
    SpaceConfigurationRecord,
    ExpectedSpaceConfigurationBinding,
);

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
    /// hoạt động đều fail-closed.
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
        )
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
        snapshot: &SpaceConfigurationSnapshot,
        proposed: SpaceConfig,
        outcome: RecordedOutcome,
        resulting_policy_version: PolicyVersion,
        now: UnixSeconds,
    ) {
        self.generation = generation;
        self.last_event_at = now;
        self.last_operation = Some(SpaceConfigLastOperation {
            id: operation_id,
            actor: snapshot.actor,
            device_id: snapshot.device_id,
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
    pub(crate) fn change_configuration(
        &mut self,
        operation_id: SpaceConfigOperationId,
        snapshot: &SpaceConfigurationSnapshot,
        evidence: ConfigureAuthorizationEvidence,
        reauthentication: ConfigurationReauthenticationEvidence,
        proposed: SpaceConfig,
        now: UnixSeconds,
    ) -> Result<SpaceConfigChangeOutcome, SpaceConfigError> {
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
            return Ok(match last.outcome {
                RecordedOutcome::Applied => SpaceConfigChangeOutcome::AlreadyApplied,
                RecordedOutcome::NoChange => SpaceConfigChangeOutcome::NoChange,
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
            self.record_operation(
                generation,
                operation_id,
                snapshot,
                proposed,
                RecordedOutcome::NoChange,
                snapshot.policy_version,
                now,
            );
            return Ok(SpaceConfigChangeOutcome::NoChange);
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
        self.config = proposed;
        self.record_operation(
            generation,
            operation_id,
            snapshot,
            proposed,
            RecordedOutcome::Applied,
            to,
            now,
        );
        Ok(SpaceConfigChangeOutcome::Applied { effects })
    }

    /// Đổi cấu hình nguyên tử cùng vòng đời sở hữu `policy_version`:
    /// đường wiring tương lai **phải** dùng method này — đường `pub`
    /// duy nhất ngoài crate để đổi cấu hình — thay
    /// `change_configuration` trần `pub(crate)` + tự thực thi
    /// hiệu ứng tăng `policy_version` (không còn đường `pub` để tầng
    /// gọi tự advance vòng đời). Tham số/kết cục như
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
    /// `change_configuration` trần đã thu `pub(crate)` cho domain
    /// test/consumer nội bộ crate; residual của nó là caller nội bộ tự
    /// advance, còn wiring ngoài crate chỉ gọi composite này.
    ///
    /// Residual phase/restriction tại điểm tiêu thụ: composite đối
    /// chiếu space/chủ/thành viên kỳ vọng/epoch/`policy_version` ba
    /// nguồn nhưng **không** tự re-check pha vòng đời
    /// (`authorize_action` với `RevokeOrConfigure`) hay account
    /// restriction khi tiêu thụ bằng chứng. Hàng rào
    /// `policy_version`/epoch đóng các chuyển pha nào đã tăng
    /// `policy_version`/epoch (bằng chứng/ảnh chụp cũ lệch và bị
    /// chặn), nhưng pha đổi mà không tăng hai hàng rào đó (chẳng hạn
    /// hết hạn theo thời gian) không tự bị composite phát hiện. Vì
    /// vậy bằng chứng ủy quyền phải mint tươi qua
    /// [`crate::lifecycle::SpaceLifecycle::authorize_configuration`]
    /// trong **cùng giao dịch** với lần gọi composite này (pha được
    /// kiểm tại mint), và tầng wiring phải tự kiểm account
    /// restriction tại consume — kể cả đường thử lại exact, không
    /// miễn vì kết cục đã ghi. Residual wiring còn lại
    /// (audit/space-ledger/directive/notify đích, tiêu thụ grant
    /// nguyên tử, nguồn account/restriction, rate-limit) chưa có ở
    /// đây; HTTP/wiring app vẫn BLOCK.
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
    pub fn change_configuration_with_lifecycle(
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
                    .map_err(|error| match error {
                        LifecycleError::ClockRollback => SpaceConfigError::ClockRollback,
                        LifecycleError::Overflow => SpaceConfigError::Overflow,
                        _ => SpaceConfigError::SnapshotMismatch,
                    })?,
            )
        } else {
            None
        };
        let outcome = self.change_configuration(
            operation_id,
            snapshot,
            evidence,
            reauthentication,
            proposed,
            now,
        )?;
        match outcome {
            SpaceConfigChangeOutcome::Applied { effects } => {
                // `Applied` chỉ xảy ra khi đề xuất khác cấu hình hiện
                // tại và không phải thử lại, đúng tập đã tiền kiểm, nên
                // kế hoạch luôn có; thiếu là poison logic nội bộ, không
                // partial im lặng.
                let advance = advance.expect("Applied phai co ke hoach advance da tien kiem");
                lifecycle.commit_configuration_policy_advance(advance);
                let mut remaining = Vec::with_capacity(effects.len());
                let mut advance_effects = 0;
                for effect in effects {
                    if matches!(effect, SpaceConfigEffect::AdvanceSpacePolicyVersion { .. }) {
                        advance_effects += 1;
                    } else {
                        remaining.push(effect);
                    }
                }
                assert_eq!(
                    advance_effects, 1,
                    "Applied phai phat dung mot AdvanceSpacePolicyVersion"
                );
                Ok(SpaceConfigChangeOutcome::Applied { effects: remaining })
            }
            SpaceConfigChangeOutcome::AlreadyApplied | SpaceConfigChangeOutcome::NoChange => {
                Ok(outcome)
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
    use crate::lease::CoOnlineRequirement;
    use crate::lifecycle::DeleteMode;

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
