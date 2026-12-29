//! Vòng đời space thuần: xóa/khôi phục (FR-14) và chuyển chủ/đóng tài
//! khoản (FR-15).
//!
//! Module này chỉ quyết định trên các giá trị được truyền vào: không đọc
//! đồng hồ, không chạm CSDL/cloud/provider, không mật mã. Mọi chuyển trạng
//! thái trả [`TransitionOutcome`] kèm danh sách [`LifecycleEffect`] đóng
//! (không nội dung, không tên tệp, không email) để tầng gọi thực thi đúng
//! một lần trong cùng giao dịch/CAS với lần ghi bản ghi
//! ([`SpaceLifecycle::to_record`], hàng rào `generation`).
//!
//! # Bất biến phía tầng gọi
//!
//! - Ảnh chụp ([`LifecycleSnapshot`]) và mọi bằng chứng suy từ
//!   CSDL/server theo actor + space + `policy_version`, không bao giờ từ
//!   request. Aggregate tự suy vai trò từ actor đối chiếu chủ/thành viên
//!   của chính nó và **không nhận trạng thái hiệu lực từ ảnh chụp**:
//!   trạng thái tính lại bằng [`crate::status::effective_status`] từ pha
//!   vòng đời + điều kiện nền bị che (khóa bảo mật, khóa cloud/quota,
//!   vượt hạn mức, hết hạn chờ gia hạn). Điều kiện bị che vẫn được giữ và
//!   lộ lại khi điều kiện che hết.
//! - Cấp quyền nội dung đi qua [`SpaceLifecycle::authorize_action`]:
//!   [`crate::permission::authorize`] trần là điều kiện **cần, chưa đủ**
//!   vì nó không biết pha chép chuyển chủ (đóng băng ghi), hết hạn chờ
//!   gia hạn, hay chuyển chủ đã đang diễn ra. Đổi cấu hình mint biên
//!   nhận ủy quyền qua [`SpaceLifecycle::authorize_configuration`]
//!   (tự kiểm `RevokeOrConfigure`, cửa sổ trần
//!   [`crate::cto_policy::AUTH_ASSERTION_WINDOW_SECS`], mốc tham gia
//!   nhất quán thành viên) và advance `policy_version` của lần đổi
//!   thật chỉ thực thi qua composite cấu hình năm aggregate
//!   [`crate::space_config::SpaceConfiguration::change_configuration_with_lifecycle_audit_and_ledgers`]
//!   (kế hoạch/commit advance là `pub(crate)`, tiền kiểm trước
//!   mutation cùng audit/hai sổ khử trùng lặp, không ghi đè thao tác
//!   cuối vòng đời); residual wiring
//!   directive/notify/grant-atomic/account-restriction/rate-limit
//!   còn mở, HTTP/wiring app vẫn BLOCK.
//! - Hiệu ứng thực thi đúng một lần cho lần thử lại **ngay sau** thao tác
//!   cuối: cùng [`LifecycleOperationId`] + cùng loại + cùng chủ thể + cùng
//!   tham số ngữ nghĩa ([`OperationParameters`]) nhận lại kết cục đã ghi
//!   ([`TransitionOutcome::AlreadyApplied`], hoặc `NoChange` nếu lần đầu
//!   là `NoChange`) không hiệu ứng; cùng định danh khác loại/chủ thể/tham
//!   số là xung đột. Thử lại **không** được miễn thẩm quyền: trước khi
//!   trả kết cục đã ghi, domain kiểm lại ảnh chụp hiện tại (tài khoản/
//!   thiết bị/hàng rào epoch/`policy_version`/chủ-thành viên) và bằng
//!   chứng liên quan của chính thao tác đó (xác thực lại, sẵn sàng/bản
//!   chép/dung lượng/sở hữu, cloud, hạn mức, hết hạn) trong cửa sổ hiệu
//!   lực; phiên đã mất thẩm quyền hay bằng chứng tráo/hết hạn bị từ chối
//!   thay vì nhận `AlreadyApplied`/`NoChange`. Aggregate chỉ nhớ **một**
//!   thao tác cuối, nên hợp đồng phía tầng gọi là khử trùng lặp **vĩnh
//!   viễn** theo định danh thao tác (sổ idempotency riêng): dùng lại định
//!   danh cũ sau một thao tác khác (A-B-A) là vi phạm hợp đồng và domain
//!   không hứa nhận ra. Tương tự, [`TransferId`] phải duy nhất **toàn
//!   lịch sử** của space: domain từ chối dùng lại định danh của lần
//!   chuyển vừa xác nhận xóa nguồn gần nhất, nhưng các định danh cũ hơn
//!   thuộc sổ của tầng gọi. `NoChange`
//!   vẫn phải ghi bản ghi (kết cục + mốc quan sát) trong cùng giao dịch.
//!   `observe_time`/xác nhận xóa provider/xóa nguồn không mang định danh
//!   thao tác: idempotent theo pha/tiến độ, `NoChange` chỉ tiến mốc quan
//!   sát khi giờ mới hơn.
//! - Biên thời gian: còn hạn khi `now < deadline`, `now == deadline` là
//!   hết hạn. Mọi bằng chứng chỉ hiệu lực trong cửa sổ
//!   `observed_at <= now < valid_until` và độ dài cửa sổ bị trần đóng
//!   từ [`crate::cto_policy`] kiểm tại điểm tiêu thụ (không trường
//!   policy): bằng chứng nhạy cảm
//!   [`crate::cto_policy::SENSITIVE_GRANT_WINDOW_SECS`] 300 giây; sẵn
//!   sàng cloud/cloud-policy/xóa provider/xóa nguồn
//!   [`crate::cto_policy::PROVIDER_ASSERTION_WINDOW_SECS`] 900 giây;
//!   dung lượng/sở hữu/trong hạn mức/kiểm chứng bản chép/hết hạn
//!   [`crate::cto_policy::SYSTEM_EVIDENCE_WINDOW_SECS`] 900 giây (chỉ
//!   trần cửa sổ quan sát của bằng chứng hết hạn, không trần
//!   `deadline` nghiệp vụ). Thứ tự kiểm: gắn kết lệch trước, rồi độ
//!   dài cửa sổ, rồi độ tươi. Thời gian đơn điệu: `now` nhỏ hơn mốc sự kiện cuối bị từ
//!   chối (clock rollback). Mọi phép cộng epoch/`policy_version`/
//!   `generation`/deadline đều checked, tràn là fail-closed.
//! - Aggregate và bản ghi không `Clone`/cache qua request; dựng lại bằng
//!   `SpaceLifecycle::rehydrate` đối chiếu hàng rào kỳ vọng độc lập.
//!   `Debug` của aggregate/bản ghi/ảnh chụp/bằng chứng/hiệu ứng/lỗi bị
//!   che toàn bộ; ra ngoài chỉ có `public_code` generic duy nhất
//!   (`"space.lifecycle_not_available"`).
//! - Tư cách thành viên ([`crate::membership::SpaceMembership`]) là
//!   aggregate riêng không lưu chủ: chủ/epoch/`policy_version` lấy từ
//!   aggregate này + ảnh chụp tại mỗi thao tác, lệch là
//!   `SnapshotMismatch` phía tư cách thành viên. Hoàn tất tham gia
//!   đi qua composite
//!   [`SpaceLifecycle::observe_member_joined_with_audit`] (quan sát
//!   tham gia + append audit `MemberJoined` actor ứng viên nguyên
//!   tử hai aggregate, kế hoạch append trước quan sát, chỉ commit
//!   khi `Applied` đúng bốn hiệu ứng exact; quan sát trần
//!   [`SpaceLifecycle::observe_member_joined`] không append audit),
//!   thu hồi/tự rời phát hiệu ứng áp dụng
//!   [`SpaceLifecycle::observe_member_departure`] để tầng gọi gọi
//!   **cùng giao dịch**, sau khi đã rút tệp khi rời (nếu chọn) trên
//!   vòng đời tiền rời, và kiểm hàng rào kết quả đúng kỳ vọng đã ghi
//!   trong fingerprint tư cách thành viên (tham gia: epoch nguyên,
//!   `policy_version` +1; rời/thu hồi: epoch +1, `policy_version` +1);
//!   quan sát vòng đời lỗi hoặc hàng rào lệch hủy toàn giao dịch,
//!   không ghi bản ghi tư cách thành viên. Rời hệ thống (khôi phục
//!   sau xóa khi người yêu cầu không phải chủ, commit chuyển chủ,
//!   đóng tài khoản thành viên, space sắp `Deleted`) không phát hiệu
//!   ứng vòng đời riêng để tránh trùng audit/thông báo/epoch của
//!   chuyển vòng đời nguyên nhân: tầng gọi thực thi đúng chuyển
//!   nguyên nhân đó cùng giao dịch (đóng tài khoản thành viên và
//!   space sắp `Deleted` đi qua `observe_member_departure` trước khi
//!   xác nhận xóa provider) và hủy toàn giao dịch nếu chuyển nguyên
//!   nhân lỗi; tầng gọi đồng bộ `member_joined_at` của cấu hình
//!   cùng giao dịch đó (tham gia `Some(joined_at)`, mọi rời `None`).
//!   Audit/thông báo/epoch của tham gia/rời chỉ phát một
//!   lần từ vòng đời; hiệu ứng tư cách thành viên chỉ mang nghĩa vụ
//!   còn lại (ghi kết cục lời mời, suất tham gia, bí danh watermark
//!   mờ, vô hiệu gắn kết khóa thành viên, rút tệp).
//! - Kết nối cloud của chủ ([`crate::cloud_connection`]) phát nghĩa
//!   vụ khóa/mở khóa space khi mất ủy quyền/ngắt bởi chủ/kết nối lại:
//!   tầng gọi chỉ liệt kê trong cùng giao dịch những space còn gắn
//!   cặp đích của kết nối đó và ở pha khóa được, rồi áp khóa/gỡ khóa
//!   cloud-quota-chính sách của vòng đời cho từng space trong danh
//!   sách đó, một space trong danh sách lỗi hủy toàn bộ; audit/thông
//!   báo từng space chỉ phát từ chuyển vòng đời đó, không trùng
//!   audit/thông báo chủ của kết nối cloud. Space
//!   `Deleted`/`DeletePendingProvider` không liệt kê cho khóa lẫn mở
//!   khóa: quyền đã bị chặn sẵn ở các pha đó và đặt/gỡ khóa ở đó bị
//!   từ chối sai pha, nên đưa vào chỉ làm hỏng giao dịch. Không liệt
//!   kê không hủy tác vụ xóa provider đang chờ của
//!   `DeletePendingProvider`: hủy refresh token của kết nối khi mất
//!   ủy quyền/ngắt có thể làm tác vụ đó mất ủy quyền truy cập
//!   provider và không tiến triển/xác nhận xóa được nữa; tầng
//!   gọi/broker phải giữ tác vụ ở trạng thái chờ (không tuyên bố
//!   `Deleted`, không bỏ nghĩa vụ) tới khi có ủy quyền hợp lệ trở
//!   lại hoặc đường xóa thay thế được chốt, và không để hủy token kết
//!   nối âm thầm nuốt token giữ riêng cho xóa provider nếu broker
//!   dùng chung vật liệu. Suy giảm (`Degraded`) vẫn phục vụ nên không
//!   khóa space; khôi phục qua sức khỏe broker không gỡ khóa (chưa
//!   từng khóa). Kết nối lại từ `Degraded` vẫn phát
//!   `UnlockSpacesUsingConnection` dù chưa từng khóa vì cloud, và
//!   khóa ở đây là một bool gộp cloud/quota/chính sách: tầng gọi
//!   không gỡ mù theo hiệu ứng, chỉ mint bằng chứng `Restored` và gỡ
//!   khóa khi đã kiểm tra trong cùng giao dịch không còn lý do
//!   quota/chính sách nào khác giữ khóa, còn lý do khác thì giữ
//!   nguyên khóa. Ngắt kết nối tiêu hao grant §4.4
//!   `DisconnectCloud` lần đầu nguyên tử cùng giao dịch khóa space,
//!   với ngoại lệ tiêu hao thứ tư (trong năm ngoại lệ; thứ năm là
//!   tắt sao lưu két FR-13 [`crate::vault_backup`]) cho thử lại ngắt
//!   exact còn là thao
//!   tác cuối của aggregate kết nối cloud trình grant tươi cùng UUID
//!   nhận `AlreadyApplied` không tiêu hao lại/không khóa lại (bản đầy
//!   đủ ở [`crate::sensitive_action`]). Đóng tài khoản không chuyển
//!   trạng thái kết nối cloud ở aggregate đó; token giữ riêng/
//!   `CloudDeletionTask` 7/30 ngày ở tầng tài khoản nay thuộc
//!   aggregate [`crate::account_closure`] sở hữu, còn nghĩa vụ token
//!   độc lập pha của từng space ở đây giữ nguyên: vật liệu broker dùng
//!   chung chỉ hủy khi cả vòng đời lẫn aggregate đóng tài khoản hết
//!   nghĩa vụ trên kết nối đó; cơ chế abandon khi hết hạn (kết thúc
//!   tác vụ, hủy token/email đã giữ, không tuyên bố đã xóa) thuộc
//!   aggregate đó. Mốc xóa nền hoàn tất tối đa 30 ngày kể từ
//!   `closed_at`, không gia hạn, đã chốt CTO-CLOSE-01 (thả email và
//!   hủy token chỉ-xóa là hai việc tách riêng, token giữ tới xóa
//!   terminal hoặc legal hold).
//!
//! Đích tiêu thụ khử trùng lặp: sổ
//! [`crate::space_operation_ledger::SpaceOperationLedger`] của
//! space, khóa `(space_id, operation UUID)` — tra trước thao tác,
//! ghi sau kết cục đã ghi trong cùng giao dịch; thử lại exact nhận
//! `ExactRetry` từ sổ, không ghi lại. Module này không đổi hành
//! vi/API vì đích đó.
//!
//! Đích tiêu thụ chỉ thị thiết bị: hiệu ứng trần
//! [`LifecycleEffect::ClearDeviceCacheOnNextConnect`] ghi vào sổ
//! [`crate::device_directive::DeviceDirectiveLedger`] của từng
//! tài khoản đích trong cùng giao dịch phát hiệu ứng, nguyên nhân
//! bọc nguyên [`LifecycleEventKind`] của thao tác đó, đích
//! `space_id`/tài khoản/thiết bị chốt tại thời điểm sự kiện
//! (không suy lúc giao từ vai trò hiện tại); sổ đó sở hữu giao
//! trước khi hiển thị nội dung ở lần kết nối kế tiếp và ack đã
//! xóa cache. Module này không đổi hành vi/API vì đích đó.
//!
//! # Điểm chưa chốt, đóng fail-closed chờ Smith
//!
//! Các điểm sau **chưa** phải quyết định sản phẩm đã thống nhất; module
//! chọn hướng đóng và ghi rõ tại đây để Smith chốt:
//!
//! - Chủ cũ sau commit chuyển chủ bị loại khỏi space (`member = None`),
//!   không tự thành thành viên.
//! - Thành viên rời trong lúc chờ chuyển chủ do đóng tài khoản: pha giữ
//!   tới deadline 7 ngày, commit không thực hiện được, hết hạn thì xóa
//!   theo nguyên nhân `TransferTimeout`, không khôi phục.
//! - Yêu cầu xóa hủy chuyển chủ tự nguyện đang chờ/đang chép và dọn đích;
//!   thành viên yêu cầu xóa trong lúc chờ chuyển chủ do đóng tài khoản
//!   bị từ chối.
//! - Chuyển chủ chỉ khi trạng thái hiệu lực `Active` (bảng quyền
//!   [`crate::permission::Action::TransferOwnership`]).
//! - Yêu cầu xóa offline nộp sau ([`PendingLocalDeleteRequest`]) đòi hàng
//!   rào nền (`base_policy_version`/`base_epoch`) còn bằng hiện tại, cộng
//!   xét quyền và xác thực lại tại thời điểm nộp.
//! - Nhật ký kiểm toán giữ tới khi `Deleted` mới có hiệu ứng xóa nhật ký;
//!   quota chỉ giải phóng ở `Deleted`. Đích tiêu thụ của hiệu ứng
//!   `Audit` và cặp `Audit(SpaceDeleted)` + `DeleteAuditLog` là
//!   aggregate sổ nhật ký [`crate::space_audit_log::SpaceAuditLog`]
//!   (§11): append/đóng sổ trong cùng giao dịch với chuyển trạng thái
//!   `Applied` phát hiệu ứng đó, khẳng định chỉ mint từ kết cục đó;
//!   `observe_time`/`confirm_provider_deletion`/`confirm_source_deletion`
//!   không mang `LifecycleOperationId` nên tầng gọi mint đúng một
//!   định danh nguồn cho giao dịch `Applied` phát audit đó (`NoChange`
//!   không mint/không tiêu hao), trừ `Audit(SourceDeletionConfirmed)`/
//!   `Audit(SourceDeletionFailed)` sau `Deleted` không tiêu thụ vào sổ
//!   space (không mint/không append, `Notify`/hủy token vẫn thực thi;
//!   xem doc [`crate::space_audit_log`]).
//! - Đích tiêu thụ hiệu ứng quota vòng đời là sổ quota lưu trữ
//!   [`crate::quota_ledger::AccountQuotaLedger`]: `ReleaseQuota` ở
//!   `Deleted` mint khẳng định giải phóng `SpaceDeleted` cho sổ chủ
//!   hiện tại (mọi mục `Used` của space giải phóng một lần kèm
//!   marker, `Reserved`/`MigrationHeld` không đụng), và
//!   `TransferQuotaAccounting` ở commit chuyển chủ mint
//!   [`crate::quota_ledger::VerifiedQuotaTransferAssertion`] chuyển
//!   hạch toán giữa sổ chủ cũ/chủ mới trong cùng giao dịch (mục
//!   `Released` ở lại sổ cũ tombstone, không xét `limit`/trần phía
//!   nhận, còn `Reserved`/`MigrationHeld` của space thì từ chối).
//!   Khẳng định chỉ mint từ kết cục `Applied` + hiệu ứng quota đúng
//!   loại của chính giao dịch đó; hành vi/API vòng đời không đổi ở
//!   phần này.
//! - Vượt hạn mức sau chuyển chủ gồm cả số space sở hữu lẫn dung lượng;
//!   cả hai đều vẫn commit rồi khóa `CloudQuotaOrPolicy` với hạn xử lý
//!   7 ngày, quá hạn vẫn khóa, không tự xóa.
//! - Sẵn sàng cloud của người nhận là `Unknown`/chưa kết nối/không rõ
//!   dung lượng thì không bắt đầu chép.
//! - Space hết hạn chờ gia hạn: thành viên bị chặn xem/ghi, chủ vẫn ghi
//!   được theo bảng quyền nền và epoch **không** tự xoay khi hết hạn/gia
//!   hạn (điểm tạm, chờ Smith chốt; domain không tự xoay epoch ở đây).
//! - Token giữ riêng là **nghĩa vụ độc lập với pha** ([`RetainedToken`]
//!   theo mục đích: chép chuyển chủ, xóa nguồn, xóa provider), kèm
//!   `pending_source_deletion` tồn tại qua mọi pha đạt được sau commit
//!   (kể cả `Deleted`). Token chỉ hủy khi nghĩa vụ của nó xong: xóa nguồn
//!   xác nhận xong, hoặc xóa provider hoàn tất cho token xóa space. Qua
//!   mốc `until` vòng đời **không** tự hủy token và không tự bỏ tác vụ:
//!   quan hệ hạn giữ token chuyển chủ 7 ngày với tác vụ xóa nền/email
//!   30 ngày (R9) và hành vi abandon khi hết hạn giữ thuộc cơ chế
//!   [`crate::account_closure`] sở hữu (kết thúc tác vụ, hủy token/email
//!   đã giữ, không tuyên bố `Deleted` khi abandon). Mốc xóa nền
//!   hoàn tất tối đa 30 ngày từ `closed_at`, không gia hạn, đã chốt
//!   CTO-CLOSE-01. Khi
//!   xóa nguồn chưa xong, thành viên mới không tham gia và commit
//!   chuyển chủ thứ hai bị chặn fail-closed
//!   để nghĩa vụ cũ không bị ghi đè (hàng đợi nhiều nghĩa vụ chờ Smith).
//! - Khóa bảo mật đặt trong lúc chờ/đang chép chuyển chủ do đóng tài
//!   khoản là ngõ cụt fail-closed: chép/commit bị chặn, thành viên không
//!   gỡ được, chủ cũ đã đóng tài khoản nên không còn ảnh chụp chủ hợp lệ
//!   để gỡ; đường gỡ hệ thống bằng bằng chứng **chờ Smith**, domain không
//!   tự đoán. Hết deadline 7 ngày vẫn timeout xóa như thường.
//! - Commit chuyển chủ xóa điều kiện gắn chủ cũ (khóa cloud/quota thường,
//!   vượt hạn mức cũ, hết hạn chờ gia hạn) theo bằng chứng đích của người
//!   nhận; hạn hết hạn mới của space sau commit do tầng gọi đặt lại cùng
//!   giao dịch, chờ Smith chốt chính sách gia hạn khi chuyển chủ.
//! - Tiến độ/lỗi provider lặp lại cùng tiến độ là `NoChange` không phát
//!   lại audit/thông báo; tiến độ hoặc loại lỗi thật sự đổi mới phát.
//!   Tầng gọi vẫn phải rate-limit việc nộp bằng chứng provider và thực
//!   thi audit/thông báo để dãy bằng chứng đổi liên tục không thành spam.
//! - Các ô quyền mà [`crate::permission::authorize`] đóng fail-closed
//!   chờ Smith được thừa hưởng nguyên trạng, không nới ở module này.
//!
//!
//! Liên aggregate chuyển cloud FR-12
//! ([`crate::space_cloud_migration::SpaceCloudStorage`]): bắt đầu/
//! commit chuyển cloud đòi pha `Open` + trạng thái hiệu lực
//! `Active` hoặc `Locked(Cloud)` nguồn còn phục vụ, khóa bảo mật/
//! hết hạn/vượt hạn mức/chuyển chủ/xóa chặn; khi `write_freeze`
//! của aggregate chuyển bật, tầng gọi đóng băng chuyển chủ/xóa
//! space/đổi cấu hình/thành viên. Commit chuyển chủ của vòng đời
//! khi aggregate chuyển đang `Idle` phải quan sát qua
//! `observe_ownership_transfer_commit` trong cùng giao dịch để đổi
//! chủ + con trỏ đích, không audit/thông báo trùng; epoch/
//! `policy_version` đổi giữa lần chuyển làm khẳng định lệch hàng
//! rào bị từ chối, đường thoát hủy + dọn + bắt đầu lại.
//! ```compile_fail
//! use duovault_domain::lifecycle::SpaceLifecycle;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<SpaceLifecycle>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::lifecycle::SpaceLifecycleRecord;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<SpaceLifecycleRecord>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::lifecycle::LifecycleSnapshot;
//! let _snapshot = LifecycleSnapshot::default();
//! ```
//!
//! # Tripwire visibility `rehydrate`/`from_storage` đã thu hẹp
//!
//! `SpaceLifecycleRecord::from_storage` (arity 18),
//! `SpaceLifecycle::rehydrate` (arity 3)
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
//! use duovault_domain::lifecycle::SpaceLifecycleRecord;
//! let _ = SpaceLifecycleRecord::from_storage(
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(),
//! );
//! ```
//!
//! ```compile_fail
//! use duovault_domain::lifecycle::SpaceLifecycle;
//! let _ = SpaceLifecycle::rehydrate(todo!(), todo!(), todo!());
//! ```

use std::fmt;

use thiserror::Error;

use crate::ids::{
    AccountId, DeviceId, LifecycleOperationId, SpaceConfigOperationId, SpaceId, TransferId,
};
use crate::invite::UnixSeconds;
use crate::lease::{AccountState, DeviceState, MembershipState, PolicyVersion};
use crate::permission::{Action, DeviceContext, MemberPermissions, authorize};
use crate::quota::{ByteCount, OwnershipAdmission, OwnershipSource, ownership_admission};
use crate::sensitive_action::{
    AccountRestriction, SensitiveAction, SensitiveActionDenial, check_restriction_at_consume,
    lifecycle_restriction_action,
};
use crate::space::{Epoch, Role};
use crate::space_audit_log::{
    SpaceAuditActor, SpaceAuditKind, SpaceAuditLog, SpaceAuditLogError, SpaceAuditSource,
    VerifiedSpaceAuditAppendAssertion,
};
use crate::space_config::{ConfigureAuthorizationEvidence, SpaceConfig};
use crate::status::{LockReason, SpaceStatus, effective_status};

/// Thời gian khôi phục sau yêu cầu xóa ở chế độ giữ 24 giờ (FR-14, đã chốt).
pub const RECOVERY_HOLD_SECS: i64 = 24 * 60 * 60;
/// Hạn chờ chuyển chủ khi chủ đóng tài khoản (FR-15, đã chốt).
pub const ACCOUNT_CLOSURE_TRANSFER_SECS: i64 = 7 * 24 * 60 * 60;
/// Hạn xử lý vượt hạn mức sau khi nhận chuyển chủ (FR-15, đã chốt).
pub const OVER_LIMIT_RESOLVE_SECS: i64 = 7 * 24 * 60 * 60;
/// Mốc giữ token/email cho tác vụ xóa nền sau đóng tài khoản (R9, 30
/// ngày): alias của [`crate::cto_policy::ACCOUNT_CLOSURE_DELETION_SECS`]
/// (CTO-CLOSE-01, một nguồn hằng số ở [`crate::cto_policy`]). Quan hệ
/// với hạn chuyển chủ 7 ngày và hành vi abandon khi qua mốc này thuộc
/// cơ chế [`crate::account_closure`] sở hữu; mốc xóa nền hoàn tất tối
/// đa 30 ngày tính từ `closed_at`, không gia hạn, đã chốt
/// CTO-CLOSE-01.
pub const BACKGROUND_DELETION_RETENTION_SECS: i64 =
    crate::cto_policy::ACCOUNT_CLOSURE_DELETION_SECS;

const PUBLIC_CODE: &str = "space.lifecycle_not_available";

/// Chế độ xóa của space (FR-14): xóa ngay hoặc giữ 24 giờ để chủ khôi phục.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeleteMode {
    Immediate,
    Recovery24h,
}

/// Nguyên nhân dẫn tới xóa space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeleteCause {
    /// Người dùng yêu cầu xóa (FR-14).
    Requested,
    /// Space hết hạn và hành vi hết hạn là xóa.
    SpaceExpiry,
    /// Chủ đóng tài khoản và chọn xóa space (có hoặc không có thành viên,
    /// kể cả từ recovery hold): xóa ngay không hold (AC-16).
    AccountClosureDelete,
    /// Chờ chuyển chủ do đóng tài khoản quá 7 ngày (FR-15): xóa, không
    /// khôi phục được.
    TransferTimeout,
}

/// Ai yêu cầu xóa.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeleteRequester {
    Owner,
    Member,
    System,
}

/// Nguồn gốc một lần chuyển chủ (FR-15).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransferOrigin {
    /// Chủ tự nguyện chuyển khi còn hoạt động: chờ không hạn, hủy được.
    Voluntary,
    /// Chủ đóng tài khoản: chờ tối đa 7 ngày, không hủy được.
    AccountClosure,
}

/// Một lần chuyển chủ đang diễn ra. Không chứa token/bí mật nào.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Transfer {
    pub id: TransferId,
    pub from_owner: AccountId,
    pub to_member: AccountId,
    pub requested_at: UnixSeconds,
}

/// Tiến độ xóa ở provider: tổng và phần đã xóa đều đơn điệu không lùi.
/// Tổng chỉ được sửa **tăng** (provider phát hiện thêm mục phải xóa);
/// thu tổng xuống để phần chưa xóa biến mất bị từ chối.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProviderProgress {
    pub total: ByteCount,
    pub deleted: ByteCount,
}

/// Vượt hạn mức sau chuyển chủ: khóa cloud/quota, hạn xử lý 7 ngày, quá
/// hạn vẫn khóa và giữ dữ liệu (FR-15).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct OverLimit {
    pub since: UnixSeconds,
    pub resolve_by: UnixSeconds,
    /// Đã ghi nhận quá hạn xử lý hay chưa (để `observe_time` idempotent).
    pub overdue_noted: bool,
}

/// Pha vòng đời của space. Điều kiện nền (khóa, vượt hạn mức, hết hạn)
/// nằm ngoài pha và vẫn được giữ khi bị pha che.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LifecyclePhase {
    /// Bình thường: có thành viên là `Active`, chưa có là `DraftOrInvited`.
    Open,
    /// Trong 24 giờ khôi phục sau yêu cầu xóa (FR-14).
    RecoveryHold {
        cause: DeleteCause,
        requested_by: DeleteRequester,
        requested_at: UnixSeconds,
        deadline: UnixSeconds,
        member_present_at_request: bool,
    },
    /// Đã chặn quyền, chờ provider xác nhận xóa xong.
    DeletePendingProvider {
        cause: DeleteCause,
        requested_by: DeleteRequester,
        provider_progress: Option<ProviderProgress>,
        definitive_failure: bool,
    },
    /// Đã xóa xong, terminal.
    Deleted {
        cause: DeleteCause,
        deleted_at: UnixSeconds,
    },
    /// Chuyển chủ tự nguyện đang chờ người nhận sẵn sàng: không hạn,
    /// không đổi trạng thái nền.
    TransferWaiting { transfer: Transfer },
    /// Đang chép dữ liệu sang cloud người nhận: trạng thái nền giữ
    /// nguyên (tự nguyện) hoặc `TransferPending` (đóng tài khoản), ghi
    /// bị đóng băng qua [`SpaceLifecycle::authorize_action`].
    /// `closure_deadline` chỉ có ở nguồn đóng tài khoản và giữ nguyên
    /// deadline 7 ngày trong lúc chép.
    TransferCopying {
        transfer: Transfer,
        origin: TransferOrigin,
        copy_started_at: UnixSeconds,
        closure_deadline: Option<UnixSeconds>,
        /// Tổng dung lượng phải chép, chốt từ bằng chứng sẵn sàng lúc bắt
        /// đầu chép; ghi bị đóng băng nên tổng này không đổi và bản kiểm
        /// chứng tại commit phải đối chiếu đúng tổng này.
        required_copy_total: ByteCount,
    },
    /// Chủ đã đóng tài khoản, chờ chuyển chủ tối đa 7 ngày (FR-15).
    TransferPendingClosure {
        transfer: Transfer,
        deadline: UnixSeconds,
    },
}

/// Ảnh chụp thẩm quyền tại thời điểm xét, do tầng gọi đọc từ CSDL/server
/// trong cùng giao dịch/CAS. Không mang trạng thái hiệu lực: aggregate tự
/// tính lại. `expected_owner`/`expected_member` là chủ/thành viên tầng
/// gọi độc lập kỳ vọng, đối chiếu với aggregate; lệch là fail-closed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LifecycleSnapshot {
    pub space_id: SpaceId,
    pub actor: AccountId,
    pub device_id: DeviceId,
    pub account: AccountState,
    pub membership: MembershipState,
    pub member_permissions: MemberPermissions,
    pub device: DeviceState,
    pub expected_owner: AccountId,
    pub expected_member: Option<AccountId>,
    pub epoch: Epoch,
    pub policy_version: PolicyVersion,
    /// Hạn chế tài khoản của **actor** tại thời điểm xét: tầng gọi
    /// suy trong cùng giao dịch từ aggregate đổi email (chờ đổi email
    /// mất email cũ + trục thiết bị khởi tạo) và aggregate khóa tài
    /// khoản, **cấm chép từ request** và cấm mặc định
    /// [`AccountRestriction::None`] khi không suy được (khi đó là
    /// [`AccountRestriction::Unknown`], fail-closed tại điểm tiêu
    /// thụ). Chỉ thực thi tại các điểm tiêu thụ đã liệt kê —
    /// `check_sensitive` của vòng đời cho xóa space/đóng tài khoản/
    /// chuyển chủ/đổi chế độ xóa, gỡ khóa bảo mật khi hạn chế là
    /// `Unknown` (chỉ cấp cao nhất; Pending/Locked vẫn inert cho
    /// kind này), khôi phục **loại thành viên**
    /// ([`SpaceLifecycle::recover`] khi yêu cầu xóa không phải của
    /// chủ và thành viên còn đó: xét như thu hồi thành viên, lớp
    /// phòng thủ), thu hồi thành viên ([`crate::membership`]), xóa
    /// tệp thường ([`crate::item_deletion`]) — và **inert** ở mọi
    /// nơi khác: cấm xét trường này trong `validate_snapshot`/
    /// [`SpaceLifecycle::authorize_action`] hay bất kỳ cổng quyền
    /// nào, để đường rời/khôi phục giữ thành viên/hoàn tất tham gia
    /// không bị blanket chặn. Không vào bản ghi/`rehydrate`/hàng rào
    /// kỳ vọng: hạn chế là trạng thái tài khoản hiện tại, không phải
    /// trạng thái space.
    pub restriction: AccountRestriction,
}

/// Loại thao tác nhạy cảm cần xác thực lại. Một lần xác thực lại chỉ dùng
/// cho đúng một thao tác ([`SensitiveOperationEvidence::operation_id`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SensitiveOperationKind {
    DeleteSpace,
    Recover,
    TransferOwnership,
    BeginTransferCopy,
    CommitTransfer,
    AccountClosureTransfer,
    CloseAccountDeleteSpace,
    ChangeDeleteMode,
    ExtendSpace,
    ClearSecurityLock,
    ClearCloudLock,
    ResolveOverLimit,
}

/// Biên nhận gắn kết xác thực lại, gắn chặt chủ thể/thiết bị/space/thao
/// tác, chỉ hiệu lực trong cửa sổ `observed_at <= now < valid_until`.
///
/// Nguồn sự thật về yêu cầu bảo đảm §4.4 (thiết bị tin cậy/máy chính,
/// phương thức xác thực lại, cửa sổ tươi) là cổng
/// [`crate::sensitive_action`]; kiểu này chỉ là **biên nhận gắn kết**
/// được mint bằng cách tiêu hao grant của cổng đó
/// ([`crate::sensitive_action::SensitiveActionGrant::into_lifecycle_evidence`])
/// cho các thao tác chồng lấp. Tự thân biên nhận **không** chứng minh
/// mức xác thực lại, phương thức hay độ tin cậy thiết bị nào. Rủi ro tồn
/// dư đã ghi: các trường còn `pub` nên tầng gọi vẫn dựng trực tiếp được;
/// bất biến tầng gọi trong [`crate`] cấm điều đó, và thu hẹp visibility
/// là refactor riêng, không đổi hành vi module này.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SensitiveOperationEvidence {
    pub actor: AccountId,
    pub device_id: DeviceId,
    pub space_id: SpaceId,
    pub operation_id: LifecycleOperationId,
    pub kind: SensitiveOperationKind,
    pub observed_at: UnixSeconds,
    pub valid_until: UnixSeconds,
}

/// Trạng thái sẵn sàng cloud của người nhận chuyển chủ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecipientCloudReadiness {
    /// Đã kết nối và biết dung lượng trống; chỉ sẵn sàng thật khi
    /// `available >= required`.
    Ready {
        available: ByteCount,
        required: ByteCount,
    },
    NotConnected,
    CapacityUnknown,
    CapacityInsufficient,
    /// Không khẳng định được. Fail-closed: không bắt đầu chép.
    Unknown,
}

/// Bằng chứng sẵn sàng cloud của người nhận, gắn space + người nhận.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RecipientCloudReadinessEvidence {
    pub space_id: SpaceId,
    pub recipient: AccountId,
    pub state: RecipientCloudReadiness,
    pub observed_at: UnixSeconds,
    pub valid_until: UnixSeconds,
}

/// Bằng chứng dung lượng của người nhận sau khi nhận space, để xét vượt
/// hạn mức dung lượng tại commit (vẫn commit rồi khóa, FR-15).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RecipientCapacityEvidence {
    pub space_id: SpaceId,
    pub recipient: AccountId,
    pub used_after: ByteCount,
    pub limit: ByteCount,
    pub observed_at: UnixSeconds,
    pub valid_until: UnixSeconds,
}

/// Bằng chứng số space người nhận đang sở hữu **trước** chuyển chủ, gắn
/// space + người nhận, trong cửa sổ hiệu lực bị trần độ dài
/// [`crate::cto_policy::SYSTEM_EVIDENCE_WINDOW_SECS`] 900 giây (xem
/// doc module). Tầng gọi
/// phải khóa hàng quota của người nhận và tính lại trong cùng giao dịch
/// commit, không dùng số đếm trần từ request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RecipientOwnershipEvidence {
    pub space_id: SpaceId,
    pub recipient: AccountId,
    pub owned_spaces_before_transfer: u32,
    pub max_owned_spaces: u32,
    pub observed_at: UnixSeconds,
    pub valid_until: UnixSeconds,
}

/// Bằng chứng kiểm chứng bản chép chuyển chủ. `Complete` đòi
/// `verified == total` (tổng 0 hợp lệ: space rỗng) và đích còn kết nối.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CopyVerification {
    Complete {
        space_id: SpaceId,
        transfer_id: TransferId,
        total: ByteCount,
        verified: ByteCount,
        destination_still_connected: bool,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    },
    Incomplete {
        space_id: SpaceId,
        transfer_id: TransferId,
        total: ByteCount,
        verified: ByteCount,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    },
    Unknown {
        space_id: SpaceId,
        transfer_id: TransferId,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    },
}

/// Kết quả một lần provider báo cáo xóa.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProviderDeletionOutcome {
    Progress,
    Complete,
    TemporaryFailure,
    /// Lỗi vĩnh viễn: ở lại chờ xóa, gắn cờ, báo tự xóa thủ công, không
    /// bao giờ tự thành `Deleted` trong domain.
    DefinitiveFailure,
}

/// Bằng chứng tiến độ xóa ở provider, gắn space.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ProviderDeletionEvidence {
    pub space_id: SpaceId,
    pub total: ByteCount,
    pub deleted: ByteCount,
    pub outcome: ProviderDeletionOutcome,
    pub observed_at: UnixSeconds,
    pub valid_until: UnixSeconds,
}

/// Hành vi khi space hết hạn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExpiryBehavior {
    /// Ngừng quyền thành viên, chờ chủ gia hạn.
    CeaseAccess,
    /// Xóa space theo cơ chế xóa của space (FR-14).
    DeleteSpace,
}

/// Bằng chứng space đã tới hạn, gắn space.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExpiryEvidence {
    pub space_id: SpaceId,
    pub deadline: UnixSeconds,
    pub behavior: ExpiryBehavior,
    pub observed_at: UnixSeconds,
    pub valid_until: UnixSeconds,
}

/// Bằng chứng chủ hiện tại đã về trong hạn mức (cả số space lẫn dung
/// lượng), để gỡ vượt hạn mức kể cả sau hạn xử lý 7 ngày.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct WithinLimitEvidence {
    pub space_id: SpaceId,
    pub owner: AccountId,
    pub owned_spaces: u32,
    pub max_owned_spaces: u32,
    pub used: ByteCount,
    pub limit: ByteCount,
    pub observed_at: UnixSeconds,
    pub valid_until: UnixSeconds,
}

/// Trạng thái cloud/chính sách của chủ theo bằng chứng hệ thống.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CloudPolicyState {
    Locked,
    Restored,
    Unknown,
}

/// Bằng chứng khóa/gỡ khóa cloud-quota-chính sách, gắn space + chủ.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CloudPolicyEvidence {
    pub space_id: SpaceId,
    pub owner: AccountId,
    pub state: CloudPolicyState,
    pub observed_at: UnixSeconds,
    pub valid_until: UnixSeconds,
}

/// Kết quả xóa dữ liệu nguồn sau khi commit chuyển chủ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SourceDeletionOutcome {
    Complete,
    Failed,
    Unknown,
}

/// Bằng chứng xóa nguồn sau chuyển chủ, gắn space + lần chuyển.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SourceDeletionEvidence {
    pub space_id: SpaceId,
    pub transfer_id: TransferId,
    pub outcome: SourceDeletionOutcome,
    pub observed_at: UnixSeconds,
    pub valid_until: UnixSeconds,
}

/// Loại sự kiện vòng đời cho nhật ký kiểm toán và thông báo. Không mang
/// nội dung, tên tệp hay địa chỉ liên lạc.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LifecycleEventKind {
    DeleteRequested,
    SpaceRecovered,
    ProviderDeletionStarted,
    ProviderDeletionProgress,
    ProviderDeletionFailed,
    SpaceDeleted,
    TransferRequested,
    TransferCancelled,
    TransferCopyStarted,
    TransferCommitted,
    TransferTimedOut,
    SourceDeletionConfirmed,
    SourceDeletionFailed,
    AccountClosureTransferStarted,
    AccountClosedDeletingSpace,
    SpaceExpiredAccessCeased,
    SpaceExtended,
    OverLimitStarted,
    OverLimitResolved,
    OverLimitOverdue,
    SecurityLockSet,
    SecurityLockCleared,
    CloudLockSet,
    CloudLockCleared,
    MemberJoined,
    MemberDeparted,
    DeleteModeChanged,
}

/// Đối tượng nhận thông báo, theo vai trò tại thời điểm sự kiện.
/// Đích tiêu thụ giao push/email là sổ
/// [`crate::notification_delivery::NotificationDelivery`]: tầng gọi
/// chốt người nhận cụ thể lúc sự kiện, mỗi người nhận × kênh một
/// bản ghi giao. `Debug` bị che như mọi kiểu mang định danh trong
/// module.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum NotifyTarget {
    Owner,
    Member,
    FormerOwner,
    /// Chủ (cũ) đã đóng tài khoản: chỉ còn kênh email đã đăng ký của
    /// đúng tài khoản này (địa chỉ do tầng gọi giữ, không nằm trong
    /// domain). Mang định danh để hai chủ cũ đã đóng khác nhau — ví dụ
    /// chủ mới đóng-chọn-xóa trong lúc xóa nguồn của chủ trước còn chờ —
    /// không thành hai thông báo giống hệt không phân biệt được.
    FormerOwnerEmail(AccountId),
    FormerMember,
}

/// Bảng đóng đích thông báo vòng đời theo loại sự kiện (H4): nguồn
/// sự thật duy nhất cho cả phát hiệu ứng phía cựu người nhận lẫn
/// đối chiếu enqueue/rehydrate ở
/// [`crate::notification_delivery`]. Chủ/thành viên **hiện tại**
/// nhận mọi loại; cựu người nhận chỉ đúng các dòng liệt kê đóng:
///
/// - `FormerMember`: **không** loại nào (0/27) — chưa có dòng bảng
///   quy tắc đóng nào được ban hành cho cựu thành viên, mặc định
///   H4 là không gửi; gửi thủ công sau này phải đi kind/nguồn
///   riêng với ID một lần, không nối vào bảng này.
/// - `FormerOwner`: đúng 3 loại kết quả chuyển chủ/xóa nguồn.
/// - `FormerOwnerEmail(_)`: đúng 9 loại đóng tài khoản/chuyển
///   chủ/xóa space liệt kê dưới.
///
/// Match exhaustive từng cặp, không wildcard-allow: thêm
/// [`LifecycleEventKind`] mới buộc xét tường minh ở mọi đích.
pub(crate) const fn notify_target_event_allowed(
    target: NotifyTarget,
    kind: LifecycleEventKind,
) -> bool {
    match (target, kind) {
        (NotifyTarget::Owner, LifecycleEventKind::DeleteRequested)
        | (NotifyTarget::Owner, LifecycleEventKind::SpaceRecovered)
        | (NotifyTarget::Owner, LifecycleEventKind::ProviderDeletionStarted)
        | (NotifyTarget::Owner, LifecycleEventKind::ProviderDeletionProgress)
        | (NotifyTarget::Owner, LifecycleEventKind::ProviderDeletionFailed)
        | (NotifyTarget::Owner, LifecycleEventKind::SpaceDeleted)
        | (NotifyTarget::Owner, LifecycleEventKind::TransferRequested)
        | (NotifyTarget::Owner, LifecycleEventKind::TransferCancelled)
        | (NotifyTarget::Owner, LifecycleEventKind::TransferCopyStarted)
        | (NotifyTarget::Owner, LifecycleEventKind::TransferCommitted)
        | (NotifyTarget::Owner, LifecycleEventKind::TransferTimedOut)
        | (NotifyTarget::Owner, LifecycleEventKind::SourceDeletionConfirmed)
        | (NotifyTarget::Owner, LifecycleEventKind::SourceDeletionFailed)
        | (NotifyTarget::Owner, LifecycleEventKind::AccountClosureTransferStarted)
        | (NotifyTarget::Owner, LifecycleEventKind::AccountClosedDeletingSpace)
        | (NotifyTarget::Owner, LifecycleEventKind::SpaceExpiredAccessCeased)
        | (NotifyTarget::Owner, LifecycleEventKind::SpaceExtended)
        | (NotifyTarget::Owner, LifecycleEventKind::OverLimitStarted)
        | (NotifyTarget::Owner, LifecycleEventKind::OverLimitResolved)
        | (NotifyTarget::Owner, LifecycleEventKind::OverLimitOverdue)
        | (NotifyTarget::Owner, LifecycleEventKind::SecurityLockSet)
        | (NotifyTarget::Owner, LifecycleEventKind::SecurityLockCleared)
        | (NotifyTarget::Owner, LifecycleEventKind::CloudLockSet)
        | (NotifyTarget::Owner, LifecycleEventKind::CloudLockCleared)
        | (NotifyTarget::Owner, LifecycleEventKind::MemberJoined)
        | (NotifyTarget::Owner, LifecycleEventKind::MemberDeparted)
        | (NotifyTarget::Owner, LifecycleEventKind::DeleteModeChanged)
        | (NotifyTarget::Member, LifecycleEventKind::DeleteRequested)
        | (NotifyTarget::Member, LifecycleEventKind::SpaceRecovered)
        | (NotifyTarget::Member, LifecycleEventKind::ProviderDeletionStarted)
        | (NotifyTarget::Member, LifecycleEventKind::ProviderDeletionProgress)
        | (NotifyTarget::Member, LifecycleEventKind::ProviderDeletionFailed)
        | (NotifyTarget::Member, LifecycleEventKind::SpaceDeleted)
        | (NotifyTarget::Member, LifecycleEventKind::TransferRequested)
        | (NotifyTarget::Member, LifecycleEventKind::TransferCancelled)
        | (NotifyTarget::Member, LifecycleEventKind::TransferCopyStarted)
        | (NotifyTarget::Member, LifecycleEventKind::TransferCommitted)
        | (NotifyTarget::Member, LifecycleEventKind::TransferTimedOut)
        | (NotifyTarget::Member, LifecycleEventKind::SourceDeletionConfirmed)
        | (NotifyTarget::Member, LifecycleEventKind::SourceDeletionFailed)
        | (NotifyTarget::Member, LifecycleEventKind::AccountClosureTransferStarted)
        | (NotifyTarget::Member, LifecycleEventKind::AccountClosedDeletingSpace)
        | (NotifyTarget::Member, LifecycleEventKind::SpaceExpiredAccessCeased)
        | (NotifyTarget::Member, LifecycleEventKind::SpaceExtended)
        | (NotifyTarget::Member, LifecycleEventKind::OverLimitStarted)
        | (NotifyTarget::Member, LifecycleEventKind::OverLimitResolved)
        | (NotifyTarget::Member, LifecycleEventKind::OverLimitOverdue)
        | (NotifyTarget::Member, LifecycleEventKind::SecurityLockSet)
        | (NotifyTarget::Member, LifecycleEventKind::SecurityLockCleared)
        | (NotifyTarget::Member, LifecycleEventKind::CloudLockSet)
        | (NotifyTarget::Member, LifecycleEventKind::CloudLockCleared)
        | (NotifyTarget::Member, LifecycleEventKind::MemberJoined)
        | (NotifyTarget::Member, LifecycleEventKind::MemberDeparted)
        | (NotifyTarget::Member, LifecycleEventKind::DeleteModeChanged) => true,
        (NotifyTarget::FormerOwner, LifecycleEventKind::TransferCommitted)
        | (NotifyTarget::FormerOwner, LifecycleEventKind::SourceDeletionConfirmed)
        | (NotifyTarget::FormerOwner, LifecycleEventKind::SourceDeletionFailed) => true,
        (NotifyTarget::FormerOwner, LifecycleEventKind::DeleteRequested)
        | (NotifyTarget::FormerOwner, LifecycleEventKind::SpaceRecovered)
        | (NotifyTarget::FormerOwner, LifecycleEventKind::ProviderDeletionStarted)
        | (NotifyTarget::FormerOwner, LifecycleEventKind::ProviderDeletionProgress)
        | (NotifyTarget::FormerOwner, LifecycleEventKind::ProviderDeletionFailed)
        | (NotifyTarget::FormerOwner, LifecycleEventKind::SpaceDeleted)
        | (NotifyTarget::FormerOwner, LifecycleEventKind::TransferRequested)
        | (NotifyTarget::FormerOwner, LifecycleEventKind::TransferCancelled)
        | (NotifyTarget::FormerOwner, LifecycleEventKind::TransferCopyStarted)
        | (NotifyTarget::FormerOwner, LifecycleEventKind::TransferTimedOut)
        | (NotifyTarget::FormerOwner, LifecycleEventKind::AccountClosureTransferStarted)
        | (NotifyTarget::FormerOwner, LifecycleEventKind::AccountClosedDeletingSpace)
        | (NotifyTarget::FormerOwner, LifecycleEventKind::SpaceExpiredAccessCeased)
        | (NotifyTarget::FormerOwner, LifecycleEventKind::SpaceExtended)
        | (NotifyTarget::FormerOwner, LifecycleEventKind::OverLimitStarted)
        | (NotifyTarget::FormerOwner, LifecycleEventKind::OverLimitResolved)
        | (NotifyTarget::FormerOwner, LifecycleEventKind::OverLimitOverdue)
        | (NotifyTarget::FormerOwner, LifecycleEventKind::SecurityLockSet)
        | (NotifyTarget::FormerOwner, LifecycleEventKind::SecurityLockCleared)
        | (NotifyTarget::FormerOwner, LifecycleEventKind::CloudLockSet)
        | (NotifyTarget::FormerOwner, LifecycleEventKind::CloudLockCleared)
        | (NotifyTarget::FormerOwner, LifecycleEventKind::MemberJoined)
        | (NotifyTarget::FormerOwner, LifecycleEventKind::MemberDeparted)
        | (NotifyTarget::FormerOwner, LifecycleEventKind::DeleteModeChanged) => false,
        (NotifyTarget::FormerOwnerEmail(_), LifecycleEventKind::AccountClosedDeletingSpace)
        | (NotifyTarget::FormerOwnerEmail(_), LifecycleEventKind::AccountClosureTransferStarted)
        | (NotifyTarget::FormerOwnerEmail(_), LifecycleEventKind::TransferCopyStarted)
        | (NotifyTarget::FormerOwnerEmail(_), LifecycleEventKind::TransferCommitted)
        | (NotifyTarget::FormerOwnerEmail(_), LifecycleEventKind::TransferTimedOut)
        | (NotifyTarget::FormerOwnerEmail(_), LifecycleEventKind::SourceDeletionConfirmed)
        | (NotifyTarget::FormerOwnerEmail(_), LifecycleEventKind::SourceDeletionFailed)
        | (NotifyTarget::FormerOwnerEmail(_), LifecycleEventKind::ProviderDeletionFailed)
        | (NotifyTarget::FormerOwnerEmail(_), LifecycleEventKind::SpaceDeleted) => true,
        (NotifyTarget::FormerOwnerEmail(_), LifecycleEventKind::DeleteRequested)
        | (NotifyTarget::FormerOwnerEmail(_), LifecycleEventKind::SpaceRecovered)
        | (NotifyTarget::FormerOwnerEmail(_), LifecycleEventKind::ProviderDeletionStarted)
        | (NotifyTarget::FormerOwnerEmail(_), LifecycleEventKind::ProviderDeletionProgress)
        | (NotifyTarget::FormerOwnerEmail(_), LifecycleEventKind::TransferRequested)
        | (NotifyTarget::FormerOwnerEmail(_), LifecycleEventKind::TransferCancelled)
        | (NotifyTarget::FormerOwnerEmail(_), LifecycleEventKind::SpaceExpiredAccessCeased)
        | (NotifyTarget::FormerOwnerEmail(_), LifecycleEventKind::SpaceExtended)
        | (NotifyTarget::FormerOwnerEmail(_), LifecycleEventKind::OverLimitStarted)
        | (NotifyTarget::FormerOwnerEmail(_), LifecycleEventKind::OverLimitResolved)
        | (NotifyTarget::FormerOwnerEmail(_), LifecycleEventKind::OverLimitOverdue)
        | (NotifyTarget::FormerOwnerEmail(_), LifecycleEventKind::SecurityLockSet)
        | (NotifyTarget::FormerOwnerEmail(_), LifecycleEventKind::SecurityLockCleared)
        | (NotifyTarget::FormerOwnerEmail(_), LifecycleEventKind::CloudLockSet)
        | (NotifyTarget::FormerOwnerEmail(_), LifecycleEventKind::CloudLockCleared)
        | (NotifyTarget::FormerOwnerEmail(_), LifecycleEventKind::MemberJoined)
        | (NotifyTarget::FormerOwnerEmail(_), LifecycleEventKind::MemberDeparted)
        | (NotifyTarget::FormerOwnerEmail(_), LifecycleEventKind::DeleteModeChanged) => false,
        (NotifyTarget::FormerMember, LifecycleEventKind::DeleteRequested)
        | (NotifyTarget::FormerMember, LifecycleEventKind::SpaceRecovered)
        | (NotifyTarget::FormerMember, LifecycleEventKind::ProviderDeletionStarted)
        | (NotifyTarget::FormerMember, LifecycleEventKind::ProviderDeletionProgress)
        | (NotifyTarget::FormerMember, LifecycleEventKind::ProviderDeletionFailed)
        | (NotifyTarget::FormerMember, LifecycleEventKind::SpaceDeleted)
        | (NotifyTarget::FormerMember, LifecycleEventKind::TransferRequested)
        | (NotifyTarget::FormerMember, LifecycleEventKind::TransferCancelled)
        | (NotifyTarget::FormerMember, LifecycleEventKind::TransferCopyStarted)
        | (NotifyTarget::FormerMember, LifecycleEventKind::TransferCommitted)
        | (NotifyTarget::FormerMember, LifecycleEventKind::TransferTimedOut)
        | (NotifyTarget::FormerMember, LifecycleEventKind::SourceDeletionConfirmed)
        | (NotifyTarget::FormerMember, LifecycleEventKind::SourceDeletionFailed)
        | (NotifyTarget::FormerMember, LifecycleEventKind::AccountClosureTransferStarted)
        | (NotifyTarget::FormerMember, LifecycleEventKind::AccountClosedDeletingSpace)
        | (NotifyTarget::FormerMember, LifecycleEventKind::SpaceExpiredAccessCeased)
        | (NotifyTarget::FormerMember, LifecycleEventKind::SpaceExtended)
        | (NotifyTarget::FormerMember, LifecycleEventKind::OverLimitStarted)
        | (NotifyTarget::FormerMember, LifecycleEventKind::OverLimitResolved)
        | (NotifyTarget::FormerMember, LifecycleEventKind::OverLimitOverdue)
        | (NotifyTarget::FormerMember, LifecycleEventKind::SecurityLockSet)
        | (NotifyTarget::FormerMember, LifecycleEventKind::SecurityLockCleared)
        | (NotifyTarget::FormerMember, LifecycleEventKind::CloudLockSet)
        | (NotifyTarget::FormerMember, LifecycleEventKind::CloudLockCleared)
        | (NotifyTarget::FormerMember, LifecycleEventKind::MemberJoined)
        | (NotifyTarget::FormerMember, LifecycleEventKind::MemberDeparted)
        | (NotifyTarget::FormerMember, LifecycleEventKind::DeleteModeChanged) => false,
    }
}

/// Hiệu ứng tầng gọi phải thực thi đúng một lần sau chuyển trạng thái.
/// Enum đóng, không chứa nội dung/tên tệp/email/token.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LifecycleEffect {
    Audit(LifecycleEventKind),
    Notify {
        target: NotifyTarget,
        kind: LifecycleEventKind,
    },
    RevokeLeases,
    RevokeMemberLeases,
    RevokeAccountSessionsAndDevices,
    CancelInvites,
    RotateEpoch(Epoch),
    BeginProviderDeletion,
    CancelCopyAndCleanupDestination {
        transfer_id: TransferId,
    },
    DeleteSourceAfterTransfer {
        transfer_id: TransferId,
    },
    /// Giữ (hoặc cập nhật mục đích/mốc giữ của) token cloud giữ riêng
    /// theo cơ chế [`crate::account_closure`]/token-broker, tách khỏi
    /// tài khoản đã đóng.
    RetainToken {
        former_owner: AccountId,
        until: UnixSeconds,
        purpose: RetainedTokenPurpose,
    },
    /// Hủy đúng token của nghĩa vụ đã xong; không hủy token nghĩa vụ khác.
    DestroyRetainedToken {
        former_owner: AccountId,
        purpose: RetainedTokenPurpose,
    },
    /// Chuyển hạch toán quota của space từ chủ cũ sang chủ mới trong cùng
    /// giao dịch commit (tầng gọi tính lại số space/dung lượng hai phía).
    TransferQuotaAccounting {
        from_owner: AccountId,
        to_owner: AccountId,
    },
    ClearDeviceCacheOnNextConnect,
    /// Chỉ phát ở `Deleted`.
    ReleaseQuota,
    /// Chỉ phát ở `Deleted`: nhật ký giữ tới khi xóa hoàn tất.
    DeleteAuditLog,
}

/// Kết cục một lần chuyển trạng thái.
#[derive(Clone, PartialEq, Eq)]
pub enum TransitionOutcome {
    Applied {
        effects: Vec<LifecycleEffect>,
    },
    /// Thử lại đúng thao tác đã áp dụng: không hiệu ứng mới.
    AlreadyApplied,
    /// Không có gì thay đổi (ví dụ quan sát thời gian chưa tới hạn, đặt
    /// khóa đã đặt, tiến độ provider không đổi).
    NoChange,
}

/// Loại thao tác vòng đời cho khóa idempotency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LifecycleOperationKind {
    RequestDelete,
    Recover,
    RequestTransfer,
    CancelTransfer,
    BeginTransferCopy,
    CommitTransfer,
    BeginAccountClosureTransfer,
    CloseAccountDeleteSpace,
    ObserveSpaceExpiry,
    ExtendSpace,
    ResolveOverLimit,
    SetSecurityLock,
    ClearSecurityLock,
    SetCloudLock,
    ClearCloudLock,
    MemberJoined,
    MemberDeparted,
    ChangeDeleteMode,
}

/// Tham số ngữ nghĩa của một thao tác, lưu cùng thao tác cuối để thử lại
/// cùng định danh nhưng khác tham số bị nhận là xung đột thay vì
/// `AlreadyApplied`. Bằng chứng xác thực lại/cửa sổ hiệu lực không nằm
/// trong fingerprint: thử lại được cấp bằng chứng tươi. Riêng
/// `Recover` loại thành viên ghi [`OperationParameters::Member`] của
/// thành viên bị loại (khôi phục giữ/không còn thành viên ghi `None`):
/// sau khi áp dụng pha/thành viên hiện tại không còn cho biết lần
/// khôi phục đó có loại ai không, fingerprint này là nguồn duy nhất
/// để thử lại exact kiểm lại hạn chế như thu hồi thành viên.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum OperationParameters {
    None,
    Transfer {
        transfer_id: TransferId,
    },
    Member {
        member: AccountId,
    },
    DeleteMode {
        mode: DeleteMode,
    },
    Extend {
        new_deadline: UnixSeconds,
    },
    Expiry {
        deadline: UnixSeconds,
        behavior: ExpiryBehavior,
    },
    CloudPolicy {
        state: CloudPolicyState,
    },
    BeginCopy {
        readiness: RecipientCloudReadiness,
    },
    Commit {
        transfer_id: TransferId,
        total: ByteCount,
        used_after: ByteCount,
        limit: ByteCount,
        owned_spaces_before_transfer: u32,
        max_owned_spaces: u32,
    },
    WithinLimit {
        owned_spaces: u32,
        max_owned_spaces: u32,
        used: ByteCount,
        limit: ByteCount,
    },
}

/// Kết cục đã ghi của thao tác cuối, để thử lại nhận đúng kết cục đó.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecordedOutcome {
    Applied,
    NoChange,
}

/// Thao tác cuối đã ghi, cho idempotency thử lại ngay sau nó. Tầng gọi
/// vẫn phải khử trùng lặp định danh vĩnh viễn (xem doc module, A-B-A).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LastOperation {
    pub id: LifecycleOperationId,
    pub kind: LifecycleOperationKind,
    /// `None` là thao tác hệ thống.
    pub actor: Option<AccountId>,
    pub parameters: OperationParameters,
    pub outcome: RecordedOutcome,
    pub resulting_policy_version: PolicyVersion,
}

/// Xóa nguồn sau commit còn chờ xác nhận; thất bại không rollback commit.
/// Nghĩa vụ này độc lập với pha: tồn tại qua xóa space/`Deleted` tới khi
/// xác nhận xong. Khi còn chờ, join và commit thứ hai bị chặn.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PendingSourceDeletion {
    pub transfer_id: TransferId,
    pub former_owner: AccountId,
    pub failure_noted: bool,
}

/// Mục đích giữ một token cloud riêng sau khi tài khoản chủ đóng.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum RetainedTokenPurpose {
    /// Chép dữ liệu trong hạn chờ chuyển chủ do đóng tài khoản.
    TransferCopy { transfer_id: TransferId },
    /// Xóa bản nguồn của chủ cũ sau commit chuyển chủ do đóng tài khoản.
    SourceDeletion { transfer_id: TransferId },
    /// Xóa space ở provider theo tác vụ xóa nền sau đóng tài khoản.
    ProviderDeletion,
}

/// Một nghĩa vụ giữ token, độc lập với pha vòng đời. `until` là mốc giữ
/// theo cơ chế [`crate::account_closure`] sở hữu; qua mốc vòng đời
/// không tự hủy (quan hệ 7/30 ngày và abandon thuộc cơ chế đó; mốc
/// xóa nền 30 ngày từ `closed_at` không gia hạn đã chốt
/// CTO-CLOSE-01, xem doc module). Token chỉ hủy khi nghĩa vụ của
/// chính nó hoàn tất.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RetainedToken {
    pub former_owner: AccountId,
    pub until: UnixSeconds,
    pub purpose: RetainedTokenPurpose,
}

impl RetainedToken {
    /// Hiệu ứng giữ token này, phát đúng một lần cùng chuyển trạng thái.
    fn retain_effect(self) -> LifecycleEffect {
        LifecycleEffect::RetainToken {
            former_owner: self.former_owner,
            until: self.until,
            purpose: self.purpose,
        }
    }

    /// Hiệu ứng hủy đúng token của nghĩa vụ đã xong.
    fn destroy_effect(self) -> LifecycleEffect {
        LifecycleEffect::DestroyRetainedToken {
            former_owner: self.former_owner,
            purpose: self.purpose,
        }
    }
}

/// Lỗi vòng đời phía server. Phân biệt lý do cho nội bộ; ra ngoài chỉ có
/// [`LifecycleError::public_code`] generic duy nhất, cấm đưa `Display`/
/// `Debug` ra API hay log.
#[derive(Clone, Copy, PartialEq, Eq, Error)]
pub enum LifecycleError {
    #[error("clock rollback")]
    ClockRollback,
    #[error("operation id conflict")]
    OperationConflict,
    #[error("snapshot mismatch")]
    SnapshotMismatch,
    #[error("account not active")]
    AccountNotActive,
    #[error("account state unknown")]
    AccountStateUnknown,
    #[error("membership mismatch")]
    MembershipMismatch,
    #[error("membership unknown")]
    MembershipUnknown,
    #[error("device unavailable")]
    DeviceUnavailable,
    #[error("device unknown")]
    DeviceUnknown,
    #[error("not authorized")]
    NotAuthorized,
    #[error("evidence mismatch")]
    EvidenceMismatch,
    #[error("evidence outside validity window")]
    EvidenceExpired,
    #[error("evidence window too long")]
    EvidenceWindowTooLong,
    #[error("invalid phase for operation")]
    InvalidPhase,
    #[error("deadline passed")]
    DeadlinePassed,
    #[error("deadline not reached")]
    DeadlineNotReached,
    #[error("counter or deadline overflow")]
    Overflow,
    #[error("invalid lifecycle record")]
    InvalidRecord,
    #[error("recipient cloud not ready")]
    ReadinessNotReady,
    #[error("copy verification incomplete")]
    CopyIncomplete,
    #[error("destination disconnected")]
    DestinationDisconnected,
    #[error("within-limit not proven")]
    WithinLimitNotProven,
    #[error("provider progress regression")]
    ProviderProgressRegression,
    /// Hạn chế tài khoản của actor chặn thao tác lúc tiêu thụ (Part
    /// B): phía khởi tạo chờ đổi email mất email cũ; khóa phòng thủ
    /// chặn các thao tác `InitiatorBlocked` còn khôi phục loại
    /// thành viên (phòng thủ như thu hồi) chỉ chặn phía khởi tạo.
    /// Không mutate, không tiêu hao định danh.
    #[error("account restricted")]
    AccountRestricted,
    /// Không suy được hạn chế tài khoản của actor: fail-closed tại
    /// điểm tiêu thụ, không mutate, không tiêu hao định danh.
    #[error("restriction unknown")]
    RestrictionUnknown,
}

impl LifecycleError {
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
    Transfer,
    ProviderProgress,
    OverLimit,
    LifecyclePhase,
    LifecycleSnapshot,
    SensitiveOperationEvidence,
    RecipientCloudReadinessEvidence,
    RecipientCapacityEvidence,
    CopyVerification,
    ProviderDeletionEvidence,
    ExpiryEvidence,
    WithinLimitEvidence,
    CloudPolicyEvidence,
    SourceDeletionEvidence,
    NotifyTarget,
    LifecycleEffect,
    TransitionOutcome,
    RecipientOwnershipEvidence,
    OperationParameters,
    LastOperation,
    PendingSourceDeletion,
    RetainedToken,
    LifecycleError,
    SpaceLifecycle,
    SpaceLifecycleRecord,
    ExpectedLifecycleBinding,
    PendingLocalDeleteRequest,
);

/// Kết quả chuyển chủ đồng bộ ô lời mời. Invite terminal vẫn mang
/// chủ lịch sử; audit phân biệt việc reject do chuyển chủ. Không Clone.
#[must_use]
pub struct OwnershipTransferWithInviteOutcome {
    transition: TransitionOutcome,
    terminal_invite: Option<crate::invite::Invite>,
    invite_audit: Option<crate::invite::OwnershipTransferInviteAuditKind>,
}

impl std::fmt::Debug for OwnershipTransferWithInviteOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OwnershipTransferWithInviteOutcome(..)")
    }
}

impl OwnershipTransferWithInviteOutcome {
    #[must_use]
    pub const fn transition(&self) -> &TransitionOutcome {
        &self.transition
    }

    #[must_use]
    pub fn into_parts(
        self,
    ) -> (
        TransitionOutcome,
        Option<crate::invite::Invite>,
        Option<crate::invite::OwnershipTransferInviteAuditKind>,
    ) {
        (self.transition, self.terminal_invite, self.invite_audit)
    }
}

/// Aggregate vòng đời của một space. Không `Clone`, không `Default`:
/// dựng tường minh khi tạo space hoặc `SpaceLifecycle::rehydrate` từ
/// bản ghi CSDL trong giao dịch của thao tác.
pub struct SpaceLifecycle {
    space_id: SpaceId,
    owner: AccountId,
    member: Option<AccountId>,
    delete_mode: DeleteMode,
    phase: LifecyclePhase,
    security_lock: bool,
    cloud_quota_policy_lock: bool,
    over_limit: Option<OverLimit>,
    expired_awaiting_extension: bool,
    epoch: Epoch,
    policy_version: PolicyVersion,
    generation: u64,
    last_event_at: UnixSeconds,
    last_operation: Option<LastOperation>,
    pending_source_deletion: Option<PendingSourceDeletion>,
    last_source_deletion_confirmed: Option<TransferId>,
    retained_tokens: Vec<RetainedToken>,
    provider_failure: Option<ProviderDeletionOutcome>,
}

/// Hàng rào kỳ vọng độc lập khi dựng lại từ bản ghi: suy từ hàng space
/// hiện tại trong CSDL, không lấy từ chính bản ghi hay từ request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExpectedLifecycleBinding {
    pub space_id: SpaceId,
    pub owner: AccountId,
    pub member: Option<AccountId>,
    pub epoch: Epoch,
    pub policy_version: PolicyVersion,
}

struct Plan {
    policy_version: PolicyVersion,
    epoch: Epoch,
    generation: u64,
}

/// Kế hoạch tăng `policy_version` cho một lần đổi cấu hình đã qua
/// tiền kiểm đầy đủ (xem
/// `SpaceLifecycle::plan_configuration_policy_advance`): composite cấu
/// hình giữ kế hoạch này trong lúc gọi đổi cấu hình rồi commit vô điều
/// kiện khi kết cục là `Applied`, nên advance không thể thất bại sau
/// khi cấu hình đã đổi (không partial). Chỉ nội bộ crate dựng/giữ.
pub(crate) struct ConfigurationPolicyAdvance {
    plan: Plan,
    now: UnixSeconds,
}

/// Pha bình thường hoặc chuyển chủ tự nguyện đang chờ/đang chép. Đây chỉ
/// là tên cho tập pha dùng chung; mỗi thao tác vẫn tự quyết định tập này
/// có được phép hay không và kiểm các điều kiện còn lại theo thứ tự của
/// chính nó.
fn phase_is_open_or_voluntary_transfer(phase: LifecyclePhase) -> bool {
    matches!(
        phase,
        LifecyclePhase::Open
            | LifecyclePhase::TransferWaiting { .. }
            | LifecyclePhase::TransferCopying {
                origin: TransferOrigin::Voluntary,
                ..
            }
    )
}

/// Thêm hiệu ứng hủy chép/dọn đích khi thao tác cắt một lần chép đang
/// diễn ra; không chép thì không thêm gì.
fn push_cancel_copy(effects: &mut Vec<LifecycleEffect>, copy_transfer: Option<TransferId>) {
    if let Some(transfer_id) = copy_transfer {
        effects.push(LifecycleEffect::CancelCopyAndCleanupDestination { transfer_id });
    }
}

impl SpaceLifecycle {
    /// Dựng aggregate cho space mới tạo. Chủ và thành viên phải khác nhau.
    /// Constructor trần không tự cấp quyền tạo space: genesis đúng
    /// (`member = None`, epoch `INITIAL`, `policy_version` 1) do kế
    /// hoạch [`crate::space_creation::plan_space_creation`] sở hữu.
    ///
    /// # Errors
    ///
    /// [`LifecycleError::SnapshotMismatch`] khi thành viên trùng chủ.
    pub fn new(
        space_id: SpaceId,
        owner: AccountId,
        member: Option<AccountId>,
        delete_mode: DeleteMode,
        epoch: Epoch,
        policy_version: PolicyVersion,
        now: UnixSeconds,
    ) -> Result<Self, LifecycleError> {
        if member == Some(owner) {
            return Err(LifecycleError::SnapshotMismatch);
        }
        Ok(Self {
            space_id,
            owner,
            member,
            delete_mode,
            phase: LifecyclePhase::Open,
            security_lock: false,
            cloud_quota_policy_lock: false,
            over_limit: None,
            expired_awaiting_extension: false,
            epoch,
            policy_version,
            generation: 0,
            last_event_at: now,
            last_operation: None,
            pending_source_deletion: None,
            last_source_deletion_confirmed: None,
            retained_tokens: Vec::new(),
            provider_failure: None,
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
    pub const fn member(&self) -> Option<AccountId> {
        self.member
    }

    #[must_use]
    pub const fn delete_mode(&self) -> DeleteMode {
        self.delete_mode
    }

    #[must_use]
    pub const fn phase(&self) -> LifecyclePhase {
        self.phase
    }

    #[must_use]
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    #[must_use]
    pub const fn policy_version(&self) -> PolicyVersion {
        self.policy_version
    }

    /// Phiên bản bản ghi cho CAS: tăng mỗi lần ghi.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub const fn last_event_at(&self) -> UnixSeconds {
        self.last_event_at
    }

    #[must_use]
    pub const fn security_lock(&self) -> bool {
        self.security_lock
    }

    #[must_use]
    pub const fn cloud_quota_policy_lock(&self) -> bool {
        self.cloud_quota_policy_lock
    }

    #[must_use]
    pub const fn over_limit(&self) -> Option<OverLimit> {
        self.over_limit
    }

    #[must_use]
    pub const fn expired_awaiting_extension(&self) -> bool {
        self.expired_awaiting_extension
    }

    /// Các nghĩa vụ giữ token còn tồn tại, độc lập với pha.
    #[must_use]
    pub fn retained_tokens(&self) -> &[RetainedToken] {
        &self.retained_tokens
    }

    #[must_use]
    pub const fn pending_source_deletion(&self) -> Option<PendingSourceDeletion> {
        self.pending_source_deletion
    }

    /// Trạng thái hiệu lực tính lại từ pha + điều kiện nền bị che, theo
    /// thứ tự ưu tiên §9.1: Deleted > DeletePendingProvider >
    /// RecoveryHold > Locked(Security) > TransferPending >
    /// Locked(Cloud) > Active > Draft. Chuyển chủ tự nguyện đang
    /// chờ/đang chép không đổi trạng thái nền; hết hạn chờ gia hạn không
    /// phải một trạng thái mà là hàng rào xét ở
    /// [`SpaceLifecycle::authorize_action`].
    #[must_use]
    pub fn effective_status(&self) -> Option<SpaceStatus> {
        let base = if self.member.is_some() {
            SpaceStatus::Active
        } else {
            SpaceStatus::DraftOrInvited
        };
        let mut applicable = vec![base];
        match self.phase {
            LifecyclePhase::Open
            | LifecyclePhase::TransferWaiting { .. }
            | LifecyclePhase::TransferCopying {
                origin: TransferOrigin::Voluntary,
                ..
            } => {}
            LifecyclePhase::TransferCopying {
                origin: TransferOrigin::AccountClosure,
                ..
            }
            | LifecyclePhase::TransferPendingClosure { .. } => {
                applicable.push(SpaceStatus::TransferPending);
            }
            LifecyclePhase::RecoveryHold { .. } => {
                applicable.push(SpaceStatus::RecoveryHold);
            }
            LifecyclePhase::DeletePendingProvider { .. } => {
                applicable.push(SpaceStatus::DeletePendingProvider);
            }
            LifecyclePhase::Deleted { .. } => applicable.push(SpaceStatus::Deleted),
        }
        if self.security_lock {
            applicable.push(SpaceStatus::Locked(LockReason::SecurityEvent));
        }
        if self.cloud_quota_policy_lock || self.over_limit.is_some() {
            applicable.push(SpaceStatus::Locked(LockReason::CloudQuotaOrPolicy));
        }
        effective_status(&applicable)
    }

    /// Quyết định cấp quyền đầy đủ: ảnh chụp khớp aggregate + hàng rào,
    /// [`authorize`] trên trạng thái hiệu lực tự tính, rồi thu hẹp theo
    /// pha chép (đóng băng ghi: chặn thêm/xóa/rút/khôi phục tệp/thu
    /// hồi-cấu hình/chuyển chủ; cho xem/nhật ký/rời/xóa space), hết hạn chờ gia hạn
    /// (thành viên chỉ rời/nhật ký, chủ vẫn ghi theo bảng nền — điểm tạm
    /// chờ Smith) và **deadline của pha**: tại/sau deadline recovery hold,
    /// chờ chuyển chủ do đóng tài khoản hoặc đang chép do đóng tài khoản,
    /// quyền thu hẹp tối đa còn `ViewAuditLog`/`Leave` (vẫn theo bảng nền:
    /// chủ không rời được) kể cả khi `observe_time` chưa chuyển pha.
    /// Mọi lệch/`Unknown`/rollback đều `false`.
    #[must_use]
    pub fn authorize_action(
        &self,
        snapshot: &LifecycleSnapshot,
        action: Action,
        now: UnixSeconds,
    ) -> bool {
        if self.check_clock(now).is_err() {
            return false;
        }
        let Ok((role, device)) = self.validate_snapshot(snapshot) else {
            return false;
        };
        let Some(status) = self.effective_status() else {
            return false;
        };
        if !authorize(status, role, snapshot.member_permissions, action, device) {
            return false;
        }
        // Chuyển chủ chỉ bắt đầu từ pha Open và khi xóa nguồn của lần
        // chuyển trước đã xong: đang chờ/đang chép/chờ đóng tài khoản
        // hoặc còn nghĩa vụ xóa nguồn thì trạng thái nền có thể vẫn
        // Active nhưng không mở lần chuyển thứ hai (request cũng từ chối).
        if action == Action::TransferOwnership
            && (self.phase != LifecyclePhase::Open || self.pending_source_deletion.is_some())
        {
            return false;
        }
        if matches!(self.phase, LifecyclePhase::TransferCopying { .. })
            && matches!(
                action,
                Action::AddItem
                    | Action::DeleteItem { .. }
                    | Action::WithdrawOwnItemsOnLeave
                    | Action::RecoverItem
                    | Action::RevokeOrConfigure
                    | Action::TransferOwnership
            )
        {
            return false;
        }
        if self.expired_awaiting_extension
            && role == Role::Member
            && !matches!(action, Action::Leave | Action::ViewAuditLog)
        {
            return false;
        }
        if self
            .phase_deadline()
            .is_some_and(|deadline| now >= deadline)
            && !matches!(action, Action::Leave | Action::ViewAuditLog)
        {
            return false;
        }
        true
    }

    /// Mint biên nhận ủy quyền đổi cấu hình
    /// ([`ConfigureAuthorizationEvidence`]) cho đúng một thao tác cấu
    /// hình, chỉ khi [`SpaceLifecycle::authorize_action`] với
    /// [`Action::RevokeOrConfigure`] trả `true` trên ảnh chụp vòng đời
    /// đầy đủ hiện tại (ảnh chụp lệch aggregate, thành viên/thiết bị
    /// phụ, pha đóng hay đồng hồ lùi đều `None`). Epoch,
    /// `policy_version` và thành viên kỳ vọng lấy từ aggregate đã khớp
    /// ảnh chụp, chủ thể/thiết bị từ ảnh chụp; `operation_id`,
    /// `proposed` và cửa sổ quan sát do tầng gọi trình tường minh cho
    /// đúng thao tác này. `member_joined_at` phải có đúng khi có thành
    /// viên hiện tại và không ở tương lai so với `now` (vòng đời không
    /// biết mốc tạo space nên không kiểm được cận dưới; aggregate cấu
    /// hình kiểm lại mốc tham gia so với mốc tạo khi tiêu thụ).
    /// Cửa sổ phải dương, không vượt trần
    /// [`crate::cto_policy::AUTH_ASSERTION_WINDOW_SECS`] và chứa `now`
    /// (`observed_at <= now < valid_until`) ngay tại mint: không mint
    /// biên nhận đã hết hạn hay quá dài. Constructor biên nhận vẫn
    /// `pub(crate)`; đây là đường mint ngoài crate duy nhất và nó tự
    /// kiểm ủy quyền thay vì tin tầng gọi. Biên nhận vẫn chỉ là gắn
    /// kết cho thao tác/`proposed` đã trình: tầng gọi phải nộp đúng
    /// thao tác đó trong cùng giao dịch composite năm aggregate,
    /// residual notify/rate-limit thuộc wiring tương lai, chưa có ở
    /// đây.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_configuration(
        &self,
        snapshot: &LifecycleSnapshot,
        member_joined_at: Option<UnixSeconds>,
        operation_id: SpaceConfigOperationId,
        proposed: SpaceConfig,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
        now: UnixSeconds,
    ) -> Option<ConfigureAuthorizationEvidence> {
        if snapshot.expected_member != self.member
            || member_joined_at.is_some() != self.member.is_some()
            || member_joined_at.is_some_and(|joined_at| joined_at > now)
            || crate::cto_policy::evidence_window_too_long(
                observed_at,
                valid_until,
                crate::cto_policy::AUTH_ASSERTION_WINDOW_SECS,
            )
            || !(observed_at <= now && now < valid_until)
            || !self.authorize_action(snapshot, Action::RevokeOrConfigure, now)
        {
            return None;
        }
        Some(ConfigureAuthorizationEvidence::new(
            self.space_id,
            snapshot.actor,
            snapshot.device_id,
            self.epoch,
            self.policy_version,
            self.member,
            member_joined_at,
            operation_id,
            proposed,
            observed_at,
            valid_until,
        ))
    }

    fn validate_snapshot(
        &self,
        snapshot: &LifecycleSnapshot,
    ) -> Result<(Role, DeviceContext), LifecycleError> {
        if snapshot.space_id != self.space_id
            || snapshot.expected_owner != self.owner
            || snapshot.expected_member != self.member
            || snapshot.epoch != self.epoch
            || snapshot.policy_version != self.policy_version
        {
            return Err(LifecycleError::SnapshotMismatch);
        }
        match snapshot.account {
            AccountState::Active => {}
            AccountState::Inactive => return Err(LifecycleError::AccountNotActive),
            AccountState::Unknown => return Err(LifecycleError::AccountStateUnknown),
        }
        let derived = if snapshot.actor == self.owner {
            Role::Owner
        } else if self.member == Some(snapshot.actor) {
            Role::Member
        } else {
            return Err(LifecycleError::MembershipMismatch);
        };
        match snapshot.membership {
            MembershipState::Active(role) if role == derived => {}
            MembershipState::Active(_) | MembershipState::NotMember => {
                return Err(LifecycleError::MembershipMismatch);
            }
            MembershipState::Unknown => return Err(LifecycleError::MembershipUnknown),
        }
        match snapshot.device {
            DeviceState::Active(context) => Ok((derived, context)),
            DeviceState::Revoked => Err(LifecycleError::DeviceUnavailable),
            DeviceState::Unknown => Err(LifecycleError::DeviceUnknown),
        }
    }

    fn check_clock(&self, now: UnixSeconds) -> Result<(), LifecycleError> {
        if now < self.last_event_at {
            Err(LifecycleError::ClockRollback)
        } else {
            Ok(())
        }
    }

    /// Cổng đầu mọi mutation mang khóa idempotency: đồng hồ đơn điệu, rồi
    /// thử lại đúng thao tác cuối (loại + chủ thể + tham số) nhận lại kết
    /// cục đã ghi **sau khi** `validate_replay` kiểm lại ảnh chụp/bằng
    /// chứng liên quan của thao tác đó ở thời điểm thử lại; cùng định
    /// danh khác bất kỳ yếu tố nào là xung đột. Thử lại không phải đường
    /// tắt qua thẩm quyền: biết `operation_id` + tham số không đủ để
    /// nhận kết cục thành công bằng phiên đã mất thẩm quyền.
    fn begin_operation(
        &self,
        operation_id: LifecycleOperationId,
        kind: LifecycleOperationKind,
        actor: Option<AccountId>,
        parameters: OperationParameters,
        now: UnixSeconds,
        validate_replay: impl FnOnce(&Self) -> Result<(), LifecycleError>,
    ) -> Result<Option<TransitionOutcome>, LifecycleError> {
        self.check_clock(now)?;
        if let Some(last) = self.last_operation
            && last.id == operation_id
        {
            if last.kind == kind && last.actor == actor && last.parameters == parameters {
                validate_replay(self)?;
                return Ok(Some(match last.outcome {
                    RecordedOutcome::Applied => TransitionOutcome::AlreadyApplied,
                    RecordedOutcome::NoChange => TransitionOutcome::NoChange,
                }));
            }
            return Err(LifecycleError::OperationConflict);
        }
        Ok(None)
    }

    /// Kiểm ảnh chụp + thiết bị chính (+ xác thực lại nếu thao tác đòi)
    /// cho một lần thử lại, trả vai trò suy từ aggregate hiện tại.
    fn check_replay_snapshot(
        &self,
        snapshot: &LifecycleSnapshot,
        operation_id: LifecycleOperationId,
        evidence: Option<(&SensitiveOperationEvidence, SensitiveOperationKind)>,
        now: UnixSeconds,
    ) -> Result<Role, LifecycleError> {
        let role = self.validate_primary_snapshot(snapshot)?;
        if let Some((evidence, kind)) = evidence {
            self.check_sensitive(evidence, snapshot, kind, operation_id, now)?;
        }
        Ok(role)
    }

    /// Ảnh chụp khớp aggregate trên thiết bị chính, trả vai trò suy từ
    /// aggregate. Không kiểm bằng chứng: thứ tự kiểm pha/quyền/bằng
    /// chứng của lần áp dụng đầu tiên thuộc từng thao tác.
    fn validate_primary_snapshot(
        &self,
        snapshot: &LifecycleSnapshot,
    ) -> Result<Role, LifecycleError> {
        let (role, device) = self.validate_snapshot(snapshot)?;
        Self::require_primary(device)?;
        Ok(role)
    }

    /// Chủ trên thiết bị chính với ảnh chụp khớp aggregate.
    fn check_primary_owner(&self, snapshot: &LifecycleSnapshot) -> Result<(), LifecycleError> {
        if self.validate_primary_snapshot(snapshot)? != Role::Owner {
            return Err(LifecycleError::NotAuthorized);
        }
        Ok(())
    }

    /// Kiểm lại cho lần thử lại của thao tác chỉ chủ mới làm được.
    fn check_replay_owner(
        &self,
        snapshot: &LifecycleSnapshot,
        operation_id: LifecycleOperationId,
        evidence: Option<(&SensitiveOperationEvidence, SensitiveOperationKind)>,
        now: UnixSeconds,
    ) -> Result<(), LifecycleError> {
        if self.check_replay_snapshot(snapshot, operation_id, evidence, now)? != Role::Owner {
            return Err(LifecycleError::NotAuthorized);
        }
        Ok(())
    }

    fn plan(&self, bump_policy: bool, bump_epoch: bool) -> Result<Plan, LifecycleError> {
        let policy_version = if bump_policy {
            PolicyVersion::new(
                self.policy_version
                    .get()
                    .checked_add(1)
                    .ok_or(LifecycleError::Overflow)?,
            )
        } else {
            self.policy_version
        };
        let epoch = if bump_epoch {
            self.epoch.next().map_err(|_| LifecycleError::Overflow)?
        } else {
            self.epoch
        };
        let generation = self
            .generation
            .checked_add(1)
            .ok_or(LifecycleError::Overflow)?;
        Ok(Plan {
            policy_version,
            epoch,
            generation,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_operation(
        &mut self,
        plan: Plan,
        operation_id: LifecycleOperationId,
        kind: LifecycleOperationKind,
        actor: Option<AccountId>,
        parameters: OperationParameters,
        outcome: RecordedOutcome,
        now: UnixSeconds,
    ) {
        let resulting_policy_version = plan.policy_version;
        self.commit_system(plan, now);
        self.last_operation = Some(LastOperation {
            id: operation_id,
            kind,
            actor,
            parameters,
            outcome,
            resulting_policy_version,
        });
    }

    /// Ghi thao tác đã áp dụng và trả kết cục kèm hiệu ứng của nó: nguồn
    /// duy nhất cho cặp ghi-kết-cục `Applied` ở cuối mọi mutation mang
    /// khóa idempotency.
    #[allow(clippy::too_many_arguments)]
    fn finish_operation(
        &mut self,
        plan: Plan,
        operation_id: LifecycleOperationId,
        kind: LifecycleOperationKind,
        actor: Option<AccountId>,
        parameters: OperationParameters,
        effects: Vec<LifecycleEffect>,
        now: UnixSeconds,
    ) -> TransitionOutcome {
        self.commit_operation(
            plan,
            operation_id,
            kind,
            actor,
            parameters,
            RecordedOutcome::Applied,
            now,
        );
        TransitionOutcome::Applied { effects }
    }

    /// Ghi kết cục `NoChange` của một thao tác mang định danh: chỉ tăng
    /// `generation` + mốc quan sát, không đổi thẩm quyền. Thử lại cùng
    /// định danh/tham số nhận `NoChange`, không áp dụng thật về sau.
    fn record_no_change(
        &mut self,
        operation_id: LifecycleOperationId,
        kind: LifecycleOperationKind,
        actor: Option<AccountId>,
        parameters: OperationParameters,
        now: UnixSeconds,
    ) -> Result<TransitionOutcome, LifecycleError> {
        let plan = self.plan(false, false)?;
        self.commit_operation(
            plan,
            operation_id,
            kind,
            actor,
            parameters,
            RecordedOutcome::NoChange,
            now,
        );
        Ok(TransitionOutcome::NoChange)
    }

    /// Tiền kiểm + lập kế hoạch thực thi hiệu ứng tăng
    /// `policy_version` `from -> to` của một lần đổi cấu hình thật,
    /// **trước** mọi mutation cấu hình: `policy_version` hiện tại phải
    /// đúng `from`, `to` phải đúng `from + 1` checked, đồng hồ không
    /// lùi và `generation` tăng checked khả thi. Kế hoạch trả về commit
    /// vô điều kiện qua
    /// `SpaceLifecycle::commit_configuration_policy_advance`; composite
    /// cấu hình giữ `&mut` vòng đời suốt khoảng giữa nên không mutation
    /// nào chen vào làm kế hoạch stale. Chỉ nội bộ crate: tầng gọi
    /// ngoài không tự thực thi advance được nữa, phải đi composite cấu
    /// hình.
    pub(crate) fn plan_configuration_policy_advance(
        &self,
        from: PolicyVersion,
        to: PolicyVersion,
        now: UnixSeconds,
    ) -> Result<ConfigurationPolicyAdvance, LifecycleError> {
        self.check_clock(now)?;
        if self.policy_version != from {
            return Err(LifecycleError::SnapshotMismatch);
        }
        if from.get().checked_add(1) != Some(to.get()) {
            return Err(LifecycleError::Overflow);
        }
        let plan = self.plan(true, false)?;
        debug_assert_eq!(plan.policy_version, to);
        Ok(ConfigurationPolicyAdvance { plan, now })
    }

    /// Commit kế hoạch advance đã tiền kiểm: tăng `policy_version` +
    /// `generation`, tiến mốc sự kiện, **không** ghi đè thao tác cuối
    /// vòng đời (đổi cấu hình không phải thao tác vòng đời mang khóa
    /// idempotency của aggregate này). Vô điều kiện vì mọi điều kiện
    /// khả thi đã kiểm ở bước lập kế hoạch và composite giữ `&mut`
    /// vòng đời suốt khoảng giữa.
    pub(crate) fn commit_configuration_policy_advance(
        &mut self,
        advance: ConfigurationPolicyAdvance,
    ) {
        self.commit_system(advance.plan, advance.now);
    }

    /// Ghi nhận mutation hệ thống không mang khóa idempotency
    /// (`observe_time`, xác nhận provider/nguồn): không thay thao tác cuối.
    fn commit_system(&mut self, plan: Plan, now: UnixSeconds) {
        self.policy_version = plan.policy_version;
        self.epoch = plan.epoch;
        self.generation = plan.generation;
        self.last_event_at = now;
    }

    /// `NoChange` hệ thống: chỉ tiến mốc quan sát khi giờ mới hơn mốc cũ
    /// (lặp lại cùng giờ không tăng `generation`, giữ idempotent).
    fn record_observation(
        &mut self,
        now: UnixSeconds,
    ) -> Result<TransitionOutcome, LifecycleError> {
        if now > self.last_event_at {
            let plan = self.plan(false, false)?;
            self.commit_system(plan, now);
        }
        Ok(TransitionOutcome::NoChange)
    }

    /// Độ dài cửa sổ phải dương và không vượt trần đóng `max_window_secs`
    /// theo loại bằng chứng (hằng [`crate::cto_policy`], kiểm tại điểm
    /// tiêu thụ; đúng trần được chấp nhận), xét **trước** độ tươi:
    /// cửa sổ không dương/tràn miền/trên trần là
    /// [`LifecycleError::EvidenceWindowTooLong`] kể cả khi cũng ngoài
    /// cửa sổ hiệu lực.
    fn check_window(
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
        max_window_secs: i64,
        now: UnixSeconds,
    ) -> Result<(), LifecycleError> {
        if crate::cto_policy::evidence_window_too_long(observed_at, valid_until, max_window_secs) {
            return Err(LifecycleError::EvidenceWindowTooLong);
        }
        if observed_at <= now && now < valid_until {
            Ok(())
        } else {
            Err(LifecycleError::EvidenceExpired)
        }
    }

    /// Bằng chứng phải gắn đúng đối tượng của nó (`bound`, xét tường
    /// minh tại nơi gọi) **trước khi** xét độ dài cửa sổ rồi độ tươi:
    /// bằng chứng tráo đối tượng là `EvidenceMismatch` kể cả khi cửa
    /// sổ cũng quá dài.
    fn check_bound_window(
        bound: bool,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
        max_window_secs: i64,
        now: UnixSeconds,
    ) -> Result<(), LifecycleError> {
        if !bound {
            return Err(LifecycleError::EvidenceMismatch);
        }
        Self::check_window(observed_at, valid_until, max_window_secs, now)
    }

    /// Gắn kết + cửa sổ bằng chứng, rồi kiểm lại trục hạn chế/khởi
    /// tạo của actor lúc tiêu thụ (Part B) cho các kind ánh xạ
    /// `Some` ở [`lifecycle_restriction_action`] (xóa space, đóng
    /// tài khoản xóa/chuyển space, chuyển chủ ba chặng, đổi chế độ
    /// xóa — đều `InitiatorBlocked`, presenter là thiết bị ảnh chụp
    /// mà bằng chứng đã gắn exact). Kind ánh xạ `None`
    /// (Recover/ExtendSpace/ClearCloudLock/ResolveOverLimit) không
    /// xét hạn chế **tại đây**, kể cả `Unknown`; riêng
    /// `ClearSecurityLock` cũng giữ ánh xạ `None` (chưa phân loại
    /// Pending/Locked/initiator) nhưng hạn chế cấp cao nhất
    /// `Unknown` — không suy được trạng thái tài khoản — fail-closed
    /// tại đây, vì gỡ khóa bảo mật không có bằng chứng hệ thống nào
    /// chứng minh điều kiện bảo mật đã hết. Riêng khôi phục loại thành viên được
    /// [`SpaceLifecycle::recover`] kiểm thêm như `RevokeMember`
    /// (lớp phòng thủ) vì hệ quả loại thành viên của nó không nằm
    /// trong kind, còn khôi phục giữ/không còn thành viên thì inert.
    /// Điểm kiểm duy nhất này phục vụ cả lần áp dụng đầu lẫn thử lại
    /// exact (qua `check_replay_snapshot`), luôn trước kết cục
    /// `AlreadyApplied` và mọi mutate: bị từ chối thì không đổi
    /// trạng thái/`generation`/`last_event_at`/`last_operation`,
    /// không tiêu hao định danh thao tác. Thứ tự: gắn kết lệch →
    /// cửa sổ → hạn chế, giữ nguyên ưu tiên lỗi bằng chứng sẵn có.
    fn check_sensitive(
        &self,
        evidence: &SensitiveOperationEvidence,
        snapshot: &LifecycleSnapshot,
        kind: SensitiveOperationKind,
        operation_id: LifecycleOperationId,
        now: UnixSeconds,
    ) -> Result<(), LifecycleError> {
        Self::check_bound_window(
            evidence.actor == snapshot.actor
                && evidence.device_id == snapshot.device_id
                && evidence.space_id == self.space_id
                && evidence.operation_id == operation_id
                && evidence.kind == kind,
            evidence.observed_at,
            evidence.valid_until,
            crate::cto_policy::SENSITIVE_GRANT_WINDOW_SECS,
            now,
        )?;
        // `snapshot.actor` chỉ là placeholder người nhận cho biến thể
        // `TransferOwnership`: verdict chỉ phụ thuộc biến thể action
        // (xem doc `lifecycle_restriction_action`).
        if let Some(action) = lifecycle_restriction_action(kind, self.space_id, snapshot.actor) {
            Self::check_restriction(snapshot, action)?;
        } else if kind == SensitiveOperationKind::ClearSecurityLock
            && snapshot.restriction == AccountRestriction::Unknown
        {
            return Err(LifecycleError::RestrictionUnknown);
        }
        Ok(())
    }

    /// Kiểm hạn chế lúc tiêu thụ cho một action do chính aggregate
    /// dựng, presenter là thiết bị ảnh chụp (bằng chứng đã gắn exact
    /// thiết bị đó ở `check_sensitive` trước khi điểm này được gọi
    /// cho khôi phục loại thành viên). Ánh xạ lỗi dùng chung mọi
    /// điểm tiêu thụ vòng đời.
    fn check_restriction(
        snapshot: &LifecycleSnapshot,
        action: SensitiveAction,
    ) -> Result<(), LifecycleError> {
        check_restriction_at_consume(snapshot.restriction, action, Some(snapshot.device_id))
            .map_err(|denial| match denial {
                SensitiveActionDenial::RestrictionUnknown => LifecycleError::RestrictionUnknown,
                _ => LifecycleError::AccountRestricted,
            })
    }

    /// Khôi phục loại `member` tương đương thu hồi thành viên
    /// (`member` bị loại, epoch xoay, hủy lời mời) nên xét hạn chế
    /// đúng như `RevokeMember` lớp phòng thủ: phía khởi tạo chờ đổi
    /// email/`Unknown` chặn, thiết bị khác/`Known(None)`/khóa thuần
    /// `Locked(None)` qua. Gọi trước mọi mutate và trước kết cục
    /// thử lại exact; từ chối không đổi trạng thái, không tiêu hao
    /// định danh thao tác.
    fn check_recover_member_removal_restriction(
        &self,
        snapshot: &LifecycleSnapshot,
        member: AccountId,
    ) -> Result<(), LifecycleError> {
        Self::check_restriction(
            snapshot,
            SensitiveAction::RevokeMember {
                space: self.space_id,
                member,
            },
        )
    }

    /// Ảnh chụp người nhận + xác thực lại + sẵn sàng cloud đủ dung
    /// lượng, dùng chung cho lần bắt đầu chép đầu tiên và lần thử lại
    /// (ở lần thử lại người nhận vẫn là thành viên). Trả tổng phải chép.
    fn check_begin_copy_evidence(
        &self,
        snapshot: &LifecycleSnapshot,
        operation_id: LifecycleOperationId,
        evidence: &SensitiveOperationEvidence,
        readiness: &RecipientCloudReadinessEvidence,
        now: UnixSeconds,
    ) -> Result<(), LifecycleError> {
        if self.check_replay_snapshot(
            snapshot,
            operation_id,
            Some((evidence, SensitiveOperationKind::BeginTransferCopy)),
            now,
        )? != Role::Member
        {
            return Err(LifecycleError::NotAuthorized);
        }
        Self::check_bound_window(
            readiness.space_id == self.space_id && readiness.recipient == snapshot.actor,
            readiness.observed_at,
            readiness.valid_until,
            crate::cto_policy::PROVIDER_ASSERTION_WINDOW_SECS,
            now,
        )?;
        match readiness.state {
            RecipientCloudReadiness::Ready {
                available,
                required,
            } if available >= required => Ok(()),
            _ => Err(LifecycleError::ReadinessNotReady),
        }
    }

    /// Ảnh chụp + xác thực lại + bản chép hoàn tất + dung lượng/sở hữu
    /// của người nhận, dùng chung cho commit đầu tiên (`expected` là lần
    /// chuyển + tổng đã chốt lúc bắt đầu chép) và lần thử lại (người
    /// nhận đã là chủ; tham số đã ghi đối chiếu ở `begin_operation`, ở
    /// đây kiểm bản chép thật sự `Complete`, đích còn kết nối và mọi
    /// bằng chứng gắn đúng space/người nhận trong cửa sổ hiệu lực).
    #[allow(clippy::too_many_arguments)]
    fn check_commit_evidence(
        &self,
        snapshot: &LifecycleSnapshot,
        operation_id: LifecycleOperationId,
        evidence: &SensitiveOperationEvidence,
        verification: &CopyVerification,
        capacity: &RecipientCapacityEvidence,
        ownership: &RecipientOwnershipEvidence,
        now: UnixSeconds,
        expected: Option<(TransferId, ByteCount)>,
    ) -> Result<(), LifecycleError> {
        let role = self.check_replay_snapshot(
            snapshot,
            operation_id,
            Some((evidence, SensitiveOperationKind::CommitTransfer)),
            now,
        )?;
        // Lần đầu người nhận là thành viên; thử lại người nhận đã là chủ.
        let role_ok = match expected {
            Some(_) => role == Role::Member,
            None => role == Role::Owner,
        };
        if !role_ok {
            return Err(LifecycleError::NotAuthorized);
        }
        // Gắn space + lần chuyển (khi biết lần chuyển kỳ vọng) và cửa sổ
        // hiệu lực xét một lần cho cả ba dạng bằng chứng chép, trước mọi
        // xét riêng theo dạng: tráo bằng chứng là `EvidenceMismatch` kể
        // cả khi bản chép cũng chưa hoàn tất.
        let (copy_space_id, copy_transfer_id, copy_observed_at, copy_valid_until) =
            match *verification {
                CopyVerification::Complete {
                    space_id,
                    transfer_id,
                    observed_at,
                    valid_until,
                    ..
                }
                | CopyVerification::Incomplete {
                    space_id,
                    transfer_id,
                    observed_at,
                    valid_until,
                    ..
                }
                | CopyVerification::Unknown {
                    space_id,
                    transfer_id,
                    observed_at,
                    valid_until,
                } => (space_id, transfer_id, observed_at, valid_until),
            };
        Self::check_bound_window(
            copy_space_id == self.space_id
                && expected.is_none_or(|(expected_id, _)| copy_transfer_id == expected_id),
            copy_observed_at,
            copy_valid_until,
            crate::cto_policy::SYSTEM_EVIDENCE_WINDOW_SECS,
            now,
        )?;
        match *verification {
            CopyVerification::Complete {
                total,
                verified,
                destination_still_connected,
                ..
            } => {
                if verified != total
                    || expected.is_some_and(|(_, expected_total)| total != expected_total)
                {
                    return Err(LifecycleError::CopyIncomplete);
                }
                if !destination_still_connected {
                    return Err(LifecycleError::DestinationDisconnected);
                }
            }
            CopyVerification::Incomplete { .. } | CopyVerification::Unknown { .. } => {
                return Err(LifecycleError::CopyIncomplete);
            }
        }
        Self::check_bound_window(
            capacity.space_id == self.space_id && capacity.recipient == snapshot.actor,
            capacity.observed_at,
            capacity.valid_until,
            crate::cto_policy::SYSTEM_EVIDENCE_WINDOW_SECS,
            now,
        )?;
        Self::check_bound_window(
            ownership.space_id == self.space_id && ownership.recipient == snapshot.actor,
            ownership.observed_at,
            ownership.valid_until,
            crate::cto_policy::SYSTEM_EVIDENCE_WINDOW_SECS,
            now,
        )
    }

    /// Bằng chứng hết hạn gắn space, trong cửa sổ hiệu lực và đã tới hạn.
    fn check_expiry_evidence(
        &self,
        evidence: &ExpiryEvidence,
        now: UnixSeconds,
    ) -> Result<(), LifecycleError> {
        // Chỉ trần cửa sổ quan sát; `deadline` nghiệp vụ không bị trần.
        Self::check_bound_window(
            evidence.space_id == self.space_id,
            evidence.observed_at,
            evidence.valid_until,
            crate::cto_policy::SYSTEM_EVIDENCE_WINDOW_SECS,
            now,
        )?;
        if now < evidence.deadline {
            return Err(LifecycleError::DeadlineNotReached);
        }
        Ok(())
    }

    /// Chủ + xác thực lại + bằng chứng đã về trong hạn mức, dùng chung
    /// cho gỡ vượt hạn mức, `NoChange` của nó và lần thử lại.
    fn check_resolve_evidence(
        &self,
        snapshot: &LifecycleSnapshot,
        operation_id: LifecycleOperationId,
        evidence: &SensitiveOperationEvidence,
        within: &WithinLimitEvidence,
        now: UnixSeconds,
    ) -> Result<(), LifecycleError> {
        self.check_replay_owner(
            snapshot,
            operation_id,
            Some((evidence, SensitiveOperationKind::ResolveOverLimit)),
            now,
        )?;
        Self::check_bound_window(
            within.space_id == self.space_id && within.owner == self.owner,
            within.observed_at,
            within.valid_until,
            crate::cto_policy::SYSTEM_EVIDENCE_WINDOW_SECS,
            now,
        )?;
        if within.owned_spaces > within.max_owned_spaces || within.used > within.limit {
            return Err(LifecycleError::WithinLimitNotProven);
        }
        Ok(())
    }

    fn require_primary(device: DeviceContext) -> Result<(), LifecycleError> {
        if device == DeviceContext::Primary {
            Ok(())
        } else {
            Err(LifecycleError::NotAuthorized)
        }
    }

    /// Mốc `start + secs` theo phép cộng checked; `None` khi tràn.
    /// `rehydrate` dùng dạng `Option` để đối chiếu deadline đã lưu,
    /// mutation dùng [`SpaceLifecycle::deadline_from`] để fail-closed.
    fn deadline_after(start: UnixSeconds, secs: i64) -> Option<UnixSeconds> {
        start.get().checked_add(secs).map(UnixSeconds::new)
    }

    fn deadline_from(now: UnixSeconds, secs: i64) -> Result<UnixSeconds, LifecycleError> {
        Self::deadline_after(now, secs).ok_or(LifecycleError::Overflow)
    }

    /// Deadline của pha hiện tại nếu pha có hạn: recovery hold, chờ
    /// chuyển chủ do đóng tài khoản, hoặc đang chép do đóng tài khoản
    /// (giữ nguyên deadline 7 ngày). Nguồn duy nhất cho thu hẹp quyền
    /// tại deadline và `observe_time`.
    fn phase_deadline(&self) -> Option<UnixSeconds> {
        match self.phase {
            LifecyclePhase::RecoveryHold { deadline, .. }
            | LifecyclePhase::TransferPendingClosure { deadline, .. } => Some(deadline),
            LifecyclePhase::TransferCopying {
                origin: TransferOrigin::AccountClosure,
                closure_deadline,
                ..
            } => closure_deadline,
            _ => None,
        }
    }

    /// Kênh báo cho phía chủ: chủ đã đóng tài khoản (pha chờ/đang chép
    /// chuyển chủ do đóng, hoặc xóa do timeout/đóng-chọn-xóa) chỉ còn
    /// email đã đăng ký; còn lại báo tài khoản chủ.
    fn owner_notify_target(&self) -> NotifyTarget {
        match self.phase {
            LifecyclePhase::TransferPendingClosure { .. }
            | LifecyclePhase::TransferCopying {
                origin: TransferOrigin::AccountClosure,
                ..
            }
            | LifecyclePhase::DeletePendingProvider {
                cause: DeleteCause::TransferTimeout | DeleteCause::AccountClosureDelete,
                ..
            }
            | LifecyclePhase::Deleted {
                cause: DeleteCause::TransferTimeout | DeleteCause::AccountClosureDelete,
                ..
            } => NotifyTarget::FormerOwnerEmail(self.owner),
            _ => NotifyTarget::Owner,
        }
    }

    /// Thêm thông báo phía chủ (đúng kênh
    /// [`Self::owner_notify_target`]) khi cặp (đích, loại) qua bảng
    /// đóng H4 ([`notify_target_event_allowed`]): chủ hiện tại nhận
    /// mọi loại, nhưng `FormerOwnerEmail` (pha chờ/chép chuyển chủ
    /// đóng tài khoản, chờ xóa/đã xóa do timeout/đóng-chọn-xóa) chỉ
    /// nhận đúng 9 loại trong bảng — loại ngoài bảng không phát hiệu
    /// ứng cựu chủ (enqueue sẽ từ chối). Vị trí trong chuỗi hiệu ứng
    /// do nơi gọi chốt, hàm này không sắp xếp lại.
    fn push_owner_notify(&self, effects: &mut Vec<LifecycleEffect>, kind: LifecycleEventKind) {
        let target = self.owner_notify_target();
        if notify_target_event_allowed(target, kind) {
            effects.push(LifecycleEffect::Notify { target, kind });
        }
    }

    /// Báo phía chủ (đúng kênh, lọc bảng đóng H4 qua
    /// [`Self::push_owner_notify`]) và thành viên nếu đang có thành
    /// viên; thành viên hiện tại nhận mọi loại như cũ.
    fn notify_present(&self, kind: LifecycleEventKind) -> Vec<LifecycleEffect> {
        let mut effects = Vec::new();
        self.push_owner_notify(&mut effects, kind);
        if self.member.is_some() {
            effects.push(LifecycleEffect::Notify {
                target: NotifyTarget::Member,
                kind,
            });
        }
        effects
    }

    /// Nhật ký kiểm toán rồi báo phía chủ (đúng kênh) và thành viên nếu
    /// đang có, theo đúng thứ tự đó.
    fn audit_notify_present(&self, kind: LifecycleEventKind) -> Vec<LifecycleEffect> {
        let mut effects = vec![LifecycleEffect::Audit(kind)];
        effects.extend(self.notify_present(kind));
        effects
    }

    /// Nhật ký kiểm toán rồi báo thành viên nếu đang có thành viên.
    fn audit_notify_member(&self, kind: LifecycleEventKind) -> Vec<LifecycleEffect> {
        let mut effects = vec![LifecycleEffect::Audit(kind)];
        if self.member.is_some() {
            effects.push(LifecycleEffect::Notify {
                target: NotifyTarget::Member,
                kind,
            });
        }
        effects
    }

    /// Hiệu ứng đặt một khóa (bảo mật hoặc cloud/quota): nhật ký, báo
    /// hai phía, thu hồi lease, hủy lời mời, xóa cache thiết bị.
    fn lock_applied_effects(&self, kind: LifecycleEventKind) -> Vec<LifecycleEffect> {
        let mut effects = self.audit_notify_present(kind);
        effects.push(LifecycleEffect::RevokeLeases);
        effects.push(LifecycleEffect::CancelInvites);
        effects.push(LifecycleEffect::ClearDeviceCacheOnNextConnect);
        effects
    }

    /// Nhật ký rồi báo chủ hiện tại (đúng kênh) và chủ cũ của lần
    /// chuyển, cho kết quả xóa nguồn sau commit.
    fn audit_notify_owner_and_former(
        &self,
        kind: LifecycleEventKind,
        former_target: NotifyTarget,
    ) -> Vec<LifecycleEffect> {
        vec![
            LifecycleEffect::Audit(kind),
            LifecycleEffect::Notify {
                target: self.owner_notify_target(),
                kind,
            },
            LifecycleEffect::Notify {
                target: former_target,
                kind,
            },
        ]
    }

    /// Điều kiện bắt đầu một lần chuyển chủ mới (tự nguyện hoặc đóng
    /// tài khoản) và bản ghi chuyển tương ứng: chủ, pha `Open`, có
    /// thành viên nhận, xóa nguồn lần trước đã xong. `TransferId` phải
    /// duy nhất toàn lịch sử (doc module): dùng lại định danh vừa xác
    /// nhận xóa nguồn sẽ làm pending của lần chuyển này trùng mốc đã
    /// xác nhận và bản ghi không rehydrate được nữa. Quyền/bằng chứng
    /// riêng của từng đường vẫn xét tại nơi gọi, sau điều kiện này.
    fn new_transfer(
        &self,
        role: Role,
        transfer_id: TransferId,
        now: UnixSeconds,
    ) -> Result<Transfer, LifecycleError> {
        if role != Role::Owner
            || self.phase != LifecyclePhase::Open
            || self.pending_source_deletion.is_some()
            || self.last_source_deletion_confirmed == Some(transfer_id)
        {
            return Err(LifecycleError::InvalidPhase);
        }
        let Some(member) = self.member else {
            return Err(LifecycleError::InvalidPhase);
        };
        Ok(Transfer {
            id: transfer_id,
            from_owner: self.owner,
            to_member: member,
            requested_at: now,
        })
    }

    fn retained_token(&self, purpose: RetainedTokenPurpose) -> Option<RetainedToken> {
        self.retained_tokens
            .iter()
            .copied()
            .find(|token| token.purpose == purpose)
    }

    /// Thêm/cập nhật một nghĩa vụ giữ token (cùng mục đích thì thay mốc).
    fn retain_token(&mut self, token: RetainedToken) {
        if let Some(existing) = self
            .retained_tokens
            .iter_mut()
            .find(|existing| existing.purpose == token.purpose)
        {
            *existing = token;
        } else {
            self.retained_tokens.push(token);
        }
    }

    fn take_retained_token(&mut self, purpose: RetainedTokenPurpose) -> Option<RetainedToken> {
        let index = self
            .retained_tokens
            .iter()
            .position(|token| token.purpose == purpose)?;
        Some(self.retained_tokens.remove(index))
    }
}

impl SpaceLifecycle {
    /// Chuyển sang chờ xóa provider hoặc recovery hold tùy chế độ/nguyên
    /// nhân. Nguyên nhân đóng tài khoản chọn xóa và quá hạn chờ chuyển
    /// chủ bỏ qua hold kể cả ở chế độ giữ 24 giờ; `force_provider` ép xóa
    /// ngay không hold. Nghĩa vụ token/xóa nguồn cũ không bị đụng tới.
    fn begin_delete(
        &mut self,
        cause: DeleteCause,
        requested_by: DeleteRequester,
        kind: LifecycleEventKind,
        force_provider: bool,
        now: UnixSeconds,
    ) -> Result<Vec<LifecycleEffect>, LifecycleError> {
        let copy_transfer = match self.phase {
            LifecyclePhase::TransferCopying { transfer, .. } => Some(transfer.id),
            _ => None,
        };
        let to_provider = force_provider
            || self.delete_mode == DeleteMode::Immediate
            || matches!(
                cause,
                DeleteCause::AccountClosureDelete | DeleteCause::TransferTimeout
            );
        // Kiểm tràn deadline hold trước mọi mutation.
        let hold_deadline = if to_provider {
            None
        } else {
            Some(Self::deadline_from(now, RECOVERY_HOLD_SECS)?)
        };
        let mut effects = match requested_by {
            DeleteRequester::Owner => self.audit_notify_member(kind),
            DeleteRequester::Member => vec![
                LifecycleEffect::Audit(kind),
                LifecycleEffect::Notify {
                    target: self.owner_notify_target(),
                    kind,
                },
            ],
            DeleteRequester::System => self.audit_notify_present(kind),
        };
        effects.push(LifecycleEffect::RevokeLeases);
        effects.push(LifecycleEffect::CancelInvites);
        push_cancel_copy(&mut effects, copy_transfer);
        if to_provider {
            self.phase = LifecyclePhase::DeletePendingProvider {
                cause,
                requested_by,
                provider_progress: None,
                definitive_failure: false,
            };
            self.provider_failure = None;
            effects.push(LifecycleEffect::BeginProviderDeletion);
            effects.push(LifecycleEffect::ClearDeviceCacheOnNextConnect);
        } else if let Some(deadline) = hold_deadline {
            self.phase = LifecyclePhase::RecoveryHold {
                cause,
                requested_by,
                requested_at: now,
                deadline,
                member_present_at_request: self.member.is_some(),
            };
        }
        Ok(effects)
    }

    /// Yêu cầu xóa space (FR-14): xét quyền `DeleteSpace`, xác thực lại
    /// và thiết bị chính, từ pha `Open`, chờ chuyển tự nguyện hoặc đang
    /// chép tự nguyện (hủy chuyển chủ và dọn đích). Đang recovery hold
    /// yêu cầu nữa bị từ chối: không kéo dài hạn, không đổi người yêu cầu.
    /// Xóa nguồn/token của lần chuyển chủ trước (nếu còn) giữ nguyên qua
    /// mọi pha xóa.
    ///
    /// # Errors
    ///
    /// Lỗi vòng đời khi ảnh chụp/bằng chứng lệch, không đủ quyền, sai pha
    /// hoặc đồng hồ rollback; ra ngoài chỉ trả `public_code`.
    pub fn request_delete(
        &mut self,
        snapshot: &LifecycleSnapshot,
        operation_id: LifecycleOperationId,
        evidence: &SensitiveOperationEvidence,
        now: UnixSeconds,
    ) -> Result<TransitionOutcome, LifecycleError> {
        if let Some(outcome) = self.begin_operation(
            operation_id,
            LifecycleOperationKind::RequestDelete,
            Some(snapshot.actor),
            OperationParameters::None,
            now,
            |lc| {
                lc.check_replay_snapshot(
                    snapshot,
                    operation_id,
                    Some((evidence, SensitiveOperationKind::DeleteSpace)),
                    now,
                )
                .map(|_| ())
            },
        )? {
            return Ok(outcome);
        }
        let role = self.validate_primary_snapshot(snapshot)?;
        if !phase_is_open_or_voluntary_transfer(self.phase) {
            return Err(LifecycleError::InvalidPhase);
        }
        if !self.authorize_action(snapshot, Action::DeleteSpace, now) {
            return Err(LifecycleError::NotAuthorized);
        }
        self.check_sensitive(
            evidence,
            snapshot,
            SensitiveOperationKind::DeleteSpace,
            operation_id,
            now,
        )?;
        let plan = self.plan(true, false)?;
        let requested_by = match role {
            Role::Owner => DeleteRequester::Owner,
            Role::Member => DeleteRequester::Member,
        };
        let effects = self.begin_delete(
            DeleteCause::Requested,
            requested_by,
            LifecycleEventKind::DeleteRequested,
            false,
            now,
        )?;
        Ok(self.finish_operation(
            plan,
            operation_id,
            LifecycleOperationKind::RequestDelete,
            Some(snapshot.actor),
            OperationParameters::None,
            effects,
            now,
        ))
    }

    /// Chủ đóng tài khoản và chọn xóa space thay vì chuyển chủ (FR-15,
    /// AC-16): xóa provider ngay, bỏ qua recovery hold, nguyên tử trong
    /// mọi pha chưa terminal mà chủ còn hành động được (`Open` có/không
    /// thành viên, chờ/đang chép tự nguyện — hủy chép và dọn đích,
    /// recovery hold, đã chờ xóa provider — không phát lại
    /// `BeginProviderDeletion`). Thu hồi phiên/thiết bị tài khoản và giữ
    /// riêng token xóa nền theo cơ chế [`crate::account_closure`] tới
    /// mốc 30 ngày (quan hệ 7/30 ngày thuộc cơ chế đó; mốc xóa nền
    /// 30 ngày từ `closed_at` không gia hạn đã chốt CTO-CLOSE-01, doc
    /// module); token chỉ hủy khi
    /// xóa provider hoàn tất. Pha chờ/đang chép do đóng tài khoản đã
    /// đóng rồi nên không đi đường này; `Deleted` là terminal.
    ///
    /// # Errors
    ///
    /// Như [`SpaceLifecycle::request_delete`].
    pub fn close_account_and_delete_space(
        &mut self,
        snapshot: &LifecycleSnapshot,
        operation_id: LifecycleOperationId,
        evidence: &SensitiveOperationEvidence,
        now: UnixSeconds,
    ) -> Result<TransitionOutcome, LifecycleError> {
        if let Some(outcome) = self.begin_operation(
            operation_id,
            LifecycleOperationKind::CloseAccountDeleteSpace,
            Some(snapshot.actor),
            OperationParameters::None,
            now,
            |lc| {
                lc.check_replay_owner(
                    snapshot,
                    operation_id,
                    Some((evidence, SensitiveOperationKind::CloseAccountDeleteSpace)),
                    now,
                )
            },
        )? {
            return Ok(outcome);
        }
        self.check_primary_owner(snapshot)?;
        let already_provider = if phase_is_open_or_voluntary_transfer(self.phase)
            || matches!(self.phase, LifecyclePhase::RecoveryHold { .. })
        {
            false
        } else if matches!(self.phase, LifecyclePhase::DeletePendingProvider { .. }) {
            true
        } else {
            return Err(LifecycleError::InvalidPhase);
        };
        if self
            .retained_token(RetainedTokenPurpose::ProviderDeletion)
            .is_some()
        {
            return Err(LifecycleError::InvalidPhase);
        }
        self.check_sensitive(
            evidence,
            snapshot,
            SensitiveOperationKind::CloseAccountDeleteSpace,
            operation_id,
            now,
        )?;
        let retain_until = Self::deadline_from(now, BACKGROUND_DELETION_RETENTION_SECS)?;
        let plan = self.plan(true, false)?;
        let kind = LifecycleEventKind::AccountClosedDeletingSpace;
        let mut effects = if already_provider {
            if let LifecyclePhase::DeletePendingProvider {
                cause,
                requested_by,
                ..
            } = &mut self.phase
            {
                *cause = DeleteCause::AccountClosureDelete;
                *requested_by = DeleteRequester::Owner;
            }
            let mut effects = self.audit_notify_member(kind);
            effects.push(LifecycleEffect::RevokeLeases);
            effects.push(LifecycleEffect::CancelInvites);
            effects.push(LifecycleEffect::ClearDeviceCacheOnNextConnect);
            effects
        } else {
            self.begin_delete(
                DeleteCause::AccountClosureDelete,
                DeleteRequester::Owner,
                kind,
                true,
                now,
            )?
        };
        effects.push(LifecycleEffect::Notify {
            target: NotifyTarget::FormerOwnerEmail(self.owner),
            kind,
        });
        effects.push(LifecycleEffect::RevokeAccountSessionsAndDevices);
        let token = RetainedToken {
            former_owner: self.owner,
            until: retain_until,
            purpose: RetainedTokenPurpose::ProviderDeletion,
        };
        self.retain_token(token);
        effects.push(token.retain_effect());
        Ok(self.finish_operation(
            plan,
            operation_id,
            LifecycleOperationKind::CloseAccountDeleteSpace,
            Some(snapshot.actor),
            OperationParameters::None,
            effects,
            now,
        ))
    }

    /// Chủ khôi phục space trong recovery hold (FR-14): chủ + thiết bị
    /// chính + quyền `Recover` + xác thực lại + `now < deadline`. Thành
    /// viên/hệ thống yêu cầu xóa thì khôi phục chỉ còn chủ (thành viên bị
    /// loại, epoch xoay, hủy lời mời, xóa cache thiết bị) và **không**
    /// phát `Notify { FormerMember, SpaceRecovered }`: bảng đóng H4
    /// ([`notify_target_event_allowed`]) cấm mọi thông báo cựu thành
    /// viên, gửi thủ công sau này đi kind/nguồn riêng với ID một lần
    /// (ngoài phạm vi aggregate này); chủ yêu cầu và thành viên còn thì giữ
    /// thành viên và báo thành viên hiện tại; thành viên đã rời thì chỉ
    /// còn chủ. Mọi lần khôi phục đều xoay epoch; điều kiện nền và
    /// nghĩa vụ token/xóa nguồn giữ nguyên.
    ///
    /// Khôi phục **loại thành viên** (yêu cầu xóa không phải của chủ
    /// và thành viên còn đó) tương đương thu hồi thành viên nên xét
    /// hạn chế tài khoản của chủ lúc tiêu thụ như `RevokeMember`
    /// lớp phòng thủ, presenter là thiết bị ảnh chụp: phía khởi tạo
    /// chờ đổi email mất email cũ (kể cả initiator `Unknown`) và
    /// hạn chế `Unknown` chặn trước mọi mutate và trước kết cục
    /// `AlreadyApplied` của thử lại exact, không đổi trạng thái,
    /// không tiêu hao định danh thao tác; thiết bị khác,
    /// `Known(None)` và khóa thuần `Locked(None)` qua. Thành viên
    /// bị loại ghi vào fingerprint
    /// ([`OperationParameters::Member`]) để thử lại exact kiểm lại
    /// đúng đích đó. Khôi phục giữ thành viên hoặc không còn thành
    /// viên thì inert với hạn chế, kể cả `Unknown`.
    ///
    /// # Errors
    ///
    /// Như [`SpaceLifecycle::request_delete`], cộng
    /// [`LifecycleError::DeadlinePassed`] khi `now >= deadline`.
    pub fn recover(
        &mut self,
        snapshot: &LifecycleSnapshot,
        operation_id: LifecycleOperationId,
        evidence: &SensitiveOperationEvidence,
        now: UnixSeconds,
    ) -> Result<TransitionOutcome, LifecycleError> {
        // Thành viên lần khôi phục này sẽ loại, suy từ pha hiện tại
        // trước mọi mutate; thử lại exact pha đã về `Open` và thành
        // viên đã trống nên đích loại lấy từ fingerprint đã ghi.
        let removed_member = match self.phase {
            LifecyclePhase::RecoveryHold { requested_by, .. }
                if requested_by != DeleteRequester::Owner =>
            {
                self.member
            }
            _ => None,
        };
        let parameters = match removed_member {
            Some(member) => OperationParameters::Member { member },
            // Cùng định danh với thao tác cuối là thử lại/xung đột:
            // giữ nguyên fingerprint đã ghi để `begin_operation` đối
            // chiếu loại/chủ thể/tham số như mọi thao tác khác.
            None => match self.last_operation {
                Some(last) if last.id == operation_id => last.parameters,
                _ => OperationParameters::None,
            },
        };
        if let Some(outcome) = self.begin_operation(
            operation_id,
            LifecycleOperationKind::Recover,
            Some(snapshot.actor),
            parameters,
            now,
            |lc| {
                lc.check_replay_owner(
                    snapshot,
                    operation_id,
                    Some((evidence, SensitiveOperationKind::Recover)),
                    now,
                )?;
                // Thử lại exact của khôi phục loại thành viên kiểm
                // lại hạn chế như thu hồi trước `AlreadyApplied`;
                // fingerprint `None` (giữ/không còn thành viên) inert.
                if let Some(last) = lc.last_operation
                    && let OperationParameters::Member { member } = last.parameters
                {
                    lc.check_recover_member_removal_restriction(snapshot, member)?;
                }
                Ok(())
            },
        )? {
            return Ok(outcome);
        }
        let role = self.validate_primary_snapshot(snapshot)?;
        let LifecyclePhase::RecoveryHold { deadline, .. } = self.phase else {
            return Err(LifecycleError::InvalidPhase);
        };
        if now >= deadline {
            return Err(LifecycleError::DeadlinePassed);
        }
        if role != Role::Owner || !self.authorize_action(snapshot, Action::Recover, now) {
            return Err(LifecycleError::NotAuthorized);
        }
        self.check_sensitive(
            evidence,
            snapshot,
            SensitiveOperationKind::Recover,
            operation_id,
            now,
        )?;
        if let Some(member) = removed_member {
            self.check_recover_member_removal_restriction(snapshot, member)?;
        }
        let plan = self.plan(true, true)?;
        let former_member = removed_member;
        if former_member.is_some() {
            self.member = None;
        }
        self.phase = LifecyclePhase::Open;
        let mut effects = vec![LifecycleEffect::Audit(LifecycleEventKind::SpaceRecovered)];
        if former_member.is_some() {
            // H4: không Notify cựu thành viên SpaceRecovered ở đây.
            effects.push(LifecycleEffect::CancelInvites);
            effects.push(LifecycleEffect::ClearDeviceCacheOnNextConnect);
        } else if self.member.is_some() {
            effects.push(LifecycleEffect::Notify {
                target: NotifyTarget::Member,
                kind: LifecycleEventKind::SpaceRecovered,
            });
        }
        effects.push(LifecycleEffect::RotateEpoch(plan.epoch));
        Ok(self.finish_operation(
            plan,
            operation_id,
            LifecycleOperationKind::Recover,
            Some(snapshot.actor),
            parameters,
            effects,
            now,
        ))
    }

    /// Quan sát thời gian, idempotent: recovery hold quá hạn chuyển chờ
    /// xóa provider; chờ chuyển chủ do đóng tài khoản quá hạn (kể cả
    /// đang chép: hủy chép, dọn đích) chuyển chờ xóa với nguyên nhân
    /// `TransferTimeout`, không khôi phục, token chép chuyển thành token
    /// xóa nền (không hủy trước khi xóa provider xong); vượt hạn mức quá
    /// hạn xử lý chỉ ghi nhận một lần và vẫn khóa. Chưa tới hạn là
    /// `NoChange` nhưng tiến mốc quan sát khi giờ mới hơn (tầng gọi ghi
    /// bản ghi; `NoChange` không mint/không tiêu hao định danh nguồn
    /// cho sổ nhật ký §11). Khi một lần `observe_time` `Applied` phát
    /// hai hiệu ứng audit — (`ProviderDeletionStarted`,
    /// `OverLimitOverdue`) hoặc (`TransferTimedOut`,
    /// `OverLimitOverdue`) — tầng gọi mint đúng một
    /// `LifecycleOperationId` cho giao dịch đó và append cả hai entry
    /// vào [`crate::space_audit_log::SpaceAuditLog`] trong cùng giao
    /// dịch theo đúng thứ tự hiệu ứng, cùng `occurred_at`; entry thứ
    /// hai lỗi (kể cả sổ đầy) rollback toàn giao dịch. Các method khác
    /// tự kiểm deadline của pha mình và từ chối
    /// khi đã quá hạn thay vì tự chuyển pha; quyền sau deadline thu hẹp ở
    /// [`SpaceLifecycle::authorize_action`] kể cả chưa observe.
    ///
    /// # Errors
    ///
    /// [`LifecycleError::ClockRollback`] hoặc tràn bộ đếm.
    pub fn observe_time(&mut self, now: UnixSeconds) -> Result<TransitionOutcome, LifecycleError> {
        self.check_clock(now)?;
        let phase_due = self
            .phase_deadline()
            .is_some_and(|deadline| now >= deadline);
        let overdue_due = self
            .over_limit
            .is_some_and(|over| now >= over.resolve_by && !over.overdue_noted);
        if !phase_due && !overdue_due {
            return self.record_observation(now);
        }
        // Plan (kiểm tràn) trước mọi mutation: lỗi không để trạng thái dở.
        let plan = self.plan(phase_due, false)?;
        let mut effects = Vec::new();
        if phase_due {
            match self.phase {
                LifecyclePhase::RecoveryHold {
                    cause,
                    requested_by,
                    ..
                } => {
                    self.phase = LifecyclePhase::DeletePendingProvider {
                        cause,
                        requested_by,
                        provider_progress: None,
                        definitive_failure: false,
                    };
                    self.provider_failure = None;
                    effects.extend(
                        self.audit_notify_present(LifecycleEventKind::ProviderDeletionStarted),
                    );
                    effects.push(LifecycleEffect::RevokeLeases);
                    effects.push(LifecycleEffect::BeginProviderDeletion);
                    effects.push(LifecycleEffect::ClearDeviceCacheOnNextConnect);
                }
                LifecyclePhase::TransferPendingClosure { transfer, .. } => {
                    self.transfer_timeout(transfer, None, &mut effects);
                }
                LifecyclePhase::TransferCopying { transfer, .. } => {
                    self.transfer_timeout(transfer, Some(transfer.id), &mut effects);
                }
                _ => unreachable!("phase_due only for due phases"),
            }
        }
        if overdue_due {
            if let Some(over) = self.over_limit {
                self.over_limit = Some(OverLimit {
                    overdue_noted: true,
                    ..over
                });
            }
            effects.push(LifecycleEffect::Audit(LifecycleEventKind::OverLimitOverdue));
            // `FormerOwnerEmail` + `OverLimitOverdue` ngoài bảng 9
            // (chờ xóa do đóng-chọn-xóa/timeout còn vượt hạn mức) bị
            // helper lọc, chỉ còn audit; chủ hiện tại vẫn nhận.
            self.push_owner_notify(&mut effects, LifecycleEventKind::OverLimitOverdue);
        }
        self.commit_system(plan, now);
        Ok(TransitionOutcome::Applied { effects })
    }

    fn transfer_timeout(
        &mut self,
        transfer: Transfer,
        copy_transfer: Option<TransferId>,
        effects: &mut Vec<LifecycleEffect>,
    ) {
        self.phase = LifecyclePhase::DeletePendingProvider {
            cause: DeleteCause::TransferTimeout,
            requested_by: DeleteRequester::System,
            provider_progress: None,
            definitive_failure: false,
        };
        self.provider_failure = None;
        effects.push(LifecycleEffect::Audit(LifecycleEventKind::TransferTimedOut));
        if self.member.is_some() {
            effects.push(LifecycleEffect::Notify {
                target: NotifyTarget::Member,
                kind: LifecycleEventKind::TransferTimedOut,
            });
        }
        effects.push(LifecycleEffect::Notify {
            target: NotifyTarget::FormerOwnerEmail(self.owner),
            kind: LifecycleEventKind::TransferTimedOut,
        });
        effects.push(LifecycleEffect::RevokeLeases);
        effects.push(LifecycleEffect::CancelInvites);
        push_cancel_copy(effects, copy_transfer);
        effects.push(LifecycleEffect::BeginProviderDeletion);
        // Token chép không hủy ở đây: nó là token xóa nền (R9) và chỉ hủy
        // khi xóa provider hoàn tất. Mốc giữ chuyển sang cửa sổ xóa nền
        // tính từ lúc đóng tài khoản theo cơ chế account_closure sở hữu
        // quan hệ 7/30 ngày; mốc xóa nền 30 ngày từ closed_at không
        // gia hạn đã chốt CTO-CLOSE-01.
        if let Some(token) = self.take_retained_token(RetainedTokenPurpose::TransferCopy {
            transfer_id: transfer.id,
        }) {
            let until =
                Self::deadline_after(transfer.requested_at, BACKGROUND_DELETION_RETENTION_SECS)
                    .unwrap_or(token.until)
                    .max(token.until);
            let token = RetainedToken {
                former_owner: token.former_owner,
                until,
                purpose: RetainedTokenPurpose::ProviderDeletion,
            };
            self.retain_token(token);
            effects.push(token.retain_effect());
        }
        effects.push(LifecycleEffect::ClearDeviceCacheOnNextConnect);
    }

    /// Xác nhận tiến độ xóa ở provider, idempotent theo tiến độ: một
    /// phần thì ở lại chờ xóa; cả phần đã xóa lẫn tổng đều không lùi sau
    /// khi đã ghi tiến độ. Tổng chỉ sửa **tăng** được (provider phát
    /// hiện thêm mục phải xóa) khi phần đã xóa không lùi; thu tổng
    /// xuống bằng phần đã xóa để tuyên bố `Complete` bị từ chối — phần
    /// chưa xóa không biến mất bằng cách sửa tổng. `Complete` đòi tổng
    /// ít nhất bằng tổng đã ghi và `deleted == total`. Lỗi tạm thời/
    /// vĩnh viễn ở lại kèm cờ và thông báo; cờ vĩnh viễn chỉ gỡ khi phần
    /// đã xóa thật sự tăng (bằng chứng `Progress` cùng tiến độ, hoặc chỉ
    /// tăng tổng, không gỡ cờ; lỗi tạm thời cùng tiến độ không hạ cấp
    /// cờ vĩnh viễn). Lỗi vĩnh viễn **không** phải ngõ cụt — tiến triển
    /// thật hoặc `Complete` đủ số sau đó vẫn thành `Deleted`. Lặp lại
    /// cùng tiến độ/cùng lỗi là `NoChange` không phát lại audit/thông
    /// báo; tầng gọi rate-limit bằng chứng đổi liên tục (doc module).
    /// Vòng đời không tự abandon: hết hạn giữ token/email 30 ngày, hủy
    /// token/email đã giữ và email kết quả thuộc cơ chế
    /// [`crate::account_closure`] sở hữu (mốc xóa nền 30 ngày từ
    /// `closed_at` không gia hạn đã chốt CTO-CLOSE-01); abandon không
    /// tuyên bố `Deleted`.
    /// `Deleted` giải phóng quota, xóa nhật ký và hủy token xóa space;
    /// token xóa nguồn (nếu nghĩa vụ nguồn còn chờ) **không** hủy ở đây.
    ///
    /// # Errors
    ///
    /// Sai pha, bằng chứng lệch/quá cửa sổ hoặc tiến độ lùi.
    pub fn confirm_provider_deletion(
        &mut self,
        evidence: &ProviderDeletionEvidence,
        now: UnixSeconds,
    ) -> Result<TransitionOutcome, LifecycleError> {
        self.check_clock(now)?;
        Self::check_bound_window(
            evidence.space_id == self.space_id,
            evidence.observed_at,
            evidence.valid_until,
            crate::cto_policy::PROVIDER_ASSERTION_WINDOW_SECS,
            now,
        )?;
        if evidence.deleted > evidence.total
            || (evidence.outcome == ProviderDeletionOutcome::Complete
                && evidence.deleted != evidence.total)
        {
            return Err(LifecycleError::EvidenceMismatch);
        }
        if matches!(self.phase, LifecyclePhase::Deleted { .. }) {
            return if evidence.outcome == ProviderDeletionOutcome::Complete {
                self.record_observation(now)
            } else {
                Err(LifecycleError::InvalidPhase)
            };
        }
        let LifecyclePhase::DeletePendingProvider {
            cause,
            requested_by,
            provider_progress,
            definitive_failure,
        } = self.phase
        else {
            return Err(LifecycleError::InvalidPhase);
        };
        if let Some(progress) = provider_progress
            && (evidence.deleted < progress.deleted || evidence.total < progress.total)
        {
            return Err(LifecycleError::ProviderProgressRegression);
        }
        let new_progress = ProviderProgress {
            total: evidence.total,
            deleted: evidence.deleted,
        };
        let unchanged = provider_progress == Some(new_progress);
        // Cờ lỗi vĩnh viễn chỉ gỡ khi phần đã xóa thật sự tăng; tăng
        // tổng đơn thuần là thông tin mới nhưng chưa phải tiến triển xóa.
        let deleted_advanced =
            provider_progress.is_none_or(|progress| evidence.deleted > progress.deleted);
        match evidence.outcome {
            // Cùng tiến độ không gỡ cờ lỗi nào và không phát lại audit.
            ProviderDeletionOutcome::Progress if unchanged => {
                return self.record_observation(now);
            }
            // Lỗi tạm thời cùng tiến độ không hạ cấp cờ vĩnh viễn đã ghi
            // và không phát lại thông báo khi lỗi đã được ghi nhận.
            ProviderDeletionOutcome::TemporaryFailure
                if unchanged && self.provider_failure.is_some() =>
            {
                return self.record_observation(now);
            }
            ProviderDeletionOutcome::DefinitiveFailure if unchanged && definitive_failure => {
                return self.record_observation(now);
            }
            _ => {}
        }
        match evidence.outcome {
            ProviderDeletionOutcome::Complete => {
                let plan = self.plan(true, false)?;
                self.phase = LifecyclePhase::Deleted {
                    cause,
                    deleted_at: now,
                };
                self.security_lock = false;
                self.cloud_quota_policy_lock = false;
                self.over_limit = None;
                self.expired_awaiting_extension = false;
                self.provider_failure = None;
                let mut effects = self.audit_notify_present(LifecycleEventKind::SpaceDeleted);
                effects.push(LifecycleEffect::ReleaseQuota);
                effects.push(LifecycleEffect::DeleteAuditLog);
                if let Some(token) =
                    self.take_retained_token(RetainedTokenPurpose::ProviderDeletion)
                {
                    effects.push(token.destroy_effect());
                }
                effects.push(LifecycleEffect::ClearDeviceCacheOnNextConnect);
                self.commit_system(plan, now);
                Ok(TransitionOutcome::Applied { effects })
            }
            outcome => {
                let plan = self.plan(false, false)?;
                let definitive_failure = match outcome {
                    ProviderDeletionOutcome::DefinitiveFailure => true,
                    // Tiến triển thật (phần đã xóa tăng) mới gỡ cờ; chỉ
                    // tăng tổng hoặc báo lỗi tạm thời thì giữ nguyên.
                    _ => definitive_failure && !deleted_advanced,
                };
                self.phase = LifecyclePhase::DeletePendingProvider {
                    cause,
                    requested_by,
                    provider_progress: Some(new_progress),
                    definitive_failure,
                };
                self.provider_failure = if definitive_failure {
                    Some(ProviderDeletionOutcome::DefinitiveFailure)
                } else {
                    match outcome {
                        ProviderDeletionOutcome::Progress => None,
                        other => Some(other),
                    }
                };
                let effects = match outcome {
                    ProviderDeletionOutcome::Progress => vec![LifecycleEffect::Audit(
                        LifecycleEventKind::ProviderDeletionProgress,
                    )],
                    _ => self.audit_notify_present(LifecycleEventKind::ProviderDeletionFailed),
                };
                self.commit_system(plan, now);
                Ok(TransitionOutcome::Applied { effects })
            }
        }
    }
}

impl SpaceLifecycle {
    /// Chủ yêu cầu chuyển chủ tự nguyện (FR-15): quyền
    /// `TransferOwnership` (chỉ `Active`, chủ, thiết bị chính) + xác thực
    /// lại + có thành viên. Vào chờ không hạn, trạng thái nền không đổi,
    /// chỉ `generation` tăng (chưa ảnh hưởng thẩm quyền). Xóa nguồn của
    /// lần chuyển trước chưa xong thì chặn (không ghi đè nghĩa vụ);
    /// `transfer_id` trùng lần vừa xác nhận xóa nguồn cũng bị từ chối
    /// (định danh duy nhất toàn lịch sử, doc module).
    ///
    /// # Errors
    ///
    /// Ảnh chụp/bằng chứng lệch, không đủ quyền hoặc sai pha.
    pub fn request_transfer(
        &mut self,
        snapshot: &LifecycleSnapshot,
        operation_id: LifecycleOperationId,
        transfer_id: TransferId,
        evidence: &SensitiveOperationEvidence,
        now: UnixSeconds,
    ) -> Result<TransitionOutcome, LifecycleError> {
        let parameters = OperationParameters::Transfer { transfer_id };
        if let Some(outcome) = self.begin_operation(
            operation_id,
            LifecycleOperationKind::RequestTransfer,
            Some(snapshot.actor),
            parameters,
            now,
            |lc| {
                lc.check_replay_owner(
                    snapshot,
                    operation_id,
                    Some((evidence, SensitiveOperationKind::TransferOwnership)),
                    now,
                )
            },
        )? {
            return Ok(outcome);
        }
        let role = self.validate_primary_snapshot(snapshot)?;
        let transfer = self.new_transfer(role, transfer_id, now)?;
        if !self.authorize_action(snapshot, Action::TransferOwnership, now) {
            return Err(LifecycleError::NotAuthorized);
        }
        self.check_sensitive(
            evidence,
            snapshot,
            SensitiveOperationKind::TransferOwnership,
            operation_id,
            now,
        )?;
        let plan = self.plan(false, false)?;
        self.phase = LifecyclePhase::TransferWaiting { transfer };
        let effects = vec![
            LifecycleEffect::Audit(LifecycleEventKind::TransferRequested),
            LifecycleEffect::Notify {
                target: NotifyTarget::Member,
                kind: LifecycleEventKind::TransferRequested,
            },
        ];
        Ok(self.finish_operation(
            plan,
            operation_id,
            LifecycleOperationKind::RequestTransfer,
            Some(snapshot.actor),
            parameters,
            effects,
            now,
        ))
    }

    /// Chủ hủy chuyển chủ tự nguyện đang chờ/đang chép: về `Open`, đang
    /// chép thì hủy chép, dọn đích và gỡ đóng băng ghi. Hủy lúc chờ chỉ
    /// tăng `generation`; hủy lúc chép tăng `policy_version`. Chuyển chủ
    /// do đóng tài khoản không hủy được. Hủy không đòi xác thực lại
    /// (chủ trên thiết bị chính rút lại yêu cầu của chính mình; security-
    /// rules §5.3 đòi xác thực lại cho chuyển chủ, không cho hủy).
    ///
    /// # Errors
    ///
    /// Ảnh chụp lệch, không phải chủ/thiết bị chính hoặc sai pha.
    pub fn cancel_transfer(
        &mut self,
        snapshot: &LifecycleSnapshot,
        operation_id: LifecycleOperationId,
        now: UnixSeconds,
    ) -> Result<TransitionOutcome, LifecycleError> {
        if let Some(outcome) = self.begin_operation(
            operation_id,
            LifecycleOperationKind::CancelTransfer,
            Some(snapshot.actor),
            OperationParameters::None,
            now,
            |lc| lc.check_replay_owner(snapshot, operation_id, None, now),
        )? {
            return Ok(outcome);
        }
        self.check_primary_owner(snapshot)?;
        let copy_transfer = match self.phase {
            LifecyclePhase::TransferWaiting { .. } => None,
            LifecyclePhase::TransferCopying {
                transfer,
                origin: TransferOrigin::Voluntary,
                ..
            } => Some(transfer.id),
            _ => return Err(LifecycleError::InvalidPhase),
        };
        let plan = self.plan(copy_transfer.is_some(), false)?;
        self.phase = LifecyclePhase::Open;
        let mut effects = vec![
            LifecycleEffect::Audit(LifecycleEventKind::TransferCancelled),
            LifecycleEffect::Notify {
                target: NotifyTarget::Member,
                kind: LifecycleEventKind::TransferCancelled,
            },
        ];
        push_cancel_copy(&mut effects, copy_transfer);
        Ok(self.finish_operation(
            plan,
            operation_id,
            LifecycleOperationKind::CancelTransfer,
            Some(snapshot.actor),
            OperationParameters::None,
            effects,
            now,
        ))
    }

    /// Người nhận bắt đầu chép dữ liệu sang cloud của mình, chung đường
    /// cho chuyển tự nguyện và đóng tài khoản: xác thực lại của người
    /// nhận (chuyển chủ là thao tác nhạy cảm, security-rules §5.3) +
    /// bằng chứng sẵn sàng `Ready` dung lượng trống đủ, gắn space +
    /// người nhận, trong cửa sổ hiệu lực. Tổng phải chép chốt tại đây
    /// để commit đối chiếu. Vào pha chép, ghi bị đóng băng. Quá deadline
    /// đóng tài khoản, khóa bảo mật, khóa cloud/quota của chủ cũ hoặc
    /// (tự nguyện) hết hạn chờ gia hạn đều chặn chép fail-closed.
    ///
    /// # Errors
    ///
    /// Ảnh chụp/bằng chứng lệch, chưa sẵn sàng, sai pha hoặc quá hạn.
    pub fn begin_transfer_copy(
        &mut self,
        snapshot: &LifecycleSnapshot,
        operation_id: LifecycleOperationId,
        evidence: &SensitiveOperationEvidence,
        readiness: &RecipientCloudReadinessEvidence,
        now: UnixSeconds,
    ) -> Result<TransitionOutcome, LifecycleError> {
        let parameters = OperationParameters::BeginCopy {
            readiness: readiness.state,
        };
        if let Some(outcome) = self.begin_operation(
            operation_id,
            LifecycleOperationKind::BeginTransferCopy,
            Some(snapshot.actor),
            parameters,
            now,
            |lc| lc.check_begin_copy_evidence(snapshot, operation_id, evidence, readiness, now),
        )? {
            return Ok(outcome);
        }
        let _role = self.validate_primary_snapshot(snapshot)?;
        let (transfer, origin, closure_deadline) = match self.phase {
            LifecyclePhase::TransferWaiting { transfer } => {
                (transfer, TransferOrigin::Voluntary, None)
            }
            LifecyclePhase::TransferPendingClosure { transfer, deadline } => {
                if now >= deadline {
                    return Err(LifecycleError::DeadlinePassed);
                }
                (transfer, TransferOrigin::AccountClosure, Some(deadline))
            }
            _ => return Err(LifecycleError::InvalidPhase),
        };
        if snapshot.actor != transfer.to_member {
            return Err(LifecycleError::NotAuthorized);
        }
        if self.security_lock
            || self.cloud_quota_policy_lock
            || (origin == TransferOrigin::Voluntary && self.expired_awaiting_extension)
        {
            return Err(LifecycleError::NotAuthorized);
        }
        self.check_begin_copy_evidence(snapshot, operation_id, evidence, readiness, now)?;
        let RecipientCloudReadiness::Ready { required, .. } = readiness.state else {
            return Err(LifecycleError::ReadinessNotReady);
        };
        let required_copy_total = required;
        let plan = self.plan(true, false)?;
        self.phase = LifecyclePhase::TransferCopying {
            transfer,
            origin,
            copy_started_at: now,
            closure_deadline,
            required_copy_total,
        };
        let effects = self.audit_notify_present(LifecycleEventKind::TransferCopyStarted);
        Ok(self.finish_operation(
            plan,
            operation_id,
            LifecycleOperationKind::BeginTransferCopy,
            Some(snapshot.actor),
            parameters,
            effects,
            now,
        ))
    }

    /// Commit chuyển chủ và terminal hóa ô lời mời cùng một bước.
    /// Kiểm slot đúng space/chủ hiện tại trước, stage vòng đời bằng
    /// rehydrate nội bộ (không mở API sealed), prevalidate ô, rồi
    /// chỉ swap không thể thất bại. Lỗi giữ nguyên cả hai aggregate.
    /// Exact retry không xóa lời mời mới của chủ mới và không phát lại audit.
    ///
    /// G1 **bắt buộc** giữ cùng một transaction cho hàng rào app,
    /// sổ hạn mức, cấu hình, membership, vòng đời, slot cùng bản
    /// ghi invite terminal và audit riêng do chuyển chủ. Không
    /// nối facade trước cross-review đầy đủ điều kiện này.
    ///
    /// # Errors
    /// Snapshot, slot binding, lifecycle/evidence hoặc invite không hợp lệ.
    ///
    /// ```compile_fail
    /// use duovault_domain::lifecycle::SpaceLifecycle;
    /// fn bypass(lifecycle: &mut SpaceLifecycle) {
    ///     let _ = lifecycle.commit_transfer(todo!(), todo!(), todo!(), todo!(), todo!(), todo!(), todo!());
    /// }
    /// ```
    #[allow(clippy::too_many_arguments)]
    pub fn commit_transfer_with_invite(
        &mut self,
        invite_slot: &mut crate::invite::SpaceInviteSlot,
        snapshot: &LifecycleSnapshot,
        operation_id: LifecycleOperationId,
        evidence: &SensitiveOperationEvidence,
        verification: &CopyVerification,
        capacity: &RecipientCapacityEvidence,
        ownership: &RecipientOwnershipEvidence,
        now: UnixSeconds,
    ) -> Result<OwnershipTransferWithInviteOutcome, LifecycleError> {
        if invite_slot.space_id() != self.space_id
            || invite_slot.owner_id() != self.owner
            || invite_slot.current().is_some_and(|invite| {
                invite.space_id() != self.space_id || invite.owner_id() != self.owner
            })
        {
            return Err(LifecycleError::SnapshotMismatch);
        }
        let mut staged = Self::rehydrate(
            self.to_record(),
            &ExpectedLifecycleBinding {
                space_id: self.space_id,
                owner: self.owner,
                member: self.member,
                epoch: self.epoch,
                policy_version: self.policy_version,
            },
            now,
        )?;
        let transition = staged.commit_transfer(
            snapshot,
            operation_id,
            evidence,
            verification,
            capacity,
            ownership,
            now,
        )?;
        if matches!(transition, TransitionOutcome::AlreadyApplied) {
            return Ok(OwnershipTransferWithInviteOutcome {
                transition,
                terminal_invite: None,
                invite_audit: None,
            });
        }
        if !matches!(transition, TransitionOutcome::Applied { .. }) || staged.owner == self.owner {
            return Err(LifecycleError::InvalidRecord);
        }
        let plan = invite_slot
            .prepare_owner_transfer(self.space_id, self.owner, staged.owner, now)
            .map_err(|_| LifecycleError::InvalidRecord)?;
        let (terminal_invite, invite_audit) = plan.commit();
        *self = staged;
        Ok(OwnershipTransferWithInviteOutcome {
            transition,
            terminal_invite,
            invite_audit,
        })
    }

    /// Commit chuyển chủ, chung đường tự nguyện/đóng tài khoản: xác thực
    /// lại của người nhận, bản chép kiểm chứng đủ đúng tổng đã chốt lúc
    /// bắt đầu chép và đích còn kết nối, bằng chứng sở hữu/dung lượng
    /// người nhận gắn space + người nhận trong cửa sổ hiệu lực. Nguyên
    /// tử: chủ thành người nhận, thành viên trống (chủ cũ bị loại),
    /// epoch xoay, về `Open`, hạch toán quota chuyển sang chủ mới.
    /// Điều kiện gắn chủ cũ (khóa cloud/quota thường, vượt hạn mức cũ,
    /// hết hạn chờ gia hạn) được xóa theo bằng chứng đích; vượt hạn mức
    /// của người nhận vẫn commit kèm khóa 7 ngày. Commit tại/sau deadline
    /// đóng tài khoản, khi khóa bảo mật, hoặc khi xóa nguồn lần trước
    /// chưa xong đều bị từ chối. Token chép (đóng tài khoản) chuyển
    /// thành token xóa nguồn, chỉ hủy sau xác nhận xóa nguồn. Khi vượt
    /// hạn mức, kết cục `Applied` phát hai hiệu ứng audit
    /// (`TransferCommitted` rồi `OverLimitStarted`): tầng gọi append
    /// cả hai entry vào [`crate::space_audit_log::SpaceAuditLog`]
    /// trong cùng giao dịch commit, chung `operation_id` này và cùng
    /// `occurred_at`, theo đúng thứ tự hiệu ứng; entry thứ hai lỗi (kể
    /// cả sổ đầy) rollback toàn giao dịch.
    ///
    /// # Errors
    ///
    /// Ảnh chụp/bằng chứng lệch, bản chép chưa đủ, đích mất kết nối, sai
    /// pha hoặc quá hạn đóng tài khoản.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_transfer(
        &mut self,
        snapshot: &LifecycleSnapshot,
        operation_id: LifecycleOperationId,
        evidence: &SensitiveOperationEvidence,
        verification: &CopyVerification,
        capacity: &RecipientCapacityEvidence,
        ownership: &RecipientOwnershipEvidence,
        now: UnixSeconds,
    ) -> Result<TransitionOutcome, LifecycleError> {
        // Fingerprint idempotency: `Unknown` không mang tổng nên ghi 0.
        let (transfer_id, total) = match *verification {
            CopyVerification::Complete {
                transfer_id, total, ..
            }
            | CopyVerification::Incomplete {
                transfer_id, total, ..
            } => (transfer_id, total),
            CopyVerification::Unknown { transfer_id, .. } => (transfer_id, ByteCount::new(0)),
        };
        let parameters = OperationParameters::Commit {
            transfer_id,
            total,
            used_after: capacity.used_after,
            limit: capacity.limit,
            owned_spaces_before_transfer: ownership.owned_spaces_before_transfer,
            max_owned_spaces: ownership.max_owned_spaces,
        };
        if let Some(outcome) = self.begin_operation(
            operation_id,
            LifecycleOperationKind::CommitTransfer,
            Some(snapshot.actor),
            parameters,
            now,
            |lc| {
                lc.check_commit_evidence(
                    snapshot,
                    operation_id,
                    evidence,
                    verification,
                    capacity,
                    ownership,
                    now,
                    None,
                )
            },
        )? {
            return Ok(outcome);
        }
        let _role = self.validate_primary_snapshot(snapshot)?;
        let (transfer, origin, closure_deadline, required_copy_total) = match self.phase {
            LifecyclePhase::TransferCopying {
                transfer,
                origin,
                closure_deadline,
                required_copy_total,
                ..
            } => (transfer, origin, closure_deadline, required_copy_total),
            _ => return Err(LifecycleError::InvalidPhase),
        };
        if self.pending_source_deletion.is_some() {
            return Err(LifecycleError::InvalidPhase);
        }
        if let Some(deadline) = closure_deadline
            && now >= deadline
        {
            return Err(LifecycleError::DeadlinePassed);
        }
        if snapshot.actor != transfer.to_member {
            return Err(LifecycleError::NotAuthorized);
        }
        if self.security_lock
            || (origin == TransferOrigin::Voluntary && self.expired_awaiting_extension)
        {
            return Err(LifecycleError::NotAuthorized);
        }
        self.check_commit_evidence(
            snapshot,
            operation_id,
            evidence,
            verification,
            capacity,
            ownership,
            now,
            Some((transfer.id, required_copy_total)),
        )?;
        // Token chép của đóng tài khoản phải còn để chuyển mục đích.
        let copy_token = if origin == TransferOrigin::AccountClosure {
            Some(
                self.retained_token(RetainedTokenPurpose::TransferCopy {
                    transfer_id: transfer.id,
                })
                .ok_or(LifecycleError::InvalidPhase)?,
            )
        } else {
            None
        };
        let admission = ownership_admission(
            ownership.owned_spaces_before_transfer,
            ownership.max_owned_spaces,
            OwnershipSource::ReceivedByTransfer,
        );
        let over = admission == OwnershipAdmission::AllowedButLockedOverLimit
            || capacity.used_after > capacity.limit;
        let resolve_by = if over {
            Some(Self::deadline_from(now, OVER_LIMIT_RESOLVE_SECS)?)
        } else {
            None
        };
        let plan = self.plan(true, true)?;
        let former_owner = self.owner;
        self.owner = transfer.to_member;
        self.member = None;
        self.phase = LifecyclePhase::Open;
        // Điều kiện gắn chủ cũ không thừa hưởng sang chủ mới.
        self.cloud_quota_policy_lock = false;
        self.expired_awaiting_extension = false;
        self.over_limit = resolve_by.map(|resolve_by| OverLimit {
            since: now,
            resolve_by,
            overdue_noted: false,
        });
        self.pending_source_deletion = Some(PendingSourceDeletion {
            transfer_id: transfer.id,
            former_owner,
            failure_noted: false,
        });
        let former_target = if origin == TransferOrigin::AccountClosure {
            NotifyTarget::FormerOwnerEmail(former_owner)
        } else {
            NotifyTarget::FormerOwner
        };
        let mut effects = vec![
            LifecycleEffect::Audit(LifecycleEventKind::TransferCommitted),
            LifecycleEffect::Notify {
                target: NotifyTarget::Owner,
                kind: LifecycleEventKind::TransferCommitted,
            },
            LifecycleEffect::Notify {
                target: former_target,
                kind: LifecycleEventKind::TransferCommitted,
            },
            LifecycleEffect::RevokeLeases,
            LifecycleEffect::CancelInvites,
            LifecycleEffect::RotateEpoch(plan.epoch),
            LifecycleEffect::TransferQuotaAccounting {
                from_owner: former_owner,
                to_owner: transfer.to_member,
            },
            LifecycleEffect::DeleteSourceAfterTransfer {
                transfer_id: transfer.id,
            },
        ];
        if let Some(token) = copy_token {
            let token = RetainedToken {
                former_owner: token.former_owner,
                until: token.until,
                purpose: RetainedTokenPurpose::SourceDeletion {
                    transfer_id: transfer.id,
                },
            };
            let _ = self.take_retained_token(RetainedTokenPurpose::TransferCopy {
                transfer_id: transfer.id,
            });
            self.retain_token(token);
            effects.push(token.retain_effect());
        }
        effects.push(LifecycleEffect::ClearDeviceCacheOnNextConnect);
        if over {
            effects.push(LifecycleEffect::Audit(LifecycleEventKind::OverLimitStarted));
            effects.push(LifecycleEffect::Notify {
                target: NotifyTarget::Owner,
                kind: LifecycleEventKind::OverLimitStarted,
            });
        }
        Ok(self.finish_operation(
            plan,
            operation_id,
            LifecycleOperationKind::CommitTransfer,
            Some(snapshot.actor),
            parameters,
            effects,
            now,
        ))
    }

    /// Xác nhận xóa dữ liệu nguồn sau commit, idempotent theo trạng thái
    /// chờ và dùng được ở mọi pha (kể cả `Deleted`): xong thì ghi nhận và
    /// hủy đúng token xóa nguồn; thất bại giữ nguyên chờ, báo chủ hiện
    /// tại và chủ cũ (email nếu tài khoản đã đóng), không rollback.
    /// Method không mang `LifecycleOperationId`: khi vòng đời chưa
    /// `Deleted`, tầng gọi mint đúng một định danh nguồn cho giao dịch
    /// `Applied` phát `Audit(SourceDeletionFailed)`/
    /// `Audit(SourceDeletionConfirmed)` (hai giao dịch là hai định
    /// danh khác nhau) và append vào
    /// [`crate::space_audit_log::SpaceAuditLog`] cùng giao dịch;
    /// `NoChange` không mint/không tiêu hao. Khi vòng đời đã
    /// `Deleted`, hiệu ứng audit đó không tiêu thụ vào sổ space —
    /// không mint định danh/khẳng định, không append, không hồi sinh
    /// tombstone, không trì hoãn `Deleted`/đóng sổ — nhưng
    /// `Notify`/hủy token đi kèm vẫn thực thi và chuyển trạng thái vẫn
    /// commit (điểm chờ Smith: lưu bằng chứng xóa nguồn sau `Deleted`
    /// ở nhật ký cấp tài khoản/sink nền hay không, mặc định không lưu
    /// vào sổ space).
    ///
    /// # Errors
    ///
    /// Bằng chứng lệch/quá cửa sổ, không có xóa nguồn đang chờ, hoặc kết
    /// quả không khẳng định được.
    pub fn confirm_source_deletion(
        &mut self,
        evidence: &SourceDeletionEvidence,
        now: UnixSeconds,
    ) -> Result<TransitionOutcome, LifecycleError> {
        self.check_clock(now)?;
        // Thứ tự kiểm: gắn kết space -> pending/`transfer_id` -> độ
        // dài/độ tươi cửa sổ -> outcome. `transfer_id` là một phần của
        // gắn kết nên lệch transfer (hay không còn pending, trừ lặp
        // lại lần đã xác nhận) phải thắng cửa sổ quá dài/hết hạn.
        if evidence.space_id != self.space_id {
            return Err(LifecycleError::EvidenceMismatch);
        }
        let pending = self.pending_source_deletion;
        match pending {
            None if !(evidence.outcome == SourceDeletionOutcome::Complete
                && self.last_source_deletion_confirmed == Some(evidence.transfer_id)) =>
            {
                return Err(LifecycleError::InvalidPhase);
            }
            Some(pending) if evidence.transfer_id != pending.transfer_id => {
                return Err(LifecycleError::EvidenceMismatch);
            }
            None | Some(_) => {}
        }
        Self::check_window(
            evidence.observed_at,
            evidence.valid_until,
            crate::cto_policy::PROVIDER_ASSERTION_WINDOW_SECS,
            now,
        )?;
        let Some(pending) = pending else {
            // Lặp lại lần xóa nguồn đã xác nhận: idempotent, nhưng chỉ
            // sau khi cửa sổ bằng chứng đã qua kiểm ở trên.
            return self.record_observation(now);
        };
        let former_target = if self
            .retained_token(RetainedTokenPurpose::SourceDeletion {
                transfer_id: pending.transfer_id,
            })
            .is_some()
        {
            NotifyTarget::FormerOwnerEmail(pending.former_owner)
        } else {
            NotifyTarget::FormerOwner
        };
        match evidence.outcome {
            SourceDeletionOutcome::Unknown => Err(LifecycleError::EvidenceMismatch),
            SourceDeletionOutcome::Failed if pending.failure_noted => self.record_observation(now),
            SourceDeletionOutcome::Failed => {
                let plan = self.plan(false, false)?;
                self.pending_source_deletion = Some(PendingSourceDeletion {
                    failure_noted: true,
                    ..pending
                });
                let effects = self.audit_notify_owner_and_former(
                    LifecycleEventKind::SourceDeletionFailed,
                    former_target,
                );
                self.commit_system(plan, now);
                Ok(TransitionOutcome::Applied { effects })
            }
            SourceDeletionOutcome::Complete => {
                let plan = self.plan(false, false)?;
                self.pending_source_deletion = None;
                self.last_source_deletion_confirmed = Some(pending.transfer_id);
                let mut effects = self.audit_notify_owner_and_former(
                    LifecycleEventKind::SourceDeletionConfirmed,
                    former_target,
                );
                if let Some(token) =
                    self.take_retained_token(RetainedTokenPurpose::SourceDeletion {
                        transfer_id: pending.transfer_id,
                    })
                {
                    effects.push(token.destroy_effect());
                }
                self.commit_system(plan, now);
                Ok(TransitionOutcome::Applied { effects })
            }
        }
    }

    /// Chủ đóng tài khoản khi còn thành viên và chọn chuyển chủ (FR-15):
    /// vào chờ chuyển chủ tối đa 7 ngày, giữ riêng token chép tới
    /// deadline, thu hồi phiên/thiết bị tài khoản, báo thành viên và
    /// email chủ cũ, xóa cache thiết bị ở lần kết nối sau. Chép/commit
    /// đi chung đường nguồn đóng tài khoản. Xóa nguồn lần trước chưa
    /// xong, hoặc `transfer_id` trùng lần vừa xác nhận xóa nguồn, thì
    /// chặn (định danh duy nhất toàn lịch sử, doc module).
    ///
    /// # Errors
    ///
    /// Ảnh chụp/bằng chứng lệch, không phải chủ/thiết bị chính, không có
    /// thành viên hoặc sai pha.
    pub fn begin_account_closure_transfer(
        &mut self,
        snapshot: &LifecycleSnapshot,
        operation_id: LifecycleOperationId,
        transfer_id: TransferId,
        evidence: &SensitiveOperationEvidence,
        now: UnixSeconds,
    ) -> Result<TransitionOutcome, LifecycleError> {
        let parameters = OperationParameters::Transfer { transfer_id };
        if let Some(outcome) = self.begin_operation(
            operation_id,
            LifecycleOperationKind::BeginAccountClosureTransfer,
            Some(snapshot.actor),
            parameters,
            now,
            |lc| {
                lc.check_replay_owner(
                    snapshot,
                    operation_id,
                    Some((evidence, SensitiveOperationKind::AccountClosureTransfer)),
                    now,
                )
            },
        )? {
            return Ok(outcome);
        }
        let role = self.validate_primary_snapshot(snapshot)?;
        let transfer = self.new_transfer(role, transfer_id, now)?;
        self.check_sensitive(
            evidence,
            snapshot,
            SensitiveOperationKind::AccountClosureTransfer,
            operation_id,
            now,
        )?;
        let deadline = Self::deadline_from(now, ACCOUNT_CLOSURE_TRANSFER_SECS)?;
        let plan = self.plan(true, false)?;
        self.phase = LifecyclePhase::TransferPendingClosure { transfer, deadline };
        let token = RetainedToken {
            former_owner: self.owner,
            until: deadline,
            purpose: RetainedTokenPurpose::TransferCopy { transfer_id },
        };
        self.retain_token(token);
        let effects = vec![
            LifecycleEffect::Audit(LifecycleEventKind::AccountClosureTransferStarted),
            LifecycleEffect::Notify {
                target: NotifyTarget::Member,
                kind: LifecycleEventKind::AccountClosureTransferStarted,
            },
            LifecycleEffect::Notify {
                target: NotifyTarget::FormerOwnerEmail(self.owner),
                kind: LifecycleEventKind::AccountClosureTransferStarted,
            },
            LifecycleEffect::RevokeAccountSessionsAndDevices,
            LifecycleEffect::RevokeLeases,
            LifecycleEffect::CancelInvites,
            token.retain_effect(),
            LifecycleEffect::ClearDeviceCacheOnNextConnect,
        ];
        Ok(self.finish_operation(
            plan,
            operation_id,
            LifecycleOperationKind::BeginAccountClosureTransfer,
            Some(snapshot.actor),
            parameters,
            effects,
            now,
        ))
    }
}

impl SpaceLifecycle {
    /// Hệ thống quan sát space tới hạn: hành vi ngừng quyền đặt hàng rào
    /// hết hạn chờ gia hạn, thu hồi lease thành viên; hành vi xóa đi
    /// đường yêu cầu xóa hệ thống theo cơ chế xóa của space (giữ 24 giờ
    /// thì vào recovery hold nguyên nhân hết hạn). Chưa tới hạn bị từ
    /// chối; quan sát lại cùng kết cục là `NoChange`.
    ///
    /// # Errors
    ///
    /// Bằng chứng lệch/quá cửa sổ, chưa tới hạn, sai pha hoặc xung đột
    /// khóa idempotency.
    pub fn observe_space_expiry(
        &mut self,
        operation_id: LifecycleOperationId,
        evidence: &ExpiryEvidence,
        now: UnixSeconds,
    ) -> Result<TransitionOutcome, LifecycleError> {
        let parameters = OperationParameters::Expiry {
            deadline: evidence.deadline,
            behavior: evidence.behavior,
        };
        if let Some(outcome) = self.begin_operation(
            operation_id,
            LifecycleOperationKind::ObserveSpaceExpiry,
            None,
            parameters,
            now,
            |lc| lc.check_expiry_evidence(evidence, now),
        )? {
            return Ok(outcome);
        }
        self.check_expiry_evidence(evidence, now)?;
        match evidence.behavior {
            ExpiryBehavior::CeaseAccess => {
                if self.expired_awaiting_extension {
                    return self.record_no_change(
                        operation_id,
                        LifecycleOperationKind::ObserveSpaceExpiry,
                        None,
                        parameters,
                        now,
                    );
                }
                if !phase_is_open_or_voluntary_transfer(self.phase) {
                    return Err(LifecycleError::InvalidPhase);
                }
                let plan = self.plan(true, false)?;
                self.expired_awaiting_extension = true;
                let mut effects =
                    self.audit_notify_present(LifecycleEventKind::SpaceExpiredAccessCeased);
                effects.push(LifecycleEffect::RevokeMemberLeases);
                effects.push(LifecycleEffect::CancelInvites);
                effects.push(LifecycleEffect::ClearDeviceCacheOnNextConnect);
                Ok(self.finish_operation(
                    plan,
                    operation_id,
                    LifecycleOperationKind::ObserveSpaceExpiry,
                    None,
                    parameters,
                    effects,
                    now,
                ))
            }
            ExpiryBehavior::DeleteSpace => {
                if let LifecyclePhase::RecoveryHold {
                    cause: DeleteCause::SpaceExpiry,
                    ..
                } = self.phase
                {
                    return self.record_no_change(
                        operation_id,
                        LifecycleOperationKind::ObserveSpaceExpiry,
                        None,
                        parameters,
                        now,
                    );
                }
                if !phase_is_open_or_voluntary_transfer(self.phase) {
                    return Err(LifecycleError::InvalidPhase);
                }
                let plan = self.plan(true, false)?;
                let effects = self.begin_delete(
                    DeleteCause::SpaceExpiry,
                    DeleteRequester::System,
                    LifecycleEventKind::DeleteRequested,
                    false,
                    now,
                )?;
                Ok(self.finish_operation(
                    plan,
                    operation_id,
                    LifecycleOperationKind::ObserveSpaceExpiry,
                    None,
                    parameters,
                    effects,
                    now,
                ))
            }
        }
    }

    /// Chủ gia hạn space đã hết hạn chờ gia hạn: xác thực lại, hạn mới ở
    /// tương lai, gỡ hàng rào hết hạn. Không đưa thành viên đã bị loại
    /// quay lại.
    ///
    /// # Errors
    ///
    /// Ảnh chụp/bằng chứng lệch, không phải chủ/thiết bị chính, chưa hết
    /// hạn hoặc hạn mới không ở tương lai.
    pub fn extend_space(
        &mut self,
        snapshot: &LifecycleSnapshot,
        operation_id: LifecycleOperationId,
        evidence: &SensitiveOperationEvidence,
        new_deadline: UnixSeconds,
        now: UnixSeconds,
    ) -> Result<TransitionOutcome, LifecycleError> {
        let parameters = OperationParameters::Extend { new_deadline };
        if let Some(outcome) = self.begin_operation(
            operation_id,
            LifecycleOperationKind::ExtendSpace,
            Some(snapshot.actor),
            parameters,
            now,
            |lc| {
                lc.check_replay_owner(
                    snapshot,
                    operation_id,
                    Some((evidence, SensitiveOperationKind::ExtendSpace)),
                    now,
                )?;
                if new_deadline <= now {
                    return Err(LifecycleError::DeadlinePassed);
                }
                Ok(())
            },
        )? {
            return Ok(outcome);
        }
        let role = self.validate_primary_snapshot(snapshot)?;
        if role != Role::Owner || !self.expired_awaiting_extension {
            return Err(LifecycleError::InvalidPhase);
        }
        if !phase_is_open_or_voluntary_transfer(self.phase) {
            return Err(LifecycleError::InvalidPhase);
        }
        if new_deadline <= now {
            return Err(LifecycleError::DeadlinePassed);
        }
        self.check_sensitive(
            evidence,
            snapshot,
            SensitiveOperationKind::ExtendSpace,
            operation_id,
            now,
        )?;
        let plan = self.plan(true, false)?;
        self.expired_awaiting_extension = false;
        let effects = self.audit_notify_member(LifecycleEventKind::SpaceExtended);
        Ok(self.finish_operation(
            plan,
            operation_id,
            LifecycleOperationKind::ExtendSpace,
            Some(snapshot.actor),
            parameters,
            effects,
            now,
        ))
    }

    /// Gỡ vượt hạn mức bằng bằng chứng đã về trong hạn mức cả số space
    /// lẫn dung lượng, bất kể đã quá hạn xử lý 7 ngày. Gỡ khóa cloud
    /// thường không gỡ vượt hạn mức và ngược lại. Chưa vượt hạn mức là
    /// `NoChange` nhưng vẫn kiểm xác thực lại + bằng chứng hạn mức.
    ///
    /// # Errors
    ///
    /// Ảnh chụp/bằng chứng lệch hoặc bằng chứng chưa chứng minh trong
    /// hạn mức.
    pub fn resolve_over_limit(
        &mut self,
        snapshot: &LifecycleSnapshot,
        operation_id: LifecycleOperationId,
        evidence: &SensitiveOperationEvidence,
        within: &WithinLimitEvidence,
        now: UnixSeconds,
    ) -> Result<TransitionOutcome, LifecycleError> {
        let parameters = OperationParameters::WithinLimit {
            owned_spaces: within.owned_spaces,
            max_owned_spaces: within.max_owned_spaces,
            used: within.used,
            limit: within.limit,
        };
        if let Some(outcome) = self.begin_operation(
            operation_id,
            LifecycleOperationKind::ResolveOverLimit,
            Some(snapshot.actor),
            parameters,
            now,
            |lc| lc.check_resolve_evidence(snapshot, operation_id, evidence, within, now),
        )? {
            return Ok(outcome);
        }
        self.check_primary_owner(snapshot)?;
        if !self.lock_phase_allowed() {
            return Err(LifecycleError::InvalidPhase);
        }
        // Bằng chứng kiểm trước cả NoChange: NoChange vẫn ghi bản ghi
        // và ghi đè thao tác cuối nên không được miễn xác thực lại.
        self.check_resolve_evidence(snapshot, operation_id, evidence, within, now)?;
        if self.over_limit.is_none() {
            return self.record_no_change(
                operation_id,
                LifecycleOperationKind::ResolveOverLimit,
                Some(snapshot.actor),
                parameters,
                now,
            );
        }
        let plan = self.plan(true, false)?;
        self.over_limit = None;
        let effects = vec![
            LifecycleEffect::Audit(LifecycleEventKind::OverLimitResolved),
            LifecycleEffect::Notify {
                target: NotifyTarget::Owner,
                kind: LifecycleEventKind::OverLimitResolved,
            },
        ];
        Ok(self.finish_operation(
            plan,
            operation_id,
            LifecycleOperationKind::ResolveOverLimit,
            Some(snapshot.actor),
            parameters,
            effects,
            now,
        ))
    }

    fn lock_phase_allowed(&self) -> bool {
        !matches!(
            self.phase,
            LifecyclePhase::Deleted { .. } | LifecyclePhase::DeletePendingProvider { .. }
        )
    }

    /// Hệ thống đặt khóa bảo mật, hủy lời mời đang chờ. Đã đặt thì
    /// `NoChange`; không đặt ở pha chờ xóa provider/đã xóa.
    ///
    /// # Errors
    ///
    /// Sai pha, xung đột khóa idempotency hoặc đồng hồ rollback.
    pub fn set_security_lock(
        &mut self,
        operation_id: LifecycleOperationId,
        now: UnixSeconds,
    ) -> Result<TransitionOutcome, LifecycleError> {
        let parameters = OperationParameters::None;
        if let Some(outcome) = self.begin_operation(
            operation_id,
            LifecycleOperationKind::SetSecurityLock,
            None,
            parameters,
            now,
            |lc| {
                if lc.security_lock {
                    Ok(())
                } else {
                    Err(LifecycleError::InvalidPhase)
                }
            },
        )? {
            return Ok(outcome);
        }
        if !self.lock_phase_allowed() {
            return Err(LifecycleError::InvalidPhase);
        }
        if self.security_lock {
            return self.record_no_change(
                operation_id,
                LifecycleOperationKind::SetSecurityLock,
                None,
                parameters,
                now,
            );
        }
        let plan = self.plan(true, false)?;
        self.security_lock = true;
        let effects = self.lock_applied_effects(LifecycleEventKind::SecurityLockSet);
        Ok(self.finish_operation(
            plan,
            operation_id,
            LifecycleOperationKind::SetSecurityLock,
            None,
            parameters,
            effects,
            now,
        ))
    }

    /// Chỉ chủ trên thiết bị chính kèm xác thực lại mới gỡ khóa bảo mật.
    /// Chưa khóa là `NoChange` nhưng vẫn kiểm xác thực lại; hạn chế
    /// tài khoản `Unknown` chặn cả `Applied`/`NoChange`/thử lại exact
    /// (Pending/Locked chưa phân loại cho kind này, vẫn inert).
    ///
    /// # Errors
    ///
    /// Ảnh chụp/bằng chứng lệch, không đủ quyền hoặc sai pha.
    pub fn clear_security_lock(
        &mut self,
        snapshot: &LifecycleSnapshot,
        operation_id: LifecycleOperationId,
        evidence: &SensitiveOperationEvidence,
        now: UnixSeconds,
    ) -> Result<TransitionOutcome, LifecycleError> {
        let parameters = OperationParameters::None;
        if let Some(outcome) = self.begin_operation(
            operation_id,
            LifecycleOperationKind::ClearSecurityLock,
            Some(snapshot.actor),
            parameters,
            now,
            |lc| {
                lc.check_replay_owner(
                    snapshot,
                    operation_id,
                    Some((evidence, SensitiveOperationKind::ClearSecurityLock)),
                    now,
                )
            },
        )? {
            return Ok(outcome);
        }
        self.check_primary_owner(snapshot)?;
        if !self.lock_phase_allowed() {
            return Err(LifecycleError::InvalidPhase);
        }
        // Xác thực lại kiểm trước cả NoChange (vẫn ghi bản ghi).
        self.check_sensitive(
            evidence,
            snapshot,
            SensitiveOperationKind::ClearSecurityLock,
            operation_id,
            now,
        )?;
        if !self.security_lock {
            return self.record_no_change(
                operation_id,
                LifecycleOperationKind::ClearSecurityLock,
                Some(snapshot.actor),
                parameters,
                now,
            );
        }
        let plan = self.plan(true, false)?;
        self.security_lock = false;
        let effects = self.audit_notify_present(LifecycleEventKind::SecurityLockCleared);
        Ok(self.finish_operation(
            plan,
            operation_id,
            LifecycleOperationKind::ClearSecurityLock,
            Some(snapshot.actor),
            parameters,
            effects,
            now,
        ))
    }

    fn check_cloud_evidence(
        &self,
        evidence: &CloudPolicyEvidence,
        state: CloudPolicyState,
        now: UnixSeconds,
    ) -> Result<(), LifecycleError> {
        Self::check_bound_window(
            evidence.space_id == self.space_id && evidence.owner == self.owner,
            evidence.observed_at,
            evidence.valid_until,
            crate::cto_policy::PROVIDER_ASSERTION_WINDOW_SECS,
            now,
        )?;
        if evidence.state != state {
            return Err(LifecycleError::EvidenceMismatch);
        }
        Ok(())
    }

    /// Hệ thống đặt khóa cloud/quota/chính sách theo bằng chứng, hủy
    /// lời mời đang chờ. Không đặt ở pha chờ xóa provider/đã xóa; đã
    /// đặt thì `NoChange` nhưng vẫn kiểm bằng chứng gắn space/chủ/
    /// trạng thái/cửa sổ.
    ///
    /// # Errors
    ///
    /// Bằng chứng lệch/quá cửa sổ, sai pha hoặc xung đột idempotency.
    pub fn set_cloud_quota_policy_lock(
        &mut self,
        operation_id: LifecycleOperationId,
        evidence: &CloudPolicyEvidence,
        now: UnixSeconds,
    ) -> Result<TransitionOutcome, LifecycleError> {
        let parameters = OperationParameters::CloudPolicy {
            state: evidence.state,
        };
        if let Some(outcome) = self.begin_operation(
            operation_id,
            LifecycleOperationKind::SetCloudLock,
            None,
            parameters,
            now,
            |lc| lc.check_cloud_evidence(evidence, CloudPolicyState::Locked, now),
        )? {
            return Ok(outcome);
        }
        if !self.lock_phase_allowed() {
            return Err(LifecycleError::InvalidPhase);
        }
        // Bằng chứng kiểm trước cả NoChange (vẫn ghi bản ghi): space/
        // chủ/trạng thái Unknown/cửa sổ đều phải đúng.
        self.check_cloud_evidence(evidence, CloudPolicyState::Locked, now)?;
        if self.cloud_quota_policy_lock {
            return self.record_no_change(
                operation_id,
                LifecycleOperationKind::SetCloudLock,
                None,
                parameters,
                now,
            );
        }
        let plan = self.plan(true, false)?;
        self.cloud_quota_policy_lock = true;
        let effects = self.lock_applied_effects(LifecycleEventKind::CloudLockSet);
        Ok(self.finish_operation(
            plan,
            operation_id,
            LifecycleOperationKind::SetCloudLock,
            None,
            parameters,
            effects,
            now,
        ))
    }

    fn clear_cloud_lock_inner(
        &mut self,
        operation_id: LifecycleOperationId,
        actor: Option<AccountId>,
        evidence: &CloudPolicyEvidence,
        now: UnixSeconds,
    ) -> Result<TransitionOutcome, LifecycleError> {
        let parameters = OperationParameters::CloudPolicy {
            state: evidence.state,
        };
        if !self.lock_phase_allowed() {
            return Err(LifecycleError::InvalidPhase);
        }
        // Bằng chứng kiểm trước cả NoChange, cả đường hệ thống lẫn chủ.
        self.check_cloud_evidence(evidence, CloudPolicyState::Restored, now)?;
        if !self.cloud_quota_policy_lock {
            return self.record_no_change(
                operation_id,
                LifecycleOperationKind::ClearCloudLock,
                actor,
                parameters,
                now,
            );
        }
        let plan = self.plan(true, false)?;
        self.cloud_quota_policy_lock = false;
        let effects = self.audit_notify_present(LifecycleEventKind::CloudLockCleared);
        Ok(self.finish_operation(
            plan,
            operation_id,
            LifecycleOperationKind::ClearCloudLock,
            actor,
            parameters,
            effects,
            now,
        ))
    }

    /// Hệ thống gỡ khóa cloud/quota/chính sách theo bằng chứng đã khôi
    /// phục. Không gỡ vượt hạn mức sau chuyển chủ. Chưa khóa là
    /// `NoChange` nhưng vẫn kiểm bằng chứng.
    ///
    /// # Errors
    ///
    /// Như [`SpaceLifecycle::set_cloud_quota_policy_lock`].
    pub fn clear_cloud_quota_policy_lock_by_system(
        &mut self,
        operation_id: LifecycleOperationId,
        evidence: &CloudPolicyEvidence,
        now: UnixSeconds,
    ) -> Result<TransitionOutcome, LifecycleError> {
        let parameters = OperationParameters::CloudPolicy {
            state: evidence.state,
        };
        if let Some(outcome) = self.begin_operation(
            operation_id,
            LifecycleOperationKind::ClearCloudLock,
            None,
            parameters,
            now,
            |lc| lc.check_cloud_evidence(evidence, CloudPolicyState::Restored, now),
        )? {
            return Ok(outcome);
        }
        self.clear_cloud_lock_inner(operation_id, None, evidence, now)
    }

    /// Chủ gỡ khóa cloud/quota/chính sách sau khi xử lý, kèm xác thực lại
    /// và bằng chứng đã khôi phục. Không gỡ vượt hạn mức. Chưa khóa là
    /// `NoChange` nhưng vẫn kiểm cả xác thực lại lẫn bằng chứng cloud.
    ///
    /// # Errors
    ///
    /// Ảnh chụp/bằng chứng lệch hoặc không đủ quyền.
    pub fn clear_cloud_quota_policy_lock_by_owner(
        &mut self,
        snapshot: &LifecycleSnapshot,
        operation_id: LifecycleOperationId,
        evidence: &SensitiveOperationEvidence,
        cloud: &CloudPolicyEvidence,
        now: UnixSeconds,
    ) -> Result<TransitionOutcome, LifecycleError> {
        let parameters = OperationParameters::CloudPolicy { state: cloud.state };
        if let Some(outcome) = self.begin_operation(
            operation_id,
            LifecycleOperationKind::ClearCloudLock,
            Some(snapshot.actor),
            parameters,
            now,
            |lc| {
                lc.check_replay_owner(
                    snapshot,
                    operation_id,
                    Some((evidence, SensitiveOperationKind::ClearCloudLock)),
                    now,
                )?;
                lc.check_cloud_evidence(cloud, CloudPolicyState::Restored, now)
            },
        )? {
            return Ok(outcome);
        }
        self.check_primary_owner(snapshot)?;
        // Xác thực lại kiểm kể cả khi khóa đã gỡ (NoChange vẫn ghi).
        self.check_sensitive(
            evidence,
            snapshot,
            SensitiveOperationKind::ClearCloudLock,
            operation_id,
            now,
        )?;
        self.clear_cloud_lock_inner(operation_id, Some(snapshot.actor), cloud, now)
    }

    /// Hệ thống quan sát thành viên tham gia: chỉ pha `Open` chưa có
    /// thành viên, khác chủ, chưa hết hạn chờ gia hạn, và xóa nguồn của
    /// lần chuyển chủ trước đã xong (còn chờ thì chặn fail-closed).
    ///
    /// # Errors
    ///
    /// Sai pha, đã có thành viên, trùng chủ hoặc xung đột idempotency.
    pub fn observe_member_joined(
        &mut self,
        operation_id: LifecycleOperationId,
        member: AccountId,
        now: UnixSeconds,
    ) -> Result<TransitionOutcome, LifecycleError> {
        let parameters = OperationParameters::Member { member };
        if let Some(outcome) = self.begin_operation(
            operation_id,
            LifecycleOperationKind::MemberJoined,
            None,
            parameters,
            now,
            |lc| {
                if lc.member == Some(member) {
                    Ok(())
                } else {
                    Err(LifecycleError::InvalidPhase)
                }
            },
        )? {
            return Ok(outcome);
        }
        if self.phase != LifecyclePhase::Open
            || self.pending_source_deletion.is_some()
            || self.member.is_some()
            || member == self.owner
            || self.expired_awaiting_extension
            || self.security_lock
            || self.cloud_quota_policy_lock
            || self.over_limit.is_some()
        {
            return Err(LifecycleError::InvalidPhase);
        }
        let plan = self.plan(true, false)?;
        self.member = Some(member);
        let effects = vec![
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
        Ok(self.finish_operation(
            plan,
            operation_id,
            LifecycleOperationKind::MemberJoined,
            None,
            parameters,
            effects,
            now,
        ))
    }

    /// Composite quan sát thành viên tham gia + append audit
    /// `MemberJoined` nguyên tử hai aggregate (khuôn
    /// [`crate::space_config::SpaceConfiguration::change_configuration_with_lifecycle_audit_and_ledgers`]):
    /// aggregate nguồn vòng đời tự mint khẳng định append trong
    /// domain, tầng gọi không mint khẳng định/không append trực
    /// tiếp và mint/plan/commit của sổ audit giữ `pub(crate)`.
    /// Mọi trục entry suy trong domain: `space_id` từ vòng đời
    /// đối chiếu `audit_log.space_id()` (lệch là
    /// [`LifecycleError::SnapshotMismatch`] trước mọi kiểm khác),
    /// nguồn `Lifecycle(operation_id)`, kind
    /// `Lifecycle(MemberJoined)`, actor `Account(member)` (ứng
    /// viên vừa tham gia), không `item_id`/`recovery_deadline`/
    /// sự kiện đính kèm, `occurred_at = now`.
    ///
    /// Thứ tự cứng: lập kế hoạch append audit **trước**
    /// (`plan_append`, toàn bộ kiểm đích: pha `Open`, trần theo
    /// dõi, đồng hồ, sequence/`generation` checked, khử trùng
    /// lặp `(UUID, kind)`) → quan sát tham gia phải `Applied`
    /// đúng bốn hiệu ứng exact (audit/notify chủ/notify thành
    /// viên/hủy lời mời) → mới commit append. Kế hoạch audit
    /// thử lại exact (`AlreadyApplied`, entry đã có sẵn) hoặc
    /// quan sát trả `AlreadyApplied`/`NoChange`/lỗi đều là
    /// [`LifecycleError::OperationConflict`]: không commit
    /// audit, không ack lặng kết cục đã ghi của một phía khi
    /// phía kia chưa chứng minh cùng lần tham gia — exact-retry
    /// của lần tham gia đã hoàn tất thuộc tầng gọi đối chiếu
    /// bằng chứng của chính nó, composite này chỉ cho lần tham
    /// gia tươi. Lỗi kế hoạch audit giữ phân biệt nội bộ
    /// (đồng hồ lùi/xung đột/pha/tràn; đầy trần gộp xung đột
    /// đích) và cả hai aggregate nguyên trạng; lỗi quan sát
    /// cũng nguyên trạng cả hai vì audit chưa commit. Kết cục
    /// không mang audit sequence: hiệu ứng trả về là đúng bốn
    /// hiệu ứng vòng đời của quan sát trần.
    ///
    /// # Errors
    ///
    /// [`LifecycleError::SnapshotMismatch`] khi sổ audit khác
    /// space; lỗi đích audit ánh xạ như trên;
    /// [`LifecycleError::OperationConflict`] khi kế hoạch audit
    /// đã áp dụng trước đó hoặc quan sát không `Applied` đúng
    /// bốn hiệu ứng exact. Mọi biến thể cùng một `public_code`
    /// generic.
    pub fn observe_member_joined_with_audit(
        &mut self,
        audit_log: &mut SpaceAuditLog,
        operation_id: LifecycleOperationId,
        member: AccountId,
        now: UnixSeconds,
    ) -> Result<TransitionOutcome, LifecycleError> {
        if audit_log.space_id() != self.space_id {
            return Err(LifecycleError::SnapshotMismatch);
        }
        // Kế hoạch audit trước mọi mutation vòng đời: đích đầy/
        // đồng hồ lùi/pha Deleted/trùng UUID đều chối tại đây,
        // vòng đời nguyên trạng, không partial.
        let audit_plan = audit_log
            .plan_append(
                VerifiedSpaceAuditAppendAssertion::from_server_verification(
                    self.space_id,
                    SpaceAuditSource::Lifecycle(operation_id),
                    SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberJoined),
                    SpaceAuditActor::Account(member),
                    None,
                    None,
                    now,
                    None,
                    None,
                ),
                now,
            )
            .map_err(|error| match error {
                SpaceAuditLogError::ClockRollback => LifecycleError::ClockRollback,
                SpaceAuditLogError::InvalidPhase => LifecycleError::InvalidPhase,
                SpaceAuditLogError::SequenceExhausted | SpaceAuditLogError::GenerationExhausted => {
                    LifecycleError::Overflow
                }
                SpaceAuditLogError::SnapshotMismatch
                | SpaceAuditLogError::AssertionMismatch
                | SpaceAuditLogError::InvalidPolicy
                | SpaceAuditLogError::InvalidRecord => LifecycleError::SnapshotMismatch,
                // Đầy trần/xung đột danh tính và mọi từ chối đích
                // còn lại: xung đột fail-closed, không tự purge/
                // nới trần để lấy chỗ.
                _ => LifecycleError::OperationConflict,
            })?;
        // Entry exact đã có sẵn (kế hoạch không sequence) nghĩa
        // là UUID này đã append trước đó mà vòng đời chưa ghi
        // lần tham gia tương ứng trong composite này: xung đột,
        // không ack/heal bằng cách quan sát tiếp.
        if audit_plan.sequence().is_none() {
            return Err(LifecycleError::OperationConflict);
        }
        let outcome = self
            .observe_member_joined(operation_id, member, now)
            .map_err(|_| LifecycleError::OperationConflict)?;
        let expected_effects = [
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
        match outcome {
            TransitionOutcome::Applied { effects } if effects.as_slice() == expected_effects => {
                audit_log.commit_append(audit_plan);
                Ok(TransitionOutcome::Applied { effects })
            }
            // AlreadyApplied/NoChange/hình hiệu ứng lệch: không
            // commit audit, không ack lặng.
            _ => Err(LifecycleError::OperationConflict),
        }
    }

    /// Hệ thống quan sát thành viên rời/bị thu hồi: epoch xoay, hủy
    /// chuyển chủ tự nguyện nếu người nhận ra đi, recovery hold ghi thành
    /// viên không còn, chờ chuyển chủ do đóng tài khoản giữ tới deadline,
    /// `Open` về nháp. Đã xóa thì từ chối. Không phát thông báo cho
    /// cựu thành viên (bảng đóng H4 cấm cả 27 loại); phía chủ chỉ
    /// phát khi cặp (đích, `MemberDeparted`) qua
    /// [`notify_target_event_allowed`] — chủ hiện tại nhận, email
    /// chủ cũ đã đóng lúc chờ chuyển chủ do đóng tài khoản thì không.
    ///
    /// # Errors
    ///
    /// Không phải thành viên hiện tại, đã xóa hoặc xung đột idempotency.
    pub fn observe_member_departure(
        &mut self,
        operation_id: LifecycleOperationId,
        departed: AccountId,
        now: UnixSeconds,
    ) -> Result<TransitionOutcome, LifecycleError> {
        let parameters = OperationParameters::Member { member: departed };
        if let Some(outcome) = self.begin_operation(
            operation_id,
            LifecycleOperationKind::MemberDeparted,
            None,
            parameters,
            now,
            |lc| {
                if lc.member != Some(departed) {
                    Ok(())
                } else {
                    Err(LifecycleError::InvalidPhase)
                }
            },
        )? {
            return Ok(outcome);
        }
        if self.member != Some(departed) || matches!(self.phase, LifecyclePhase::Deleted { .. }) {
            return Err(LifecycleError::InvalidPhase);
        }
        let plan = self.plan(true, true)?;
        self.member = None;
        let mut copy_transfer = None;
        match self.phase {
            LifecyclePhase::TransferWaiting { .. } => {
                self.phase = LifecyclePhase::Open;
            }
            LifecyclePhase::TransferCopying {
                transfer,
                origin: TransferOrigin::Voluntary,
                ..
            } => {
                copy_transfer = Some(transfer.id);
                self.phase = LifecyclePhase::Open;
            }
            LifecyclePhase::RecoveryHold {
                cause,
                requested_by,
                requested_at,
                deadline,
                ..
            } => {
                self.phase = LifecyclePhase::RecoveryHold {
                    cause,
                    requested_by,
                    requested_at,
                    deadline,
                    member_present_at_request: false,
                };
            }
            _ => {}
        }
        let mut effects = vec![LifecycleEffect::Audit(LifecycleEventKind::MemberDeparted)];
        self.push_owner_notify(&mut effects, LifecycleEventKind::MemberDeparted);
        effects.extend([
            LifecycleEffect::RevokeLeases,
            LifecycleEffect::CancelInvites,
            LifecycleEffect::RotateEpoch(plan.epoch),
            LifecycleEffect::ClearDeviceCacheOnNextConnect,
        ]);
        push_cancel_copy(&mut effects, copy_transfer);
        Ok(self.finish_operation(
            plan,
            operation_id,
            LifecycleOperationKind::MemberDeparted,
            None,
            parameters,
            effects,
            now,
        ))
    }

    /// Chủ đổi chế độ xóa, chỉ pha `Open`/chờ chuyển tự nguyện, chỉ áp
    /// dụng cho yêu cầu xóa sau; báo thành viên. Cùng chế độ là
    /// `NoChange` nhưng vẫn kiểm xác thực lại.
    ///
    /// # Errors
    ///
    /// Ảnh chụp/bằng chứng lệch, không đủ quyền hoặc sai pha.
    pub fn change_delete_mode(
        &mut self,
        snapshot: &LifecycleSnapshot,
        operation_id: LifecycleOperationId,
        evidence: &SensitiveOperationEvidence,
        new_mode: DeleteMode,
        now: UnixSeconds,
    ) -> Result<TransitionOutcome, LifecycleError> {
        let parameters = OperationParameters::DeleteMode { mode: new_mode };
        if let Some(outcome) = self.begin_operation(
            operation_id,
            LifecycleOperationKind::ChangeDeleteMode,
            Some(snapshot.actor),
            parameters,
            now,
            |lc| {
                lc.check_replay_owner(
                    snapshot,
                    operation_id,
                    Some((evidence, SensitiveOperationKind::ChangeDeleteMode)),
                    now,
                )?;
                if lc.delete_mode != new_mode {
                    return Err(LifecycleError::InvalidPhase);
                }
                Ok(())
            },
        )? {
            return Ok(outcome);
        }
        self.check_primary_owner(snapshot)?;
        match self.phase {
            LifecyclePhase::Open | LifecyclePhase::TransferWaiting { .. } => {}
            _ => return Err(LifecycleError::InvalidPhase),
        }
        // Xác thực lại kiểm trước cả NoChange cùng chế độ (vẫn ghi bản
        // ghi và ghi đè thao tác cuối).
        self.check_sensitive(
            evidence,
            snapshot,
            SensitiveOperationKind::ChangeDeleteMode,
            operation_id,
            now,
        )?;
        if self.delete_mode == new_mode {
            return self.record_no_change(
                operation_id,
                LifecycleOperationKind::ChangeDeleteMode,
                Some(snapshot.actor),
                parameters,
                now,
            );
        }
        let plan = self.plan(true, false)?;
        self.delete_mode = new_mode;
        let effects = self.audit_notify_member(LifecycleEventKind::DeleteModeChanged);
        Ok(self.finish_operation(
            plan,
            operation_id,
            LifecycleOperationKind::ChangeDeleteMode,
            Some(snapshot.actor),
            parameters,
            effects,
            now,
        ))
    }
}

/// Bản ghi lưu trữ của aggregate vòng đời. Không `Clone`: một bản sao
/// trong bộ nhớ là một vòng đời song song sau khi bản gốc đã chuyển pha.
/// Chỉ đến từ CSDL, không bao giờ nhận từ request.
pub struct SpaceLifecycleRecord {
    space_id: SpaceId,
    owner: AccountId,
    member: Option<AccountId>,
    delete_mode: DeleteMode,
    phase: LifecyclePhase,
    security_lock: bool,
    cloud_quota_policy_lock: bool,
    over_limit: Option<OverLimit>,
    expired_awaiting_extension: bool,
    epoch: Epoch,
    policy_version: PolicyVersion,
    generation: u64,
    last_event_at: UnixSeconds,
    last_operation: Option<LastOperation>,
    pending_source_deletion: Option<PendingSourceDeletion>,
    last_source_deletion_confirmed: Option<TransferId>,
    retained_tokens: Vec<RetainedToken>,
    provider_failure: Option<ProviderDeletionOutcome>,
}

impl SpaceLifecycleRecord {
    /// Dựng bản ghi từ một hàng CSDL. Tính nhất quán kiểm ở
    /// `SpaceLifecycle::rehydrate`, không ở đây.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) fn from_storage(
        space_id: SpaceId,
        owner: AccountId,
        member: Option<AccountId>,
        delete_mode: DeleteMode,
        phase: LifecyclePhase,
        security_lock: bool,
        cloud_quota_policy_lock: bool,
        over_limit: Option<OverLimit>,
        expired_awaiting_extension: bool,
        epoch: Epoch,
        policy_version: PolicyVersion,
        generation: u64,
        last_event_at: UnixSeconds,
        last_operation: Option<LastOperation>,
        pending_source_deletion: Option<PendingSourceDeletion>,
        last_source_deletion_confirmed: Option<TransferId>,
        retained_tokens: Vec<RetainedToken>,
        provider_failure: Option<ProviderDeletionOutcome>,
    ) -> Self {
        Self {
            space_id,
            owner,
            member,
            delete_mode,
            phase,
            security_lock,
            cloud_quota_policy_lock,
            over_limit,
            expired_awaiting_extension,
            epoch,
            policy_version,
            generation,
            last_event_at,
            last_operation,
            pending_source_deletion,
            last_source_deletion_confirmed,
            retained_tokens,
            provider_failure,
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
    pub const fn member(&self) -> Option<AccountId> {
        self.member
    }
    #[must_use]
    pub const fn delete_mode(&self) -> DeleteMode {
        self.delete_mode
    }
    #[must_use]
    pub const fn phase(&self) -> LifecyclePhase {
        self.phase
    }
    #[must_use]
    pub const fn security_lock(&self) -> bool {
        self.security_lock
    }
    #[must_use]
    pub const fn cloud_quota_policy_lock(&self) -> bool {
        self.cloud_quota_policy_lock
    }
    #[must_use]
    pub const fn over_limit(&self) -> Option<OverLimit> {
        self.over_limit
    }
    #[must_use]
    pub const fn expired_awaiting_extension(&self) -> bool {
        self.expired_awaiting_extension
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
    pub const fn generation(&self) -> u64 {
        self.generation
    }
    #[must_use]
    pub const fn last_event_at(&self) -> UnixSeconds {
        self.last_event_at
    }
    #[must_use]
    pub const fn last_operation(&self) -> Option<LastOperation> {
        self.last_operation
    }
    #[must_use]
    pub const fn pending_source_deletion(&self) -> Option<PendingSourceDeletion> {
        self.pending_source_deletion
    }
    #[must_use]
    pub const fn last_source_deletion_confirmed(&self) -> Option<TransferId> {
        self.last_source_deletion_confirmed
    }
    #[must_use]
    pub fn retained_tokens(&self) -> &[RetainedToken] {
        &self.retained_tokens
    }
    #[must_use]
    pub const fn provider_failure(&self) -> Option<ProviderDeletionOutcome> {
        self.provider_failure
    }
}

impl SpaceLifecycle {
    /// Bản ghi để tầng gọi lưu trong cùng giao dịch/CAS `generation` với
    /// hiệu ứng đã phát.
    #[must_use]
    pub fn to_record(&self) -> SpaceLifecycleRecord {
        SpaceLifecycleRecord {
            space_id: self.space_id,
            owner: self.owner,
            member: self.member,
            delete_mode: self.delete_mode,
            phase: self.phase,
            security_lock: self.security_lock,
            cloud_quota_policy_lock: self.cloud_quota_policy_lock,
            over_limit: self.over_limit,
            expired_awaiting_extension: self.expired_awaiting_extension,
            epoch: self.epoch,
            policy_version: self.policy_version,
            generation: self.generation,
            last_event_at: self.last_event_at,
            last_operation: self.last_operation,
            pending_source_deletion: self.pending_source_deletion,
            last_source_deletion_confirmed: self.last_source_deletion_confirmed,
            retained_tokens: self.retained_tokens.clone(),
            provider_failure: self.provider_failure,
        }
    }

    /// Dựng lại aggregate từ bản ghi CSDL, kiểm toàn bộ nhất quán và đối
    /// chiếu hàng rào kỳ vọng độc lập (space/chủ/thành viên/epoch/
    /// `policy_version` phải bằng). Kiểm: nguyên nhân/người yêu cầu của
    /// hold và xóa provider, cờ thành viên của hold, nghĩa vụ token/xóa
    /// nguồn theo pha và mốc giữ token bị chặn theo mục đích, pha khả
    /// thi của vượt hạn mức/hết hạn, và `generation`/`last_operation`:
    /// loại/chủ thể/tham số/kết cục phải khả thi với pha + trạng thái
    /// hiện tại, tính cả các chuyển pha hệ thống không ghi đè thao tác
    /// cuối (`observe_time`, xác nhận provider/nguồn). Bản ghi giả mạo/
    /// lệch pha/lệch mốc đều bị từ chối fail-closed.
    ///
    /// # Errors
    ///
    /// [`LifecycleError::InvalidRecord`] khi bất kỳ bất biến nào vỡ,
    /// [`LifecycleError::SnapshotMismatch`] khi hàng rào kỳ vọng lệch.
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) fn rehydrate(
        record: SpaceLifecycleRecord,
        expected: &ExpectedLifecycleBinding,
        now: UnixSeconds,
    ) -> Result<Self, LifecycleError> {
        if record.space_id != expected.space_id
            || record.owner != expected.owner
            || record.member != expected.member
            || record.epoch != expected.epoch
            || record.policy_version != expected.policy_version
        {
            return Err(LifecycleError::SnapshotMismatch);
        }
        let invalid = LifecycleError::InvalidRecord;
        if record.member == Some(record.owner) || record.last_event_at > now {
            return Err(invalid);
        }
        // generation 0 chỉ là space mới dựng: chưa thao tác, chưa điều
        // kiện nền, chưa nghĩa vụ nào.
        if record.generation == 0
            && (record.phase != LifecyclePhase::Open
                || record.security_lock
                || record.cloud_quota_policy_lock
                || record.over_limit.is_some()
                || record.expired_awaiting_extension
                || record.last_operation.is_some()
                || record.pending_source_deletion.is_some()
                || record.last_source_deletion_confirmed.is_some()
                || !record.retained_tokens.is_empty()
                || record.provider_failure.is_some())
        {
            return Err(invalid);
        }
        if let Some(last) = record.last_operation {
            if record.generation == 0 || last.resulting_policy_version > record.policy_version {
                return Err(invalid);
            }
            // Chủ thể hệ thống/người dùng và loại tham số phải khớp loại
            // thao tác như các transition ghi chúng.
            let actor_ok = match last.kind {
                LifecycleOperationKind::ObserveSpaceExpiry
                | LifecycleOperationKind::SetSecurityLock
                | LifecycleOperationKind::SetCloudLock
                | LifecycleOperationKind::MemberJoined
                | LifecycleOperationKind::MemberDeparted => last.actor.is_none(),
                LifecycleOperationKind::ClearCloudLock => true,
                _ => last.actor.is_some(),
            };
            let parameters_ok = matches!(
                (last.kind, last.parameters),
                (
                    LifecycleOperationKind::RequestDelete
                        | LifecycleOperationKind::CancelTransfer
                        | LifecycleOperationKind::CloseAccountDeleteSpace
                        | LifecycleOperationKind::SetSecurityLock
                        | LifecycleOperationKind::ClearSecurityLock,
                    OperationParameters::None
                ) | (
                    // Khôi phục giữ/không còn thành viên: `None`;
                    // khôi phục loại thành viên: `Member` của người
                    // bị loại, để thử lại exact kiểm lại hạn chế như
                    // thu hồi (tính khả thi xét ở dưới).
                    LifecycleOperationKind::Recover,
                    OperationParameters::None | OperationParameters::Member { .. }
                ) | (
                    LifecycleOperationKind::RequestTransfer
                        | LifecycleOperationKind::BeginAccountClosureTransfer,
                    OperationParameters::Transfer { .. }
                ) | (
                    LifecycleOperationKind::BeginTransferCopy,
                    OperationParameters::BeginCopy { .. }
                ) | (
                    LifecycleOperationKind::CommitTransfer,
                    OperationParameters::Commit { .. }
                ) | (
                    LifecycleOperationKind::ObserveSpaceExpiry,
                    OperationParameters::Expiry { .. }
                ) | (
                    LifecycleOperationKind::ExtendSpace,
                    OperationParameters::Extend { .. }
                ) | (
                    LifecycleOperationKind::ResolveOverLimit,
                    OperationParameters::WithinLimit { .. }
                ) | (
                    LifecycleOperationKind::SetCloudLock | LifecycleOperationKind::ClearCloudLock,
                    OperationParameters::CloudPolicy { .. }
                ) | (
                    LifecycleOperationKind::MemberJoined | LifecycleOperationKind::MemberDeparted,
                    OperationParameters::Member { .. }
                ) | (
                    LifecycleOperationKind::ChangeDeleteMode,
                    OperationParameters::DeleteMode { .. }
                )
            );
            if !actor_ok || !parameters_ok {
                return Err(invalid);
            }
        }
        if let Some(over) = record.over_limit {
            let resolve_by = Self::deadline_after(over.since, OVER_LIMIT_RESOLVE_SECS);
            if resolve_by != Some(over.resolve_by) || over.since > record.last_event_at {
                return Err(invalid);
            }
            if over.overdue_noted && record.last_event_at < over.resolve_by {
                return Err(invalid);
            }
            // Vượt hạn mức chỉ sinh ở commit (về Open, chưa thành viên,
            // join bị chặn) và bị che qua các pha xóa; không thể có ở
            // pha chuyển chủ nào hay Deleted (đã xóa).
            let feasible = matches!(
                record.phase,
                LifecyclePhase::Open
                    | LifecyclePhase::RecoveryHold { .. }
                    | LifecyclePhase::DeletePendingProvider { .. }
            );
            if !feasible {
                return Err(invalid);
            }
        }
        if record.expired_awaiting_extension
            && matches!(record.phase, LifecyclePhase::Deleted { .. })
        {
            return Err(invalid);
        }
        // Nghĩa vụ xóa nguồn: chủ cũ khác chủ/thành viên hiện tại, chưa có
        // thành viên mới (join bị chặn khi còn chờ), và không trùng lần
        // đã xác nhận xong gần nhất.
        if let Some(pending) = record.pending_source_deletion {
            if pending.former_owner == record.owner
                || record.member.is_some()
                || record.last_source_deletion_confirmed == Some(pending.transfer_id)
            {
                return Err(invalid);
            }
            // Chỉ các pha đạt được sau commit khi chưa join lại.
            let feasible = matches!(
                record.phase,
                LifecyclePhase::Open
                    | LifecyclePhase::RecoveryHold { .. }
                    | LifecyclePhase::DeletePendingProvider { .. }
                    | LifecyclePhase::Deleted { .. }
            );
            if !feasible {
                return Err(invalid);
            }
        }
        // Token giữ riêng: mỗi mục đích tối đa một, gắn đúng nghĩa vụ/pha,
        // và `until` bị chặn theo mục đích tính từ mốc sự kiện cuối:
        // chép/xóa nguồn tối đa 7 ngày, xóa provider tối đa 30 ngày (R9).
        // Token chép còn bị ghim đúng deadline đóng tài khoản ở dưới.
        // Qua mốc domain không tự hủy token, nhưng bản ghi không được
        // kéo dài nghĩa vụ giữ token vô hạn.
        let mut seen_copy = false;
        let mut seen_source = false;
        let mut seen_provider = false;
        for token in &record.retained_tokens {
            let bound_secs = match token.purpose {
                RetainedTokenPurpose::TransferCopy { .. }
                | RetainedTokenPurpose::SourceDeletion { .. } => ACCOUNT_CLOSURE_TRANSFER_SECS,
                RetainedTokenPurpose::ProviderDeletion => BACKGROUND_DELETION_RETENTION_SECS,
            };
            let bound = Self::deadline_after(record.last_event_at, bound_secs);
            if bound.is_none_or(|bound| token.until > bound) {
                return Err(invalid);
            }
            match token.purpose {
                RetainedTokenPurpose::TransferCopy { transfer_id } => {
                    if seen_copy {
                        return Err(invalid);
                    }
                    seen_copy = true;
                    let matches_phase = match record.phase {
                        LifecyclePhase::TransferPendingClosure { transfer, deadline } => {
                            transfer.id == transfer_id
                                && token.former_owner == record.owner
                                && token.until == deadline
                        }
                        LifecyclePhase::TransferCopying {
                            transfer,
                            origin: TransferOrigin::AccountClosure,
                            closure_deadline,
                            ..
                        } => {
                            transfer.id == transfer_id
                                && token.former_owner == record.owner
                                && Some(token.until) == closure_deadline
                        }
                        _ => false,
                    };
                    if !matches_phase {
                        return Err(invalid);
                    }
                }
                RetainedTokenPurpose::SourceDeletion { transfer_id } => {
                    if seen_source {
                        return Err(invalid);
                    }
                    seen_source = true;
                    let Some(pending) = record.pending_source_deletion else {
                        return Err(invalid);
                    };
                    if pending.transfer_id != transfer_id
                        || pending.former_owner != token.former_owner
                        || record.last_source_deletion_confirmed == Some(transfer_id)
                    {
                        return Err(invalid);
                    }
                }
                RetainedTokenPurpose::ProviderDeletion => {
                    if seen_provider {
                        return Err(invalid);
                    }
                    seen_provider = true;
                    // Token xóa space chỉ tồn tại trong lúc chờ xóa
                    // provider do đóng tài khoản/timeout, của chính chủ.
                    let matches_phase = matches!(
                        record.phase,
                        LifecyclePhase::DeletePendingProvider {
                            cause: DeleteCause::AccountClosureDelete | DeleteCause::TransferTimeout,
                            ..
                        }
                    );
                    if !matches_phase || token.former_owner != record.owner {
                        return Err(invalid);
                    }
                }
            }
        }
        // Nguyên nhân/người yêu cầu hợp lệ cho từng pha xóa.
        let delete_combo_ok = |cause: DeleteCause, requested_by: DeleteRequester| match cause {
            DeleteCause::Requested => {
                matches!(
                    requested_by,
                    DeleteRequester::Owner | DeleteRequester::Member
                )
            }
            DeleteCause::SpaceExpiry | DeleteCause::TransferTimeout => {
                requested_by == DeleteRequester::System
            }
            DeleteCause::AccountClosureDelete => requested_by == DeleteRequester::Owner,
        };
        // Lần chuyển đang diễn ra phải từ chủ hiện tại tới người khác chủ.
        let transfer_binding_ok = |transfer: Transfer| {
            transfer.from_owner == record.owner && transfer.to_member != record.owner
        };
        match record.phase {
            LifecyclePhase::Open => {
                if record.provider_failure.is_some() {
                    return Err(invalid);
                }
            }
            LifecyclePhase::RecoveryHold {
                cause,
                requested_by,
                requested_at,
                deadline,
                member_present_at_request,
            } => {
                let expected_deadline = Self::deadline_after(requested_at, RECOVERY_HOLD_SECS);
                // Hold chỉ từ yêu cầu xóa/hết hạn ở chế độ giữ 24 giờ;
                // timeout/đóng-chọn-xóa bỏ qua hold. Cờ thành viên bằng
                // đúng thành viên hiện tại (rời đi thì cờ tắt cùng lúc).
                if !matches!(cause, DeleteCause::Requested | DeleteCause::SpaceExpiry)
                    || !delete_combo_ok(cause, requested_by)
                    || record.delete_mode != DeleteMode::Recovery24h
                    || expected_deadline != Some(deadline)
                    || requested_at > record.last_event_at
                    || member_present_at_request != record.member.is_some()
                    || record.provider_failure.is_some()
                {
                    return Err(invalid);
                }
            }
            LifecyclePhase::DeletePendingProvider {
                cause,
                requested_by,
                provider_progress,
                definitive_failure,
            } => {
                if !delete_combo_ok(cause, requested_by) {
                    return Err(invalid);
                }
                if let Some(progress) = provider_progress
                    && progress.deleted > progress.total
                {
                    return Err(invalid);
                }
                let failure_consistent = match record.provider_failure {
                    Some(ProviderDeletionOutcome::DefinitiveFailure) => {
                        definitive_failure && provider_progress.is_some()
                    }
                    Some(ProviderDeletionOutcome::TemporaryFailure) => {
                        !definitive_failure && provider_progress.is_some()
                    }
                    Some(_) => false,
                    None => !definitive_failure,
                };
                if !failure_consistent {
                    return Err(invalid);
                }
            }
            LifecyclePhase::Deleted { deleted_at, .. } => {
                if deleted_at > record.last_event_at
                    || record.security_lock
                    || record.cloud_quota_policy_lock
                    || record.over_limit.is_some()
                    || record.expired_awaiting_extension
                    || record.provider_failure.is_some()
                    || seen_copy
                    || seen_provider
                {
                    return Err(invalid);
                }
            }
            LifecyclePhase::TransferWaiting { transfer } => {
                if !transfer_binding_ok(transfer)
                    || record.member != Some(transfer.to_member)
                    || transfer.requested_at > record.last_event_at
                    || record.pending_source_deletion.is_some()
                    || !record.retained_tokens.is_empty()
                    || record.provider_failure.is_some()
                {
                    return Err(invalid);
                }
            }
            LifecyclePhase::TransferCopying {
                transfer,
                origin,
                copy_started_at,
                closure_deadline,
                ..
            } => {
                if !transfer_binding_ok(transfer)
                    || transfer.requested_at > copy_started_at
                    || copy_started_at > record.last_event_at
                    || record.pending_source_deletion.is_some()
                    || record.provider_failure.is_some()
                {
                    return Err(invalid);
                }
                match origin {
                    TransferOrigin::Voluntary => {
                        if closure_deadline.is_some()
                            || record.member != Some(transfer.to_member)
                            || !record.retained_tokens.is_empty()
                        {
                            return Err(invalid);
                        }
                    }
                    TransferOrigin::AccountClosure => {
                        let expected_deadline = Self::deadline_after(
                            transfer.requested_at,
                            ACCOUNT_CLOSURE_TRANSFER_SECS,
                        );
                        if closure_deadline != expected_deadline
                            || !seen_copy
                            || !(record.member.is_none()
                                || record.member == Some(transfer.to_member))
                        {
                            return Err(invalid);
                        }
                    }
                }
            }
            LifecyclePhase::TransferPendingClosure { transfer, deadline } => {
                let expected_deadline =
                    Self::deadline_after(transfer.requested_at, ACCOUNT_CLOSURE_TRANSFER_SECS);
                if !transfer_binding_ok(transfer)
                    || expected_deadline != Some(deadline)
                    || transfer.requested_at > record.last_event_at
                    || !seen_copy
                    || !(record.member.is_none() || record.member == Some(transfer.to_member))
                    || record.pending_source_deletion.is_some()
                    || record.provider_failure.is_some()
                {
                    return Err(invalid);
                }
            }
        }
        // Thao tác cuối phải khả thi với pha/trạng thái hiện tại. Các
        // chuyển pha hệ thống không mang định danh (observe_time, xác
        // nhận provider/nguồn) không ghi đè thao tác cuối nên pha có
        // thể đã tiến qua hold -> chờ provider -> Deleted, chờ/chép
        // đóng tài khoản -> timeout, hoặc pending nguồn -> đã xác nhận
        // kể từ thao tác đó; mọi chuyển đổi khác đều ghi thao tác mới.
        // Bản ghi bất khả thi (ví dụ Open + RequestDelete/Applied) bị
        // từ chối để operation_id giả không cấp AlreadyApplied cho
        // thao tác thật sau này.
        if let Some(last) = record.last_operation {
            let actor_is_owner = last.actor == Some(record.owner);
            let actor_is_member = last.actor.is_some() && last.actor == record.member;
            let delete_phase = |expected_cause: DeleteCause| match record.phase {
                LifecyclePhase::RecoveryHold { cause, .. }
                | LifecyclePhase::DeletePendingProvider { cause, .. }
                | LifecyclePhase::Deleted { cause, .. } => cause == expected_cause,
                _ => false,
            };
            let feasible = match (last.kind, last.outcome) {
                (LifecycleOperationKind::RequestDelete, RecordedOutcome::Applied) => {
                    // Người yêu cầu trong hold/chờ provider phải khớp vai
                    // trò hiện tại của chủ thể; Deleted giữ nguyên nhân.
                    let requester_ok = match record.phase {
                        LifecyclePhase::RecoveryHold { requested_by, .. }
                        | LifecyclePhase::DeletePendingProvider { requested_by, .. } => {
                            (actor_is_owner && requested_by == DeleteRequester::Owner)
                                || (actor_is_member && requested_by == DeleteRequester::Member)
                        }
                        LifecyclePhase::Deleted { .. } => actor_is_owner || actor_is_member,
                        _ => false,
                    };
                    requester_ok && delete_phase(DeleteCause::Requested)
                }
                (LifecycleOperationKind::Recover, RecordedOutcome::Applied) => {
                    // Fingerprint `Member` là khôi phục đã loại đúng
                    // thành viên đó: người bị loại khác chủ và chưa
                    // có thành viên mới (tham gia mới ghi đè thao tác
                    // cuối), nên thành viên hiện tại phải trống.
                    let removal_ok = match last.parameters {
                        OperationParameters::None => true,
                        OperationParameters::Member { member } => {
                            member != record.owner && record.member.is_none()
                        }
                        _ => false,
                    };
                    actor_is_owner && record.phase == LifecyclePhase::Open && removal_ok
                }
                (LifecycleOperationKind::RequestTransfer, RecordedOutcome::Applied) => {
                    let OperationParameters::Transfer { transfer_id } = last.parameters else {
                        return Err(invalid);
                    };
                    actor_is_owner
                        && record.last_source_deletion_confirmed != Some(transfer_id)
                        && matches!(
                            record.phase,
                            LifecyclePhase::TransferWaiting { transfer }
                                if transfer.id == transfer_id
                        )
                }
                (LifecycleOperationKind::CancelTransfer, RecordedOutcome::Applied) => {
                    actor_is_owner
                        && record.phase == LifecyclePhase::Open
                        && record.member.is_some()
                        && record.pending_source_deletion.is_none()
                }
                (LifecycleOperationKind::BeginTransferCopy, RecordedOutcome::Applied) => {
                    let OperationParameters::BeginCopy { readiness } = last.parameters else {
                        return Err(invalid);
                    };
                    let readiness_ok = matches!(
                        readiness,
                        RecipientCloudReadiness::Ready {
                            available,
                            required
                        } if available >= required
                    );
                    let phase_ok = match record.phase {
                        LifecyclePhase::TransferCopying {
                            transfer,
                            required_copy_total,
                            ..
                        } => {
                            transfer.to_member == last.actor.unwrap_or(record.owner)
                                && matches!(
                                    readiness,
                                    RecipientCloudReadiness::Ready { required, .. }
                                        if required == required_copy_total
                                )
                        }
                        // Chép đóng tài khoản timeout qua observe_time,
                        // rồi provider xóa xong: thao tác cuối vẫn là
                        // lần bắt đầu chép.
                        LifecyclePhase::DeletePendingProvider { .. }
                        | LifecyclePhase::Deleted { .. } => {
                            delete_phase(DeleteCause::TransferTimeout)
                        }
                        _ => false,
                    };
                    actor_is_member && readiness_ok && phase_ok
                }
                (LifecycleOperationKind::CommitTransfer, RecordedOutcome::Applied) => {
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
                    // Sau commit: Open, chủ là người nhận, chưa thành
                    // viên, điều kiện gắn chủ cũ đã xóa; nghĩa vụ nguồn
                    // hoặc còn chờ đúng lần chuyển này, hoặc đã xác nhận
                    // đúng lần chuyển này qua xác nhận hệ thống.
                    let source_ok = match record.pending_source_deletion {
                        Some(pending) => {
                            pending.transfer_id == transfer_id
                                && record.last_source_deletion_confirmed != Some(transfer_id)
                        }
                        None => record.last_source_deletion_confirmed == Some(transfer_id),
                    };
                    let over_expected =
                        owned_spaces_before_transfer >= max_owned_spaces || used_after > limit;
                    actor_is_owner
                        && record.phase == LifecyclePhase::Open
                        && record.member.is_none()
                        && !record.security_lock
                        && !record.cloud_quota_policy_lock
                        && !record.expired_awaiting_extension
                        && record.over_limit.is_some() == over_expected
                        && source_ok
                }
                (LifecycleOperationKind::BeginAccountClosureTransfer, RecordedOutcome::Applied) => {
                    let OperationParameters::Transfer { transfer_id } = last.parameters else {
                        return Err(invalid);
                    };
                    let phase_ok = match record.phase {
                        LifecyclePhase::TransferPendingClosure { transfer, .. } => {
                            transfer.id == transfer_id && record.member == Some(transfer.to_member)
                        }
                        // Timeout qua observe_time rồi provider xóa:
                        // thành viên nhận vẫn còn, bắt đầu chép/hủy/rời
                        // đều đã ghi thao tác khác.
                        LifecyclePhase::DeletePendingProvider { .. }
                        | LifecyclePhase::Deleted { .. } => {
                            delete_phase(DeleteCause::TransferTimeout) && record.member.is_some()
                        }
                        _ => false,
                    };
                    actor_is_owner
                        && record.last_source_deletion_confirmed != Some(transfer_id)
                        && phase_ok
                }
                (LifecycleOperationKind::CloseAccountDeleteSpace, RecordedOutcome::Applied) => {
                    actor_is_owner
                        && delete_phase(DeleteCause::AccountClosureDelete)
                        && !matches!(record.phase, LifecyclePhase::RecoveryHold { .. })
                }
                (LifecycleOperationKind::ObserveSpaceExpiry, outcome) => {
                    let OperationParameters::Expiry { deadline, behavior } = last.parameters else {
                        return Err(invalid);
                    };
                    if deadline > record.last_event_at {
                        return Err(invalid);
                    }
                    match (behavior, outcome) {
                        (ExpiryBehavior::CeaseAccess, RecordedOutcome::Applied) => {
                            record.expired_awaiting_extension
                                && phase_is_open_or_voluntary_transfer(record.phase)
                        }
                        // NoChange khi đã hết hạn chờ gia hạn: ghi được ở
                        // mọi pha còn giữ cờ hết hạn; hệ thống sau đó có
                        // thể tiến tới Deleted (cờ hết hạn bị xóa ở đó)
                        // mà không ghi đè thao tác cuối.
                        (ExpiryBehavior::CeaseAccess, RecordedOutcome::NoChange) => {
                            record.expired_awaiting_extension
                                || matches!(record.phase, LifecyclePhase::Deleted { .. })
                        }
                        (ExpiryBehavior::DeleteSpace, _) => delete_phase(DeleteCause::SpaceExpiry),
                    }
                }
                (LifecycleOperationKind::ExtendSpace, RecordedOutcome::Applied) => {
                    actor_is_owner
                        && !record.expired_awaiting_extension
                        && phase_is_open_or_voluntary_transfer(record.phase)
                }
                (LifecycleOperationKind::ResolveOverLimit, outcome) => {
                    let OperationParameters::WithinLimit {
                        owned_spaces,
                        max_owned_spaces,
                        used,
                        limit,
                    } = last.parameters
                    else {
                        return Err(invalid);
                    };
                    let proven = owned_spaces <= max_owned_spaces && used <= limit;
                    let phase_ok = match outcome {
                        // Gỡ thật: chưa có thành viên (join bị chặn khi
                        // vượt hạn mức), pha xóa chỉ qua yêu cầu/hết hạn.
                        RecordedOutcome::Applied => {
                            record.member.is_none()
                                && match record.phase {
                                    LifecyclePhase::Open | LifecyclePhase::RecoveryHold { .. } => {
                                        true
                                    }
                                    LifecyclePhase::DeletePendingProvider { cause, .. }
                                    | LifecyclePhase::Deleted { cause, .. } => matches!(
                                        cause,
                                        DeleteCause::Requested | DeleteCause::SpaceExpiry
                                    ),
                                    _ => false,
                                }
                        }
                        // NoChange ghi ở pha chưa xóa; hệ thống có thể
                        // tiến tới chờ provider/Deleted, nhưng không qua
                        // đóng-chọn-xóa (thao tác đó ghi đè).
                        RecordedOutcome::NoChange => match record.phase {
                            LifecyclePhase::DeletePendingProvider { cause, .. }
                            | LifecyclePhase::Deleted { cause, .. } => {
                                cause != DeleteCause::AccountClosureDelete
                            }
                            _ => true,
                        },
                    };
                    actor_is_owner && proven && record.over_limit.is_none() && phase_ok
                }
                (LifecycleOperationKind::SetSecurityLock, _) => {
                    // Deleted xóa khóa qua xác nhận provider hệ thống.
                    record.security_lock || matches!(record.phase, LifecyclePhase::Deleted { .. })
                }
                (LifecycleOperationKind::ClearSecurityLock, _) => {
                    actor_is_owner && !record.security_lock
                }
                (LifecycleOperationKind::SetCloudLock, _) => {
                    last.parameters
                        == OperationParameters::CloudPolicy {
                            state: CloudPolicyState::Locked,
                        }
                        && (record.cloud_quota_policy_lock
                            || matches!(record.phase, LifecyclePhase::Deleted { .. }))
                }
                (LifecycleOperationKind::ClearCloudLock, _) => {
                    (last.actor.is_none() || actor_is_owner)
                        && last.parameters
                            == OperationParameters::CloudPolicy {
                                state: CloudPolicyState::Restored,
                            }
                        && !record.cloud_quota_policy_lock
                }
                (LifecycleOperationKind::MemberJoined, RecordedOutcome::Applied) => {
                    let OperationParameters::Member { member } = last.parameters else {
                        return Err(invalid);
                    };
                    record.phase == LifecyclePhase::Open
                        && record.member == Some(member)
                        && record.pending_source_deletion.is_none()
                        && !record.security_lock
                        && !record.cloud_quota_policy_lock
                        && record.over_limit.is_none()
                        && !record.expired_awaiting_extension
                }
                (LifecycleOperationKind::MemberDeparted, RecordedOutcome::Applied) => {
                    let OperationParameters::Member { member: departed } = last.parameters else {
                        return Err(invalid);
                    };
                    let phase_ok = match record.phase {
                        // Chờ/chép tự nguyện về Open khi người nhận rời.
                        LifecyclePhase::Open
                        | LifecyclePhase::RecoveryHold { .. }
                        | LifecyclePhase::DeletePendingProvider { .. }
                        | LifecyclePhase::Deleted { .. } => true,
                        LifecyclePhase::TransferPendingClosure { transfer, .. } => {
                            transfer.to_member == departed
                        }
                        LifecyclePhase::TransferCopying {
                            transfer,
                            origin: TransferOrigin::AccountClosure,
                            ..
                        } => transfer.to_member == departed,
                        _ => false,
                    };
                    departed != record.owner
                        && record.member.is_none()
                        && record.pending_source_deletion.is_none()
                        && phase_ok
                }
                (LifecycleOperationKind::ChangeDeleteMode, _) => {
                    let OperationParameters::DeleteMode { mode } = last.parameters else {
                        return Err(invalid);
                    };
                    actor_is_owner
                        && record.delete_mode == mode
                        && matches!(
                            record.phase,
                            LifecyclePhase::Open | LifecyclePhase::TransferWaiting { .. }
                        )
                }
                // Các loại còn lại không bao giờ ghi NoChange.
                (_, RecordedOutcome::NoChange) => false,
            };
            if !feasible {
                return Err(invalid);
            }
        }
        Ok(Self {
            space_id: record.space_id,
            owner: record.owner,
            member: record.member,
            delete_mode: record.delete_mode,
            phase: record.phase,
            security_lock: record.security_lock,
            cloud_quota_policy_lock: record.cloud_quota_policy_lock,
            over_limit: record.over_limit,
            expired_awaiting_extension: record.expired_awaiting_extension,
            epoch: record.epoch,
            policy_version: record.policy_version,
            generation: record.generation,
            last_event_at: record.last_event_at,
            last_operation: record.last_operation,
            pending_source_deletion: record.pending_source_deletion,
            last_source_deletion_confirmed: record.last_source_deletion_confirmed,
            retained_tokens: record.retained_tokens,
            provider_failure: record.provider_failure,
        })
    }
}

/// Yêu cầu xóa tạo cục bộ khi máy khách chưa liên lạc được server
/// (`DeletePendingLocal` phía máy khách). Tạo/hủy cục bộ; khi nộp, hàng
/// rào nền phải còn bằng hiện tại và quyền + xác thực lại xét tại thời
/// điểm nộp (điểm đóng fail-closed chờ Smith, xem doc module).
pub struct PendingLocalDeleteRequest {
    space_id: SpaceId,
    actor: AccountId,
    device_id: DeviceId,
    base_policy_version: PolicyVersion,
    base_epoch: Epoch,
    operation_id: LifecycleOperationId,
    created_at: UnixSeconds,
    cancelled: bool,
    submitted: bool,
}

impl PendingLocalDeleteRequest {
    #[must_use]
    pub fn new(
        space_id: SpaceId,
        actor: AccountId,
        device_id: DeviceId,
        base_policy_version: PolicyVersion,
        base_epoch: Epoch,
        operation_id: LifecycleOperationId,
        created_at: UnixSeconds,
    ) -> Self {
        Self {
            space_id,
            actor,
            device_id,
            base_policy_version,
            base_epoch,
            operation_id,
            created_at,
            cancelled: false,
            submitted: false,
        }
    }

    #[must_use]
    pub const fn space_id(&self) -> SpaceId {
        self.space_id
    }
    #[must_use]
    pub const fn actor(&self) -> AccountId {
        self.actor
    }
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }
    #[must_use]
    pub const fn base_policy_version(&self) -> PolicyVersion {
        self.base_policy_version
    }
    #[must_use]
    pub const fn base_epoch(&self) -> Epoch {
        self.base_epoch
    }
    #[must_use]
    pub const fn operation_id(&self) -> LifecycleOperationId {
        self.operation_id
    }
    #[must_use]
    pub const fn created_at(&self) -> UnixSeconds {
        self.created_at
    }
    #[must_use]
    pub const fn is_cancelled(&self) -> bool {
        self.cancelled
    }

    /// Hủy cục bộ trước khi nộp. Đã nộp hoặc đã hủy thì trả `false`.
    pub fn cancel(&mut self) -> bool {
        if self.cancelled || self.submitted {
            return false;
        }
        self.cancelled = true;
        true
    }

    /// Nộp lên aggregate phía server: hàng rào nền còn bằng, ảnh chụp
    /// đúng chủ thể/thiết bị của yêu cầu, rồi xét quyền + xác thực lại
    /// qua [`SpaceLifecycle::request_delete`] tại thời điểm nộp. Nộp lại
    /// cùng yêu cầu nhận `AlreadyApplied` qua khóa idempotency.
    ///
    /// # Errors
    ///
    /// Đã hủy cục bộ, hàng rào nền đã trôi, hoặc lỗi của
    /// [`SpaceLifecycle::request_delete`].
    pub fn submit(
        &mut self,
        lifecycle: &mut SpaceLifecycle,
        snapshot: &LifecycleSnapshot,
        evidence: &SensitiveOperationEvidence,
        now: UnixSeconds,
    ) -> Result<TransitionOutcome, LifecycleError> {
        if self.cancelled {
            return Err(LifecycleError::InvalidPhase);
        }
        if lifecycle.space_id != self.space_id
            || snapshot.actor != self.actor
            || snapshot.device_id != self.device_id
        {
            return Err(LifecycleError::SnapshotMismatch);
        }
        if !self.submitted
            && (lifecycle.policy_version != self.base_policy_version
                || lifecycle.epoch != self.base_epoch)
        {
            return Err(LifecycleError::SnapshotMismatch);
        }
        let outcome = lifecycle.request_delete(snapshot, self.operation_id, evidence, now)?;
        self.submitted = true;
        Ok(outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sensitive_action::RestrictionInitiator;
    use uuid::Uuid;

    const T0: i64 = 1_700_000_000;
    const ALL: MemberPermissions = MemberPermissions {
        can_view: true,
        can_add: true,
        can_delete_own_items: true,
        can_delete_space: true,
    };

    fn at(offset: i64) -> UnixSeconds {
        UnixSeconds::new(T0 + offset)
    }

    fn account(n: u128) -> AccountId {
        AccountId::from_uuid(Uuid::from_u128(n)).unwrap()
    }

    struct Fx {
        space: SpaceId,
        owner: AccountId,
        member: AccountId,
        owner_device: DeviceId,
        member_device: DeviceId,
    }

    impl Fx {
        fn device_for(&self, actor: AccountId) -> DeviceId {
            if actor == self.owner {
                self.owner_device
            } else {
                self.member_device
            }
        }
    }

    /// Cửa sổ hiệu lực mặc định của bằng chứng trong test: quan sát
    /// trước `now` 10 giây, tổng độ dài 300 giây (đúng trần nhạy cảm,
    /// trong trần 900 của các loại còn lại).
    fn window(now: UnixSeconds) -> (UnixSeconds, UnixSeconds) {
        (
            UnixSeconds::new(now.get() - 10),
            UnixSeconds::new(now.get().saturating_add(290)),
        )
    }

    fn fx() -> Fx {
        Fx {
            space: SpaceId::from_uuid(Uuid::from_u128(100)).unwrap(),
            owner: account(1),
            member: account(2),
            owner_device: DeviceId::from_uuid(Uuid::from_u128(201)).unwrap(),
            member_device: DeviceId::from_uuid(Uuid::from_u128(202)).unwrap(),
        }
    }

    fn agg_with_member(f: &Fx, mode: DeleteMode, member: Option<AccountId>) -> SpaceLifecycle {
        SpaceLifecycle::new(
            f.space,
            f.owner,
            member,
            mode,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            at(0),
        )
        .unwrap()
    }

    fn agg(f: &Fx, mode: DeleteMode) -> SpaceLifecycle {
        agg_with_member(f, mode, Some(f.member))
    }

    fn agg_solo(f: &Fx, mode: DeleteMode) -> SpaceLifecycle {
        agg_with_member(f, mode, None)
    }

    /// Sổ audit genesis cùng space với entry `SpaceCreated`
    /// sequence 1 tại `at(genesis_offset)` (actor chủ), trần
    /// theo dõi tường minh, cho composite tham gia + audit.
    fn audit_log(f: &Fx, max_tracked_entries: u64, genesis_offset: i64) -> SpaceAuditLog {
        use crate::ids::SpaceConfigOperationId;
        use crate::space_audit_log::SpaceAuditLogPolicy;
        use crate::space_config::SpaceConfigAuditKind;

        let mut log = SpaceAuditLog::create(
            f.space,
            SpaceAuditLogPolicy {
                max_tracked_entries,
            },
            at(genesis_offset),
        )
        .unwrap();
        log.append(
            VerifiedSpaceAuditAppendAssertion::from_server_verification(
                f.space,
                SpaceAuditSource::Config(SpaceConfigOperationId::new()),
                SpaceAuditKind::Config(SpaceConfigAuditKind::SpaceCreated),
                SpaceAuditActor::Account(f.owner),
                None,
                None,
                at(genesis_offset),
                None,
                None,
            ),
            at(genesis_offset),
        )
        .unwrap();
        log
    }

    fn snap(f: &Fx, lc: &SpaceLifecycle, actor: AccountId) -> LifecycleSnapshot {
        let role = if actor == lc.owner() {
            Role::Owner
        } else {
            Role::Member
        };
        LifecycleSnapshot {
            space_id: f.space,
            actor,
            device_id: f.device_for(actor),
            account: AccountState::Active,
            membership: MembershipState::Active(role),
            member_permissions: ALL,
            device: DeviceState::Active(DeviceContext::Primary),
            expected_owner: lc.owner(),
            expected_member: lc.member(),
            epoch: lc.epoch(),
            policy_version: lc.policy_version(),
            restriction: AccountRestriction::None,
        }
    }

    fn ev(
        f: &Fx,
        actor: AccountId,
        op: LifecycleOperationId,
        kind: SensitiveOperationKind,
        now: UnixSeconds,
    ) -> SensitiveOperationEvidence {
        let (observed_at, valid_until) = window(now);
        SensitiveOperationEvidence {
            actor,
            device_id: f.device_for(actor),
            space_id: f.space,
            operation_id: op,
            kind,
            observed_at,
            valid_until,
        }
    }

    fn op() -> LifecycleOperationId {
        LifecycleOperationId::new()
    }

    fn effects(outcome: TransitionOutcome) -> Vec<LifecycleEffect> {
        match outcome {
            TransitionOutcome::Applied { effects } => effects,
            other => panic!("expected Applied, got {other:?}"),
        }
    }

    fn has(effects: &[LifecycleEffect], effect: LifecycleEffect) -> bool {
        effects.contains(&effect)
    }

    fn provider_ev(
        f: &Fx,
        total: u64,
        deleted: u64,
        outcome: ProviderDeletionOutcome,
        now: UnixSeconds,
    ) -> ProviderDeletionEvidence {
        let (observed_at, valid_until) = window(now);
        ProviderDeletionEvidence {
            space_id: f.space,
            total: ByteCount::new(total),
            deleted: ByteCount::new(deleted),
            outcome,
            observed_at,
            valid_until,
        }
    }

    fn readiness(
        f: &Fx,
        recipient: AccountId,
        state: RecipientCloudReadiness,
        now: UnixSeconds,
    ) -> RecipientCloudReadinessEvidence {
        let (observed_at, valid_until) = window(now);
        RecipientCloudReadinessEvidence {
            space_id: f.space,
            recipient,
            state,
            observed_at,
            valid_until,
        }
    }

    fn ready(f: &Fx, recipient: AccountId, now: UnixSeconds) -> RecipientCloudReadinessEvidence {
        readiness(
            f,
            recipient,
            RecipientCloudReadiness::Ready {
                available: ByteCount::new(1000),
                required: ByteCount::new(500),
            },
            now,
        )
    }

    fn copy_complete(
        f: &Fx,
        transfer_id: TransferId,
        total: u64,
        now: UnixSeconds,
    ) -> CopyVerification {
        let (observed_at, valid_until) = window(now);
        CopyVerification::Complete {
            space_id: f.space,
            transfer_id,
            total: ByteCount::new(total),
            verified: ByteCount::new(total),
            destination_still_connected: true,
            observed_at,
            valid_until,
        }
    }

    fn capacity(
        f: &Fx,
        recipient: AccountId,
        used_after: u64,
        limit: u64,
        now: UnixSeconds,
    ) -> RecipientCapacityEvidence {
        let (observed_at, valid_until) = window(now);
        RecipientCapacityEvidence {
            space_id: f.space,
            recipient,
            used_after: ByteCount::new(used_after),
            limit: ByteCount::new(limit),
            observed_at,
            valid_until,
        }
    }

    fn ownership(
        f: &Fx,
        recipient: AccountId,
        owned_before: u32,
        max_owned: u32,
        now: UnixSeconds,
    ) -> RecipientOwnershipEvidence {
        let (observed_at, valid_until) = window(now);
        RecipientOwnershipEvidence {
            space_id: f.space,
            recipient,
            owned_spaces_before_transfer: owned_before,
            max_owned_spaces: max_owned,
            observed_at,
            valid_until,
        }
    }

    fn begin_copy_with(
        lc: &mut SpaceLifecycle,
        f: &Fx,
        actor: AccountId,
        readiness: &RecipientCloudReadinessEvidence,
        now: UnixSeconds,
    ) -> Result<TransitionOutcome, LifecycleError> {
        let operation = op();
        let snapshot = snap(f, lc, actor);
        lc.begin_transfer_copy(
            &snapshot,
            operation,
            &ev(
                f,
                actor,
                operation,
                SensitiveOperationKind::BeginTransferCopy,
                now,
            ),
            readiness,
            now,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_with(
        lc: &mut SpaceLifecycle,
        f: &Fx,
        actor: AccountId,
        verification: &CopyVerification,
        capacity_ev: &RecipientCapacityEvidence,
        owned_before: u32,
        max_owned: u32,
        now: UnixSeconds,
    ) -> Result<TransitionOutcome, LifecycleError> {
        let operation = op();
        let snapshot = snap(f, lc, actor);
        lc.commit_transfer(
            &snapshot,
            operation,
            &ev(
                f,
                actor,
                operation,
                SensitiveOperationKind::CommitTransfer,
                now,
            ),
            verification,
            capacity_ev,
            &ownership(f, actor, owned_before, max_owned, now),
            now,
        )
    }

    /// Đưa tới recovery hold do thành viên yêu cầu ở at(100).
    fn to_hold(f: &Fx) -> SpaceLifecycle {
        let mut lc = agg(f, DeleteMode::Recovery24h);
        let operation = op();
        let outcome = lc
            .request_delete(
                &snap(f, &lc, f.member),
                operation,
                &ev(
                    f,
                    f.member,
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    at(100),
                ),
                at(100),
            )
            .unwrap();
        assert!(matches!(outcome, TransitionOutcome::Applied { .. }));
        lc
    }

    fn to_waiting(f: &Fx) -> (SpaceLifecycle, TransferId) {
        let mut lc = agg(f, DeleteMode::Recovery24h);
        let operation = op();
        let transfer_id = TransferId::new();
        lc.request_transfer(
            &snap(f, &lc, f.owner),
            operation,
            transfer_id,
            &ev(
                f,
                f.owner,
                operation,
                SensitiveOperationKind::TransferOwnership,
                at(100),
            ),
            at(100),
        )
        .unwrap();
        (lc, transfer_id)
    }

    fn to_copying(f: &Fx) -> (SpaceLifecycle, TransferId) {
        let (mut lc, transfer_id) = to_waiting(f);
        begin_copy_with(&mut lc, f, f.member, &ready(f, f.member, at(200)), at(200)).unwrap();
        (lc, transfer_id)
    }

    fn to_closure_pending(f: &Fx) -> (SpaceLifecycle, TransferId) {
        let mut lc = agg(f, DeleteMode::Recovery24h);
        let operation = op();
        let transfer_id = TransferId::new();
        lc.begin_account_closure_transfer(
            &snap(f, &lc, f.owner),
            operation,
            transfer_id,
            &ev(
                f,
                f.owner,
                operation,
                SensitiveOperationKind::AccountClosureTransfer,
                at(100),
            ),
            at(100),
        )
        .unwrap();
        (lc, transfer_id)
    }

    #[test]
    fn immediate_delete_goes_straight_to_provider_and_deleted_is_terminal() {
        let f = fx();
        let mut lc = agg(&f, DeleteMode::Immediate);
        let operation = op();
        let fx1 = effects(
            lc.request_delete(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    at(10),
                ),
                at(10),
            )
            .unwrap(),
        );
        assert!(has(&fx1, LifecycleEffect::BeginProviderDeletion));
        assert!(!has(&fx1, LifecycleEffect::ReleaseQuota));
        assert_eq!(
            lc.effective_status(),
            Some(SpaceStatus::DeletePendingProvider)
        );
        // Yêu cầu xóa nữa trong lúc chờ provider bị từ chối.
        let operation2 = op();
        assert_eq!(
            lc.request_delete(
                &snap(&f, &lc, f.owner),
                operation2,
                &ev(
                    &f,
                    f.owner,
                    operation2,
                    SensitiveOperationKind::DeleteSpace,
                    at(20),
                ),
                at(20),
            ),
            Err(LifecycleError::InvalidPhase)
        );
        let fx2 = effects(
            lc.confirm_provider_deletion(
                &provider_ev(&f, 100, 100, ProviderDeletionOutcome::Complete, at(30)),
                at(30),
            )
            .unwrap(),
        );
        assert!(has(&fx2, LifecycleEffect::ReleaseQuota));
        assert!(has(&fx2, LifecycleEffect::DeleteAuditLog));
        assert_eq!(lc.effective_status(), Some(SpaceStatus::Deleted));
        // Terminal: mọi mutation bị từ chối, observe/confirm lại idempotent.
        assert_eq!(
            lc.observe_time(at(40)).unwrap(),
            TransitionOutcome::NoChange
        );
        assert_eq!(
            lc.confirm_provider_deletion(
                &provider_ev(&f, 100, 100, ProviderDeletionOutcome::Complete, at(40)),
                at(40),
            )
            .unwrap(),
            TransitionOutcome::NoChange
        );
        assert_eq!(
            lc.set_security_lock(op(), at(40)),
            Err(LifecycleError::InvalidPhase)
        );
        assert_eq!(
            lc.observe_member_departure(op(), f.member, at(40)),
            Err(LifecycleError::InvalidPhase)
        );
        for action in [
            Action::View,
            Action::AddItem,
            Action::DeleteSpace,
            Action::Recover,
            Action::TransferOwnership,
            Action::ViewAuditLog,
            Action::Leave,
        ] {
            assert!(!lc.authorize_action(&snap(&f, &lc, f.owner), action, at(40)));
            assert!(!lc.authorize_action(&snap(&f, &lc, f.member), action, at(40)));
        }
    }

    #[test]
    fn recovery_hold_deadline_boundary_and_second_request_rejected() {
        let f = fx();
        let mut lc = to_hold(&f);
        assert_eq!(lc.effective_status(), Some(SpaceStatus::RecoveryHold));
        let deadline = at(100 + RECOVERY_HOLD_SECS);
        // Yêu cầu nữa trong hold: từ chối, không kéo dài/đổi requester.
        let operation = op();
        assert_eq!(
            lc.request_delete(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    at(200),
                ),
                at(200),
            ),
            Err(LifecycleError::InvalidPhase)
        );
        // Trước deadline 1 giây: observe chưa chuyển.
        assert_eq!(
            lc.observe_time(UnixSeconds::new(deadline.get() - 1))
                .unwrap(),
            TransitionOutcome::NoChange
        );
        // Đúng deadline: hết hạn, chuyển chờ provider; observe lại NoChange.
        let fx1 = effects(lc.observe_time(deadline).unwrap());
        assert!(has(&fx1, LifecycleEffect::BeginProviderDeletion));
        assert_eq!(
            lc.effective_status(),
            Some(SpaceStatus::DeletePendingProvider)
        );
        assert_eq!(
            lc.observe_time(deadline).unwrap(),
            TransitionOutcome::NoChange
        );
        // Recover tại/sau deadline bị từ chối (pha đã chuyển).
        let operation = op();
        assert!(
            lc.recover(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::Recover,
                    deadline,
                ),
                deadline,
            )
            .is_err()
        );
    }

    #[test]
    fn recover_at_deadline_minus_one_ok_at_deadline_rejected() {
        let f = fx();
        let deadline = at(100 + RECOVERY_HOLD_SECS);
        // now == deadline khi chưa observe: recover tự kiểm deadline.
        let mut lc = to_hold(&f);
        let operation = op();
        assert_eq!(
            lc.recover(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::Recover,
                    deadline,
                ),
                deadline,
            ),
            Err(LifecycleError::DeadlinePassed)
        );
        // deadline - 1: khôi phục được.
        let mut lc = to_hold(&f);
        let just_before = UnixSeconds::new(deadline.get() - 1);
        let operation = op();
        lc.recover(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::Recover,
                just_before,
            ),
            just_before,
        )
        .unwrap();
        assert_eq!(lc.phase(), LifecyclePhase::Open);
    }

    #[test]
    fn recover_after_member_request_removes_member_and_rotates_epoch() {
        let f = fx();
        let mut lc = to_hold(&f);
        let epoch_before = lc.epoch();
        let operation = op();
        let fx1 = effects(
            lc.recover(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::Recover,
                    at(200),
                ),
                at(200),
            )
            .unwrap(),
        );
        assert_eq!(lc.member(), None);
        assert_eq!(lc.epoch().get(), epoch_before.get() + 1);
        assert!(has(&fx1, LifecycleEffect::RotateEpoch(lc.epoch())));
        assert!(has(&fx1, LifecycleEffect::CancelInvites));
        assert!(!has(
            &fx1,
            LifecycleEffect::Notify {
                target: NotifyTarget::FormerMember,
                kind: LifecycleEventKind::SpaceRecovered,
            }
        ));
        assert_eq!(lc.effective_status(), Some(SpaceStatus::DraftOrInvited));
    }

    #[test]
    fn recover_member_and_system_request_effects_exact_no_former_member_notify() {
        let f = fx();
        // Yêu cầu của thành viên: hiệu ứng exact, không Notify cựu
        // thành viên (H4 mặc định không gửi).
        let mut lc = to_hold(&f);
        let epoch = lc.epoch();
        let operation = op();
        let fx1 = effects(
            lc.recover(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::Recover,
                    at(200),
                ),
                at(200),
            )
            .unwrap(),
        );
        assert_eq!(
            fx1,
            vec![
                LifecycleEffect::Audit(LifecycleEventKind::SpaceRecovered),
                LifecycleEffect::CancelInvites,
                LifecycleEffect::ClearDeviceCacheOnNextConnect,
                LifecycleEffect::RotateEpoch(Epoch::from_raw(epoch.get() + 1).unwrap()),
            ]
        );
        assert_eq!(lc.member(), None);

        // Yêu cầu của hệ thống (space hết hạn, hành vi xóa): cùng
        // hiệu ứng exact, thành viên bị loại, không Notify cựu
        // thành viên.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let evidence = ExpiryEvidence {
            space_id: f.space,
            deadline: at(1000),
            behavior: ExpiryBehavior::DeleteSpace,
            observed_at: at(200),
            valid_until: at(1100),
        };
        lc.observe_space_expiry(op(), &evidence, at(1000)).unwrap();
        let epoch = lc.epoch();
        let operation = op();
        let fx1 = effects(
            lc.recover(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::Recover,
                    at(1100),
                ),
                at(1100),
            )
            .unwrap(),
        );
        assert_eq!(
            fx1,
            vec![
                LifecycleEffect::Audit(LifecycleEventKind::SpaceRecovered),
                LifecycleEffect::CancelInvites,
                LifecycleEffect::ClearDeviceCacheOnNextConnect,
                LifecycleEffect::RotateEpoch(Epoch::from_raw(epoch.get() + 1).unwrap()),
            ]
        );
        assert_eq!(lc.member(), None);
    }

    #[test]
    fn recover_after_owner_request_keeps_member() {
        let f = fx();
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        lc.request_delete(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::DeleteSpace,
                at(100),
            ),
            at(100),
        )
        .unwrap();
        let operation = op();
        lc.recover(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::Recover,
                at(200),
            ),
            at(200),
        )
        .unwrap();
        assert_eq!(lc.member(), Some(f.member));
        assert_eq!(lc.epoch().get(), Epoch::INITIAL.get() + 1);
        assert_eq!(lc.effective_status(), Some(SpaceStatus::Active));
    }

    #[test]
    fn recover_after_member_departed_in_hold_only_owner() {
        let f = fx();
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        lc.request_delete(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::DeleteSpace,
                at(100),
            ),
            at(100),
        )
        .unwrap();
        lc.observe_member_departure(op(), f.member, at(150))
            .unwrap();
        let operation = op();
        lc.recover(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::Recover,
                at(200),
            ),
            at(200),
        )
        .unwrap();
        assert_eq!(lc.member(), None);
        // Epoch xoay ở cả departure lẫn recover.
        assert_eq!(lc.epoch().get(), Epoch::INITIAL.get() + 2);
    }

    #[test]
    fn recover_requires_owner_primary_and_reauth() {
        let f = fx();
        let mut lc = to_hold(&f);
        // Thành viên không khôi phục được.
        let operation = op();
        assert_eq!(
            lc.recover(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::Recover,
                    at(200),
                ),
                at(200),
            ),
            Err(LifecycleError::NotAuthorized)
        );
        // Thiết bị phụ không khôi phục được.
        let mut secondary = snap(&f, &lc, f.owner);
        secondary.device = DeviceState::Active(DeviceContext::Secondary);
        let operation = op();
        assert_eq!(
            lc.recover(
                &secondary,
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::Recover,
                    at(200),
                ),
                at(200),
            ),
            Err(LifecycleError::NotAuthorized)
        );
        // Bằng chứng sai loại thao tác / quá cửa sổ bị từ chối.
        let operation = op();
        assert_eq!(
            lc.recover(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    at(200),
                ),
                at(200),
            ),
            Err(LifecycleError::EvidenceMismatch)
        );
        let operation = op();
        let mut stale = ev(
            &f,
            f.owner,
            operation,
            SensitiveOperationKind::Recover,
            at(200),
        );
        stale.valid_until = at(200);
        assert_eq!(
            lc.recover(&snap(&f, &lc, f.owner), operation, &stale, at(200)),
            Err(LifecycleError::EvidenceExpired)
        );
    }

    #[test]
    fn member_delete_requires_grant_and_primary() {
        let f = fx();
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let mut no_grant = snap(&f, &lc, f.member);
        no_grant.member_permissions.can_delete_space = false;
        let operation = op();
        assert_eq!(
            lc.request_delete(
                &no_grant,
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    at(100),
                ),
                at(100),
            ),
            Err(LifecycleError::NotAuthorized)
        );
        let mut secondary = snap(&f, &lc, f.member);
        secondary.device = DeviceState::Active(DeviceContext::Secondary);
        let operation = op();
        assert_eq!(
            lc.request_delete(
                &secondary,
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    at(100),
                ),
                at(100),
            ),
            Err(LifecycleError::NotAuthorized)
        );
    }

    #[test]
    fn provider_partial_temporary_definitive_and_complete() {
        let f = fx();
        let mut lc = agg(&f, DeleteMode::Immediate);
        let operation = op();
        lc.request_delete(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::DeleteSpace,
                at(10),
            ),
            at(10),
        )
        .unwrap();
        // Một phần: ở lại, tiến độ ghi nhận.
        lc.confirm_provider_deletion(
            &provider_ev(&f, 100, 40, ProviderDeletionOutcome::Progress, at(20)),
            at(20),
        )
        .unwrap();
        assert_eq!(
            lc.effective_status(),
            Some(SpaceStatus::DeletePendingProvider)
        );
        // Cùng tiến độ lặp lại: NoChange.
        assert_eq!(
            lc.confirm_provider_deletion(
                &provider_ev(&f, 100, 40, ProviderDeletionOutcome::Progress, at(21)),
                at(21),
            )
            .unwrap(),
            TransitionOutcome::NoChange
        );
        // Tiến độ lùi bị từ chối; tổng được provider sửa lại bằng bằng
        // chứng mới khi phần đã xóa không lùi.
        assert_eq!(
            lc.confirm_provider_deletion(
                &provider_ev(&f, 100, 39, ProviderDeletionOutcome::Progress, at(22)),
                at(22),
            ),
            Err(LifecycleError::ProviderProgressRegression)
        );
        lc.confirm_provider_deletion(
            &provider_ev(&f, 200, 50, ProviderDeletionOutcome::Progress, at(22)),
            at(22),
        )
        .unwrap();
        // Lỗi tạm thời: ở lại, lặp lại cùng tiến độ NoChange.
        lc.confirm_provider_deletion(
            &provider_ev(
                &f,
                200,
                50,
                ProviderDeletionOutcome::TemporaryFailure,
                at(23),
            ),
            at(23),
        )
        .unwrap();
        assert_eq!(
            lc.confirm_provider_deletion(
                &provider_ev(
                    &f,
                    200,
                    50,
                    ProviderDeletionOutcome::TemporaryFailure,
                    at(24)
                ),
                at(24),
            )
            .unwrap(),
            TransitionOutcome::NoChange
        );
        // Complete nhưng chưa đủ bị từ chối.
        assert_eq!(
            lc.confirm_provider_deletion(
                &provider_ev(&f, 200, 90, ProviderDeletionOutcome::Complete, at(25)),
                at(25),
            ),
            Err(LifecycleError::EvidenceMismatch)
        );
        // Đủ: Deleted.
        lc.confirm_provider_deletion(
            &provider_ev(&f, 200, 200, ProviderDeletionOutcome::Complete, at(26)),
            at(26),
        )
        .unwrap();
        assert_eq!(lc.effective_status(), Some(SpaceStatus::Deleted));
    }

    #[test]
    fn provider_definitive_failure_then_complete_deletes() {
        let f = fx();
        let mut lc = agg(&f, DeleteMode::Immediate);
        let operation = op();
        lc.request_delete(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::DeleteSpace,
                at(10),
            ),
            at(10),
        )
        .unwrap();
        let fx1 = effects(
            lc.confirm_provider_deletion(
                &provider_ev(
                    &f,
                    100,
                    10,
                    ProviderDeletionOutcome::DefinitiveFailure,
                    at(20),
                ),
                at(20),
            )
            .unwrap(),
        );
        assert!(has(
            &fx1,
            LifecycleEffect::Notify {
                target: NotifyTarget::Owner,
                kind: LifecycleEventKind::ProviderDeletionFailed,
            }
        ));
        assert!(!has(&fx1, LifecycleEffect::ReleaseQuota));
        // Lặp lại cùng lỗi vĩnh viễn: NoChange; complete đủ số sau đó
        // vẫn Deleted được (lỗi vĩnh viễn không phải ngõ cụt).
        assert_eq!(
            lc.confirm_provider_deletion(
                &provider_ev(
                    &f,
                    100,
                    10,
                    ProviderDeletionOutcome::DefinitiveFailure,
                    at(21),
                ),
                at(21),
            )
            .unwrap(),
            TransitionOutcome::NoChange
        );
        let fx2 = effects(
            lc.confirm_provider_deletion(
                &provider_ev(&f, 100, 100, ProviderDeletionOutcome::Complete, at(22)),
                at(22),
            )
            .unwrap(),
        );
        assert!(has(&fx2, LifecycleEffect::ReleaseQuota));
        assert_eq!(lc.effective_status(), Some(SpaceStatus::Deleted));
    }

    #[test]
    fn provider_zero_total_complete_is_valid() {
        let f = fx();
        let mut lc = agg_solo(&f, DeleteMode::Immediate);
        let operation = op();
        lc.request_delete(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::DeleteSpace,
                at(10),
            ),
            at(10),
        )
        .unwrap();
        lc.confirm_provider_deletion(
            &provider_ev(&f, 0, 0, ProviderDeletionOutcome::Complete, at(20)),
            at(20),
        )
        .unwrap();
        assert_eq!(lc.effective_status(), Some(SpaceStatus::Deleted));
    }

    #[test]
    fn offline_delete_request_submit_cancel_and_stale_fence() {
        let f = fx();
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        let mut pending = PendingLocalDeleteRequest::new(
            f.space,
            f.owner,
            f.owner_device,
            lc.policy_version(),
            lc.epoch(),
            operation,
            at(50),
        );
        let snapshot = snap(&f, &lc, f.owner);
        let outcome = pending
            .submit(
                &mut lc,
                &snapshot,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    at(100),
                ),
                at(100),
            )
            .unwrap();
        assert!(matches!(outcome, TransitionOutcome::Applied { .. }));
        assert_eq!(lc.effective_status(), Some(SpaceStatus::RecoveryHold));
        // Nộp lại: AlreadyApplied, không hiệu ứng mới; hủy sau nộp thất bại.
        let snapshot = snap(&f, &lc, f.owner);
        assert_eq!(
            pending
                .submit(
                    &mut lc,
                    &snapshot,
                    &ev(
                        &f,
                        f.owner,
                        operation,
                        SensitiveOperationKind::DeleteSpace,
                        at(110),
                    ),
                    at(110),
                )
                .unwrap(),
            TransitionOutcome::AlreadyApplied
        );
        assert!(!pending.cancel());

        // Hủy cục bộ trước khi nộp.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        let mut pending = PendingLocalDeleteRequest::new(
            f.space,
            f.owner,
            f.owner_device,
            lc.policy_version(),
            lc.epoch(),
            operation,
            at(50),
        );
        assert!(pending.cancel());
        assert!(pending.is_cancelled());
        let snapshot = snap(&f, &lc, f.owner);
        assert_eq!(
            pending.submit(
                &mut lc,
                &snapshot,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    at(100),
                ),
                at(100),
            ),
            Err(LifecycleError::InvalidPhase)
        );

        // Hàng rào nền đã trôi (đổi chế độ xóa) thì nộp bị từ chối.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        let mut pending = PendingLocalDeleteRequest::new(
            f.space,
            f.owner,
            f.owner_device,
            lc.policy_version(),
            lc.epoch(),
            operation,
            at(50),
        );
        let change = op();
        lc.change_delete_mode(
            &snap(&f, &lc, f.owner),
            change,
            &ev(
                &f,
                f.owner,
                change,
                SensitiveOperationKind::ChangeDeleteMode,
                at(60),
            ),
            DeleteMode::Immediate,
            at(60),
        )
        .unwrap();
        let snapshot = snap(&f, &lc, f.owner);
        assert_eq!(
            pending.submit(
                &mut lc,
                &snapshot,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    at(100),
                ),
                at(100),
            ),
            Err(LifecycleError::SnapshotMismatch)
        );
    }

    #[test]
    fn voluntary_transfer_waiting_keeps_status_and_cancel_rules() {
        let f = fx();
        let (mut lc, _tid) = to_waiting(&f);
        assert_eq!(lc.effective_status(), Some(SpaceStatus::Active));
        // Chờ không hạn: observe rất lâu sau vẫn NoChange.
        assert_eq!(
            lc.observe_time(at(10_000_000)).unwrap(),
            TransitionOutcome::NoChange
        );
        // Thành viên không hủy được; chủ hủy về Open, policy không tăng.
        let policy_before = lc.policy_version();
        assert_eq!(
            lc.cancel_transfer(&snap(&f, &lc, f.member), op(), at(10_000_100)),
            Err(LifecycleError::NotAuthorized)
        );
        lc.cancel_transfer(&snap(&f, &lc, f.owner), op(), at(10_000_100))
            .unwrap();
        assert_eq!(lc.phase(), LifecyclePhase::Open);
        assert_eq!(lc.policy_version(), policy_before);
    }

    #[test]
    fn transfer_request_requires_active_owner_member() {
        let f = fx();
        // Chưa có thành viên (Draft): không chuyển được.
        let mut lc = agg_solo(&f, DeleteMode::Recovery24h);
        let operation = op();
        assert!(
            lc.request_transfer(
                &snap(&f, &lc, f.owner),
                operation,
                TransferId::new(),
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::TransferOwnership,
                    at(10),
                ),
                at(10),
            )
            .is_err()
        );
        // Thành viên không yêu cầu chuyển được.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        assert!(
            lc.request_transfer(
                &snap(&f, &lc, f.member),
                operation,
                TransferId::new(),
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::TransferOwnership,
                    at(10),
                ),
                at(10),
            )
            .is_err()
        );
        // Khóa bảo mật (không còn Active): không chuyển được.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        lc.set_security_lock(op(), at(10)).unwrap();
        let operation = op();
        assert_eq!(
            lc.request_transfer(
                &snap(&f, &lc, f.owner),
                operation,
                TransferId::new(),
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::TransferOwnership,
                    at(20),
                ),
                at(20),
            ),
            Err(LifecycleError::NotAuthorized)
        );
    }

    #[test]
    fn begin_copy_requires_ready_readiness() {
        let f = fx();
        for state in [
            RecipientCloudReadiness::NotConnected,
            RecipientCloudReadiness::CapacityUnknown,
            RecipientCloudReadiness::CapacityInsufficient,
            RecipientCloudReadiness::Unknown,
            RecipientCloudReadiness::Ready {
                available: ByteCount::new(499),
                required: ByteCount::new(500),
            },
        ] {
            let (mut lc, _tid) = to_waiting(&f);
            assert_eq!(
                begin_copy_with(
                    &mut lc,
                    &f,
                    f.member,
                    &readiness(&f, f.member, state, at(200)),
                    at(200)
                ),
                Err(LifecycleError::ReadinessNotReady),
                "{state:?}"
            );
        }
        // Chủ không bắt đầu chép thay người nhận; bằng chứng sai người nhận.
        let (mut lc, _tid) = to_waiting(&f);
        assert_eq!(
            begin_copy_with(&mut lc, &f, f.owner, &ready(&f, f.member, at(200)), at(200)),
            Err(LifecycleError::NotAuthorized)
        );
        assert_eq!(
            begin_copy_with(&mut lc, &f, f.member, &ready(&f, f.owner, at(200)), at(200)),
            Err(LifecycleError::EvidenceMismatch)
        );
        // Vừa đúng dung lượng là sẵn sàng.
        let (mut lc, _tid) = to_waiting(&f);
        begin_copy_with(
            &mut lc,
            &f,
            f.member,
            &readiness(
                &f,
                f.member,
                RecipientCloudReadiness::Ready {
                    available: ByteCount::new(500),
                    required: ByteCount::new(500),
                },
                at(200),
            ),
            at(200),
        )
        .unwrap();
        assert!(matches!(lc.phase(), LifecyclePhase::TransferCopying { .. }));
    }

    #[test]
    fn copying_freezes_writes_but_allows_view_leave_delete() {
        let f = fx();
        let (lc, _tid) = to_copying(&f);
        assert_eq!(lc.effective_status(), Some(SpaceStatus::Active));
        for actor in [f.owner, f.member] {
            let snapshot = snap(&f, &lc, actor);
            for action in [
                Action::AddItem,
                Action::DeleteItem {
                    added_by_actor: true,
                },
                Action::WithdrawOwnItemsOnLeave,
                Action::RevokeOrConfigure,
                Action::TransferOwnership,
            ] {
                assert!(
                    !lc.authorize_action(&snapshot, action, at(300)),
                    "{actor:?} {action:?}"
                );
            }
            assert!(lc.authorize_action(&snapshot, Action::View, at(300)));
            assert!(lc.authorize_action(&snapshot, Action::ViewAuditLog, at(300)));
            assert!(lc.authorize_action(&snapshot, Action::DeleteSpace, at(300)));
        }
        assert!(lc.authorize_action(&snap(&f, &lc, f.member), Action::Leave, at(300)));
        assert!(!lc.authorize_action(&snap(&f, &lc, f.owner), Action::Leave, at(300)));
    }

    #[test]
    fn cancel_copying_cleans_destination_and_bumps_policy() {
        let f = fx();
        let (mut lc, tid) = to_copying(&f);
        let policy_before = lc.policy_version();
        let fx1 = effects(
            lc.cancel_transfer(&snap(&f, &lc, f.owner), op(), at(300))
                .unwrap(),
        );
        assert!(has(
            &fx1,
            LifecycleEffect::CancelCopyAndCleanupDestination { transfer_id: tid }
        ));
        assert_eq!(lc.phase(), LifecyclePhase::Open);
        assert_eq!(lc.policy_version().get(), policy_before.get() + 1);
        // Gỡ đóng băng: ghi lại được.
        assert!(lc.authorize_action(&snap(&f, &lc, f.owner), Action::AddItem, at(310)));
    }

    #[test]
    fn delete_during_copying_cancels_transfer() {
        let f = fx();
        let (mut lc, tid) = to_copying(&f);
        let operation = op();
        let fx1 = effects(
            lc.request_delete(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    at(300),
                ),
                at(300),
            )
            .unwrap(),
        );
        assert!(has(
            &fx1,
            LifecycleEffect::CancelCopyAndCleanupDestination { transfer_id: tid }
        ));
        assert_eq!(lc.effective_status(), Some(SpaceStatus::RecoveryHold));
    }

    #[test]
    fn transfer_storage_snapshot_derives_actual_postcommit_axes() {
        use crate::space_cloud_migration::SpaceCloudMigrationSnapshot as Snapshot;
        let f = fx();
        for (used, limit, count, max, expected_status) in [
            (500, 1000, 0, 1, SpaceStatus::DraftOrInvited),
            (
                500,
                499,
                0,
                1,
                SpaceStatus::Locked(LockReason::CloudQuotaOrPolicy),
            ),
            (
                500,
                1000,
                1,
                1,
                SpaceStatus::Locked(LockReason::CloudQuotaOrPolicy),
            ),
        ] {
            let (mut lc, tid) = to_copying(&f);
            assert!(
                Snapshot::from_verified_transfer_lifecycle(
                    &lc,
                    AccountState::Active,
                    AccountRestriction::None
                )
                .is_err()
            );
            commit_with(
                &mut lc,
                &f,
                f.member,
                &copy_complete(&f, tid, 500, at(300)),
                &capacity(&f, f.member, used, limit, at(300)),
                count,
                max,
                at(300),
            )
            .unwrap();
            let snapshot = Snapshot::from_verified_transfer_lifecycle(
                &lc,
                AccountState::Active,
                AccountRestriction::None,
            )
            .unwrap();
            assert_eq!(snapshot.owner(), f.member);
            assert_eq!(snapshot.effective_status(), Some(expected_status));
            assert_eq!(snapshot.epoch(), lc.epoch());
            assert_eq!(snapshot.policy_version(), lc.policy_version());
            lc.set_security_lock(LifecycleOperationId::new(), at(301))
                .unwrap();
            assert!(
                Snapshot::from_verified_transfer_lifecycle(
                    &lc,
                    AccountState::Active,
                    AccountRestriction::None
                )
                .is_err()
            );
        }
    }

    #[test]
    fn commit_transfer_happy_path_and_source_deletion() {
        let f = fx();
        let (mut lc, tid) = to_copying(&f);
        let epoch_before = lc.epoch();
        let fx1 = effects(
            commit_with(
                &mut lc,
                &f,
                f.member,
                &copy_complete(&f, tid, 500, at(300)),
                &capacity(&f, f.member, 500, 1000, at(300)),
                0,
                1,
                at(300),
            )
            .unwrap(),
        );
        assert_eq!(lc.owner(), f.member);
        assert_eq!(lc.member(), None);
        assert_eq!(lc.epoch().get(), epoch_before.get() + 1);
        assert_eq!(lc.phase(), LifecyclePhase::Open);
        assert_eq!(lc.over_limit(), None);
        assert!(has(
            &fx1,
            LifecycleEffect::DeleteSourceAfterTransfer { transfer_id: tid }
        ));
        assert!(has(&fx1, LifecycleEffect::RevokeLeases));
        assert!(has(&fx1, LifecycleEffect::CancelInvites));
        assert!(has(&fx1, LifecycleEffect::RotateEpoch(lc.epoch())));
        // Chủ cũ bị loại: ảnh chụp của chủ cũ không còn khớp.
        let mut stale = snap(&f, &lc, f.member);
        stale.actor = f.owner;
        stale.device_id = f.owner_device;
        stale.membership = MembershipState::Active(Role::Owner);
        assert!(!lc.authorize_action(&stale, Action::View, at(310)));
        // Xóa nguồn thất bại không rollback; xác nhận xong idempotent.
        let failed = SourceDeletionEvidence {
            space_id: f.space,
            transfer_id: tid,
            outcome: SourceDeletionOutcome::Failed,
            observed_at: at(310),
            valid_until: at(1210),
        };
        lc.confirm_source_deletion(&failed, at(320)).unwrap();
        assert_eq!(lc.owner(), f.member);
        assert_eq!(
            lc.confirm_source_deletion(&failed, at(330)).unwrap(),
            TransitionOutcome::NoChange
        );
        let done = SourceDeletionEvidence {
            outcome: SourceDeletionOutcome::Complete,
            ..failed
        };
        lc.confirm_source_deletion(&done, at(340)).unwrap();
        assert_eq!(
            lc.confirm_source_deletion(&done, at(350)).unwrap(),
            TransitionOutcome::NoChange
        );
    }

    #[test]
    fn commit_requires_complete_copy_and_connected_destination() {
        let f = fx();
        let (mut lc, tid) = to_copying(&f);
        let incomplete = CopyVerification::Incomplete {
            space_id: f.space,
            transfer_id: tid,
            total: ByteCount::new(500),
            verified: ByteCount::new(499),
            observed_at: at(290),
            valid_until: at(1190),
        };
        assert_eq!(
            commit_with(
                &mut lc,
                &f,
                f.member,
                &incomplete,
                &capacity(&f, f.member, 500, 1000, at(300)),
                0,
                1,
                at(300)
            ),
            Err(LifecycleError::CopyIncomplete)
        );
        let mut short = copy_complete(&f, tid, 500, at(300));
        if let CopyVerification::Complete { verified, .. } = &mut short {
            *verified = ByteCount::new(499);
        }
        assert_eq!(
            commit_with(
                &mut lc,
                &f,
                f.member,
                &short,
                &capacity(&f, f.member, 500, 1000, at(300)),
                0,
                1,
                at(300)
            ),
            Err(LifecycleError::CopyIncomplete)
        );
        let mut disconnected = copy_complete(&f, tid, 500, at(300));
        if let CopyVerification::Complete {
            destination_still_connected,
            ..
        } = &mut disconnected
        {
            *destination_still_connected = false;
        }
        assert_eq!(
            commit_with(
                &mut lc,
                &f,
                f.member,
                &disconnected,
                &capacity(&f, f.member, 500, 1000, at(300)),
                0,
                1,
                at(300)
            ),
            Err(LifecycleError::DestinationDisconnected)
        );
        // Tổng kiểm chứng lệch tổng đã chốt lúc bắt đầu chép (500) bị
        // từ chối kể cả khi verified == total.
        assert_eq!(
            commit_with(
                &mut lc,
                &f,
                f.member,
                &copy_complete(&f, tid, 0, at(300)),
                &capacity(&f, f.member, 0, 1000, at(300)),
                0,
                1,
                at(300)
            ),
            Err(LifecycleError::CopyIncomplete)
        );
        commit_with(
            &mut lc,
            &f,
            f.member,
            &copy_complete(&f, tid, 500, at(300)),
            &capacity(&f, f.member, 500, 1000, at(300)),
            0,
            1,
            at(300),
        )
        .unwrap();
        assert_eq!(lc.owner(), f.member);
    }

    #[test]
    fn commit_over_limit_by_spaces_or_capacity_locks_seven_days() {
        let f = fx();
        // Vượt số space sở hữu.
        let (mut lc, tid) = to_copying(&f);
        commit_with(
            &mut lc,
            &f,
            f.member,
            &copy_complete(&f, tid, 500, at(300)),
            &capacity(&f, f.member, 500, 1000, at(300)),
            1,
            1,
            at(300),
        )
        .unwrap();
        let over = lc.over_limit().unwrap();
        assert_eq!(over.since, at(300));
        assert_eq!(over.resolve_by, at(300 + OVER_LIMIT_RESOLVE_SECS));
        assert_eq!(
            lc.effective_status(),
            Some(SpaceStatus::Locked(LockReason::CloudQuotaOrPolicy))
        );
        // Quá 7 ngày: observe chỉ ghi nhận, vẫn khóa, không tự xóa.
        let after = at(300 + OVER_LIMIT_RESOLVE_SECS);
        lc.observe_time(after).unwrap();
        assert_eq!(lc.phase(), LifecyclePhase::Open);
        assert!(lc.over_limit().unwrap().overdue_noted);
        assert_eq!(
            lc.effective_status(),
            Some(SpaceStatus::Locked(LockReason::CloudQuotaOrPolicy))
        );
        assert_eq!(lc.observe_time(after).unwrap(), TransitionOutcome::NoChange);
        // Gỡ bằng bằng chứng trong hạn mức kể cả sau hạn xử lý.
        let operation = op();
        let within = WithinLimitEvidence {
            space_id: f.space,
            owner: f.member,
            owned_spaces: 1,
            max_owned_spaces: 1,
            used: ByteCount::new(500),
            limit: ByteCount::new(1000),
            observed_at: at(after.get() - T0 - 10),
            valid_until: at(after.get() - T0 + 890),
        };
        lc.resolve_over_limit(
            &snap(&f, &lc, f.member),
            operation,
            &ev(
                &f,
                f.member,
                operation,
                SensitiveOperationKind::ResolveOverLimit,
                after,
            ),
            &within,
            after,
        )
        .unwrap();
        assert_eq!(lc.over_limit(), None);
        assert_eq!(lc.effective_status(), Some(SpaceStatus::DraftOrInvited));

        // Vượt dung lượng cũng commit rồi khóa.
        let (mut lc, tid) = to_copying(&f);
        commit_with(
            &mut lc,
            &f,
            f.member,
            &copy_complete(&f, tid, 500, at(300)),
            &capacity(&f, f.member, 1500, 1000, at(300)),
            0,
            1,
            at(300),
        )
        .unwrap();
        assert!(lc.over_limit().is_some());
        // Bằng chứng chưa trong hạn mức không gỡ được.
        let operation = op();
        let not_within = WithinLimitEvidence {
            space_id: f.space,
            owner: f.member,
            owned_spaces: 0,
            max_owned_spaces: 1,
            used: ByteCount::new(1500),
            limit: ByteCount::new(1000),
            observed_at: at(390),
            valid_until: at(1290),
        };
        assert_eq!(
            lc.resolve_over_limit(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::ResolveOverLimit,
                    at(400),
                ),
                &not_within,
                at(400),
            ),
            Err(LifecycleError::WithinLimitNotProven)
        );
    }

    #[test]
    fn account_closure_pending_copy_commit_and_token_order() {
        let f = fx();
        let (mut lc, tid) = to_closure_pending(&f);
        assert_eq!(lc.effective_status(), Some(SpaceStatus::TransferPending));
        // Chỉ xem: không thêm/xóa/chuyển chủ khác.
        let member_snap = snap(&f, &lc, f.member);
        assert!(lc.authorize_action(&member_snap, Action::View, at(200)));
        assert!(!lc.authorize_action(&member_snap, Action::AddItem, at(200)));
        assert!(!lc.authorize_action(&member_snap, Action::DeleteSpace, at(200)));
        // Không hủy được chuyển chủ đóng tài khoản.
        assert_eq!(
            lc.cancel_transfer(&snap(&f, &lc, f.owner), op(), at(200)),
            Err(LifecycleError::InvalidPhase)
        );
        begin_copy_with(
            &mut lc,
            &f,
            f.member,
            &ready(&f, f.member, at(300)),
            at(300),
        )
        .unwrap();
        assert_eq!(lc.effective_status(), Some(SpaceStatus::TransferPending));
        let fx1 = effects(
            commit_with(
                &mut lc,
                &f,
                f.member,
                &copy_complete(&f, tid, 500, at(400)),
                &capacity(&f, f.member, 500, 1000, at(400)),
                0,
                1,
                at(400),
            )
            .unwrap(),
        );
        assert_eq!(lc.owner(), f.member);
        // Token chưa hủy ở commit: chuyển mục đích xóa nguồn, chỉ hủy sau
        // xác nhận xóa nguồn.
        assert!(
            !fx1.iter()
                .any(|effect| matches!(effect, LifecycleEffect::DestroyRetainedToken { .. }))
        );
        assert!(has(
            &fx1,
            LifecycleEffect::RetainToken {
                former_owner: f.owner,
                until: at(100 + ACCOUNT_CLOSURE_TRANSFER_SECS),
                purpose: RetainedTokenPurpose::SourceDeletion { transfer_id: tid },
            }
        ));
        let done = SourceDeletionEvidence {
            space_id: f.space,
            transfer_id: tid,
            outcome: SourceDeletionOutcome::Complete,
            observed_at: at(490),
            valid_until: at(1390),
        };
        let fx2 = effects(lc.confirm_source_deletion(&done, at(500)).unwrap());
        assert!(has(
            &fx2,
            LifecycleEffect::DestroyRetainedToken {
                former_owner: f.owner,
                purpose: RetainedTokenPurpose::SourceDeletion { transfer_id: tid },
            }
        ));
    }

    #[test]
    fn account_closure_commit_at_deadline_rejected_and_timeout_deletes() {
        let f = fx();
        let deadline = at(100 + ACCOUNT_CLOSURE_TRANSFER_SECS);
        // Commit đúng deadline bị từ chối.
        let (mut lc, tid) = to_closure_pending(&f);
        begin_copy_with(
            &mut lc,
            &f,
            f.member,
            &ready(&f, f.member, at(200)),
            at(200),
        )
        .unwrap();
        assert_eq!(
            commit_with(
                &mut lc,
                &f,
                f.member,
                &copy_complete(&f, tid, 500, deadline),
                &capacity(&f, f.member, 500, 1000, deadline),
                0,
                1,
                deadline
            ),
            Err(LifecycleError::DeadlinePassed)
        );
        // Observe tại deadline: timeout, hủy chép, dọn đích, token chép
        // chuyển thành token xóa nền (không hủy trước xóa provider).
        let fx1 = effects(lc.observe_time(deadline).unwrap());
        assert!(has(
            &fx1,
            LifecycleEffect::CancelCopyAndCleanupDestination { transfer_id: tid }
        ));
        assert!(
            !fx1.iter()
                .any(|effect| matches!(effect, LifecycleEffect::DestroyRetainedToken { .. }))
        );
        let begin_at = fx1
            .iter()
            .position(|effect| *effect == LifecycleEffect::BeginProviderDeletion)
            .unwrap();
        let retain_at = fx1
            .iter()
            .position(|effect| {
                matches!(
                    effect,
                    LifecycleEffect::RetainToken {
                        purpose: RetainedTokenPurpose::ProviderDeletion,
                        ..
                    }
                )
            })
            .unwrap();
        assert!(begin_at < retain_at);
        assert_eq!(lc.retained_tokens().len(), 1);
        assert!(matches!(
            lc.phase(),
            LifecyclePhase::DeletePendingProvider {
                cause: DeleteCause::TransferTimeout,
                ..
            }
        ));
        let operation = op();
        assert!(
            lc.recover(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::Recover,
                    deadline,
                ),
                deadline,
            )
            .is_err()
        );

        // Chưa chép, quá hạn chờ cũng timeout.
        let (mut lc, _tid) = to_closure_pending(&f);
        assert_eq!(
            lc.observe_time(UnixSeconds::new(deadline.get() - 1))
                .unwrap(),
            TransitionOutcome::NoChange
        );
        lc.observe_time(deadline).unwrap();
        assert!(matches!(
            lc.phase(),
            LifecyclePhase::DeletePendingProvider {
                cause: DeleteCause::TransferTimeout,
                ..
            }
        ));
    }

    #[test]
    fn account_closure_choosing_delete_deletes_immediately() {
        let f = fx();
        // Chế độ giữ 24 giờ vẫn bỏ qua hold khi đóng tài khoản không chuyển.
        let mut lc = agg_solo(&f, DeleteMode::Recovery24h);
        let operation = op();
        let fx1 = effects(
            lc.close_account_and_delete_space(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::CloseAccountDeleteSpace,
                    at(100),
                ),
                at(100),
            )
            .unwrap(),
        );
        assert!(has(&fx1, LifecycleEffect::BeginProviderDeletion));
        assert!(has(&fx1, LifecycleEffect::RevokeAccountSessionsAndDevices));
        assert!(has(
            &fx1,
            LifecycleEffect::RetainToken {
                former_owner: f.owner,
                until: at(100 + BACKGROUND_DELETION_RETENTION_SECS),
                purpose: RetainedTokenPurpose::ProviderDeletion,
            }
        ));
        assert!(matches!(
            lc.phase(),
            LifecyclePhase::DeletePendingProvider {
                cause: DeleteCause::AccountClosureDelete,
                ..
            }
        ));
        // Còn thành viên vẫn chọn xóa được ngay không hold (AC-16), báo
        // thành viên và email chủ cũ.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        let fx1 = effects(
            lc.close_account_and_delete_space(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::CloseAccountDeleteSpace,
                    at(100),
                ),
                at(100),
            )
            .unwrap(),
        );
        assert!(matches!(
            lc.phase(),
            LifecyclePhase::DeletePendingProvider {
                cause: DeleteCause::AccountClosureDelete,
                ..
            }
        ));
        assert!(has(
            &fx1,
            LifecycleEffect::Notify {
                target: NotifyTarget::Member,
                kind: LifecycleEventKind::AccountClosedDeletingSpace,
            }
        ));
        assert!(has(
            &fx1,
            LifecycleEffect::Notify {
                target: NotifyTarget::FormerOwnerEmail(f.owner),
                kind: LifecycleEventKind::AccountClosedDeletingSpace,
            }
        ));
    }

    #[test]
    fn former_recipient_notify_table_closed_0_3_9_of_27() {
        // Bảng đóng H4 exhaustive 27 loại × 3 đích cựu người nhận:
        // FormerMember 0, FormerOwner đúng 3, FormerOwnerEmail đúng
        // 9; chủ/thành viên hiện tại nhận cả 27.
        let f = fx();
        let all = [
            LifecycleEventKind::DeleteRequested,
            LifecycleEventKind::SpaceRecovered,
            LifecycleEventKind::ProviderDeletionStarted,
            LifecycleEventKind::ProviderDeletionProgress,
            LifecycleEventKind::ProviderDeletionFailed,
            LifecycleEventKind::SpaceDeleted,
            LifecycleEventKind::TransferRequested,
            LifecycleEventKind::TransferCancelled,
            LifecycleEventKind::TransferCopyStarted,
            LifecycleEventKind::TransferCommitted,
            LifecycleEventKind::TransferTimedOut,
            LifecycleEventKind::SourceDeletionConfirmed,
            LifecycleEventKind::SourceDeletionFailed,
            LifecycleEventKind::AccountClosureTransferStarted,
            LifecycleEventKind::AccountClosedDeletingSpace,
            LifecycleEventKind::SpaceExpiredAccessCeased,
            LifecycleEventKind::SpaceExtended,
            LifecycleEventKind::OverLimitStarted,
            LifecycleEventKind::OverLimitResolved,
            LifecycleEventKind::OverLimitOverdue,
            LifecycleEventKind::SecurityLockSet,
            LifecycleEventKind::SecurityLockCleared,
            LifecycleEventKind::CloudLockSet,
            LifecycleEventKind::CloudLockCleared,
            LifecycleEventKind::MemberJoined,
            LifecycleEventKind::MemberDeparted,
            LifecycleEventKind::DeleteModeChanged,
        ];
        assert_eq!(all.len(), 27);
        let allowed = |target: NotifyTarget| -> Vec<LifecycleEventKind> {
            all.into_iter()
                .filter(|kind| notify_target_event_allowed(target, *kind))
                .collect()
        };
        assert_eq!(allowed(NotifyTarget::FormerMember), Vec::new());
        assert_eq!(
            allowed(NotifyTarget::FormerOwner),
            vec![
                LifecycleEventKind::TransferCommitted,
                LifecycleEventKind::SourceDeletionConfirmed,
                LifecycleEventKind::SourceDeletionFailed,
            ]
        );
        assert_eq!(
            allowed(NotifyTarget::FormerOwnerEmail(f.owner)),
            vec![
                LifecycleEventKind::ProviderDeletionFailed,
                LifecycleEventKind::SpaceDeleted,
                LifecycleEventKind::TransferCopyStarted,
                LifecycleEventKind::TransferCommitted,
                LifecycleEventKind::TransferTimedOut,
                LifecycleEventKind::SourceDeletionConfirmed,
                LifecycleEventKind::SourceDeletionFailed,
                LifecycleEventKind::AccountClosureTransferStarted,
                LifecycleEventKind::AccountClosedDeletingSpace,
            ]
        );
        assert_eq!(allowed(NotifyTarget::Owner), all.to_vec());
        assert_eq!(allowed(NotifyTarget::Member), all.to_vec());
    }

    #[test]
    fn member_departure_effects_exact_no_former_member_notify() {
        let f = fx();
        // Open: chủ hiện tại nhận MemberDeparted, cựu thành viên
        // không nhận gì (H4), hiệu ứng exact theo thứ tự.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let epoch = lc.epoch();
        let fx1 = effects(lc.observe_member_departure(op(), f.member, at(40)).unwrap());
        assert_eq!(
            fx1,
            vec![
                LifecycleEffect::Audit(LifecycleEventKind::MemberDeparted),
                LifecycleEffect::Notify {
                    target: NotifyTarget::Owner,
                    kind: LifecycleEventKind::MemberDeparted,
                },
                LifecycleEffect::RevokeLeases,
                LifecycleEffect::CancelInvites,
                LifecycleEffect::RotateEpoch(Epoch::from_raw(epoch.get() + 1).unwrap()),
                LifecycleEffect::ClearDeviceCacheOnNextConnect,
            ]
        );
        // Chờ chuyển chủ do đóng tài khoản: email chủ cũ không nhận
        // MemberDeparted (ngoài 9 dòng đóng), cựu thành viên cũng
        // không; không Notify nào trong hiệu ứng exact.
        let (mut lc, _tid) = to_closure_pending(&f);
        let epoch = lc.epoch();
        let fx1 = effects(
            lc.observe_member_departure(op(), f.member, at(200))
                .unwrap(),
        );
        assert_eq!(
            fx1,
            vec![
                LifecycleEffect::Audit(LifecycleEventKind::MemberDeparted),
                LifecycleEffect::RevokeLeases,
                LifecycleEffect::CancelInvites,
                LifecycleEffect::RotateEpoch(Epoch::from_raw(epoch.get() + 1).unwrap()),
                LifecycleEffect::ClearDeviceCacheOnNextConnect,
            ]
        );
        assert!(matches!(
            lc.phase(),
            LifecyclePhase::TransferPendingClosure { .. }
        ));
    }

    #[test]
    fn qa_former_owner_email_provider_failure_and_deleted_exact_not_filtered() {
        // QA độc lập H4: lọc phía phát ở `notify_present` không được
        // làm mất cặp trong bảng 9 — chờ xóa do đóng-chọn-xóa (chủ cũ
        // chỉ còn email, thành viên hiện tại còn) thì
        // `ProviderDeletionFailed` (lỗi vĩnh viễn lẫn tạm thời khi
        // tiến độ tăng) và `SpaceDeleted` vẫn phát exact cho cả
        // `FormerOwnerEmail` lẫn `Member`, đúng thứ tự.
        let f = fx();
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        lc.close_account_and_delete_space(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::CloseAccountDeleteSpace,
                at(100),
            ),
            at(100),
        )
        .unwrap();
        let failed_exact = vec![
            LifecycleEffect::Audit(LifecycleEventKind::ProviderDeletionFailed),
            LifecycleEffect::Notify {
                target: NotifyTarget::FormerOwnerEmail(f.owner),
                kind: LifecycleEventKind::ProviderDeletionFailed,
            },
            LifecycleEffect::Notify {
                target: NotifyTarget::Member,
                kind: LifecycleEventKind::ProviderDeletionFailed,
            },
        ];
        assert_eq!(
            effects(
                lc.confirm_provider_deletion(
                    &provider_ev(
                        &f,
                        100,
                        10,
                        ProviderDeletionOutcome::DefinitiveFailure,
                        at(200)
                    ),
                    at(200),
                )
                .unwrap()
            ),
            failed_exact
        );
        assert_eq!(
            effects(
                lc.confirm_provider_deletion(
                    &provider_ev(
                        &f,
                        100,
                        11,
                        ProviderDeletionOutcome::TemporaryFailure,
                        at(300)
                    ),
                    at(300),
                )
                .unwrap()
            ),
            failed_exact
        );
        assert_eq!(
            effects(
                lc.confirm_provider_deletion(
                    &provider_ev(&f, 100, 100, ProviderDeletionOutcome::Complete, at(400)),
                    at(400),
                )
                .unwrap()
            ),
            vec![
                LifecycleEffect::Audit(LifecycleEventKind::SpaceDeleted),
                LifecycleEffect::Notify {
                    target: NotifyTarget::FormerOwnerEmail(f.owner),
                    kind: LifecycleEventKind::SpaceDeleted,
                },
                LifecycleEffect::Notify {
                    target: NotifyTarget::Member,
                    kind: LifecycleEventKind::SpaceDeleted,
                },
                LifecycleEffect::ReleaseQuota,
                LifecycleEffect::DeleteAuditLog,
                LifecycleEffect::DestroyRetainedToken {
                    former_owner: f.owner,
                    purpose: RetainedTokenPurpose::ProviderDeletion,
                },
                LifecycleEffect::ClearDeviceCacheOnNextConnect,
            ]
        );
    }

    #[test]
    fn member_departure_during_closure_pending_keeps_phase_till_deadline() {
        let f = fx();
        let (mut lc, _tid) = to_closure_pending(&f);
        lc.observe_member_departure(op(), f.member, at(200))
            .unwrap();
        assert!(matches!(
            lc.phase(),
            LifecyclePhase::TransferPendingClosure { .. }
        ));
        assert_eq!(lc.member(), None);
        let deadline = at(100 + ACCOUNT_CLOSURE_TRANSFER_SECS);
        lc.observe_time(deadline).unwrap();
        assert!(matches!(
            lc.phase(),
            LifecyclePhase::DeletePendingProvider {
                cause: DeleteCause::TransferTimeout,
                ..
            }
        ));
    }

    #[test]
    fn authorize_action_matrix_phase_role_device() {
        let f = fx();
        // Open/Active: chủ mọi quyền trừ rời/xuất/khôi phục; thành viên
        // theo grant; thiết bị phụ chỉ xem/nhật ký/rời.
        let lc = agg(&f, DeleteMode::Recovery24h);
        for action in [
            Action::View,
            Action::AddItem,
            Action::DeleteItem {
                added_by_actor: false,
            },
            Action::RevokeOrConfigure,
            Action::DeleteSpace,
            Action::TransferOwnership,
            Action::ViewAuditLog,
        ] {
            assert!(lc.authorize_action(&snap(&f, &lc, f.owner), action, at(10)));
        }
        for action in [Action::Leave, Action::Export, Action::Recover] {
            assert!(!lc.authorize_action(&snap(&f, &lc, f.owner), action, at(10)));
        }
        let mut secondary = snap(&f, &lc, f.owner);
        secondary.device = DeviceState::Active(DeviceContext::Secondary);
        assert!(lc.authorize_action(&secondary, Action::View, at(10)));
        assert!(!lc.authorize_action(&secondary, Action::AddItem, at(10)));
        assert!(!lc.authorize_action(&secondary, Action::TransferOwnership, at(10)));
        let mut no_grants = snap(&f, &lc, f.member);
        no_grants.member_permissions = MemberPermissions {
            can_view: false,
            can_add: false,
            can_delete_own_items: false,
            can_delete_space: false,
        };
        assert!(!lc.authorize_action(&no_grants, Action::View, at(10)));
        assert!(lc.authorize_action(&no_grants, Action::Leave, at(10)));
        assert!(lc.authorize_action(&no_grants, Action::WithdrawOwnItemsOnLeave, at(10)));

        // Draft: chủ chuẩn bị được, không chuyển chủ (chưa thành viên).
        let lc = agg_solo(&f, DeleteMode::Recovery24h);
        assert!(lc.authorize_action(&snap(&f, &lc, f.owner), Action::AddItem, at(10)));
        assert!(!lc.authorize_action(&snap(&f, &lc, f.owner), Action::TransferOwnership, at(10)));

        // RecoveryHold: chỉ chủ khôi phục, cả hai nhật ký, thành viên rời.
        let lc = to_hold(&f);
        assert!(lc.authorize_action(&snap(&f, &lc, f.owner), Action::Recover, at(200)));
        assert!(!lc.authorize_action(&snap(&f, &lc, f.member), Action::Recover, at(200)));
        assert!(!lc.authorize_action(&snap(&f, &lc, f.owner), Action::View, at(200)));
        assert!(lc.authorize_action(&snap(&f, &lc, f.member), Action::Leave, at(200)));

        // TransferWaiting: trạng thái nền Active nhưng không mở chuyển
        // chủ thứ hai; ghi vẫn được (chưa chép).
        let (lc, _tid) = to_waiting(&f);
        assert!(!lc.authorize_action(&snap(&f, &lc, f.owner), Action::TransferOwnership, at(200)));
        assert!(lc.authorize_action(&snap(&f, &lc, f.owner), Action::AddItem, at(200)));

        // Chờ xóa provider: chỉ nhật ký + thành viên rời.
        let mut lc = agg(&f, DeleteMode::Immediate);
        let operation = op();
        lc.request_delete(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::DeleteSpace,
                at(10),
            ),
            at(10),
        )
        .unwrap();
        assert!(lc.authorize_action(&snap(&f, &lc, f.owner), Action::ViewAuditLog, at(20)));
        assert!(!lc.authorize_action(&snap(&f, &lc, f.owner), Action::View, at(20)));
        assert!(lc.authorize_action(&snap(&f, &lc, f.member), Action::Leave, at(20)));
    }

    #[test]
    fn authorize_configuration_mints_only_for_authorized_owner_primary() {
        use crate::lease::AccessMode;
        use crate::space_config::UnknownDevicePolicy;

        fn proposed() -> SpaceConfig {
            SpaceConfig::new(
                ALL,
                AccessMode::Free,
                None,
                true,
                true,
                UnknownDevicePolicy::Block,
            )
            .unwrap()
        }
        fn mint(
            lc: &SpaceLifecycle,
            snapshot: &LifecycleSnapshot,
            joined: Option<UnixSeconds>,
            observed: UnixSeconds,
            valid: UnixSeconds,
            now: UnixSeconds,
        ) -> bool {
            lc.authorize_configuration(
                snapshot,
                joined,
                SpaceConfigOperationId::new(),
                proposed(),
                observed,
                valid,
                now,
            )
            .is_some()
        }

        let f = fx();
        let lc = agg(&f, DeleteMode::Recovery24h);
        let owner = snap(&f, &lc, f.owner);
        // Chủ + máy chính + cửa sổ đúng trần 300 giây chứa `now`.
        assert!(mint(&lc, &owner, Some(at(5)), at(10), at(310), at(10)));
        assert!(mint(&lc, &owner, Some(at(10)), at(0), at(300), at(10)));
        // Cửa sổ quá dài / hết hạn tại `valid_until` / quan sát tương
        // lai / không dương: không mint biên nhận chết.
        assert!(!mint(&lc, &owner, Some(at(5)), at(10), at(311), at(10)));
        assert!(!mint(&lc, &owner, Some(at(5)), at(0), at(10), at(10)));
        assert!(!mint(&lc, &owner, Some(at(5)), at(11), at(100), at(10)));
        assert!(!mint(&lc, &owner, Some(at(5)), at(10), at(10), at(10)));
        assert!(!mint(&lc, &owner, Some(at(5)), at(20), at(10), at(10)));
        // Thành viên và thiết bị phụ của chủ đều không cấu hình được.
        assert!(!mint(
            &lc,
            &snap(&f, &lc, f.member),
            Some(at(5)),
            at(10),
            at(310),
            at(10)
        ));
        let mut secondary = owner;
        secondary.device = DeviceState::Active(DeviceContext::Secondary);
        assert!(!mint(&lc, &secondary, Some(at(5)), at(10), at(310), at(10)));
        // Mốc tham gia phải có đúng khi có thành viên, không tương lai.
        assert!(!mint(&lc, &owner, None, at(10), at(310), at(10)));
        assert!(!mint(&lc, &owner, Some(at(11)), at(10), at(310), at(10)));
        let solo = agg_solo(&f, DeleteMode::Recovery24h);
        let solo_owner = snap(&f, &solo, f.owner);
        assert!(mint(&solo, &solo_owner, None, at(10), at(310), at(10)));
        assert!(!mint(
            &solo,
            &solo_owner,
            Some(at(5)),
            at(10),
            at(310),
            at(10)
        ));
        // Ảnh chụp lệch aggregate ở từng trường hàng rào: không mint.
        for field in 0..6 {
            let mut snapshot = owner;
            match field {
                0 => snapshot.expected_member = None,
                1 => snapshot.expected_owner = f.member,
                2 => snapshot.epoch = Epoch::from_raw(2).unwrap(),
                3 => snapshot.policy_version = PolicyVersion::new(2),
                4 => snapshot.account = AccountState::Unknown,
                _ => snapshot.device = DeviceState::Unknown,
            }
            assert!(
                !mint(&lc, &snapshot, Some(at(5)), at(10), at(310), at(10)),
                "field {field}"
            );
        }
        let mut wrong_space = owner;
        wrong_space.space_id = SpaceId::new();
        assert!(!mint(
            &lc,
            &wrong_space,
            Some(at(5)),
            at(10),
            at(310),
            at(10)
        ));
        // Pha đóng: RecoveryHold và chờ xóa provider đều không mint.
        let hold = to_hold(&f);
        assert!(!mint(
            &hold,
            &snap(&f, &hold, f.owner),
            Some(at(5)),
            at(200),
            at(500),
            at(200)
        ));
        let mut deleting = agg(&f, DeleteMode::Immediate);
        let operation = op();
        deleting
            .request_delete(
                &snap(&f, &deleting, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    at(10),
                ),
                at(10),
            )
            .unwrap();
        assert!(!mint(
            &deleting,
            &snap(&f, &deleting, f.owner),
            Some(at(5)),
            at(20),
            at(320),
            at(20)
        ));
        // Đồng hồ lùi so với mốc sự kiện cuối vòng đời: không mint.
        assert!(!mint(
            &deleting,
            &snap(&f, &deleting, f.owner),
            Some(at(5)),
            at(0),
            at(300),
            at(5)
        ));
    }

    #[test]
    fn covered_locks_resurface() {
        let f = fx();
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        // Khóa cloud rồi khóa bảo mật che lên; gỡ bảo mật lộ cloud lại.
        let cloud = CloudPolicyEvidence {
            space_id: f.space,
            owner: f.owner,
            state: CloudPolicyState::Locked,
            observed_at: at(0),
            valid_until: at(900),
        };
        lc.set_cloud_quota_policy_lock(op(), &cloud, at(10))
            .unwrap();
        assert_eq!(
            lc.effective_status(),
            Some(SpaceStatus::Locked(LockReason::CloudQuotaOrPolicy))
        );
        lc.set_security_lock(op(), at(20)).unwrap();
        assert_eq!(
            lc.effective_status(),
            Some(SpaceStatus::Locked(LockReason::SecurityEvent))
        );
        let operation = op();
        lc.clear_security_lock(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::ClearSecurityLock,
                at(30),
            ),
            at(30),
        )
        .unwrap();
        assert_eq!(
            lc.effective_status(),
            Some(SpaceStatus::Locked(LockReason::CloudQuotaOrPolicy))
        );
        // Recovery hold che khóa; khôi phục xong khóa lộ lại.
        lc.set_security_lock(op(), at(40)).unwrap();
        let operation = op();
        lc.request_delete(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::DeleteSpace,
                at(50),
            ),
            at(50),
        )
        .unwrap();
        assert_eq!(lc.effective_status(), Some(SpaceStatus::RecoveryHold));
        let operation = op();
        lc.recover(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::Recover,
                at(60),
            ),
            at(60),
        )
        .unwrap();
        assert_eq!(
            lc.effective_status(),
            Some(SpaceStatus::Locked(LockReason::SecurityEvent))
        );
        assert!(lc.cloud_quota_policy_lock());
    }

    #[test]
    fn lock_rules_owner_system_and_over_limit_separation() {
        let f = fx();
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        lc.set_security_lock(op(), at(10)).unwrap();
        assert_eq!(
            lc.set_security_lock(op(), at(11)).unwrap(),
            TransitionOutcome::NoChange
        );
        // Thành viên không gỡ khóa bảo mật.
        let operation = op();
        assert_eq!(
            lc.clear_security_lock(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::ClearSecurityLock,
                    at(20),
                ),
                at(20),
            ),
            Err(LifecycleError::NotAuthorized)
        );
        // Bằng chứng cloud Unknown không đặt/gỡ được.
        let unknown = CloudPolicyEvidence {
            space_id: f.space,
            owner: f.owner,
            state: CloudPolicyState::Unknown,
            observed_at: at(0),
            valid_until: at(900),
        };
        assert!(
            lc.set_cloud_quota_policy_lock(op(), &unknown, at(20))
                .is_err()
        );
        let locked = CloudPolicyEvidence {
            state: CloudPolicyState::Locked,
            ..unknown
        };
        lc.set_cloud_quota_policy_lock(op(), &locked, at(20))
            .unwrap();
        let restored = CloudPolicyEvidence {
            state: CloudPolicyState::Restored,
            ..unknown
        };
        // Chủ gỡ khóa cloud kèm xác thực lại.
        let operation = op();
        lc.clear_cloud_quota_policy_lock_by_owner(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::ClearCloudLock,
                at(30),
            ),
            &restored,
            at(30),
        )
        .unwrap();
        assert!(!lc.cloud_quota_policy_lock());
        // Gỡ lại khi không khóa: NoChange.
        assert_eq!(
            lc.clear_cloud_quota_policy_lock_by_system(op(), &restored, at(31))
                .unwrap(),
            TransitionOutcome::NoChange
        );
    }

    #[test]
    fn expiry_cease_access_fences_member_owner_writes_extend_restores() {
        let f = fx();
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let evidence = ExpiryEvidence {
            space_id: f.space,
            deadline: at(1000),
            behavior: ExpiryBehavior::CeaseAccess,
            observed_at: at(200),
            valid_until: at(1100),
        };
        // Chưa tới hạn bị từ chối.
        assert_eq!(
            lc.observe_space_expiry(op(), &evidence, at(999)),
            Err(LifecycleError::DeadlineNotReached)
        );
        let fx1 = effects(lc.observe_space_expiry(op(), &evidence, at(1000)).unwrap());
        assert!(has(&fx1, LifecycleEffect::RevokeMemberLeases));
        assert!(lc.expired_awaiting_extension());
        // Thành viên bị chặn xem/ghi, vẫn rời/nhật ký; chủ vẫn ghi.
        let member_snap = snap(&f, &lc, f.member);
        assert!(!lc.authorize_action(&member_snap, Action::View, at(1001)));
        assert!(!lc.authorize_action(&member_snap, Action::AddItem, at(1001)));
        assert!(lc.authorize_action(&member_snap, Action::Leave, at(1001)));
        assert!(lc.authorize_action(&member_snap, Action::ViewAuditLog, at(1001)));
        assert!(lc.authorize_action(&snap(&f, &lc, f.owner), Action::AddItem, at(1001)));
        // Quan sát lại NoChange; gia hạn hạn quá khứ bị từ chối.
        assert_eq!(
            lc.observe_space_expiry(op(), &evidence, at(1002)).unwrap(),
            TransitionOutcome::NoChange
        );
        let operation = op();
        assert_eq!(
            lc.extend_space(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ExtendSpace,
                    at(1003),
                ),
                at(1003),
                at(1003),
            ),
            Err(LifecycleError::DeadlinePassed)
        );
        let operation = op();
        lc.extend_space(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::ExtendSpace,
                at(1004),
            ),
            at(9999),
            at(1004),
        )
        .unwrap();
        assert!(!lc.expired_awaiting_extension());
        assert!(lc.authorize_action(&snap(&f, &lc, f.member), Action::View, at(1005)));
    }

    #[test]
    fn expiry_delete_behavior_and_system_recover_removes_member() {
        let f = fx();
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let evidence = ExpiryEvidence {
            space_id: f.space,
            deadline: at(1000),
            behavior: ExpiryBehavior::DeleteSpace,
            observed_at: at(200),
            valid_until: at(1100),
        };
        lc.observe_space_expiry(op(), &evidence, at(1000)).unwrap();
        assert_eq!(lc.effective_status(), Some(SpaceStatus::RecoveryHold));
        assert_eq!(
            lc.observe_space_expiry(op(), &evidence, at(1001)).unwrap(),
            TransitionOutcome::NoChange
        );
        // Chủ khôi phục sau yêu cầu hệ thống: thành viên bị loại.
        let operation = op();
        lc.recover(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::Recover,
                at(1100),
            ),
            at(1100),
        )
        .unwrap();
        assert_eq!(lc.member(), None);
    }

    #[test]
    fn snapshot_mismatch_and_unknown_fail_closed() {
        let f = fx();
        let lc = agg(&f, DeleteMode::Recovery24h);
        let base = snap(&f, &lc, f.owner);
        let mut variants = Vec::new();
        let mut v = base;
        v.expected_owner = f.member;
        variants.push(v);
        let mut v = base;
        v.expected_member = None;
        variants.push(v);
        let mut v = base;
        v.epoch = Epoch::from_raw(99).unwrap();
        variants.push(v);
        let mut v = base;
        v.policy_version = PolicyVersion::new(99);
        variants.push(v);
        let mut v = base;
        v.account = AccountState::Unknown;
        variants.push(v);
        let mut v = base;
        v.account = AccountState::Inactive;
        variants.push(v);
        let mut v = base;
        v.membership = MembershipState::Unknown;
        variants.push(v);
        let mut v = base;
        v.membership = MembershipState::Active(Role::Member);
        variants.push(v);
        let mut v = base;
        v.membership = MembershipState::NotMember;
        variants.push(v);
        let mut v = base;
        v.device = DeviceState::Unknown;
        variants.push(v);
        let mut v = base;
        v.device = DeviceState::Revoked;
        variants.push(v);
        let mut v = base;
        v.actor = account(77);
        variants.push(v);
        for variant in variants {
            assert!(!lc.authorize_action(&variant, Action::View, at(10)));
        }
        // Mutation với ảnh chụp Unknown bị từ chối phân biệt.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let mut unknown = snap(&f, &lc, f.owner);
        unknown.account = AccountState::Unknown;
        let operation = op();
        assert_eq!(
            lc.request_delete(
                &unknown,
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    at(10),
                ),
                at(10),
            ),
            Err(LifecycleError::AccountStateUnknown)
        );
    }

    #[test]
    fn idempotency_retry_conflict_and_clock_rollback() {
        let f = fx();
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        lc.request_delete(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::DeleteSpace,
                at(100),
            ),
            at(100),
        )
        .unwrap();
        let generation = lc.generation();
        // Thử lại đúng thao tác: AlreadyApplied, không tăng generation.
        assert_eq!(
            lc.request_delete(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    at(110),
                ),
                at(110),
            )
            .unwrap(),
            TransitionOutcome::AlreadyApplied
        );
        assert_eq!(lc.generation(), generation);
        // Cùng định danh khác chủ thể: xung đột.
        assert_eq!(
            lc.request_delete(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    at(110),
                ),
                at(110),
            ),
            Err(LifecycleError::OperationConflict)
        );
        // Cùng định danh khác loại thao tác: xung đột.
        assert_eq!(
            lc.recover(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::Recover,
                    at(110),
                ),
                at(110),
            ),
            Err(LifecycleError::OperationConflict)
        );
        // Đồng hồ rollback bị từ chối ở mutation và authorize.
        assert_eq!(lc.observe_time(at(99)), Err(LifecycleError::ClockRollback));
        assert!(!lc.authorize_action(&snap(&f, &lc, f.owner), Action::ViewAuditLog, at(99)));
    }

    #[test]
    fn policy_version_bumps_exactly_once_per_authority_change() {
        let f = fx();
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        assert_eq!(lc.policy_version().get(), 1);
        // Request transfer waiting: chỉ generation.
        let operation = op();
        lc.request_transfer(
            &snap(&f, &lc, f.owner),
            operation,
            TransferId::new(),
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::TransferOwnership,
                at(10),
            ),
            at(10),
        )
        .unwrap();
        assert_eq!(lc.policy_version().get(), 1);
        // Begin copy: +1. Commit: +1.
        begin_copy_with(&mut lc, &f, f.member, &ready(&f, f.member, at(20)), at(20)).unwrap();
        assert_eq!(lc.policy_version().get(), 2);
        let LifecyclePhase::TransferCopying { transfer, .. } = lc.phase() else {
            panic!("copying");
        };
        commit_with(
            &mut lc,
            &f,
            f.member,
            &copy_complete(&f, transfer.id, 500, at(30)),
            &capacity(&f, f.member, 500, 1000, at(30)),
            0,
            1,
            at(30),
        )
        .unwrap();
        assert_eq!(lc.policy_version().get(), 3);
        // Đổi chế độ xóa: +1; cùng chế độ NoChange không tăng.
        let operation = op();
        lc.change_delete_mode(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.member,
                operation,
                SensitiveOperationKind::ChangeDeleteMode,
                at(40),
            ),
            DeleteMode::Immediate,
            at(40),
        )
        .unwrap_err();
        // Chủ mới là f.member; bằng chứng phải của chủ mới.
        let operation = op();
        lc.change_delete_mode(
            &snap(&f, &lc, f.member),
            operation,
            &ev(
                &f,
                f.member,
                operation,
                SensitiveOperationKind::ChangeDeleteMode,
                at(40),
            ),
            DeleteMode::Immediate,
            at(40),
        )
        .unwrap();
        assert_eq!(lc.policy_version().get(), 4);
        let operation = op();
        assert_eq!(
            lc.change_delete_mode(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::ChangeDeleteMode,
                    at(50),
                ),
                DeleteMode::Immediate,
                at(50),
            ),
            Ok(TransitionOutcome::NoChange)
        );
        assert_eq!(lc.policy_version().get(), 4);
    }

    #[test]
    fn member_join_departure_and_change_delete_mode_rules() {
        let f = fx();
        let mut lc = agg_solo(&f, DeleteMode::Recovery24h);
        assert_eq!(lc.effective_status(), Some(SpaceStatus::DraftOrInvited));
        // Trùng chủ bị từ chối.
        assert!(lc.observe_member_joined(op(), f.owner, at(10)).is_err());
        lc.observe_member_joined(op(), f.member, at(10)).unwrap();
        assert_eq!(lc.effective_status(), Some(SpaceStatus::Active));
        // Đã có thành viên: không tham gia thêm.
        assert!(lc.observe_member_joined(op(), account(3), at(20)).is_err());
        // Đổi chế độ xóa báo thành viên, chỉ áp dụng yêu cầu sau.
        let operation = op();
        let fx1 = effects(
            lc.change_delete_mode(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ChangeDeleteMode,
                    at(30),
                ),
                DeleteMode::Immediate,
                at(30),
            )
            .unwrap(),
        );
        assert!(has(
            &fx1,
            LifecycleEffect::Notify {
                target: NotifyTarget::Member,
                kind: LifecycleEventKind::DeleteModeChanged,
            }
        ));
        // Thành viên rời: epoch xoay, về Draft.
        let epoch_before = lc.epoch();
        lc.observe_member_departure(op(), f.member, at(40)).unwrap();
        assert_eq!(lc.member(), None);
        assert_eq!(lc.epoch().get(), epoch_before.get() + 1);
        assert_eq!(lc.effective_status(), Some(SpaceStatus::DraftOrInvited));
        // Rời lần nữa bị từ chối.
        assert!(lc.observe_member_departure(op(), f.member, at(50)).is_err());
    }

    #[test]
    fn member_departure_cancels_voluntary_transfer() {
        let f = fx();
        let (mut lc, tid) = to_copying(&f);
        let fx1 = effects(
            lc.observe_member_departure(op(), f.member, at(300))
                .unwrap(),
        );
        assert!(has(
            &fx1,
            LifecycleEffect::CancelCopyAndCleanupDestination { transfer_id: tid }
        ));
        assert_eq!(lc.phase(), LifecyclePhase::Open);
        assert_eq!(lc.effective_status(), Some(SpaceStatus::DraftOrInvited));
    }

    fn expected(lc: &SpaceLifecycle) -> ExpectedLifecycleBinding {
        ExpectedLifecycleBinding {
            space_id: lc.space_id(),
            owner: lc.owner(),
            member: lc.member(),
            epoch: lc.epoch(),
            policy_version: lc.policy_version(),
        }
    }

    #[test]
    fn record_round_trip_and_rehydrate_tampering_rejected() {
        let f = fx();
        let (lc, _tid) = to_copying(&f);
        let binding = expected(&lc);
        let record = lc.to_record();
        let restored = SpaceLifecycle::rehydrate(record, &binding, at(300)).unwrap();
        assert_eq!(restored.phase(), lc.phase());
        assert_eq!(restored.generation(), lc.generation());

        // Hàng rào kỳ vọng lệch.
        let mut wrong = binding;
        wrong.policy_version = PolicyVersion::new(99);
        assert_eq!(
            SpaceLifecycle::rehydrate(lc.to_record(), &wrong, at(300)).err(),
            Some(LifecycleError::SnapshotMismatch)
        );

        // Giả mạo từng trường qua from_storage đều bị từ chối.
        let r = lc.to_record();
        let tampered_phase = SpaceLifecycleRecord::from_storage(
            r.space_id(),
            r.owner(),
            r.member(),
            r.delete_mode(),
            LifecyclePhase::RecoveryHold {
                cause: DeleteCause::Requested,
                requested_by: DeleteRequester::Owner,
                requested_at: at(200),
                deadline: at(201),
                member_present_at_request: true,
            },
            r.security_lock(),
            r.cloud_quota_policy_lock(),
            r.over_limit(),
            r.expired_awaiting_extension(),
            r.epoch(),
            r.policy_version(),
            r.generation(),
            r.last_event_at(),
            r.last_operation(),
            r.pending_source_deletion(),
            r.last_source_deletion_confirmed(),
            r.retained_tokens().to_vec(),
            r.provider_failure(),
        );
        assert_eq!(
            SpaceLifecycle::rehydrate(tampered_phase, &binding, at(300)).err(),
            Some(LifecycleError::InvalidRecord)
        );

        let r = lc.to_record();
        let tampered_over = SpaceLifecycleRecord::from_storage(
            r.space_id(),
            r.owner(),
            r.member(),
            r.delete_mode(),
            r.phase(),
            r.security_lock(),
            r.cloud_quota_policy_lock(),
            Some(OverLimit {
                since: at(200),
                resolve_by: at(201),
                overdue_noted: false,
            }),
            r.expired_awaiting_extension(),
            r.epoch(),
            r.policy_version(),
            r.generation(),
            r.last_event_at(),
            r.last_operation(),
            r.pending_source_deletion(),
            r.last_source_deletion_confirmed(),
            r.retained_tokens().to_vec(),
            r.provider_failure(),
        );
        assert_eq!(
            SpaceLifecycle::rehydrate(tampered_over, &binding, at(300)).err(),
            Some(LifecycleError::InvalidRecord)
        );

        // Deleted còn khóa/quota là giả mạo.
        let mut deleted = agg(&f, DeleteMode::Immediate);
        let operation = op();
        deleted
            .request_delete(
                &snap(&f, &deleted, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    at(10),
                ),
                at(10),
            )
            .unwrap();
        deleted
            .confirm_provider_deletion(
                &provider_ev(&f, 1, 1, ProviderDeletionOutcome::Complete, at(20)),
                at(20),
            )
            .unwrap();
        let binding = expected(&deleted);
        let r = deleted.to_record();
        let tampered_deleted = SpaceLifecycleRecord::from_storage(
            r.space_id(),
            r.owner(),
            r.member(),
            r.delete_mode(),
            r.phase(),
            true,
            r.cloud_quota_policy_lock(),
            r.over_limit(),
            r.expired_awaiting_extension(),
            r.epoch(),
            r.policy_version(),
            r.generation(),
            r.last_event_at(),
            r.last_operation(),
            r.pending_source_deletion(),
            r.last_source_deletion_confirmed(),
            r.retained_tokens().to_vec(),
            r.provider_failure(),
        );
        assert_eq!(
            SpaceLifecycle::rehydrate(tampered_deleted, &binding, at(300)).err(),
            Some(LifecycleError::InvalidRecord)
        );
        // Bản ghi từ tương lai bị từ chối.
        assert_eq!(
            SpaceLifecycle::rehydrate(deleted.to_record(), &binding, at(19)).err(),
            Some(LifecycleError::InvalidRecord)
        );
    }

    #[test]
    fn overflow_fails_closed() {
        let f = fx();
        // Deadline tràn: yêu cầu xóa giữ 24 giờ gần i64::MAX.
        let mut lc = SpaceLifecycle::new(
            f.space,
            f.owner,
            Some(f.member),
            DeleteMode::Recovery24h,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            UnixSeconds::new(i64::MAX - 10),
        )
        .unwrap();
        let now = UnixSeconds::new(i64::MAX - 10);
        let operation = op();
        let mut evidence = ev(
            &f,
            f.owner,
            operation,
            SensitiveOperationKind::DeleteSpace,
            now,
        );
        evidence.valid_until = UnixSeconds::new(i64::MAX);
        assert_eq!(
            lc.request_delete(&snap(&f, &lc, f.owner), operation, &evidence, now),
            Err(LifecycleError::Overflow)
        );
        assert_eq!(lc.phase(), LifecyclePhase::Open);

        // Epoch tràn khi thành viên rời.
        let mut lc = SpaceLifecycle::new(
            f.space,
            f.owner,
            Some(f.member),
            DeleteMode::Recovery24h,
            Epoch::from_raw(u32::MAX).unwrap(),
            PolicyVersion::new(1),
            at(0),
        )
        .unwrap();
        assert_eq!(
            lc.observe_member_departure(op(), f.member, at(10)),
            Err(LifecycleError::Overflow)
        );
        assert_eq!(lc.member(), Some(f.member));

        // Policy tràn khi đặt khóa.
        let mut lc = SpaceLifecycle::new(
            f.space,
            f.owner,
            Some(f.member),
            DeleteMode::Recovery24h,
            Epoch::INITIAL,
            PolicyVersion::new(u64::MAX),
            at(0),
        )
        .unwrap();
        assert_eq!(
            lc.set_security_lock(op(), at(10)),
            Err(LifecycleError::Overflow)
        );
        assert!(!lc.security_lock());

        // Generation tràn: dựng qua bản ghi.
        let lc = agg(&f, DeleteMode::Recovery24h);
        let r = lc.to_record();
        let record = SpaceLifecycleRecord::from_storage(
            r.space_id(),
            r.owner(),
            r.member(),
            r.delete_mode(),
            r.phase(),
            r.security_lock(),
            r.cloud_quota_policy_lock(),
            r.over_limit(),
            r.expired_awaiting_extension(),
            r.epoch(),
            r.policy_version(),
            u64::MAX,
            r.last_event_at(),
            r.last_operation(),
            r.pending_source_deletion(),
            r.last_source_deletion_confirmed(),
            r.retained_tokens().to_vec(),
            r.provider_failure(),
        );
        let mut lc = SpaceLifecycle::rehydrate(record, &expected(&lc), at(10)).unwrap();
        assert_eq!(
            lc.set_security_lock(op(), at(10)),
            Err(LifecycleError::Overflow)
        );
    }

    #[test]
    fn public_code_is_unique_and_debug_redacted() {
        let errors = [
            LifecycleError::ClockRollback,
            LifecycleError::OperationConflict,
            LifecycleError::SnapshotMismatch,
            LifecycleError::AccountNotActive,
            LifecycleError::AccountStateUnknown,
            LifecycleError::MembershipMismatch,
            LifecycleError::MembershipUnknown,
            LifecycleError::DeviceUnavailable,
            LifecycleError::DeviceUnknown,
            LifecycleError::NotAuthorized,
            LifecycleError::EvidenceMismatch,
            LifecycleError::EvidenceExpired,
            LifecycleError::InvalidPhase,
            LifecycleError::DeadlinePassed,
            LifecycleError::DeadlineNotReached,
            LifecycleError::Overflow,
            LifecycleError::InvalidRecord,
            LifecycleError::ReadinessNotReady,
            LifecycleError::CopyIncomplete,
            LifecycleError::DestinationDisconnected,
            LifecycleError::WithinLimitNotProven,
            LifecycleError::ProviderProgressRegression,
            LifecycleError::AccountRestricted,
            LifecycleError::RestrictionUnknown,
        ];
        for error in errors {
            assert_eq!(error.public_code(), "space.lifecycle_not_available");
            assert_eq!(format!("{error:?}"), "LifecycleError(..)");
        }
        let f = fx();
        let lc = agg(&f, DeleteMode::Recovery24h);
        assert_eq!(format!("{lc:?}"), "SpaceLifecycle(..)");
        assert_eq!(format!("{:?}", lc.to_record()), "SpaceLifecycleRecord(..)");
        assert_eq!(
            format!("{:?}", snap(&f, &lc, f.owner)),
            "LifecycleSnapshot(..)"
        );
        assert_eq!(format!("{:?}", lc.phase()), "LifecyclePhase(..)");
        let outcome = TransitionOutcome::Applied {
            effects: vec![LifecycleEffect::RevokeLeases],
        };
        assert_eq!(format!("{outcome:?}"), "TransitionOutcome(..)");
        assert_eq!(
            format!("{:?}", LifecycleEffect::RevokeLeases),
            "LifecycleEffect(..)"
        );
        let pending = PendingLocalDeleteRequest::new(
            f.space,
            f.owner,
            f.owner_device,
            lc.policy_version(),
            lc.epoch(),
            op(),
            at(0),
        );
        assert_eq!(format!("{pending:?}"), "PendingLocalDeleteRequest(..)");
        // Debug không lộ định danh.
        assert!(!format!("{lc:?}").contains(&f.owner.to_string()));
    }

    #[test]
    fn qa_evidence_window_boundaries() {
        let f = fx();
        // observed_at == now hợp lệ; valid_until == now hết hiệu lực;
        // observed_at trong tương lai bị từ chối.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        let mut evidence = ev(
            &f,
            f.owner,
            operation,
            SensitiveOperationKind::DeleteSpace,
            at(100),
        );
        evidence.observed_at = at(100);
        evidence.valid_until = at(101);
        lc.request_delete(&snap(&f, &lc, f.owner), operation, &evidence, at(100))
            .unwrap();

        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        let mut evidence = ev(
            &f,
            f.owner,
            operation,
            SensitiveOperationKind::DeleteSpace,
            at(100),
        );
        evidence.observed_at = at(101);
        assert_eq!(
            lc.request_delete(&snap(&f, &lc, f.owner), operation, &evidence, at(100)),
            Err(LifecycleError::EvidenceExpired)
        );
        // Một xác thực lại không dùng cho thao tác khác (operation khác).
        let operation = op();
        let evidence = ev(
            &f,
            f.owner,
            op(),
            SensitiveOperationKind::DeleteSpace,
            at(100),
        );
        assert_eq!(
            lc.request_delete(&snap(&f, &lc, f.owner), operation, &evidence, at(100)),
            Err(LifecycleError::EvidenceMismatch)
        );
    }

    #[test]
    fn qa_delete_during_waiting_and_closure_effects() {
        let f = fx();
        let (mut lc, _tid) = to_waiting(&f);
        let operation = op();
        lc.request_delete(
            &snap(&f, &lc, f.member),
            operation,
            &ev(
                &f,
                f.member,
                operation,
                SensitiveOperationKind::DeleteSpace,
                at(200),
            ),
            at(200),
        )
        .unwrap();
        assert_eq!(lc.effective_status(), Some(SpaceStatus::RecoveryHold));

        // Hiệu ứng bắt đầu đóng tài khoản: giữ token tới deadline, thu
        // hồi phiên/thiết bị, báo thành viên.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        let closure_tid = TransferId::new();
        let fx1 = effects(
            lc.begin_account_closure_transfer(
                &snap(&f, &lc, f.owner),
                operation,
                closure_tid,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::AccountClosureTransfer,
                    at(100),
                ),
                at(100),
            )
            .unwrap(),
        );
        assert!(has(
            &fx1,
            LifecycleEffect::RetainToken {
                former_owner: f.owner,
                until: at(100 + ACCOUNT_CLOSURE_TRANSFER_SECS),
                purpose: RetainedTokenPurpose::TransferCopy {
                    transfer_id: closure_tid,
                },
            }
        ));
        assert!(has(&fx1, LifecycleEffect::RevokeAccountSessionsAndDevices));
        assert!(has(
            &fx1,
            LifecycleEffect::Notify {
                target: NotifyTarget::Member,
                kind: LifecycleEventKind::AccountClosureTransferStarted,
            }
        ));
        // Thành viên yêu cầu xóa trong lúc chờ đóng tài khoản bị từ chối.
        let operation = op();
        assert_eq!(
            lc.request_delete(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    at(200),
                ),
                at(200),
            ),
            Err(LifecycleError::InvalidPhase)
        );
    }

    #[test]
    fn qa_cloud_lock_and_over_limit_are_separate() {
        let f = fx();
        let (mut lc, tid) = to_copying(&f);
        commit_with(
            &mut lc,
            &f,
            f.member,
            &copy_complete(&f, tid, 500, at(300)),
            &capacity(&f, f.member, 500, 1000, at(300)),
            1,
            1,
            at(300),
        )
        .unwrap();
        assert!(lc.over_limit().is_some());
        // Đặt rồi gỡ khóa cloud thường: vượt hạn mức vẫn khóa.
        let locked = CloudPolicyEvidence {
            space_id: f.space,
            owner: f.member,
            state: CloudPolicyState::Locked,
            observed_at: at(310),
            valid_until: at(1210),
        };
        lc.set_cloud_quota_policy_lock(op(), &locked, at(320))
            .unwrap();
        let restored = CloudPolicyEvidence {
            state: CloudPolicyState::Restored,
            ..locked
        };
        lc.clear_cloud_quota_policy_lock_by_system(op(), &restored, at(330))
            .unwrap();
        assert!(!lc.cloud_quota_policy_lock());
        assert_eq!(
            lc.effective_status(),
            Some(SpaceStatus::Locked(LockReason::CloudQuotaOrPolicy))
        );
        // Gỡ vượt hạn mức khi khóa cloud đang đặt: khóa cloud vẫn còn.
        lc.set_cloud_quota_policy_lock(op(), &locked, at(340))
            .unwrap();
        let operation = op();
        let within = WithinLimitEvidence {
            space_id: f.space,
            owner: f.member,
            owned_spaces: 1,
            max_owned_spaces: 1,
            used: ByteCount::new(500),
            limit: ByteCount::new(1000),
            observed_at: at(340),
            valid_until: at(1240),
        };
        lc.resolve_over_limit(
            &snap(&f, &lc, f.member),
            operation,
            &ev(
                &f,
                f.member,
                operation,
                SensitiveOperationKind::ResolveOverLimit,
                at(350),
            ),
            &within,
            at(350),
        )
        .unwrap();
        assert_eq!(lc.over_limit(), None);
        assert_eq!(
            lc.effective_status(),
            Some(SpaceStatus::Locked(LockReason::CloudQuotaOrPolicy))
        );
    }

    #[test]
    fn qa_security_lock_blocks_copy_and_extend_does_not_restore_member() {
        let f = fx();
        let (mut lc, _tid) = to_waiting(&f);
        lc.set_security_lock(op(), at(150)).unwrap();
        assert_eq!(
            begin_copy_with(
                &mut lc,
                &f,
                f.member,
                &ready(&f, f.member, at(200)),
                at(200)
            ),
            Err(LifecycleError::NotAuthorized)
        );

        // Hết hạn, thành viên rời, chủ gia hạn: thành viên không quay lại.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let evidence = ExpiryEvidence {
            space_id: f.space,
            deadline: at(1000),
            behavior: ExpiryBehavior::CeaseAccess,
            observed_at: at(200),
            valid_until: at(1100),
        };
        lc.observe_space_expiry(op(), &evidence, at(1000)).unwrap();
        lc.observe_member_departure(op(), f.member, at(1001))
            .unwrap();
        let operation = op();
        lc.extend_space(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::ExtendSpace,
                at(1002),
            ),
            at(9999),
            at(1002),
        )
        .unwrap();
        assert_eq!(lc.member(), None);
    }

    #[test]
    fn qa_delete_mode_change_only_open_or_waiting() {
        let f = fx();
        // Đang chép: không đổi chế độ.
        let (mut lc, _tid) = to_copying(&f);
        let operation = op();
        assert_eq!(
            lc.change_delete_mode(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ChangeDeleteMode,
                    at(300),
                ),
                DeleteMode::Immediate,
                at(300),
            ),
            Err(LifecycleError::InvalidPhase)
        );
        // Đang chờ chuyển: đổi được, áp dụng yêu cầu xóa sau.
        let (mut lc, _tid) = to_waiting(&f);
        let operation = op();
        lc.change_delete_mode(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::ChangeDeleteMode,
                at(200),
            ),
            DeleteMode::Immediate,
            at(200),
        )
        .unwrap();
        let operation = op();
        lc.request_delete(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::DeleteSpace,
                at(300),
            ),
            at(300),
        )
        .unwrap();
        assert_eq!(
            lc.effective_status(),
            Some(SpaceStatus::DeletePendingProvider)
        );
    }

    fn round_trip(lc: &SpaceLifecycle, now: UnixSeconds) {
        let binding = expected(lc);
        let restored = SpaceLifecycle::rehydrate(lc.to_record(), &binding, now).unwrap();
        assert_eq!(restored.phase(), lc.phase());
        assert_eq!(restored.owner(), lc.owner());
        assert_eq!(restored.member(), lc.member());
        assert_eq!(restored.retained_tokens(), lc.retained_tokens());
        assert_eq!(
            restored.pending_source_deletion(),
            lc.pending_source_deletion()
        );
    }

    fn closure_committed(f: &Fx) -> (SpaceLifecycle, TransferId) {
        let (mut lc, tid) = to_closure_pending(f);
        begin_copy_with(&mut lc, f, f.member, &ready(f, f.member, at(200)), at(200)).unwrap();
        commit_with(
            &mut lc,
            f,
            f.member,
            &copy_complete(f, tid, 500, at(300)),
            &capacity(f, f.member, 500, 1000, at(300)),
            0,
            1,
            at(300),
        )
        .unwrap();
        (lc, tid)
    }

    fn source_ev(
        f: &Fx,
        tid: TransferId,
        outcome: SourceDeletionOutcome,
        now: UnixSeconds,
    ) -> SourceDeletionEvidence {
        let (observed_at, valid_until) = window(now);
        SourceDeletionEvidence {
            space_id: f.space,
            transfer_id: tid,
            outcome,
            observed_at,
            valid_until,
        }
    }

    #[test]
    fn authorize_action_narrows_at_phase_deadlines() {
        let f = fx();
        // Recovery hold: tại deadline chủ không Recover/View nữa.
        let lc = to_hold(&f);
        let deadline = at(100 + RECOVERY_HOLD_SECS);
        let before = UnixSeconds::new(deadline.get() - 1);
        assert!(lc.authorize_action(&snap(&f, &lc, f.owner), Action::Recover, before));
        assert!(!lc.authorize_action(&snap(&f, &lc, f.owner), Action::Recover, deadline));
        assert!(!lc.authorize_action(&snap(&f, &lc, f.owner), Action::View, deadline));
        assert!(lc.authorize_action(&snap(&f, &lc, f.owner), Action::ViewAuditLog, deadline));
        assert!(lc.authorize_action(&snap(&f, &lc, f.member), Action::Leave, deadline));
        assert!(!lc.authorize_action(&snap(&f, &lc, f.member), Action::View, deadline));

        // Chờ chuyển chủ do đóng tài khoản: thành viên hết View tại deadline.
        let (lc, _tid) = to_closure_pending(&f);
        let deadline = at(100 + ACCOUNT_CLOSURE_TRANSFER_SECS);
        let before = UnixSeconds::new(deadline.get() - 1);
        assert!(lc.authorize_action(&snap(&f, &lc, f.member), Action::View, before));
        assert!(!lc.authorize_action(&snap(&f, &lc, f.member), Action::View, deadline));
        assert!(lc.authorize_action(&snap(&f, &lc, f.member), Action::ViewAuditLog, deadline));
        assert!(lc.authorize_action(&snap(&f, &lc, f.member), Action::Leave, deadline));
        assert!(!lc.authorize_action(&snap(&f, &lc, f.owner), Action::View, deadline));
        assert!(!lc.authorize_action(&snap(&f, &lc, f.owner), Action::Leave, deadline));

        // Đang chép do đóng tài khoản: cùng thu hẹp tại deadline.
        let (mut lc, _tid) = to_closure_pending(&f);
        begin_copy_with(
            &mut lc,
            &f,
            f.member,
            &ready(&f, f.member, at(200)),
            at(200),
        )
        .unwrap();
        assert!(lc.authorize_action(&snap(&f, &lc, f.member), Action::View, before));
        assert!(!lc.authorize_action(&snap(&f, &lc, f.member), Action::View, deadline));
        assert!(lc.authorize_action(&snap(&f, &lc, f.member), Action::Leave, deadline));
    }

    #[test]
    fn retained_token_and_pending_source_survive_every_reachable_phase() {
        let f = fx();
        let (mut lc, tid) = closure_committed(&f);
        // Open sau commit: pending + token xóa nguồn, round-trip được.
        assert!(lc.pending_source_deletion().is_some());
        assert_eq!(lc.retained_tokens().len(), 1);
        round_trip(&lc, at(310));
        // Join và chuyển chủ tiếp bị chặn khi xóa nguồn chưa xong.
        assert_eq!(
            lc.observe_member_joined(op(), account(3), at(320)),
            Err(LifecycleError::InvalidPhase)
        );
        // Xóa space (hold) rồi khôi phục: nghĩa vụ giữ nguyên.
        let operation = op();
        lc.request_delete(
            &snap(&f, &lc, f.member),
            operation,
            &ev(
                &f,
                f.member,
                operation,
                SensitiveOperationKind::DeleteSpace,
                at(330),
            ),
            at(330),
        )
        .unwrap();
        assert!(matches!(lc.phase(), LifecyclePhase::RecoveryHold { .. }));
        round_trip(&lc, at(340));
        let operation = op();
        lc.recover(
            &snap(&f, &lc, f.member),
            operation,
            &ev(
                &f,
                f.member,
                operation,
                SensitiveOperationKind::Recover,
                at(350),
            ),
            at(350),
        )
        .unwrap();
        assert!(lc.pending_source_deletion().is_some());
        round_trip(&lc, at(360));
        // Đổi chế độ + xóa ngay: chờ provider vẫn giữ token nguồn.
        let operation = op();
        lc.change_delete_mode(
            &snap(&f, &lc, f.member),
            operation,
            &ev(
                &f,
                f.member,
                operation,
                SensitiveOperationKind::ChangeDeleteMode,
                at(370),
            ),
            DeleteMode::Immediate,
            at(370),
        )
        .unwrap();
        let operation = op();
        lc.request_delete(
            &snap(&f, &lc, f.member),
            operation,
            &ev(
                &f,
                f.member,
                operation,
                SensitiveOperationKind::DeleteSpace,
                at(380),
            ),
            at(380),
        )
        .unwrap();
        round_trip(&lc, at(390));
        // Deleted không hủy token xóa nguồn khi nguồn chưa xóa xong.
        let fx1 = effects(
            lc.confirm_provider_deletion(
                &provider_ev(&f, 500, 500, ProviderDeletionOutcome::Complete, at(400)),
                at(400),
            )
            .unwrap(),
        );
        assert!(matches!(lc.phase(), LifecyclePhase::Deleted { .. }));
        assert!(
            !fx1.iter()
                .any(|effect| matches!(effect, LifecycleEffect::DestroyRetainedToken { .. }))
        );
        assert_eq!(lc.retained_tokens().len(), 1);
        round_trip(&lc, at(410));
        // Xác nhận xóa nguồn sau Deleted mới hủy token, báo email chủ cũ.
        let fx2 = effects(
            lc.confirm_source_deletion(
                &source_ev(&f, tid, SourceDeletionOutcome::Complete, at(420)),
                at(420),
            )
            .unwrap(),
        );
        assert!(has(
            &fx2,
            LifecycleEffect::DestroyRetainedToken {
                former_owner: f.owner,
                purpose: RetainedTokenPurpose::SourceDeletion { transfer_id: tid },
            }
        ));
        assert!(has(
            &fx2,
            LifecycleEffect::Notify {
                target: NotifyTarget::FormerOwnerEmail(f.owner),
                kind: LifecycleEventKind::SourceDeletionConfirmed,
            }
        ));
        assert!(lc.retained_tokens().is_empty());
        round_trip(&lc, at(430));
    }

    #[test]
    fn pending_source_blocks_join_until_confirmed_then_second_transfer_works() {
        let f = fx();
        let (mut lc, tid) = to_copying(&f);
        commit_with(
            &mut lc,
            &f,
            f.member,
            &copy_complete(&f, tid, 500, at(300)),
            &capacity(&f, f.member, 500, 1000, at(300)),
            0,
            1,
            at(300),
        )
        .unwrap();
        // Chuyển tự nguyện: không token giữ, nhưng pending chặn join.
        assert!(lc.retained_tokens().is_empty());
        assert_eq!(
            lc.observe_member_joined(op(), account(3), at(310)),
            Err(LifecycleError::InvalidPhase)
        );
        // Xóa nguồn thất bại báo chủ hiện tại + chủ cũ (tài khoản còn).
        let fx1 = effects(
            lc.confirm_source_deletion(
                &source_ev(&f, tid, SourceDeletionOutcome::Failed, at(320)),
                at(320),
            )
            .unwrap(),
        );
        assert!(has(
            &fx1,
            LifecycleEffect::Notify {
                target: NotifyTarget::FormerOwner,
                kind: LifecycleEventKind::SourceDeletionFailed,
            }
        ));
        lc.confirm_source_deletion(
            &source_ev(&f, tid, SourceDeletionOutcome::Complete, at(330)),
            at(330),
        )
        .unwrap();
        // Xong nghĩa vụ: join + chuyển chủ lần hai đi được, pending mới
        // không ghi đè nghĩa vụ cũ đã xong.
        lc.observe_member_joined(op(), account(3), at(340)).unwrap();
        let operation = op();
        let tid2 = TransferId::new();
        lc.request_transfer(
            &snap(&f, &lc, f.member),
            operation,
            tid2,
            &ev(
                &f,
                f.member,
                operation,
                SensitiveOperationKind::TransferOwnership,
                at(350),
            ),
            at(350),
        )
        .unwrap();
        begin_copy_with(
            &mut lc,
            &f,
            account(3),
            &ready(&f, account(3), at(360)),
            at(360),
        )
        .unwrap();
        commit_with(
            &mut lc,
            &f,
            account(3),
            &copy_complete(&f, tid2, 500, at(370)),
            &capacity(&f, account(3), 500, 1000, at(370)),
            0,
            1,
            at(370),
        )
        .unwrap();
        assert_eq!(lc.owner(), account(3));
        assert_eq!(
            lc.pending_source_deletion()
                .map(|pending| pending.transfer_id),
            Some(tid2)
        );
        round_trip(&lc, at(380));
    }

    #[test]
    fn close_delete_from_every_non_terminal_phase() {
        let f = fx();
        let close = |lc: &mut SpaceLifecycle, now: UnixSeconds| {
            let operation = op();
            let snapshot = snap(&f, lc, f.owner);
            lc.close_account_and_delete_space(
                &snapshot,
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::CloseAccountDeleteSpace,
                    now,
                ),
                now,
            )
        };
        // Từ recovery hold: bỏ qua hold, báo thành viên.
        let mut lc = to_hold(&f);
        let fx1 = effects(close(&mut lc, at(200)).unwrap());
        assert!(matches!(
            lc.phase(),
            LifecyclePhase::DeletePendingProvider {
                cause: DeleteCause::AccountClosureDelete,
                ..
            }
        ));
        assert!(has(&fx1, LifecycleEffect::BeginProviderDeletion));
        round_trip(&lc, at(210));
        // Từ chờ chuyển tự nguyện và đang chép tự nguyện (hủy chép).
        let (mut lc, _tid) = to_waiting(&f);
        close(&mut lc, at(200)).unwrap();
        assert!(matches!(
            lc.phase(),
            LifecyclePhase::DeletePendingProvider { .. }
        ));
        let (mut lc, tid) = to_copying(&f);
        let fx1 = effects(close(&mut lc, at(300)).unwrap());
        assert!(has(
            &fx1,
            LifecycleEffect::CancelCopyAndCleanupDestination { transfer_id: tid }
        ));
        // Đã chờ xóa provider: không phát lại BeginProviderDeletion, vẫn
        // giữ token xóa nền và cập nhật nguyên nhân.
        let mut lc = agg(&f, DeleteMode::Immediate);
        let operation = op();
        lc.request_delete(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::DeleteSpace,
                at(100),
            ),
            at(100),
        )
        .unwrap();
        let fx1 = effects(close(&mut lc, at(200)).unwrap());
        assert!(!has(&fx1, LifecycleEffect::BeginProviderDeletion));
        assert!(fx1.iter().any(|effect| matches!(
            effect,
            LifecycleEffect::RetainToken {
                purpose: RetainedTokenPurpose::ProviderDeletion,
                ..
            }
        )));
        assert!(matches!(
            lc.phase(),
            LifecyclePhase::DeletePendingProvider {
                cause: DeleteCause::AccountClosureDelete,
                ..
            }
        ));
        round_trip(&lc, at(210));
        // Deleted là terminal; pha đóng tài khoản đã đóng rồi.
        lc.confirm_provider_deletion(
            &provider_ev(&f, 1, 1, ProviderDeletionOutcome::Complete, at(300)),
            at(300),
        )
        .unwrap();
        assert_eq!(close(&mut lc, at(310)), Err(LifecycleError::InvalidPhase));
        let (mut lc, _tid) = to_closure_pending(&f);
        assert_eq!(close(&mut lc, at(200)), Err(LifecycleError::InvalidPhase));
    }

    #[test]
    fn timeout_token_destroyed_only_at_deleted_with_audit_first() {
        let f = fx();
        let (mut lc, _tid) = to_closure_pending(&f);
        let deadline = at(100 + ACCOUNT_CLOSURE_TRANSFER_SECS);
        lc.observe_time(deadline).unwrap();
        round_trip(&lc, deadline);
        let fx1 = effects(
            lc.confirm_provider_deletion(
                &provider_ev(
                    &f,
                    10,
                    10,
                    ProviderDeletionOutcome::Complete,
                    UnixSeconds::new(deadline.get() + 100),
                ),
                UnixSeconds::new(deadline.get() + 100),
            )
            .unwrap(),
        );
        // Thứ tự nhất quán: audit, báo email chủ cũ + thành viên, quota,
        // xóa nhật ký, hủy token, xóa cache.
        assert_eq!(
            fx1[0],
            LifecycleEffect::Audit(LifecycleEventKind::SpaceDeleted)
        );
        assert!(has(
            &fx1,
            LifecycleEffect::Notify {
                target: NotifyTarget::FormerOwnerEmail(f.owner),
                kind: LifecycleEventKind::SpaceDeleted,
            }
        ));
        let pos = |effect: LifecycleEffect| fx1.iter().position(|e| *e == effect).unwrap();
        assert!(pos(LifecycleEffect::ReleaseQuota) < pos(LifecycleEffect::DeleteAuditLog));
        assert!(has(
            &fx1,
            LifecycleEffect::DestroyRetainedToken {
                former_owner: f.owner,
                purpose: RetainedTokenPurpose::ProviderDeletion,
            }
        ));
        assert!(lc.retained_tokens().is_empty());
    }

    #[test]
    fn commit_clears_old_owner_cloud_lock_and_expiry() {
        let f = fx();
        // Khóa cloud chủ cũ chặn bắt đầu chép; gỡ hệ thống thì chép được;
        // khóa đặt lại trong lúc chép được xóa tại commit theo đích.
        let (mut lc, tid) = to_waiting(&f);
        let cloud = |state: CloudPolicyState, now: UnixSeconds| qa_cloud(&f, f.owner, state, now);
        lc.set_cloud_quota_policy_lock(op(), &cloud(CloudPolicyState::Locked, at(150)), at(150))
            .unwrap();
        assert_eq!(
            begin_copy_with(
                &mut lc,
                &f,
                f.member,
                &ready(&f, f.member, at(200)),
                at(200)
            ),
            Err(LifecycleError::NotAuthorized)
        );
        lc.clear_cloud_quota_policy_lock_by_system(
            op(),
            &cloud(CloudPolicyState::Restored, at(210)),
            at(210),
        )
        .unwrap();
        begin_copy_with(
            &mut lc,
            &f,
            f.member,
            &ready(&f, f.member, at(220)),
            at(220),
        )
        .unwrap();
        lc.set_cloud_quota_policy_lock(op(), &cloud(CloudPolicyState::Locked, at(230)), at(230))
            .unwrap();
        let fx1 = effects(
            commit_with(
                &mut lc,
                &f,
                f.member,
                &copy_complete(&f, tid, 500, at(300)),
                &capacity(&f, f.member, 500, 1000, at(300)),
                0,
                1,
                at(300),
            )
            .unwrap(),
        );
        assert!(!lc.cloud_quota_policy_lock());
        assert!(has(
            &fx1,
            LifecycleEffect::TransferQuotaAccounting {
                from_owner: f.owner,
                to_owner: f.member,
            }
        ));

        // Hết hạn chờ gia hạn không kẹt chủ mới sau commit đóng tài khoản.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        lc.observe_space_expiry(
            op(),
            &ExpiryEvidence {
                space_id: f.space,
                deadline: at(50),
                behavior: ExpiryBehavior::CeaseAccess,
                observed_at: at(90),
                valid_until: at(990),
            },
            at(100),
        )
        .unwrap();
        assert!(lc.expired_awaiting_extension());
        let operation = op();
        let tid = TransferId::new();
        lc.begin_account_closure_transfer(
            &snap(&f, &lc, f.owner),
            operation,
            tid,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::AccountClosureTransfer,
                at(110),
            ),
            at(110),
        )
        .unwrap();
        begin_copy_with(
            &mut lc,
            &f,
            f.member,
            &ready(&f, f.member, at(120)),
            at(120),
        )
        .unwrap();
        commit_with(
            &mut lc,
            &f,
            f.member,
            &copy_complete(&f, tid, 500, at(130)),
            &capacity(&f, f.member, 500, 1000, at(130)),
            0,
            1,
            at(130),
        )
        .unwrap();
        assert!(!lc.expired_awaiting_extension());
        assert!(lc.authorize_action(&snap(&f, &lc, f.member), Action::View, at(140)));
    }

    #[test]
    fn idempotency_fingerprint_and_no_change_recording() {
        let f = fx();
        // Cùng định danh khác transfer_id: xung đột, không AlreadyApplied.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        let tid = TransferId::new();
        lc.request_transfer(
            &snap(&f, &lc, f.owner),
            operation,
            tid,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::TransferOwnership,
                at(100),
            ),
            at(100),
        )
        .unwrap();
        assert_eq!(
            lc.request_transfer(
                &snap(&f, &lc, f.owner),
                operation,
                TransferId::new(),
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::TransferOwnership,
                    at(110),
                ),
                at(110),
            ),
            Err(LifecycleError::OperationConflict)
        );
        // Begin copy: cùng định danh khác readiness xung đột; cùng
        // readiness nhận AlreadyApplied.
        let operation = op();
        let snapshot = snap(&f, &lc, f.member);
        lc.begin_transfer_copy(
            &snapshot,
            operation,
            &ev(
                &f,
                f.member,
                operation,
                SensitiveOperationKind::BeginTransferCopy,
                at(200),
            ),
            &ready(&f, f.member, at(200)),
            at(200),
        )
        .unwrap();
        let snapshot = snap(&f, &lc, f.member);
        assert_eq!(
            lc.begin_transfer_copy(
                &snapshot,
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::BeginTransferCopy,
                    at(210),
                ),
                &readiness(
                    &f,
                    f.member,
                    RecipientCloudReadiness::Ready {
                        available: ByteCount::new(2000),
                        required: ByteCount::new(500),
                    },
                    at(210),
                ),
                at(210),
            ),
            Err(LifecycleError::OperationConflict)
        );
        assert_eq!(
            lc.begin_transfer_copy(
                &snapshot,
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::BeginTransferCopy,
                    at(210),
                ),
                &ready(&f, f.member, at(210)),
                at(210),
            )
            .unwrap(),
            TransitionOutcome::AlreadyApplied
        );
        // NoChange được ghi: thử lại nhận NoChange, khác tham số xung đột.
        let (mut lc, _tid) = closure_committed(&f);
        lc.confirm_source_deletion(
            &source_ev(&f, _tid, SourceDeletionOutcome::Complete, at(310)),
            at(310),
        )
        .unwrap();
        let operation = op();
        let snapshot = snap(&f, &lc, f.member);
        assert_eq!(
            lc.change_delete_mode(
                &snapshot,
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::ChangeDeleteMode,
                    at(320),
                ),
                DeleteMode::Recovery24h,
                at(320),
            )
            .unwrap(),
            TransitionOutcome::NoChange
        );
        let snapshot = snap(&f, &lc, f.member);
        assert_eq!(
            lc.change_delete_mode(
                &snapshot,
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::ChangeDeleteMode,
                    at(330),
                ),
                DeleteMode::Recovery24h,
                at(330),
            )
            .unwrap(),
            TransitionOutcome::NoChange
        );
        assert_eq!(lc.delete_mode(), DeleteMode::Recovery24h);
        assert_eq!(
            lc.change_delete_mode(
                &snapshot,
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::ChangeDeleteMode,
                    at(330),
                ),
                DeleteMode::Immediate,
                at(330),
            ),
            Err(LifecycleError::OperationConflict)
        );
    }

    #[test]
    fn begin_and_commit_transfer_require_recipient_reauth() {
        let f = fx();
        let (mut lc, tid) = to_waiting(&f);
        // Bằng chứng của chủ cũ / sai loại đều bị từ chối ở begin.
        let operation = op();
        assert_eq!(
            lc.begin_transfer_copy(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::BeginTransferCopy,
                    at(200),
                ),
                &ready(&f, f.member, at(200)),
                at(200),
            ),
            Err(LifecycleError::EvidenceMismatch)
        );
        begin_copy_with(
            &mut lc,
            &f,
            f.member,
            &ready(&f, f.member, at(200)),
            at(200),
        )
        .unwrap();
        // Commit thiếu xác thực lại đúng loại của người nhận bị từ chối.
        let operation = op();
        assert_eq!(
            lc.commit_transfer(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::TransferOwnership,
                    at(300),
                ),
                &copy_complete(&f, tid, 500, at(300)),
                &capacity(&f, f.member, 500, 1000, at(300)),
                &ownership(&f, f.member, 0, 1, at(300)),
                at(300),
            ),
            Err(LifecycleError::EvidenceMismatch)
        );
        // Bằng chứng sở hữu gắn sai người nhận bị từ chối.
        let operation = op();
        assert_eq!(
            lc.commit_transfer(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::CommitTransfer,
                    at(300),
                ),
                &copy_complete(&f, tid, 500, at(300)),
                &capacity(&f, f.member, 500, 1000, at(300)),
                &ownership(&f, f.owner, 0, 1, at(300)),
                at(300),
            ),
            Err(LifecycleError::EvidenceMismatch)
        );
        // Hủy chuyển tự nguyện không đòi xác thực lại.
        let (mut lc, _tid) = to_waiting(&f);
        lc.cancel_transfer(&snap(&f, &lc, f.owner), op(), at(200))
            .unwrap();
        assert_eq!(lc.phase(), LifecyclePhase::Open);
    }

    #[test]
    fn provider_definitive_progress_recovers_and_total_correction_bounds() {
        let f = fx();
        let mut lc = agg(&f, DeleteMode::Immediate);
        let operation = op();
        lc.request_delete(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::DeleteSpace,
                at(10),
            ),
            at(10),
        )
        .unwrap();
        lc.confirm_provider_deletion(
            &provider_ev(
                &f,
                100,
                10,
                ProviderDeletionOutcome::DefinitiveFailure,
                at(20),
            ),
            at(20),
        )
        .unwrap();
        // Tiến triển mới gỡ cờ vĩnh viễn.
        lc.confirm_provider_deletion(
            &provider_ev(&f, 100, 50, ProviderDeletionOutcome::Progress, at(30)),
            at(30),
        )
        .unwrap();
        assert!(matches!(
            lc.phase(),
            LifecyclePhase::DeletePendingProvider {
                definitive_failure: false,
                ..
            }
        ));
        // Tổng chỉ sửa tăng khi phần đã xóa không lùi; thu tổng xuống
        // (kể cả vẫn >= đã xóa) là tiến độ lùi và bị từ chối.
        assert_eq!(
            lc.confirm_provider_deletion(
                &provider_ev(&f, 80, 50, ProviderDeletionOutcome::Progress, at(40)),
                at(40),
            ),
            Err(LifecycleError::ProviderProgressRegression)
        );
        lc.confirm_provider_deletion(
            &provider_ev(&f, 120, 50, ProviderDeletionOutcome::Progress, at(40)),
            at(40),
        )
        .unwrap();
        assert_eq!(
            lc.confirm_provider_deletion(
                &provider_ev(&f, 40, 50, ProviderDeletionOutcome::Progress, at(50)),
                at(50),
            ),
            Err(LifecycleError::EvidenceMismatch)
        );
        // Complete với tổng nhỏ hơn tổng đã ghi bị từ chối; đủ tổng mới
        // đã ghi mới thành Deleted.
        assert_eq!(
            lc.confirm_provider_deletion(
                &provider_ev(&f, 100, 100, ProviderDeletionOutcome::Complete, at(55)),
                at(55),
            ),
            Err(LifecycleError::ProviderProgressRegression)
        );
        lc.confirm_provider_deletion(
            &provider_ev(&f, 120, 120, ProviderDeletionOutcome::Complete, at(60)),
            at(60),
        )
        .unwrap();
        assert_eq!(lc.effective_status(), Some(SpaceStatus::Deleted));
    }

    #[test]
    fn notify_and_cache_effects_follow_membership_and_locks() {
        let f = fx();
        // Khóa bảo mật khi chưa thành viên: không báo Member, có xóa cache.
        let mut lc = agg_solo(&f, DeleteMode::Recovery24h);
        let fx1 = effects(lc.set_security_lock(op(), at(100)).unwrap());
        assert!(!fx1.iter().any(|effect| matches!(
            effect,
            LifecycleEffect::Notify {
                target: NotifyTarget::Member,
                ..
            }
        )));
        assert!(has(&fx1, LifecycleEffect::ClearDeviceCacheOnNextConnect));
        // Khóa cloud khi có thành viên: báo cả hai + xóa cache.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let fx1 = effects(
            lc.set_cloud_quota_policy_lock(
                op(),
                &CloudPolicyEvidence {
                    space_id: f.space,
                    owner: f.owner,
                    state: CloudPolicyState::Locked,
                    observed_at: at(90),
                    valid_until: at(990),
                },
                at(100),
            )
            .unwrap(),
        );
        assert!(has(
            &fx1,
            LifecycleEffect::Notify {
                target: NotifyTarget::Member,
                kind: LifecycleEventKind::CloudLockSet,
            }
        ));
        assert!(has(&fx1, LifecycleEffect::ClearDeviceCacheOnNextConnect));
        // Hết hạn ngừng quyền: xóa cache.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let fx1 = effects(
            lc.observe_space_expiry(
                op(),
                &ExpiryEvidence {
                    space_id: f.space,
                    deadline: at(50),
                    behavior: ExpiryBehavior::CeaseAccess,
                    observed_at: at(90),
                    valid_until: at(990),
                },
                at(100),
            )
            .unwrap(),
        );
        assert!(has(&fx1, LifecycleEffect::ClearDeviceCacheOnNextConnect));
        // Khôi phục loại thành viên: xóa cache.
        let mut lc = to_hold(&f);
        let operation = op();
        let fx1 = effects(
            lc.recover(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::Recover,
                    at(200),
                ),
                at(200),
            )
            .unwrap(),
        );
        assert!(has(&fx1, LifecycleEffect::ClearDeviceCacheOnNextConnect));
    }

    #[test]
    fn observe_time_no_change_advances_observation_marker_once() {
        let f = fx();
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let generation = lc.generation();
        let policy = lc.policy_version();
        assert_eq!(
            lc.observe_time(at(100)).unwrap(),
            TransitionOutcome::NoChange
        );
        assert_eq!(lc.generation(), generation + 1);
        assert_eq!(lc.last_event_at(), at(100));
        assert_eq!(lc.policy_version(), policy);
        // Lặp lại cùng giờ: không tăng generation nữa.
        assert_eq!(
            lc.observe_time(at(100)).unwrap(),
            TransitionOutcome::NoChange
        );
        assert_eq!(lc.generation(), generation + 1);
        round_trip(&lc, at(100));
    }

    #[test]
    fn empty_space_copy_total_zero_commits() {
        let f = fx();
        let (mut lc, tid) = to_waiting(&f);
        begin_copy_with(
            &mut lc,
            &f,
            f.member,
            &readiness(
                &f,
                f.member,
                RecipientCloudReadiness::Ready {
                    available: ByteCount::new(0),
                    required: ByteCount::new(0),
                },
                at(200),
            ),
            at(200),
        )
        .unwrap();
        commit_with(
            &mut lc,
            &f,
            f.member,
            &copy_complete(&f, tid, 0, at(300)),
            &capacity(&f, f.member, 0, 1000, at(300)),
            0,
            1,
            at(300),
        )
        .unwrap();
        assert_eq!(lc.owner(), f.member);
    }

    #[test]
    fn security_lock_in_closure_is_fail_closed_dead_end_until_timeout() {
        let f = fx();
        let (mut lc, _tid) = to_closure_pending(&f);
        lc.set_security_lock(op(), at(200)).unwrap();
        round_trip(&lc, at(210));
        // Chép bị chặn; thành viên không gỡ được khóa bảo mật. Đường gỡ
        // hệ thống chờ Smith (doc module), không tự đoán.
        assert_eq!(
            begin_copy_with(
                &mut lc,
                &f,
                f.member,
                &ready(&f, f.member, at(220)),
                at(220)
            ),
            Err(LifecycleError::NotAuthorized)
        );
        let operation = op();
        assert_eq!(
            lc.clear_security_lock(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::ClearSecurityLock,
                    at(230),
                ),
                at(230),
            ),
            Err(LifecycleError::NotAuthorized)
        );
        // Hết deadline vẫn timeout xóa, token chuyển xóa nền.
        let deadline = at(100 + ACCOUNT_CLOSURE_TRANSFER_SECS);
        lc.observe_time(deadline).unwrap();
        assert!(matches!(
            lc.phase(),
            LifecyclePhase::DeletePendingProvider {
                cause: DeleteCause::TransferTimeout,
                ..
            }
        ));
        round_trip(&lc, deadline);
    }

    #[allow(clippy::too_many_arguments)]
    fn rebuild(
        lc: &SpaceLifecycle,
        phase: LifecyclePhase,
        over_limit: Option<OverLimit>,
        expired: bool,
        pending: Option<PendingSourceDeletion>,
        confirmed: Option<TransferId>,
        tokens: Vec<RetainedToken>,
        generation: u64,
        last_operation: Option<LastOperation>,
    ) -> SpaceLifecycleRecord {
        let r = lc.to_record();
        SpaceLifecycleRecord::from_storage(
            r.space_id(),
            r.owner(),
            r.member(),
            r.delete_mode(),
            phase,
            r.security_lock(),
            r.cloud_quota_policy_lock(),
            over_limit,
            expired,
            r.epoch(),
            r.policy_version(),
            generation,
            r.last_event_at(),
            last_operation,
            pending,
            confirmed,
            tokens,
            r.provider_failure(),
        )
    }

    #[test]
    fn rehydrate_rejects_inconsistent_records() {
        let f = fx();
        let invalid = Some(LifecycleError::InvalidRecord);
        // Hold nguyên nhân timeout / người yêu cầu hệ thống cho Requested /
        // cờ thành viên sai đều giả mạo.
        let lc = to_hold(&f);
        let binding = expected(&lc);
        for phase in [
            LifecyclePhase::RecoveryHold {
                cause: DeleteCause::TransferTimeout,
                requested_by: DeleteRequester::System,
                requested_at: at(100),
                deadline: at(100 + RECOVERY_HOLD_SECS),
                member_present_at_request: true,
            },
            LifecyclePhase::RecoveryHold {
                cause: DeleteCause::Requested,
                requested_by: DeleteRequester::System,
                requested_at: at(100),
                deadline: at(100 + RECOVERY_HOLD_SECS),
                member_present_at_request: true,
            },
            LifecyclePhase::RecoveryHold {
                cause: DeleteCause::Requested,
                requested_by: DeleteRequester::Member,
                requested_at: at(100),
                deadline: at(100 + RECOVERY_HOLD_SECS),
                member_present_at_request: false,
            },
            LifecyclePhase::RecoveryHold {
                cause: DeleteCause::AccountClosureDelete,
                requested_by: DeleteRequester::Owner,
                requested_at: at(100),
                deadline: at(100 + RECOVERY_HOLD_SECS),
                member_present_at_request: true,
            },
        ] {
            let record = rebuild(
                &lc,
                phase,
                None,
                false,
                None,
                None,
                Vec::new(),
                lc.generation(),
                lc.to_record().last_operation(),
            );
            assert_eq!(
                SpaceLifecycle::rehydrate(record, &binding, at(200)).err(),
                invalid
            );
        }
        // Open + token không gắn nghĩa vụ; pending trùng đã xác nhận;
        // generation 0 kèm thao tác; tham số/chủ thể thao tác lệch loại.
        let lc = agg_solo(&f, DeleteMode::Recovery24h);
        let binding = expected(&lc);
        let tid = TransferId::new();
        let cases = [
            rebuild(
                &lc,
                LifecyclePhase::Open,
                None,
                false,
                None,
                None,
                vec![RetainedToken {
                    former_owner: f.owner,
                    until: at(1000),
                    purpose: RetainedTokenPurpose::ProviderDeletion,
                }],
                1,
                None,
            ),
            rebuild(
                &lc,
                LifecyclePhase::Open,
                None,
                false,
                None,
                None,
                vec![RetainedToken {
                    former_owner: account(9),
                    until: at(1000),
                    purpose: RetainedTokenPurpose::SourceDeletion { transfer_id: tid },
                }],
                1,
                None,
            ),
            rebuild(
                &lc,
                LifecyclePhase::Open,
                None,
                false,
                Some(PendingSourceDeletion {
                    transfer_id: tid,
                    former_owner: account(9),
                    failure_noted: false,
                }),
                Some(tid),
                Vec::new(),
                1,
                None,
            ),
            rebuild(
                &lc,
                LifecyclePhase::Open,
                None,
                false,
                None,
                None,
                Vec::new(),
                0,
                Some(LastOperation {
                    id: op(),
                    kind: LifecycleOperationKind::RequestDelete,
                    actor: Some(f.owner),
                    parameters: OperationParameters::None,
                    outcome: RecordedOutcome::Applied,
                    resulting_policy_version: PolicyVersion::new(1),
                }),
            ),
            rebuild(
                &lc,
                LifecyclePhase::Open,
                None,
                false,
                None,
                None,
                Vec::new(),
                1,
                Some(LastOperation {
                    id: op(),
                    kind: LifecycleOperationKind::MemberJoined,
                    actor: Some(f.owner),
                    parameters: OperationParameters::Member { member: f.member },
                    outcome: RecordedOutcome::Applied,
                    resulting_policy_version: PolicyVersion::new(1),
                }),
            ),
            rebuild(
                &lc,
                LifecyclePhase::Open,
                None,
                false,
                None,
                None,
                Vec::new(),
                1,
                Some(LastOperation {
                    id: op(),
                    kind: LifecycleOperationKind::RequestTransfer,
                    actor: Some(f.owner),
                    parameters: OperationParameters::None,
                    outcome: RecordedOutcome::Applied,
                    resulting_policy_version: PolicyVersion::new(1),
                }),
            ),
        ];
        for record in cases {
            assert_eq!(
                SpaceLifecycle::rehydrate(record, &binding, at(200)).err(),
                invalid
            );
        }
        // Vượt hạn mức ở pha chờ chuyển chủ và hết hạn ở Deleted bất khả thi.
        let (lc, _tid) = to_waiting(&f);
        let binding = expected(&lc);
        let record = rebuild(
            &lc,
            lc.phase(),
            Some(OverLimit {
                since: at(100),
                resolve_by: at(100 + OVER_LIMIT_RESOLVE_SECS),
                overdue_noted: false,
            }),
            false,
            None,
            None,
            Vec::new(),
            lc.generation(),
            lc.to_record().last_operation(),
        );
        assert_eq!(
            SpaceLifecycle::rehydrate(record, &binding, at(200)).err(),
            invalid
        );
        let record = rebuild(
            &lc,
            LifecyclePhase::Deleted {
                cause: DeleteCause::Requested,
                deleted_at: at(150),
            },
            None,
            true,
            None,
            None,
            Vec::new(),
            lc.generation(),
            lc.to_record().last_operation(),
        );
        assert_eq!(
            SpaceLifecycle::rehydrate(record, &binding, at(200)).err(),
            invalid
        );
    }

    #[test]
    fn pending_source_and_provider_token_destroy_independently() {
        let f = fx();
        // Commit tự nguyện (pending nguồn, không token nguồn), chủ mới
        // đóng tài khoản chọn xóa: token provider riêng tồn tại song song.
        let (mut lc, tid) = to_copying(&f);
        commit_with(
            &mut lc,
            &f,
            f.member,
            &copy_complete(&f, tid, 500, at(300)),
            &capacity(&f, f.member, 500, 1000, at(300)),
            0,
            1,
            at(300),
        )
        .unwrap();
        let operation = op();
        lc.close_account_and_delete_space(
            &snap(&f, &lc, f.member),
            operation,
            &ev(
                &f,
                f.member,
                operation,
                SensitiveOperationKind::CloseAccountDeleteSpace,
                at(310),
            ),
            at(310),
        )
        .unwrap();
        assert!(lc.pending_source_deletion().is_some());
        assert_eq!(lc.retained_tokens().len(), 1);
        round_trip(&lc, at(320));
        // Deleted hủy token provider, pending nguồn vẫn còn; xác nhận
        // nguồn sau đó báo email chủ mới đã đóng + chủ cũ còn tài khoản.
        let fx1 = effects(
            lc.confirm_provider_deletion(
                &provider_ev(&f, 500, 500, ProviderDeletionOutcome::Complete, at(330)),
                at(330),
            )
            .unwrap(),
        );
        assert!(has(
            &fx1,
            LifecycleEffect::DestroyRetainedToken {
                former_owner: f.member,
                purpose: RetainedTokenPurpose::ProviderDeletion,
            }
        ));
        assert!(lc.pending_source_deletion().is_some());
        round_trip(&lc, at(340));
        let fx2 = effects(
            lc.confirm_source_deletion(
                &source_ev(&f, tid, SourceDeletionOutcome::Complete, at(350)),
                at(350),
            )
            .unwrap(),
        );
        assert!(has(
            &fx2,
            LifecycleEffect::Notify {
                target: NotifyTarget::FormerOwnerEmail(f.member),
                kind: LifecycleEventKind::SourceDeletionConfirmed,
            }
        ));
        assert!(has(
            &fx2,
            LifecycleEffect::Notify {
                target: NotifyTarget::FormerOwner,
                kind: LifecycleEventKind::SourceDeletionConfirmed,
            }
        ));
        assert!(lc.pending_source_deletion().is_none());
    }
    // ---- Security Bug Hunter PoC (FR-14/FR-15) ----
    // Xanh: khóa hành vi an toàn trước tấn công biến thể. Đỏ có chủ đích:
    // chứng minh lỗ hổng, phán quyết BLOCK, Dev sửa code sản phẩm sau.

    #[test]
    fn security_poc_deadline_cannot_be_extended_by_second_delete_or_replay() {
        let f = fx();
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        lc.request_delete(
            &snap(&f, &lc, f.member),
            operation,
            &ev(
                &f,
                f.member,
                operation,
                SensitiveOperationKind::DeleteSpace,
                at(100),
            ),
            at(100),
        )
        .unwrap();
        let deadline = at(100 + RECOVERY_HOLD_SECS);
        // Xóa lần hai (cả hai phía, định danh mới) và đổi chế độ đều bị
        // từ chối; thử lại đúng thao tác cũ không kéo dài deadline.
        for actor in [f.owner, f.member] {
            let second = op();
            assert_eq!(
                lc.request_delete(
                    &snap(&f, &lc, actor),
                    second,
                    &ev(
                        &f,
                        actor,
                        second,
                        SensitiveOperationKind::DeleteSpace,
                        at(200),
                    ),
                    at(200),
                ),
                Err(LifecycleError::InvalidPhase)
            );
        }
        let mode_op = op();
        assert_eq!(
            lc.change_delete_mode(
                &snap(&f, &lc, f.owner),
                mode_op,
                &ev(
                    &f,
                    f.owner,
                    mode_op,
                    SensitiveOperationKind::ChangeDeleteMode,
                    at(200),
                ),
                DeleteMode::Immediate,
                at(200),
            ),
            Err(LifecycleError::InvalidPhase)
        );
        assert_eq!(
            lc.request_delete(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    at(200),
                ),
                at(200),
            )
            .unwrap(),
            TransitionOutcome::AlreadyApplied
        );
        assert_eq!(
            lc.observe_time(at(200)).unwrap(),
            TransitionOutcome::NoChange
        );
        assert!(matches!(
            lc.phase(),
            LifecyclePhase::RecoveryHold { deadline: d, .. } if d == deadline
        ));
        // Tại deadline, recover bị từ chối kể cả observe chưa chạy.
        let recover_op = op();
        assert_eq!(
            lc.recover(
                &snap(&f, &lc, f.owner),
                recover_op,
                &ev(
                    &f,
                    f.owner,
                    recover_op,
                    SensitiveOperationKind::Recover,
                    deadline,
                ),
                deadline,
            ),
            Err(LifecycleError::DeadlinePassed)
        );
        assert!(!lc.authorize_action(&snap(&f, &lc, f.owner), Action::Recover, deadline));
        lc.observe_time(deadline).unwrap();
        let recover_op = op();
        assert_eq!(
            lc.recover(
                &snap(&f, &lc, f.owner),
                recover_op,
                &ev(
                    &f,
                    f.owner,
                    recover_op,
                    SensitiveOperationKind::Recover,
                    UnixSeconds::new(deadline.get() + 1),
                ),
                UnixSeconds::new(deadline.get() + 1),
            ),
            Err(LifecycleError::InvalidPhase)
        );
    }

    #[test]
    fn security_poc_closure_begin_and_commit_at_deadline_rejected_without_observe() {
        let f = fx();
        let deadline = at(100 + ACCOUNT_CLOSURE_TRANSFER_SECS);
        // Bắt đầu chép tại deadline: từ chối dù observe chưa chạy.
        let (mut lc, _tid) = to_closure_pending(&f);
        assert_eq!(
            begin_copy_with(
                &mut lc,
                &f,
                f.member,
                &ready(&f, f.member, deadline),
                deadline
            ),
            Err(LifecycleError::DeadlinePassed)
        );
        // Commit tại deadline: từ chối, quyền xem thu hẹp, timeout sau đó
        // vẫn xóa và commit muộn không hồi sinh được.
        let (mut lc, tid) = to_closure_pending(&f);
        begin_copy_with(
            &mut lc,
            &f,
            f.member,
            &ready(&f, f.member, at(200)),
            at(200),
        )
        .unwrap();
        assert!(lc.authorize_action(
            &snap(&f, &lc, f.member),
            Action::View,
            UnixSeconds::new(deadline.get() - 1)
        ));
        assert!(!lc.authorize_action(&snap(&f, &lc, f.member), Action::View, deadline));
        assert_eq!(
            commit_with(
                &mut lc,
                &f,
                f.member,
                &copy_complete(&f, tid, 500, deadline),
                &capacity(&f, f.member, 500, 1000, deadline),
                0,
                1,
                deadline,
            ),
            Err(LifecycleError::DeadlinePassed)
        );
        lc.observe_time(deadline).unwrap();
        assert!(matches!(
            lc.phase(),
            LifecyclePhase::DeletePendingProvider {
                cause: DeleteCause::TransferTimeout,
                ..
            }
        ));
        let after = UnixSeconds::new(deadline.get() + 10);
        assert_eq!(
            commit_with(
                &mut lc,
                &f,
                f.member,
                &copy_complete(&f, tid, 500, after),
                &capacity(&f, f.member, 500, 1000, after),
                0,
                1,
                after,
            ),
            Err(LifecycleError::InvalidPhase)
        );
        assert_eq!(lc.owner(), f.owner);
    }

    #[test]
    fn security_poc_evidence_swaps_and_readiness_unknown_rejected() {
        let f = fx();
        let (mut lc, tid) = to_waiting(&f);
        for state in [
            RecipientCloudReadiness::Unknown,
            RecipientCloudReadiness::NotConnected,
            RecipientCloudReadiness::CapacityUnknown,
            RecipientCloudReadiness::CapacityInsufficient,
            RecipientCloudReadiness::Ready {
                available: ByteCount::new(499),
                required: ByteCount::new(500),
            },
        ] {
            assert_eq!(
                begin_copy_with(
                    &mut lc,
                    &f,
                    f.member,
                    &readiness(&f, f.member, state, at(200)),
                    at(200),
                ),
                Err(LifecycleError::ReadinessNotReady)
            );
        }
        // Bằng chứng sẵn sàng tráo người nhận / tráo space.
        assert_eq!(
            begin_copy_with(&mut lc, &f, f.member, &ready(&f, f.owner, at(200)), at(200)),
            Err(LifecycleError::EvidenceMismatch)
        );
        let mut wrong_space = ready(&f, f.member, at(200));
        wrong_space.space_id = SpaceId::new();
        assert_eq!(
            begin_copy_with(&mut lc, &f, f.member, &wrong_space, at(200)),
            Err(LifecycleError::EvidenceMismatch)
        );
        begin_copy_with(
            &mut lc,
            &f,
            f.member,
            &ready(&f, f.member, at(300)),
            at(300),
        )
        .unwrap();

        // Bản chép: verified vượt/thiếu tổng, đích ngắt, tráo transfer/space.
        let complete = |space_id, transfer_id, verified, connected| CopyVerification::Complete {
            space_id,
            transfer_id,
            total: ByteCount::new(500),
            verified: ByteCount::new(verified),
            destination_still_connected: connected,
            observed_at: at(390),
            valid_until: at(1290),
        };
        for verification in [
            complete(f.space, tid, 501, true),
            complete(f.space, tid, 499, true),
            complete(f.space, tid, 500, false),
            complete(f.space, TransferId::new(), 500, true),
            complete(SpaceId::new(), tid, 500, true),
        ] {
            assert!(
                commit_with(
                    &mut lc,
                    &f,
                    f.member,
                    &verification,
                    &capacity(&f, f.member, 500, 1000, at(400)),
                    0,
                    1,
                    at(400),
                )
                .is_err()
            );
        }
        // Dung lượng tráo người nhận.
        assert_eq!(
            commit_with(
                &mut lc,
                &f,
                f.member,
                &copy_complete(&f, tid, 500, at(400)),
                &capacity(&f, f.owner, 500, 1000, at(400)),
                0,
                1,
                at(400),
            ),
            Err(LifecycleError::EvidenceMismatch)
        );
        // Sở hữu tráo người nhận và xác thực lại tráo chủ thể/hết cửa sổ.
        let operation = op();
        assert_eq!(
            lc.commit_transfer(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::CommitTransfer,
                    at(400),
                ),
                &copy_complete(&f, tid, 500, at(400)),
                &capacity(&f, f.member, 500, 1000, at(400)),
                &ownership(&f, f.owner, 0, 1, at(400)),
                at(400),
            ),
            Err(LifecycleError::EvidenceMismatch)
        );
        let operation = op();
        assert_eq!(
            lc.commit_transfer(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::CommitTransfer,
                    at(400),
                ),
                &copy_complete(&f, tid, 500, at(400)),
                &capacity(&f, f.member, 500, 1000, at(400)),
                &ownership(&f, f.member, 0, 1, at(400)),
                at(400),
            ),
            Err(LifecycleError::EvidenceMismatch)
        );
        let operation = op();
        let mut stale = ev(
            &f,
            f.member,
            operation,
            SensitiveOperationKind::CommitTransfer,
            at(400),
        );
        stale.valid_until = at(400);
        assert_eq!(
            lc.commit_transfer(
                &snap(&f, &lc, f.member),
                operation,
                &stale,
                &copy_complete(&f, tid, 500, at(400)),
                &capacity(&f, f.member, 500, 1000, at(400)),
                &ownership(&f, f.member, 0, 1, at(400)),
                at(400),
            ),
            Err(LifecycleError::EvidenceExpired)
        );
        assert_eq!(lc.owner(), f.owner);
        assert!(matches!(lc.phase(), LifecyclePhase::TransferCopying { .. }));
    }

    #[test]
    fn security_poc_former_owner_departed_member_and_secondary_cannot_act() {
        let f = fx();
        let (mut lc, tid) = to_copying(&f);
        commit_with(
            &mut lc,
            &f,
            f.member,
            &copy_complete(&f, tid, 500, at(300)),
            &capacity(&f, f.member, 500, 1000, at(300)),
            0,
            1,
            at(300),
        )
        .unwrap();
        lc.confirm_source_deletion(
            &source_ev(&f, tid, SourceDeletionOutcome::Complete, at(310)),
            at(310),
        )
        .unwrap();
        // Chủ cũ không còn quyền gì và mọi mutation đều bị từ chối.
        for action in [
            Action::View,
            Action::DeleteSpace,
            Action::TransferOwnership,
            Action::ViewAuditLog,
        ] {
            assert!(!lc.authorize_action(&snap(&f, &lc, f.owner), action, at(320)));
        }
        let operation = op();
        assert!(
            lc.request_delete(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    at(320),
                ),
                at(320),
            )
            .is_err()
        );
        assert!(
            lc.cancel_transfer(&snap(&f, &lc, f.owner), op(), at(320))
                .is_err()
        );
        let operation = op();
        assert!(
            lc.change_delete_mode(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ChangeDeleteMode,
                    at(320),
                ),
                DeleteMode::Immediate,
                at(320),
            )
            .is_err()
        );
        // Thành viên đã rời cũng vậy.
        lc.observe_member_joined(op(), account(3), at(330)).unwrap();
        lc.observe_member_departure(op(), account(3), at(340))
            .unwrap();
        assert!(!lc.authorize_action(&snap(&f, &lc, account(3)), Action::View, at(350)));
        let operation = op();
        assert!(
            lc.request_delete(
                &snap(&f, &lc, account(3)),
                operation,
                &ev(
                    &f,
                    account(3),
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    at(350),
                ),
                at(350),
            )
            .is_err()
        );
        // Thiết bị phụ của người nhận không bắt đầu chép/commit được.
        let (mut lc, tid) = to_waiting(&f);
        let operation = op();
        let mut secondary = snap(&f, &lc, f.member);
        secondary.device = DeviceState::Active(DeviceContext::Secondary);
        assert_eq!(
            lc.begin_transfer_copy(
                &secondary,
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::BeginTransferCopy,
                    at(200),
                ),
                &ready(&f, f.member, at(200)),
                at(200),
            ),
            Err(LifecycleError::NotAuthorized)
        );
        begin_copy_with(
            &mut lc,
            &f,
            f.member,
            &ready(&f, f.member, at(210)),
            at(210),
        )
        .unwrap();
        let operation = op();
        let mut secondary = snap(&f, &lc, f.member);
        secondary.device = DeviceState::Active(DeviceContext::Secondary);
        assert_eq!(
            lc.commit_transfer(
                &secondary,
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::CommitTransfer,
                    at(300),
                ),
                &copy_complete(&f, tid, 500, at(300)),
                &capacity(&f, f.member, 500, 1000, at(300)),
                &ownership(&f, f.member, 0, 1, at(300)),
                at(300),
            ),
            Err(LifecycleError::NotAuthorized)
        );
        assert_eq!(lc.owner(), f.owner);
    }

    #[test]
    fn security_poc_two_rehydrates_same_record_share_generation_cas_fence() {
        // Domain thuần không tự nguyên tử: hai bản dựng lại từ cùng bản ghi
        // đều commit được trong bộ nhớ và phát cùng hiệu ứng. Hàng rào duy
        // nhất là generation/policy/epoch bằng nhau để tầng gọi CAS trong
        // cùng giao dịch và chỉ thực thi hiệu ứng của bản thắng CAS.
        let f = fx();
        let (lc, tid) = to_copying(&f);
        let binding = expected(&lc);
        let mut first = SpaceLifecycle::rehydrate(lc.to_record(), &binding, at(300)).unwrap();
        let mut second = SpaceLifecycle::rehydrate(lc.to_record(), &binding, at(300)).unwrap();
        assert_eq!(first.generation(), second.generation());
        let fx1 = effects(
            commit_with(
                &mut first,
                &f,
                f.member,
                &copy_complete(&f, tid, 500, at(300)),
                &capacity(&f, f.member, 500, 1000, at(300)),
                0,
                1,
                at(300),
            )
            .unwrap(),
        );
        let fx2 = effects(
            commit_with(
                &mut second,
                &f,
                f.member,
                &copy_complete(&f, tid, 500, at(300)),
                &capacity(&f, f.member, 500, 1000, at(300)),
                0,
                1,
                at(300),
            )
            .unwrap(),
        );
        assert!(has(
            &fx1,
            LifecycleEffect::DeleteSourceAfterTransfer { transfer_id: tid }
        ));
        assert!(has(
            &fx2,
            LifecycleEffect::DeleteSourceAfterTransfer { transfer_id: tid }
        ));
        assert_eq!(first.generation(), second.generation());
        assert_eq!(first.policy_version(), second.policy_version());
        assert_eq!(first.epoch(), second.epoch());
    }

    #[test]
    fn security_poc_provider_source_evidence_binding_and_quota_only_at_deleted() {
        let f = fx();
        let mut lc = agg(&f, DeleteMode::Immediate);
        let operation = op();
        lc.request_delete(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::DeleteSpace,
                at(100),
            ),
            at(100),
        )
        .unwrap();
        let fx1 = effects(
            lc.confirm_provider_deletion(
                &provider_ev(&f, 100, 40, ProviderDeletionOutcome::Progress, at(110)),
                at(110),
            )
            .unwrap(),
        );
        assert!(!has(&fx1, LifecycleEffect::ReleaseQuota));
        assert!(!has(&fx1, LifecycleEffect::DeleteAuditLog));
        // Bằng chứng provider của space khác và deleted vượt total đều bị
        // từ chối, không thành Deleted giả.
        let mut wrong_space = provider_ev(&f, 100, 100, ProviderDeletionOutcome::Complete, at(120));
        wrong_space.space_id = SpaceId::new();
        assert_eq!(
            lc.confirm_provider_deletion(&wrong_space, at(120)),
            Err(LifecycleError::EvidenceMismatch)
        );
        assert_eq!(
            lc.confirm_provider_deletion(
                &provider_ev(&f, 100, 101, ProviderDeletionOutcome::Complete, at(120)),
                at(120),
            ),
            Err(LifecycleError::EvidenceMismatch)
        );
        assert!(matches!(
            lc.phase(),
            LifecyclePhase::DeletePendingProvider { .. }
        ));
        let fx2 = effects(
            lc.confirm_provider_deletion(
                &provider_ev(&f, 100, 100, ProviderDeletionOutcome::Complete, at(130)),
                at(130),
            )
            .unwrap(),
        );
        assert!(has(&fx2, LifecycleEffect::ReleaseQuota));
        assert!(has(&fx2, LifecycleEffect::DeleteAuditLog));

        // Xóa nguồn: tráo space/transfer và Unknown đều không gỡ nghĩa vụ.
        let (mut lc, tid) = closure_committed(&f);
        let mut wrong_space = source_ev(&f, tid, SourceDeletionOutcome::Complete, at(400));
        wrong_space.space_id = SpaceId::new();
        assert_eq!(
            lc.confirm_source_deletion(&wrong_space, at(400)),
            Err(LifecycleError::EvidenceMismatch)
        );
        assert_eq!(
            lc.confirm_source_deletion(
                &source_ev(
                    &f,
                    TransferId::new(),
                    SourceDeletionOutcome::Complete,
                    at(400)
                ),
                at(400),
            ),
            Err(LifecycleError::EvidenceMismatch)
        );
        assert_eq!(
            lc.confirm_source_deletion(
                &source_ev(&f, tid, SourceDeletionOutcome::Unknown, at(400)),
                at(400),
            ),
            Err(LifecycleError::EvidenceMismatch)
        );
        assert!(lc.pending_source_deletion().is_some());
        assert_eq!(lc.retained_tokens().len(), 1);
    }

    #[test]
    fn security_poc_debug_public_code_do_not_leak_ids_or_reasons() {
        let f = fx();
        let lc = agg(&f, DeleteMode::Recovery24h);
        let snapshot = snap(&f, &lc, f.owner);
        let operation = op();
        let evidence = ev(
            &f,
            f.owner,
            operation,
            SensitiveOperationKind::DeleteSpace,
            at(100),
        );
        let effect = LifecycleEffect::RetainToken {
            former_owner: f.owner,
            until: at(1000),
            purpose: RetainedTokenPurpose::ProviderDeletion,
        };
        for rendered in [
            format!("{lc:?}"),
            format!("{:?}", lc.to_record()),
            format!("{snapshot:?}"),
            format!("{evidence:?}"),
            format!("{effect:?}"),
            format!("{:?}", LifecycleError::NotAuthorized),
        ] {
            assert!(
                !rendered.contains(&f.owner.as_uuid().to_string()),
                "{rendered}"
            );
            assert!(
                !rendered.contains(&f.member.as_uuid().to_string()),
                "{rendered}"
            );
            assert!(
                !rendered.contains(&f.space.as_uuid().to_string()),
                "{rendered}"
            );
        }
        let codes: Vec<&str> = [
            LifecycleError::ClockRollback,
            LifecycleError::OperationConflict,
            LifecycleError::SnapshotMismatch,
            LifecycleError::NotAuthorized,
            LifecycleError::EvidenceMismatch,
            LifecycleError::InvalidPhase,
            LifecycleError::DeadlinePassed,
            LifecycleError::InvalidRecord,
            LifecycleError::CopyIncomplete,
        ]
        .iter()
        .map(|error| error.public_code())
        .collect();
        assert!(codes.iter().all(|code| *code == codes[0]));
    }

    #[test]
    fn security_poc_rehydrate_rejects_long_deadlines_and_stale_snapshot_fences() {
        let f = fx();
        // Hold kéo dài thêm 1 giây trong bản ghi: từ chối.
        let lc = to_hold(&f);
        let binding = expected(&lc);
        let record = rebuild(
            &lc,
            LifecyclePhase::RecoveryHold {
                cause: DeleteCause::Requested,
                requested_by: DeleteRequester::Member,
                requested_at: at(100),
                deadline: at(101 + RECOVERY_HOLD_SECS),
                member_present_at_request: true,
            },
            None,
            false,
            None,
            None,
            Vec::new(),
            lc.generation(),
            lc.to_record().last_operation(),
        );
        assert_eq!(
            SpaceLifecycle::rehydrate(record, &binding, at(200)).err(),
            Some(LifecycleError::InvalidRecord)
        );
        // Deadline chờ chuyển chủ do đóng tài khoản kéo dài: từ chối.
        let (lc, _tid) = to_closure_pending(&f);
        let binding = expected(&lc);
        let LifecyclePhase::TransferPendingClosure { transfer, .. } = lc.phase() else {
            panic!("closure pending");
        };
        let record = rebuild(
            &lc,
            LifecyclePhase::TransferPendingClosure {
                transfer,
                deadline: at(101 + ACCOUNT_CLOSURE_TRANSFER_SECS),
            },
            None,
            false,
            None,
            None,
            lc.retained_tokens().to_vec(),
            lc.generation(),
            lc.to_record().last_operation(),
        );
        assert_eq!(
            SpaceLifecycle::rehydrate(record, &binding, at(200)).err(),
            Some(LifecycleError::InvalidRecord)
        );
        // Ảnh chụp cũ (policy/epoch trước khi trôi) không cấp quyền và
        // không mutation được: snapshot rollback bị hàng rào chặn.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let stale = snap(&f, &lc, f.owner);
        let operation = op();
        lc.request_delete(
            &snap(&f, &lc, f.member),
            operation,
            &ev(
                &f,
                f.member,
                operation,
                SensitiveOperationKind::DeleteSpace,
                at(100),
            ),
            at(100),
        )
        .unwrap();
        assert!(!lc.authorize_action(&stale, Action::Recover, at(200)));
        let operation = op();
        assert_eq!(
            lc.recover(
                &stale,
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::Recover,
                    at(200),
                ),
                at(200),
            ),
            Err(LifecycleError::SnapshotMismatch)
        );
    }

    #[test]
    fn security_poc_provider_total_shrink_must_not_erase_undeleted_remainder() {
        // BLOCK: provider đã ghi tổng 100, mới xóa 10 và báo lỗi vĩnh
        // viễn. Bằng chứng sau tự thu tổng xuống 10 rồi Complete không
        // được biến 90 chưa xóa thành Deleted (giải phóng quota, xóa
        // nhật ký, hủy token) — AC-11/AC-16/AC-41 cấm báo xóa hoàn tất
        // khi chưa xác nhận từng mục.
        let f = fx();
        let mut lc = agg(&f, DeleteMode::Immediate);
        let operation = op();
        lc.request_delete(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::DeleteSpace,
                at(100),
            ),
            at(100),
        )
        .unwrap();
        lc.confirm_provider_deletion(
            &provider_ev(
                &f,
                100,
                10,
                ProviderDeletionOutcome::DefinitiveFailure,
                at(110),
            ),
            at(110),
        )
        .unwrap();
        assert!(
            lc.confirm_provider_deletion(
                &provider_ev(&f, 10, 10, ProviderDeletionOutcome::Complete, at(120)),
                at(120),
            )
            .is_err(),
            "thu tổng xuống bằng phần đã xóa không được thành Deleted"
        );
        assert!(matches!(
            lc.phase(),
            LifecyclePhase::DeletePendingProvider { .. }
        ));
    }

    #[test]
    fn security_poc_transfer_id_reuse_must_not_brick_rehydrate() {
        // BLOCK: dùng lại TransferId của lần chuyển vừa xác nhận xóa
        // nguồn cho lần chuyển kế tiếp. Commit xong pending trùng
        // last_source_deletion_confirmed nên bản ghi tự sinh không
        // rehydrate được nữa — space kẹt, nghĩa vụ xóa nguồn không xác
        // nhận qua đường lưu trữ được.
        let f = fx();
        let (mut lc, tid) = to_copying(&f);
        commit_with(
            &mut lc,
            &f,
            f.member,
            &copy_complete(&f, tid, 500, at(300)),
            &capacity(&f, f.member, 500, 1000, at(300)),
            0,
            1,
            at(300),
        )
        .unwrap();
        lc.confirm_source_deletion(
            &source_ev(&f, tid, SourceDeletionOutcome::Complete, at(310)),
            at(310),
        )
        .unwrap();
        lc.observe_member_joined(op(), account(3), at(320)).unwrap();
        let operation = op();
        assert!(
            lc.request_transfer(
                &snap(&f, &lc, f.member),
                operation,
                tid,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::TransferOwnership,
                    at(330),
                ),
                at(330),
            )
            .is_err(),
            "TransferId đã xác nhận xóa nguồn không được dùng lại"
        );
    }

    #[test]
    fn security_poc_replay_requires_valid_snapshot_and_evidence() {
        // BLOCK: thử lại commit với ảnh chụp tài khoản đã đóng/thiết bị
        // thu hồi/hàng rào cũ và bằng chứng xác thực lại tráo chủ thể,
        // sai loại, hết cửa sổ, bản chép đích ngắt — không được nhận
        // AlreadyApplied như một lần commit nhạy cảm thành công
        // (§4.4/TM-004: thao tác nhạy cảm cần thiết bị tin cậy + xác
        // thực lại; kết cục thành công không được cấp cho phiên đã mất
        // thẩm quyền chỉ vì biết operation_id + tham số).
        let f = fx();
        let (mut lc, tid) = to_copying(&f);
        let operation = op();
        lc.commit_transfer(
            &snap(&f, &lc, f.member),
            operation,
            &ev(
                &f,
                f.member,
                operation,
                SensitiveOperationKind::CommitTransfer,
                at(300),
            ),
            &copy_complete(&f, tid, 500, at(300)),
            &capacity(&f, f.member, 500, 1000, at(300)),
            &ownership(&f, f.member, 0, 1, at(300)),
            at(300),
        )
        .unwrap();
        let mut snapshot = snap(&f, &lc, f.member);
        snapshot.account = AccountState::Inactive;
        snapshot.device = DeviceState::Revoked;
        snapshot.expected_owner = f.owner;
        snapshot.epoch = Epoch::INITIAL;
        let mut evidence = ev(
            &f,
            f.owner,
            operation,
            SensitiveOperationKind::DeleteSpace,
            at(10),
        );
        evidence.valid_until = at(20);
        let verification = CopyVerification::Complete {
            space_id: f.space,
            transfer_id: tid,
            total: ByteCount::new(500),
            verified: ByteCount::new(0),
            destination_still_connected: false,
            observed_at: at(0),
            valid_until: at(20),
        };
        assert!(
            lc.commit_transfer(
                &snapshot,
                operation,
                &evidence,
                &verification,
                &capacity(&f, f.owner, 500, 1000, at(400)),
                &ownership(&f, f.owner, 0, 1, at(400)),
                at(400),
            )
            .is_err(),
            "replay không thẩm quyền không được nhận kết cục thành công"
        );
    }

    #[test]
    fn security_poc_no_change_change_mode_requires_reauth_evidence() {
        // BLOCK: đổi chế độ xóa về cùng chế độ ghi NoChange (tăng
        // generation, tiến mốc quan sát, ghi đè thao tác cuối cho
        // idempotency) mà không kiểm bằng chứng xác thực lại — phiên
        // chỉ có ảnh chụp chủ/thiết bị chính, bằng chứng tráo chủ thể
        // và hết cửa sổ vẫn ghi được trạng thái.
        let f = fx();
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let generation = lc.generation();
        let operation = op();
        let mut evidence = ev(
            &f,
            f.member,
            operation,
            SensitiveOperationKind::DeleteSpace,
            at(10),
        );
        evidence.valid_until = at(20);
        assert!(
            lc.change_delete_mode(
                &snap(&f, &lc, f.owner),
                operation,
                &evidence,
                DeleteMode::Recovery24h,
                at(100),
            )
            .is_err(),
            "NoChange thao tác nhạy cảm vẫn phải kiểm xác thực lại"
        );
        assert_eq!(lc.generation(), generation);
        assert!(lc.to_record().last_operation().is_none());
    }

    #[test]
    fn security_poc_no_change_cloud_lock_requires_valid_evidence() {
        // BLOCK: đặt lại khóa cloud khi đã khóa ghi NoChange mà không
        // kiểm bằng chứng — bằng chứng space khác, chủ khác, trạng thái
        // Unknown và hết cửa sổ vẫn ghi đè thao tác cuối/idempotency.
        let f = fx();
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        lc.set_cloud_quota_policy_lock(
            op(),
            &CloudPolicyEvidence {
                space_id: f.space,
                owner: f.owner,
                state: CloudPolicyState::Locked,
                observed_at: at(90),
                valid_until: at(990),
            },
            at(100),
        )
        .unwrap();
        let generation = lc.generation();
        assert!(
            lc.set_cloud_quota_policy_lock(
                op(),
                &CloudPolicyEvidence {
                    space_id: SpaceId::new(),
                    owner: f.member,
                    state: CloudPolicyState::Unknown,
                    observed_at: at(0),
                    valid_until: at(20),
                },
                at(200),
            )
            .is_err(),
            "NoChange hệ thống vẫn phải kiểm bằng chứng gắn space/chủ/trạng thái"
        );
        assert_eq!(lc.generation(), generation);
    }

    #[test]
    fn security_poc_rehydrate_rejects_unbounded_provider_token_until() {
        // BLOCK: token xóa provider trong bản ghi có until xa vô hạn
        // (vượt xa mốc giữ 30 ngày R9) vẫn rehydrate được — nghĩa vụ
        // giữ token sau đóng tài khoản bị kéo dài không bound ở domain.
        let f = fx();
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        lc.close_account_and_delete_space(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::CloseAccountDeleteSpace,
                at(100),
            ),
            at(100),
        )
        .unwrap();
        let binding = expected(&lc);
        let record = rebuild(
            &lc,
            lc.phase(),
            None,
            false,
            None,
            None,
            vec![RetainedToken {
                former_owner: f.owner,
                until: at(10_000_000_000),
                purpose: RetainedTokenPurpose::ProviderDeletion,
            }],
            lc.generation(),
            lc.to_record().last_operation(),
        );
        assert_eq!(
            SpaceLifecycle::rehydrate(record, &binding, at(200)).err(),
            Some(LifecycleError::InvalidRecord)
        );
    }

    #[test]
    fn security_poc_rehydrate_rejects_inconsistent_last_operation() {
        // BLOCK: bản ghi Open kèm thao tác cuối RequestDelete/Applied
        // là bất khả thi (xóa đã áp dụng không thể còn Open khi chưa có
        // thao tác nào khác ghi đè), nhưng rehydrate chấp nhận — yêu
        // cầu xóa thật dùng cùng operation_id sau đó nhận
        // AlreadyApplied và space không hề bị xóa.
        let f = fx();
        let lc = agg_solo(&f, DeleteMode::Recovery24h);
        let binding = expected(&lc);
        let record = rebuild(
            &lc,
            LifecyclePhase::Open,
            None,
            false,
            None,
            None,
            Vec::new(),
            1,
            Some(LastOperation {
                id: op(),
                kind: LifecycleOperationKind::RequestDelete,
                actor: Some(f.owner),
                parameters: OperationParameters::None,
                outcome: RecordedOutcome::Applied,
                resulting_policy_version: PolicyVersion::new(1),
            }),
        );
        assert_eq!(
            SpaceLifecycle::rehydrate(record, &binding, at(200)).err(),
            Some(LifecycleError::InvalidRecord)
        );
    }

    #[test]
    fn provider_progress_without_deleted_advance_keeps_definitive_flag() {
        let f = fx();
        let mut lc = agg(&f, DeleteMode::Immediate);
        let operation = op();
        lc.request_delete(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::DeleteSpace,
                at(10),
            ),
            at(10),
        )
        .unwrap();
        lc.confirm_provider_deletion(
            &provider_ev(
                &f,
                100,
                10,
                ProviderDeletionOutcome::DefinitiveFailure,
                at(20),
            ),
            at(20),
        )
        .unwrap();
        // Progress cùng tiến độ: NoChange, cờ vĩnh viễn giữ nguyên.
        assert_eq!(
            lc.confirm_provider_deletion(
                &provider_ev(&f, 100, 10, ProviderDeletionOutcome::Progress, at(30)),
                at(30),
            )
            .unwrap(),
            TransitionOutcome::NoChange
        );
        // Lỗi tạm thời cùng tiến độ không hạ cấp cờ vĩnh viễn.
        assert_eq!(
            lc.confirm_provider_deletion(
                &provider_ev(
                    &f,
                    100,
                    10,
                    ProviderDeletionOutcome::TemporaryFailure,
                    at(40),
                ),
                at(40),
            )
            .unwrap(),
            TransitionOutcome::NoChange
        );
        // Chỉ tăng tổng cũng chưa gỡ cờ; phần đã xóa tăng mới gỡ.
        lc.confirm_provider_deletion(
            &provider_ev(&f, 120, 10, ProviderDeletionOutcome::Progress, at(50)),
            at(50),
        )
        .unwrap();
        assert!(matches!(
            lc.phase(),
            LifecyclePhase::DeletePendingProvider {
                definitive_failure: true,
                ..
            }
        ));
        round_trip(&lc, at(55));
        lc.confirm_provider_deletion(
            &provider_ev(&f, 120, 11, ProviderDeletionOutcome::Progress, at(60)),
            at(60),
        )
        .unwrap();
        assert!(matches!(
            lc.phase(),
            LifecyclePhase::DeletePendingProvider {
                definitive_failure: false,
                ..
            }
        ));
    }

    #[test]
    fn source_confirm_distinguishes_two_closed_former_owners() {
        let f = fx();
        // Commit đóng tài khoản: pending nguồn + token nguồn của chủ cũ.
        let (mut lc, tid) = closure_committed(&f);
        // Chủ mới cũng đóng tài khoản chọn xóa trước khi nguồn xác nhận.
        let operation = op();
        lc.close_account_and_delete_space(
            &snap(&f, &lc, f.member),
            operation,
            &ev(
                &f,
                f.member,
                operation,
                SensitiveOperationKind::CloseAccountDeleteSpace,
                at(310),
            ),
            at(310),
        )
        .unwrap();
        round_trip(&lc, at(315));
        let fx1 = effects(
            lc.confirm_source_deletion(
                &source_ev(&f, tid, SourceDeletionOutcome::Complete, at(320)),
                at(320),
            )
            .unwrap(),
        );
        // Hai chủ cũ đã đóng khác nhau: hai đích email phân biệt được.
        assert!(has(
            &fx1,
            LifecycleEffect::Notify {
                target: NotifyTarget::FormerOwnerEmail(f.member),
                kind: LifecycleEventKind::SourceDeletionConfirmed,
            }
        ));
        assert!(has(
            &fx1,
            LifecycleEffect::Notify {
                target: NotifyTarget::FormerOwnerEmail(f.owner),
                kind: LifecycleEventKind::SourceDeletionConfirmed,
            }
        ));
        // Debug của đích mang định danh vẫn bị che.
        let rendered = format!("{:?}", NotifyTarget::FormerOwnerEmail(f.owner));
        assert!(!rendered.contains(&f.owner.as_uuid().to_string()));
    }

    #[test]
    fn lock_and_closure_effects_and_pending_source_authorize_narrowing() {
        let f = fx();
        // Đặt khóa bảo mật/cloud đều hủy lời mời đang chờ.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let fx1 = effects(lc.set_security_lock(op(), at(100)).unwrap());
        assert!(has(&fx1, LifecycleEffect::CancelInvites));
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let fx1 = effects(
            lc.set_cloud_quota_policy_lock(
                op(),
                &CloudPolicyEvidence {
                    space_id: f.space,
                    owner: f.owner,
                    state: CloudPolicyState::Locked,
                    observed_at: at(90),
                    valid_until: at(990),
                },
                at(100),
            )
            .unwrap(),
        );
        assert!(has(&fx1, LifecycleEffect::CancelInvites));
        // Bắt đầu chuyển chủ do đóng tài khoản phát xóa cache thiết bị.
        let (lc, _tid) = to_closure_pending(&f);
        assert!(matches!(
            lc.phase(),
            LifecyclePhase::TransferPendingClosure { .. }
        ));
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        let fx1 = effects(
            lc.begin_account_closure_transfer(
                &snap(&f, &lc, f.owner),
                operation,
                TransferId::new(),
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::AccountClosureTransfer,
                    at(100),
                ),
                at(100),
            )
            .unwrap(),
        );
        assert!(has(&fx1, LifecycleEffect::ClearDeviceCacheOnNextConnect));
        // Còn pending xóa nguồn thì authorize TransferOwnership là false
        // dù pha Open và trạng thái nền Active sau khi có thành viên mới
        // là không thể (join bị chặn) — xét ngay sau commit với chủ mới.
        let (lc, _tid) = closure_committed(&f);
        assert!(lc.pending_source_deletion().is_some());
        assert!(!lc.authorize_action(&snap(&f, &lc, f.member), Action::TransferOwnership, at(310)));
    }

    #[test]
    fn rehydrate_last_operation_survives_system_phase_evolution() {
        let f = fx();
        // Hết hạn ngừng quyền, yêu cầu xóa vào hold, quan sát hết hạn
        // lại ghi NoChange; observe_time + provider đưa tới Deleted và
        // xóa cờ hết hạn mà không ghi đè thao tác cuối.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let expiry = ExpiryEvidence {
            space_id: f.space,
            deadline: at(50),
            behavior: ExpiryBehavior::CeaseAccess,
            observed_at: at(90),
            valid_until: at(990),
        };
        lc.observe_space_expiry(op(), &expiry, at(100)).unwrap();
        let operation = op();
        lc.request_delete(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::DeleteSpace,
                at(110),
            ),
            at(110),
        )
        .unwrap();
        assert_eq!(
            lc.observe_space_expiry(op(), &expiry, at(120)).unwrap(),
            TransitionOutcome::NoChange
        );
        round_trip(&lc, at(125));
        lc.observe_time(at(110 + RECOVERY_HOLD_SECS)).unwrap();
        round_trip(&lc, at(110 + RECOVERY_HOLD_SECS));
        lc.confirm_provider_deletion(
            &provider_ev(
                &f,
                10,
                10,
                ProviderDeletionOutcome::Complete,
                at(120 + RECOVERY_HOLD_SECS),
            ),
            at(120 + RECOVERY_HOLD_SECS),
        )
        .unwrap();
        assert!(matches!(lc.phase(), LifecyclePhase::Deleted { .. }));
        assert!(!lc.expired_awaiting_extension());
        round_trip(&lc, at(130 + RECOVERY_HOLD_SECS));
    }

    // ---- QA độc lập FR-14/FR-15: biên, ma trận, idempotency, rehydrate ----

    fn qa_cloud(
        f: &Fx,
        owner: AccountId,
        state: CloudPolicyState,
        now: UnixSeconds,
    ) -> CloudPolicyEvidence {
        let (observed_at, valid_until) = window(now);
        CloudPolicyEvidence {
            space_id: f.space,
            owner,
            state,
            observed_at,
            valid_until,
        }
    }

    fn qa_within(
        f: &Fx,
        owner: AccountId,
        owned: u32,
        max_owned: u32,
        used: u64,
        limit: u64,
        now: UnixSeconds,
    ) -> WithinLimitEvidence {
        let (observed_at, valid_until) = window(now);
        WithinLimitEvidence {
            space_id: f.space,
            owner,
            owned_spaces: owned,
            max_owned_spaces: max_owned,
            used: ByteCount::new(used),
            limit: ByteCount::new(limit),
            observed_at,
            valid_until,
        }
    }

    fn qa_expiry(
        f: &Fx,
        deadline: UnixSeconds,
        behavior: ExpiryBehavior,
        now: UnixSeconds,
    ) -> ExpiryEvidence {
        let (observed_at, valid_until) = window(now);
        ExpiryEvidence {
            space_id: f.space,
            deadline,
            behavior,
            observed_at,
            valid_until,
        }
    }

    fn qa_snap_dev(
        f: &Fx,
        lc: &SpaceLifecycle,
        actor: AccountId,
        device: DeviceState,
    ) -> LifecycleSnapshot {
        let mut snapshot = snap(f, lc, actor);
        snapshot.device = device;
        snapshot
    }

    fn qa_secondary() -> DeviceState {
        DeviceState::Active(DeviceContext::Secondary)
    }

    fn qa_to_provider(f: &Fx) -> SpaceLifecycle {
        let mut lc = agg(f, DeleteMode::Immediate);
        let operation = op();
        lc.request_delete(
            &snap(f, &lc, f.owner),
            operation,
            &ev(
                f,
                f.owner,
                operation,
                SensitiveOperationKind::DeleteSpace,
                at(100),
            ),
            at(100),
        )
        .unwrap();
        lc
    }

    fn qa_to_deleted(f: &Fx) -> SpaceLifecycle {
        let mut lc = qa_to_provider(f);
        lc.confirm_provider_deletion(
            &provider_ev(f, 10, 10, ProviderDeletionOutcome::Complete, at(200)),
            at(200),
        )
        .unwrap();
        lc
    }

    fn qa_to_closure_copying(f: &Fx) -> (SpaceLifecycle, TransferId) {
        let (mut lc, tid) = to_closure_pending(f);
        begin_copy_with(&mut lc, f, f.member, &ready(f, f.member, at(200)), at(200)).unwrap();
        (lc, tid)
    }

    /// Commit vượt hạn mức (sở hữu) ở at(300): chủ mới = f.member, chưa
    /// thành viên, pending xóa nguồn, resolve_by = at(300 + 7 ngày).
    fn qa_over_limit(f: &Fx) -> (SpaceLifecycle, TransferId) {
        let (mut lc, tid) = to_copying(f);
        commit_with(
            &mut lc,
            f,
            f.member,
            &copy_complete(f, tid, 500, at(300)),
            &capacity(f, f.member, 500, 1000, at(300)),
            1,
            1,
            at(300),
        )
        .unwrap();
        (lc, tid)
    }

    fn qa_expired(f: &Fx) -> SpaceLifecycle {
        let mut lc = agg(f, DeleteMode::Recovery24h);
        lc.observe_space_expiry(
            op(),
            &qa_expiry(f, at(1000), ExpiryBehavior::CeaseAccess, at(1000)),
            at(1000),
        )
        .unwrap();
        lc
    }

    fn qa_count(effects: &[LifecycleEffect], needle: LifecycleEffect) -> usize {
        effects.iter().filter(|effect| **effect == needle).count()
    }

    fn qa_assert_no_deleted_only_effects(effects: &[LifecycleEffect]) {
        assert_eq!(qa_count(effects, LifecycleEffect::ReleaseQuota), 0);
        assert_eq!(qa_count(effects, LifecycleEffect::DeleteAuditLog), 0);
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum QaPhase {
        Open,
        OpenSolo,
        Waiting,
        CopyVoluntary,
        ClosurePending,
        CopyClosure,
        Hold,
        Provider,
        Deleted,
    }

    fn qa_phase(f: &Fx, phase: QaPhase) -> (SpaceLifecycle, Option<TransferId>) {
        match phase {
            QaPhase::Open => (agg(f, DeleteMode::Recovery24h), None),
            QaPhase::OpenSolo => (agg_solo(f, DeleteMode::Recovery24h), None),
            QaPhase::Waiting => {
                let (lc, tid) = to_waiting(f);
                (lc, Some(tid))
            }
            QaPhase::CopyVoluntary => {
                let (lc, tid) = to_copying(f);
                (lc, Some(tid))
            }
            QaPhase::ClosurePending => {
                let (lc, tid) = to_closure_pending(f);
                (lc, Some(tid))
            }
            QaPhase::CopyClosure => {
                let (lc, tid) = qa_to_closure_copying(f);
                (lc, Some(tid))
            }
            QaPhase::Hold => (to_hold(f), None),
            QaPhase::Provider => (qa_to_provider(f), None),
            QaPhase::Deleted => (qa_to_deleted(f), None),
        }
    }

    const QA_PHASES: [QaPhase; 9] = [
        QaPhase::Open,
        QaPhase::OpenSolo,
        QaPhase::Waiting,
        QaPhase::CopyVoluntary,
        QaPhase::ClosurePending,
        QaPhase::CopyClosure,
        QaPhase::Hold,
        QaPhase::Provider,
        QaPhase::Deleted,
    ];

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum QaOp {
        Delete,
        Recover,
        TransferRequest,
        CancelTransfer,
        BeginCopy,
        Commit,
        CloseDelete,
        ClosureBegin,
        SetSecurity,
        ClearSecurity,
        SetCloud,
        ClearCloudSystem,
        ClearCloudOwner,
        ExpiryCease,
        ExpiryDelete,
        Extend,
        Resolve,
        Join,
        Departure,
        ChangeMode,
        ObserveTime,
        ProviderComplete,
        SourceComplete,
    }

    const QA_OPS: [QaOp; 23] = [
        QaOp::Delete,
        QaOp::Recover,
        QaOp::TransferRequest,
        QaOp::CancelTransfer,
        QaOp::BeginCopy,
        QaOp::Commit,
        QaOp::CloseDelete,
        QaOp::ClosureBegin,
        QaOp::SetSecurity,
        QaOp::ClearSecurity,
        QaOp::SetCloud,
        QaOp::ClearCloudSystem,
        QaOp::ClearCloudOwner,
        QaOp::ExpiryCease,
        QaOp::ExpiryDelete,
        QaOp::Extend,
        QaOp::Resolve,
        QaOp::Join,
        QaOp::Departure,
        QaOp::ChangeMode,
        QaOp::ObserveTime,
        QaOp::ProviderComplete,
        QaOp::SourceComplete,
    ];

    fn qa_op_is_system(op_kind: QaOp) -> bool {
        matches!(
            op_kind,
            QaOp::SetSecurity
                | QaOp::SetCloud
                | QaOp::ClearCloudSystem
                | QaOp::ExpiryCease
                | QaOp::ExpiryDelete
                | QaOp::Join
                | QaOp::Departure
                | QaOp::ObserveTime
                | QaOp::ProviderComplete
                | QaOp::SourceComplete
        )
    }

    /// Thử một thao tác ở at(1000) (trước mọi deadline của pha dựng sẵn).
    fn qa_attempt(
        f: &Fx,
        lc: &mut SpaceLifecycle,
        tid: Option<TransferId>,
        op_kind: QaOp,
        actor: AccountId,
        device: DeviceState,
    ) -> Result<TransitionOutcome, LifecycleError> {
        qa_attempt_at(f, lc, tid, op_kind, actor, device, at(1000))
    }

    #[allow(clippy::too_many_arguments)]
    fn qa_attempt_at(
        f: &Fx,
        lc: &mut SpaceLifecycle,
        tid: Option<TransferId>,
        op_kind: QaOp,
        actor: AccountId,
        device: DeviceState,
        now: UnixSeconds,
    ) -> Result<TransitionOutcome, LifecycleError> {
        let operation = op();
        let snapshot = qa_snap_dev(f, lc, actor, device);
        let tid = tid.unwrap_or_else(TransferId::new);
        match op_kind {
            QaOp::Delete => lc.request_delete(
                &snapshot,
                operation,
                &ev(
                    f,
                    actor,
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    now,
                ),
                now,
            ),
            QaOp::Recover => lc.recover(
                &snapshot,
                operation,
                &ev(f, actor, operation, SensitiveOperationKind::Recover, now),
                now,
            ),
            QaOp::TransferRequest => lc.request_transfer(
                &snapshot,
                operation,
                TransferId::new(),
                &ev(
                    f,
                    actor,
                    operation,
                    SensitiveOperationKind::TransferOwnership,
                    now,
                ),
                now,
            ),
            QaOp::CancelTransfer => lc.cancel_transfer(&snapshot, operation, now),
            QaOp::BeginCopy => lc.begin_transfer_copy(
                &snapshot,
                operation,
                &ev(
                    f,
                    actor,
                    operation,
                    SensitiveOperationKind::BeginTransferCopy,
                    now,
                ),
                &ready(f, actor, now),
                now,
            ),
            QaOp::Commit => lc.commit_transfer(
                &snapshot,
                operation,
                &ev(
                    f,
                    actor,
                    operation,
                    SensitiveOperationKind::CommitTransfer,
                    now,
                ),
                &copy_complete(f, tid, 500, now),
                &capacity(f, actor, 500, 1000, now),
                &ownership(f, actor, 0, 1, now),
                now,
            ),
            QaOp::CloseDelete => lc.close_account_and_delete_space(
                &snapshot,
                operation,
                &ev(
                    f,
                    actor,
                    operation,
                    SensitiveOperationKind::CloseAccountDeleteSpace,
                    now,
                ),
                now,
            ),
            QaOp::ClosureBegin => lc.begin_account_closure_transfer(
                &snapshot,
                operation,
                TransferId::new(),
                &ev(
                    f,
                    actor,
                    operation,
                    SensitiveOperationKind::AccountClosureTransfer,
                    now,
                ),
                now,
            ),
            QaOp::SetSecurity => lc.set_security_lock(operation, now),
            QaOp::ClearSecurity => lc.clear_security_lock(
                &snapshot,
                operation,
                &ev(
                    f,
                    actor,
                    operation,
                    SensitiveOperationKind::ClearSecurityLock,
                    now,
                ),
                now,
            ),
            QaOp::SetCloud => lc.set_cloud_quota_policy_lock(
                operation,
                &qa_cloud(f, lc.owner(), CloudPolicyState::Locked, now),
                now,
            ),
            QaOp::ClearCloudSystem => lc.clear_cloud_quota_policy_lock_by_system(
                operation,
                &qa_cloud(f, lc.owner(), CloudPolicyState::Restored, now),
                now,
            ),
            QaOp::ClearCloudOwner => lc.clear_cloud_quota_policy_lock_by_owner(
                &snapshot,
                operation,
                &ev(
                    f,
                    actor,
                    operation,
                    SensitiveOperationKind::ClearCloudLock,
                    now,
                ),
                &qa_cloud(f, lc.owner(), CloudPolicyState::Restored, now),
                now,
            ),
            QaOp::ExpiryCease => lc.observe_space_expiry(
                operation,
                &qa_expiry(f, now, ExpiryBehavior::CeaseAccess, now),
                now,
            ),
            QaOp::ExpiryDelete => lc.observe_space_expiry(
                operation,
                &qa_expiry(f, now, ExpiryBehavior::DeleteSpace, now),
                now,
            ),
            QaOp::Extend => lc.extend_space(
                &snapshot,
                operation,
                &ev(
                    f,
                    actor,
                    operation,
                    SensitiveOperationKind::ExtendSpace,
                    now,
                ),
                at(2000),
                now,
            ),
            QaOp::Resolve => lc.resolve_over_limit(
                &snapshot,
                operation,
                &ev(
                    f,
                    actor,
                    operation,
                    SensitiveOperationKind::ResolveOverLimit,
                    now,
                ),
                &qa_within(f, lc.owner(), 0, 1, 0, 1000, now),
                now,
            ),
            QaOp::Join => lc.observe_member_joined(operation, account(3), now),
            QaOp::Departure => lc.observe_member_departure(operation, f.member, now),
            QaOp::ChangeMode => lc.change_delete_mode(
                &snapshot,
                operation,
                &ev(
                    f,
                    actor,
                    operation,
                    SensitiveOperationKind::ChangeDeleteMode,
                    now,
                ),
                DeleteMode::Immediate,
                now,
            ),
            QaOp::ObserveTime => lc.observe_time(now),
            QaOp::ProviderComplete => lc.confirm_provider_deletion(
                &provider_ev(f, 10, 10, ProviderDeletionOutcome::Complete, now),
                now,
            ),
            QaOp::SourceComplete => lc.confirm_source_deletion(
                &source_ev(f, tid, SourceDeletionOutcome::Complete, now),
                now,
            ),
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum QaExpect {
        Applied,
        NoChange,
        Err(LifecycleError),
    }

    fn qa_expected(phase: QaPhase, op_kind: QaOp, actor_is_owner: bool) -> QaExpect {
        use LifecycleError as E;
        use QaExpect as X;
        use QaOp as O;
        use QaPhase as P;
        let applied = X::Applied;
        let no_change = X::NoChange;
        let invalid = X::Err(E::InvalidPhase);
        let denied = X::Err(E::NotAuthorized);
        match op_kind {
            O::Delete => match phase {
                P::Open | P::OpenSolo | P::Waiting | P::CopyVoluntary => applied,
                _ => invalid,
            },
            O::Recover => match (phase, actor_is_owner) {
                (P::Hold, true) => applied,
                (P::Hold, false) => denied,
                _ => invalid,
            },
            O::TransferRequest | O::ClosureBegin => match (phase, actor_is_owner) {
                (P::Open, true) => applied,
                _ => invalid,
            },
            O::CancelTransfer => match (phase, actor_is_owner) {
                (P::Waiting | P::CopyVoluntary, true) => applied,
                (_, true) => invalid,
                (_, false) => denied,
            },
            O::BeginCopy => match (phase, actor_is_owner) {
                (P::Waiting | P::ClosurePending, false) => applied,
                (P::Waiting | P::ClosurePending, true) => denied,
                _ => invalid,
            },
            O::Commit => match (phase, actor_is_owner) {
                (P::CopyVoluntary | P::CopyClosure, false) => applied,
                (P::CopyVoluntary | P::CopyClosure, true) => denied,
                _ => invalid,
            },
            O::CloseDelete => match (phase, actor_is_owner) {
                (
                    P::Open | P::OpenSolo | P::Waiting | P::CopyVoluntary | P::Hold | P::Provider,
                    true,
                ) => applied,
                (_, true) => invalid,
                (_, false) => denied,
            },
            O::SetSecurity | O::SetCloud => match phase {
                P::Provider | P::Deleted => invalid,
                _ => applied,
            },
            O::ClearSecurity | O::ClearCloudOwner => match (phase, actor_is_owner) {
                (P::Provider | P::Deleted, true) => invalid,
                (_, true) => no_change,
                (_, false) => denied,
            },
            O::ClearCloudSystem => match phase {
                P::Provider | P::Deleted => invalid,
                _ => no_change,
            },
            O::ExpiryCease | O::ExpiryDelete => match phase {
                P::Open | P::OpenSolo | P::Waiting | P::CopyVoluntary => applied,
                _ => invalid,
            },
            O::Extend => invalid,
            O::Resolve => match (phase, actor_is_owner) {
                (P::Provider | P::Deleted, true) => invalid,
                (_, true) => no_change,
                (_, false) => denied,
            },
            O::Join => match phase {
                P::OpenSolo => applied,
                _ => invalid,
            },
            O::Departure => match phase {
                P::OpenSolo | P::Deleted => invalid,
                _ => applied,
            },
            O::ChangeMode => match (phase, actor_is_owner) {
                (P::Open | P::OpenSolo | P::Waiting, true) => applied,
                (_, true) => invalid,
                (_, false) => denied,
            },
            O::ObserveTime => no_change,
            O::ProviderComplete => match phase {
                P::Provider => applied,
                P::Deleted => no_change,
                _ => invalid,
            },
            O::SourceComplete => invalid,
        }
    }

    #[test]
    fn qa_matrix_phase_actor_device_all_operations() {
        let f = fx();
        for phase in QA_PHASES {
            for op_kind in QA_OPS {
                for (actor, is_owner, is_outsider) in [
                    (f.owner, true, false),
                    (f.member, false, false),
                    (account(9), false, true),
                ] {
                    for secondary in [false, true] {
                        let (mut lc, tid) = qa_phase(&f, phase);
                        let device = if secondary {
                            qa_secondary()
                        } else {
                            DeviceState::Active(DeviceContext::Primary)
                        };
                        let generation = lc.generation();
                        let result = qa_attempt(&f, &mut lc, tid, op_kind, actor, device);
                        let member_absent = phase == QaPhase::OpenSolo && !is_owner;
                        let expected = if qa_op_is_system(op_kind) {
                            qa_expected(phase, op_kind, true)
                        } else if is_outsider || member_absent {
                            QaExpect::Err(LifecycleError::MembershipMismatch)
                        } else if secondary {
                            QaExpect::Err(LifecycleError::NotAuthorized)
                        } else {
                            qa_expected(phase, op_kind, is_owner)
                        };
                        let context = format!(
                            "phase={phase:?} op={op_kind:?} owner={is_owner} outsider={is_outsider} secondary={secondary}"
                        );
                        match expected {
                            QaExpect::Applied => {
                                let outcome = result.unwrap_or_else(|e| panic!("{context}: {e:?}"));
                                let fx1 = effects(outcome);
                                assert!(!fx1.is_empty(), "{context}");
                                if phase != QaPhase::Provider || op_kind != QaOp::ProviderComplete {
                                    qa_assert_no_deleted_only_effects(&fx1);
                                }
                                assert!(lc.generation() > generation, "{context}");
                            }
                            QaExpect::NoChange => {
                                assert_eq!(
                                    result.unwrap_or_else(|e| panic!("{context}: {e:?}")),
                                    TransitionOutcome::NoChange,
                                    "{context}"
                                );
                            }
                            QaExpect::Err(error) => {
                                assert_eq!(result.err(), Some(error), "{context}");
                                assert_eq!(
                                    lc.generation(),
                                    generation,
                                    "{context} mutated on error"
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn qa_deadline_boundaries_hold_closure_and_over_limit() {
        let f = fx();
        // Recovery hold: deadline-1 còn hold/khôi phục được, == deadline hết.
        let hold_deadline = at(100 + RECOVERY_HOLD_SECS);
        let mut lc = to_hold(&f);
        assert_eq!(
            lc.observe_time(UnixSeconds::new(hold_deadline.get() - 1))
                .unwrap(),
            TransitionOutcome::NoChange
        );
        assert!(matches!(lc.phase(), LifecyclePhase::RecoveryHold { .. }));
        let fx1 = effects(lc.observe_time(hold_deadline).unwrap());
        assert!(matches!(
            lc.phase(),
            LifecyclePhase::DeletePendingProvider { .. }
        ));
        assert_eq!(
            fx1,
            vec![
                LifecycleEffect::Audit(LifecycleEventKind::ProviderDeletionStarted),
                LifecycleEffect::Notify {
                    target: NotifyTarget::Owner,
                    kind: LifecycleEventKind::ProviderDeletionStarted,
                },
                LifecycleEffect::Notify {
                    target: NotifyTarget::Member,
                    kind: LifecycleEventKind::ProviderDeletionStarted,
                },
                LifecycleEffect::RevokeLeases,
                LifecycleEffect::BeginProviderDeletion,
                LifecycleEffect::ClearDeviceCacheOnNextConnect,
            ]
        );
        // Lặp observe sau timeout: NoChange, không phát lại BeginProviderDeletion.
        assert_eq!(
            lc.observe_time(UnixSeconds::new(hold_deadline.get() + 1))
                .unwrap(),
            TransitionOutcome::NoChange
        );

        for offset in [-1_i64, 0, 1] {
            let mut lc = to_hold(&f);
            let now = UnixSeconds::new(hold_deadline.get() + offset);
            let operation = op();
            let result = lc.recover(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(&f, f.owner, operation, SensitiveOperationKind::Recover, now),
                now,
            );
            if offset < 0 {
                assert!(matches!(result.unwrap(), TransitionOutcome::Applied { .. }));
            } else {
                assert_eq!(result.err(), Some(LifecycleError::DeadlinePassed));
                assert!(matches!(lc.phase(), LifecyclePhase::RecoveryHold { .. }));
            }
            // Yêu cầu xóa thứ hai không kéo dài hold ở cả hai phía deadline.
            let mut lc = to_hold(&f);
            let operation = op();
            assert_eq!(
                lc.request_delete(
                    &snap(&f, &lc, f.owner),
                    operation,
                    &ev(
                        &f,
                        f.owner,
                        operation,
                        SensitiveOperationKind::DeleteSpace,
                        now,
                    ),
                    now,
                )
                .err(),
                Some(LifecycleError::InvalidPhase)
            );
            let LifecyclePhase::RecoveryHold { deadline, .. } = lc.phase() else {
                panic!("still hold");
            };
            assert_eq!(deadline, hold_deadline);
        }

        // Chờ chuyển chủ đóng tài khoản: begin copy deadline-1 được, == bị chặn.
        let closure_deadline = at(100 + ACCOUNT_CLOSURE_TRANSFER_SECS);
        for offset in [-1_i64, 0, 1] {
            let (mut lc, _tid) = to_closure_pending(&f);
            let now = UnixSeconds::new(closure_deadline.get() + offset);
            let result = begin_copy_with(&mut lc, &f, f.member, &ready(&f, f.member, now), now);
            if offset < 0 {
                assert!(matches!(result.unwrap(), TransitionOutcome::Applied { .. }));
            } else {
                assert_eq!(result.err(), Some(LifecycleError::DeadlinePassed));
            }
            let (mut lc, _tid) = to_closure_pending(&f);
            let outcome = lc.observe_time(now).unwrap();
            if offset < 0 {
                assert_eq!(outcome, TransitionOutcome::NoChange);
                assert!(matches!(
                    lc.phase(),
                    LifecyclePhase::TransferPendingClosure { .. }
                ));
            } else {
                assert!(matches!(outcome, TransitionOutcome::Applied { .. }));
                assert!(matches!(
                    lc.phase(),
                    LifecyclePhase::DeletePendingProvider {
                        cause: DeleteCause::TransferTimeout,
                        requested_by: DeleteRequester::System,
                        ..
                    }
                ));
            }
        }

        // Đang chép đóng tài khoản: commit deadline-1 được, == bị chặn,
        // observe == deadline timeout và hủy chép đúng một lần.
        for offset in [-1_i64, 0, 1] {
            let (mut lc, tid) = qa_to_closure_copying(&f);
            let now = UnixSeconds::new(closure_deadline.get() + offset);
            let result = commit_with(
                &mut lc,
                &f,
                f.member,
                &copy_complete(&f, tid, 500, now),
                &capacity(&f, f.member, 500, 1000, now),
                0,
                1,
                now,
            );
            if offset < 0 {
                assert!(matches!(result.unwrap(), TransitionOutcome::Applied { .. }));
                assert_eq!(lc.owner(), f.member);
            } else {
                assert_eq!(result.err(), Some(LifecycleError::DeadlinePassed));
                assert_eq!(lc.owner(), f.owner);
            }
        }
        let (mut lc, tid) = qa_to_closure_copying(&f);
        assert_eq!(
            lc.observe_time(UnixSeconds::new(closure_deadline.get() - 1))
                .unwrap(),
            TransitionOutcome::NoChange
        );
        let fx1 = effects(lc.observe_time(closure_deadline).unwrap());
        assert_eq!(
            qa_count(
                &fx1,
                LifecycleEffect::CancelCopyAndCleanupDestination { transfer_id: tid },
            ),
            1
        );
        assert_eq!(qa_count(&fx1, LifecycleEffect::BeginProviderDeletion), 1);
        qa_assert_no_deleted_only_effects(&fx1);

        // Vượt hạn mức: observe resolve_by-1 NoChange, == ghi quá hạn đúng
        // một lần; resolve trước/tại/sau 7 ngày đều gỡ được.
        let resolve_by = at(300 + OVER_LIMIT_RESOLVE_SECS);
        let (mut lc, _tid) = qa_over_limit(&f);
        assert_eq!(
            lc.observe_time(UnixSeconds::new(resolve_by.get() - 1))
                .unwrap(),
            TransitionOutcome::NoChange
        );
        assert!(!lc.over_limit().unwrap().overdue_noted);
        let fx1 = effects(lc.observe_time(resolve_by).unwrap());
        assert_eq!(
            fx1,
            vec![
                LifecycleEffect::Audit(LifecycleEventKind::OverLimitOverdue),
                LifecycleEffect::Notify {
                    target: NotifyTarget::Owner,
                    kind: LifecycleEventKind::OverLimitOverdue,
                },
            ]
        );
        assert!(lc.over_limit().unwrap().overdue_noted);
        assert_eq!(
            lc.effective_status(),
            Some(SpaceStatus::Locked(LockReason::CloudQuotaOrPolicy))
        );
        assert_eq!(
            lc.observe_time(UnixSeconds::new(resolve_by.get() + 86_400))
                .unwrap(),
            TransitionOutcome::NoChange
        );
        for offset in [-1_i64, 0, 1, 30 * 86_400] {
            let (mut lc, _tid) = qa_over_limit(&f);
            let now = UnixSeconds::new(resolve_by.get() + offset);
            if offset >= 0 {
                lc.observe_time(now).unwrap();
            }
            let operation = op();
            let outcome = lc
                .resolve_over_limit(
                    &snap(&f, &lc, f.member),
                    operation,
                    &ev(
                        &f,
                        f.member,
                        operation,
                        SensitiveOperationKind::ResolveOverLimit,
                        now,
                    ),
                    &qa_within(&f, f.member, 1, 1, 1000, 1000, now),
                    now,
                )
                .unwrap();
            assert!(matches!(outcome, TransitionOutcome::Applied { .. }));
            assert_eq!(lc.over_limit(), None);
        }
    }

    #[test]
    fn qa_evidence_window_every_evidence_type_boundaries() {
        let f = fx();
        // Cửa sổ [observed_at, valid_until): observed == now và
        // now == valid_until - 1 hợp lệ; now == valid_until và
        // observed == now + 1 bị từ chối. Kiểm từng loại bằng chứng.
        let windows = [
            (1000_i64, 1001_i64, true), // observed == now
            (999, 1001, true),          // now == valid_until - 1
            (999, 1000, false),         // now == valid_until
            (1001, 1100, false),        // observed trong tương lai
            (1000, 1000, false),        // cửa sổ rỗng
            (2000, 1000, false),        // cửa sổ ngược
        ];
        for (observed, valid_until, ok) in windows {
            let now = at(1000);
            // Sensitive (delete).
            let mut lc = agg(&f, DeleteMode::Recovery24h);
            let operation = op();
            let mut evidence = ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::DeleteSpace,
                now,
            );
            evidence.observed_at = at(observed);
            evidence.valid_until = at(valid_until);
            let result = lc.request_delete(&snap(&f, &lc, f.owner), operation, &evidence, now);
            assert_eq!(result.is_ok(), ok, "sensitive {observed} {valid_until}");
            if !ok {
                // Cửa sổ rỗng/ngược là độ dài không dương
                // (EvidenceWindowTooLong, xét trước độ tươi); còn lại
                // là ngoài cửa sổ hiệu lực.
                let expected = if valid_until <= observed {
                    LifecycleError::EvidenceWindowTooLong
                } else {
                    LifecycleError::EvidenceExpired
                };
                assert_eq!(result.err(), Some(expected));
            }
            // Readiness (begin copy).
            let (mut lc, _tid) = to_waiting(&f);
            let mut readiness = ready(&f, f.member, now);
            readiness.observed_at = at(observed);
            readiness.valid_until = at(valid_until);
            let result = begin_copy_with(&mut lc, &f, f.member, &readiness, now);
            assert_eq!(result.is_ok(), ok, "readiness {observed} {valid_until}");
            // Copy verification / capacity / ownership (commit): từng cái
            // một mang cửa sổ biên, hai cái còn lại hợp lệ rộng.
            for which in 0..3 {
                let (mut lc, tid) = to_copying(&f);
                let mut verification = copy_complete(&f, tid, 500, now);
                let mut capacity_ev = capacity(&f, f.member, 500, 1000, now);
                let mut ownership_ev = ownership(&f, f.member, 0, 1, now);
                match which {
                    0 => {
                        if let CopyVerification::Complete {
                            observed_at,
                            valid_until: until,
                            ..
                        } = &mut verification
                        {
                            *observed_at = at(observed);
                            *until = at(valid_until);
                        }
                    }
                    1 => {
                        capacity_ev.observed_at = at(observed);
                        capacity_ev.valid_until = at(valid_until);
                    }
                    _ => {
                        ownership_ev.observed_at = at(observed);
                        ownership_ev.valid_until = at(valid_until);
                    }
                }
                let operation = op();
                let result = lc.commit_transfer(
                    &snap(&f, &lc, f.member),
                    operation,
                    &ev(
                        &f,
                        f.member,
                        operation,
                        SensitiveOperationKind::CommitTransfer,
                        now,
                    ),
                    &verification,
                    &capacity_ev,
                    &ownership_ev,
                    now,
                );
                assert_eq!(
                    result.is_ok(),
                    ok,
                    "commit evidence {which} {observed} {valid_until}"
                );
            }
            // Provider.
            let mut lc = qa_to_provider(&f);
            let mut evidence = provider_ev(&f, 10, 5, ProviderDeletionOutcome::Progress, now);
            evidence.observed_at = at(observed);
            evidence.valid_until = at(valid_until);
            let result = lc.confirm_provider_deletion(&evidence, now);
            assert_eq!(result.is_ok(), ok, "provider {observed} {valid_until}");
            // Source deletion.
            let (mut lc, tid) = closure_committed(&f);
            let mut evidence = source_ev(&f, tid, SourceDeletionOutcome::Complete, now);
            evidence.observed_at = at(observed);
            evidence.valid_until = at(valid_until);
            let result = lc.confirm_source_deletion(&evidence, now);
            assert_eq!(result.is_ok(), ok, "source {observed} {valid_until}");
            // Expiry.
            let mut lc = agg(&f, DeleteMode::Recovery24h);
            let mut evidence = qa_expiry(&f, at(900), ExpiryBehavior::CeaseAccess, now);
            evidence.observed_at = at(observed);
            evidence.valid_until = at(valid_until);
            let result = lc.observe_space_expiry(op(), &evidence, now);
            assert_eq!(result.is_ok(), ok, "expiry {observed} {valid_until}");
            // Within-limit (resolve).
            let (mut lc, _tid) = qa_over_limit(&f);
            let operation = op();
            let mut within = qa_within(&f, f.member, 1, 1, 500, 1000, now);
            within.observed_at = at(observed);
            within.valid_until = at(valid_until);
            let result = lc.resolve_over_limit(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::ResolveOverLimit,
                    now,
                ),
                &within,
                now,
            );
            assert_eq!(result.is_ok(), ok, "within {observed} {valid_until}");
            // Cloud policy.
            let mut lc = agg(&f, DeleteMode::Recovery24h);
            let mut evidence = qa_cloud(&f, f.owner, CloudPolicyState::Locked, now);
            evidence.observed_at = at(observed);
            evidence.valid_until = at(valid_until);
            let result = lc.set_cloud_quota_policy_lock(op(), &evidence, now);
            assert_eq!(result.is_ok(), ok, "cloud {observed} {valid_until}");
        }
    }

    #[test]
    fn qa_negative_and_extreme_time_and_deadline_overflow() {
        let f = fx();
        // Thời gian âm: tạo, xóa hold, khôi phục, observe, authorize,
        // rehydrate đều không panic và deadline cộng đúng.
        let mut lc = SpaceLifecycle::new(
            f.space,
            f.owner,
            Some(f.member),
            DeleteMode::Recovery24h,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            UnixSeconds::new(-1_000_000),
        )
        .unwrap();
        let operation = op();
        let mut evidence = ev(
            &f,
            f.owner,
            operation,
            SensitiveOperationKind::DeleteSpace,
            UnixSeconds::new(-999_999),
        );
        evidence.observed_at = UnixSeconds::new(-999_999);
        evidence.valid_until = UnixSeconds::new(-999_699);
        lc.request_delete(
            &snap(&f, &lc, f.owner),
            operation,
            &evidence,
            UnixSeconds::new(-999_999),
        )
        .unwrap();
        let LifecyclePhase::RecoveryHold {
            requested_at,
            deadline,
            ..
        } = lc.phase()
        else {
            panic!("hold");
        };
        assert_eq!(requested_at, UnixSeconds::new(-999_999));
        assert_eq!(deadline, UnixSeconds::new(-999_999 + RECOVERY_HOLD_SECS));
        assert!(!lc.authorize_action(
            &snap(&f, &lc, f.owner),
            Action::Recover,
            UnixSeconds::new(-1_000_000)
        ));
        assert!(lc.authorize_action(
            &snap(&f, &lc, f.owner),
            Action::Recover,
            UnixSeconds::new(-999_998)
        ));
        let binding = expected(&lc);
        let restored =
            SpaceLifecycle::rehydrate(lc.to_record(), &binding, UnixSeconds::new(-999_998))
                .unwrap();
        assert_eq!(restored.phase(), lc.phase());
        assert_eq!(
            lc.observe_time(UnixSeconds::new(-1_000_000)).err(),
            Some(LifecycleError::ClockRollback)
        );

        // now == i64::MIN / MAX ở các đường không cộng deadline.
        let mut lc = SpaceLifecycle::new(
            f.space,
            f.owner,
            None,
            DeleteMode::Immediate,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            UnixSeconds::new(i64::MIN),
        )
        .unwrap();
        assert_eq!(
            lc.observe_time(UnixSeconds::new(i64::MIN)).unwrap(),
            TransitionOutcome::NoChange
        );
        assert_eq!(
            lc.observe_time(UnixSeconds::new(i64::MAX)).unwrap(),
            TransitionOutcome::NoChange
        );
        assert_eq!(lc.last_event_at(), UnixSeconds::new(i64::MAX));

        // Cộng deadline tràn: closure transfer (7 ngày), close-delete
        // (giữ token 30 ngày), commit vượt hạn mức (resolve_by 7 ngày)
        // đều Overflow và không đổi trạng thái.
        for (secs, closure) in [
            (ACCOUNT_CLOSURE_TRANSFER_SECS, true),
            (BACKGROUND_DELETION_RETENTION_SECS, false),
        ] {
            let start = UnixSeconds::new(i64::MAX - secs + 1);
            let mut lc = SpaceLifecycle::new(
                f.space,
                f.owner,
                Some(f.member),
                DeleteMode::Recovery24h,
                Epoch::INITIAL,
                PolicyVersion::new(1),
                start,
            )
            .unwrap();
            let operation = op();
            let kind = if closure {
                SensitiveOperationKind::AccountClosureTransfer
            } else {
                SensitiveOperationKind::CloseAccountDeleteSpace
            };
            let mut evidence = ev(&f, f.owner, operation, kind, start);
            evidence.observed_at = start;
            evidence.valid_until = UnixSeconds::new(start.get() + 300);
            let snapshot = snap(&f, &lc, f.owner);
            let result = if closure {
                lc.begin_account_closure_transfer(
                    &snapshot,
                    operation,
                    TransferId::new(),
                    &evidence,
                    start,
                )
            } else {
                lc.close_account_and_delete_space(&snapshot, operation, &evidence, start)
            };
            assert_eq!(result.err(), Some(LifecycleError::Overflow));
            assert_eq!(lc.phase(), LifecyclePhase::Open);
            assert!(lc.retained_tokens().is_empty());
            assert_eq!(lc.generation(), 0);
        }
        // Commit vượt hạn mức sát MAX: resolve_by tràn, chủ/pha giữ nguyên.
        let base = i64::MAX - 700_000;
        let mut lc = SpaceLifecycle::new(
            f.space,
            f.owner,
            Some(f.member),
            DeleteMode::Recovery24h,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            UnixSeconds::new(base),
        )
        .unwrap();
        let operation = op();
        let tid = TransferId::new();
        let mut evidence = ev(
            &f,
            f.owner,
            operation,
            SensitiveOperationKind::TransferOwnership,
            UnixSeconds::new(base),
        );
        evidence.observed_at = UnixSeconds::new(base);
        evidence.valid_until = UnixSeconds::new(base + 300);
        lc.request_transfer(
            &snap(&f, &lc, f.owner),
            operation,
            tid,
            &evidence,
            UnixSeconds::new(base),
        )
        .unwrap();
        let mut readiness = ready(&f, f.member, UnixSeconds::new(base + 10));
        readiness.observed_at = UnixSeconds::new(base + 10);
        readiness.valid_until = UnixSeconds::new(base + 910);
        let operation = op();
        let mut evidence = ev(
            &f,
            f.member,
            operation,
            SensitiveOperationKind::BeginTransferCopy,
            UnixSeconds::new(base + 10),
        );
        evidence.observed_at = UnixSeconds::new(base + 10);
        evidence.valid_until = UnixSeconds::new(base + 310);
        lc.begin_transfer_copy(
            &snap(&f, &lc, f.member),
            operation,
            &evidence,
            &readiness,
            UnixSeconds::new(base + 10),
        )
        .unwrap();
        let commit_now = UnixSeconds::new(i64::MAX - OVER_LIMIT_RESOLVE_SECS + 1);
        let operation = op();
        let mut evidence = ev(
            &f,
            f.member,
            operation,
            SensitiveOperationKind::CommitTransfer,
            commit_now,
        );
        evidence.observed_at = commit_now;
        evidence.valid_until = UnixSeconds::new(commit_now.get() + 300);
        let mut verification = copy_complete(&f, tid, 500, commit_now);
        if let CopyVerification::Complete {
            observed_at,
            valid_until,
            ..
        } = &mut verification
        {
            *observed_at = commit_now;
            *valid_until = UnixSeconds::new(commit_now.get() + 900);
        }
        let mut capacity_ev = capacity(&f, f.member, 500, 1000, commit_now);
        capacity_ev.observed_at = commit_now;
        capacity_ev.valid_until = UnixSeconds::new(commit_now.get() + 900);
        let mut ownership_ev = ownership(&f, f.member, 1, 1, commit_now);
        ownership_ev.observed_at = commit_now;
        ownership_ev.valid_until = UnixSeconds::new(commit_now.get() + 900);
        assert_eq!(
            lc.commit_transfer(
                &snap(&f, &lc, f.member),
                operation,
                &evidence,
                &verification,
                &capacity_ev,
                &ownership_ev,
                commit_now,
            )
            .err(),
            Some(LifecycleError::Overflow)
        );
        assert_eq!(lc.owner(), f.owner);
        assert!(matches!(lc.phase(), LifecyclePhase::TransferCopying { .. }));
        assert_eq!(lc.over_limit(), None);
        // Commit không vượt hạn mức tại cùng mốc vẫn được (không cộng deadline).
        ownership_ev.owned_spaces_before_transfer = 0;
        let operation = op();
        evidence.operation_id = operation;
        lc.commit_transfer(
            &snap(&f, &lc, f.member),
            operation,
            &evidence,
            &verification,
            &capacity_ev,
            &ownership_ev,
            commit_now,
        )
        .unwrap();
        assert_eq!(lc.owner(), f.member);

        // Extend tới i64::MAX và expiry deadline i64::MAX hợp lệ.
        let mut lc = qa_expired(&f);
        let operation = op();
        lc.extend_space(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::ExtendSpace,
                at(1001),
            ),
            UnixSeconds::new(i64::MAX),
            at(1001),
        )
        .unwrap();
        assert!(!lc.expired_awaiting_extension());
    }

    #[test]
    fn qa_clock_rollback_every_mutation_and_equal_now_allowed() {
        let f = fx();
        // Mọi mutation với now < last_event_at đều ClockRollback, kể cả
        // thao tác hệ thống/provider/source; authorize trả false.
        for phase in QA_PHASES {
            for op_kind in QA_OPS {
                let (mut lc, tid) = qa_phase(&f, phase);
                lc.observe_time(at(1000)).unwrap();
                let generation = lc.generation();
                let result = qa_attempt_at(
                    &f,
                    &mut lc,
                    tid,
                    op_kind,
                    f.owner,
                    DeviceState::Active(DeviceContext::Primary),
                    at(999),
                );
                assert_eq!(
                    result.err(),
                    Some(LifecycleError::ClockRollback),
                    "phase={phase:?} op={op_kind:?}"
                );
                assert_eq!(lc.generation(), generation);
            }
        }
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        lc.observe_time(at(1000)).unwrap();
        let rollback = at(999);
        let operation = op();
        assert_eq!(
            lc.request_delete(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    rollback,
                ),
                rollback,
            )
            .err(),
            Some(LifecycleError::ClockRollback)
        );
        assert_eq!(
            lc.set_security_lock(op(), rollback).err(),
            Some(LifecycleError::ClockRollback)
        );
        assert_eq!(
            lc.observe_member_joined(op(), account(3), rollback).err(),
            Some(LifecycleError::ClockRollback)
        );
        assert_eq!(
            lc.observe_member_departure(op(), f.member, rollback).err(),
            Some(LifecycleError::ClockRollback)
        );
        assert_eq!(
            lc.observe_space_expiry(
                op(),
                &qa_expiry(&f, rollback, ExpiryBehavior::CeaseAccess, rollback),
                rollback,
            )
            .err(),
            Some(LifecycleError::ClockRollback)
        );
        assert_eq!(
            lc.set_cloud_quota_policy_lock(
                op(),
                &qa_cloud(&f, f.owner, CloudPolicyState::Locked, rollback),
                rollback,
            )
            .err(),
            Some(LifecycleError::ClockRollback)
        );
        assert_eq!(
            lc.observe_time(rollback).err(),
            Some(LifecycleError::ClockRollback)
        );
        assert!(!lc.authorize_action(&snap(&f, &lc, f.owner), Action::View, rollback));
        // now == last_event_at được phép.
        lc.set_security_lock(op(), at(1000)).unwrap();
        assert!(lc.security_lock());

        let mut lc = qa_to_provider(&f);
        lc.observe_time(at(1000)).unwrap();
        assert_eq!(
            lc.confirm_provider_deletion(
                &provider_ev(&f, 10, 5, ProviderDeletionOutcome::Progress, rollback),
                rollback,
            )
            .err(),
            Some(LifecycleError::ClockRollback)
        );
        let (mut lc, tid) = closure_committed(&f);
        lc.observe_time(at(1000)).unwrap();
        assert_eq!(
            lc.confirm_source_deletion(
                &source_ev(&f, tid, SourceDeletionOutcome::Complete, rollback),
                rollback,
            )
            .err(),
            Some(LifecycleError::ClockRollback)
        );
        // Rollback thắng cả idempotency conflict/replay: thử lại thao tác
        // cuối với giờ lùi vẫn ClockRollback chứ không AlreadyApplied.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        lc.change_delete_mode(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::ChangeDeleteMode,
                at(1000),
            ),
            DeleteMode::Immediate,
            at(1000),
        )
        .unwrap();
        assert_eq!(
            lc.change_delete_mode(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ChangeDeleteMode,
                    rollback,
                ),
                DeleteMode::Immediate,
                rollback,
            )
            .err(),
            Some(LifecycleError::ClockRollback)
        );
    }

    #[test]
    fn qa_idempotency_fresh_retry_every_operation_kind() {
        let f = fx();
        // Mỗi loại thao tác: thử lại ngay sau với cùng id + tham số +
        // bằng chứng tươi + ảnh chụp hiện tại nhận kết cục đã ghi, không
        // hiệu ứng, không tăng generation/policy/epoch.
        macro_rules! retry_ok {
            ($lc:expr, $expected:expr, $call:expr) => {{
                let generation = $lc.generation();
                let policy = $lc.policy_version();
                let epoch = $lc.epoch();
                assert_eq!($call.unwrap(), $expected);
                assert_eq!($lc.generation(), generation);
                assert_eq!($lc.policy_version(), policy);
                assert_eq!($lc.epoch(), epoch);
            }};
        }
        let applied = TransitionOutcome::AlreadyApplied;

        // RequestDelete (thành viên yêu cầu để recover loại thành viên).
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        lc.request_delete(
            &snap(&f, &lc, f.member),
            operation,
            &ev(
                &f,
                f.member,
                operation,
                SensitiveOperationKind::DeleteSpace,
                at(100),
            ),
            at(100),
        )
        .unwrap();
        retry_ok!(
            lc,
            applied.clone(),
            lc.request_delete(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    at(200)
                ),
                at(200),
            )
        );
        // Recover (thành viên bị loại, ảnh chụp mới không còn thành viên).
        let operation = op();
        lc.recover(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::Recover,
                at(300),
            ),
            at(300),
        )
        .unwrap();
        retry_ok!(
            lc,
            applied.clone(),
            lc.recover(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::Recover,
                    at(400)
                ),
                at(400),
            )
        );
        // MemberJoined + MemberDeparted.
        let operation = op();
        lc.observe_member_joined(operation, account(3), at(500))
            .unwrap();
        retry_ok!(
            lc,
            applied.clone(),
            lc.observe_member_joined(operation, account(3), at(600))
        );
        let operation = op();
        lc.observe_member_departure(operation, account(3), at(700))
            .unwrap();
        retry_ok!(
            lc,
            applied.clone(),
            lc.observe_member_departure(operation, account(3), at(800))
        );
        // Join lại thành viên gốc cho các thao tác chuyển chủ.
        lc.observe_member_joined(op(), f.member, at(900)).unwrap();
        // RequestTransfer.
        let operation = op();
        let tid = TransferId::new();
        lc.request_transfer(
            &snap(&f, &lc, f.owner),
            operation,
            tid,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::TransferOwnership,
                at(1000),
            ),
            at(1000),
        )
        .unwrap();
        retry_ok!(
            lc,
            applied.clone(),
            lc.request_transfer(
                &snap(&f, &lc, f.owner),
                operation,
                tid,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::TransferOwnership,
                    at(1100),
                ),
                at(1100),
            )
        );
        // CancelTransfer.
        let operation = op();
        lc.cancel_transfer(&snap(&f, &lc, f.owner), operation, at(1200))
            .unwrap();
        retry_ok!(
            lc,
            applied.clone(),
            lc.cancel_transfer(&snap(&f, &lc, f.owner), operation, at(1300))
        );
        // BeginTransferCopy + CommitTransfer.
        let operation = op();
        let tid = TransferId::new();
        lc.request_transfer(
            &snap(&f, &lc, f.owner),
            operation,
            tid,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::TransferOwnership,
                at(1400),
            ),
            at(1400),
        )
        .unwrap();
        let operation = op();
        lc.begin_transfer_copy(
            &snap(&f, &lc, f.member),
            operation,
            &ev(
                &f,
                f.member,
                operation,
                SensitiveOperationKind::BeginTransferCopy,
                at(1500),
            ),
            &ready(&f, f.member, at(1500)),
            at(1500),
        )
        .unwrap();
        retry_ok!(
            lc,
            applied.clone(),
            lc.begin_transfer_copy(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::BeginTransferCopy,
                    at(1600),
                ),
                &ready(&f, f.member, at(1600)),
                at(1600),
            )
        );
        let operation = op();
        lc.commit_transfer(
            &snap(&f, &lc, f.member),
            operation,
            &ev(
                &f,
                f.member,
                operation,
                SensitiveOperationKind::CommitTransfer,
                at(1700),
            ),
            &copy_complete(&f, tid, 500, at(1700)),
            &capacity(&f, f.member, 500, 1000, at(1700)),
            &ownership(&f, f.member, 0, 1, at(1700)),
            at(1700),
        )
        .unwrap();
        // Thử lại commit: người nhận đã là chủ, ảnh chụp theo chủ mới.
        retry_ok!(
            lc,
            applied.clone(),
            lc.commit_transfer(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::CommitTransfer,
                    at(1800),
                ),
                &copy_complete(&f, tid, 500, at(1800)),
                &capacity(&f, f.member, 500, 1000, at(1800)),
                &ownership(&f, f.member, 0, 1, at(1800)),
                at(1800),
            )
        );

        // BeginAccountClosureTransfer.
        let (mut lc, tid) = to_closure_pending(&f);
        let operation = lc.last_operation.unwrap().id;
        retry_ok!(
            lc,
            applied.clone(),
            lc.begin_account_closure_transfer(
                &snap(&f, &lc, f.owner),
                operation,
                tid,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::AccountClosureTransfer,
                    at(200),
                ),
                at(200),
            )
        );
        // CloseAccountDeleteSpace.
        let mut lc = agg_solo(&f, DeleteMode::Recovery24h);
        let operation = op();
        lc.close_account_and_delete_space(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::CloseAccountDeleteSpace,
                at(100),
            ),
            at(100),
        )
        .unwrap();
        retry_ok!(
            lc,
            applied.clone(),
            lc.close_account_and_delete_space(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::CloseAccountDeleteSpace,
                    at(200),
                ),
                at(200),
            )
        );
        // ObserveSpaceExpiry (cả hai hành vi) + ExtendSpace.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        let expiry = qa_expiry(&f, at(1000), ExpiryBehavior::CeaseAccess, at(1000));
        lc.observe_space_expiry(operation, &expiry, at(1000))
            .unwrap();
        let mut expiry_retry = qa_expiry(&f, at(1000), ExpiryBehavior::CeaseAccess, at(1100));
        expiry_retry.observed_at = at(1100);
        retry_ok!(
            lc,
            applied.clone(),
            lc.observe_space_expiry(operation, &expiry_retry, at(1100))
        );
        let operation = op();
        lc.extend_space(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::ExtendSpace,
                at(1200),
            ),
            at(9999),
            at(1200),
        )
        .unwrap();
        retry_ok!(
            lc,
            applied.clone(),
            lc.extend_space(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ExtendSpace,
                    at(1300)
                ),
                at(9999),
                at(1300),
            )
        );
        let mut lc = agg(&f, DeleteMode::Immediate);
        let operation = op();
        lc.observe_space_expiry(
            operation,
            &qa_expiry(&f, at(1000), ExpiryBehavior::DeleteSpace, at(1000)),
            at(1000),
        )
        .unwrap();
        retry_ok!(
            lc,
            applied.clone(),
            lc.observe_space_expiry(
                operation,
                &qa_expiry(&f, at(1000), ExpiryBehavior::DeleteSpace, at(1100)),
                at(1100),
            )
        );
        // ResolveOverLimit.
        let (mut lc, _tid) = qa_over_limit(&f);
        let operation = op();
        lc.resolve_over_limit(
            &snap(&f, &lc, f.member),
            operation,
            &ev(
                &f,
                f.member,
                operation,
                SensitiveOperationKind::ResolveOverLimit,
                at(400),
            ),
            &qa_within(&f, f.member, 1, 1, 500, 1000, at(400)),
            at(400),
        )
        .unwrap();
        retry_ok!(
            lc,
            applied.clone(),
            lc.resolve_over_limit(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::ResolveOverLimit,
                    at(500),
                ),
                &qa_within(&f, f.member, 1, 1, 500, 1000, at(500)),
                at(500),
            )
        );
        // Set/Clear security + cloud (hệ thống và chủ).
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        lc.set_security_lock(operation, at(100)).unwrap();
        retry_ok!(
            lc,
            applied.clone(),
            lc.set_security_lock(operation, at(200))
        );
        let operation = op();
        lc.clear_security_lock(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::ClearSecurityLock,
                at(300),
            ),
            at(300),
        )
        .unwrap();
        retry_ok!(
            lc,
            applied.clone(),
            lc.clear_security_lock(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ClearSecurityLock,
                    at(400),
                ),
                at(400),
            )
        );
        let operation = op();
        lc.set_cloud_quota_policy_lock(
            operation,
            &qa_cloud(&f, f.owner, CloudPolicyState::Locked, at(500)),
            at(500),
        )
        .unwrap();
        retry_ok!(
            lc,
            applied.clone(),
            lc.set_cloud_quota_policy_lock(
                operation,
                &qa_cloud(&f, f.owner, CloudPolicyState::Locked, at(600)),
                at(600),
            )
        );
        let operation = op();
        lc.clear_cloud_quota_policy_lock_by_owner(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::ClearCloudLock,
                at(700),
            ),
            &qa_cloud(&f, f.owner, CloudPolicyState::Restored, at(700)),
            at(700),
        )
        .unwrap();
        retry_ok!(
            lc,
            applied.clone(),
            lc.clear_cloud_quota_policy_lock_by_owner(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ClearCloudLock,
                    at(800)
                ),
                &qa_cloud(&f, f.owner, CloudPolicyState::Restored, at(800)),
                at(800),
            )
        );
        lc.set_cloud_quota_policy_lock(
            op(),
            &qa_cloud(&f, f.owner, CloudPolicyState::Locked, at(900)),
            at(900),
        )
        .unwrap();
        let operation = op();
        lc.clear_cloud_quota_policy_lock_by_system(
            operation,
            &qa_cloud(&f, f.owner, CloudPolicyState::Restored, at(1000)),
            at(1000),
        )
        .unwrap();
        retry_ok!(
            lc,
            applied.clone(),
            lc.clear_cloud_quota_policy_lock_by_system(
                operation,
                &qa_cloud(&f, f.owner, CloudPolicyState::Restored, at(1100)),
                at(1100),
            )
        );
        // ChangeDeleteMode.
        let operation = op();
        lc.change_delete_mode(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::ChangeDeleteMode,
                at(1200),
            ),
            DeleteMode::Immediate,
            at(1200),
        )
        .unwrap();
        retry_ok!(
            lc,
            applied,
            lc.change_delete_mode(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ChangeDeleteMode,
                    at(1300),
                ),
                DeleteMode::Immediate,
                at(1300),
            )
        );
    }

    #[test]
    fn qa_idempotency_conflicts_params_actor_and_kind() {
        let f = fx();
        let conflict = Some(LifecycleError::OperationConflict);
        // Cùng id khác transfer_id / khác chủ thể / khác loại thao tác.
        let (mut lc, tid) = to_waiting(&f);
        let operation = lc.last_operation.unwrap().id;
        assert_eq!(
            lc.request_transfer(
                &snap(&f, &lc, f.owner),
                operation,
                TransferId::new(),
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::TransferOwnership,
                    at(200),
                ),
                at(200),
            )
            .err(),
            conflict
        );
        assert_eq!(
            lc.request_transfer(
                &snap(&f, &lc, f.member),
                operation,
                tid,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::TransferOwnership,
                    at(200),
                ),
                at(200),
            )
            .err(),
            conflict
        );
        assert_eq!(
            lc.cancel_transfer(&snap(&f, &lc, f.owner), operation, at(200))
                .err(),
            conflict
        );
        assert!(matches!(lc.phase(), LifecyclePhase::TransferWaiting { .. }));

        // BeginCopy: readiness khác (available đổi) là xung đột dù vẫn đủ.
        let (mut lc, _tid) = to_copying(&f);
        let operation = lc.last_operation.unwrap().id;
        let mut readiness = ready(&f, f.member, at(300));
        readiness.state = RecipientCloudReadiness::Ready {
            available: ByteCount::new(999),
            required: ByteCount::new(500),
        };
        assert_eq!(
            lc.begin_transfer_copy(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::BeginTransferCopy,
                    at(300),
                ),
                &readiness,
                at(300),
            )
            .err(),
            conflict
        );
        // Commit: từng tham số ngữ nghĩa đổi đều xung đột.
        let (mut lc, tid) = to_copying(&f);
        let operation = op();
        lc.commit_transfer(
            &snap(&f, &lc, f.member),
            operation,
            &ev(
                &f,
                f.member,
                operation,
                SensitiveOperationKind::CommitTransfer,
                at(300),
            ),
            &copy_complete(&f, tid, 500, at(300)),
            &capacity(&f, f.member, 500, 1000, at(300)),
            &ownership(&f, f.member, 0, 1, at(300)),
            at(300),
        )
        .unwrap();
        for (total, used, limit, owned, max_owned) in [
            (501_u64, 500_u64, 1000_u64, 0_u32, 1_u32),
            (500, 501, 1000, 0, 1),
            (500, 500, 1001, 0, 1),
            (500, 500, 1000, 1, 1),
            (500, 500, 1000, 0, 2),
        ] {
            assert_eq!(
                lc.commit_transfer(
                    &snap(&f, &lc, f.member),
                    operation,
                    &ev(
                        &f,
                        f.member,
                        operation,
                        SensitiveOperationKind::CommitTransfer,
                        at(400),
                    ),
                    &copy_complete(&f, tid, total, at(400)),
                    &capacity(&f, f.member, used, limit, at(400)),
                    &ownership(&f, f.member, owned, max_owned, at(400)),
                    at(400),
                )
                .err(),
                conflict,
                "commit params {total} {used} {limit} {owned} {max_owned}"
            );
        }
        assert_eq!(
            lc.commit_transfer(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::CommitTransfer,
                    at(400),
                ),
                &copy_complete(&f, TransferId::new(), 500, at(400)),
                &capacity(&f, f.member, 500, 1000, at(400)),
                &ownership(&f, f.member, 0, 1, at(400)),
                at(400),
            )
            .err(),
            conflict
        );

        // Expiry deadline/behavior, Extend deadline, Resolve within,
        // Cloud state, Join/Departure member, ChangeMode mode.
        let mut lc = qa_expired(&f);
        let operation = lc.last_operation.unwrap().id;
        assert_eq!(
            lc.observe_space_expiry(
                operation,
                &qa_expiry(&f, at(1001), ExpiryBehavior::CeaseAccess, at(1100)),
                at(1100),
            )
            .err(),
            conflict
        );
        assert_eq!(
            lc.observe_space_expiry(
                operation,
                &qa_expiry(&f, at(1000), ExpiryBehavior::DeleteSpace, at(1100)),
                at(1100),
            )
            .err(),
            conflict
        );
        let operation = op();
        lc.extend_space(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::ExtendSpace,
                at(1200),
            ),
            at(9999),
            at(1200),
        )
        .unwrap();
        assert_eq!(
            lc.extend_space(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ExtendSpace,
                    at(1300)
                ),
                at(10_000),
                at(1300),
            )
            .err(),
            conflict
        );

        let (mut lc, _tid) = qa_over_limit(&f);
        let operation = op();
        lc.resolve_over_limit(
            &snap(&f, &lc, f.member),
            operation,
            &ev(
                &f,
                f.member,
                operation,
                SensitiveOperationKind::ResolveOverLimit,
                at(400),
            ),
            &qa_within(&f, f.member, 1, 1, 500, 1000, at(400)),
            at(400),
        )
        .unwrap();
        for within in [
            qa_within(&f, f.member, 0, 1, 500, 1000, at(500)),
            qa_within(&f, f.member, 1, 2, 500, 1000, at(500)),
            qa_within(&f, f.member, 1, 1, 501, 1000, at(500)),
            qa_within(&f, f.member, 1, 1, 500, 1001, at(500)),
        ] {
            assert_eq!(
                lc.resolve_over_limit(
                    &snap(&f, &lc, f.member),
                    operation,
                    &ev(
                        &f,
                        f.member,
                        operation,
                        SensitiveOperationKind::ResolveOverLimit,
                        at(500),
                    ),
                    &within,
                    at(500),
                )
                .err(),
                conflict
            );
        }

        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        lc.set_cloud_quota_policy_lock(
            operation,
            &qa_cloud(&f, f.owner, CloudPolicyState::Locked, at(100)),
            at(100),
        )
        .unwrap();
        assert_eq!(
            lc.set_cloud_quota_policy_lock(
                operation,
                &qa_cloud(&f, f.owner, CloudPolicyState::Restored, at(200)),
                at(200),
            )
            .err(),
            conflict
        );
        // Clear cloud hệ thống vs chủ cùng id: khác chủ thể là xung đột.
        let operation = op();
        lc.clear_cloud_quota_policy_lock_by_system(
            operation,
            &qa_cloud(&f, f.owner, CloudPolicyState::Restored, at(300)),
            at(300),
        )
        .unwrap();
        assert_eq!(
            lc.clear_cloud_quota_policy_lock_by_owner(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ClearCloudLock,
                    at(400),
                ),
                &qa_cloud(&f, f.owner, CloudPolicyState::Restored, at(400)),
                at(400),
            )
            .err(),
            conflict
        );

        let mut lc = agg_solo(&f, DeleteMode::Recovery24h);
        let operation = op();
        lc.observe_member_joined(operation, f.member, at(100))
            .unwrap();
        assert_eq!(
            lc.observe_member_joined(operation, account(3), at(200))
                .err(),
            conflict
        );
        let operation = op();
        lc.observe_member_departure(operation, f.member, at(300))
            .unwrap();
        assert_eq!(
            lc.observe_member_departure(operation, account(3), at(400))
                .err(),
            conflict
        );

        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        lc.change_delete_mode(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::ChangeDeleteMode,
                at(100),
            ),
            DeleteMode::Immediate,
            at(100),
        )
        .unwrap();
        assert_eq!(
            lc.change_delete_mode(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ChangeDeleteMode,
                    at(200),
                ),
                DeleteMode::Recovery24h,
                at(200),
            )
            .err(),
            conflict
        );
        // Cùng id, cùng tham số nhưng chủ thể khác (member đổi chế độ).
        assert_eq!(
            lc.change_delete_mode(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::ChangeDeleteMode,
                    at(200),
                ),
                DeleteMode::Immediate,
                at(200),
            )
            .err(),
            conflict
        );
    }

    #[test]
    fn qa_idempotency_no_change_recording_system_evolution_and_aba() {
        let f = fx();
        // NoChange vẫn ghi thao tác cuối: thử lại nhận NoChange, khác
        // tham số xung đột, và không áp dụng thật về sau bằng cùng id.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        lc.set_security_lock(op(), at(100)).unwrap();
        let operation = op();
        assert_eq!(
            lc.set_security_lock(operation, at(200)).unwrap(),
            TransitionOutcome::NoChange
        );
        let generation = lc.generation();
        assert_eq!(
            lc.set_security_lock(operation, at(300)).unwrap(),
            TransitionOutcome::NoChange
        );
        assert_eq!(lc.generation(), generation);
        // Gỡ khóa bằng thao tác khác rồi dùng lại id NoChange cũ (A-B-A):
        // hợp đồng tầng gọi cấm dùng lại id; domain chỉ nhớ thao tác cuối
        // nên coi như thao tác mới và đặt khóa thật. Ghi nhận hành vi này
        // để tầng gọi không dựa vào domain khử trùng lặp vĩnh viễn.
        let operation_b = op();
        lc.clear_security_lock(
            &snap(&f, &lc, f.owner),
            operation_b,
            &ev(
                &f,
                f.owner,
                operation_b,
                SensitiveOperationKind::ClearSecurityLock,
                at(400),
            ),
            at(400),
        )
        .unwrap();
        assert!(!lc.security_lock());
        let outcome = lc.set_security_lock(operation, at(500)).unwrap();
        assert!(matches!(outcome, TransitionOutcome::Applied { .. }));
        assert!(lc.security_lock());

        // A-B-A với thao tác Applied: delete (A), recover (B), delete lại
        // bằng id A là thao tác mới thật (hold mới), không AlreadyApplied.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation_a = op();
        lc.request_delete(
            &snap(&f, &lc, f.owner),
            operation_a,
            &ev(
                &f,
                f.owner,
                operation_a,
                SensitiveOperationKind::DeleteSpace,
                at(100),
            ),
            at(100),
        )
        .unwrap();
        let operation_b = op();
        lc.recover(
            &snap(&f, &lc, f.owner),
            operation_b,
            &ev(
                &f,
                f.owner,
                operation_b,
                SensitiveOperationKind::Recover,
                at(200),
            ),
            at(200),
        )
        .unwrap();
        let outcome = lc
            .request_delete(
                &snap(&f, &lc, f.owner),
                operation_a,
                &ev(
                    &f,
                    f.owner,
                    operation_a,
                    SensitiveOperationKind::DeleteSpace,
                    at(300),
                ),
                at(300),
            )
            .unwrap();
        assert!(matches!(outcome, TransitionOutcome::Applied { .. }));

        // Chuyển pha hệ thống không ghi đè thao tác cuối: hold timeout +
        // provider complete xong, thử lại request_delete vẫn AlreadyApplied.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        lc.request_delete(
            &snap(&f, &lc, f.member),
            operation,
            &ev(
                &f,
                f.member,
                operation,
                SensitiveOperationKind::DeleteSpace,
                at(100),
            ),
            at(100),
        )
        .unwrap();
        lc.observe_time(at(100 + RECOVERY_HOLD_SECS)).unwrap();
        lc.confirm_provider_deletion(
            &provider_ev(
                &f,
                10,
                10,
                ProviderDeletionOutcome::Complete,
                at(200 + RECOVERY_HOLD_SECS),
            ),
            at(200 + RECOVERY_HOLD_SECS),
        )
        .unwrap();
        assert!(matches!(lc.phase(), LifecyclePhase::Deleted { .. }));
        assert_eq!(
            lc.request_delete(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    at(300 + RECOVERY_HOLD_SECS),
                ),
                at(300 + RECOVERY_HOLD_SECS),
            )
            .unwrap(),
            TransitionOutcome::AlreadyApplied
        );
        // Nhưng cùng id khác chủ thể sau Deleted vẫn xung đột.
        assert_eq!(
            lc.request_delete(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    at(400 + RECOVERY_HOLD_SECS),
                ),
                at(400 + RECOVERY_HOLD_SECS),
            )
            .err(),
            Some(LifecycleError::OperationConflict)
        );

        // NoChange của từng loại: clear chưa khóa, cloud set đã đặt/clear
        // chưa đặt, resolve chưa vượt, change mode cùng chế độ, expiry
        // cease đã hết hạn, expiry delete đã hold.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        assert_eq!(
            lc.clear_security_lock(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ClearSecurityLock,
                    at(100),
                ),
                at(100),
            )
            .unwrap(),
            TransitionOutcome::NoChange
        );
        assert_eq!(
            lc.clear_security_lock(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ClearSecurityLock,
                    at(200),
                ),
                at(200),
            )
            .unwrap(),
            TransitionOutcome::NoChange
        );
        let operation = op();
        assert_eq!(
            lc.clear_cloud_quota_policy_lock_by_system(
                operation,
                &qa_cloud(&f, f.owner, CloudPolicyState::Restored, at(300)),
                at(300),
            )
            .unwrap(),
            TransitionOutcome::NoChange
        );
        assert_eq!(
            lc.clear_cloud_quota_policy_lock_by_system(
                operation,
                &qa_cloud(&f, f.owner, CloudPolicyState::Restored, at(400)),
                at(400),
            )
            .unwrap(),
            TransitionOutcome::NoChange
        );
        lc.set_cloud_quota_policy_lock(
            op(),
            &qa_cloud(&f, f.owner, CloudPolicyState::Locked, at(500)),
            at(500),
        )
        .unwrap();
        let operation = op();
        assert_eq!(
            lc.set_cloud_quota_policy_lock(
                operation,
                &qa_cloud(&f, f.owner, CloudPolicyState::Locked, at(600)),
                at(600),
            )
            .unwrap(),
            TransitionOutcome::NoChange
        );
        assert_eq!(
            lc.set_cloud_quota_policy_lock(
                operation,
                &qa_cloud(&f, f.owner, CloudPolicyState::Locked, at(700)),
                at(700),
            )
            .unwrap(),
            TransitionOutcome::NoChange
        );
        let operation = op();
        assert_eq!(
            lc.resolve_over_limit(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ResolveOverLimit,
                    at(800),
                ),
                &qa_within(&f, f.owner, 0, 1, 0, 1000, at(800)),
                at(800),
            )
            .unwrap(),
            TransitionOutcome::NoChange
        );
        assert_eq!(
            lc.resolve_over_limit(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ResolveOverLimit,
                    at(900),
                ),
                &qa_within(&f, f.owner, 0, 1, 0, 1000, at(900)),
                at(900),
            )
            .unwrap(),
            TransitionOutcome::NoChange
        );
        let operation = op();
        assert_eq!(
            lc.change_delete_mode(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ChangeDeleteMode,
                    at(1000),
                ),
                DeleteMode::Recovery24h,
                at(1000),
            )
            .unwrap(),
            TransitionOutcome::NoChange
        );
        assert_eq!(
            lc.change_delete_mode(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ChangeDeleteMode,
                    at(1100),
                ),
                DeleteMode::Recovery24h,
                at(1100),
            )
            .unwrap(),
            TransitionOutcome::NoChange
        );

        let mut lc = qa_expired(&f);
        let operation = op();
        assert_eq!(
            lc.observe_space_expiry(
                operation,
                &qa_expiry(&f, at(1000), ExpiryBehavior::CeaseAccess, at(1100)),
                at(1100),
            )
            .unwrap(),
            TransitionOutcome::NoChange
        );
        assert_eq!(
            lc.observe_space_expiry(
                operation,
                &qa_expiry(&f, at(1000), ExpiryBehavior::CeaseAccess, at(1200)),
                at(1200),
            )
            .unwrap(),
            TransitionOutcome::NoChange
        );
        // Expiry delete đã vào hold: quan sát lại NoChange, thử lại NoChange.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        lc.observe_space_expiry(
            op(),
            &qa_expiry(&f, at(1000), ExpiryBehavior::DeleteSpace, at(1000)),
            at(1000),
        )
        .unwrap();
        let operation = op();
        assert_eq!(
            lc.observe_space_expiry(
                operation,
                &qa_expiry(&f, at(1000), ExpiryBehavior::DeleteSpace, at(1100)),
                at(1100),
            )
            .unwrap(),
            TransitionOutcome::NoChange
        );
        assert_eq!(
            lc.observe_space_expiry(
                operation,
                &qa_expiry(&f, at(1000), ExpiryBehavior::DeleteSpace, at(1200)),
                at(1200),
            )
            .unwrap(),
            TransitionOutcome::NoChange
        );
    }

    #[test]
    fn qa_replay_rejects_bad_snapshot_and_evidence() {
        let f = fx();
        // Thử lại không phải đường tắt thẩm quyền: ảnh chụp/bằng chứng
        // xấu ở lần thử lại đều bị từ chối, trạng thái không đổi.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        lc.request_delete(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::DeleteSpace,
                at(100),
            ),
            at(100),
        )
        .unwrap();
        let generation = lc.generation();
        let good_snapshot = snap(&f, &lc, f.owner);
        let mut bad_snapshots = Vec::new();
        let mut snapshot = good_snapshot;
        snapshot.space_id = SpaceId::from_uuid(Uuid::from_u128(999)).unwrap();
        bad_snapshots.push((snapshot, LifecycleError::SnapshotMismatch));
        let mut snapshot = good_snapshot;
        snapshot.expected_owner = f.member;
        bad_snapshots.push((snapshot, LifecycleError::SnapshotMismatch));
        let mut snapshot = good_snapshot;
        snapshot.expected_member = None;
        bad_snapshots.push((snapshot, LifecycleError::SnapshotMismatch));
        let mut snapshot = good_snapshot;
        snapshot.epoch = Epoch::from_raw(99).unwrap();
        bad_snapshots.push((snapshot, LifecycleError::SnapshotMismatch));
        let mut snapshot = good_snapshot;
        snapshot.policy_version = PolicyVersion::new(99);
        bad_snapshots.push((snapshot, LifecycleError::SnapshotMismatch));
        let mut snapshot = good_snapshot;
        snapshot.account = AccountState::Inactive;
        bad_snapshots.push((snapshot, LifecycleError::AccountNotActive));
        let mut snapshot = good_snapshot;
        snapshot.account = AccountState::Unknown;
        bad_snapshots.push((snapshot, LifecycleError::AccountStateUnknown));
        let mut snapshot = good_snapshot;
        snapshot.membership = MembershipState::Active(Role::Member);
        bad_snapshots.push((snapshot, LifecycleError::MembershipMismatch));
        let mut snapshot = good_snapshot;
        snapshot.membership = MembershipState::NotMember;
        bad_snapshots.push((snapshot, LifecycleError::MembershipMismatch));
        let mut snapshot = good_snapshot;
        snapshot.membership = MembershipState::Unknown;
        bad_snapshots.push((snapshot, LifecycleError::MembershipUnknown));
        let mut snapshot = good_snapshot;
        snapshot.device = DeviceState::Revoked;
        bad_snapshots.push((snapshot, LifecycleError::DeviceUnavailable));
        let mut snapshot = good_snapshot;
        snapshot.device = DeviceState::Unknown;
        bad_snapshots.push((snapshot, LifecycleError::DeviceUnknown));
        let mut snapshot = good_snapshot;
        snapshot.device = qa_secondary();
        bad_snapshots.push((snapshot, LifecycleError::NotAuthorized));
        for (snapshot, error) in bad_snapshots {
            assert_eq!(
                lc.request_delete(
                    &snapshot,
                    operation,
                    &ev(
                        &f,
                        f.owner,
                        operation,
                        SensitiveOperationKind::DeleteSpace,
                        at(200),
                    ),
                    at(200),
                )
                .err(),
                Some(error)
            );
            if error == LifecycleError::NotAuthorized {
                // Thiết bị phụ vẫn xem nhật ký được, chỉ không thao tác nhạy cảm.
                assert!(lc.authorize_action(&snapshot, Action::ViewAuditLog, at(200)));
                assert!(!lc.authorize_action(&snapshot, Action::DeleteSpace, at(200)));
            } else {
                assert!(!lc.authorize_action(&snapshot, Action::ViewAuditLog, at(200)));
            }
        }
        // Bằng chứng tráo từng trường ở lần thử lại.
        let good_evidence = ev(
            &f,
            f.owner,
            operation,
            SensitiveOperationKind::DeleteSpace,
            at(200),
        );
        let mut bad_evidence = Vec::new();
        let mut evidence = good_evidence;
        evidence.actor = f.member;
        bad_evidence.push((evidence, LifecycleError::EvidenceMismatch));
        let mut evidence = good_evidence;
        evidence.device_id = f.member_device;
        bad_evidence.push((evidence, LifecycleError::EvidenceMismatch));
        let mut evidence = good_evidence;
        evidence.space_id = SpaceId::from_uuid(Uuid::from_u128(999)).unwrap();
        bad_evidence.push((evidence, LifecycleError::EvidenceMismatch));
        let mut evidence = good_evidence;
        evidence.operation_id = op();
        bad_evidence.push((evidence, LifecycleError::EvidenceMismatch));
        let mut evidence = good_evidence;
        evidence.kind = SensitiveOperationKind::Recover;
        bad_evidence.push((evidence, LifecycleError::EvidenceMismatch));
        let mut evidence = good_evidence;
        evidence.observed_at = at(201);
        bad_evidence.push((evidence, LifecycleError::EvidenceExpired));
        let mut evidence = good_evidence;
        evidence.valid_until = at(200);
        bad_evidence.push((evidence, LifecycleError::EvidenceExpired));
        for (evidence, error) in bad_evidence {
            assert_eq!(
                lc.request_delete(&good_snapshot, operation, &evidence, at(200))
                    .err(),
                Some(error)
            );
        }
        assert_eq!(lc.generation(), generation);
        // Bằng chứng tươi đúng biên vẫn thử lại được.
        let mut evidence = good_evidence;
        evidence.observed_at = at(200);
        evidence.valid_until = at(201);
        assert_eq!(
            lc.request_delete(&good_snapshot, operation, &evidence, at(200))
                .unwrap(),
            TransitionOutcome::AlreadyApplied
        );

        // Thử lại join sau khi thành viên đã rời (thao tác khác ghi đè)
        // không còn là replay; thử lại departure sau khi join lại cùng
        // người cũng vậy — cả hai đều xét như thao tác mới.
        let mut lc = agg_solo(&f, DeleteMode::Recovery24h);
        let join_operation = op();
        lc.observe_member_joined(join_operation, f.member, at(100))
            .unwrap();
        lc.observe_member_departure(op(), f.member, at(200))
            .unwrap();
        let outcome = lc
            .observe_member_joined(join_operation, f.member, at(300))
            .unwrap();
        assert!(matches!(outcome, TransitionOutcome::Applied { .. }));
    }

    #[test]
    fn qa_provider_progress_boundaries_and_definitive_transitions() {
        let f = fx();
        // Tổng 0/1/lớn, deleted == total với Progress chưa phải Deleted,
        // Complete sau đó mới Deleted; quota/audit chỉ ở Deleted.
        for total in [0_u64, 1, 2, u64::MAX] {
            let mut lc = qa_to_provider(&f);
            let fx1 = effects(
                lc.confirm_provider_deletion(
                    &provider_ev(&f, total, total, ProviderDeletionOutcome::Progress, at(300)),
                    at(300),
                )
                .unwrap(),
            );
            assert_eq!(
                fx1,
                vec![LifecycleEffect::Audit(
                    LifecycleEventKind::ProviderDeletionProgress
                )]
            );
            assert!(matches!(
                lc.phase(),
                LifecyclePhase::DeletePendingProvider { .. }
            ));
            // Lặp cùng tiến độ: NoChange không audit lại.
            assert_eq!(
                lc.confirm_provider_deletion(
                    &provider_ev(&f, total, total, ProviderDeletionOutcome::Progress, at(400)),
                    at(400),
                )
                .unwrap(),
                TransitionOutcome::NoChange
            );
            let fx1 = effects(
                lc.confirm_provider_deletion(
                    &provider_ev(&f, total, total, ProviderDeletionOutcome::Complete, at(500)),
                    at(500),
                )
                .unwrap(),
            );
            assert_eq!(qa_count(&fx1, LifecycleEffect::ReleaseQuota), 1);
            assert_eq!(qa_count(&fx1, LifecycleEffect::DeleteAuditLog), 1);
            assert!(matches!(lc.phase(), LifecyclePhase::Deleted { .. }));
            // Complete lặp ở Deleted: NoChange; Progress/Failed ở Deleted: lỗi.
            assert_eq!(
                lc.confirm_provider_deletion(
                    &provider_ev(&f, total, total, ProviderDeletionOutcome::Complete, at(600)),
                    at(600),
                )
                .unwrap(),
                TransitionOutcome::NoChange
            );
            for outcome in [
                ProviderDeletionOutcome::Progress,
                ProviderDeletionOutcome::TemporaryFailure,
                ProviderDeletionOutcome::DefinitiveFailure,
            ] {
                assert_eq!(
                    lc.confirm_provider_deletion(
                        &provider_ev(&f, total, total, outcome, at(700)),
                        at(700),
                    )
                    .err(),
                    Some(LifecycleError::InvalidPhase)
                );
            }
        }
        // deleted > total và Complete khi deleted < total: EvidenceMismatch
        // kể cả chưa có tiến độ nào.
        let mut lc = qa_to_provider(&f);
        assert_eq!(
            lc.confirm_provider_deletion(
                &provider_ev(&f, 5, 6, ProviderDeletionOutcome::Progress, at(300)),
                at(300),
            )
            .err(),
            Some(LifecycleError::EvidenceMismatch)
        );
        assert_eq!(
            lc.confirm_provider_deletion(
                &provider_ev(&f, 5, 4, ProviderDeletionOutcome::Complete, at(300)),
                at(300),
            )
            .err(),
            Some(LifecycleError::EvidenceMismatch)
        );
        let mut wrong_space = provider_ev(&f, 5, 5, ProviderDeletionOutcome::Complete, at(300));
        wrong_space.space_id = SpaceId::from_uuid(Uuid::from_u128(999)).unwrap();
        assert_eq!(
            lc.confirm_provider_deletion(&wrong_space, at(300)).err(),
            Some(LifecycleError::EvidenceMismatch)
        );

        // Đơn điệu: deleted lùi, total lùi (kể cả thu total xuống bằng
        // deleted để tuyên bố Complete) đều ProviderProgressRegression;
        // total tăng với deleted giữ nguyên/tăng thì được.
        let mut lc = qa_to_provider(&f);
        lc.confirm_provider_deletion(
            &provider_ev(&f, 100, 40, ProviderDeletionOutcome::Progress, at(300)),
            at(300),
        )
        .unwrap();
        for (total, deleted, outcome) in [
            (100_u64, 39_u64, ProviderDeletionOutcome::Progress),
            (99, 40, ProviderDeletionOutcome::Progress),
            (40, 40, ProviderDeletionOutcome::Complete),
            (99, 99, ProviderDeletionOutcome::Complete),
        ] {
            assert_eq!(
                lc.confirm_provider_deletion(
                    &provider_ev(&f, total, deleted, outcome, at(400)),
                    at(400),
                )
                .err(),
                Some(LifecycleError::ProviderProgressRegression),
                "{total} {deleted}"
            );
        }
        lc.confirm_provider_deletion(
            &provider_ev(&f, 120, 40, ProviderDeletionOutcome::Progress, at(500)),
            at(500),
        )
        .unwrap();
        lc.confirm_provider_deletion(
            &provider_ev(&f, 120, 119, ProviderDeletionOutcome::Progress, at(600)),
            at(600),
        )
        .unwrap();
        lc.confirm_provider_deletion(
            &provider_ev(&f, 121, 121, ProviderDeletionOutcome::Complete, at(700)),
            at(700),
        )
        .unwrap();
        assert!(matches!(lc.phase(), LifecyclePhase::Deleted { .. }));

        // Definitive rồi: Progress cùng tiến độ NoChange giữ cờ; tăng
        // total đơn thuần giữ cờ; Temporary cùng tiến độ không hạ cấp;
        // deleted tăng thật mới gỡ cờ; Complete đủ số vẫn Deleted.
        let mut lc = qa_to_provider(&f);
        let fx1 = effects(
            lc.confirm_provider_deletion(
                &provider_ev(
                    &f,
                    100,
                    40,
                    ProviderDeletionOutcome::DefinitiveFailure,
                    at(300),
                ),
                at(300),
            )
            .unwrap(),
        );
        assert_eq!(
            fx1,
            vec![
                LifecycleEffect::Audit(LifecycleEventKind::ProviderDeletionFailed),
                LifecycleEffect::Notify {
                    target: NotifyTarget::Owner,
                    kind: LifecycleEventKind::ProviderDeletionFailed,
                },
                LifecycleEffect::Notify {
                    target: NotifyTarget::Member,
                    kind: LifecycleEventKind::ProviderDeletionFailed,
                },
            ]
        );
        qa_assert_no_deleted_only_effects(&fx1);
        let definitive = |lc: &SpaceLifecycle| {
            matches!(
                lc.phase(),
                LifecyclePhase::DeletePendingProvider {
                    definitive_failure: true,
                    ..
                }
            )
        };
        assert!(definitive(&lc));
        assert_eq!(
            lc.confirm_provider_deletion(
                &provider_ev(&f, 100, 40, ProviderDeletionOutcome::Progress, at(400)),
                at(400),
            )
            .unwrap(),
            TransitionOutcome::NoChange
        );
        assert!(definitive(&lc));
        assert_eq!(
            lc.confirm_provider_deletion(
                &provider_ev(
                    &f,
                    100,
                    40,
                    ProviderDeletionOutcome::TemporaryFailure,
                    at(500),
                ),
                at(500),
            )
            .unwrap(),
            TransitionOutcome::NoChange
        );
        assert!(definitive(&lc));
        assert_eq!(
            lc.confirm_provider_deletion(
                &provider_ev(
                    &f,
                    100,
                    40,
                    ProviderDeletionOutcome::DefinitiveFailure,
                    at(600),
                ),
                at(600),
            )
            .unwrap(),
            TransitionOutcome::NoChange
        );
        // Tăng total đơn thuần: Applied audit Progress nhưng cờ giữ nguyên.
        let fx1 = effects(
            lc.confirm_provider_deletion(
                &provider_ev(&f, 110, 40, ProviderDeletionOutcome::Progress, at(700)),
                at(700),
            )
            .unwrap(),
        );
        assert_eq!(
            fx1,
            vec![LifecycleEffect::Audit(
                LifecycleEventKind::ProviderDeletionProgress
            )]
        );
        assert!(definitive(&lc));
        // Temporary với deleted tăng: cờ definitive gỡ, lỗi tạm thời ghi nhận.
        lc.confirm_provider_deletion(
            &provider_ev(
                &f,
                110,
                41,
                ProviderDeletionOutcome::TemporaryFailure,
                at(800),
            ),
            at(800),
        )
        .unwrap();
        assert!(!definitive(&lc));
        // Lặp Temporary cùng tiến độ: NoChange. Definitive cùng tiến độ
        // sau Temporary: Applied nâng cấp cờ. Progress deleted tăng: gỡ cờ.
        assert_eq!(
            lc.confirm_provider_deletion(
                &provider_ev(
                    &f,
                    110,
                    41,
                    ProviderDeletionOutcome::TemporaryFailure,
                    at(900),
                ),
                at(900),
            )
            .unwrap(),
            TransitionOutcome::NoChange
        );
        lc.confirm_provider_deletion(
            &provider_ev(
                &f,
                110,
                41,
                ProviderDeletionOutcome::DefinitiveFailure,
                at(1000),
            ),
            at(1000),
        )
        .unwrap();
        assert!(definitive(&lc));
        lc.confirm_provider_deletion(
            &provider_ev(&f, 110, 42, ProviderDeletionOutcome::Progress, at(1100)),
            at(1100),
        )
        .unwrap();
        assert!(!definitive(&lc));
        round_trip(&lc, at(1200));
        // Definitive rồi Complete đủ số (total tăng) vẫn Deleted.
        lc.confirm_provider_deletion(
            &provider_ev(
                &f,
                110,
                42,
                ProviderDeletionOutcome::DefinitiveFailure,
                at(1300),
            ),
            at(1300),
        )
        .unwrap();
        assert!(definitive(&lc));
        lc.confirm_provider_deletion(
            &provider_ev(&f, 111, 111, ProviderDeletionOutcome::Complete, at(1400)),
            at(1400),
        )
        .unwrap();
        assert!(matches!(lc.phase(), LifecyclePhase::Deleted { .. }));

        // Temporary đầu tiên cùng tiến độ với Progress trước đó: Applied
        // (lỗi mới), lặp lại mới NoChange.
        let mut lc = qa_to_provider(&f);
        lc.confirm_provider_deletion(
            &provider_ev(&f, 10, 5, ProviderDeletionOutcome::Progress, at(300)),
            at(300),
        )
        .unwrap();
        assert!(matches!(
            lc.confirm_provider_deletion(
                &provider_ev(
                    &f,
                    10,
                    5,
                    ProviderDeletionOutcome::TemporaryFailure,
                    at(400),
                ),
                at(400),
            )
            .unwrap(),
            TransitionOutcome::Applied { .. }
        ));
        assert_eq!(
            lc.confirm_provider_deletion(
                &provider_ev(
                    &f,
                    10,
                    5,
                    ProviderDeletionOutcome::TemporaryFailure,
                    at(500),
                ),
                at(500),
            )
            .unwrap(),
            TransitionOutcome::NoChange
        );
        round_trip(&lc, at(600));
    }

    #[test]
    fn qa_source_deletion_outcomes_repeats_and_binding() {
        let f = fx();
        let (mut lc, tid) = closure_committed(&f);
        // Unknown / sai transfer / sai space đều lỗi, pending giữ nguyên.
        assert_eq!(
            lc.confirm_source_deletion(
                &source_ev(&f, tid, SourceDeletionOutcome::Unknown, at(400)),
                at(400),
            )
            .err(),
            Some(LifecycleError::EvidenceMismatch)
        );
        assert_eq!(
            lc.confirm_source_deletion(
                &source_ev(
                    &f,
                    TransferId::new(),
                    SourceDeletionOutcome::Complete,
                    at(400)
                ),
                at(400),
            )
            .err(),
            Some(LifecycleError::EvidenceMismatch)
        );
        let mut wrong = source_ev(&f, tid, SourceDeletionOutcome::Complete, at(400));
        wrong.space_id = SpaceId::from_uuid(Uuid::from_u128(999)).unwrap();
        assert_eq!(
            lc.confirm_source_deletion(&wrong, at(400)).err(),
            Some(LifecycleError::EvidenceMismatch)
        );
        assert!(lc.pending_source_deletion().is_some());
        // Failed: báo chủ mới + email chủ cũ đúng thứ tự, lặp NoChange,
        // Complete sau Failed hủy đúng token nguồn.
        let fx1 = effects(
            lc.confirm_source_deletion(
                &source_ev(&f, tid, SourceDeletionOutcome::Failed, at(500)),
                at(500),
            )
            .unwrap(),
        );
        assert_eq!(
            fx1,
            vec![
                LifecycleEffect::Audit(LifecycleEventKind::SourceDeletionFailed),
                LifecycleEffect::Notify {
                    target: NotifyTarget::Owner,
                    kind: LifecycleEventKind::SourceDeletionFailed,
                },
                LifecycleEffect::Notify {
                    target: NotifyTarget::FormerOwnerEmail(f.owner),
                    kind: LifecycleEventKind::SourceDeletionFailed,
                },
            ]
        );
        qa_assert_no_deleted_only_effects(&fx1);
        assert_eq!(
            lc.confirm_source_deletion(
                &source_ev(&f, tid, SourceDeletionOutcome::Failed, at(600)),
                at(600),
            )
            .unwrap(),
            TransitionOutcome::NoChange
        );
        let fx1 = effects(
            lc.confirm_source_deletion(
                &source_ev(&f, tid, SourceDeletionOutcome::Complete, at(700)),
                at(700),
            )
            .unwrap(),
        );
        assert_eq!(
            fx1,
            vec![
                LifecycleEffect::Audit(LifecycleEventKind::SourceDeletionConfirmed),
                LifecycleEffect::Notify {
                    target: NotifyTarget::Owner,
                    kind: LifecycleEventKind::SourceDeletionConfirmed,
                },
                LifecycleEffect::Notify {
                    target: NotifyTarget::FormerOwnerEmail(f.owner),
                    kind: LifecycleEventKind::SourceDeletionConfirmed,
                },
                LifecycleEffect::DestroyRetainedToken {
                    former_owner: f.owner,
                    purpose: RetainedTokenPurpose::SourceDeletion { transfer_id: tid },
                },
            ]
        );
        assert!(lc.pending_source_deletion().is_none());
        assert!(lc.retained_tokens().is_empty());
        // Complete lặp cùng transfer: NoChange; Failed/Unknown sau
        // Complete và Complete transfer khác: InvalidPhase.
        assert_eq!(
            lc.confirm_source_deletion(
                &source_ev(&f, tid, SourceDeletionOutcome::Complete, at(800)),
                at(800),
            )
            .unwrap(),
            TransitionOutcome::NoChange
        );
        for outcome in [
            SourceDeletionOutcome::Failed,
            SourceDeletionOutcome::Unknown,
        ] {
            assert_eq!(
                lc.confirm_source_deletion(&source_ev(&f, tid, outcome, at(900)), at(900))
                    .err(),
                Some(LifecycleError::InvalidPhase)
            );
        }
        assert_eq!(
            lc.confirm_source_deletion(
                &source_ev(
                    &f,
                    TransferId::new(),
                    SourceDeletionOutcome::Complete,
                    at(900)
                ),
                at(900),
            )
            .err(),
            Some(LifecycleError::InvalidPhase)
        );
        round_trip(&lc, at(1000));
    }

    #[test]
    fn qa_transfer_readiness_copy_capacity_ownership_boundaries() {
        let f = fx();
        // Readiness: available == required (0/1/MAX) được chép,
        // available == required - 1 và mọi trạng thái không Ready bị chặn.
        for (available, required, ok) in [
            (0_u64, 0_u64, true),
            (1, 1, true),
            (u64::MAX, u64::MAX, true),
            (500, 500, true),
            (499, 500, false),
            (0, 1, false),
        ] {
            let (mut lc, _tid) = to_waiting(&f);
            let evidence = readiness(
                &f,
                f.member,
                RecipientCloudReadiness::Ready {
                    available: ByteCount::new(available),
                    required: ByteCount::new(required),
                },
                at(200),
            );
            let result = begin_copy_with(&mut lc, &f, f.member, &evidence, at(200));
            assert_eq!(result.is_ok(), ok, "{available} {required}");
            if ok {
                let LifecyclePhase::TransferCopying {
                    required_copy_total,
                    ..
                } = lc.phase()
                else {
                    panic!("copying");
                };
                assert_eq!(required_copy_total, ByteCount::new(required));
            } else {
                assert_eq!(result.err(), Some(LifecycleError::ReadinessNotReady));
                assert!(matches!(lc.phase(), LifecyclePhase::TransferWaiting { .. }));
            }
        }
        for state in [
            RecipientCloudReadiness::NotConnected,
            RecipientCloudReadiness::CapacityUnknown,
            RecipientCloudReadiness::CapacityInsufficient,
            RecipientCloudReadiness::Unknown,
        ] {
            let (mut lc, _tid) = to_waiting(&f);
            assert_eq!(
                begin_copy_with(
                    &mut lc,
                    &f,
                    f.member,
                    &readiness(&f, f.member, state, at(200)),
                    at(200),
                )
                .err(),
                Some(LifecycleError::ReadinessNotReady),
                "{state:?}"
            );
        }
        // Readiness gắn sai recipient/space.
        let (mut lc, _tid) = to_waiting(&f);
        assert_eq!(
            begin_copy_with(&mut lc, &f, f.member, &ready(&f, f.owner, at(200)), at(200),).err(),
            Some(LifecycleError::EvidenceMismatch)
        );
        let mut wrong = ready(&f, f.member, at(200));
        wrong.space_id = SpaceId::from_uuid(Uuid::from_u128(999)).unwrap();
        assert_eq!(
            begin_copy_with(&mut lc, &f, f.member, &wrong, at(200)).err(),
            Some(LifecycleError::EvidenceMismatch)
        );

        // Copy total chốt = required (không phải available): commit total
        // lệch required ±1, verified lệch total, Incomplete/Unknown, đích
        // mất kết nối, sai transfer/space đều bị chặn, pha giữ nguyên.
        let copying_with_required = |required: u64| {
            let (mut lc, tid) = to_waiting(&f);
            begin_copy_with(
                &mut lc,
                &f,
                f.member,
                &readiness(
                    &f,
                    f.member,
                    RecipientCloudReadiness::Ready {
                        available: ByteCount::new(required + 1000),
                        required: ByteCount::new(required),
                    },
                    at(200),
                ),
                at(200),
            )
            .unwrap();
            (lc, tid)
        };
        for total in [499_u64, 501, 1500] {
            let (mut lc, tid) = copying_with_required(500);
            assert_eq!(
                commit_with(
                    &mut lc,
                    &f,
                    f.member,
                    &copy_complete(&f, tid, total, at(300)),
                    &capacity(&f, f.member, 500, 1000, at(300)),
                    0,
                    1,
                    at(300),
                )
                .err(),
                Some(LifecycleError::CopyIncomplete),
                "total {total}"
            );
            assert_eq!(lc.owner(), f.owner);
        }
        for verified in [0_u64, 499, 501] {
            let (mut lc, tid) = copying_with_required(500);
            let verification = CopyVerification::Complete {
                space_id: f.space,
                transfer_id: tid,
                total: ByteCount::new(500),
                verified: ByteCount::new(verified),
                destination_still_connected: true,
                observed_at: at(290),
                valid_until: at(1190),
            };
            assert_eq!(
                commit_with(
                    &mut lc,
                    &f,
                    f.member,
                    &verification,
                    &capacity(&f, f.member, 500, 1000, at(300)),
                    0,
                    1,
                    at(300),
                )
                .err(),
                Some(LifecycleError::CopyIncomplete),
                "verified {verified}"
            );
        }
        let (mut lc, tid) = copying_with_required(500);
        let disconnected = CopyVerification::Complete {
            space_id: f.space,
            transfer_id: tid,
            total: ByteCount::new(500),
            verified: ByteCount::new(500),
            destination_still_connected: false,
            observed_at: at(290),
            valid_until: at(1190),
        };
        assert_eq!(
            commit_with(
                &mut lc,
                &f,
                f.member,
                &disconnected,
                &capacity(&f, f.member, 500, 1000, at(300)),
                0,
                1,
                at(300),
            )
            .err(),
            Some(LifecycleError::DestinationDisconnected)
        );
        for verification in [
            CopyVerification::Incomplete {
                space_id: f.space,
                transfer_id: tid,
                total: ByteCount::new(500),
                verified: ByteCount::new(500),
                observed_at: at(290),
                valid_until: at(1190),
            },
            CopyVerification::Unknown {
                space_id: f.space,
                transfer_id: tid,
                observed_at: at(290),
                valid_until: at(1190),
            },
        ] {
            assert_eq!(
                commit_with(
                    &mut lc,
                    &f,
                    f.member,
                    &verification,
                    &capacity(&f, f.member, 500, 1000, at(300)),
                    0,
                    1,
                    at(300),
                )
                .err(),
                Some(LifecycleError::CopyIncomplete)
            );
        }
        assert_eq!(
            commit_with(
                &mut lc,
                &f,
                f.member,
                &copy_complete(&f, TransferId::new(), 500, at(300)),
                &capacity(&f, f.member, 500, 1000, at(300)),
                0,
                1,
                at(300),
            )
            .err(),
            Some(LifecycleError::EvidenceMismatch)
        );
        // Capacity/ownership gắn sai recipient.
        let mut wrong_capacity = capacity(&f, f.owner, 500, 1000, at(300));
        wrong_capacity.recipient = f.owner;
        assert_eq!(
            commit_with(
                &mut lc,
                &f,
                f.member,
                &copy_complete(&f, tid, 500, at(300)),
                &wrong_capacity,
                0,
                1,
                at(300),
            )
            .err(),
            Some(LifecycleError::EvidenceMismatch)
        );

        // Dung lượng/sở hữu biên: used == limit và before == max - 1
        // không vượt; used == limit + 1, before == max, max == 0 đều
        // vượt nhưng vẫn commit + khóa đúng 7 ngày.
        for (used, limit, owned, max_owned, over) in [
            (1000_u64, 1000_u64, 0_u32, 1_u32, false),
            (1001, 1000, 0, 1, true),
            (0, 0, 0, 1, false),
            (1, 0, 0, 1, true),
            (u64::MAX, u64::MAX, 0, 1, false),
            (500, 1000, 0, 1, false),
            (500, 1000, 1, 1, true),
            (500, 1000, 2, 1, true),
            (500, 1000, 0, 0, true),
            (500, 1000, u32::MAX - 1, u32::MAX, false),
            (500, 1000, u32::MAX, u32::MAX, true),
        ] {
            let (mut lc, tid) = copying_with_required(500);
            let fx1 = effects(
                commit_with(
                    &mut lc,
                    &f,
                    f.member,
                    &copy_complete(&f, tid, 500, at(300)),
                    &capacity(&f, f.member, used, limit, at(300)),
                    owned,
                    max_owned,
                    at(300),
                )
                .unwrap(),
            );
            assert_eq!(lc.owner(), f.member);
            assert_eq!(
                lc.over_limit().is_some(),
                over,
                "{used} {limit} {owned} {max_owned}"
            );
            if over {
                let over_limit = lc.over_limit().unwrap();
                assert_eq!(over_limit.since, at(300));
                assert_eq!(over_limit.resolve_by, at(300 + OVER_LIMIT_RESOLVE_SECS));
                assert!(!over_limit.overdue_noted);
                assert_eq!(
                    lc.effective_status(),
                    Some(SpaceStatus::Locked(LockReason::CloudQuotaOrPolicy))
                );
                assert_eq!(
                    qa_count(
                        &fx1,
                        LifecycleEffect::Audit(LifecycleEventKind::OverLimitStarted)
                    ),
                    1
                );
            } else {
                assert_eq!(lc.effective_status(), Some(SpaceStatus::DraftOrInvited));
                assert_eq!(
                    qa_count(
                        &fx1,
                        LifecycleEffect::Audit(LifecycleEventKind::OverLimitStarted)
                    ),
                    0
                );
            }
            qa_assert_no_deleted_only_effects(&fx1);
            round_trip(&lc, at(400));
        }
        // Tổng chép 0 commit được với total 0, không với total 1.
        let (mut lc, tid) = copying_with_required(0);
        assert_eq!(
            commit_with(
                &mut lc,
                &f,
                f.member,
                &copy_complete(&f, tid, 1, at(300)),
                &capacity(&f, f.member, 0, 1000, at(300)),
                0,
                1,
                at(300),
            )
            .err(),
            Some(LifecycleError::CopyIncomplete)
        );
        commit_with(
            &mut lc,
            &f,
            f.member,
            &copy_complete(&f, tid, 0, at(300)),
            &capacity(&f, f.member, 0, 1000, at(300)),
            0,
            1,
            at(300),
        )
        .unwrap();
        assert_eq!(lc.owner(), f.member);
    }

    #[test]
    fn qa_over_limit_resolve_evidence_bounds_and_phases() {
        let f = fx();
        // Bằng chứng trong hạn mức biên: owned == max và used == limit
        // đạt; owned == max + 1 hoặc used == limit + 1 không chứng minh.
        for (owned, max_owned, used, limit, ok) in [
            (1_u32, 1_u32, 1000_u64, 1000_u64, true),
            (2, 1, 500, 1000, false),
            (1, 1, 1001, 1000, false),
            (0, 0, 0, 0, true),
            (1, 0, 0, 0, false),
            (u32::MAX, u32::MAX, u64::MAX, u64::MAX, true),
        ] {
            let (mut lc, _tid) = qa_over_limit(&f);
            let operation = op();
            let result = lc.resolve_over_limit(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::ResolveOverLimit,
                    at(400),
                ),
                &qa_within(&f, f.member, owned, max_owned, used, limit, at(400)),
                at(400),
            );
            assert_eq!(result.is_ok(), ok, "{owned} {max_owned} {used} {limit}");
            if !ok {
                assert_eq!(result.err(), Some(LifecycleError::WithinLimitNotProven));
                assert!(lc.over_limit().is_some());
            }
        }
        // Within gắn sai owner/space; resolve ở hold được, ở
        // DeletePending/Deleted bị chặn pha.
        let (mut lc, _tid) = qa_over_limit(&f);
        let operation = op();
        assert_eq!(
            lc.resolve_over_limit(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::ResolveOverLimit,
                    at(400),
                ),
                &qa_within(&f, f.owner, 1, 1, 500, 1000, at(400)),
                at(400),
            )
            .err(),
            Some(LifecycleError::EvidenceMismatch)
        );
        let operation = op();
        lc.request_delete(
            &snap(&f, &lc, f.member),
            operation,
            &ev(
                &f,
                f.member,
                operation,
                SensitiveOperationKind::DeleteSpace,
                at(500),
            ),
            at(500),
        )
        .unwrap();
        assert!(matches!(lc.phase(), LifecyclePhase::RecoveryHold { .. }));
        assert!(lc.over_limit().is_some());
        round_trip(&lc, at(600));
        let operation = op();
        lc.resolve_over_limit(
            &snap(&f, &lc, f.member),
            operation,
            &ev(
                &f,
                f.member,
                operation,
                SensitiveOperationKind::ResolveOverLimit,
                at(700),
            ),
            &qa_within(&f, f.member, 1, 1, 500, 1000, at(700)),
            at(700),
        )
        .unwrap();
        assert_eq!(lc.over_limit(), None);
        assert_eq!(lc.effective_status(), Some(SpaceStatus::RecoveryHold));

        let (mut lc, _tid) = qa_over_limit(&f);
        let operation = op();
        lc.change_delete_mode(
            &snap(&f, &lc, f.member),
            operation,
            &ev(
                &f,
                f.member,
                operation,
                SensitiveOperationKind::ChangeDeleteMode,
                at(400),
            ),
            DeleteMode::Immediate,
            at(400),
        )
        .unwrap();
        let operation = op();
        lc.request_delete(
            &snap(&f, &lc, f.member),
            operation,
            &ev(
                &f,
                f.member,
                operation,
                SensitiveOperationKind::DeleteSpace,
                at(500),
            ),
            at(500),
        )
        .unwrap();
        assert!(matches!(
            lc.phase(),
            LifecyclePhase::DeletePendingProvider { .. }
        ));
        let operation = op();
        assert_eq!(
            lc.resolve_over_limit(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::ResolveOverLimit,
                    at(600),
                ),
                &qa_within(&f, f.member, 1, 1, 500, 1000, at(600)),
                at(600),
            )
            .err(),
            Some(LifecycleError::InvalidPhase)
        );
        lc.confirm_provider_deletion(
            &provider_ev(&f, 10, 10, ProviderDeletionOutcome::Complete, at(700)),
            at(700),
        )
        .unwrap();
        assert_eq!(lc.over_limit(), None);
        let operation = op();
        assert_eq!(
            lc.resolve_over_limit(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::ResolveOverLimit,
                    at(800),
                ),
                &qa_within(&f, f.member, 1, 1, 500, 1000, at(800)),
                at(800),
            )
            .err(),
            Some(LifecycleError::InvalidPhase)
        );
    }

    #[test]
    fn qa_expiry_extend_boundaries_phases_and_repeats() {
        let f = fx();
        // Expiry evidence: now == deadline - 1 chưa tới hạn, == và > được.
        for (now_offset, ok) in [(-1_i64, false), (0, true), (1, true)] {
            let mut lc = agg(&f, DeleteMode::Recovery24h);
            let now = at(1000 + now_offset);
            let result = lc.observe_space_expiry(
                op(),
                &qa_expiry(&f, at(1000), ExpiryBehavior::CeaseAccess, now),
                now,
            );
            assert_eq!(result.is_ok(), ok);
            if !ok {
                assert_eq!(result.err(), Some(LifecycleError::DeadlineNotReached));
                assert!(!lc.expired_awaiting_extension());
            }
        }
        // CeaseAccess ở Waiting/CopyVoluntary/solo + hiệu ứng chính xác.
        let (mut lc, _tid) = to_waiting(&f);
        let fx1 = effects(
            lc.observe_space_expiry(
                op(),
                &qa_expiry(&f, at(1000), ExpiryBehavior::CeaseAccess, at(1000)),
                at(1000),
            )
            .unwrap(),
        );
        assert_eq!(
            fx1,
            vec![
                LifecycleEffect::Audit(LifecycleEventKind::SpaceExpiredAccessCeased),
                LifecycleEffect::Notify {
                    target: NotifyTarget::Owner,
                    kind: LifecycleEventKind::SpaceExpiredAccessCeased,
                },
                LifecycleEffect::Notify {
                    target: NotifyTarget::Member,
                    kind: LifecycleEventKind::SpaceExpiredAccessCeased,
                },
                LifecycleEffect::RevokeMemberLeases,
                LifecycleEffect::CancelInvites,
                LifecycleEffect::ClearDeviceCacheOnNextConnect,
            ]
        );
        qa_assert_no_deleted_only_effects(&fx1);
        assert!(matches!(lc.phase(), LifecyclePhase::TransferWaiting { .. }));
        round_trip(&lc, at(1100));
        // Extend trong Waiting, rồi expiry lại áp dụng lần nữa.
        let operation = op();
        let fx1 = effects(
            lc.extend_space(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ExtendSpace,
                    at(1200),
                ),
                at(1201),
                at(1200),
            )
            .unwrap(),
        );
        assert_eq!(
            fx1,
            vec![
                LifecycleEffect::Audit(LifecycleEventKind::SpaceExtended),
                LifecycleEffect::Notify {
                    target: NotifyTarget::Member,
                    kind: LifecycleEventKind::SpaceExtended,
                },
            ]
        );
        lc.observe_space_expiry(
            op(),
            &qa_expiry(&f, at(1201), ExpiryBehavior::CeaseAccess, at(1201)),
            at(1201),
        )
        .unwrap();
        assert!(lc.expired_awaiting_extension());

        let (mut lc, _tid) = to_copying(&f);
        lc.observe_space_expiry(
            op(),
            &qa_expiry(&f, at(1000), ExpiryBehavior::CeaseAccess, at(1000)),
            at(1000),
        )
        .unwrap();
        assert!(lc.expired_awaiting_extension());
        // Commit tự nguyện khi hết hạn bị chặn; extend trong Copying rồi
        // commit được.
        assert_eq!(
            commit_with(
                &mut lc,
                &f,
                f.member,
                &copy_complete(&f, _tid, 500, at(1100)),
                &capacity(&f, f.member, 500, 1000, at(1100)),
                0,
                1,
                at(1100),
            )
            .err(),
            Some(LifecycleError::NotAuthorized)
        );
        let operation = op();
        lc.extend_space(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::ExtendSpace,
                at(1200),
            ),
            at(9999),
            at(1200),
        )
        .unwrap();
        commit_with(
            &mut lc,
            &f,
            f.member,
            &copy_complete(&f, _tid, 500, at(1300)),
            &capacity(&f, f.member, 500, 1000, at(1300)),
            0,
            1,
            at(1300),
        )
        .unwrap();

        // Extend hạn bằng/quá khứ bị chặn, now + 1 được; member/secondary
        // bị chặn; chưa hết hạn thì InvalidPhase.
        for (new_deadline, ok) in [(999_i64, false), (1000, false), (1001, true)] {
            let mut lc = qa_expired(&f);
            let operation = op();
            let result = lc.extend_space(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ExtendSpace,
                    at(1000),
                ),
                at(new_deadline),
                at(1000),
            );
            assert_eq!(result.is_ok(), ok, "{new_deadline}");
            if !ok {
                assert_eq!(result.err(), Some(LifecycleError::DeadlinePassed));
                assert!(lc.expired_awaiting_extension());
            }
        }
        let mut lc = qa_expired(&f);
        let operation = op();
        assert_eq!(
            lc.extend_space(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::ExtendSpace,
                    at(1100),
                ),
                at(9999),
                at(1100),
            )
            .err(),
            Some(LifecycleError::InvalidPhase)
        );
        let operation = op();
        assert_eq!(
            lc.extend_space(
                &qa_snap_dev(&f, &lc, f.owner, qa_secondary()),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ExtendSpace,
                    at(1100),
                ),
                at(9999),
                at(1100),
            )
            .err(),
            Some(LifecycleError::NotAuthorized)
        );
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        assert_eq!(
            lc.extend_space(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ExtendSpace,
                    at(100)
                ),
                at(9999),
                at(100),
            )
            .err(),
            Some(LifecycleError::InvalidPhase)
        );

        // Expiry DeleteSpace: Recovery vào hold nguyên nhân SpaceExpiry
        // người yêu cầu System; Immediate vào provider; đang chép hủy chép.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let fx1 = effects(
            lc.observe_space_expiry(
                op(),
                &qa_expiry(&f, at(1000), ExpiryBehavior::DeleteSpace, at(1000)),
                at(1000),
            )
            .unwrap(),
        );
        assert_eq!(
            fx1,
            vec![
                LifecycleEffect::Audit(LifecycleEventKind::DeleteRequested),
                LifecycleEffect::Notify {
                    target: NotifyTarget::Owner,
                    kind: LifecycleEventKind::DeleteRequested,
                },
                LifecycleEffect::Notify {
                    target: NotifyTarget::Member,
                    kind: LifecycleEventKind::DeleteRequested,
                },
                LifecycleEffect::RevokeLeases,
                LifecycleEffect::CancelInvites,
            ]
        );
        assert!(matches!(
            lc.phase(),
            LifecyclePhase::RecoveryHold {
                cause: DeleteCause::SpaceExpiry,
                requested_by: DeleteRequester::System,
                ..
            }
        ));
        round_trip(&lc, at(1100));
        // Chủ khôi phục hold hết hạn: thành viên bị loại (System yêu cầu).
        let operation = op();
        lc.recover(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::Recover,
                at(1200),
            ),
            at(1200),
        )
        .unwrap();
        assert_eq!(lc.member(), None);

        let (mut lc, tid) = to_copying(&f);
        let fx1 = effects(
            lc.observe_space_expiry(
                op(),
                &qa_expiry(&f, at(1000), ExpiryBehavior::DeleteSpace, at(1000)),
                at(1000),
            )
            .unwrap(),
        );
        assert_eq!(
            qa_count(
                &fx1,
                LifecycleEffect::CancelCopyAndCleanupDestination { transfer_id: tid },
            ),
            1
        );
        assert!(matches!(lc.phase(), LifecyclePhase::RecoveryHold { .. }));

        // Lặp expiry: CeaseAccess đã hết hạn NoChange kể cả DeletePending;
        // DeleteSpace ở DeletePending/Deleted InvalidPhase.
        let mut lc = qa_expired(&f);
        let operation = op();
        lc.change_delete_mode(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::ChangeDeleteMode,
                at(1100),
            ),
            DeleteMode::Immediate,
            at(1100),
        )
        .unwrap();
        let operation = op();
        lc.request_delete(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::DeleteSpace,
                at(1200),
            ),
            at(1200),
        )
        .unwrap();
        assert!(matches!(
            lc.phase(),
            LifecyclePhase::DeletePendingProvider { .. }
        ));
        assert!(lc.expired_awaiting_extension());
        round_trip(&lc, at(1300));
        assert_eq!(
            lc.observe_space_expiry(
                op(),
                &qa_expiry(&f, at(1000), ExpiryBehavior::CeaseAccess, at(1400)),
                at(1400),
            )
            .unwrap(),
            TransitionOutcome::NoChange
        );
        assert_eq!(
            lc.observe_space_expiry(
                op(),
                &qa_expiry(&f, at(1000), ExpiryBehavior::DeleteSpace, at(1500)),
                at(1500),
            )
            .err(),
            Some(LifecycleError::InvalidPhase)
        );
        lc.confirm_provider_deletion(
            &provider_ev(&f, 10, 10, ProviderDeletionOutcome::Complete, at(1600)),
            at(1600),
        )
        .unwrap();
        assert!(!lc.expired_awaiting_extension());
        for behavior in [ExpiryBehavior::CeaseAccess, ExpiryBehavior::DeleteSpace] {
            assert_eq!(
                lc.observe_space_expiry(
                    op(),
                    &qa_expiry(&f, at(1000), behavior, at(1700)),
                    at(1700),
                )
                .err(),
                Some(LifecycleError::InvalidPhase)
            );
        }
        round_trip(&lc, at(1800));
    }

    #[test]
    fn observe_member_joined_with_audit_fresh_appends_exact_entry() {
        // Composite tươi: Applied đúng bốn hiệu ứng vòng đời,
        // đúng một entry audit mới sequence 2 exact mọi trục
        // (nguồn Lifecycle(op), kind MemberJoined, actor ứng
        // viên, không item/deadline, occurred_at = now), vòng
        // đời thành viên/policy +1/epoch nguyên.
        let f = fx();
        let mut lc = agg_solo(&f, DeleteMode::Recovery24h);
        let mut log = audit_log(&f, 10, 0);
        let operation = op();
        let fx1 = effects(
            lc.observe_member_joined_with_audit(&mut log, operation, f.member, at(100))
                .unwrap(),
        );
        assert_eq!(
            fx1,
            vec![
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
            ]
        );
        assert_eq!(lc.member(), Some(f.member));
        assert_eq!(lc.policy_version(), PolicyVersion::new(2));
        assert_eq!(lc.epoch(), Epoch::INITIAL);
        let record = log.to_record();
        assert_eq!(record.entries().len(), 2);
        let entry = &record.entries()[1];
        assert_eq!(entry.sequence, 2);
        assert_eq!(entry.source, SpaceAuditSource::Lifecycle(operation));
        assert_eq!(
            entry.kind,
            SpaceAuditKind::Lifecycle(LifecycleEventKind::MemberJoined)
        );
        assert_eq!(entry.actor, SpaceAuditActor::Account(f.member));
        assert_eq!(entry.item_id, None);
        assert_eq!(entry.recovery_deadline, None);
        assert_eq!(entry.occurred_at, at(100));
        assert_eq!(log.last_sequence(), 2);
        assert_eq!(log.tracked_count(), 2);
    }

    #[test]
    fn observe_member_joined_with_audit_conflicts_write_no_audit() {
        // Mọi đường xung đột của composite không ghi audit,
        // không ack lặng, vòng đời nguyên trạng: pha audit
        // Deleted, kế hoạch append AlreadyApplied (entry exact
        // đã có từ lần join trước, thành viên đã rời), quan sát
        // lỗi (đã có thành viên), audit đầy trần, đồng hồ audit
        // lùi, sổ audit khác space.
        let f = fx();

        // Pha Deleted: đóng sổ bằng entry SpaceDeleted rồi
        // composite chối, vòng đời vẫn solo, sổ giữ tombstone.
        let mut lc = agg_solo(&f, DeleteMode::Recovery24h);
        let mut log = audit_log(&f, 10, 0);
        log.close_with_final_entry(
            VerifiedSpaceAuditAppendAssertion::from_server_verification(
                f.space,
                SpaceAuditSource::Lifecycle(op()),
                SpaceAuditKind::Lifecycle(LifecycleEventKind::SpaceDeleted),
                SpaceAuditActor::Account(f.owner),
                None,
                None,
                at(10),
                None,
                None,
            ),
            at(10),
        )
        .unwrap();
        assert_eq!(
            lc.observe_member_joined_with_audit(&mut log, op(), f.member, at(100))
                .err(),
            Some(LifecycleError::InvalidPhase)
        );
        assert_eq!(lc.member(), None);
        assert_eq!(log.last_sequence(), 2);
        assert_eq!(log.tracked_count(), 0);

        // Kế hoạch AlreadyApplied: join qua composite, rời qua
        // quan sát trần, trình lại đúng op/thành viên/mốc cũ —
        // entry exact đã có nên xung đột, không quan sát tiếp,
        // không entry thứ hai.
        let mut lc = agg_solo(&f, DeleteMode::Recovery24h);
        let mut log = audit_log(&f, 10, 0);
        let operation = op();
        lc.observe_member_joined_with_audit(&mut log, operation, f.member, at(100))
            .unwrap();
        lc.observe_member_departure(op(), f.member, at(200))
            .unwrap();
        assert_eq!(
            lc.observe_member_joined_with_audit(&mut log, operation, f.member, at(100))
                .err(),
            Some(LifecycleError::OperationConflict)
        );
        assert_eq!(lc.member(), None);
        assert_eq!(log.tracked_count(), 2);
        assert_eq!(log.last_sequence(), 2);

        // Quan sát lỗi: đã có thành viên, kế hoạch audit qua
        // nhưng quan sát chối — audit không commit.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let mut log = audit_log(&f, 10, 0);
        assert_eq!(
            lc.observe_member_joined_with_audit(&mut log, op(), account(3), at(100))
                .err(),
            Some(LifecycleError::OperationConflict)
        );
        assert_eq!(lc.member(), Some(f.member));
        assert_eq!(log.tracked_count(), 1);
        assert_eq!(log.last_sequence(), 1);

        // Audit đầy trần genesis nhỏ (SpaceCreated lấp trần 1):
        // fail-closed, không tự purge/nới trần.
        let mut lc = agg_solo(&f, DeleteMode::Recovery24h);
        let mut log = audit_log(&f, 1, 0);
        assert_eq!(
            lc.observe_member_joined_with_audit(&mut log, op(), f.member, at(100))
                .err(),
            Some(LifecycleError::OperationConflict)
        );
        assert_eq!(lc.member(), None);
        assert_eq!(log.tracked_count(), 1);

        // Đồng hồ audit lùi: genesis audit tại at(100), join
        // tại at(50).
        let mut lc = agg_solo(&f, DeleteMode::Recovery24h);
        let mut log = audit_log(&f, 10, 100);
        assert_eq!(
            lc.observe_member_joined_with_audit(&mut log, op(), f.member, at(50))
                .err(),
            Some(LifecycleError::ClockRollback)
        );
        assert_eq!(lc.member(), None);
        assert_eq!(log.tracked_count(), 1);

        // Sổ audit khác space: lệch cấu trúc trước mọi kiểm.
        let mut lc = agg_solo(&f, DeleteMode::Recovery24h);
        let other = Fx {
            space: SpaceId::new(),
            ..fx()
        };
        let mut log = audit_log(&other, 10, 0);
        assert_eq!(
            lc.observe_member_joined_with_audit(&mut log, op(), f.member, at(100))
                .err(),
            Some(LifecycleError::SnapshotMismatch)
        );
        assert_eq!(lc.member(), None);
        assert_eq!(log.tracked_count(), 1);
    }

    #[test]
    fn qa_member_join_departure_every_phase_and_blockers() {
        let f = fx();
        // Join chỉ Open solo sạch: trùng chủ, đã có thành viên, khóa bảo
        // mật/cloud, hết hạn, vượt hạn mức, pending xóa nguồn đều chặn;
        // gỡ từng điều kiện thì join được.
        let mut lc = agg_solo(&f, DeleteMode::Recovery24h);
        assert_eq!(
            lc.observe_member_joined(op(), f.owner, at(100)).err(),
            Some(LifecycleError::InvalidPhase)
        );
        let fx1 = effects(lc.observe_member_joined(op(), f.member, at(100)).unwrap());
        assert_eq!(
            fx1,
            vec![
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
            ]
        );
        qa_assert_no_deleted_only_effects(&fx1);
        assert_eq!(lc.effective_status(), Some(SpaceStatus::Active));
        assert_eq!(
            lc.observe_member_joined(op(), account(3), at(200)).err(),
            Some(LifecycleError::InvalidPhase)
        );

        let mut lc = agg_solo(&f, DeleteMode::Recovery24h);
        lc.set_security_lock(op(), at(100)).unwrap();
        assert_eq!(
            lc.observe_member_joined(op(), f.member, at(200)).err(),
            Some(LifecycleError::InvalidPhase)
        );
        let operation = op();
        lc.clear_security_lock(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::ClearSecurityLock,
                at(300),
            ),
            at(300),
        )
        .unwrap();
        lc.observe_member_joined(op(), f.member, at(400)).unwrap();

        let mut lc = agg_solo(&f, DeleteMode::Recovery24h);
        lc.set_cloud_quota_policy_lock(
            op(),
            &qa_cloud(&f, f.owner, CloudPolicyState::Locked, at(100)),
            at(100),
        )
        .unwrap();
        assert_eq!(
            lc.observe_member_joined(op(), f.member, at(200)).err(),
            Some(LifecycleError::InvalidPhase)
        );
        lc.clear_cloud_quota_policy_lock_by_system(
            op(),
            &qa_cloud(&f, f.owner, CloudPolicyState::Restored, at(300)),
            at(300),
        )
        .unwrap();
        lc.observe_member_joined(op(), f.member, at(400)).unwrap();

        let mut lc = agg_solo(&f, DeleteMode::Recovery24h);
        lc.observe_space_expiry(
            op(),
            &qa_expiry(&f, at(1000), ExpiryBehavior::CeaseAccess, at(1000)),
            at(1000),
        )
        .unwrap();
        assert_eq!(
            lc.observe_member_joined(op(), f.member, at(1100)).err(),
            Some(LifecycleError::InvalidPhase)
        );
        let operation = op();
        lc.extend_space(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::ExtendSpace,
                at(1200),
            ),
            at(9999),
            at(1200),
        )
        .unwrap();
        lc.observe_member_joined(op(), f.member, at(1300)).unwrap();

        // Vượt hạn mức + pending: resolve xong vẫn pending chặn; xác nhận
        // xóa nguồn xong mới join được.
        let (mut lc, tid) = qa_over_limit(&f);
        assert_eq!(
            lc.observe_member_joined(op(), account(3), at(400)).err(),
            Some(LifecycleError::InvalidPhase)
        );
        let operation = op();
        lc.resolve_over_limit(
            &snap(&f, &lc, f.member),
            operation,
            &ev(
                &f,
                f.member,
                operation,
                SensitiveOperationKind::ResolveOverLimit,
                at(500),
            ),
            &qa_within(&f, f.member, 1, 1, 500, 1000, at(500)),
            at(500),
        )
        .unwrap();
        assert_eq!(
            lc.observe_member_joined(op(), account(3), at(600)).err(),
            Some(LifecycleError::InvalidPhase)
        );
        lc.confirm_source_deletion(
            &source_ev(&f, tid, SourceDeletionOutcome::Complete, at(700)),
            at(700),
        )
        .unwrap();
        lc.observe_member_joined(op(), account(3), at(800)).unwrap();
        assert_eq!(lc.owner(), f.member);
        assert_eq!(lc.member(), Some(account(3)));

        // Departure từng pha: epoch/policy tăng, hiệu ứng chính xác,
        // Waiting/CopyVoluntary về Open, closure giữ pha, hold tắt cờ
        // thành viên, DeletePending giữ pha, Deleted bị chặn.
        for phase in QA_PHASES {
            let (mut lc, tid) = qa_phase(&f, phase);
            let epoch = lc.epoch();
            let policy = lc.policy_version();
            let result = lc.observe_member_departure(op(), f.member, at(1000));
            match phase {
                QaPhase::OpenSolo | QaPhase::Deleted => {
                    assert_eq!(
                        result.err(),
                        Some(LifecycleError::InvalidPhase),
                        "{phase:?}"
                    );
                }
                _ => {
                    let fx1 = effects(result.unwrap());
                    assert_eq!(lc.member(), None, "{phase:?}");
                    assert_eq!(lc.epoch().get(), epoch.get() + 1, "{phase:?}");
                    assert_eq!(lc.policy_version().get(), policy.get() + 1, "{phase:?}");
                    assert_eq!(
                        qa_count(&fx1, LifecycleEffect::RotateEpoch(lc.epoch())),
                        1,
                        "{phase:?}"
                    );
                    assert_eq!(qa_count(&fx1, LifecycleEffect::CancelInvites), 1);
                    assert_eq!(
                        qa_count(&fx1, LifecycleEffect::ClearDeviceCacheOnNextConnect),
                        1
                    );
                    qa_assert_no_deleted_only_effects(&fx1);
                    match phase {
                        QaPhase::Waiting | QaPhase::CopyVoluntary | QaPhase::Open => {
                            assert_eq!(lc.phase(), LifecyclePhase::Open, "{phase:?}");
                        }
                        QaPhase::ClosurePending => assert!(matches!(
                            lc.phase(),
                            LifecyclePhase::TransferPendingClosure { .. }
                        )),
                        QaPhase::CopyClosure => assert!(matches!(
                            lc.phase(),
                            LifecyclePhase::TransferCopying {
                                origin: TransferOrigin::AccountClosure,
                                ..
                            }
                        )),
                        QaPhase::Hold => assert!(matches!(
                            lc.phase(),
                            LifecyclePhase::RecoveryHold {
                                member_present_at_request: false,
                                ..
                            }
                        )),
                        QaPhase::Provider => assert!(matches!(
                            lc.phase(),
                            LifecyclePhase::DeletePendingProvider { .. }
                        )),
                        QaPhase::OpenSolo | QaPhase::Deleted => unreachable!(),
                    }
                    if phase == QaPhase::CopyVoluntary {
                        assert_eq!(
                            qa_count(
                                &fx1,
                                LifecycleEffect::CancelCopyAndCleanupDestination {
                                    transfer_id: tid.unwrap(),
                                },
                            ),
                            1
                        );
                    } else {
                        assert!(
                            !fx1.iter().any(|effect| matches!(
                                effect,
                                LifecycleEffect::CancelCopyAndCleanupDestination { .. }
                            )),
                            "{phase:?}"
                        );
                    }
                    round_trip(&lc, at(1100));
                }
            }
        }
        // Departure người không phải thành viên/chủ/ngoài đều InvalidPhase.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        for departed in [f.owner, account(9)] {
            assert_eq!(
                lc.observe_member_departure(op(), departed, at(100)).err(),
                Some(LifecycleError::InvalidPhase)
            );
        }
        assert_eq!(lc.member(), Some(f.member));
        // Rời rồi join lại người khác; thành viên cũ không còn quyền.
        lc.observe_member_departure(op(), f.member, at(200))
            .unwrap();
        assert!(!lc.authorize_action(&snap(&f, &lc, f.member), Action::View, at(300)));
        lc.observe_member_joined(op(), account(3), at(300)).unwrap();
        assert!(lc.authorize_action(&snap(&f, &lc, account(3)), Action::View, at(400)));

        // Thành viên rời khi đang chép đóng tài khoản: commit không còn
        // thực hiện được, deadline timeout xóa, thông báo chỉ email chủ cũ.
        let (mut lc, tid) = qa_to_closure_copying(&f);
        lc.observe_member_departure(op(), f.member, at(300))
            .unwrap();
        round_trip(&lc, at(400));
        assert_eq!(
            commit_with(
                &mut lc,
                &f,
                f.member,
                &copy_complete(&f, tid, 500, at(500)),
                &capacity(&f, f.member, 500, 1000, at(500)),
                0,
                1,
                at(500),
            )
            .err(),
            Some(LifecycleError::MembershipMismatch)
        );
        let deadline = at(100 + ACCOUNT_CLOSURE_TRANSFER_SECS);
        let fx1 = effects(lc.observe_time(deadline).unwrap());
        assert!(
            !fx1.iter().any(|effect| matches!(
                effect,
                LifecycleEffect::Notify {
                    target: NotifyTarget::Member,
                    ..
                }
            )),
            "no member notify after departure"
        );
        assert!(has(
            &fx1,
            LifecycleEffect::Notify {
                target: NotifyTarget::FormerOwnerEmail(f.owner),
                kind: LifecycleEventKind::TransferTimedOut,
            }
        ));
        round_trip(&lc, deadline);
    }

    #[test]
    fn qa_change_delete_mode_matrix_and_application() {
        let f = fx();
        // Đổi chế độ ở Waiting rồi hủy chuyển: yêu cầu xóa sau dùng chế độ mới.
        let (mut lc, _tid) = to_waiting(&f);
        let operation = op();
        let fx1 = effects(
            lc.change_delete_mode(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ChangeDeleteMode,
                    at(200),
                ),
                DeleteMode::Immediate,
                at(200),
            )
            .unwrap(),
        );
        assert_eq!(
            fx1,
            vec![
                LifecycleEffect::Audit(LifecycleEventKind::DeleteModeChanged),
                LifecycleEffect::Notify {
                    target: NotifyTarget::Member,
                    kind: LifecycleEventKind::DeleteModeChanged,
                },
            ]
        );
        qa_assert_no_deleted_only_effects(&fx1);
        lc.cancel_transfer(&snap(&f, &lc, f.owner), op(), at(300))
            .unwrap();
        let operation = op();
        lc.request_delete(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::DeleteSpace,
                at(400),
            ),
            at(400),
        )
        .unwrap();
        assert!(matches!(
            lc.phase(),
            LifecyclePhase::DeletePendingProvider { .. }
        ));
        // Solo đổi chế độ không thông báo thành viên; cùng chế độ NoChange
        // nhưng bằng chứng sai vẫn lỗi.
        let mut lc = agg_solo(&f, DeleteMode::Immediate);
        let operation = op();
        let fx1 = effects(
            lc.change_delete_mode(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ChangeDeleteMode,
                    at(100),
                ),
                DeleteMode::Recovery24h,
                at(100),
            )
            .unwrap(),
        );
        assert_eq!(
            fx1,
            vec![LifecycleEffect::Audit(
                LifecycleEventKind::DeleteModeChanged
            )]
        );
        let operation = op();
        let mut evidence = ev(
            &f,
            f.owner,
            operation,
            SensitiveOperationKind::ChangeDeleteMode,
            at(200),
        );
        evidence.valid_until = at(200);
        assert_eq!(
            lc.change_delete_mode(
                &snap(&f, &lc, f.owner),
                operation,
                &evidence,
                DeleteMode::Recovery24h,
                at(200),
            )
            .err(),
            Some(LifecycleError::EvidenceExpired)
        );
        // Đổi chế độ khi khóa/hết hạn/vượt hạn mức vẫn được (chủ, Open).
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        lc.set_security_lock(op(), at(100)).unwrap();
        let operation = op();
        lc.change_delete_mode(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::ChangeDeleteMode,
                at(200),
            ),
            DeleteMode::Immediate,
            at(200),
        )
        .unwrap();
        assert_eq!(lc.delete_mode(), DeleteMode::Immediate);
        round_trip(&lc, at(300));
    }

    #[test]
    fn qa_locks_interactions_status_priority_and_notify_targets() {
        let f = fx();
        // Khóa bảo mật + cloud + vượt hạn mức: ưu tiên trạng thái và gỡ
        // từng lớp không gỡ lớp khác.
        let (mut lc, _tid) = qa_over_limit(&f);
        lc.set_cloud_quota_policy_lock(
            op(),
            &qa_cloud(&f, f.member, CloudPolicyState::Locked, at(400)),
            at(400),
        )
        .unwrap();
        let fx1 = effects(lc.set_security_lock(op(), at(500)).unwrap());
        assert_eq!(
            fx1,
            vec![
                LifecycleEffect::Audit(LifecycleEventKind::SecurityLockSet),
                LifecycleEffect::Notify {
                    target: NotifyTarget::Owner,
                    kind: LifecycleEventKind::SecurityLockSet,
                },
                LifecycleEffect::RevokeLeases,
                LifecycleEffect::CancelInvites,
                LifecycleEffect::ClearDeviceCacheOnNextConnect,
            ]
        );
        assert_eq!(
            lc.effective_status(),
            Some(SpaceStatus::Locked(LockReason::SecurityEvent))
        );
        let operation = op();
        lc.clear_security_lock(
            &snap(&f, &lc, f.member),
            operation,
            &ev(
                &f,
                f.member,
                operation,
                SensitiveOperationKind::ClearSecurityLock,
                at(600),
            ),
            at(600),
        )
        .unwrap();
        assert_eq!(
            lc.effective_status(),
            Some(SpaceStatus::Locked(LockReason::CloudQuotaOrPolicy))
        );
        lc.clear_cloud_quota_policy_lock_by_system(
            op(),
            &qa_cloud(&f, f.member, CloudPolicyState::Restored, at(700)),
            at(700),
        )
        .unwrap();
        assert_eq!(
            lc.effective_status(),
            Some(SpaceStatus::Locked(LockReason::CloudQuotaOrPolicy)),
            "over-limit still locks"
        );
        round_trip(&lc, at(800));

        // Bằng chứng cloud sai trạng thái/chủ/space đều lỗi kể cả NoChange.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        for state in [CloudPolicyState::Restored, CloudPolicyState::Unknown] {
            assert_eq!(
                lc.set_cloud_quota_policy_lock(
                    op(),
                    &qa_cloud(&f, f.owner, state, at(100)),
                    at(100),
                )
                .err(),
                Some(LifecycleError::EvidenceMismatch)
            );
        }
        assert_eq!(
            lc.set_cloud_quota_policy_lock(
                op(),
                &qa_cloud(&f, f.member, CloudPolicyState::Locked, at(100)),
                at(100),
            )
            .err(),
            Some(LifecycleError::EvidenceMismatch)
        );
        lc.set_cloud_quota_policy_lock(
            op(),
            &qa_cloud(&f, f.owner, CloudPolicyState::Locked, at(200)),
            at(200),
        )
        .unwrap();
        for state in [CloudPolicyState::Locked, CloudPolicyState::Unknown] {
            assert_eq!(
                lc.clear_cloud_quota_policy_lock_by_system(
                    op(),
                    &qa_cloud(&f, f.owner, state, at(300)),
                    at(300),
                )
                .err(),
                Some(LifecycleError::EvidenceMismatch)
            );
        }
        assert!(lc.cloud_quota_policy_lock());

        // Đặt/gỡ khóa lúc chờ chuyển chủ đóng tài khoản: bảng đóng H4
        // không có khóa bảo mật/cloud cho `FormerOwnerEmail` nên phía
        // phát lọc cựu chủ theo predicate — chỉ thành viên hiện tại
        // nhận, exact effects; thành viên không gỡ được khóa.
        let (mut lc, _tid) = to_closure_pending(&f);
        let fx1 = effects(lc.set_security_lock(op(), at(200)).unwrap());
        assert_eq!(
            fx1,
            vec![
                LifecycleEffect::Audit(LifecycleEventKind::SecurityLockSet),
                LifecycleEffect::Notify {
                    target: NotifyTarget::Member,
                    kind: LifecycleEventKind::SecurityLockSet,
                },
                LifecycleEffect::RevokeLeases,
                LifecycleEffect::CancelInvites,
                LifecycleEffect::ClearDeviceCacheOnNextConnect,
            ]
        );
        // Khóa cloud cùng pha chờ: cựu chủ cũng không nhận
        // `CloudLockSet`/`CloudLockCleared` ngoài bảng 9, thành viên
        // vẫn nhận cả đặt lẫn gỡ.
        let fx_cloud = effects(
            lc.set_cloud_quota_policy_lock(
                op(),
                &qa_cloud(&f, f.owner, CloudPolicyState::Locked, at(250)),
                at(250),
            )
            .unwrap(),
        );
        assert_eq!(
            fx_cloud,
            vec![
                LifecycleEffect::Audit(LifecycleEventKind::CloudLockSet),
                LifecycleEffect::Notify {
                    target: NotifyTarget::Member,
                    kind: LifecycleEventKind::CloudLockSet,
                },
                LifecycleEffect::RevokeLeases,
                LifecycleEffect::CancelInvites,
                LifecycleEffect::ClearDeviceCacheOnNextConnect,
            ]
        );
        let fx_cloud_cleared = effects(
            lc.clear_cloud_quota_policy_lock_by_system(
                op(),
                &qa_cloud(&f, f.owner, CloudPolicyState::Restored, at(275)),
                at(275),
            )
            .unwrap(),
        );
        assert_eq!(
            fx_cloud_cleared,
            vec![
                LifecycleEffect::Audit(LifecycleEventKind::CloudLockCleared),
                LifecycleEffect::Notify {
                    target: NotifyTarget::Member,
                    kind: LifecycleEventKind::CloudLockCleared,
                },
            ]
        );
        round_trip(&lc, at(300));
        let operation = op();
        assert_eq!(
            lc.clear_security_lock(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::ClearSecurityLock,
                    at(400),
                ),
                at(400),
            )
            .err(),
            Some(LifecycleError::NotAuthorized)
        );
        // Begin copy bị khóa bảo mật chặn; gỡ bằng ảnh chụp chủ (domain)
        // rồi chép được — đường gỡ thực tế khi chủ đã đóng chờ Smith chốt.
        assert_eq!(
            begin_copy_with(
                &mut lc,
                &f,
                f.member,
                &ready(&f, f.member, at(500)),
                at(500)
            )
            .err(),
            Some(LifecycleError::NotAuthorized)
        );
        let operation = op();
        let fx_cleared = effects(
            lc.clear_security_lock(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ClearSecurityLock,
                    at(600),
                ),
                at(600),
            )
            .unwrap(),
        );
        assert_eq!(
            fx_cleared,
            vec![
                LifecycleEffect::Audit(LifecycleEventKind::SecurityLockCleared),
                LifecycleEffect::Notify {
                    target: NotifyTarget::Member,
                    kind: LifecycleEventKind::SecurityLockCleared,
                },
            ]
        );
        begin_copy_with(
            &mut lc,
            &f,
            f.member,
            &ready(&f, f.member, at(700)),
            at(700),
        )
        .unwrap();

        // Vượt hạn mức còn treo khi chủ mới đóng-chọn-xóa: quá hạn xử lý
        // ở `observe_time` chỉ còn audit — `FormerOwnerEmail` +
        // `OverLimitOverdue` ngoài bảng 9 bị lọc phía phát, không hiệu
        // ứng Notify nào enqueue không được.
        let (mut lc, _tid) = qa_over_limit(&f);
        let operation = op();
        lc.close_account_and_delete_space(
            &snap(&f, &lc, f.member),
            operation,
            &ev(
                &f,
                f.member,
                operation,
                SensitiveOperationKind::CloseAccountDeleteSpace,
                at(400),
            ),
            at(400),
        )
        .unwrap();
        let fx_overdue = effects(lc.observe_time(at(300 + OVER_LIMIT_RESOLVE_SECS)).unwrap());
        assert_eq!(
            fx_overdue,
            vec![LifecycleEffect::Audit(LifecycleEventKind::OverLimitOverdue)]
        );

        // Khóa cloud đặt trong lúc chép tự nguyện: commit vẫn được và xóa
        // khóa gắn chủ cũ; khóa bảo mật đặt lúc chép chặn commit tới khi gỡ.
        let (mut lc, tid) = to_copying(&f);
        lc.set_cloud_quota_policy_lock(
            op(),
            &qa_cloud(&f, f.owner, CloudPolicyState::Locked, at(300)),
            at(300),
        )
        .unwrap();
        commit_with(
            &mut lc,
            &f,
            f.member,
            &copy_complete(&f, tid, 500, at(400)),
            &capacity(&f, f.member, 500, 1000, at(400)),
            0,
            1,
            at(400),
        )
        .unwrap();
        assert!(!lc.cloud_quota_policy_lock());

        let (mut lc, tid) = to_copying(&f);
        lc.set_security_lock(op(), at(300)).unwrap();
        assert_eq!(
            commit_with(
                &mut lc,
                &f,
                f.member,
                &copy_complete(&f, tid, 500, at(400)),
                &capacity(&f, f.member, 500, 1000, at(400)),
                0,
                1,
                at(400),
            )
            .err(),
            Some(LifecycleError::NotAuthorized)
        );
        let operation = op();
        lc.clear_security_lock(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::ClearSecurityLock,
                at(500),
            ),
            at(500),
        )
        .unwrap();
        commit_with(
            &mut lc,
            &f,
            f.member,
            &copy_complete(&f, tid, 500, at(600)),
            &capacity(&f, f.member, 500, 1000, at(600)),
            0,
            1,
            at(600),
        )
        .unwrap();

        // Xóa/hủy chuyển/khôi phục dưới khóa: chủ xóa được khi khóa bảo
        // mật/cloud, thành viên không; hủy chuyển được khi khóa; khôi
        // phục giữ nguyên khóa.
        for lock in ["security", "cloud"] {
            let mut lc = agg(&f, DeleteMode::Recovery24h);
            if lock == "security" {
                lc.set_security_lock(op(), at(100)).unwrap();
            } else {
                lc.set_cloud_quota_policy_lock(
                    op(),
                    &qa_cloud(&f, f.owner, CloudPolicyState::Locked, at(100)),
                    at(100),
                )
                .unwrap();
            }
            let operation = op();
            assert_eq!(
                lc.request_delete(
                    &snap(&f, &lc, f.member),
                    operation,
                    &ev(
                        &f,
                        f.member,
                        operation,
                        SensitiveOperationKind::DeleteSpace,
                        at(200),
                    ),
                    at(200),
                )
                .err(),
                Some(LifecycleError::NotAuthorized),
                "{lock} member delete"
            );
            let operation = op();
            lc.request_delete(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    at(200),
                ),
                at(200),
            )
            .unwrap();
            assert_eq!(lc.effective_status(), Some(SpaceStatus::RecoveryHold));
            let operation = op();
            lc.recover(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::Recover,
                    at(300),
                ),
                at(300),
            )
            .unwrap();
            if lock == "security" {
                assert!(lc.security_lock());
            } else {
                assert!(lc.cloud_quota_policy_lock());
            }
            round_trip(&lc, at(400));
        }
        let (mut lc, _tid) = to_waiting(&f);
        lc.set_security_lock(op(), at(200)).unwrap();
        lc.cancel_transfer(&snap(&f, &lc, f.owner), op(), at(300))
            .unwrap();
        assert_eq!(lc.phase(), LifecyclePhase::Open);
        assert!(lc.security_lock());
    }

    #[test]
    fn qa_authorize_action_phase_role_device_permission_matrix() {
        let f = fx();
        let actions = [
            Action::View,
            Action::AddItem,
            Action::DeleteItem {
                added_by_actor: true,
            },
            Action::DeleteItem {
                added_by_actor: false,
            },
            Action::RevokeOrConfigure,
            Action::Leave,
            Action::WithdrawOwnItemsOnLeave,
            Action::DeleteSpace,
            Action::Recover,
            Action::TransferOwnership,
            Action::ViewAuditLog,
            Action::Export,
        ];
        // Bất biến mọi pha/vai trò/thiết bị: Export luôn false; thiết bị
        // phụ chỉ View/Audit/Leave; người ngoài luôn false.
        for phase in QA_PHASES {
            let (lc, _tid) = qa_phase(&f, phase);
            for actor in [f.owner, f.member, account(9)] {
                for device in [
                    DeviceState::Active(DeviceContext::Primary),
                    qa_secondary(),
                    DeviceState::Revoked,
                    DeviceState::Unknown,
                ] {
                    let snapshot = qa_snap_dev(&f, &lc, actor, device);
                    for action in actions {
                        let allowed = lc.authorize_action(&snapshot, action, at(1000));
                        assert!(!allowed || action != Action::Export, "{phase:?} {action:?}");
                        if device == qa_secondary() {
                            assert!(
                                !allowed
                                    || matches!(
                                        action,
                                        Action::View | Action::ViewAuditLog | Action::Leave
                                    ),
                                "{phase:?} secondary {action:?}"
                            );
                        }
                        if matches!(device, DeviceState::Revoked | DeviceState::Unknown)
                            || actor == account(9)
                            || (phase == QaPhase::OpenSolo && actor == f.member)
                        {
                            assert!(!allowed, "{phase:?} {actor:?} {device:?} {action:?}");
                        }
                        if phase == QaPhase::Deleted {
                            assert!(!allowed, "deleted {action:?}");
                        }
                    }
                }
            }
        }
        // Bảng chính xác theo pha (chủ/thành viên, thiết bị chính, đủ quyền).
        // Thứ tự actions như trên.
        let expected: [(QaPhase, [bool; 12], [bool; 12]); 9] = [
            (
                QaPhase::Open,
                [
                    true, true, true, true, true, false, false, true, false, true, true, false,
                ],
                [
                    true, true, true, false, false, true, true, true, false, false, true, false,
                ],
            ),
            (
                QaPhase::OpenSolo,
                [
                    true, true, true, true, true, false, false, true, false, false, true, false,
                ],
                [false; 12],
            ),
            (
                QaPhase::Waiting,
                [
                    true, true, true, true, true, false, false, true, false, false, true, false,
                ],
                [
                    true, true, true, false, false, true, true, true, false, false, true, false,
                ],
            ),
            (
                QaPhase::CopyVoluntary,
                [
                    true, false, false, false, false, false, false, true, false, false, true, false,
                ],
                [
                    true, false, false, false, false, true, false, true, false, false, true, false,
                ],
            ),
            (
                QaPhase::ClosurePending,
                [
                    true, false, false, false, false, false, false, false, false, false, true,
                    false,
                ],
                [
                    true, false, false, false, false, true, false, false, false, false, true, false,
                ],
            ),
            (
                QaPhase::CopyClosure,
                [
                    true, false, false, false, false, false, false, false, false, false, true,
                    false,
                ],
                [
                    true, false, false, false, false, true, false, false, false, false, true, false,
                ],
            ),
            (
                QaPhase::Hold,
                [
                    false, false, false, false, false, false, false, false, true, false, true,
                    false,
                ],
                [
                    false, false, false, false, false, true, false, false, false, false, true,
                    false,
                ],
            ),
            (
                QaPhase::Provider,
                [
                    false, false, false, false, false, false, false, false, false, false, true,
                    false,
                ],
                [
                    false, false, false, false, false, true, false, false, false, false, true,
                    false,
                ],
            ),
            (QaPhase::Deleted, [false; 12], [false; 12]),
        ];
        for (phase, owner_expected, member_expected) in expected {
            let (lc, _tid) = qa_phase(&f, phase);
            for (actor, table) in [(f.owner, owner_expected), (f.member, member_expected)] {
                let snapshot = snap(&f, &lc, actor);
                for (action, want) in actions.into_iter().zip(table) {
                    assert_eq!(
                        lc.authorize_action(&snapshot, action, at(1000)),
                        want,
                        "{phase:?} owner={} {action:?}",
                        actor == f.owner
                    );
                }
            }
        }
        // Quyền thành viên từng grant một; chủ bỏ qua member_permissions.
        let lc = agg(&f, DeleteMode::Recovery24h);
        let none = MemberPermissions {
            can_view: false,
            can_add: false,
            can_delete_own_items: false,
            can_delete_space: false,
        };
        let mut snapshot = snap(&f, &lc, f.member);
        snapshot.member_permissions = none;
        for (action, want) in [
            (Action::View, false),
            (Action::AddItem, false),
            (
                Action::DeleteItem {
                    added_by_actor: true,
                },
                false,
            ),
            (Action::DeleteSpace, false),
            (Action::Leave, true),
            (Action::ViewAuditLog, true),
            (Action::WithdrawOwnItemsOnLeave, true),
        ] {
            assert_eq!(
                lc.authorize_action(&snapshot, action, at(100)),
                want,
                "{action:?}"
            );
        }
        for (permissions, action) in [
            (
                MemberPermissions {
                    can_view: true,
                    ..none
                },
                Action::View,
            ),
            (
                MemberPermissions {
                    can_add: true,
                    ..none
                },
                Action::AddItem,
            ),
            (
                MemberPermissions {
                    can_delete_own_items: true,
                    ..none
                },
                Action::DeleteItem {
                    added_by_actor: true,
                },
            ),
            (
                MemberPermissions {
                    can_delete_space: true,
                    ..none
                },
                Action::DeleteSpace,
            ),
        ] {
            let mut snapshot = snap(&f, &lc, f.member);
            snapshot.member_permissions = permissions;
            assert!(
                lc.authorize_action(&snapshot, action, at(100)),
                "{action:?}"
            );
        }
        let mut snapshot = snap(&f, &lc, f.owner);
        snapshot.member_permissions = none;
        assert!(lc.authorize_action(&snapshot, Action::View, at(100)));
        assert!(lc.authorize_action(&snapshot, Action::DeleteSpace, at(100)));

        // Điều kiện nền: khóa bảo mật/cloud, vượt hạn mức, hết hạn,
        // pending xóa nguồn thu hẹp đúng.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        lc.set_security_lock(op(), at(100)).unwrap();
        assert!(lc.authorize_action(&snap(&f, &lc, f.owner), Action::View, at(200)));
        assert!(!lc.authorize_action(&snap(&f, &lc, f.owner), Action::AddItem, at(200)));
        assert!(!lc.authorize_action(&snap(&f, &lc, f.member), Action::View, at(200)));
        assert!(lc.authorize_action(&snap(&f, &lc, f.member), Action::Leave, at(200)));

        let mut lc = agg(&f, DeleteMode::Recovery24h);
        lc.set_cloud_quota_policy_lock(
            op(),
            &qa_cloud(&f, f.owner, CloudPolicyState::Locked, at(100)),
            at(100),
        )
        .unwrap();
        assert!(!lc.authorize_action(&snap(&f, &lc, f.owner), Action::View, at(200)));
        assert!(lc.authorize_action(&snap(&f, &lc, f.owner), Action::RevokeOrConfigure, at(200)));
        assert!(lc.authorize_action(&snap(&f, &lc, f.owner), Action::DeleteSpace, at(200)));
        assert!(!lc.authorize_action(&snap(&f, &lc, f.member), Action::View, at(200)));

        let lc = qa_expired(&f);
        assert!(lc.authorize_action(&snap(&f, &lc, f.owner), Action::AddItem, at(1100)));
        assert!(lc.authorize_action(&snap(&f, &lc, f.owner), Action::TransferOwnership, at(1100)));
        for action in [Action::View, Action::AddItem, Action::DeleteSpace] {
            assert!(
                !lc.authorize_action(&snap(&f, &lc, f.member), action, at(1100)),
                "expired member {action:?}"
            );
        }
        assert!(lc.authorize_action(&snap(&f, &lc, f.member), Action::Leave, at(1100)));
        assert!(lc.authorize_action(&snap(&f, &lc, f.member), Action::ViewAuditLog, at(1100)));

        let (lc, _tid) = closure_committed(&f);
        assert!(lc.pending_source_deletion().is_some());
        assert!(lc.authorize_action(&snap(&f, &lc, f.member), Action::AddItem, at(400)));
        assert!(!lc.authorize_action(&snap(&f, &lc, f.member), Action::TransferOwnership, at(400)));
    }

    #[test]
    fn qa_effects_exact_order_once_and_deleted_only_quota_audit() {
        let f = fx();
        // Xóa yêu cầu: chủ/thành viên/solo, hold/provider, thứ tự chính xác.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        let fx1 = effects(
            lc.request_delete(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    at(100),
                ),
                at(100),
            )
            .unwrap(),
        );
        assert_eq!(
            fx1,
            vec![
                LifecycleEffect::Audit(LifecycleEventKind::DeleteRequested),
                LifecycleEffect::Notify {
                    target: NotifyTarget::Member,
                    kind: LifecycleEventKind::DeleteRequested,
                },
                LifecycleEffect::RevokeLeases,
                LifecycleEffect::CancelInvites,
            ]
        );
        let mut lc = agg_solo(&f, DeleteMode::Immediate);
        let operation = op();
        let fx1 = effects(
            lc.request_delete(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    at(100),
                ),
                at(100),
            )
            .unwrap(),
        );
        assert_eq!(
            fx1,
            vec![
                LifecycleEffect::Audit(LifecycleEventKind::DeleteRequested),
                LifecycleEffect::RevokeLeases,
                LifecycleEffect::CancelInvites,
                LifecycleEffect::BeginProviderDeletion,
                LifecycleEffect::ClearDeviceCacheOnNextConnect,
            ]
        );
        qa_assert_no_deleted_only_effects(&fx1);
        // Deleted: quota + xóa nhật ký đúng một lần, đúng thứ tự.
        let fx1 = effects(
            lc.confirm_provider_deletion(
                &provider_ev(&f, 10, 10, ProviderDeletionOutcome::Complete, at(200)),
                at(200),
            )
            .unwrap(),
        );
        assert_eq!(
            fx1,
            vec![
                LifecycleEffect::Audit(LifecycleEventKind::SpaceDeleted),
                LifecycleEffect::Notify {
                    target: NotifyTarget::Owner,
                    kind: LifecycleEventKind::SpaceDeleted,
                },
                LifecycleEffect::ReleaseQuota,
                LifecycleEffect::DeleteAuditLog,
                LifecycleEffect::ClearDeviceCacheOnNextConnect,
            ]
        );

        // Transfer request/cancel/begin/commit tự nguyện: thứ tự chính xác.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        let tid = TransferId::new();
        let fx1 = effects(
            lc.request_transfer(
                &snap(&f, &lc, f.owner),
                operation,
                tid,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::TransferOwnership,
                    at(100),
                ),
                at(100),
            )
            .unwrap(),
        );
        assert_eq!(
            fx1,
            vec![
                LifecycleEffect::Audit(LifecycleEventKind::TransferRequested),
                LifecycleEffect::Notify {
                    target: NotifyTarget::Member,
                    kind: LifecycleEventKind::TransferRequested,
                },
            ]
        );
        let fx1 = effects(
            begin_copy_with(
                &mut lc,
                &f,
                f.member,
                &ready(&f, f.member, at(200)),
                at(200),
            )
            .unwrap(),
        );
        assert_eq!(
            fx1,
            vec![
                LifecycleEffect::Audit(LifecycleEventKind::TransferCopyStarted),
                LifecycleEffect::Notify {
                    target: NotifyTarget::Owner,
                    kind: LifecycleEventKind::TransferCopyStarted,
                },
                LifecycleEffect::Notify {
                    target: NotifyTarget::Member,
                    kind: LifecycleEventKind::TransferCopyStarted,
                },
            ]
        );
        let epoch_before = lc.epoch();
        let fx1 = effects(
            commit_with(
                &mut lc,
                &f,
                f.member,
                &copy_complete(&f, tid, 500, at(300)),
                &capacity(&f, f.member, 500, 1000, at(300)),
                0,
                1,
                at(300),
            )
            .unwrap(),
        );
        assert_eq!(
            fx1,
            vec![
                LifecycleEffect::Audit(LifecycleEventKind::TransferCommitted),
                LifecycleEffect::Notify {
                    target: NotifyTarget::Owner,
                    kind: LifecycleEventKind::TransferCommitted,
                },
                LifecycleEffect::Notify {
                    target: NotifyTarget::FormerOwner,
                    kind: LifecycleEventKind::TransferCommitted,
                },
                LifecycleEffect::RevokeLeases,
                LifecycleEffect::CancelInvites,
                LifecycleEffect::RotateEpoch(Epoch::from_raw(epoch_before.get() + 1).unwrap()),
                LifecycleEffect::TransferQuotaAccounting {
                    from_owner: f.owner,
                    to_owner: f.member,
                },
                LifecycleEffect::DeleteSourceAfterTransfer { transfer_id: tid },
                LifecycleEffect::ClearDeviceCacheOnNextConnect,
            ]
        );
        qa_assert_no_deleted_only_effects(&fx1);

        // Closure begin + begin copy + commit: token chép -> token nguồn,
        // thông báo email chủ cũ, thứ tự chính xác.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        let tid = TransferId::new();
        let deadline = at(100 + ACCOUNT_CLOSURE_TRANSFER_SECS);
        let fx1 = effects(
            lc.begin_account_closure_transfer(
                &snap(&f, &lc, f.owner),
                operation,
                tid,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::AccountClosureTransfer,
                    at(100),
                ),
                at(100),
            )
            .unwrap(),
        );
        assert_eq!(
            fx1,
            vec![
                LifecycleEffect::Audit(LifecycleEventKind::AccountClosureTransferStarted),
                LifecycleEffect::Notify {
                    target: NotifyTarget::Member,
                    kind: LifecycleEventKind::AccountClosureTransferStarted,
                },
                LifecycleEffect::Notify {
                    target: NotifyTarget::FormerOwnerEmail(f.owner),
                    kind: LifecycleEventKind::AccountClosureTransferStarted,
                },
                LifecycleEffect::RevokeAccountSessionsAndDevices,
                LifecycleEffect::RevokeLeases,
                LifecycleEffect::CancelInvites,
                LifecycleEffect::RetainToken {
                    former_owner: f.owner,
                    until: deadline,
                    purpose: RetainedTokenPurpose::TransferCopy { transfer_id: tid },
                },
                LifecycleEffect::ClearDeviceCacheOnNextConnect,
            ]
        );
        let fx1 = effects(
            begin_copy_with(
                &mut lc,
                &f,
                f.member,
                &ready(&f, f.member, at(200)),
                at(200),
            )
            .unwrap(),
        );
        assert_eq!(
            fx1,
            vec![
                LifecycleEffect::Audit(LifecycleEventKind::TransferCopyStarted),
                LifecycleEffect::Notify {
                    target: NotifyTarget::FormerOwnerEmail(f.owner),
                    kind: LifecycleEventKind::TransferCopyStarted,
                },
                LifecycleEffect::Notify {
                    target: NotifyTarget::Member,
                    kind: LifecycleEventKind::TransferCopyStarted,
                },
            ]
        );
        let fx1 = effects(
            commit_with(
                &mut lc,
                &f,
                f.member,
                &copy_complete(&f, tid, 500, at(300)),
                &capacity(&f, f.member, 500, 1000, at(300)),
                0,
                1,
                at(300),
            )
            .unwrap(),
        );
        assert!(has(
            &fx1,
            LifecycleEffect::Notify {
                target: NotifyTarget::FormerOwnerEmail(f.owner),
                kind: LifecycleEventKind::TransferCommitted,
            }
        ));
        assert!(has(
            &fx1,
            LifecycleEffect::RetainToken {
                former_owner: f.owner,
                until: deadline,
                purpose: RetainedTokenPurpose::SourceDeletion { transfer_id: tid },
            }
        ));
        assert_eq!(
            fx1.iter()
                .filter(|effect| matches!(effect, LifecycleEffect::RetainToken { .. }))
                .count(),
            1
        );
        qa_assert_no_deleted_only_effects(&fx1);

        // Close-delete: solo/member/đã chờ provider, token 30 ngày.
        let mut lc = agg_solo(&f, DeleteMode::Recovery24h);
        let operation = op();
        let fx1 = effects(
            lc.close_account_and_delete_space(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::CloseAccountDeleteSpace,
                    at(100),
                ),
                at(100),
            )
            .unwrap(),
        );
        assert_eq!(
            fx1,
            vec![
                LifecycleEffect::Audit(LifecycleEventKind::AccountClosedDeletingSpace),
                LifecycleEffect::RevokeLeases,
                LifecycleEffect::CancelInvites,
                LifecycleEffect::BeginProviderDeletion,
                LifecycleEffect::ClearDeviceCacheOnNextConnect,
                LifecycleEffect::Notify {
                    target: NotifyTarget::FormerOwnerEmail(f.owner),
                    kind: LifecycleEventKind::AccountClosedDeletingSpace,
                },
                LifecycleEffect::RevokeAccountSessionsAndDevices,
                LifecycleEffect::RetainToken {
                    former_owner: f.owner,
                    until: at(100 + BACKGROUND_DELETION_RETENTION_SECS),
                    purpose: RetainedTokenPurpose::ProviderDeletion,
                },
            ]
        );
        qa_assert_no_deleted_only_effects(&fx1);
        let fx1 = effects(
            lc.confirm_provider_deletion(
                &provider_ev(&f, 1, 1, ProviderDeletionOutcome::Complete, at(200)),
                at(200),
            )
            .unwrap(),
        );
        assert_eq!(
            fx1,
            vec![
                LifecycleEffect::Audit(LifecycleEventKind::SpaceDeleted),
                LifecycleEffect::Notify {
                    target: NotifyTarget::FormerOwnerEmail(f.owner),
                    kind: LifecycleEventKind::SpaceDeleted,
                },
                LifecycleEffect::ReleaseQuota,
                LifecycleEffect::DeleteAuditLog,
                LifecycleEffect::DestroyRetainedToken {
                    former_owner: f.owner,
                    purpose: RetainedTokenPurpose::ProviderDeletion,
                },
                LifecycleEffect::ClearDeviceCacheOnNextConnect,
            ]
        );

        // Hold + vượt hạn mức cùng quá hạn trong một observe: hiệu ứng pha
        // trước, quá hạn sau, mỗi loại đúng một lần.
        let (mut lc, _tid) = qa_over_limit(&f);
        let operation = op();
        lc.request_delete(
            &snap(&f, &lc, f.member),
            operation,
            &ev(
                &f,
                f.member,
                operation,
                SensitiveOperationKind::DeleteSpace,
                at(400),
            ),
            at(400),
        )
        .unwrap();
        let when = at(400 + RECOVERY_HOLD_SECS).max(at(300 + OVER_LIMIT_RESOLVE_SECS));
        let fx1 = effects(lc.observe_time(when).unwrap());
        assert_eq!(
            qa_count(
                &fx1,
                LifecycleEffect::Audit(LifecycleEventKind::ProviderDeletionStarted),
            ),
            1
        );
        assert_eq!(
            qa_count(
                &fx1,
                LifecycleEffect::Audit(LifecycleEventKind::OverLimitOverdue)
            ),
            1
        );
        assert_eq!(qa_count(&fx1, LifecycleEffect::BeginProviderDeletion), 1);
        qa_assert_no_deleted_only_effects(&fx1);
        round_trip(&lc, when);
    }

    #[test]
    fn qa_delete_recover_variants_and_conditions_retained() {
        let f = fx();
        // Chủ yêu cầu + thành viên còn: recover giữ thành viên, không
        // CancelInvites/cache; thành viên/hệ thống yêu cầu: loại thành viên.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        lc.request_delete(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::DeleteSpace,
                at(100),
            ),
            at(100),
        )
        .unwrap();
        let epoch = lc.epoch();
        let operation = op();
        let fx1 = effects(
            lc.recover(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::Recover,
                    at(200),
                ),
                at(200),
            )
            .unwrap(),
        );
        assert_eq!(
            fx1,
            vec![
                LifecycleEffect::Audit(LifecycleEventKind::SpaceRecovered),
                LifecycleEffect::Notify {
                    target: NotifyTarget::Member,
                    kind: LifecycleEventKind::SpaceRecovered,
                },
                LifecycleEffect::RotateEpoch(Epoch::from_raw(epoch.get() + 1).unwrap()),
            ]
        );
        assert_eq!(lc.member(), Some(f.member));

        let mut lc = to_hold(&f);
        let epoch = lc.epoch();
        let operation = op();
        let fx1 = effects(
            lc.recover(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::Recover,
                    at(200),
                ),
                at(200),
            )
            .unwrap(),
        );
        assert_eq!(
            fx1,
            vec![
                LifecycleEffect::Audit(LifecycleEventKind::SpaceRecovered),
                LifecycleEffect::CancelInvites,
                LifecycleEffect::ClearDeviceCacheOnNextConnect,
                LifecycleEffect::RotateEpoch(Epoch::from_raw(epoch.get() + 1).unwrap()),
            ]
        );
        assert_eq!(lc.member(), None);
        assert_eq!(lc.effective_status(), Some(SpaceStatus::DraftOrInvited));

        // Thành viên không có grant can_delete_space không xóa được;
        // chủ xóa solo hold recover không thông báo.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let mut snapshot = snap(&f, &lc, f.member);
        snapshot.member_permissions.can_delete_space = false;
        let operation = op();
        assert_eq!(
            lc.request_delete(
                &snapshot,
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    at(100)
                ),
                at(100),
            )
            .err(),
            Some(LifecycleError::NotAuthorized)
        );
        let mut lc = agg_solo(&f, DeleteMode::Recovery24h);
        let operation = op();
        lc.request_delete(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::DeleteSpace,
                at(100),
            ),
            at(100),
        )
        .unwrap();
        let operation = op();
        let fx1 = effects(
            lc.recover(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::Recover,
                    at(200),
                ),
                at(200),
            )
            .unwrap(),
        );
        assert_eq!(fx1.len(), 2);
        assert!(matches!(fx1[0], LifecycleEffect::Audit(_)));
        assert!(matches!(fx1[1], LifecycleEffect::RotateEpoch(_)));

        // Điều kiện nền + pending/token giữ nguyên qua delete/recover.
        let (mut lc, tid) = closure_committed(&f);
        lc.set_security_lock(op(), at(400)).unwrap();
        let operation = op();
        lc.request_delete(
            &snap(&f, &lc, f.member),
            operation,
            &ev(
                &f,
                f.member,
                operation,
                SensitiveOperationKind::DeleteSpace,
                at(500),
            ),
            at(500),
        )
        .unwrap();
        assert!(lc.security_lock());
        assert!(lc.pending_source_deletion().is_some());
        assert_eq!(lc.retained_tokens().len(), 1);
        round_trip(&lc, at(600));
        let operation = op();
        lc.recover(
            &snap(&f, &lc, f.member),
            operation,
            &ev(
                &f,
                f.member,
                operation,
                SensitiveOperationKind::Recover,
                at(700),
            ),
            at(700),
        )
        .unwrap();
        assert!(lc.security_lock());
        assert_eq!(
            lc.pending_source_deletion()
                .map(|pending| pending.transfer_id),
            Some(tid)
        );
        assert_eq!(lc.retained_tokens().len(), 1);
        round_trip(&lc, at(800));
    }

    #[test]
    fn qa_transfer_request_cancel_delete_interactions() {
        let f = fx();
        // Request transfer bị chặn: solo, khóa bảo mật/cloud, vượt hạn
        // mức, pending; hết hạn chờ gia hạn thì yêu cầu được nhưng begin
        // copy bị chặn tới khi extend.
        let mut lc = agg_solo(&f, DeleteMode::Recovery24h);
        let operation = op();
        assert_eq!(
            lc.request_transfer(
                &snap(&f, &lc, f.owner),
                operation,
                TransferId::new(),
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::TransferOwnership,
                    at(100),
                ),
                at(100),
            )
            .err(),
            Some(LifecycleError::InvalidPhase)
        );
        for lock in ["security", "cloud"] {
            let mut lc = agg(&f, DeleteMode::Recovery24h);
            if lock == "security" {
                lc.set_security_lock(op(), at(100)).unwrap();
            } else {
                lc.set_cloud_quota_policy_lock(
                    op(),
                    &qa_cloud(&f, f.owner, CloudPolicyState::Locked, at(100)),
                    at(100),
                )
                .unwrap();
            }
            let operation = op();
            assert_eq!(
                lc.request_transfer(
                    &snap(&f, &lc, f.owner),
                    operation,
                    TransferId::new(),
                    &ev(
                        &f,
                        f.owner,
                        operation,
                        SensitiveOperationKind::TransferOwnership,
                        at(200),
                    ),
                    at(200),
                )
                .err(),
                Some(LifecycleError::NotAuthorized),
                "{lock}"
            );
        }
        let mut lc = qa_expired(&f);
        let operation = op();
        let tid = TransferId::new();
        lc.request_transfer(
            &snap(&f, &lc, f.owner),
            operation,
            tid,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::TransferOwnership,
                at(1100),
            ),
            at(1100),
        )
        .unwrap();
        assert_eq!(
            begin_copy_with(
                &mut lc,
                &f,
                f.member,
                &ready(&f, f.member, at(1200)),
                at(1200)
            )
            .err(),
            Some(LifecycleError::NotAuthorized)
        );
        let operation = op();
        lc.extend_space(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::ExtendSpace,
                at(1300),
            ),
            at(9999),
            at(1300),
        )
        .unwrap();
        begin_copy_with(
            &mut lc,
            &f,
            f.member,
            &ready(&f, f.member, at(1400)),
            at(1400),
        )
        .unwrap();

        // Cancel Waiting chỉ tăng generation; cancel Copying tăng policy
        // và dọn đích; sau cancel ghi lại được và chuyển lại được.
        let (mut lc, _tid) = to_waiting(&f);
        let policy = lc.policy_version();
        let generation = lc.generation();
        let fx1 = effects(
            lc.cancel_transfer(&snap(&f, &lc, f.owner), op(), at(200))
                .unwrap(),
        );
        assert_eq!(
            fx1,
            vec![
                LifecycleEffect::Audit(LifecycleEventKind::TransferCancelled),
                LifecycleEffect::Notify {
                    target: NotifyTarget::Member,
                    kind: LifecycleEventKind::TransferCancelled,
                },
            ]
        );
        assert_eq!(lc.policy_version(), policy);
        assert_eq!(lc.generation(), generation + 1);
        assert!(lc.authorize_action(&snap(&f, &lc, f.owner), Action::AddItem, at(300)));

        let (mut lc, tid) = to_copying(&f);
        let policy = lc.policy_version();
        let fx1 = effects(
            lc.cancel_transfer(&snap(&f, &lc, f.owner), op(), at(300))
                .unwrap(),
        );
        assert_eq!(
            fx1,
            vec![
                LifecycleEffect::Audit(LifecycleEventKind::TransferCancelled),
                LifecycleEffect::Notify {
                    target: NotifyTarget::Member,
                    kind: LifecycleEventKind::TransferCancelled,
                },
                LifecycleEffect::CancelCopyAndCleanupDestination { transfer_id: tid },
            ]
        );
        assert_eq!(lc.policy_version().get(), policy.get() + 1);
        assert!(lc.authorize_action(&snap(&f, &lc, f.member), Action::AddItem, at(400)));
        round_trip(&lc, at(500));

        // Delete trong Waiting không CancelCopy; trong Copying có.
        let (mut lc, _tid) = to_waiting(&f);
        let operation = op();
        let fx1 = effects(
            lc.request_delete(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    at(200),
                ),
                at(200),
            )
            .unwrap(),
        );
        assert!(!fx1.iter().any(|effect| matches!(
            effect,
            LifecycleEffect::CancelCopyAndCleanupDestination { .. }
        )));
        let (mut lc, tid) = to_copying(&f);
        let operation = op();
        let fx1 = effects(
            lc.request_delete(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    at(300),
                ),
                at(300),
            )
            .unwrap(),
        );
        assert_eq!(
            fx1,
            vec![
                LifecycleEffect::Audit(LifecycleEventKind::DeleteRequested),
                LifecycleEffect::Notify {
                    target: NotifyTarget::Owner,
                    kind: LifecycleEventKind::DeleteRequested,
                },
                LifecycleEffect::RevokeLeases,
                LifecycleEffect::CancelInvites,
                LifecycleEffect::CancelCopyAndCleanupDestination { transfer_id: tid },
            ]
        );
    }

    #[test]
    fn qa_closure_transfer_conditions_token_and_timeout_effects() {
        let f = fx();
        // Closure begin: solo bị chặn; khóa/hết hạn không chặn đóng tài
        // khoản (begin copy mới xét khóa/hết hạn theo nguồn).
        let mut lc = agg_solo(&f, DeleteMode::Recovery24h);
        let operation = op();
        assert_eq!(
            lc.begin_account_closure_transfer(
                &snap(&f, &lc, f.owner),
                operation,
                TransferId::new(),
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::AccountClosureTransfer,
                    at(100),
                ),
                at(100),
            )
            .err(),
            Some(LifecycleError::InvalidPhase)
        );
        let mut lc = qa_expired(&f);
        let operation = op();
        let tid = TransferId::new();
        lc.begin_account_closure_transfer(
            &snap(&f, &lc, f.owner),
            operation,
            tid,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::AccountClosureTransfer,
                at(1100),
            ),
            at(1100),
        )
        .unwrap();
        assert!(lc.expired_awaiting_extension());
        round_trip(&lc, at(1200));
        // Begin copy nguồn đóng tài khoản không bị hết hạn chặn; commit
        // xóa cờ hết hạn gắn chủ cũ.
        begin_copy_with(
            &mut lc,
            &f,
            f.member,
            &ready(&f, f.member, at(1300)),
            at(1300),
        )
        .unwrap();
        commit_with(
            &mut lc,
            &f,
            f.member,
            &copy_complete(&f, tid, 500, at(1400)),
            &capacity(&f, f.member, 500, 1000, at(1400)),
            0,
            1,
            at(1400),
        )
        .unwrap();
        assert!(!lc.expired_awaiting_extension());
        assert_eq!(lc.owner(), f.member);

        // Extend trong pha closure bị chặn dù cờ hết hạn đang đặt.
        let mut lc = qa_expired(&f);
        let operation = op();
        lc.begin_account_closure_transfer(
            &snap(&f, &lc, f.owner),
            operation,
            TransferId::new(),
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::AccountClosureTransfer,
                at(1100),
            ),
            at(1100),
        )
        .unwrap();
        let operation = op();
        assert_eq!(
            lc.extend_space(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ExtendSpace,
                    at(1200)
                ),
                at(9999),
                at(1200),
            )
            .err(),
            Some(LifecycleError::InvalidPhase)
        );

        // Timeout chờ: token chép thành token provider until =
        // requested_at + 30 ngày, hiệu ứng chính xác, không quota/audit-delete.
        let (mut lc, tid) = to_closure_pending(&f);
        let deadline = at(100 + ACCOUNT_CLOSURE_TRANSFER_SECS);
        let fx1 = effects(lc.observe_time(deadline).unwrap());
        assert_eq!(
            fx1,
            vec![
                LifecycleEffect::Audit(LifecycleEventKind::TransferTimedOut),
                LifecycleEffect::Notify {
                    target: NotifyTarget::Member,
                    kind: LifecycleEventKind::TransferTimedOut,
                },
                LifecycleEffect::Notify {
                    target: NotifyTarget::FormerOwnerEmail(f.owner),
                    kind: LifecycleEventKind::TransferTimedOut,
                },
                LifecycleEffect::RevokeLeases,
                LifecycleEffect::CancelInvites,
                LifecycleEffect::BeginProviderDeletion,
                LifecycleEffect::RetainToken {
                    former_owner: f.owner,
                    until: at(100 + BACKGROUND_DELETION_RETENTION_SECS),
                    purpose: RetainedTokenPurpose::ProviderDeletion,
                },
                LifecycleEffect::ClearDeviceCacheOnNextConnect,
            ]
        );
        qa_assert_no_deleted_only_effects(&fx1);
        assert_eq!(lc.retained_tokens().len(), 1);
        assert!(lc.retained_tokens()[0].purpose == RetainedTokenPurpose::ProviderDeletion);
        let _ = tid;
        round_trip(&lc, deadline);
        // Qua mốc giữ token domain không tự hủy token/tuyên bố Deleted.
        assert_eq!(
            lc.observe_time(at(100 + BACKGROUND_DELETION_RETENTION_SECS + 86_400))
                .unwrap(),
            TransitionOutcome::NoChange
        );
        assert_eq!(lc.retained_tokens().len(), 1);
        assert!(matches!(
            lc.phase(),
            LifecyclePhase::DeletePendingProvider { .. }
        ));
    }

    #[test]
    fn qa_generation_policy_epoch_bumps_per_operation() {
        let f = fx();
        // (generation, policy, epoch) tăng đúng một lần theo loại thao tác;
        // NoChange chỉ generation; observe/provider/source hệ thống không
        // ghi đè thao tác cuối.
        let check =
            |lc: &SpaceLifecycle, before: (u64, u64, u32), want: (u64, u64, u32), label: &str| {
                assert_eq!(
                    (
                        lc.generation() - before.0,
                        lc.policy_version().get() - before.1,
                        lc.epoch().get() - before.2,
                    ),
                    want,
                    "{label}"
                );
            };
        let snap_counters =
            |lc: &SpaceLifecycle| (lc.generation(), lc.policy_version().get(), lc.epoch().get());
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let before = snap_counters(&lc);
        lc.set_security_lock(op(), at(100)).unwrap();
        check(&lc, before, (1, 1, 0), "set security");
        let before = snap_counters(&lc);
        assert_eq!(
            lc.set_security_lock(op(), at(200)).unwrap(),
            TransitionOutcome::NoChange
        );
        check(&lc, before, (1, 0, 0), "set security NoChange");
        let before = snap_counters(&lc);
        assert_eq!(
            lc.observe_time(at(200)).unwrap(),
            TransitionOutcome::NoChange
        );
        check(&lc, before, (0, 0, 0), "observe same time");
        let before = snap_counters(&lc);
        assert_eq!(
            lc.observe_time(at(300)).unwrap(),
            TransitionOutcome::NoChange
        );
        check(&lc, before, (1, 0, 0), "observe later");

        let (mut lc, _tid) = to_waiting(&f);
        let before = snap_counters(&lc);
        begin_copy_with(
            &mut lc,
            &f,
            f.member,
            &ready(&f, f.member, at(200)),
            at(200),
        )
        .unwrap();
        check(&lc, before, (1, 1, 0), "begin copy");
        let before = snap_counters(&lc);
        lc.observe_member_departure(op(), f.member, at(300))
            .unwrap();
        check(&lc, before, (1, 1, 1), "departure copying");

        let mut lc = qa_to_provider(&f);
        let last = lc.last_operation;
        let before = snap_counters(&lc);
        lc.confirm_provider_deletion(
            &provider_ev(&f, 10, 5, ProviderDeletionOutcome::Progress, at(300)),
            at(300),
        )
        .unwrap();
        check(&lc, before, (1, 0, 0), "provider progress");
        assert_eq!(lc.last_operation, last);
        let before = snap_counters(&lc);
        lc.confirm_provider_deletion(
            &provider_ev(&f, 10, 10, ProviderDeletionOutcome::Complete, at(400)),
            at(400),
        )
        .unwrap();
        check(&lc, before, (1, 1, 0), "provider complete");
        assert_eq!(lc.last_operation, last);

        let (mut lc, tid) = closure_committed(&f);
        let last = lc.last_operation;
        let before = snap_counters(&lc);
        lc.confirm_source_deletion(
            &source_ev(&f, tid, SourceDeletionOutcome::Failed, at(400)),
            at(400),
        )
        .unwrap();
        check(&lc, before, (1, 0, 0), "source failed");
        assert_eq!(lc.last_operation, last);
        let before = snap_counters(&lc);
        assert_eq!(
            lc.confirm_source_deletion(
                &source_ev(&f, tid, SourceDeletionOutcome::Failed, at(400)),
                at(400),
            )
            .unwrap(),
            TransitionOutcome::NoChange
        );
        check(&lc, before, (0, 0, 0), "source failed repeat same time");
    }

    #[test]
    fn qa_new_aggregate_constants_and_counter_boundaries() {
        let f = fx();
        assert_eq!(RECOVERY_HOLD_SECS, 86_400);
        assert_eq!(ACCOUNT_CLOSURE_TRANSFER_SECS, 604_800);
        assert_eq!(OVER_LIMIT_RESOLVE_SECS, 604_800);
        assert_eq!(BACKGROUND_DELETION_RETENTION_SECS, 2_592_000);
        // Thành viên trùng chủ bị chặn; solo Draft, có thành viên Active.
        assert_eq!(
            SpaceLifecycle::new(
                f.space,
                f.owner,
                Some(f.owner),
                DeleteMode::Immediate,
                Epoch::INITIAL,
                PolicyVersion::new(1),
                at(0),
            )
            .err(),
            Some(LifecycleError::SnapshotMismatch)
        );
        let lc = agg_solo(&f, DeleteMode::Immediate);
        assert_eq!(lc.effective_status(), Some(SpaceStatus::DraftOrInvited));
        assert_eq!(lc.generation(), 0);
        assert_eq!(lc.last_operation, None);
        assert!(lc.retained_tokens().is_empty());
        let lc = agg(&f, DeleteMode::Immediate);
        assert_eq!(lc.effective_status(), Some(SpaceStatus::Active));
        // PolicyVersion 0 và Epoch tối đa dựng được; thao tác tăng policy
        // từ 0 lên 1; epoch tối đa chặn recover/commit/departure tràn.
        let mut lc = SpaceLifecycle::new(
            f.space,
            f.owner,
            Some(f.member),
            DeleteMode::Recovery24h,
            Epoch::from_raw(u32::MAX).unwrap(),
            PolicyVersion::new(0),
            at(0),
        )
        .unwrap();
        lc.set_security_lock(op(), at(100)).unwrap();
        assert_eq!(lc.policy_version(), PolicyVersion::new(1));
        assert_eq!(
            lc.observe_member_departure(op(), f.member, at(200)).err(),
            Some(LifecycleError::Overflow)
        );
        assert_eq!(lc.member(), Some(f.member));
        // Generation tối đa: NoChange ghi bản ghi tràn, observe cùng giờ
        // vẫn NoChange không tăng generation.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        lc.set_security_lock(op(), at(100)).unwrap();
        let mut record = lc.to_record();
        record.generation = u64::MAX;
        let binding = expected(&lc);
        let mut lc = SpaceLifecycle::rehydrate(record, &binding, at(200)).unwrap();
        assert_eq!(
            lc.observe_time(at(100)).unwrap(),
            TransitionOutcome::NoChange
        );
        assert_eq!(
            lc.set_security_lock(op(), at(200)).err(),
            Some(LifecycleError::Overflow)
        );
        assert!(lc.security_lock());
        assert_eq!(
            lc.observe_time(at(200)).err(),
            Some(LifecycleError::Overflow)
        );
    }

    #[test]
    fn qa_pending_local_delete_request_boundaries() {
        let f = fx();
        // Tạo/hủy cục bộ, nộp thành công, nộp lại AlreadyApplied, hủy sau
        // nộp trả false.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        let mut pending = PendingLocalDeleteRequest::new(
            f.space,
            f.member,
            f.member_device,
            lc.policy_version(),
            lc.epoch(),
            operation,
            at(50),
        );
        assert!(!pending.is_cancelled());
        assert_eq!(pending.space_id(), f.space);
        assert_eq!(pending.actor(), f.member);
        assert_eq!(pending.device_id(), f.member_device);
        assert_eq!(pending.operation_id(), operation);
        assert_eq!(pending.created_at(), at(50));
        let snapshot = snap(&f, &lc, f.member);
        let outcome = pending
            .submit(
                &mut lc,
                &snapshot,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    at(100),
                ),
                at(100),
            )
            .unwrap();
        assert!(matches!(outcome, TransitionOutcome::Applied { .. }));
        assert!(!pending.cancel());
        let snapshot = snap(&f, &lc, f.member);
        assert_eq!(
            pending
                .submit(
                    &mut lc,
                    &snapshot,
                    &ev(
                        &f,
                        f.member,
                        operation,
                        SensitiveOperationKind::DeleteSpace,
                        at(200),
                    ),
                    at(200),
                )
                .unwrap(),
            TransitionOutcome::AlreadyApplied
        );
        // Hủy trước nộp: submit bị chặn, hủy lần hai false.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        let mut pending = PendingLocalDeleteRequest::new(
            f.space,
            f.owner,
            f.owner_device,
            lc.policy_version(),
            lc.epoch(),
            operation,
            at(50),
        );
        assert!(pending.cancel());
        assert!(!pending.cancel());
        assert!(pending.is_cancelled());
        let snapshot = snap(&f, &lc, f.owner);
        assert_eq!(
            pending
                .submit(
                    &mut lc,
                    &snapshot,
                    &ev(
                        &f,
                        f.owner,
                        operation,
                        SensitiveOperationKind::DeleteSpace,
                        at(100)
                    ),
                    at(100),
                )
                .err(),
            Some(LifecycleError::InvalidPhase)
        );
        assert_eq!(lc.phase(), LifecyclePhase::Open);
        // Hàng rào nền trôi (policy/epoch đổi), sai actor/device/space.
        for drift in ["policy", "epoch", "actor", "device", "space"] {
            let mut lc = agg(&f, DeleteMode::Recovery24h);
            let operation = op();
            let mut pending = PendingLocalDeleteRequest::new(
                f.space,
                f.owner,
                f.owner_device,
                lc.policy_version(),
                lc.epoch(),
                operation,
                at(50),
            );
            let mut snapshot = snap(&f, &lc, f.owner);
            match drift {
                "policy" => {
                    lc.set_security_lock(op(), at(60)).unwrap();
                    snapshot = snap(&f, &lc, f.owner);
                }
                "epoch" => {
                    lc.observe_member_departure(op(), f.member, at(60)).unwrap();
                    snapshot = snap(&f, &lc, f.owner);
                }
                "actor" => snapshot = snap(&f, &lc, f.member),
                "device" => snapshot.device_id = f.member_device,
                _ => {
                    pending = PendingLocalDeleteRequest::new(
                        SpaceId::from_uuid(Uuid::from_u128(999)).unwrap(),
                        f.owner,
                        f.owner_device,
                        lc.policy_version(),
                        lc.epoch(),
                        operation,
                        at(50),
                    );
                }
            }
            assert_eq!(
                pending
                    .submit(
                        &mut lc,
                        &snapshot,
                        &ev(
                            &f,
                            f.owner,
                            operation,
                            SensitiveOperationKind::DeleteSpace,
                            at(100),
                        ),
                        at(100),
                    )
                    .err(),
                Some(LifecycleError::SnapshotMismatch),
                "{drift}"
            );
        }
        // Thiết bị phụ / thiếu grant / bằng chứng hết hạn khi nộp.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        let mut pending = PendingLocalDeleteRequest::new(
            f.space,
            f.member,
            f.member_device,
            lc.policy_version(),
            lc.epoch(),
            operation,
            at(50),
        );
        let snapshot = qa_snap_dev(&f, &lc, f.member, qa_secondary());
        assert_eq!(
            pending
                .submit(
                    &mut lc,
                    &snapshot,
                    &ev(
                        &f,
                        f.member,
                        operation,
                        SensitiveOperationKind::DeleteSpace,
                        at(100),
                    ),
                    at(100),
                )
                .err(),
            Some(LifecycleError::NotAuthorized)
        );
        let mut snapshot = snap(&f, &lc, f.member);
        snapshot.member_permissions.can_delete_space = false;
        assert_eq!(
            pending
                .submit(
                    &mut lc,
                    &snapshot,
                    &ev(
                        &f,
                        f.member,
                        operation,
                        SensitiveOperationKind::DeleteSpace,
                        at(100),
                    ),
                    at(100),
                )
                .err(),
            Some(LifecycleError::NotAuthorized)
        );
        let mut evidence = ev(
            &f,
            f.member,
            operation,
            SensitiveOperationKind::DeleteSpace,
            at(100),
        );
        evidence.valid_until = at(100);
        let snapshot = snap(&f, &lc, f.member);
        assert_eq!(
            pending.submit(&mut lc, &snapshot, &evidence, at(100)).err(),
            Some(LifecycleError::EvidenceExpired)
        );
        // Nộp thất bại không tiêu hao yêu cầu: sửa bằng chứng nộp lại được.
        let snapshot = snap(&f, &lc, f.member);
        pending
            .submit(
                &mut lc,
                &snapshot,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    at(200),
                ),
                at(200),
            )
            .unwrap();
    }

    fn qa_tamper(
        lc: &SpaceLifecycle,
        now: UnixSeconds,
        mutate: impl FnOnce(&mut SpaceLifecycleRecord),
    ) -> Result<SpaceLifecycle, LifecycleError> {
        let binding = expected(lc);
        let mut record = lc.to_record();
        mutate(&mut record);
        SpaceLifecycle::rehydrate(record, &binding, now)
    }

    #[test]
    fn qa_rehydrate_round_trip_every_phase_conditions_and_continue() {
        let f = fx();
        // Mọi pha dựng sẵn round-trip giữ nguyên trường và vận hành tiếp.
        for phase in QA_PHASES {
            let (lc, _tid) = qa_phase(&f, phase);
            let binding = expected(&lc);
            let mut restored =
                SpaceLifecycle::rehydrate(lc.to_record(), &binding, at(1000)).unwrap();
            assert_eq!(restored.phase(), lc.phase(), "{phase:?}");
            assert_eq!(restored.owner(), lc.owner());
            assert_eq!(restored.member(), lc.member());
            assert_eq!(restored.delete_mode(), lc.delete_mode());
            assert_eq!(restored.epoch(), lc.epoch());
            assert_eq!(restored.policy_version(), lc.policy_version());
            assert_eq!(restored.generation(), lc.generation());
            assert_eq!(restored.last_event_at(), lc.last_event_at());
            assert_eq!(restored.last_operation, lc.last_operation);
            assert_eq!(restored.retained_tokens(), lc.retained_tokens());
            assert_eq!(
                restored.pending_source_deletion(),
                lc.pending_source_deletion()
            );
            assert_eq!(restored.effective_status(), lc.effective_status());
            // Vận hành tiếp sau rehydrate theo pha.
            match phase {
                QaPhase::Hold => {
                    let operation = op();
                    restored
                        .recover(
                            &snap(&f, &restored, f.owner),
                            operation,
                            &ev(
                                &f,
                                f.owner,
                                operation,
                                SensitiveOperationKind::Recover,
                                at(1100),
                            ),
                            at(1100),
                        )
                        .unwrap();
                }
                QaPhase::CopyVoluntary | QaPhase::CopyClosure => {
                    let tid = _tid.unwrap();
                    commit_with(
                        &mut restored,
                        &f,
                        f.member,
                        &copy_complete(&f, tid, 500, at(1100)),
                        &capacity(&f, f.member, 500, 1000, at(1100)),
                        0,
                        1,
                        at(1100),
                    )
                    .unwrap();
                    assert_eq!(restored.owner(), f.member);
                }
                QaPhase::ClosurePending | QaPhase::Waiting => {
                    begin_copy_with(
                        &mut restored,
                        &f,
                        f.member,
                        &ready(&f, f.member, at(1100)),
                        at(1100),
                    )
                    .unwrap();
                }
                QaPhase::Provider => {
                    restored
                        .confirm_provider_deletion(
                            &provider_ev(&f, 10, 10, ProviderDeletionOutcome::Complete, at(1100)),
                            at(1100),
                        )
                        .unwrap();
                }
                QaPhase::Open | QaPhase::OpenSolo | QaPhase::Deleted => {
                    assert_eq!(
                        restored.observe_time(at(1100)).unwrap(),
                        TransitionOutcome::NoChange
                    );
                }
            }
        }
        // Điều kiện nền tổ hợp round-trip: khóa + hết hạn, vượt hạn mức +
        // pending + token, provider definitive, Deleted còn pending/token.
        let mut lc = qa_expired(&f);
        lc.set_security_lock(op(), at(1100)).unwrap();
        lc.set_cloud_quota_policy_lock(
            op(),
            &qa_cloud(&f, f.owner, CloudPolicyState::Locked, at(1200)),
            at(1200),
        )
        .unwrap();
        round_trip(&lc, at(1300));
        let (lc, _tid) = qa_over_limit(&f);
        round_trip(&lc, at(400));
        let (mut lc, _tid) = closure_committed(&f);
        lc.set_security_lock(op(), at(400)).unwrap();
        round_trip(&lc, at(500));
        let mut lc = qa_to_provider(&f);
        lc.confirm_provider_deletion(
            &provider_ev(
                &f,
                100,
                40,
                ProviderDeletionOutcome::DefinitiveFailure,
                at(300),
            ),
            at(300),
        )
        .unwrap();
        round_trip(&lc, at(400));
        lc.confirm_provider_deletion(
            &provider_ev(
                &f,
                100,
                41,
                ProviderDeletionOutcome::TemporaryFailure,
                at(500),
            ),
            at(500),
        )
        .unwrap();
        round_trip(&lc, at(600));
        // Rehydrate tại đúng last_event_at được, trước đó bị chặn.
        let lc = to_hold(&f);
        let binding = expected(&lc);
        assert!(SpaceLifecycle::rehydrate(lc.to_record(), &binding, lc.last_event_at()).is_ok());
        assert_eq!(
            SpaceLifecycle::rehydrate(
                lc.to_record(),
                &binding,
                UnixSeconds::new(lc.last_event_at().get() - 1),
            )
            .err(),
            Some(LifecycleError::InvalidRecord)
        );
    }

    #[test]
    fn qa_rehydrate_tamper_phase_cause_requester_deadline_transfer() {
        let f = fx();
        let invalid = Some(LifecycleError::InvalidRecord);
        // Hold: nguyên nhân/người yêu cầu/deadline/requested_at/cờ thành
        // viên/chế độ xóa giả mạo đều bị chặn.
        let lc = to_hold(&f);
        let LifecyclePhase::RecoveryHold {
            cause,
            requested_by,
            requested_at,
            deadline,
            member_present_at_request,
        } = lc.phase()
        else {
            panic!("hold");
        };
        for tampered in [
            LifecyclePhase::RecoveryHold {
                cause: DeleteCause::TransferTimeout,
                requested_by,
                requested_at,
                deadline,
                member_present_at_request,
            },
            LifecyclePhase::RecoveryHold {
                cause: DeleteCause::AccountClosureDelete,
                requested_by,
                requested_at,
                deadline,
                member_present_at_request,
            },
            LifecyclePhase::RecoveryHold {
                cause,
                requested_by: DeleteRequester::System,
                requested_at,
                deadline,
                member_present_at_request,
            },
            LifecyclePhase::RecoveryHold {
                cause: DeleteCause::SpaceExpiry,
                requested_by: DeleteRequester::Member,
                requested_at,
                deadline,
                member_present_at_request,
            },
            LifecyclePhase::RecoveryHold {
                cause,
                requested_by,
                requested_at: UnixSeconds::new(requested_at.get() + 1),
                deadline,
                member_present_at_request,
            },
            LifecyclePhase::RecoveryHold {
                cause,
                requested_by,
                requested_at,
                deadline: UnixSeconds::new(deadline.get() - 1),
                member_present_at_request,
            },
            LifecyclePhase::RecoveryHold {
                cause,
                requested_by,
                requested_at,
                deadline: UnixSeconds::new(deadline.get() + 1),
                member_present_at_request,
            },
            LifecyclePhase::RecoveryHold {
                cause,
                requested_by,
                requested_at,
                deadline,
                member_present_at_request: false,
            },
        ] {
            assert_eq!(
                qa_tamper(&lc, at(1000), |record| record.phase = tampered).err(),
                invalid,
                "{tampered:?}"
            );
        }
        assert_eq!(
            qa_tamper(&lc, at(1000), |record| {
                record.delete_mode = DeleteMode::Immediate;
            })
            .err(),
            invalid
        );
        assert_eq!(
            qa_tamper(&lc, at(1000), |record| record.member = None).err(),
            Some(LifecycleError::SnapshotMismatch),
            "member differs from independent binding"
        );

        // DeletePending: tổ hợp cause/requester sai, progress deleted >
        // total, cờ definitive không khớp provider_failure.
        let mut lc = qa_to_provider(&f);
        lc.confirm_provider_deletion(
            &provider_ev(&f, 100, 40, ProviderDeletionOutcome::Progress, at(300)),
            at(300),
        )
        .unwrap();
        for (cause, requested_by) in [
            (DeleteCause::Requested, DeleteRequester::System),
            (DeleteCause::SpaceExpiry, DeleteRequester::Owner),
            (DeleteCause::TransferTimeout, DeleteRequester::Member),
            (DeleteCause::AccountClosureDelete, DeleteRequester::System),
        ] {
            assert_eq!(
                qa_tamper(&lc, at(1000), |record| {
                    record.phase = LifecyclePhase::DeletePendingProvider {
                        cause,
                        requested_by,
                        provider_progress: Some(ProviderProgress {
                            total: ByteCount::new(100),
                            deleted: ByteCount::new(40),
                        }),
                        definitive_failure: false,
                    };
                })
                .err(),
                invalid,
                "{cause:?} {requested_by:?}"
            );
        }
        assert_eq!(
            qa_tamper(&lc, at(1000), |record| {
                if let LifecyclePhase::DeletePendingProvider {
                    provider_progress, ..
                } = &mut record.phase
                {
                    *provider_progress = Some(ProviderProgress {
                        total: ByteCount::new(40),
                        deleted: ByteCount::new(41),
                    });
                }
            })
            .err(),
            invalid
        );
        for failure in [
            Some(ProviderDeletionOutcome::DefinitiveFailure),
            Some(ProviderDeletionOutcome::TemporaryFailure),
            Some(ProviderDeletionOutcome::Progress),
            Some(ProviderDeletionOutcome::Complete),
        ] {
            // Progress hiện tại không lỗi: gắn bất kỳ failure nào mà không
            // đổi cờ definitive đều không nhất quán, trừ Temporary khớp
            // cờ false + progress Some (trạng thái thật sau lỗi tạm thời).
            let result = qa_tamper(&lc, at(1000), |record| {
                record.provider_failure = failure;
            });
            if failure == Some(ProviderDeletionOutcome::TemporaryFailure) {
                assert!(result.is_ok(), "temporary failure record is feasible");
            } else {
                assert_eq!(result.err(), invalid, "{failure:?}");
            }
        }
        assert_eq!(
            qa_tamper(&lc, at(1000), |record| {
                if let LifecyclePhase::DeletePendingProvider {
                    definitive_failure, ..
                } = &mut record.phase
                {
                    *definitive_failure = true;
                }
            })
            .err(),
            invalid
        );

        // Deleted: deleted_at tương lai, còn khóa/vượt/hết hạn/failure.
        let lc = qa_to_deleted(&f);
        assert_eq!(
            qa_tamper(&lc, at(1000), |record| {
                record.phase = LifecyclePhase::Deleted {
                    cause: DeleteCause::Requested,
                    deleted_at: at(1001),
                };
            })
            .err(),
            invalid
        );
        for mutate in [
            (|record: &mut SpaceLifecycleRecord| record.security_lock = true)
                as fn(&mut SpaceLifecycleRecord),
            |record: &mut SpaceLifecycleRecord| record.cloud_quota_policy_lock = true,
            |record: &mut SpaceLifecycleRecord| record.expired_awaiting_extension = true,
            |record: &mut SpaceLifecycleRecord| {
                record.provider_failure = Some(ProviderDeletionOutcome::TemporaryFailure)
            },
        ] {
            assert_eq!(qa_tamper(&lc, at(1000), mutate).err(), invalid);
        }

        // TransferWaiting/Copying/Closure: from/to/requested_at/deadline/
        // origin/required total giả mạo.
        let (lc, tid) = to_waiting(&f);
        let LifecyclePhase::TransferWaiting { transfer } = lc.phase() else {
            panic!("waiting");
        };
        for tampered_transfer in [
            Transfer {
                from_owner: f.member,
                ..transfer
            },
            Transfer {
                to_member: f.owner,
                ..transfer
            },
            Transfer {
                to_member: account(3),
                ..transfer
            },
            Transfer {
                requested_at: at(1001),
                ..transfer
            },
            Transfer {
                id: TransferId::new(),
                ..transfer
            },
        ] {
            assert_eq!(
                qa_tamper(&lc, at(1000), |record| {
                    record.phase = LifecyclePhase::TransferWaiting {
                        transfer: tampered_transfer,
                    };
                })
                .err(),
                invalid
            );
        }
        let _ = tid;

        let (lc, _tid) = to_copying(&f);
        let LifecyclePhase::TransferCopying {
            transfer,
            origin,
            copy_started_at,
            closure_deadline,
            required_copy_total,
        } = lc.phase()
        else {
            panic!("copying");
        };
        for tampered in [
            LifecyclePhase::TransferCopying {
                transfer,
                origin,
                copy_started_at: at(99),
                closure_deadline,
                required_copy_total,
            },
            LifecyclePhase::TransferCopying {
                transfer,
                origin,
                copy_started_at: at(1001),
                closure_deadline,
                required_copy_total,
            },
            LifecyclePhase::TransferCopying {
                transfer,
                origin: TransferOrigin::AccountClosure,
                copy_started_at,
                closure_deadline: None,
                required_copy_total,
            },
            LifecyclePhase::TransferCopying {
                transfer,
                origin,
                copy_started_at,
                closure_deadline: Some(at(9999)),
                required_copy_total,
            },
            LifecyclePhase::TransferCopying {
                transfer,
                origin,
                copy_started_at,
                closure_deadline,
                required_copy_total: ByteCount::new(501),
            },
        ] {
            assert_eq!(
                qa_tamper(&lc, at(1000), |record| record.phase = tampered).err(),
                invalid,
                "{tampered:?}"
            );
        }

        let (lc, _tid) = to_closure_pending(&f);
        let LifecyclePhase::TransferPendingClosure { transfer, deadline } = lc.phase() else {
            panic!("closure pending");
        };
        for tampered in [
            LifecyclePhase::TransferPendingClosure {
                transfer,
                deadline: UnixSeconds::new(deadline.get() - 1),
            },
            LifecyclePhase::TransferPendingClosure {
                transfer,
                deadline: UnixSeconds::new(deadline.get() + 1),
            },
            LifecyclePhase::TransferPendingClosure {
                transfer: Transfer {
                    requested_at: UnixSeconds::new(transfer.requested_at.get() + 1),
                    ..transfer
                },
                deadline,
            },
            LifecyclePhase::TransferPendingClosure {
                transfer: Transfer {
                    to_member: account(3),
                    ..transfer
                },
                deadline,
            },
        ] {
            assert_eq!(
                qa_tamper(&lc, at(1000), |record| record.phase = tampered).err(),
                invalid,
                "{tampered:?}"
            );
        }
        // Thành viên rời trong closure pending là bản ghi thật: member
        // None + last operation departure round-trip được (dựng thật).
        let (mut lc, _tid) = to_closure_pending(&f);
        lc.observe_member_departure(op(), f.member, at(200))
            .unwrap();
        round_trip(&lc, at(300));
    }

    #[test]
    fn qa_rehydrate_tamper_tokens_pending_and_conditions() {
        let f = fx();
        let invalid = Some(LifecycleError::InvalidRecord);
        // Token chép closure: thiếu/trùng/sai mục đích/sai until/sai chủ.
        let (lc, tid) = to_closure_pending(&f);
        assert_eq!(
            qa_tamper(&lc, at(1000), |record| record.retained_tokens.clear()).err(),
            invalid
        );
        assert_eq!(
            qa_tamper(&lc, at(1000), |record| {
                let token = record.retained_tokens[0];
                record.retained_tokens.push(token);
            })
            .err(),
            invalid
        );
        for token in [
            RetainedToken {
                former_owner: f.member,
                until: at(100 + ACCOUNT_CLOSURE_TRANSFER_SECS),
                purpose: RetainedTokenPurpose::TransferCopy { transfer_id: tid },
            },
            RetainedToken {
                former_owner: f.owner,
                until: at(99 + ACCOUNT_CLOSURE_TRANSFER_SECS),
                purpose: RetainedTokenPurpose::TransferCopy { transfer_id: tid },
            },
            RetainedToken {
                former_owner: f.owner,
                until: at(101 + ACCOUNT_CLOSURE_TRANSFER_SECS),
                purpose: RetainedTokenPurpose::TransferCopy { transfer_id: tid },
            },
            RetainedToken {
                former_owner: f.owner,
                until: at(100 + ACCOUNT_CLOSURE_TRANSFER_SECS),
                purpose: RetainedTokenPurpose::TransferCopy {
                    transfer_id: TransferId::new(),
                },
            },
            RetainedToken {
                former_owner: f.owner,
                until: at(100 + ACCOUNT_CLOSURE_TRANSFER_SECS),
                purpose: RetainedTokenPurpose::SourceDeletion { transfer_id: tid },
            },
            RetainedToken {
                former_owner: f.owner,
                until: at(100 + ACCOUNT_CLOSURE_TRANSFER_SECS),
                purpose: RetainedTokenPurpose::ProviderDeletion,
            },
        ] {
            assert_eq!(
                qa_tamper(&lc, at(1000), |record| {
                    record.retained_tokens = vec![token];
                })
                .err(),
                invalid,
                "{token:?}"
            );
        }
        // Token thừa ở pha tự nguyện/Open.
        let (lc, _tid) = to_waiting(&f);
        assert_eq!(
            qa_tamper(&lc, at(1000), |record| {
                record.retained_tokens.push(RetainedToken {
                    former_owner: f.owner,
                    until: at(2000),
                    purpose: RetainedTokenPurpose::ProviderDeletion,
                });
            })
            .err(),
            invalid
        );

        // Pending + token nguồn sau closure commit: giả mạo từng trường.
        let (lc, tid) = closure_committed(&f);
        for pending in [
            PendingSourceDeletion {
                transfer_id: TransferId::new(),
                former_owner: f.owner,
                failure_noted: false,
            },
            PendingSourceDeletion {
                transfer_id: tid,
                former_owner: f.member,
                failure_noted: false,
            },
            PendingSourceDeletion {
                transfer_id: tid,
                former_owner: account(3),
                failure_noted: false,
            },
        ] {
            assert_eq!(
                qa_tamper(&lc, at(1000), |record| {
                    record.pending_source_deletion = Some(pending);
                })
                .err(),
                invalid,
                "{pending:?}"
            );
        }
        assert_eq!(
            qa_tamper(&lc, at(1000), |record| {
                record.last_source_deletion_confirmed = Some(tid);
            })
            .err(),
            invalid
        );
        assert_eq!(
            qa_tamper(&lc, at(1000), |record| {
                record.retained_tokens[0].former_owner = account(3);
            })
            .err(),
            invalid
        );
        assert_eq!(
            qa_tamper(&lc, at(1000), |record| {
                record.retained_tokens[0].until = UnixSeconds::new(
                    record.last_event_at.get() + ACCOUNT_CLOSURE_TRANSFER_SECS + 1,
                );
            })
            .err(),
            invalid,
            "source token until beyond 7d bound"
        );
        assert_eq!(
            qa_tamper(&lc, at(1000), |record| {
                record.retained_tokens[0].purpose = RetainedTokenPurpose::ProviderDeletion;
            })
            .err(),
            invalid
        );
        // Pending khi còn thành viên / ở pha chuyển chủ bị chặn.
        assert_eq!(
            qa_tamper(&lc, at(1000), |record| {
                record.member = Some(account(3));
            })
            .err(),
            Some(LifecycleError::SnapshotMismatch),
            "member differs from independent binding"
        );

        // Token provider close-delete: until quá 30 ngày từ last_event,
        // sai chủ, trùng, ở pha Deleted đều bị chặn.
        let mut lc = agg_solo(&f, DeleteMode::Recovery24h);
        let operation = op();
        lc.close_account_and_delete_space(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::CloseAccountDeleteSpace,
                at(100),
            ),
            at(100),
        )
        .unwrap();
        assert_eq!(
            qa_tamper(&lc, at(1000), |record| {
                record.retained_tokens[0].until = UnixSeconds::new(
                    record.last_event_at.get() + BACKGROUND_DELETION_RETENTION_SECS + 1,
                );
            })
            .err(),
            invalid
        );
        assert_eq!(
            qa_tamper(&lc, at(1000), |record| {
                record.retained_tokens[0].former_owner = f.member;
            })
            .err(),
            invalid
        );
        assert_eq!(
            qa_tamper(&lc, at(1000), |record| {
                let token = record.retained_tokens[0];
                record.retained_tokens.push(token);
            })
            .err(),
            invalid
        );
        // Until đúng biên 30 ngày từ last_event được chấp nhận.
        assert!(
            qa_tamper(&lc, at(1000), |record| {
                record.retained_tokens[0].until = UnixSeconds::new(
                    record.last_event_at.get() + BACKGROUND_DELETION_RETENTION_SECS,
                );
            })
            .is_ok()
        );

        // Over-limit: since/resolve_by lệch, overdue_noted sớm, pha không
        // khả thi (Waiting/Copying/Closure/Deleted).
        let (lc, _tid) = qa_over_limit(&f);
        let over = lc.over_limit().unwrap();
        for tampered in [
            OverLimit {
                since: UnixSeconds::new(over.since.get() + 1),
                ..over
            },
            OverLimit {
                resolve_by: UnixSeconds::new(over.resolve_by.get() - 1),
                ..over
            },
            OverLimit {
                resolve_by: UnixSeconds::new(over.resolve_by.get() + 1),
                ..over
            },
            OverLimit {
                overdue_noted: true,
                ..over
            },
        ] {
            assert_eq!(
                qa_tamper(&lc, at(1000), |record| record.over_limit = Some(tampered)).err(),
                invalid,
                "{tampered:?}"
            );
        }
        for phase in [
            QaPhase::Waiting,
            QaPhase::CopyVoluntary,
            QaPhase::ClosurePending,
            QaPhase::CopyClosure,
            QaPhase::Deleted,
        ] {
            let (lc, _tid) = qa_phase(&f, phase);
            assert_eq!(
                qa_tamper(&lc, at(1000), |record| {
                    record.over_limit = Some(OverLimit {
                        since: at(100),
                        resolve_by: at(100 + OVER_LIMIT_RESOLVE_SECS),
                        overdue_noted: false,
                    });
                })
                .err(),
                invalid,
                "{phase:?} over-limit infeasible"
            );
        }
        // Provider failure ở pha không phải DeletePending bị chặn.
        for phase in [
            QaPhase::Open,
            QaPhase::Waiting,
            QaPhase::CopyVoluntary,
            QaPhase::ClosurePending,
            QaPhase::Hold,
            QaPhase::Deleted,
        ] {
            let (lc, _tid) = qa_phase(&f, phase);
            assert_eq!(
                qa_tamper(&lc, at(1000), |record| {
                    record.provider_failure = Some(ProviderDeletionOutcome::TemporaryFailure);
                })
                .err(),
                invalid,
                "{phase:?} provider failure infeasible"
            );
        }
    }

    #[test]
    fn qa_rehydrate_tamper_last_operation_generation_policy_epoch_binding() {
        let f = fx();
        let invalid = Some(LifecycleError::InvalidRecord);
        // Hàng rào kỳ vọng lệch từng trường: SnapshotMismatch.
        let lc = agg(&f, DeleteMode::Recovery24h);
        let binding = expected(&lc);
        for wrong in [
            ExpectedLifecycleBinding {
                space_id: SpaceId::from_uuid(Uuid::from_u128(999)).unwrap(),
                ..binding
            },
            ExpectedLifecycleBinding {
                owner: f.member,
                ..binding
            },
            ExpectedLifecycleBinding {
                member: None,
                ..binding
            },
            ExpectedLifecycleBinding {
                member: Some(account(3)),
                ..binding
            },
            ExpectedLifecycleBinding {
                epoch: Epoch::from_raw(2).unwrap(),
                ..binding
            },
            ExpectedLifecycleBinding {
                policy_version: PolicyVersion::new(2),
                ..binding
            },
        ] {
            assert_eq!(
                SpaceLifecycle::rehydrate(lc.to_record(), &wrong, at(100)).err(),
                Some(LifecycleError::SnapshotMismatch)
            );
        }
        // Generation 0 chỉ space mới: gắn bất kỳ điều kiện/thao tác/pha
        // nào khác đều bị chặn; member trùng chủ bị chặn.
        for mutate in [
            (|record: &mut SpaceLifecycleRecord| record.security_lock = true)
                as fn(&mut SpaceLifecycleRecord),
            |record: &mut SpaceLifecycleRecord| record.cloud_quota_policy_lock = true,
            |record: &mut SpaceLifecycleRecord| record.expired_awaiting_extension = true,
            |record: &mut SpaceLifecycleRecord| {
                record.phase = LifecyclePhase::RecoveryHold {
                    cause: DeleteCause::Requested,
                    requested_by: DeleteRequester::Owner,
                    requested_at: at(0),
                    deadline: at(RECOVERY_HOLD_SECS),
                    member_present_at_request: true,
                }
            },
            |record: &mut SpaceLifecycleRecord| {
                record.last_operation = Some(LastOperation {
                    id: op(),
                    kind: LifecycleOperationKind::SetSecurityLock,
                    actor: None,
                    parameters: OperationParameters::None,
                    outcome: RecordedOutcome::Applied,
                    resulting_policy_version: PolicyVersion::new(1),
                })
            },
            |record: &mut SpaceLifecycleRecord| {
                record.pending_source_deletion = Some(PendingSourceDeletion {
                    transfer_id: TransferId::new(),
                    former_owner: account(3),
                    failure_noted: false,
                })
            },
            |record: &mut SpaceLifecycleRecord| {
                record.last_source_deletion_confirmed = Some(TransferId::new())
            },
            |record: &mut SpaceLifecycleRecord| {
                record.retained_tokens.push(RetainedToken {
                    former_owner: account(1),
                    until: at(1000),
                    purpose: RetainedTokenPurpose::ProviderDeletion,
                })
            },
            |record: &mut SpaceLifecycleRecord| {
                record.provider_failure = Some(ProviderDeletionOutcome::TemporaryFailure)
            },
        ] {
            assert_eq!(qa_tamper(&lc, at(100), mutate).err(), invalid);
        }
        // Member trùng chủ: binding cũng khai member = owner để qua cổng
        // binding, bản ghi vẫn bị chặn InvalidRecord.
        let mut record = lc.to_record();
        record.member = Some(f.owner);
        let mut binding = expected(&lc);
        binding.member = Some(f.owner);
        assert_eq!(
            SpaceLifecycle::rehydrate(record, &binding, at(100)).err(),
            invalid
        );

        // Last operation: resulting policy vượt policy hiện tại, actor/
        // parameters không khớp kind, outcome NoChange cho kind không ghi
        // NoChange, kind không khả thi với pha.
        let (lc, tid) = to_waiting(&f);
        let last = lc.last_operation.unwrap();
        for tampered in [
            LastOperation {
                resulting_policy_version: PolicyVersion::new(999),
                ..last
            },
            LastOperation {
                actor: None,
                ..last
            },
            LastOperation {
                actor: Some(f.member),
                ..last
            },
            LastOperation {
                parameters: OperationParameters::None,
                ..last
            },
            LastOperation {
                parameters: OperationParameters::Transfer {
                    transfer_id: TransferId::new(),
                },
                ..last
            },
            LastOperation {
                outcome: RecordedOutcome::NoChange,
                ..last
            },
            LastOperation {
                kind: LifecycleOperationKind::RequestDelete,
                parameters: OperationParameters::None,
                ..last
            },
            LastOperation {
                kind: LifecycleOperationKind::MemberJoined,
                actor: None,
                parameters: OperationParameters::Member { member: f.member },
                ..last
            },
        ] {
            assert_eq!(
                qa_tamper(&lc, at(1000), |record| {
                    record.last_operation = Some(tampered);
                })
                .err(),
                invalid,
                "{tampered:?}"
            );
        }
        let _ = tid;
        // Last operation commit: tham số vượt hạn mức không khớp trạng
        // thái, actor không phải chủ mới, outcome NoChange.
        let (lc, _tid) = qa_over_limit(&f);
        let last = lc.last_operation.unwrap();
        assert_eq!(
            qa_tamper(&lc, at(1000), |record| {
                record.last_operation = Some(LastOperation {
                    parameters: OperationParameters::Commit {
                        transfer_id: _tid,
                        total: ByteCount::new(500),
                        used_after: ByteCount::new(500),
                        limit: ByteCount::new(1000),
                        owned_spaces_before_transfer: 0,
                        max_owned_spaces: 1,
                    },
                    ..last
                });
            })
            .err(),
            invalid,
            "commit params say within limit but over_limit present"
        );
        assert_eq!(
            qa_tamper(&lc, at(1000), |record| {
                record.last_operation = Some(LastOperation {
                    actor: Some(f.owner),
                    ..last
                });
            })
            .err(),
            invalid
        );
        assert_eq!(
            qa_tamper(&lc, at(1000), |record| {
                record.last_operation = Some(LastOperation {
                    outcome: RecordedOutcome::NoChange,
                    ..last
                });
            })
            .err(),
            invalid
        );
        // Generation tăng tùy ý (CAS fence) và resulting policy thấp hơn
        // policy hiện tại vẫn khả thi; last_event tương lai bị chặn.
        assert!(qa_tamper(&lc, at(1000), |record| record.generation = 999).is_ok());
        assert_eq!(
            qa_tamper(&lc, at(1000), |record| {
                record.last_event_at = at(1001);
            })
            .err(),
            invalid
        );
    }

    #[test]
    fn qa_debug_redacted_every_type_and_public_code() {
        let f = fx();
        let tid = TransferId::new();
        // Mọi kiểu mang định danh/bằng chứng/hiệu ứng Debug đều che kín,
        // không lộ UUID của chủ/thành viên/space/transfer/operation.
        let secrets = [
            f.owner.to_string(),
            f.member.to_string(),
            f.space.to_string(),
            tid.to_string(),
        ];
        let debugs = [
            format!(
                "{:?}",
                Transfer {
                    id: tid,
                    from_owner: f.owner,
                    to_member: f.member,
                    requested_at: at(0),
                }
            ),
            format!(
                "{:?}",
                ProviderProgress {
                    total: ByteCount::new(10),
                    deleted: ByteCount::new(5),
                }
            ),
            format!(
                "{:?}",
                OverLimit {
                    since: at(0),
                    resolve_by: at(1),
                    overdue_noted: false,
                }
            ),
            format!(
                "{:?}",
                LifecyclePhase::TransferWaiting {
                    transfer: Transfer {
                        id: tid,
                        from_owner: f.owner,
                        to_member: f.member,
                        requested_at: at(0),
                    },
                }
            ),
            format!("{:?}", snap(&f, &agg(&f, DeleteMode::Immediate), f.owner)),
            format!(
                "{:?}",
                ev(
                    &f,
                    f.owner,
                    op(),
                    SensitiveOperationKind::DeleteSpace,
                    at(0)
                )
            ),
            format!("{:?}", ready(&f, f.member, at(0))),
            format!("{:?}", capacity(&f, f.member, 1, 2, at(0))),
            format!("{:?}", ownership(&f, f.member, 0, 1, at(0))),
            format!("{:?}", copy_complete(&f, tid, 500, at(0))),
            format!(
                "{:?}",
                provider_ev(&f, 10, 5, ProviderDeletionOutcome::Progress, at(0))
            ),
            format!(
                "{:?}",
                qa_expiry(&f, at(0), ExpiryBehavior::CeaseAccess, at(0))
            ),
            format!("{:?}", qa_within(&f, f.owner, 0, 1, 0, 1, at(0))),
            format!(
                "{:?}",
                qa_cloud(&f, f.owner, CloudPolicyState::Locked, at(0))
            ),
            format!(
                "{:?}",
                source_ev(&f, tid, SourceDeletionOutcome::Complete, at(0))
            ),
            format!("{:?}", NotifyTarget::FormerOwnerEmail(f.owner)),
            format!(
                "{:?}",
                LifecycleEffect::RetainToken {
                    former_owner: f.owner,
                    until: at(0),
                    purpose: RetainedTokenPurpose::TransferCopy { transfer_id: tid },
                }
            ),
            format!(
                "{:?}",
                LifecycleEffect::TransferQuotaAccounting {
                    from_owner: f.owner,
                    to_owner: f.member,
                }
            ),
            format!(
                "{:?}",
                TransitionOutcome::Applied {
                    effects: vec![LifecycleEffect::DeleteSourceAfterTransfer { transfer_id: tid }],
                }
            ),
            format!(
                "{:?}",
                OperationParameters::Commit {
                    transfer_id: tid,
                    total: ByteCount::new(1),
                    used_after: ByteCount::new(1),
                    limit: ByteCount::new(2),
                    owned_spaces_before_transfer: 0,
                    max_owned_spaces: 1,
                }
            ),
            format!(
                "{:?}",
                LastOperation {
                    id: op(),
                    kind: LifecycleOperationKind::CommitTransfer,
                    actor: Some(f.member),
                    parameters: OperationParameters::Transfer { transfer_id: tid },
                    outcome: RecordedOutcome::Applied,
                    resulting_policy_version: PolicyVersion::new(1),
                }
            ),
            format!(
                "{:?}",
                PendingSourceDeletion {
                    transfer_id: tid,
                    former_owner: f.owner,
                    failure_noted: true,
                }
            ),
            format!(
                "{:?}",
                RetainedToken {
                    former_owner: f.owner,
                    until: at(0),
                    purpose: RetainedTokenPurpose::SourceDeletion { transfer_id: tid },
                }
            ),
            format!("{:?}", LifecycleError::NotAuthorized),
            format!("{:?}", agg(&f, DeleteMode::Immediate)),
            format!("{:?}", agg(&f, DeleteMode::Immediate).to_record()),
            format!(
                "{:?}",
                ExpectedLifecycleBinding {
                    space_id: f.space,
                    owner: f.owner,
                    member: Some(f.member),
                    epoch: Epoch::INITIAL,
                    policy_version: PolicyVersion::new(1),
                }
            ),
        ];
        for debug in &debugs {
            assert!(debug.ends_with("(..)"), "{debug}");
            for secret in &secrets {
                assert!(!debug.contains(secret), "{debug} leaks {secret}");
            }
        }
        // public_code duy nhất cho mọi biến thể lỗi.
        for error in [
            LifecycleError::ClockRollback,
            LifecycleError::OperationConflict,
            LifecycleError::SnapshotMismatch,
            LifecycleError::AccountNotActive,
            LifecycleError::AccountStateUnknown,
            LifecycleError::MembershipMismatch,
            LifecycleError::MembershipUnknown,
            LifecycleError::DeviceUnavailable,
            LifecycleError::DeviceUnknown,
            LifecycleError::NotAuthorized,
            LifecycleError::EvidenceMismatch,
            LifecycleError::EvidenceExpired,
            LifecycleError::InvalidPhase,
            LifecycleError::DeadlinePassed,
            LifecycleError::DeadlineNotReached,
            LifecycleError::Overflow,
            LifecycleError::InvalidRecord,
            LifecycleError::ReadinessNotReady,
            LifecycleError::CopyIncomplete,
            LifecycleError::DestinationDisconnected,
            LifecycleError::WithinLimitNotProven,
            LifecycleError::ProviderProgressRegression,
        ] {
            assert_eq!(error.public_code(), "space.lifecycle_not_available");
        }
    }

    #[test]
    fn qa_snapshot_validation_every_field_blocks_mutation_and_authorize() {
        let f = fx();
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let good = snap(&f, &lc, f.owner);
        let cases: Vec<(LifecycleSnapshot, LifecycleError)> = {
            let mut cases = Vec::new();
            let mut snapshot = good;
            snapshot.space_id = SpaceId::from_uuid(Uuid::from_u128(999)).unwrap();
            cases.push((snapshot, LifecycleError::SnapshotMismatch));
            let mut snapshot = good;
            snapshot.expected_owner = f.member;
            cases.push((snapshot, LifecycleError::SnapshotMismatch));
            let mut snapshot = good;
            snapshot.expected_member = None;
            cases.push((snapshot, LifecycleError::SnapshotMismatch));
            let mut snapshot = good;
            snapshot.expected_member = Some(account(3));
            cases.push((snapshot, LifecycleError::SnapshotMismatch));
            let mut snapshot = good;
            snapshot.epoch = Epoch::from_raw(2).unwrap();
            cases.push((snapshot, LifecycleError::SnapshotMismatch));
            let mut snapshot = good;
            snapshot.policy_version = PolicyVersion::new(2);
            cases.push((snapshot, LifecycleError::SnapshotMismatch));
            let mut snapshot = good;
            snapshot.account = AccountState::Inactive;
            cases.push((snapshot, LifecycleError::AccountNotActive));
            let mut snapshot = good;
            snapshot.account = AccountState::Unknown;
            cases.push((snapshot, LifecycleError::AccountStateUnknown));
            let mut snapshot = good;
            snapshot.membership = MembershipState::Active(Role::Member);
            cases.push((snapshot, LifecycleError::MembershipMismatch));
            let mut snapshot = good;
            snapshot.membership = MembershipState::NotMember;
            cases.push((snapshot, LifecycleError::MembershipMismatch));
            let mut snapshot = good;
            snapshot.membership = MembershipState::Unknown;
            cases.push((snapshot, LifecycleError::MembershipUnknown));
            let mut snapshot = good;
            snapshot.device = DeviceState::Revoked;
            cases.push((snapshot, LifecycleError::DeviceUnavailable));
            let mut snapshot = good;
            snapshot.device = DeviceState::Unknown;
            cases.push((snapshot, LifecycleError::DeviceUnknown));
            cases
        };
        for (snapshot, error) in cases {
            let operation = op();
            assert_eq!(
                lc.request_delete(
                    &snapshot,
                    operation,
                    &ev(
                        &f,
                        f.owner,
                        operation,
                        SensitiveOperationKind::DeleteSpace,
                        at(100),
                    ),
                    at(100),
                )
                .err(),
                Some(error)
            );
            assert!(!lc.authorize_action(&snapshot, Action::View, at(100)));
            assert_eq!(lc.phase(), LifecyclePhase::Open);
            assert_eq!(lc.generation(), 0);
        }
        // Actor ngoài với membership khai Owner vẫn bị suy vai trò từ
        // aggregate và từ chối.
        let mut snapshot = snap(&f, &lc, account(9));
        snapshot.membership = MembershipState::Active(Role::Owner);
        let operation = op();
        assert_eq!(
            lc.request_delete(
                &snapshot,
                operation,
                &ev(
                    &f,
                    account(9),
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    at(100),
                ),
                at(100),
            )
            .err(),
            Some(LifecycleError::MembershipMismatch)
        );
    }

    #[test]
    fn qa_commit_clears_old_owner_conditions_and_transfer_id_reuse() {
        let f = fx();
        // Commit xóa khóa cloud + hết hạn + vượt hạn mức cũ của chủ cũ
        // theo bằng chứng người nhận; khóa bảo mật vẫn chặn commit.
        let (mut lc, tid) = to_copying(&f);
        lc.set_cloud_quota_policy_lock(
            op(),
            &qa_cloud(&f, f.owner, CloudPolicyState::Locked, at(300)),
            at(300),
        )
        .unwrap();
        commit_with(
            &mut lc,
            &f,
            f.member,
            &copy_complete(&f, tid, 500, at(400)),
            &capacity(&f, f.member, 500, 1000, at(400)),
            0,
            1,
            at(400),
        )
        .unwrap();
        assert!(!lc.cloud_quota_policy_lock());
        assert_eq!(lc.over_limit(), None);
        // Dùng lại transfer_id vừa xác nhận xóa nguồn bị chặn cả hai đường
        // chuyển chủ; id mới đi được.
        lc.confirm_source_deletion(
            &source_ev(&f, tid, SourceDeletionOutcome::Complete, at(500)),
            at(500),
        )
        .unwrap();
        lc.observe_member_joined(op(), account(3), at(600)).unwrap();
        let operation = op();
        assert_eq!(
            lc.request_transfer(
                &snap(&f, &lc, f.member),
                operation,
                tid,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::TransferOwnership,
                    at(700),
                ),
                at(700),
            )
            .err(),
            Some(LifecycleError::InvalidPhase)
        );
        let operation = op();
        assert_eq!(
            lc.begin_account_closure_transfer(
                &snap(&f, &lc, f.member),
                operation,
                tid,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::AccountClosureTransfer,
                    at(700),
                ),
                at(700),
            )
            .err(),
            Some(LifecycleError::InvalidPhase)
        );
        let operation = op();
        lc.request_transfer(
            &snap(&f, &lc, f.member),
            operation,
            TransferId::new(),
            &ev(
                &f,
                f.member,
                operation,
                SensitiveOperationKind::TransferOwnership,
                at(800),
            ),
            at(800),
        )
        .unwrap();
        round_trip(&lc, at(900));
    }

    #[test]
    fn qa_counter_overflow_epoch_policy_generation_fail_closed() {
        let f = fx();
        // Epoch tối đa: recover/commit/departure tràn, trạng thái nguyên.
        let mut lc = SpaceLifecycle::new(
            f.space,
            f.owner,
            Some(f.member),
            DeleteMode::Recovery24h,
            Epoch::from_raw(u32::MAX).unwrap(),
            PolicyVersion::new(1),
            at(0),
        )
        .unwrap();
        let operation = op();
        lc.request_delete(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::DeleteSpace,
                at(100),
            ),
            at(100),
        )
        .unwrap();
        let operation = op();
        assert_eq!(
            lc.recover(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::Recover,
                    at(200)
                ),
                at(200),
            )
            .err(),
            Some(LifecycleError::Overflow)
        );
        assert!(matches!(lc.phase(), LifecyclePhase::RecoveryHold { .. }));

        let mut lc = SpaceLifecycle::new(
            f.space,
            f.owner,
            Some(f.member),
            DeleteMode::Recovery24h,
            Epoch::from_raw(u32::MAX).unwrap(),
            PolicyVersion::new(1),
            at(0),
        )
        .unwrap();
        let operation = op();
        let tid = TransferId::new();
        lc.request_transfer(
            &snap(&f, &lc, f.owner),
            operation,
            tid,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::TransferOwnership,
                at(100),
            ),
            at(100),
        )
        .unwrap();
        begin_copy_with(
            &mut lc,
            &f,
            f.member,
            &ready(&f, f.member, at(200)),
            at(200),
        )
        .unwrap();
        assert_eq!(
            commit_with(
                &mut lc,
                &f,
                f.member,
                &copy_complete(&f, tid, 500, at(300)),
                &capacity(&f, f.member, 500, 1000, at(300)),
                0,
                1,
                at(300),
            )
            .err(),
            Some(LifecycleError::Overflow)
        );
        assert_eq!(lc.owner(), f.owner);
        assert!(matches!(lc.phase(), LifecyclePhase::TransferCopying { .. }));

        // Policy tối đa: thao tác tăng policy tràn; thao tác chỉ tăng
        // generation (request transfer) vẫn được.
        let mut lc = SpaceLifecycle::new(
            f.space,
            f.owner,
            Some(f.member),
            DeleteMode::Recovery24h,
            Epoch::INITIAL,
            PolicyVersion::new(u64::MAX),
            at(0),
        )
        .unwrap();
        let operation = op();
        lc.request_transfer(
            &snap(&f, &lc, f.owner),
            operation,
            TransferId::new(),
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::TransferOwnership,
                at(100),
            ),
            at(100),
        )
        .unwrap();
        assert_eq!(lc.policy_version(), PolicyVersion::new(u64::MAX));
        assert_eq!(
            begin_copy_with(
                &mut lc,
                &f,
                f.member,
                &ready(&f, f.member, at(200)),
                at(200)
            )
            .err(),
            Some(LifecycleError::Overflow)
        );
        assert!(matches!(lc.phase(), LifecyclePhase::TransferWaiting { .. }));
        // Cancel Waiting chỉ generation: được ở policy tối đa.
        lc.cancel_transfer(&snap(&f, &lc, f.owner), op(), at(300))
            .unwrap();
        assert_eq!(
            lc.set_security_lock(op(), at(400)).err(),
            Some(LifecycleError::Overflow)
        );
        assert!(!lc.security_lock());
    }

    #[test]
    fn evidence_window_caps_each_type_exact_over_zero_negative_overflow() {
        let f = fx();
        // (observed, valid) theo trần của từng loại: đúng trần qua,
        // trần + 1 / rỗng / ngược / cực trị i64 đều
        // EvidenceWindowTooLong. now = at(1000).
        let cases = |cap: i64| {
            [
                (at(1000), at(1000 + cap), true),
                (at(1000), at(1001 + cap), false),
                (at(1000), at(1000), false),
                (at(1000), at(999), false),
                (
                    UnixSeconds::new(i64::MIN),
                    UnixSeconds::new(i64::MAX),
                    false,
                ),
            ]
        };
        let now = at(1000);
        for (observed, valid_until, ok) in cases(300) {
            // Sensitive (trần 300).
            let mut lc = agg(&f, DeleteMode::Recovery24h);
            let operation = op();
            let mut evidence = ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::DeleteSpace,
                now,
            );
            evidence.observed_at = observed;
            evidence.valid_until = valid_until;
            let generation = lc.generation();
            let result = lc.request_delete(&snap(&f, &lc, f.owner), operation, &evidence, now);
            assert_eq!(result.is_ok(), ok, "sensitive {observed:?} {valid_until:?}");
            if !ok {
                assert_eq!(result.err(), Some(LifecycleError::EvidenceWindowTooLong));
                assert_eq!(lc.generation(), generation);
            }
        }
        for (observed, valid_until, ok) in cases(900) {
            // Readiness (trần 900).
            let (mut lc, _tid) = to_waiting(&f);
            let mut readiness = ready(&f, f.member, now);
            readiness.observed_at = observed;
            readiness.valid_until = valid_until;
            let result = begin_copy_with(&mut lc, &f, f.member, &readiness, now);
            assert_eq!(result.is_ok(), ok, "readiness {observed:?} {valid_until:?}");
            if !ok {
                assert_eq!(result.err(), Some(LifecycleError::EvidenceWindowTooLong));
            }
            // Copy / capacity / ownership (trần 900) từng cái một.
            for which in 0..3 {
                let (mut lc, tid) = to_copying(&f);
                let mut verification = copy_complete(&f, tid, 500, now);
                let mut capacity_ev = capacity(&f, f.member, 500, 1000, now);
                let mut ownership_ev = ownership(&f, f.member, 0, 1, now);
                match which {
                    0 => {
                        if let CopyVerification::Complete {
                            observed_at,
                            valid_until: until,
                            ..
                        } = &mut verification
                        {
                            *observed_at = observed;
                            *until = valid_until;
                        }
                    }
                    1 => {
                        capacity_ev.observed_at = observed;
                        capacity_ev.valid_until = valid_until;
                    }
                    _ => {
                        ownership_ev.observed_at = observed;
                        ownership_ev.valid_until = valid_until;
                    }
                }
                let operation = op();
                let result = lc.commit_transfer(
                    &snap(&f, &lc, f.member),
                    operation,
                    &ev(
                        &f,
                        f.member,
                        operation,
                        SensitiveOperationKind::CommitTransfer,
                        now,
                    ),
                    &verification,
                    &capacity_ev,
                    &ownership_ev,
                    now,
                );
                assert_eq!(
                    result.is_ok(),
                    ok,
                    "commit {which} {observed:?} {valid_until:?}"
                );
                if !ok {
                    assert_eq!(result.err(), Some(LifecycleError::EvidenceWindowTooLong));
                }
            }
            // Provider deletion (trần 900).
            let mut lc = qa_to_provider(&f);
            let mut evidence = provider_ev(&f, 10, 5, ProviderDeletionOutcome::Progress, now);
            evidence.observed_at = observed;
            evidence.valid_until = valid_until;
            let result = lc.confirm_provider_deletion(&evidence, now);
            assert_eq!(result.is_ok(), ok, "provider {observed:?} {valid_until:?}");
            if !ok {
                assert_eq!(result.err(), Some(LifecycleError::EvidenceWindowTooLong));
            }
            // Source deletion (trần 900).
            let (mut lc, tid) = closure_committed(&f);
            let mut evidence = source_ev(&f, tid, SourceDeletionOutcome::Complete, now);
            evidence.observed_at = observed;
            evidence.valid_until = valid_until;
            let result = lc.confirm_source_deletion(&evidence, now);
            assert_eq!(result.is_ok(), ok, "source {observed:?} {valid_until:?}");
            if !ok {
                assert_eq!(result.err(), Some(LifecycleError::EvidenceWindowTooLong));
            }
            // Expiry: chỉ trần cửa sổ quan sát, deadline at(900) giữ nguyên.
            let mut lc = agg(&f, DeleteMode::Recovery24h);
            let mut evidence = qa_expiry(&f, at(900), ExpiryBehavior::CeaseAccess, now);
            evidence.observed_at = observed;
            evidence.valid_until = valid_until;
            let result = lc.observe_space_expiry(op(), &evidence, now);
            assert_eq!(result.is_ok(), ok, "expiry {observed:?} {valid_until:?}");
            if !ok {
                assert_eq!(result.err(), Some(LifecycleError::EvidenceWindowTooLong));
            }
            // Within-limit (trần 900).
            let (mut lc, _tid) = qa_over_limit(&f);
            let operation = op();
            let mut within = qa_within(&f, f.member, 1, 1, 500, 1000, now);
            within.observed_at = observed;
            within.valid_until = valid_until;
            let result = lc.resolve_over_limit(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::ResolveOverLimit,
                    now,
                ),
                &within,
                now,
            );
            assert_eq!(result.is_ok(), ok, "within {observed:?} {valid_until:?}");
            if !ok {
                assert_eq!(result.err(), Some(LifecycleError::EvidenceWindowTooLong));
            }
            // Cloud policy (trần 900).
            let mut lc = agg(&f, DeleteMode::Recovery24h);
            let mut evidence = qa_cloud(&f, f.owner, CloudPolicyState::Locked, now);
            evidence.observed_at = observed;
            evidence.valid_until = valid_until;
            let result = lc.set_cloud_quota_policy_lock(op(), &evidence, now);
            assert_eq!(result.is_ok(), ok, "cloud {observed:?} {valid_until:?}");
            if !ok {
                assert_eq!(result.err(), Some(LifecycleError::EvidenceWindowTooLong));
            }
        }
        // Commit: sensitive 301 bị từ chối trong khi capacity/ownership
        // đúng trần 900; cả ba đúng trần thì qua.
        let (mut lc, tid) = to_copying(&f);
        let mut verification = copy_complete(&f, tid, 500, now);
        if let CopyVerification::Complete {
            observed_at,
            valid_until,
            ..
        } = &mut verification
        {
            *observed_at = at(1000);
            *valid_until = at(1900);
        }
        let mut capacity_ev = capacity(&f, f.member, 500, 1000, now);
        capacity_ev.observed_at = at(1000);
        capacity_ev.valid_until = at(1900);
        let mut ownership_ev = ownership(&f, f.member, 0, 1, now);
        ownership_ev.observed_at = at(1000);
        ownership_ev.valid_until = at(1900);
        let operation = op();
        let mut sensitive = ev(
            &f,
            f.member,
            operation,
            SensitiveOperationKind::CommitTransfer,
            now,
        );
        sensitive.observed_at = at(1000);
        sensitive.valid_until = at(1301);
        let generation = lc.generation();
        assert_eq!(
            lc.commit_transfer(
                &snap(&f, &lc, f.member),
                operation,
                &sensitive,
                &verification,
                &capacity_ev,
                &ownership_ev,
                now,
            )
            .err(),
            Some(LifecycleError::EvidenceWindowTooLong)
        );
        assert_eq!(lc.generation(), generation);
        sensitive.valid_until = at(1300);
        assert!(
            lc.commit_transfer(
                &snap(&f, &lc, f.member),
                operation,
                &sensitive,
                &verification,
                &capacity_ev,
                &ownership_ev,
                now,
            )
            .is_ok()
        );
    }

    #[test]
    fn evidence_window_mismatch_precedence_and_exact_retry_too_long() {
        let f = fx();
        let now = at(1000);
        // Binding mismatch + cửa sổ quá dài: vẫn EvidenceMismatch,
        // từng loại bằng chứng.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        let mut evidence = ev(
            &f,
            f.member,
            operation,
            SensitiveOperationKind::DeleteSpace,
            now,
        );
        evidence.observed_at = at(1000);
        evidence.valid_until = at(1301);
        assert_eq!(
            lc.request_delete(&snap(&f, &lc, f.owner), operation, &evidence, now)
                .err(),
            Some(LifecycleError::EvidenceMismatch)
        );
        let (mut lc, _tid) = to_waiting(&f);
        let mut readiness = ready(&f, f.owner, now);
        readiness.observed_at = at(1000);
        readiness.valid_until = at(1901);
        assert_eq!(
            begin_copy_with(&mut lc, &f, f.member, &readiness, now).err(),
            Some(LifecycleError::EvidenceMismatch)
        );
        for which in 0..3 {
            let (mut lc, tid) = to_copying(&f);
            let mut verification = copy_complete(&f, tid, 500, now);
            let mut capacity_ev = capacity(&f, f.member, 500, 1000, now);
            let mut ownership_ev = ownership(&f, f.member, 0, 1, now);
            match which {
                0 => {
                    if let CopyVerification::Complete {
                        transfer_id,
                        observed_at,
                        valid_until,
                        ..
                    } = &mut verification
                    {
                        *transfer_id = TransferId::new();
                        *observed_at = at(1000);
                        *valid_until = at(1901);
                    }
                }
                1 => {
                    capacity_ev.recipient = f.owner;
                    capacity_ev.observed_at = at(1000);
                    capacity_ev.valid_until = at(1901);
                }
                _ => {
                    ownership_ev.recipient = f.owner;
                    ownership_ev.observed_at = at(1000);
                    ownership_ev.valid_until = at(1901);
                }
            }
            let operation = op();
            assert_eq!(
                lc.commit_transfer(
                    &snap(&f, &lc, f.member),
                    operation,
                    &ev(
                        &f,
                        f.member,
                        operation,
                        SensitiveOperationKind::CommitTransfer,
                        now,
                    ),
                    &verification,
                    &capacity_ev,
                    &ownership_ev,
                    now,
                )
                .err(),
                Some(LifecycleError::EvidenceMismatch),
                "commit {which}"
            );
        }
        let other_space = SpaceId::from_uuid(Uuid::from_u128(999)).unwrap();
        let mut lc = qa_to_provider(&f);
        let mut evidence = provider_ev(&f, 10, 5, ProviderDeletionOutcome::Progress, now);
        evidence.space_id = other_space;
        evidence.observed_at = at(1000);
        evidence.valid_until = at(1901);
        assert_eq!(
            lc.confirm_provider_deletion(&evidence, now).err(),
            Some(LifecycleError::EvidenceMismatch)
        );
        let (mut lc, tid) = closure_committed(&f);
        let mut evidence = source_ev(&f, tid, SourceDeletionOutcome::Complete, now);
        evidence.space_id = other_space;
        evidence.observed_at = at(1000);
        evidence.valid_until = at(1901);
        assert_eq!(
            lc.confirm_source_deletion(&evidence, now).err(),
            Some(LifecycleError::EvidenceMismatch)
        );
        // Xóa nguồn: space đúng nhưng `transfer_id` sai + cửa sổ 901
        // giây vẫn là EvidenceMismatch (gắn kết transfer xét trước độ
        // dài cửa sổ), không mutate/generation/effects (lỗi không
        // mang effects, pending/token/pha giữ nguyên).
        let generation = lc.generation();
        let phase = lc.phase();
        let pending = lc.pending_source_deletion();
        let retained = lc.retained_tokens().len();
        let mut evidence = source_ev(&f, TransferId::new(), SourceDeletionOutcome::Complete, now);
        evidence.observed_at = at(1000);
        evidence.valid_until = at(1901);
        assert_eq!(
            lc.confirm_source_deletion(&evidence, now).err(),
            Some(LifecycleError::EvidenceMismatch)
        );
        assert_eq!(lc.generation(), generation);
        assert_eq!(lc.phase(), phase);
        assert_eq!(lc.pending_source_deletion(), pending);
        assert_eq!(lc.retained_tokens().len(), retained);
        // Không có pending (và không phải lặp lại lần đã xác nhận) +
        // cửa sổ 901 giây: InvalidPhase xét trước độ dài cửa sổ,
        // cũng không mutate.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let generation = lc.generation();
        let phase = lc.phase();
        let mut evidence = source_ev(&f, TransferId::new(), SourceDeletionOutcome::Complete, now);
        evidence.observed_at = at(1000);
        evidence.valid_until = at(1901);
        assert_eq!(
            lc.confirm_source_deletion(&evidence, now).err(),
            Some(LifecycleError::InvalidPhase)
        );
        assert_eq!(lc.generation(), generation);
        assert_eq!(lc.phase(), phase);
        assert!(lc.pending_source_deletion().is_none());
        // Lặp lại lần đã xác nhận (không còn pending, đúng transfer)
        // với cửa sổ 901 giây: vẫn EvidenceWindowTooLong trước
        // NoChange idempotent, như trước khi đổi thứ tự gắn kết.
        let (mut lc, tid) = closure_committed(&f);
        lc.confirm_source_deletion(
            &source_ev(&f, tid, SourceDeletionOutcome::Complete, now),
            now,
        )
        .unwrap();
        let generation = lc.generation();
        let mut evidence = source_ev(&f, tid, SourceDeletionOutcome::Complete, now);
        evidence.observed_at = at(1000);
        evidence.valid_until = at(1901);
        assert_eq!(
            lc.confirm_source_deletion(&evidence, now).err(),
            Some(LifecycleError::EvidenceWindowTooLong)
        );
        assert_eq!(lc.generation(), generation);
        assert!(lc.pending_source_deletion().is_none());
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let mut evidence = qa_expiry(&f, at(900), ExpiryBehavior::CeaseAccess, now);
        evidence.space_id = other_space;
        evidence.observed_at = at(1000);
        evidence.valid_until = at(1901);
        assert_eq!(
            lc.observe_space_expiry(op(), &evidence, now).err(),
            Some(LifecycleError::EvidenceMismatch)
        );
        let (mut lc, _tid) = qa_over_limit(&f);
        let operation = op();
        let mut within = qa_within(&f, f.owner, 1, 1, 500, 1000, now);
        within.observed_at = at(1000);
        within.valid_until = at(1901);
        assert_eq!(
            lc.resolve_over_limit(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::ResolveOverLimit,
                    now,
                ),
                &within,
                now,
            )
            .err(),
            Some(LifecycleError::EvidenceMismatch)
        );
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let mut evidence = qa_cloud(&f, f.member, CloudPolicyState::Locked, now);
        evidence.observed_at = at(1000);
        evidence.valid_until = at(1901);
        assert_eq!(
            lc.set_cloud_quota_policy_lock(op(), &evidence, now).err(),
            Some(LifecycleError::EvidenceMismatch)
        );
        // Exact-retry với bằng chứng quá dài: lỗi, không AlreadyApplied,
        // phase/generation không đổi.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        let snapshot = snap(&f, &lc, f.owner);
        let evidence = ev(
            &f,
            f.owner,
            operation,
            SensitiveOperationKind::DeleteSpace,
            at(100),
        );
        lc.request_delete(&snapshot, operation, &evidence, at(100))
            .unwrap();
        let generation = lc.generation();
        let phase = lc.phase();
        let mut retry_evidence = evidence;
        retry_evidence.observed_at = at(100);
        retry_evidence.valid_until = at(401);
        // Ảnh chụp thử lại mang epoch/policy sau lần áp dụng đầu.
        let retry_snapshot = snap(&f, &lc, f.owner);
        assert_eq!(
            lc.request_delete(&retry_snapshot, operation, &retry_evidence, at(100))
                .err(),
            Some(LifecycleError::EvidenceWindowTooLong)
        );
        assert_eq!(lc.generation(), generation);
        assert_eq!(lc.phase(), phase);
    }

    #[test]
    fn security_poc_multi_evidence_too_long_no_partial_mutation_or_retry() {
        let f = fx();
        let now = at(1000);
        // Commit nhiều bằng chứng, riêng ownership 901 giây (gán trường
        // pub sau khi dựng): lỗi và không mutate một phần — chủ/thành
        // viên/pha/generation nguyên vẹn, cùng operation_id nộp lại
        // bằng chứng đúng trần vẫn áp dụng thật (không bị ghi kết cục).
        let (mut lc, tid) = to_copying(&f);
        let operation = op();
        let mut ownership_ev = ownership(&f, f.member, 0, 1, now);
        ownership_ev.observed_at = at(1000);
        ownership_ev.valid_until = at(1901);
        let generation = lc.generation();
        let phase = lc.phase();
        assert_eq!(
            lc.commit_transfer(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::CommitTransfer,
                    now,
                ),
                &copy_complete(&f, tid, 500, now),
                &capacity(&f, f.member, 500, 1000, now),
                &ownership_ev,
                now,
            )
            .err(),
            Some(LifecycleError::EvidenceWindowTooLong)
        );
        assert_eq!(lc.generation(), generation);
        assert_eq!(lc.phase(), phase);
        assert_eq!(lc.owner(), f.owner);
        assert_eq!(lc.member(), Some(f.member));
        ownership_ev.valid_until = at(1900);
        assert!(matches!(
            lc.commit_transfer(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::CommitTransfer,
                    now,
                ),
                &copy_complete(&f, tid, 500, now),
                &capacity(&f, f.member, 500, 1000, now),
                &ownership_ev,
                now,
            ),
            Ok(TransitionOutcome::Applied { .. })
        ));
        assert_eq!(lc.owner(), f.member);
        // Exact-retry commit với capacity 901 giây: lỗi, không
        // AlreadyApplied, generation không đổi.
        let generation = lc.generation();
        let mut capacity_ev = capacity(&f, f.member, 500, 1000, now);
        capacity_ev.observed_at = at(1000);
        capacity_ev.valid_until = at(1901);
        assert_eq!(
            lc.commit_transfer(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::CommitTransfer,
                    now,
                ),
                &copy_complete(&f, tid, 500, now),
                &capacity_ev,
                &ownership_ev,
                now,
            )
            .err(),
            Some(LifecycleError::EvidenceWindowTooLong)
        );
        assert_eq!(lc.generation(), generation);
        // Exact-retry begin-copy với readiness 901 giây: lỗi, không
        // AlreadyApplied, generation/pha không đổi.
        let (mut lc, _tid) = to_waiting(&f);
        let operation = op();
        let readiness = ready(&f, f.member, now);
        lc.begin_transfer_copy(
            &snap(&f, &lc, f.member),
            operation,
            &ev(
                &f,
                f.member,
                operation,
                SensitiveOperationKind::BeginTransferCopy,
                now,
            ),
            &readiness,
            now,
        )
        .unwrap();
        let generation = lc.generation();
        let phase = lc.phase();
        let mut readiness = readiness;
        readiness.observed_at = at(1000);
        readiness.valid_until = at(1901);
        assert_eq!(
            lc.begin_transfer_copy(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::BeginTransferCopy,
                    now,
                ),
                &readiness,
                now,
            )
            .err(),
            Some(LifecycleError::EvidenceWindowTooLong)
        );
        assert_eq!(lc.generation(), generation);
        assert_eq!(lc.phase(), phase);
        // Lặp Complete ở Deleted với cửa sổ 901 giây: lỗi trước
        // NoChange quan sát, generation không tiến.
        let mut lc = qa_to_deleted(&f);
        let generation = lc.generation();
        let mut evidence = provider_ev(&f, 10, 10, ProviderDeletionOutcome::Complete, now);
        evidence.observed_at = at(1000);
        evidence.valid_until = at(1901);
        assert_eq!(
            lc.confirm_provider_deletion(&evidence, now).err(),
            Some(LifecycleError::EvidenceWindowTooLong)
        );
        assert_eq!(lc.generation(), generation);
    }

    /// QA độc lập: cap-1/biên tuổi qua entry point khác Dev
    /// (recover/provider), độ dài xét trước độ tươi (khác lease),
    /// cực trị i64 cửa sổ đúng trần nhưng ngoài miền tươi, deadline
    /// nghiệp vụ cực trị không bị trần, thứ tự cửa sổ trước ngữ nghĩa
    /// bằng chứng, và multi-evidence clear-cloud không mutate một phần
    /// + exact-retry quá dài.
    #[test]
    fn qa_evidence_window_age_edges_deadline_semantic_and_multi() {
        let f = fx();
        let now = at(1000);
        // Sensitive qua recover: tuổi 299 (cửa sổ 300) và cap-1 qua;
        // tuổi đúng 300 là EvidenceExpired; vừa cũ vừa dài là
        // EvidenceWindowTooLong (độ dài trước độ tươi).
        for (observed, valid_until, expected) in [
            (at(701), at(1001), None),
            (at(702), at(1001), None),
            (at(700), at(1000), Some(LifecycleError::EvidenceExpired)),
            (at(0), at(301), Some(LifecycleError::EvidenceWindowTooLong)),
        ] {
            let mut lc = to_hold(&f);
            let operation = op();
            let mut evidence = ev(&f, f.owner, operation, SensitiveOperationKind::Recover, now);
            evidence.observed_at = observed;
            evidence.valid_until = valid_until;
            let generation = lc.generation();
            let result = lc.recover(&snap(&f, &lc, f.owner), operation, &evidence, now);
            assert_eq!(
                result.err(),
                expected,
                "recover {observed:?} {valid_until:?}"
            );
            if expected.is_some() {
                assert_eq!(lc.generation(), generation);
            }
        }
        // Provider: tuổi 899/cap-1 qua; tuổi 900 hết hạn; cũ+dài quá
        // dài; cửa sổ đúng trần ở cực trị i64 ngoài miền tươi là hết hạn.
        for (observed, valid_until, expected) in [
            (at(101), at(1001), None),
            (at(102), at(1001), None),
            (at(100), at(1000), Some(LifecycleError::EvidenceExpired)),
            (at(0), at(901), Some(LifecycleError::EvidenceWindowTooLong)),
            (
                UnixSeconds::new(i64::MAX - 900),
                UnixSeconds::new(i64::MAX),
                Some(LifecycleError::EvidenceExpired),
            ),
            (
                UnixSeconds::new(i64::MIN),
                UnixSeconds::new(i64::MIN + 900),
                Some(LifecycleError::EvidenceExpired),
            ),
        ] {
            let mut lc = qa_to_provider(&f);
            let mut evidence = provider_ev(&f, 10, 5, ProviderDeletionOutcome::Progress, now);
            evidence.observed_at = observed;
            evidence.valid_until = valid_until;
            let generation = lc.generation();
            let result = lc.confirm_provider_deletion(&evidence, now);
            assert_eq!(
                result.err(),
                expected,
                "provider {observed:?} {valid_until:?}"
            );
            if expected.is_some() {
                assert_eq!(lc.generation(), generation);
            }
        }
        // Deadline nghiệp vụ cực trị không bị trần cửa sổ quan sát:
        // deadline i64::MAX chưa tới; deadline xa trong quá khứ đã tới.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let generation = lc.generation();
        let mut evidence = qa_expiry(
            &f,
            UnixSeconds::new(i64::MAX),
            ExpiryBehavior::CeaseAccess,
            now,
        );
        evidence.observed_at = at(1000);
        evidence.valid_until = at(1900);
        assert_eq!(
            lc.observe_space_expiry(op(), &evidence, now).err(),
            Some(LifecycleError::DeadlineNotReached)
        );
        assert_eq!(lc.generation(), generation);
        let mut evidence = qa_expiry(&f, at(10), ExpiryBehavior::CeaseAccess, now);
        evidence.observed_at = at(1000);
        evidence.valid_until = at(1900);
        assert!(lc.observe_space_expiry(op(), &evidence, now).is_ok());
        // Cửa sổ xét trước ngữ nghĩa bằng chứng: cloud sai trạng thái,
        // copy Incomplete, provider Complete thiếu byte — 901 là quá
        // dài, 900 mới lộ lỗi ngữ nghĩa.
        for (valid_until, expected) in [
            (at(1901), LifecycleError::EvidenceWindowTooLong),
            (at(1900), LifecycleError::EvidenceMismatch),
        ] {
            let mut lc = agg(&f, DeleteMode::Recovery24h);
            let mut evidence = qa_cloud(&f, f.owner, CloudPolicyState::Restored, now);
            evidence.observed_at = at(1000);
            evidence.valid_until = valid_until;
            assert_eq!(
                lc.set_cloud_quota_policy_lock(op(), &evidence, now).err(),
                Some(expected),
                "cloud {valid_until:?}"
            );
        }
        for (valid_until, expected) in [
            (at(1901), LifecycleError::EvidenceWindowTooLong),
            (at(1900), LifecycleError::CopyIncomplete),
        ] {
            let (mut lc, tid) = to_copying(&f);
            let verification = CopyVerification::Incomplete {
                space_id: f.space,
                transfer_id: tid,
                total: ByteCount::new(500),
                verified: ByteCount::new(499),
                observed_at: at(1000),
                valid_until,
            };
            let operation = op();
            assert_eq!(
                lc.commit_transfer(
                    &snap(&f, &lc, f.member),
                    operation,
                    &ev(
                        &f,
                        f.member,
                        operation,
                        SensitiveOperationKind::CommitTransfer,
                        now,
                    ),
                    &verification,
                    &capacity(&f, f.member, 500, 1000, now),
                    &ownership(&f, f.member, 0, 1, now),
                    now,
                )
                .err(),
                Some(expected),
                "copy {valid_until:?}"
            );
        }
        for (valid_until, expected) in [
            (at(1901), LifecycleError::EvidenceWindowTooLong),
            (at(1900), LifecycleError::EvidenceMismatch),
        ] {
            let mut lc = qa_to_provider(&f);
            let mut evidence = provider_ev(&f, 10, 5, ProviderDeletionOutcome::Complete, now);
            evidence.observed_at = at(1000);
            evidence.valid_until = valid_until;
            assert_eq!(
                lc.confirm_provider_deletion(&evidence, now).err(),
                Some(expected),
                "provider-complete {valid_until:?}"
            );
        }
        // Multi-evidence clear-cloud bởi chủ: cloud 901 không mutate
        // (khóa/generation giữ nguyên), cùng operation nộp đúng trần
        // áp dụng thật; exact-retry sensitive 301 bị từ chối.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        lc.set_cloud_quota_policy_lock(
            op(),
            &qa_cloud(&f, f.owner, CloudPolicyState::Locked, at(100)),
            at(100),
        )
        .unwrap();
        assert!(lc.cloud_quota_policy_lock());
        let operation = op();
        let mut cloud = qa_cloud(&f, f.owner, CloudPolicyState::Restored, now);
        cloud.observed_at = at(1000);
        cloud.valid_until = at(1901);
        let generation = lc.generation();
        assert_eq!(
            lc.clear_cloud_quota_policy_lock_by_owner(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ClearCloudLock,
                    now,
                ),
                &cloud,
                now,
            )
            .err(),
            Some(LifecycleError::EvidenceWindowTooLong)
        );
        assert!(lc.cloud_quota_policy_lock());
        assert_eq!(lc.generation(), generation);
        cloud.valid_until = at(1900);
        assert!(
            lc.clear_cloud_quota_policy_lock_by_owner(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ClearCloudLock,
                    now,
                ),
                &cloud,
                now,
            )
            .is_ok()
        );
        assert!(!lc.cloud_quota_policy_lock());
        let generation = lc.generation();
        let mut retry_sensitive = ev(
            &f,
            f.owner,
            operation,
            SensitiveOperationKind::ClearCloudLock,
            now,
        );
        retry_sensitive.observed_at = at(1000);
        retry_sensitive.valid_until = at(1301);
        assert_eq!(
            lc.clear_cloud_quota_policy_lock_by_owner(
                &snap(&f, &lc, f.owner),
                operation,
                &retry_sensitive,
                &cloud,
                now,
            )
            .err(),
            Some(LifecycleError::EvidenceWindowTooLong)
        );
        assert_eq!(lc.generation(), generation);
    }

    /// Ma trận hạn chế Part B cho action `InitiatorBlocked`,
    /// presenter là thiết bị chính của actor: `None` ở cột kỳ vọng
    /// là qua, `Some(error)` là bị từ chối đúng lỗi đó.
    fn restriction_matrix(
        presenter: DeviceId,
        other: DeviceId,
    ) -> Vec<(AccountRestriction, Option<LifecycleError>)> {
        let pending =
            |initiator| AccountRestriction::PendingEmailChangeWithoutOldEmail { initiator };
        let locked = |initiator| AccountRestriction::Locked {
            pending_email_change_initiator: initiator,
        };
        vec![
            (AccountRestriction::None, None),
            (
                pending(RestrictionInitiator::Known(Some(presenter))),
                Some(LifecycleError::AccountRestricted),
            ),
            (pending(RestrictionInitiator::Known(Some(other))), None),
            (pending(RestrictionInitiator::Known(None)), None),
            (
                pending(RestrictionInitiator::Unknown),
                Some(LifecycleError::AccountRestricted),
            ),
            (locked(None), Some(LifecycleError::AccountRestricted)),
            (
                locked(Some(RestrictionInitiator::Known(Some(presenter)))),
                Some(LifecycleError::AccountRestricted),
            ),
            (
                locked(Some(RestrictionInitiator::Known(Some(other)))),
                Some(LifecycleError::AccountRestricted),
            ),
            (
                AccountRestriction::Unknown,
                Some(LifecycleError::RestrictionUnknown),
            ),
        ]
    }

    fn snap_r(
        f: &Fx,
        lc: &SpaceLifecycle,
        actor: AccountId,
        restriction: AccountRestriction,
    ) -> LifecycleSnapshot {
        let mut snapshot = snap(f, lc, actor);
        snapshot.restriction = restriction;
        snapshot
    }

    fn lifecycle_state(
        lc: &SpaceLifecycle,
    ) -> (LifecyclePhase, u64, UnixSeconds, Option<LastOperation>) {
        (
            lc.phase(),
            lc.generation(),
            lc.last_event_at(),
            lc.last_operation,
        )
    }

    #[test]
    fn request_delete_restriction_matrix_first_apply_and_exact_retry() {
        // Part B: DeleteSpace InitiatorBlocked kiểm lúc tiêu thụ ở
        // check_sensitive — ma trận đầy đủ ở lần áp dụng đầu và thử
        // lại exact; từ chối không đổi trạng thái/generation/mốc sự
        // kiện/thao tác cuối và không tiêu hao định danh (cùng định
        // danh qua khi hết hạn chế).
        let f = fx();
        for (restriction, expected) in restriction_matrix(f.owner_device, f.member_device) {
            // Lần áp dụng đầu.
            let mut lc = agg(&f, DeleteMode::Recovery24h);
            let operation = op();
            let before = lifecycle_state(&lc);
            let result = lc.request_delete(
                &snap_r(&f, &lc, f.owner, restriction),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    at(100),
                ),
                at(100),
            );
            match expected {
                None => assert!(
                    matches!(result, Ok(TransitionOutcome::Applied { .. })),
                    "{restriction:?} {result:?}"
                ),
                Some(error) => {
                    assert_eq!(result.err(), Some(error), "{restriction:?}");
                    assert_eq!(lifecycle_state(&lc), before, "{restriction:?}");
                    // Cùng định danh qua khi hết hạn chế: chưa bị
                    // tiêu hao bởi lần từ chối.
                    let retry = lc.request_delete(
                        &snap(&f, &lc, f.owner),
                        operation,
                        &ev(
                            &f,
                            f.owner,
                            operation,
                            SensitiveOperationKind::DeleteSpace,
                            at(110),
                        ),
                        at(110),
                    );
                    assert!(
                        matches!(retry, Ok(TransitionOutcome::Applied { .. })),
                        "{restriction:?} {retry:?}"
                    );
                }
            }

            // Thử lại exact sau khi đã áp dụng không hạn chế: hạn chế
            // xuất hiện sau chặn trước AlreadyApplied.
            let mut lc = agg(&f, DeleteMode::Recovery24h);
            let operation = op();
            lc.request_delete(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    at(100),
                ),
                at(100),
            )
            .unwrap();
            let applied = lifecycle_state(&lc);
            let result = lc.request_delete(
                &snap_r(&f, &lc, f.owner, restriction),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::DeleteSpace,
                    at(110),
                ),
                at(110),
            );
            match expected {
                None => assert_eq!(
                    result.unwrap(),
                    TransitionOutcome::AlreadyApplied,
                    "{restriction:?}"
                ),
                Some(error) => {
                    assert_eq!(result.err(), Some(error), "{restriction:?}");
                    assert_eq!(lifecycle_state(&lc), applied, "{restriction:?}");
                }
            }
        }
    }

    #[test]
    fn lifecycle_restricted_ops_blocked_for_initiator_then_same_op_passes() {
        // Mọi op vòng đời còn lại trong danh sách Part B đều chặn
        // phía khởi tạo chờ đổi email tại check_sensitive, không
        // mutate, và cùng định danh qua khi hết hạn chế.
        let f = fx();
        let pending_owner = AccountRestriction::PendingEmailChangeWithoutOldEmail {
            initiator: RestrictionInitiator::Known(Some(f.owner_device)),
        };
        let pending_member = AccountRestriction::PendingEmailChangeWithoutOldEmail {
            initiator: RestrictionInitiator::Known(Some(f.member_device)),
        };

        // Đóng tài khoản xóa space (DeleteAccount).
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        let before = lifecycle_state(&lc);
        assert_eq!(
            lc.close_account_and_delete_space(
                &snap_r(&f, &lc, f.owner, pending_owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::CloseAccountDeleteSpace,
                    at(100),
                ),
                at(100),
            )
            .err(),
            Some(LifecycleError::AccountRestricted)
        );
        assert_eq!(lifecycle_state(&lc), before);
        assert!(matches!(
            lc.close_account_and_delete_space(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::CloseAccountDeleteSpace,
                    at(110),
                ),
                at(110),
            ),
            Ok(TransitionOutcome::Applied { .. })
        ));

        // Đóng tài khoản chuyển space (DeleteAccount).
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        let transfer_id = TransferId::new();
        let before = lifecycle_state(&lc);
        assert_eq!(
            lc.begin_account_closure_transfer(
                &snap_r(&f, &lc, f.owner, pending_owner),
                operation,
                transfer_id,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::AccountClosureTransfer,
                    at(100),
                ),
                at(100),
            )
            .err(),
            Some(LifecycleError::AccountRestricted)
        );
        assert_eq!(lifecycle_state(&lc), before);
        assert!(matches!(
            lc.begin_account_closure_transfer(
                &snap(&f, &lc, f.owner),
                operation,
                transfer_id,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::AccountClosureTransfer,
                    at(110),
                ),
                at(110),
            ),
            Ok(TransitionOutcome::Applied { .. })
        ));

        // Yêu cầu chuyển chủ (TransferOwnership).
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        let transfer_id = TransferId::new();
        let before = lifecycle_state(&lc);
        assert_eq!(
            lc.request_transfer(
                &snap_r(&f, &lc, f.owner, pending_owner),
                operation,
                transfer_id,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::TransferOwnership,
                    at(100),
                ),
                at(100),
            )
            .err(),
            Some(LifecycleError::AccountRestricted)
        );
        assert_eq!(lifecycle_state(&lc), before);
        assert!(matches!(
            lc.request_transfer(
                &snap(&f, &lc, f.owner),
                operation,
                transfer_id,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::TransferOwnership,
                    at(110),
                ),
                at(110),
            ),
            Ok(TransitionOutcome::Applied { .. })
        ));

        // Đổi chế độ xóa (ChangeSpaceConfiguration).
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        let before = lifecycle_state(&lc);
        assert_eq!(
            lc.change_delete_mode(
                &snap_r(&f, &lc, f.owner, pending_owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ChangeDeleteMode,
                    at(100),
                ),
                DeleteMode::Immediate,
                at(100),
            )
            .err(),
            Some(LifecycleError::AccountRestricted)
        );
        assert_eq!(lifecycle_state(&lc), before);
        assert!(matches!(
            lc.change_delete_mode(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ChangeDeleteMode,
                    at(110),
                ),
                DeleteMode::Immediate,
                at(110),
            ),
            Ok(TransitionOutcome::Applied { .. })
        ));

        // Bắt đầu chép chuyển chủ: actor là người nhận (thành viên),
        // hạn chế của chính người nhận xét theo thiết bị của họ.
        let (mut lc, _tid) = to_waiting(&f);
        let operation = op();
        let before = lifecycle_state(&lc);
        assert_eq!(
            lc.begin_transfer_copy(
                &snap_r(&f, &lc, f.member, pending_member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::BeginTransferCopy,
                    at(200),
                ),
                &ready(&f, f.member, at(200)),
                at(200),
            )
            .err(),
            Some(LifecycleError::AccountRestricted)
        );
        assert_eq!(lifecycle_state(&lc), before);
        assert!(matches!(
            lc.begin_transfer_copy(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::BeginTransferCopy,
                    at(210),
                ),
                &ready(&f, f.member, at(210)),
                at(210),
            ),
            Ok(TransitionOutcome::Applied { .. })
        ));

        // Commit chuyển chủ: cùng trục người nhận.
        let (mut lc, tid) = to_copying(&f);
        let operation = op();
        let before = lifecycle_state(&lc);
        assert_eq!(
            lc.commit_transfer(
                &snap_r(&f, &lc, f.member, pending_member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::CommitTransfer,
                    at(300),
                ),
                &copy_complete(&f, tid, 500, at(300)),
                &capacity(&f, f.member, 500, 1000, at(300)),
                &ownership(&f, f.member, 0, 1, at(300)),
                at(300),
            )
            .err(),
            Some(LifecycleError::AccountRestricted)
        );
        assert_eq!(lifecycle_state(&lc), before);
        assert!(matches!(
            lc.commit_transfer(
                &snap(&f, &lc, f.member),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::CommitTransfer,
                    at(310),
                ),
                &copy_complete(&f, tid, 500, at(310)),
                &capacity(&f, f.member, 500, 1000, at(310)),
                &ownership(&f, f.member, 0, 1, at(310)),
                at(310),
            ),
            Ok(TransitionOutcome::Applied { .. })
        ));
    }

    /// Ma trận hạn chế cho khôi phục loại thành viên, xét như
    /// `RevokeMember` lớp phòng thủ, presenter là thiết bị chính
    /// của chủ: phía khởi tạo chờ đổi email/`Unknown` chặn, thiết
    /// bị khác/`Known(None)`/khóa thuần `Locked(None)` qua.
    fn recover_removal_restriction_matrix(
        presenter: DeviceId,
        other: DeviceId,
    ) -> Vec<(AccountRestriction, Option<LifecycleError>)> {
        let pending =
            |initiator| AccountRestriction::PendingEmailChangeWithoutOldEmail { initiator };
        let locked = |initiator| AccountRestriction::Locked {
            pending_email_change_initiator: initiator,
        };
        vec![
            (AccountRestriction::None, None),
            (
                pending(RestrictionInitiator::Known(Some(presenter))),
                Some(LifecycleError::AccountRestricted),
            ),
            (pending(RestrictionInitiator::Known(Some(other))), None),
            (pending(RestrictionInitiator::Known(None)), None),
            (
                pending(RestrictionInitiator::Unknown),
                Some(LifecycleError::AccountRestricted),
            ),
            (locked(None), None),
            (
                locked(Some(RestrictionInitiator::Known(Some(presenter)))),
                Some(LifecycleError::AccountRestricted),
            ),
            (locked(Some(RestrictionInitiator::Known(Some(other)))), None),
            (locked(Some(RestrictionInitiator::Known(None))), None),
            (
                locked(Some(RestrictionInitiator::Unknown)),
                Some(LifecycleError::AccountRestricted),
            ),
            (
                AccountRestriction::Unknown,
                Some(LifecycleError::RestrictionUnknown),
            ),
        ]
    }

    #[test]
    fn recover_removing_member_restriction_matrix_first_apply_and_exact_retry() {
        // Khôi phục sau yêu cầu xóa của thành viên loại thành viên
        // (member trống, epoch xoay, hủy lời mời) nên không được
        // lách trục khởi tạo/`Unknown` qua kind Recover inert: xét
        // như RevokeMember lớp phòng thủ ở lần áp dụng đầu lẫn thử
        // lại exact. Từ chối không đổi trạng thái/thành viên và
        // không tiêu hao định danh (cùng định danh qua khi hết hạn
        // chế, kể cả nhận lại AlreadyApplied ở thử lại).
        let f = fx();
        for (restriction, expected) in
            recover_removal_restriction_matrix(f.owner_device, f.member_device)
        {
            // Lần áp dụng đầu: hold do thành viên yêu cầu ở at(100).
            let mut lc = to_hold(&f);
            let operation = op();
            let before = lifecycle_state(&lc);
            let result = lc.recover(
                &snap_r(&f, &lc, f.owner, restriction),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::Recover,
                    at(200),
                ),
                at(200),
            );
            match expected {
                None => {
                    let applied = effects(result.unwrap());
                    assert!(
                        has(&applied, LifecycleEffect::CancelInvites),
                        "{restriction:?}"
                    );
                    assert_eq!(lc.member(), None, "{restriction:?}");
                    assert_eq!(lc.phase(), LifecyclePhase::Open, "{restriction:?}");
                }
                Some(error) => {
                    assert_eq!(result.err(), Some(error), "{restriction:?}");
                    assert_eq!(lifecycle_state(&lc), before, "{restriction:?}");
                    assert_eq!(lc.member(), Some(f.member), "{restriction:?}");
                    // Cùng định danh qua khi hết hạn chế.
                    let retry = lc.recover(
                        &snap(&f, &lc, f.owner),
                        operation,
                        &ev(
                            &f,
                            f.owner,
                            operation,
                            SensitiveOperationKind::Recover,
                            at(210),
                        ),
                        at(210),
                    );
                    assert!(
                        matches!(retry, Ok(TransitionOutcome::Applied { .. })),
                        "{restriction:?} {retry:?}"
                    );
                    assert_eq!(lc.member(), None, "{restriction:?}");
                }
            }

            // Thử lại exact sau khi đã loại thành viên không hạn
            // chế: hạn chế xuất hiện sau chặn trước AlreadyApplied
            // nhờ fingerprint thành viên bị loại, kể cả qua
            // record/rehydrate.
            let mut lc = to_hold(&f);
            let operation = op();
            lc.recover(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::Recover,
                    at(200),
                ),
                at(200),
            )
            .unwrap();
            assert_eq!(lc.member(), None);
            let binding = ExpectedLifecycleBinding {
                space_id: lc.space_id(),
                owner: lc.owner(),
                member: lc.member(),
                epoch: lc.epoch(),
                policy_version: lc.policy_version(),
            };
            let mut lc = SpaceLifecycle::rehydrate(lc.to_record(), &binding, at(205)).unwrap();
            let applied = lifecycle_state(&lc);
            let result = lc.recover(
                &snap_r(&f, &lc, f.owner, restriction),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::Recover,
                    at(210),
                ),
                at(210),
            );
            match expected {
                None => assert_eq!(
                    result.unwrap(),
                    TransitionOutcome::AlreadyApplied,
                    "{restriction:?}"
                ),
                Some(error) => {
                    assert_eq!(result.err(), Some(error), "{restriction:?}");
                    assert_eq!(lifecycle_state(&lc), applied, "{restriction:?}");
                    // Cùng định danh nhận AlreadyApplied khi hết hạn chế.
                    let retry = lc.recover(
                        &snap(&f, &lc, f.owner),
                        operation,
                        &ev(
                            &f,
                            f.owner,
                            operation,
                            SensitiveOperationKind::Recover,
                            at(220),
                        ),
                        at(220),
                    );
                    assert_eq!(
                        retry.unwrap(),
                        TransitionOutcome::AlreadyApplied,
                        "{restriction:?}"
                    );
                    assert_eq!(lifecycle_state(&lc), applied, "{restriction:?}");
                }
            }
        }

        // Yêu cầu xóa của hệ thống (hết hạn) cũng loại thành viên
        // khi khôi phục: Unknown chặn như yêu cầu của thành viên.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let expiry = ExpiryEvidence {
            space_id: f.space,
            deadline: at(1000),
            behavior: ExpiryBehavior::DeleteSpace,
            observed_at: at(200),
            valid_until: at(1100),
        };
        lc.observe_space_expiry(op(), &expiry, at(1000)).unwrap();
        assert_eq!(lc.effective_status(), Some(SpaceStatus::RecoveryHold));
        let operation = op();
        let before = lifecycle_state(&lc);
        assert_eq!(
            lc.recover(
                &snap_r(&f, &lc, f.owner, AccountRestriction::Unknown),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::Recover,
                    at(1100),
                ),
                at(1100),
            )
            .err(),
            Some(LifecycleError::RestrictionUnknown)
        );
        assert_eq!(lifecycle_state(&lc), before);
        assert_eq!(lc.member(), Some(f.member));
        assert!(matches!(
            lc.recover(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::Recover,
                    at(1110),
                ),
                at(1110),
            ),
            Ok(TransitionOutcome::Applied { .. })
        ));
        assert_eq!(lc.member(), None);
    }

    #[test]
    fn restriction_inert_in_authorize_and_recover_keeping_member_with_unknown() {
        // Chống blanket: restriction inert trong authorize_action
        // và khôi phục giữ/không còn thành viên — Unknown không
        // chặn các đường này, kể cả thử lại exact.
        let f = fx();
        let lc = agg(&f, DeleteMode::Recovery24h);
        assert!(lc.authorize_action(
            &snap_r(&f, &lc, f.owner, AccountRestriction::Unknown),
            Action::DeleteSpace,
            at(100),
        ));
        assert!(lc.authorize_action(
            &snap_r(&f, &lc, f.member, AccountRestriction::Unknown),
            Action::Leave,
            at(100),
        ));

        // Chủ yêu cầu xóa, thành viên còn đó: khôi phục giữ thành
        // viên qua cả khi hạn chế Unknown.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let delete_operation = op();
        lc.request_delete(
            &snap(&f, &lc, f.owner),
            delete_operation,
            &ev(
                &f,
                f.owner,
                delete_operation,
                SensitiveOperationKind::DeleteSpace,
                at(100),
            ),
            at(100),
        )
        .unwrap();
        let operation = op();
        let outcome = lc
            .recover(
                &snap_r(&f, &lc, f.owner, AccountRestriction::Unknown),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::Recover,
                    at(200),
                ),
                at(200),
            )
            .unwrap();
        assert!(matches!(outcome, TransitionOutcome::Applied { .. }));
        assert_eq!(lc.phase(), LifecyclePhase::Open);
        assert_eq!(lc.member(), Some(f.member));
        // Thử lại exact khôi phục giữ thành viên cũng inert.
        assert_eq!(
            lc.recover(
                &snap_r(&f, &lc, f.owner, AccountRestriction::Unknown),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::Recover,
                    at(210),
                ),
                at(210),
            )
            .unwrap(),
            TransitionOutcome::AlreadyApplied
        );
        assert_eq!(lc.member(), Some(f.member));

        // Thành viên yêu cầu xóa nhưng đã rời trong hold: khôi phục
        // không loại ai nữa nên Unknown vẫn qua.
        let mut lc = to_hold(&f);
        lc.observe_member_departure(op(), f.member, at(150))
            .unwrap();
        assert_eq!(lc.member(), None);
        let operation = op();
        let outcome = lc
            .recover(
                &snap_r(&f, &lc, f.owner, AccountRestriction::Unknown),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::Recover,
                    at(200),
                ),
                at(200),
            )
            .unwrap();
        assert!(matches!(outcome, TransitionOutcome::Applied { .. }));
        assert_eq!(lc.phase(), LifecyclePhase::Open);
        assert_eq!(lc.member(), None);
    }

    #[test]
    fn clear_security_lock_unknown_restriction_fail_closed_narrow() {
        // Chỉ hạn chế cấp cao nhất Unknown chặn gỡ khóa bảo mật;
        // Pending/Locked (kể cả initiator Unknown) vẫn inert.
        let f = fx();
        let pending =
            |initiator| AccountRestriction::PendingEmailChangeWithoutOldEmail { initiator };
        let locked = |initiator| AccountRestriction::Locked {
            pending_email_change_initiator: initiator,
        };
        for restriction in [
            AccountRestriction::None,
            pending(RestrictionInitiator::Known(Some(f.owner_device))),
            pending(RestrictionInitiator::Known(Some(f.member_device))),
            pending(RestrictionInitiator::Known(None)),
            pending(RestrictionInitiator::Unknown),
            locked(None),
            locked(Some(RestrictionInitiator::Known(Some(f.owner_device)))),
            locked(Some(RestrictionInitiator::Unknown)),
        ] {
            let mut lc = agg(&f, DeleteMode::Recovery24h);
            lc.set_security_lock(op(), at(10)).unwrap();
            let operation = op();
            assert!(
                matches!(
                    lc.clear_security_lock(
                        &snap_r(&f, &lc, f.owner, restriction),
                        operation,
                        &ev(
                            &f,
                            f.owner,
                            operation,
                            SensitiveOperationKind::ClearSecurityLock,
                            at(20)
                        ),
                        at(20),
                    ),
                    Ok(TransitionOutcome::Applied { .. })
                ),
                "{restriction:?}"
            );
            assert!(!lc.security_lock());
        }

        // Đang khóa + Unknown: chặn, state nguyên vẹn, cùng ID qua sau.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        lc.set_security_lock(op(), at(10)).unwrap();
        let operation = op();
        let before = lifecycle_state(&lc);
        assert_eq!(
            lc.clear_security_lock(
                &snap_r(&f, &lc, f.owner, AccountRestriction::Unknown),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ClearSecurityLock,
                    at(20)
                ),
                at(20),
            )
            .err(),
            Some(LifecycleError::RestrictionUnknown)
        );
        assert_eq!(lifecycle_state(&lc), before);
        assert!(lc.security_lock());
        assert!(matches!(
            lc.clear_security_lock(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ClearSecurityLock,
                    at(30)
                ),
                at(30),
            ),
            Ok(TransitionOutcome::Applied { .. })
        ));
        // Replay exact với Unknown xuất hiện sau chặn trước AlreadyApplied.
        let applied = lifecycle_state(&lc);
        assert_eq!(
            lc.clear_security_lock(
                &snap_r(&f, &lc, f.owner, AccountRestriction::Unknown),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ClearSecurityLock,
                    at(40)
                ),
                at(40),
            )
            .err(),
            Some(LifecycleError::RestrictionUnknown)
        );
        assert_eq!(lifecycle_state(&lc), applied);
        assert_eq!(
            lc.clear_security_lock(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ClearSecurityLock,
                    at(50)
                ),
                at(50),
            )
            .unwrap(),
            TransitionOutcome::AlreadyApplied
        );

        // Chưa khóa + Unknown chặn trước NoChange, không ghi last_operation.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        let operation = op();
        let before = lifecycle_state(&lc);
        assert_eq!(
            lc.clear_security_lock(
                &snap_r(&f, &lc, f.owner, AccountRestriction::Unknown),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ClearSecurityLock,
                    at(20)
                ),
                at(20),
            )
            .err(),
            Some(LifecycleError::RestrictionUnknown)
        );
        assert_eq!(lifecycle_state(&lc), before);
        assert_eq!(
            lc.clear_security_lock(
                &snap(&f, &lc, f.owner),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ClearSecurityLock,
                    at(30)
                ),
                at(30),
            )
            .unwrap(),
            TransitionOutcome::NoChange
        );
        // Replay NoChange + Unknown cũng chặn trước kết cục đã ghi.
        assert_eq!(
            lc.clear_security_lock(
                &snap_r(&f, &lc, f.owner, AccountRestriction::Unknown),
                operation,
                &ev(
                    &f,
                    f.owner,
                    operation,
                    SensitiveOperationKind::ClearSecurityLock,
                    at(40)
                ),
                at(40),
            )
            .err(),
            Some(LifecycleError::RestrictionUnknown)
        );

        // Thứ tự lỗi: evidence lệch thắng Unknown; xung đột ID thắng Unknown.
        let mut lc = agg(&f, DeleteMode::Recovery24h);
        lc.set_security_lock(op(), at(10)).unwrap();
        let operation = op();
        let mut bad = ev(
            &f,
            f.owner,
            operation,
            SensitiveOperationKind::ClearSecurityLock,
            at(20),
        );
        bad.device_id = f.member_device;
        assert_eq!(
            lc.clear_security_lock(
                &snap_r(&f, &lc, f.owner, AccountRestriction::Unknown),
                operation,
                &bad,
                at(20),
            )
            .err(),
            Some(LifecycleError::EvidenceMismatch)
        );
        lc.clear_security_lock(
            &snap(&f, &lc, f.owner),
            operation,
            &ev(
                &f,
                f.owner,
                operation,
                SensitiveOperationKind::ClearSecurityLock,
                at(30),
            ),
            at(30),
        )
        .unwrap();
        assert_eq!(
            lc.clear_security_lock(
                &snap_r(&f, &lc, f.member, AccountRestriction::Unknown),
                operation,
                &ev(
                    &f,
                    f.member,
                    operation,
                    SensitiveOperationKind::ClearSecurityLock,
                    at(40)
                ),
                at(40),
            )
            .err(),
            Some(LifecycleError::OperationConflict)
        );
    }
}
