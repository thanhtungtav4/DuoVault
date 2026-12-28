//! Tư cách thành viên duy nhất của space hai người: hoàn tất tham gia
//! (FR-05), thu hồi và tự rời (FR-06).
//!
//! Aggregate [`SpaceMembership`] sở hữu đúng một câu hỏi: ai đang là
//! thành viên (không phải chủ) của space, họ vào bằng lời mời/lần thử
//! nào, bí danh watermark mờ nào đang gán cho lần tham gia đó, và lần
//! rời gần nhất là của ai vì nguyên nhân gì. Chủ space, pha vòng đời,
//! epoch và `policy_version` **không** lưu ở đây: chúng thuộc
//! [`crate::lifecycle::SpaceLifecycle`] và được đối chiếu qua ảnh chụp
//! ([`crate::lifecycle::LifecycleSnapshot`]) tại mỗi thao tác, lệch là
//! [`MembershipError::SnapshotMismatch`] fail-closed. Module này mã hóa
//! nguyên tắc domain của FR-05/FR-06; nó không tự đánh dấu AC nào đạt:
//! khóa/QR thật (G2), vé/lease (B-S2), xóa tệp hàng loạt, quota/giá
//! (O12), sinh/hiển thị watermark (FR-10), DB/HTTP/push/email và chuyển
//! pha vòng đời đều ngoài phạm vi.
//!
//! # Năm chuyển trạng thái đóng
//!
//! - [`SpaceMembership::create`]: genesis rỗng, `generation` 1, chưa
//!   thành viên, chưa lần rời, chưa thao tác cuối. Tầng gọi tạo nguyên
//!   tử cùng space/vòng đời/ô lời mời/cấu hình; genesis không tự cấp
//!   quyền tạo space (quota sở hữu + sẵn sàng cloud thuộc tầng gọi).
//! - [`SpaceMembership::complete_join`]: sau khi lời mời đã tiêu hao
//!   đang `Pending` đúng ứng viên/lần thử, chủ trên thiết bị chính xác
//!   nhận ứng viên + khẳng định cấp khóa đã xác minh phía server; ứng
//!   viên thành thành viên duy nhất, ghi `joined_at`, gán bí danh
//!   watermark mờ do tầng gọi cấp và tiêu suất tham gia qua hiệu ứng.
//! - [`SpaceMembership::revoke_member`]: chủ thu hồi qua grant §4.4
//!   `RevokeMember` exact (đích suy từ grant, không tham số đích tự
//!   do); tệp thành viên đã thêm được giữ lại (không hiệu ứng rút tệp).
//!   Thu hồi không grant §4.4 bị chặn theo kiểu: không có đường nào
//!   khác loại thành viên ngoài tự rời và rời hệ thống dưới đây.
//! - [`SpaceMembership::leave`]: thành viên hiện tại tự rời, chọn giữ
//!   tệp ([`LeaveChoice::KeepItems`], thiết bị phụ được) hoặc rút các
//!   tệp mình đã thêm ([`LeaveChoice::WithdrawOwnItems`], chỉ
//!   `Active` + thiết bị chính, **không phụ thuộc**
//!   `can_delete_own_items` chủ cấp); thiếu điều kiện rút thì từ chối
//!   toàn bộ, không tự đổi sang giữ tệp. Tự rời không dùng grant §4.4.
//! - [`SpaceMembership::observe_system_departure`]: hệ thống ghi nhận
//!   thành viên biến mất do đúng một nguyên nhân đóng
//!   ([`SystemDepartureCause`]: khôi phục sau xóa khi người yêu cầu
//!   không phải chủ, commit chuyển chủ, đóng tài khoản thành viên,
//!   space sắp `Deleted`), đối chiếu pha vòng đời tiền chuyển để
//!   nguyên nhân bịa không loại được thành viên. Khôi phục/space sắp
//!   `Deleted` chấp nhận tài khoản `Active`|`Inactive` + thiết bị
//!   hoạt động|đã thu hồi (thành viên bị loại bởi chuyển vòng đời,
//!   không bởi thẩm quyền của họ; chỉ `Unknown` fail-closed), commit
//!   giữ `Active` + thiết bị chính. Riêng đóng tài khoản thành viên
//!   mang lựa chọn tệp FR-06: giữ tệp ghi hậu đóng (`Inactive` +
//!   thiết bị đã thu hồi), rút tệp chọn **tiền rời** như tự rời
//!   (`Active` + thiết bị chính + ủy quyền vòng đời, hiệu ứng
//!   `WithdrawOwnItems` đứng đầu); nguyên nhân còn lại trình lựa
//!   chọn rút bị từ chối toàn bộ. Đây là **đường nội bộ tin cậy**:
//!   ảnh chụp tài khoản/thiết bị suy từ CSDL trong job/flow đóng tài
//!   khoản phía server, **cấm endpoint người dùng** gọi trực tiếp
//!   với nguyên nhân đóng tài khoản (lựa chọn rút chỉ được ghi nhận
//!   trong flow đóng tài khoản đã xác thực, trước khi đóng). Không
//!   phát audit/thông báo/epoch riêng: chuyển vòng đời nguyên nhân
//!   cùng giao dịch đã phát chúng, phát trùng là lỗi.
//!
//! Ngoài phạm vi: phát hành/tiêu hao/từ chối lời mời
//! ([`crate::invite`]), khóa thật/QR (G2), vé/lease (B-S2), xóa tệp
//! hàng loạt (chỉ nghĩa vụ rút tệp), quota/giá (O12), sinh/hiển thị
//! watermark (FR-10), DB/HTTP/push/email, chuyển pha vòng đời, sửa
//! bảng quyền/trạng thái. Aggregate không chứa khóa, mã watermark
//! thật, nội dung, tên tệp hay email: bí danh chỉ là
//! [`crate::ids::WatermarkAliasId`] mờ.
//!
//! # Thứ tự kiểm cố định
//!
//! Mọi mutation nhận `&SpaceLifecycle` + ảnh chụp + chính sách + `now`
//! phía server (không đồng hồ máy khách) và kiểm đúng thứ tự code
//! dưới đây; test khóa thứ tự này ở các trục chính:
//!
//! 1. Chính sách hợp lệ (trần cửa sổ bằng chứng dương).
//! 2. Đồng hồ đơn điệu: `now` không trước mốc sự kiện cuối của tư cách
//!    thành viên lẫn vòng đời (clock rollback bị từ chối, kể cả thử
//!    lại).
//! 3. Hàng rào ảnh chụp khớp vòng đời + space của aggregate
//!    (space/chủ kỳ vọng/thành viên kỳ vọng/epoch/`policy_version`,
//!    `policy_version` >= 1) **và neo lịch sử đã ghi**: có thao tác
//!    cuối thì epoch/`policy_version` ảnh chụp không thấp hơn hàng
//!    rào kỳ vọng của thao tác đó trên cả hai trục (tiến thêm hợp lệ
//!    cho thao tác mới; thử lại exact vẫn theo mục 5) và chủ vòng đời
//!    liên tục với fingerprint thao tác cuối (chủ fingerprint, ngoại
//!    lệ rời hệ thống commit chuyển chủ thì chủ hiện tại là thành
//!    viên đã ghi); lệch là `SnapshotMismatch` trước mọi xét quyền,
//!    không lấy phía thấp hơn, không trình lại vòng đời cũ.
//! 4. Tham gia/thu hồi kiểm chủ `Active` + tư cách chủ + thiết bị
//!    chính **trước** nhận diện thử lại (thử lại cũng phải còn quyền
//!    chủ); thu hồi còn tách đích từ grant ngay sau đó (action khác
//!    `RevokeMember` là `GrantMismatch` trước xung đột thử lại). Tự
//!    rời/rời hệ thống không có cổng chủ này.
//! 5. Nhận diện thử lại/xung đột theo định danh thao tác cuối: loại
//!    fingerprint và mọi trục trình lại (chủ/thiết bị/ứng viên hoặc
//!    thành viên/lời mời/bí danh/lựa chọn/nguyên nhân/phương thức
//!    grant) lệch là `OperationConflict` **trước** hàng rào kết quả;
//!    rồi hàng rào hiện tại phải đúng kỳ vọng đã ghi (epoch/
//!    `policy_version` đã tiến thêm vì đổi cấu hình/xoay epoch cũng
//!    là `SnapshotMismatch`, trừ `policy_version` +1 xác nhận xóa
//!    provider của space đã `Deleted`) và trạng thái thành viên hiện
//!    tại đúng hậu chuyển; rồi tài khoản/thiết bị/tư cách hiện tại
//!    còn hợp lệ theo thao tác/nguyên nhân/lựa chọn; tham gia/thu hồi
//!    còn gắn kết + cửa sổ bằng chứng/grant tươi và (tham gia) lời
//!    mời đã `Accepted`, (thu hồi) ủy quyền vòng đời hiện tại. Thử
//!    lại exact mới nhận `AlreadyApplied` không hiệu ứng; biết định
//!    danh thao tác không phải đường tắt qua thẩm quyền.
//! 6. Thao tác mới, theo đúng thứ tự từng đường:
//!    - Tham gia: chưa thành viên ở cả hai aggregate, pha `Open`,
//!      không khóa bảo mật/cloud, không vượt hạn mức, không hết hạn
//!      chờ gia hạn, không nghĩa vụ xóa nguồn đang chờ (đúng điều
//!      kiện [`crate::lifecycle::SpaceLifecycle::observe_member_joined`]);
//!      ứng viên khác chủ, tài khoản `Active`, điều kiện tham gia xét
//!      lại đạt; lời mời đúng space/chủ, đã tiêu hao `Pending` đúng
//!      ứng viên/lần thử; lần rời gần nhất `SpaceDeleted` đóng mọi
//!      ứng viên, `MemberAccountClosed` đóng chính tài khoản đã đóng
//!      (người khác được); bí danh/lời mời/lần thử không trùng dấu
//!      vết lần rời gần nhất **vô điều kiện** (kể cả ứng viên khác);
//!      rồi gắn kết khẳng định exact + độ tươi lời mời/khẳng định
//!      (`invite.created_at <= now`, khẳng định quan sát không trước
//!      mốc tạo lời mời — không TTL chờ xác nhận tự đặt), rồi cửa sổ.
//!      Thử lại tham gia exact cũng qua độ tươi này.
//!    - Thu hồi: có thành viên hiện tại khớp vòng đời, đích grant
//!      đúng thành viên đó, ủy quyền vòng đời `RevokeOrConfigure`,
//!      rồi gắn kết grant exact (nghĩa vụ rỗng, phương thức), rồi cửa
//!      sổ.
//!    - Tự rời: có thành viên hiện tại khớp vòng đời, chủ thể đúng
//!      thành viên, tài khoản `Active`, tư cách thành viên, thiết bị
//!      hoạt động, ủy quyền `Leave` rồi `WithdrawOwnItemsOnLeave` khi
//!      rút tệp (thiết bị phụ/khóa/pha thu hẹp đúng bảng vòng đời,
//!      không suy quyền từ trạng thái trần).
//!    - Rời hệ thống: có thành viên hiện tại khớp vòng đời, chủ thể
//!      đúng thành viên, tư cách thành viên, lựa chọn rút chỉ thuộc
//!      đóng tài khoản, tài khoản/thiết bị theo nguyên nhân + lựa
//!      chọn (mục năm chuyển trạng thái), nguyên nhân khớp pha vòng
//!      đời tiền chuyển, rồi ủy quyền `Leave` +
//!      `WithdrawOwnItemsOnLeave` khi rút tệp lúc đóng tài khoản.
//! 7. Gắn kết bằng chứng/grant exact mọi trục **trước** cửa sổ: lệch
//!    bất kỳ trục nào là lỗi gắn kết kể cả khi bằng chứng cũng quá
//!    hạn. Rồi độ dài cửa sổ checked không vượt trần chính sách (đúng
//!    trần được chấp nhận), cửa sổ chứa `now`
//!    (`observed_at <= now < valid_until`, không dung sai đồng hồ) và
//!    `observed_at` không trước mốc sự kiện cuối đã ghi (bằng chứng
//!    cũ phát lại bị chặn).
//! 8. Tràn `generation`/epoch/`policy_version` checked trước mọi ghi;
//!    từ chối không đổi trạng thái, không tăng `generation`, không ghi
//!    thao tác cuối, nhưng bằng chứng/grant đã trình bị cháy (tiêu hao
//!    theo giá trị kể cả khi từ chối, không trình lại cho đích khác).
//!
//! # Hiệu ứng đóng, thứ tự cố định
//!
//! Hiệu ứng không trùng hiệu ứng vòng đời (audit/thông báo/epoch/hủy
//! lease/hủy lời mời/xóa cache chỉ phát từ vòng đời đúng một lần):
//!
//! - Tham gia: `RecordInviteAccepted`, `ApplyLifecycleMemberJoined`,
//!   `ConsumeJoinedSpaceSlot`, `AssignWatermarkAlias`.
//! - Thu hồi / tự rời giữ tệp: `ApplyLifecycleMemberDeparture`,
//!   `ReleaseJoinedSpaceSlot`, `RetireWatermarkAlias`,
//!   `InvalidateMemberKeyBinding` (epoch **trước** khi xoay).
//! - Tự rời rút tệp: `WithdrawOwnItems` **trước**
//!   `ApplyLifecycleMemberDeparture`, rồi ba hiệu ứng còn lại như
//!   trên. Thứ tự này bắt buộc: rút tệp xét trên vòng đời tiền rời
//!   (thành viên hiện tại, `Active`, thiết bị chính), rời xong thì
//!   không rút được nữa.
//! - Rời hệ thống giữ tệp: `ReleaseJoinedSpaceSlot`,
//!   `RetireWatermarkAlias`, `InvalidateMemberKeyBinding` (epoch
//!   trước khi xoay); không hiệu ứng vòng đời/audit/thông báo riêng.
//!   Đóng tài khoản rút tệp thêm `WithdrawOwnItems` đứng **đầu**,
//!   trước quan sát rời vòng đời và trước khi đóng tài khoản/thu hồi
//!   thiết bị trong cùng giao dịch.
//! - Đồng bộ `member_joined_at` của cấu hình là nghĩa vụ tầng gọi
//!   trong **cùng giao dịch** với mọi chuyển trạng thái, không hiệu
//!   ứng riêng, suy từ thành viên hiện tại đúng bất biến của
//!   [`crate::space_config`] (có đúng khi có thành viên hiện tại):
//!   tham gia đặt `member_joined_at = Some(joined_at)`; **mọi** lần
//!   rời (thu hồi, tự rời giữ/rút tệp, mọi rời hệ thống kể cả đóng
//!   tài khoản rút tệp và space sắp `Deleted`) đặt
//!   `member_joined_at = None`. Để lại mốc cũ sau rời là ảnh chụp cấu
//!   hình tự mâu thuẫn (`expected_member = None` mà mốc còn) và bị
//!   cấu hình từ chối fail-closed; suy mốc từ lần rời gần nhất cũng
//!   cấm, mốc chỉ thuộc lần tham gia hiện tại.
//!
//! Đích tiêu thụ khử trùng lặp: sổ
//! [`crate::operation_ledger::AccountOperationLedger`] phía chủ
//! thể thao tác, họ `Membership` (tham gia/tự rời ở sổ thành viên,
//! thu hồi cặp `RevokeMember` ở sổ chủ) — tra trước thao tác, ghi
//! sau kết cục đã ghi trong cùng giao dịch; ngoại lệ thu hồi exact
//! trình grant tươi nhận `ExactRetry` từ sổ, không ghi lại. Rời hệ
//! thống khóa `(space_id, operation UUID)` thuộc sổ
//! [`crate::space_operation_ledger::SpaceOperationLedger`] của
//! space (họ `MembershipSystemDeparture`). Module này không đổi
//! hành vi/API vì đích đó.
//!
//! # Bất biến phía tầng gọi
//!
//! Domain thuần chỉ quyết định trên giá trị được truyền vào; các bất
//! biến sau thuộc tầng gọi (xem thêm [`crate`]):
//!
//! - Mọi giá trị thẩm quyền (ảnh chụp, trạng thái tài khoản ứng viên,
//!   điều kiện tham gia xét lại bằng [`crate::quota::join_eligibility`]
//!   với số space đã tham gia đếm lại, lời mời đang chờ, bí danh) suy
//!   từ CSDL/server trong cùng giao dịch/CAS, không bao giờ từ request.
//!   Suất tham gia tiêu/giải phóng đúng một lần theo hiệu ứng trong
//!   cùng giao dịch đó; đếm lại ngoài giao dịch là hai lần tham gia
//!   đồng thời cùng qua hạn mức.
//! - Khẳng định cấp khóa
//!   ([`VerifiedMemberKeyProvisionAssertion`]) chỉ dựng bằng
//!   `from_server_verification` sau khi server xác minh thật việc chủ
//!   xác nhận ứng viên/khóa và cấp khóa cho đúng ứng viên/lời
//!   mời/lần thử (cơ chế G2); `observed_at` là giờ server xác minh,
//!   không khóa/bí mật nào chạm domain/log. Đây là khẳng định của
//!   tầng gọi, domain chỉ kiểm gắn kết + cửa sổ: mint sai là tham gia
//!   giả, Security kiểm call-site khi nối thật. Domain không tự đặt
//!   deadline chờ xác nhận 72 giờ từ tiêu hao lời mời (CTO-AUTH-01/CTO-SLOT-01);
//!   quá hạn không xác nhận được dù khẳng định mới còn tươi.
//! - Bí danh watermark do tầng gọi sinh bằng CSPRNG, duy nhất toàn
//!   lịch sử space, không tái dùng sau khi thành viên rời bất kỳ
//!   đường nào; domain chặn dùng lại bí danh/lời mời/lần thử của lần
//!   rời gần nhất vô điều kiện (kể cả ứng viên khác) ở cả
//!   `complete_join` lẫn `rehydrate`, nhưng lịch sử xa hơn lần rời
//!   gần nhất thuộc sổ tầng gọi. Sinh/hiển thị mã watermark thật là
//!   FR-10/G2.
//! - Ghi nguyên tử một giao dịch/CAS `generation` của bản ghi tư cách
//!   thành viên + vòng đời + lời mời + cấu hình (đồng bộ
//!   `member_joined_at` theo mục hiệu ứng: tham gia `Some(joined_at)`,
//!   mọi rời `None`) + sổ suất tham gia +
//!   audit/outbox: thực thi hiệu ứng đúng thứ tự, gọi quan sát/chuyển
//!   vòng đời nguyên nhân cùng giao dịch và kiểm hàng rào kết quả
//!   đúng kỳ vọng fingerprint (tham gia epoch nguyên/`policy_version`
//!   +1; mọi rời epoch +1/`policy_version` +1); quan sát/chuyển vòng
//!   đời lỗi hoặc hàng rào lệch hủy **toàn** giao dịch, không ghi bản
//!   ghi tư cách thành viên đã đổi trong bộ nhớ. Rút tệp: liệt kê mọi
//!   tệp `Present` do chính thành viên thêm và yêu cầu xóa từng tệp
//!   qua [`crate::item_deletion`] với nguyên nhân `WithdrawOnLeave`
//!   trên vòng đời/ảnh chụp tiền rời, cùng giao dịch, trước quan sát
//!   rời vòng đời; một tệp lỗi hủy cả lần rời (không rời một phần,
//!   không tự đổi sang giữ tệp). Đóng tài khoản rút tệp cùng nguyên
//!   tắc trên ảnh chụp tiền đóng, và đóng tài khoản/thu hồi thiết bị
//!   chỉ thực thi **sau** rút tệp trong cùng giao dịch đó; flow đóng
//!   tài khoản phải ghi nhận lựa chọn trước khi đóng — đã `Inactive`
//!   và thiết bị thu hồi thì không rút hồi tố được, chỉ còn đường
//!   giữ tệp. Outbox chốt tài khoản người nhận tại thời điểm sự kiện trong cùng giao dịch, không suy lại từ vai trò
//!   lúc gửi (thành viên đã rời/chủ đã đổi không nhận thông báo của
//!   sự kiện cũ).
//! - Idempotency: aggregate chỉ nhớ một thao tác cuối; tầng gọi khử
//!   trùng lặp định danh **vĩnh viễn** chống A-B-A theo khóa
//!   `(account_id, operation UUID)` cho tham gia/thu hồi/tự rời và
//!   `(space_id, operation UUID)` cho rời hệ thống, cùng giao dịch
//!   với hiệu ứng. Thu hồi tiêu hao
//!   [`crate::ids::SensitiveOperationId`] lần đầu nguyên tử cùng giao
//!   dịch đó (UUID trùng [`crate::ids::MembershipOperationId`], một
//!   mục sổ); ngoại lệ tiêu hao thứ ba: thử lại thu hồi exact còn là
//!   thao tác cuối trình grant `RevokeMember` tươi cùng UUID nhận
//!   `AlreadyApplied` không tiêu hao lại/không sổ-hit xung
//!   đột/không hiệu ứng/không xoay epoch lần hai. Khác trục là xung
//!   đột; bị từ chối không tiêu hao định danh nhưng bằng chứng/grant
//!   đã trình bị cháy, thử lại bằng bằng chứng tươi cùng UUID được.
//! - Aggregate/bản ghi/khẳng định không `Clone`/`Copy`/`Serialize`,
//!   không cache qua request; dựng lại bằng
//!   `SpaceMembership::rehydrate` đối chiếu hàng rào kỳ vọng độc lập
//!   trong giao dịch. `Debug` mọi kiểu công khai đã che toàn bộ; ra
//!   ngoài chỉ [`MembershipError::public_code`] generic duy nhất
//!   (`space.membership_not_available`), cấm đưa `Display`/`Debug`
//!   của lỗi/aggregate/bản ghi/bằng chứng/hiệu ứng ra API hay log.
//!   Rate-limit endpoint hoàn tất tham gia/thu hồi/rời/nộp bằng chứng.
//! - Trần cửa sổ bằng chứng ([`MembershipPolicy`]) do tầng cấu hình
//!   truyền tường minh, không `Default`; chặn trên đã chốt CTO
//!   [`crate::cto_policy::AUTH_ASSERTION_WINDOW_SECS`] 300 giây
//!   (CTO bổ sung, constructor `MembershipPolicy::cto()`), `validate`
//!   thực thi ở mọi mutation kể cả thử lại exact. Grant thu hồi còn
//!   qua trần [`crate::sensitive_action::SensitiveActionPolicy`] lúc
//!   mint nên trần hiệu dụng cho grant là trần nhỏ hơn trong hai trần.
//!
//! # Điểm chờ Smith, đóng fail-closed
//!
//! Pending deadline 72 giờ từ tiêu hao đã chốt; thiết bị phụ
//! thu hồi thành viên (hiện chỉ máy chính theo §4.4 đóng fail-closed
//! ở [`crate::sensitive_action`]); thành viên rời/rút tệp trong các
//! pha thừa hưởng bảng vòng đời nguyên trạng (rút tệp chỉ `Active` +
//! máy chính, giữ tệp rời được ở hầu hết pha chưa `Deleted`); đóng
//! tài khoản thành viên đã có lựa chọn giữ/rút tệp tiền rời như tự
//! rời, nhưng thành viên chỉ có thiết bị phụ/không máy chính hoạt
//! động thì chưa rút được (điểm chờ Smith: hiện đóng fail-closed,
//! từ chối toàn bộ lựa chọn rút và tệp được giữ theo đường giữ tệp
//! hậu đóng, không tự suy lựa chọn); đường đóng tài khoản đầy đủ nay
//! thuộc aggregate [`crate::account_closure`] (kế hoạch tường minh,
//! ghi nhận rời đóng tài khoản trong cùng giao dịch đóng, trước xác
//! nhận đóng cuối cùng) và ghi nhận rời đóng tài khoản vẫn là đường
//! nội bộ tin cậy, cấm endpoint người dùng gọi trực tiếp; space
//! `Deleted` ghi nhận rời hệ thống trên vòng đời chờ
//! xóa provider rồi quan sát rời + xác nhận xóa provider cùng giao
//! dịch (sau `Deleted` không ghi nhận được nữa, suất/bí danh của
//! thành viên trong space đã xóa không tự giải phóng ở domain này);
//! tập người nhận thông báo tham gia/rời do vòng đời/outbox chốt;
//! độ trễ vô hiệu gắn kết khóa/vé đã cấp thuộc B-S2. Các điểm này
//! không phải quyết định sản phẩm đã thống nhất.
//!
//! ```compile_fail
//! use duovault_domain::membership::SpaceMembership;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<SpaceMembership>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::membership::SpaceMembership;
//! let _membership = SpaceMembership::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::membership::SpaceMembershipRecord;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<SpaceMembershipRecord>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::membership::VerifiedMemberKeyProvisionAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VerifiedMemberKeyProvisionAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::membership::MembershipPolicy;
//! let _policy = MembershipPolicy::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::membership::VerifiedMemberKeyProvisionAssertion;
//! let _assertion = VerifiedMemberKeyProvisionAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::membership::SpaceMembershipRecord;
//! fn needs_copy<T: Copy>() {}
//! needs_copy::<SpaceMembershipRecord>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::membership::VerifiedMemberKeyProvisionAssertion;
//! fn needs_copy<T: Copy>() {}
//! needs_copy::<VerifiedMemberKeyProvisionAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::membership::SpaceMembershipRecord;
//! let _record = SpaceMembershipRecord::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::membership::SpaceMembership;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<SpaceMembership>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::membership::SpaceMembershipRecord;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<SpaceMembershipRecord>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::membership::VerifiedMemberKeyProvisionAssertion;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<VerifiedMemberKeyProvisionAssertion>();
//! ```
//!
//! # Tripwire visibility `rehydrate`/`from_storage` đã thu hẹp
//!
//! `SpaceMembership::rehydrate` (arity 2),
//! `SpaceMembershipRecord::from_storage` (arity 6)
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
//! use duovault_domain::membership::SpaceMembership;
//! let _ = SpaceMembership::rehydrate(todo!(), todo!());
//! ```
//!
//! ```compile_fail
//! use duovault_domain::membership::SpaceMembershipRecord;
//! let _ = SpaceMembershipRecord::from_storage(
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(),
//! );
//! ```

use std::fmt;

use thiserror::Error;

use crate::ids::{
    AccountId, DeviceId, InviteId, JoinAttemptId, MembershipOperationId, SpaceId, WatermarkAliasId,
};
use crate::invite::{Invite, InviteState, JoinEligibility, JoinOutcome, UnixSeconds};
use crate::lease::{AccountState, DeviceState, MembershipState, PolicyVersion};
use crate::lifecycle::{
    DeleteRequester, LifecyclePhase, LifecycleSnapshot, SpaceLifecycle, TransferOrigin,
};
use crate::permission::{Action, DeviceContext};
use crate::sensitive_action::{
    ReauthenticationMethod, SensitiveAction, SensitiveActionDenial, SensitiveActionGrant,
    check_restriction_at_consume,
};
use crate::space::{Epoch, Role};

const PUBLIC_CODE: &str = "space.membership_not_available";

macro_rules! redacted_debug {
    ($($name:ident),+ $(,)?) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    )+};
}

/// Chính sách cửa sổ bằng chứng do tầng gọi truyền tường minh: trần độ
/// dài cửa sổ (giây) của khẳng định cấp khóa khi tham gia và grant
/// §4.4 khi thu hồi — trường dùng chung lấy trần nhỏ hơn, đã chốt
/// [`crate::cto_policy::AUTH_ASSERTION_WINDOW_SECS`] 300 giây
/// (CTO-AUTH-01, CTO bổ sung; constructor `MembershipPolicy::cto()`),
/// không `Default`. Mọi mutation kiểm `1..=300` đầu tiên
/// (`validate`), phủ struct-literal/gán lại trường `pub`/thử lại
/// exact; vượt trần là `InvalidPolicy` không mutate. Trần này phối
/// hợp với trần [`crate::sensitive_action::SensitiveActionPolicy`]:
/// cửa sổ grant thu hồi phải qua cả hai nên trần hiệu dụng cho grant
/// là trần nhỏ hơn.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct MembershipPolicy {
    pub max_evidence_window_secs: i64,
}

impl MembershipPolicy {
    fn validate(self) -> Result<(), MembershipError> {
        if self.max_evidence_window_secs <= 0
            || self.max_evidence_window_secs > crate::cto_policy::AUTH_ASSERTION_WINDOW_SECS
        {
            return Err(MembershipError::InvalidPolicy);
        }
        Ok(())
    }
}

/// Lựa chọn tệp của thành viên khi tự rời hoặc đóng tài khoản
/// (FR-06, AC-60); nguyên nhân hệ thống còn lại không có lựa chọn
/// này và luôn giữ tệp.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum LeaveChoice {
    /// Giữ lại các tệp mình đã thêm trong space.
    KeepItems,
    /// Rút (xóa theo cơ chế của space) các tệp mình đã thêm. Không
    /// phụ thuộc quyền `can_delete_own_items` chủ cấp; chỉ `Active`
    /// + thiết bị chính qua ủy quyền vòng đời.
    WithdrawOwnItems,
}

/// Nguyên nhân đóng của một lần rời hệ thống: đúng bốn đường thành
/// viên biến mất mà không phải thu hồi/tự rời. Mỗi nguyên nhân đối
/// chiếu pha vòng đời tiền chuyển trong
/// [`SpaceMembership::observe_system_departure`]; nguyên nhân không
/// khớp pha bị từ chối, tầng gọi không tự khai được.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum SystemDepartureCause {
    /// Chủ khôi phục space trong hạn giữ sau yêu cầu xóa của thành
    /// viên/hệ thống (người yêu cầu không phải chủ): vòng đời loại
    /// thành viên khi khôi phục. Yêu cầu xóa của chính chủ thì thành
    /// viên ở lại, nguyên nhân này bị từ chối.
    SpaceRecoveredAfterDeletion,
    /// Commit chuyển chủ: thành viên thành chủ mới, không còn là
    /// thành viên; chủ cũ bị loại khỏi space ở vòng đời.
    OwnershipTransferCommitted,
    /// Tài khoản thành viên đóng (giữ tệp: đã đóng, `Inactive` +
    /// thiết bị thu hồi; rút tệp: chọn tiền rời `Active` + thiết bị
    /// chính rồi đóng cùng giao dịch): quan sát rời vòng đời cùng
    /// giao dịch xoay epoch/`policy_version`. Đường nội bộ tin cậy
    /// suy từ CSDL tài khoản/thiết bị, cấm endpoint người dùng gọi
    /// trực tiếp.
    MemberAccountClosed,
    /// Space sắp hoàn tất xóa ở provider: quan sát rời vòng đời rồi
    /// xác nhận xóa provider cùng giao dịch.
    SpaceDeleted,
}

/// Nguyên nhân đã ghi của lần rời gần nhất, đóng theo đúng năm chuyển
/// trạng thái loại thành viên.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum DepartureCause {
    /// Chủ thu hồi qua grant §4.4; tệp được giữ lại.
    Revoked,
    /// Tự rời, giữ tệp.
    LeftKeepItems,
    /// Tự rời, rút tệp của mình.
    LeftWithdrawOwnItems,
    /// Rời hệ thống theo nguyên nhân đóng.
    System(SystemDepartureCause),
}

/// Thành viên hiện tại duy nhất và dấu vết lần tham gia của họ. Không
/// chứa khóa/mã watermark thật: `alias` là bí danh mờ. Trường công
/// khai để tầng gọi dựng bản ghi từ CSDL; tính nhất quán kiểm ở
/// `SpaceMembership::rehydrate`. `Debug` đã che.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CurrentMember {
    pub account: AccountId,
    pub joined_at: UnixSeconds,
    pub alias: WatermarkAliasId,
    pub invite_id: InviteId,
    pub join_attempt_id: JoinAttemptId,
}

/// Lần rời gần nhất: đủ để chặn dùng lại bí danh/lời mời/lần thử vô
/// điều kiện khi bất kỳ ai tham gia lại và để đối chiếu fingerprint
/// thao tác cuối khi dựng lại. Chỉ giữ **một** lần rời gần nhất; lịch sử đầy đủ
/// thuộc audit/sổ tầng gọi. `Debug` đã che.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LastDeparture {
    pub account: AccountId,
    pub alias: WatermarkAliasId,
    pub invite_id: InviteId,
    pub join_attempt_id: JoinAttemptId,
    pub cause: DepartureCause,
    pub departed_at: UnixSeconds,
}

/// Khẳng định cấp khóa cho thành viên mới đã được **server xác minh**,
/// gắn chặt space/chủ/thiết bị chính của chủ/ứng viên/lời mời/lần
/// thử/epoch/`policy_version`/thao tác trong cửa sổ
/// `observed_at <= now < valid_until`. Khẳng định của ứng viên/lời
/// mời/lần thử/hàng rào khác không trình lại được (ghép ứng viên này
/// với khẳng định của lời mời khác bị chặn bởi gắn kết exact).
///
/// Trường riêng tư, không `Clone`/`Copy`/`Serialize`, `Debug` đã che,
/// đường dựng duy nhất
/// [`VerifiedMemberKeyProvisionAssertion::from_server_verification`].
/// Không chứa khóa hay vật liệu mật mã nào. Khẳng định tiêu hao theo
/// giá trị khi trình, kể cả khi bị từ chối.
pub struct VerifiedMemberKeyProvisionAssertion {
    space_id: SpaceId,
    owner: AccountId,
    owner_device_id: DeviceId,
    candidate: AccountId,
    invite_id: InviteId,
    join_attempt_id: JoinAttemptId,
    epoch: Epoch,
    policy_version: PolicyVersion,
    operation_id: MembershipOperationId,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedMemberKeyProvisionAssertion {
    /// Dựng khẳng định từ kết quả **server đã xác minh** chủ xác nhận
    /// đúng ứng viên/khóa và cấp khóa space cho ứng viên theo đúng
    /// lời mời/lần thử đã tiêu hao (cơ chế khóa/QR G2; bí mật không
    /// chạm domain/log). Đây là khẳng định của tầng gọi, không phải
    /// kiểm chứng của domain: chỉ gọi sau xác minh thật ở server,
    /// `observed_at` là giờ server xác minh, không bao giờ từ
    /// cờ/bool máy khách. Rủi ro tồn dư: domain không tự thẩm định
    /// được khóa đã cấp thật; tầng gọi mint sai là tham gia giả —
    /// aggregate chỉ kiểm gắn kết exact, lời mời đang chờ, điều kiện
    /// tham gia xét lại và cửa sổ.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn from_server_verification(
        space_id: SpaceId,
        owner: AccountId,
        owner_device_id: DeviceId,
        candidate: AccountId,
        invite_id: InviteId,
        join_attempt_id: JoinAttemptId,
        epoch: Epoch,
        policy_version: PolicyVersion,
        operation_id: MembershipOperationId,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            space_id,
            owner,
            owner_device_id,
            candidate,
            invite_id,
            join_attempt_id,
            epoch,
            policy_version,
            operation_id,
            observed_at,
            valid_until,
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
    pub const fn owner_device_id(&self) -> DeviceId {
        self.owner_device_id
    }

    #[must_use]
    pub const fn candidate(&self) -> AccountId {
        self.candidate
    }

    #[must_use]
    pub const fn invite_id(&self) -> InviteId {
        self.invite_id
    }

    #[must_use]
    pub const fn join_attempt_id(&self) -> JoinAttemptId {
        self.join_attempt_id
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
    pub const fn operation_id(&self) -> MembershipOperationId {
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

/// Hiệu ứng tầng gọi phải thực thi đúng một lần, cùng giao dịch/CAS
/// `generation`, theo đúng thứ tự phát ra (thứ tự đóng ở doc module).
/// Enum đóng, không khóa/mã watermark/nội dung/tên tệp/email. Không
/// hiệu ứng nào trùng audit/thông báo/epoch/hủy lease của vòng đời:
/// các hiệu ứng đó chỉ phát từ chuyển vòng đời cùng giao dịch, outbox
/// chốt người nhận tại thời điểm sự kiện.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum MembershipEffect {
    /// Ghi kết cục `Accepted` cho đúng lời mời/lần thử đã tiêu hao
    /// (người ghi là chủ) cùng giao dịch; lời mời không còn `Pending`
    /// đúng ứng viên/lần thử thì hủy toàn giao dịch.
    RecordInviteAccepted {
        invite_id: InviteId,
        join_attempt_id: JoinAttemptId,
        member: AccountId,
    },
    /// Gọi quan sát thành viên tham gia của vòng đời cùng giao dịch
    /// và kiểm hàng rào kết quả đúng `expected_epoch`/
    /// `expected_policy_version`; đồng bộ `member_joined_at` của cấu
    /// hình thành `Some(joined_at)` trong cùng giao dịch đó.
    ApplyLifecycleMemberJoined {
        member: AccountId,
        joined_at: UnixSeconds,
        expected_epoch: Epoch,
        expected_policy_version: PolicyVersion,
    },
    /// Tiêu đúng một suất space đã tham gia của thành viên trong sổ
    /// quota cùng giao dịch (đếm lại điều kiện tham gia trong giao
    /// dịch đó, không ngoài).
    ConsumeJoinedSpaceSlot { member: AccountId },
    /// Gán bí danh watermark mờ cho lần tham gia này; sinh/hiển thị
    /// mã watermark thật thuộc FR-10/G2.
    AssignWatermarkAlias {
        member: AccountId,
        alias: WatermarkAliasId,
    },
    /// Rút mọi tệp `Present` do chính thành viên thêm qua
    /// [`crate::item_deletion`] nguyên nhân `WithdrawOnLeave` trên
    /// vòng đời/ảnh chụp tiền rời (tự rời) hoặc tiền đóng tài khoản
    /// (đóng tài khoản rút tệp), cùng giao dịch, **trước** quan sát
    /// rời vòng đời và trước khi đóng tài khoản/thu hồi thiết bị;
    /// một tệp lỗi hủy cả lần rời/đóng tài khoản.
    WithdrawOwnItems { member: AccountId },
    /// Gọi quan sát thành viên rời của vòng đời cùng giao dịch và
    /// kiểm hàng rào kết quả đúng `expected_epoch`/
    /// `expected_policy_version` (epoch +1, `policy_version` +1 so
    /// với tiền rời); đồng bộ `member_joined_at` của cấu hình thành
    /// `None` trong cùng giao dịch đó (mọi lần rời, kể cả rời hệ
    /// thống không phát hiệu ứng này).
    ApplyLifecycleMemberDeparture {
        member: AccountId,
        expected_epoch: Epoch,
        expected_policy_version: PolicyVersion,
    },
    /// Giải phóng đúng một suất space đã tham gia của người đã rời
    /// trong sổ quota cùng giao dịch.
    ReleaseJoinedSpaceSlot { member: AccountId },
    /// Thu hồi bí danh watermark mờ của lần tham gia vừa kết thúc;
    /// không tái dùng bí danh này.
    RetireWatermarkAlias {
        member: AccountId,
        alias: WatermarkAliasId,
    },
    /// Vô hiệu gắn kết khóa của thành viên ở `epoch` **trước** khi
    /// xoay (hàng rào epoch mới do vòng đời phát); độ trễ vé đã cấp
    /// thuộc B-S2 chưa chốt.
    InvalidateMemberKeyBinding { member: AccountId, epoch: Epoch },
}

/// Kết cục một thao tác tư cách thành viên. `AlreadyApplied` là thử
/// lại exact thao tác cuối: không hiệu ứng mới, không tăng
/// `generation`, chỉ nhận sau kiểm ảnh chụp hiện tại + bằng chứng/
/// grant tươi hoặc tài khoản/thiết bị còn hợp lệ.
#[derive(Clone, PartialEq, Eq)]
pub enum MembershipOutcome {
    Joined { effects: Vec<MembershipEffect> },
    Revoked { effects: Vec<MembershipEffect> },
    Left { effects: Vec<MembershipEffect> },
    SystemDepartureRecorded { effects: Vec<MembershipEffect> },
    AlreadyApplied,
}

/// Fingerprint đóng của thao tác cuối đã ghi, cho thử lại/xung đột và
/// đối chiếu khi dựng lại: mã hóa loại thao tác, mọi trục chủ thể/
/// đích/bằng chứng ngữ nghĩa và hàng rào kỳ vọng kết quả
/// (`base_*` tiền thao tác, `expected_*` sau thao tác: tham gia epoch
/// nguyên/`policy_version` +1, mọi rời epoch +1/`policy_version` +1,
/// checked trước ghi). Cửa sổ bằng chứng không nằm trong fingerprint:
/// thử lại trình bằng chứng tươi. Trạng thái tài khoản ứng viên và
/// điều kiện tham gia xét lại (`candidate_account_state`/
/// `eligibility` của `complete_join`) cũng **không** thuộc
/// fingerprint và không xét lại khi thử lại tham gia: suất đã tiêu ở
/// lần ghi gốc, thử lại chỉ kiểm quyền chủ hiện tại, khẳng định tươi,
/// lời mời đã `Accepted` và hàng rào kỳ vọng; trình trạng thái/điều
/// kiện khác không tạo xung đột cũng không cấp lại suất. Quyền thành
/// viên trong ảnh chụp không là trục: không thao tác nào ở đây phụ
/// thuộc chúng (rút tệp khi rời/đóng tài khoản không phụ thuộc
/// `can_delete_own_items`). Trạng thái tài khoản/thiết bị của ảnh
/// chụp cũng không là trục fingerprint (chỉ định danh thiết bị,
/// phương thức grant, lựa chọn tệp và nguyên nhân là trục): thử lại
/// kiểm chúng theo quy tắc hiện tại của từng đường, nên thiết bị đã
/// thu hồi sau khôi phục/xóa space vẫn thử lại được.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum MembershipOperationFingerprint {
    Join {
        owner: AccountId,
        owner_device_id: DeviceId,
        member: AccountId,
        invite_id: InviteId,
        join_attempt_id: JoinAttemptId,
        alias: WatermarkAliasId,
        base_epoch: Epoch,
        base_policy_version: PolicyVersion,
        expected_epoch: Epoch,
        expected_policy_version: PolicyVersion,
    },
    Revoke {
        owner: AccountId,
        owner_device_id: DeviceId,
        member: AccountId,
        invite_id: InviteId,
        join_attempt_id: JoinAttemptId,
        alias: WatermarkAliasId,
        method: ReauthenticationMethod,
        base_epoch: Epoch,
        base_policy_version: PolicyVersion,
        expected_epoch: Epoch,
        expected_policy_version: PolicyVersion,
    },
    Leave {
        owner: AccountId,
        member: AccountId,
        member_device_id: DeviceId,
        choice: LeaveChoice,
        invite_id: InviteId,
        join_attempt_id: JoinAttemptId,
        alias: WatermarkAliasId,
        base_epoch: Epoch,
        base_policy_version: PolicyVersion,
        expected_epoch: Epoch,
        expected_policy_version: PolicyVersion,
    },
    SystemDeparture {
        /// Chủ tiền chuyển (commit chuyển chủ: chủ cũ; các nguyên
        /// nhân còn lại: chủ hiện tại sau chuyển).
        owner: AccountId,
        member: AccountId,
        member_device_id: DeviceId,
        cause: SystemDepartureCause,
        /// Lựa chọn tệp đã ghi: chỉ
        /// [`SystemDepartureCause::MemberAccountClosed`] mới được
        /// [`LeaveChoice::WithdrawOwnItems`] (chọn tiền rời, xem
        /// [`SpaceMembership::observe_system_departure`]); mọi nguyên
        /// nhân còn lại bắt buộc [`LeaveChoice::KeepItems`].
        choice: LeaveChoice,
        invite_id: InviteId,
        join_attempt_id: JoinAttemptId,
        alias: WatermarkAliasId,
        base_epoch: Epoch,
        base_policy_version: PolicyVersion,
        expected_epoch: Epoch,
        expected_policy_version: PolicyVersion,
    },
}

impl MembershipOperationFingerprint {
    const fn expected_fence(self) -> (Epoch, PolicyVersion) {
        match self {
            Self::Join {
                expected_epoch,
                expected_policy_version,
                ..
            }
            | Self::Revoke {
                expected_epoch,
                expected_policy_version,
                ..
            }
            | Self::Leave {
                expected_epoch,
                expected_policy_version,
                ..
            }
            | Self::SystemDeparture {
                expected_epoch,
                expected_policy_version,
                ..
            } => (expected_epoch, expected_policy_version),
        }
    }
}

/// Kết cục đã ghi của thao tác cuối, phải khớp loại fingerprint.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum MembershipRecordedOutcome {
    Joined,
    Revoked,
    Left,
    SystemDepartureRecorded,
}

/// Thao tác cuối đã ghi, cho idempotency thử lại ngay sau nó. Tầng gọi
/// vẫn khử trùng lặp định danh vĩnh viễn (A-B-A) theo khóa ở doc
/// module.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MembershipLastOperation {
    pub id: MembershipOperationId,
    pub fingerprint: MembershipOperationFingerprint,
    pub outcome: MembershipRecordedOutcome,
    pub recorded_at: UnixSeconds,
}

/// Lỗi tư cách thành viên phía server. Phân biệt lý do cho nội bộ; ra
/// ngoài chỉ [`MembershipError::public_code`] generic duy nhất và
/// `Display`/`Debug` đã che, cấm đưa ra API hay log — nhất là không
/// lộ space/thành viên/lời mời có tồn tại hay đang ở pha nào.
#[derive(Clone, Copy, PartialEq, Eq, Error)]
pub enum MembershipError {
    #[error("space membership not available")]
    InvalidPolicy,
    #[error("space membership not available")]
    ClockRollback,
    #[error("space membership not available")]
    OperationConflict,
    #[error("space membership not available")]
    SnapshotMismatch,
    #[error("space membership not available")]
    AccountNotActive,
    #[error("space membership not available")]
    AccountStateUnknown,
    #[error("space membership not available")]
    CandidateNotActive,
    #[error("space membership not available")]
    CandidateStateUnknown,
    #[error("space membership not available")]
    NotAuthorized,
    #[error("space membership not available")]
    DeviceUnavailable,
    #[error("space membership not available")]
    DeviceUnknown,
    #[error("space membership not available")]
    DeviceNotPrimary,
    #[error("space membership not available")]
    MemberAlreadyPresent,
    #[error("space membership not available")]
    NoCurrentMember,
    #[error("space membership not available")]
    MemberMismatch,
    #[error("space membership not available")]
    InvalidPhase,
    #[error("space membership not available")]
    SecurityLocked,
    #[error("space membership not available")]
    CloudLocked,
    #[error("space membership not available")]
    OverLimit,
    #[error("space membership not available")]
    ExpiredAwaitingRenewal,
    #[error("space membership not available")]
    PendingSourceDeletion,
    #[error("space membership not available")]
    JoinLimitReached,
    #[error("space membership not available")]
    CandidateIsOwner,
    #[error("space membership not available")]
    InviteMismatch,
    #[error("space membership not available")]
    InviteNotPending,
    #[error("space membership not available")]
    AliasReused,
    #[error("space membership not available")]
    AssertionMismatch,
    #[error("space membership not available")]
    AssertionWindowTooLong,
    #[error("space membership not available")]
    AssertionOutsideValidityWindow,
    #[error("space membership not available")]
    GrantMismatch,
    #[error("space membership not available")]
    ObligationsMismatch,
    #[error("space membership not available")]
    GrantMethodNotAllowed,
    #[error("space membership not available")]
    GrantWindowTooLong,
    #[error("space membership not available")]
    GrantOutsideValidityWindow,
    #[error("space membership not available")]
    Overflow,
    #[error("space membership not available")]
    InvalidRecord,
    /// Hạn chế tài khoản của chủ chặn thu hồi lúc tiêu thụ grant
    /// (Part B): phía khởi tạo chờ đổi email mất email cũ (lớp phòng
    /// thủ chống phá hoại). Khóa thuần vẫn thu hồi được. Không
    /// mutate, không tiêu hao định danh.
    #[error("space membership not available")]
    AccountRestricted,
    /// Không suy được hạn chế tài khoản của chủ: fail-closed tại
    /// điểm tiêu thụ, không mutate, không tiêu hao định danh.
    #[error("space membership not available")]
    RestrictionUnknown,
}

impl MembershipError {
    /// Mã lỗi công khai duy nhất được phép trả ra ngoài, giống nhau
    /// cho mọi biến thể.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        PUBLIC_CODE
    }
}

redacted_debug!(
    MembershipPolicy,
    LeaveChoice,
    SystemDepartureCause,
    DepartureCause,
    CurrentMember,
    LastDeparture,
    VerifiedMemberKeyProvisionAssertion,
    MembershipEffect,
    MembershipOutcome,
    MembershipOperationFingerprint,
    MembershipRecordedOutcome,
    MembershipLastOperation,
    MembershipError,
    SpaceMembership,
    SpaceMembershipRecord,
    ExpectedMembershipBinding,
);

/// Aggregate tư cách thành viên của một space. Không `Clone`, không
/// `Default`: dựng genesis khi tạo space
/// ([`SpaceMembership::create`]) hoặc `SpaceMembership::rehydrate`
/// từ bản ghi CSDL trong giao dịch của thao tác. Không lưu chủ/pha/
/// epoch/`policy_version` (vòng đời sở hữu), không chứa khóa/mã
/// watermark/nội dung. `Debug` che toàn bộ.
pub struct SpaceMembership {
    space_id: SpaceId,
    current: Option<CurrentMember>,
    last_departure: Option<LastDeparture>,
    generation: u64,
    last_event_at: UnixSeconds,
    last_operation: Option<MembershipLastOperation>,
}

/// Hàng rào kỳ vọng độc lập khi dựng lại từ bản ghi, suy từ hàng
/// space và vòng đời hiện tại trong CSDL (không lấy từ chính bản ghi
/// hay request). `epoch`/`policy_version` là hàng rào **hiện tại**,
/// có thể đã tiến qua hàng rào kỳ vọng của thao tác cuối (đổi cấu
/// hình, xoay epoch thiết bị) nhưng không bao giờ thấp hơn nó.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExpectedMembershipBinding {
    pub space_id: SpaceId,
    pub owner: AccountId,
    pub current_member: Option<AccountId>,
    pub epoch: Epoch,
    pub policy_version: PolicyVersion,
}

impl SpaceMembership {
    /// Genesis rỗng cho space mới tạo: `generation` 1, chưa thành
    /// viên/lần rời/thao tác cuối, mốc sự kiện cuối là `now` phía
    /// server. Genesis rỗng này là một phần bundle của kế hoạch
    /// [`crate::space_creation::plan_space_creation`]; tự thân không
    /// cấp quyền tạo space.
    #[must_use]
    pub const fn create(space_id: SpaceId, now: UnixSeconds) -> Self {
        Self {
            space_id,
            current: None,
            last_departure: None,
            generation: 1,
            last_event_at: now,
            last_operation: None,
        }
    }

    #[must_use]
    pub const fn space_id(&self) -> SpaceId {
        self.space_id
    }

    /// Thành viên hiện tại duy nhất, nếu có. Chủ space không bao giờ
    /// xuất hiện ở đây.
    #[must_use]
    pub const fn current_member(&self) -> Option<CurrentMember> {
        self.current
    }

    #[must_use]
    pub const fn last_departure(&self) -> Option<LastDeparture> {
        self.last_departure
    }

    /// Phiên bản bản ghi cho CAS: genesis 1, tăng checked mỗi lần ghi.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub const fn last_event_at(&self) -> UnixSeconds {
        self.last_event_at
    }

    #[must_use]
    pub const fn last_operation(&self) -> Option<MembershipLastOperation> {
        self.last_operation
    }

    fn check_clock(
        &self,
        lifecycle: &SpaceLifecycle,
        now: UnixSeconds,
    ) -> Result<(), MembershipError> {
        if now < self.last_event_at || now < lifecycle.last_event_at() {
            Err(MembershipError::ClockRollback)
        } else {
            Ok(())
        }
    }

    /// Hàng rào ảnh chụp khớp vòng đời + space của aggregate, neo vào
    /// lịch sử đã ghi: nếu có thao tác cuối, hàng rào ảnh chụp không
    /// được thấp hơn hàng rào kỳ vọng của thao tác đó trên **cả hai**
    /// trục (epoch/`policy_version` tiến thêm vì đổi cấu hình/xoay
    /// epoch là hợp lệ cho thao tác mới; thử lại exact vẫn bị hàng
    /// rào bằng-kỳ-vọng ở từng đường thử lại chặn khi đã tiến, trừ
    /// `policy_version` +1 xác nhận xóa provider của space đã
    /// `Deleted`), và chủ vòng đời phải liên tục với fingerprint
    /// thao tác cuối — chủ fingerprint, ngoại lệ duy nhất rời hệ
    /// thống commit chuyển chủ thì chủ hiện tại phải là thành viên
    /// đã ghi (người thành chủ mới). Thiếu neo này, trình lại vòng
    /// đời/ảnh chụp cũ (epoch/`policy_version` quay lui tái dùng
    /// epoch, chủ cũ sau commit chuyển chủ) sẽ qua như thao tác mới
    /// và tạo bản ghi chính `rehydrate` tự từ chối. Không xét chủ
    /// thể/thiết bị/tư cách: từng thao tác (mới và thử lại) xét riêng
    /// vì kỳ vọng khác nhau trước/sau chuyển.
    fn check_fence(
        &self,
        lifecycle: &SpaceLifecycle,
        snapshot: &LifecycleSnapshot,
    ) -> Result<(), MembershipError> {
        if lifecycle.space_id() != self.space_id
            || snapshot.space_id != self.space_id
            || snapshot.expected_owner != lifecycle.owner()
            || snapshot.expected_member != lifecycle.member()
            || snapshot.epoch != lifecycle.epoch()
            || snapshot.policy_version != lifecycle.policy_version()
            || snapshot.policy_version.get() == 0
        {
            return Err(MembershipError::SnapshotMismatch);
        }
        if let Some(last) = self.last_operation {
            let (expected_epoch, expected_policy_version) = last.fingerprint.expected_fence();
            if snapshot.epoch < expected_epoch || snapshot.policy_version < expected_policy_version
            {
                return Err(MembershipError::SnapshotMismatch);
            }
            if lifecycle.owner() != continuity_owner(last.fingerprint) {
                return Err(MembershipError::SnapshotMismatch);
            }
        }
        Ok(())
    }

    /// Chủ thể là chủ hiện tại, tài khoản `Active`, tư cách chủ trong
    /// ảnh chụp khớp, thiết bị chính đang hoạt động. Phiên chỉ-OTP/
    /// chưa tin cậy không bao giờ ánh xạ thành thiết bị chính: tầng
    /// gọi chỉ trình `DeviceState::Active(Primary)` cho thiết bị tin
    /// cậy chính thật (sổ thiết bị là nguồn sự thật).
    fn check_owner_primary(
        lifecycle: &SpaceLifecycle,
        snapshot: &LifecycleSnapshot,
    ) -> Result<(), MembershipError> {
        if snapshot.actor != lifecycle.owner() {
            return Err(MembershipError::NotAuthorized);
        }
        Self::check_account_active(snapshot)?;
        if snapshot.membership != MembershipState::Active(Role::Owner) {
            return Err(MembershipError::SnapshotMismatch);
        }
        Self::check_device_primary(snapshot)
    }

    fn check_account_active(snapshot: &LifecycleSnapshot) -> Result<(), MembershipError> {
        match snapshot.account {
            AccountState::Active => Ok(()),
            AccountState::Inactive => Err(MembershipError::AccountNotActive),
            AccountState::Unknown => Err(MembershipError::AccountStateUnknown),
        }
    }

    fn check_device_primary(snapshot: &LifecycleSnapshot) -> Result<(), MembershipError> {
        match snapshot.device {
            DeviceState::Active(DeviceContext::Primary) => Ok(()),
            DeviceState::Active(DeviceContext::Secondary) => Err(MembershipError::DeviceNotPrimary),
            DeviceState::Revoked => Err(MembershipError::DeviceUnavailable),
            DeviceState::Unknown => Err(MembershipError::DeviceUnknown),
        }
    }

    fn check_device_active(snapshot: &LifecycleSnapshot) -> Result<(), MembershipError> {
        match snapshot.device {
            DeviceState::Active(_) => Ok(()),
            DeviceState::Revoked => Err(MembershipError::DeviceUnavailable),
            DeviceState::Unknown => Err(MembershipError::DeviceUnknown),
        }
    }

    /// Cửa sổ bằng chứng dùng chung khẳng định/grant: độ dài checked
    /// không vượt trần chính sách (đúng trần được chấp nhận), chứa
    /// `now`, không quan sát trước mốc sự kiện cuối đã ghi. Chỉ biến
    /// thể lỗi khác nhau theo loại bằng chứng.
    fn check_window(
        &self,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
        policy: MembershipPolicy,
        now: UnixSeconds,
        too_long: MembershipError,
        outside: MembershipError,
    ) -> Result<(), MembershipError> {
        match valid_until.get().checked_sub(observed_at.get()) {
            Some(window) if window <= policy.max_evidence_window_secs => {}
            Some(_) | None => return Err(too_long),
        }
        if observed_at < self.last_event_at || !(observed_at <= now && now < valid_until) {
            return Err(outside);
        }
        Ok(())
    }

    /// Cổng mở đầu dùng chung mọi mutation, đúng thứ tự lỗi đã đóng:
    /// chính sách, đồng hồ, hàng rào ảnh chụp.
    fn check_preamble(
        &self,
        lifecycle: &SpaceLifecycle,
        snapshot: &LifecycleSnapshot,
        policy: MembershipPolicy,
        now: UnixSeconds,
    ) -> Result<(), MembershipError> {
        policy.validate()?;
        self.check_clock(lifecycle, now)?;
        self.check_fence(lifecycle, snapshot)
    }

    /// Cửa sổ khẳng định cấp khóa (tham gia mới và thử lại exact).
    fn check_assertion_window(
        &self,
        assertion: &VerifiedMemberKeyProvisionAssertion,
        policy: MembershipPolicy,
        now: UnixSeconds,
    ) -> Result<(), MembershipError> {
        self.check_window(
            assertion.observed_at,
            assertion.valid_until,
            policy,
            now,
            MembershipError::AssertionWindowTooLong,
            MembershipError::AssertionOutsideValidityWindow,
        )
    }

    /// Cửa sổ grant thu hồi (thu hồi mới và thử lại exact).
    fn check_grant_window(
        &self,
        grant: &SensitiveActionGrant,
        policy: MembershipPolicy,
        now: UnixSeconds,
    ) -> Result<(), MembershipError> {
        self.check_window(
            grant.observed_at(),
            grant.valid_until(),
            policy,
            now,
            MembershipError::GrantWindowTooLong,
            MembershipError::GrantOutsideValidityWindow,
        )
    }

    /// Thành viên hiện tại cho một lần rời: phải tồn tại và khớp
    /// thành viên vòng đời, nếu không là lỗi trạng thái đã đóng.
    fn current_for_departure(
        &self,
        lifecycle: &SpaceLifecycle,
    ) -> Result<CurrentMember, MembershipError> {
        let Some(current) = self.current else {
            return Err(MembershipError::NoCurrentMember);
        };
        if lifecycle.member() != Some(current.account) {
            return Err(MembershipError::SnapshotMismatch);
        }
        Ok(current)
    }

    /// `generation` + hàng rào kỳ vọng của một lần rời (epoch +1,
    /// `policy_version` +1), checked đúng thứ tự overflow đã đóng.
    /// Chỉ gọi sau mọi cổng để từ chối không đổi trạng thái.
    fn departure_fence(
        &self,
        snapshot: &LifecycleSnapshot,
    ) -> Result<(u64, Epoch, PolicyVersion), MembershipError> {
        let generation = self.next_generation()?;
        let expected_epoch = snapshot
            .epoch
            .next()
            .map_err(|_| MembershipError::Overflow)?;
        let expected_policy_version = Self::next_policy(snapshot.policy_version)?;
        Ok((generation, expected_epoch, expected_policy_version))
    }

    fn next_generation(&self) -> Result<u64, MembershipError> {
        self.generation
            .checked_add(1)
            .ok_or(MembershipError::Overflow)
    }

    fn next_policy(policy_version: PolicyVersion) -> Result<PolicyVersion, MembershipError> {
        policy_successor(policy_version).ok_or(MembershipError::Overflow)
    }

    /// Ghi kết cục một thao tác đã qua mọi cổng. Chỉ gọi sau khi mọi
    /// kiểm tra/overflow đã xong để từ chối không đổi trạng thái.
    fn record_operation(
        &mut self,
        generation: u64,
        operation_id: MembershipOperationId,
        fingerprint: MembershipOperationFingerprint,
        outcome: MembershipRecordedOutcome,
        now: UnixSeconds,
    ) {
        self.generation = generation;
        self.last_event_at = now;
        self.last_operation = Some(MembershipLastOperation {
            id: operation_id,
            fingerprint,
            outcome,
            recorded_at: now,
        });
    }

    /// Thao tác cuối nếu định danh trình lại trùng nó.
    fn last_matching(
        &self,
        operation_id: MembershipOperationId,
    ) -> Option<MembershipLastOperation> {
        self.last_operation.filter(|last| last.id == operation_id)
    }

    /// Hoàn tất tham gia (FR-05): chủ trên thiết bị chính xác nhận ứng
    /// viên/khóa sau khi lời mời đã tiêu hao đang `Pending` đúng ứng
    /// viên/lần thử. Ứng viên thành thành viên duy nhất với
    /// `joined_at = now`, bí danh mờ tầng gọi cấp; bí danh/lời
    /// mời/lần thử trùng dấu vết lần rời gần nhất bị từ chối vô điều
    /// kiện kể cả ứng viên khác, lần rời `SpaceDeleted` đóng mọi ứng
    /// viên và `MemberAccountClosed` đóng chính tài khoản đã đóng.
    /// Lời mời không tạo ở tương lai và khẳng định không quan sát
    /// trước mốc tạo lời mời (mới lẫn thử lại; không TTL chờ tự đặt).
    /// Hiệu ứng đúng thứ tự ở doc module,
    /// tầng gọi đồng bộ `member_joined_at = Some(joined_at)` của cấu
    /// hình và gọi quan sát tham gia vòng đời cùng giao dịch, kiểm
    /// hàng rào kết quả epoch nguyên/`policy_version` +1.
    ///
    /// Điều kiện tham gia xét lại tại đây (`eligibility` đếm lại
    /// trong giao dịch): đầy hạn mức thì từ chối và **không đổi trạng
    /// thái nào** — lời mời vẫn `Pending`, suất không tiêu. Khẳng
    /// định cấp khóa gắn exact mọi trục và tiêu hao theo giá trị kể
    /// cả khi từ chối. Thử lại exact thao tác cuối nhận
    /// `AlreadyApplied` chỉ sau ảnh chụp hiện tại (chủ/thiết bị chính,
    /// thành viên hiện tại đúng ứng viên, hàng rào đúng kỳ vọng đã
    /// ghi) + khẳng định tươi gắn hàng rào hiện tại + lời mời đã
    /// `Accepted` đúng ứng viên/lần thử; khác trục là xung đột.
    ///
    /// # Errors
    ///
    /// [`MembershipError`] phân biệt lý do cho phía server theo thứ
    /// tự kiểm ở doc module; ra ngoài chỉ trả `public_code` generic.
    #[allow(clippy::too_many_arguments)]
    pub fn complete_join(
        &mut self,
        operation_id: MembershipOperationId,
        lifecycle: &SpaceLifecycle,
        snapshot: &LifecycleSnapshot,
        candidate: AccountId,
        candidate_account_state: AccountState,
        eligibility: JoinEligibility,
        invite: &Invite,
        alias: WatermarkAliasId,
        assertion: VerifiedMemberKeyProvisionAssertion,
        policy: MembershipPolicy,
        now: UnixSeconds,
    ) -> Result<MembershipOutcome, MembershipError> {
        self.check_preamble(lifecycle, snapshot, policy, now)?;
        Self::check_owner_primary(lifecycle, snapshot)?;

        if let Some(last) = self.last_matching(operation_id) {
            // Thử lại/xung đột: fingerprint trình lại phải exact mọi
            // trục, ảnh chụp hiện tại đúng hàng rào kỳ vọng đã ghi,
            // khẳng định tươi gắn hàng rào hiện tại, lời mời đã
            // Accepted đúng ứng viên/lần thử.
            let MembershipOperationFingerprint::Join {
                owner,
                owner_device_id,
                member,
                invite_id,
                join_attempt_id,
                alias: recorded_alias,
                expected_epoch,
                expected_policy_version,
                ..
            } = last.fingerprint
            else {
                return Err(MembershipError::OperationConflict);
            };
            if candidate != member
                || alias != recorded_alias
                || invite.id() != invite_id
                || snapshot.device_id != owner_device_id
                || owner != lifecycle.owner()
            {
                return Err(MembershipError::OperationConflict);
            }
            if snapshot.epoch != expected_epoch
                || snapshot.policy_version != expected_policy_version
                || lifecycle.member() != Some(member)
                || self.current.map(|current| current.account) != Some(member)
            {
                return Err(MembershipError::SnapshotMismatch);
            }
            self.check_assertion_binding(
                &assertion,
                operation_id,
                lifecycle,
                snapshot,
                candidate,
                invite_id,
                join_attempt_id,
            )?;
            Self::check_invite_assertion_freshness(invite, &assertion, now)?;
            self.check_assertion_window(&assertion, policy, now)?;
            if invite.space_id() != self.space_id
                || invite.owner_id() != lifecycle.owner()
                || invite.state_at(now)
                    != (InviteState::Consumed {
                        by: member,
                        attempt: join_attempt_id,
                        outcome: JoinOutcome::Accepted,
                    })
            {
                return Err(MembershipError::InviteMismatch);
            }
            return Ok(MembershipOutcome::AlreadyApplied);
        }

        // Trạng thái: đúng điều kiện quan sát tham gia của vòng đời.
        if self.current.is_some() || lifecycle.member().is_some() {
            return Err(MembershipError::MemberAlreadyPresent);
        }
        if lifecycle.phase() != LifecyclePhase::Open {
            return Err(MembershipError::InvalidPhase);
        }
        if lifecycle.security_lock() {
            return Err(MembershipError::SecurityLocked);
        }
        if lifecycle.cloud_quota_policy_lock() {
            return Err(MembershipError::CloudLocked);
        }
        if lifecycle.over_limit().is_some() {
            return Err(MembershipError::OverLimit);
        }
        if lifecycle.expired_awaiting_extension() {
            return Err(MembershipError::ExpiredAwaitingRenewal);
        }
        if lifecycle.pending_source_deletion().is_some() {
            return Err(MembershipError::PendingSourceDeletion);
        }
        // Ứng viên: khác chủ, tài khoản Active, hạn mức xét lại.
        if candidate == lifecycle.owner() {
            return Err(MembershipError::CandidateIsOwner);
        }
        match candidate_account_state {
            AccountState::Active => {}
            AccountState::Inactive => return Err(MembershipError::CandidateNotActive),
            AccountState::Unknown => return Err(MembershipError::CandidateStateUnknown),
        }
        if eligibility != JoinEligibility::Eligible {
            return Err(MembershipError::JoinLimitReached);
        }
        // Lời mời: đúng space/chủ, đã tiêu hao Pending đúng ứng viên;
        // lần thử suy từ lời mời, không nhận tham số tự do.
        if invite.space_id() != self.space_id || invite.owner_id() != lifecycle.owner() {
            return Err(MembershipError::InviteMismatch);
        }
        let InviteState::Consumed {
            by,
            attempt: join_attempt_id,
            outcome: JoinOutcome::Pending,
        } = invite.state_at(now)
        else {
            return Err(MembershipError::InviteNotPending);
        };
        if by != candidate {
            return Err(MembershipError::InviteMismatch);
        }
        // Lần rời gần nhất đóng đường tham gia mới theo nguyên nhân,
        // khớp bất biến `rehydrate`: space đã `Deleted` thì không ai
        // tham gia lại được nữa (mọi ứng viên, kể cả khi trình vòng
        // đời `Open` hàng rào đã tiến), tài khoản đã đóng thì chính
        // tài khoản đó không tham gia lại được dù trình `Active`
        // (người khác vẫn được). Thiếu kiểm này, lần tham gia tạo
        // bản ghi mà chính `rehydrate` tự từ chối.
        if let Some(departure) = self.last_departure {
            match departure.cause {
                DepartureCause::System(SystemDepartureCause::SpaceDeleted) => {
                    return Err(MembershipError::InvalidPhase);
                }
                DepartureCause::System(SystemDepartureCause::MemberAccountClosed)
                    if departure.account == candidate =>
                {
                    return Err(MembershipError::CandidateNotActive);
                }
                _ => {}
            }
        }
        // Dấu vết lần rời gần nhất không tái dùng vô điều kiện, bất
        // kể ứng viên là ai: bí danh watermark duy nhất toàn lịch sử
        // space (người khác dùng lại bí danh của người đã rời cũng là
        // gán trùng dấu vết), một lời mời/lần thử chỉ tiêu hao một
        // lần. Thiếu kiểm này, lần tham gia trùng dấu vết sẽ tạo bản
        // ghi mà chính `rehydrate` tự từ chối.
        if let Some(departure) = self.last_departure {
            if departure.alias == alias {
                return Err(MembershipError::AliasReused);
            }
            if departure.invite_id == invite.id() || departure.join_attempt_id == join_attempt_id {
                return Err(MembershipError::InviteMismatch);
            }
        }
        // Khẳng định gắn exact trước cửa sổ.
        self.check_assertion_binding(
            &assertion,
            operation_id,
            lifecycle,
            snapshot,
            candidate,
            invite.id(),
            join_attempt_id,
        )?;
        Self::check_invite_assertion_freshness(invite, &assertion, now)?;
        self.check_assertion_window(&assertion, policy, now)?;
        let generation = self.next_generation()?;
        let expected_policy_version = Self::next_policy(snapshot.policy_version)?;
        let fingerprint = MembershipOperationFingerprint::Join {
            owner: lifecycle.owner(),
            owner_device_id: snapshot.device_id,
            member: candidate,
            invite_id: invite.id(),
            join_attempt_id,
            alias,
            base_epoch: snapshot.epoch,
            base_policy_version: snapshot.policy_version,
            expected_epoch: snapshot.epoch,
            expected_policy_version,
        };
        let effects = vec![
            MembershipEffect::RecordInviteAccepted {
                invite_id: invite.id(),
                join_attempt_id,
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
        self.current = Some(CurrentMember {
            account: candidate,
            joined_at: now,
            alias,
            invite_id: invite.id(),
            join_attempt_id,
        });
        self.record_operation(
            generation,
            operation_id,
            fingerprint,
            MembershipRecordedOutcome::Joined,
            now,
        );
        Ok(MembershipOutcome::Joined { effects })
    }

    /// Gắn kết khẳng định cấp khóa exact mọi trục với thao tác trình
    /// lại; epoch/`policy_version` của khẳng định phải bằng hàng rào
    /// ảnh chụp hiện tại (thao tác mới: hàng rào tiền tham gia; thử
    /// lại: hàng rào kỳ vọng đã ghi).
    #[allow(clippy::too_many_arguments)]
    fn check_assertion_binding(
        &self,
        assertion: &VerifiedMemberKeyProvisionAssertion,
        operation_id: MembershipOperationId,
        lifecycle: &SpaceLifecycle,
        snapshot: &LifecycleSnapshot,
        candidate: AccountId,
        invite_id: InviteId,
        join_attempt_id: JoinAttemptId,
    ) -> Result<(), MembershipError> {
        if assertion.space_id != self.space_id
            || assertion.owner != lifecycle.owner()
            || assertion.owner_device_id != snapshot.device_id
            || assertion.candidate != candidate
            || assertion.invite_id != invite_id
            || assertion.join_attempt_id != join_attempt_id
            || assertion.epoch != snapshot.epoch
            || assertion.policy_version != snapshot.policy_version
            || assertion.operation_id != operation_id
        {
            Err(MembershipError::AssertionMismatch)
        } else {
            Ok(())
        }
    }

    /// Độ tươi lời mời/khẳng định theo mốc tạo lời mời, dùng chung
    /// tham gia mới và thử lại exact: lời mời không được tạo ở tương
    /// lai so với `now` phía server (`created_at <= now`; trạng thái
    /// đã tiêu hao không tự đổi theo thời gian nên lời mời tương lai
    /// trình `Pending`/`Accepted` vẫn lọt nếu không kiểm), và khẳng
    /// định cấp khóa không được quan sát trước khi lời mời tồn tại
    /// (`observed_at >= created_at`; khẳng định cũ hơn lời mời là
    /// bằng chứng phát lại/ghép chéo, không phải xác minh cho lần
    /// thử này). Pending TTL độc lập được kiểm bằng `Invite::state_at` ở bước trạng thái.
    fn check_invite_assertion_freshness(
        invite: &Invite,
        assertion: &VerifiedMemberKeyProvisionAssertion,
        now: UnixSeconds,
    ) -> Result<(), MembershipError> {
        if invite.created_at() > now {
            return Err(MembershipError::InviteMismatch);
        }
        if assertion.observed_at < invite.created_at() {
            return Err(MembershipError::AssertionMismatch);
        }
        Ok(())
    }

    /// Thu hồi thành viên (FR-06): chủ trên thiết bị chính qua grant
    /// §4.4 `RevokeMember` exact; đích thành viên suy từ grant, không
    /// có tham số đích tự do để ghép grant của người này với đích
    /// người khác. Tệp thành viên đã thêm được giữ lại. Ủy quyền vòng
    /// đời `RevokeOrConfigure` chặn `RecoveryHold`/`TransferPending`/
    /// chờ xóa provider/đang chép chuyển chủ đúng bảng vòng đời;
    /// khóa bảo mật/cloud và hết hạn chờ gia hạn vẫn cho chủ thu hồi
    /// theo bảng đó. Grant tiêu hao theo giá trị kể cả khi từ chối;
    /// tầng gọi tiêu hao `SensitiveOperationId` lần đầu nguyên tử
    /// cùng giao dịch (ngoại lệ thứ ba cho thử lại exact, xem doc
    /// module). Thử lại exact nhận `AlreadyApplied` chỉ sau ảnh chụp
    /// hiện tại còn quyền thu hồi + grant tươi cùng UUID/đích/
    /// phương thức; không xoay epoch lần hai.
    ///
    /// # Errors
    ///
    /// [`MembershipError`] theo thứ tự kiểm ở doc module; ra ngoài
    /// chỉ trả `public_code` generic.
    pub fn revoke_member(
        &mut self,
        operation_id: MembershipOperationId,
        lifecycle: &SpaceLifecycle,
        snapshot: &LifecycleSnapshot,
        grant: SensitiveActionGrant,
        policy: MembershipPolicy,
        now: UnixSeconds,
    ) -> Result<MembershipOutcome, MembershipError> {
        self.check_preamble(lifecycle, snapshot, policy, now)?;
        Self::check_owner_primary(lifecycle, snapshot)?;
        // Đích từ grant; action khác không phải thu hồi thành viên.
        let SensitiveAction::RevokeMember {
            space,
            member: target,
        } = grant.action()
        else {
            return Err(MembershipError::GrantMismatch);
        };
        // Kiểm lại trục hạn chế/khởi tạo lúc tiêu thụ (Part B),
        // presenter là thiết bị trình grant: `RevokeMember` thuộc lớp
        // phòng thủ — phía khởi tạo chờ đổi email mất email cũ (kể cả
        // initiator `Unknown`, grant mint trước hạn chế) bị chặn kể
        // cả thử lại exact, thiết bị chính khác qua, khóa thuần
        // `Locked(None)` vẫn thu hồi được, hạn chế `Unknown`
        // fail-closed. Sau preamble/chủ-máy-chính/trích biến thể,
        // trước `last_matching`/gắn kết/cửa sổ/mọi mutate: bị từ chối
        // thì không đổi trạng thái/`generation`/`last_event_at`/
        // `last_operation`, không tiêu hao định danh thao tác.
        // Hoàn tất tham gia/tự rời/rời hệ thống không xét trục này.
        check_restriction_at_consume(
            snapshot.restriction,
            SensitiveAction::RevokeMember {
                space,
                member: target,
            },
            grant.device_id(),
        )
        .map_err(|denial| match denial {
            SensitiveActionDenial::RestrictionUnknown => MembershipError::RestrictionUnknown,
            _ => MembershipError::AccountRestricted,
        })?;

        if let Some(last) = self.last_matching(operation_id) {
            let MembershipOperationFingerprint::Revoke {
                owner,
                owner_device_id,
                member,
                method,
                expected_epoch,
                expected_policy_version,
                ..
            } = last.fingerprint
            else {
                return Err(MembershipError::OperationConflict);
            };
            if target != member
                || snapshot.device_id != owner_device_id
                || grant.method() != method
                || owner != lifecycle.owner()
            {
                return Err(MembershipError::OperationConflict);
            }
            if snapshot.epoch != expected_epoch
                || snapshot.policy_version != expected_policy_version
                || lifecycle.member().is_some()
                || self.current.is_some()
            {
                return Err(MembershipError::SnapshotMismatch);
            }
            self.check_grant_binding(&grant, operation_id, lifecycle, snapshot, space)?;
            self.check_grant_window(&grant, policy, now)?;
            // Còn quyền hiện tại: mất quyền (pha thu hẹp) thì thử lại
            // bị từ chối thay vì nhận kết cục đã ghi.
            if !lifecycle.authorize_action(snapshot, Action::RevokeOrConfigure, now) {
                return Err(MembershipError::NotAuthorized);
            }
            return Ok(MembershipOutcome::AlreadyApplied);
        }

        let current = self.current_for_departure(lifecycle)?;
        if target != current.account {
            return Err(MembershipError::MemberMismatch);
        }
        if !lifecycle.authorize_action(snapshot, Action::RevokeOrConfigure, now) {
            return Err(MembershipError::NotAuthorized);
        }
        self.check_grant_binding(&grant, operation_id, lifecycle, snapshot, space)?;
        self.check_grant_window(&grant, policy, now)?;
        let (generation, expected_epoch, expected_policy_version) =
            self.departure_fence(snapshot)?;
        let fingerprint = MembershipOperationFingerprint::Revoke {
            owner: lifecycle.owner(),
            owner_device_id: snapshot.device_id,
            member: current.account,
            invite_id: current.invite_id,
            join_attempt_id: current.join_attempt_id,
            alias: current.alias,
            method: grant.method(),
            base_epoch: snapshot.epoch,
            base_policy_version: snapshot.policy_version,
            expected_epoch,
            expected_policy_version,
        };
        let effects = departure_effects(
            current,
            snapshot.epoch,
            Some((expected_epoch, expected_policy_version)),
            false,
        );
        self.finish_departure(current, DepartureCause::Revoked, now);
        self.record_operation(
            generation,
            operation_id,
            fingerprint,
            MembershipRecordedOutcome::Revoked,
            now,
        );
        Ok(MembershipOutcome::Revoked { effects })
    }

    /// Gắn kết grant thu hồi exact: tài khoản chủ, thiết bị chính
    /// trong ảnh chụp, UUID trùng thao tác, space đúng, cờ thử lại
    /// đổi email `false` — lệch bất kỳ trục nào là `GrantMismatch` —
    /// rồi nghĩa vụ rỗng và phương thức mật khẩu két/sinh trắc học
    /// (OTP/passkey/khóa khôi phục không bao giờ là xác thực lại thu
    /// hồi; grant mint đúng cổng §4.4 đã chặn, kiểm lại ở đây là
    /// defense-in-depth). Cửa sổ kiểm riêng sau mọi gắn kết.
    fn check_grant_binding(
        &self,
        grant: &SensitiveActionGrant,
        operation_id: MembershipOperationId,
        lifecycle: &SpaceLifecycle,
        snapshot: &LifecycleSnapshot,
        space: SpaceId,
    ) -> Result<(), MembershipError> {
        if space != self.space_id
            || grant.account_id() != lifecycle.owner()
            || grant.device_id() != Some(snapshot.device_id)
            || grant.operation_id().as_uuid() != operation_id.as_uuid()
            || grant.is_pending_email_change_retry()
        {
            return Err(MembershipError::GrantMismatch);
        }
        if !grant.obligations().is_empty() {
            return Err(MembershipError::ObligationsMismatch);
        }
        match grant.method() {
            ReauthenticationMethod::VaultPassword | ReauthenticationMethod::BiometricCurrentSet => {
                Ok(())
            }
            ReauthenticationMethod::RecoveryKey | ReauthenticationMethod::Unknown => {
                Err(MembershipError::GrantMethodNotAllowed)
            }
        }
    }

    /// Tự rời space (FR-06): thành viên hiện tại, không grant §4.4.
    /// Giữ tệp rời được trên thiết bị phụ và ở các pha bảng vòng đời
    /// cho `Leave`; rút tệp thêm ủy quyền `WithdrawOwnItemsOnLeave`
    /// (`Active` + thiết bị chính, không phụ thuộc
    /// `can_delete_own_items`), thiếu thì từ chối toàn bộ không tự
    /// đổi sang giữ tệp. Hiệu ứng rút tệp đứng trước quan sát rời
    /// vòng đời; tầng gọi rút từng tệp `Present` của mình cùng giao
    /// dịch trên vòng đời tiền rời, một lỗi hủy cả lần rời. Thử lại
    /// exact nhận `AlreadyApplied` chỉ sau ảnh chụp hiện tại đúng
    /// người đã rời/thiết bị đã ghi còn hợp lệ và hàng rào đúng kỳ
    /// vọng đã ghi; khác lựa chọn/thiết bị là xung đột.
    ///
    /// # Errors
    ///
    /// [`MembershipError`] theo thứ tự kiểm ở doc module; ra ngoài
    /// chỉ trả `public_code` generic.
    pub fn leave(
        &mut self,
        operation_id: MembershipOperationId,
        lifecycle: &SpaceLifecycle,
        snapshot: &LifecycleSnapshot,
        choice: LeaveChoice,
        policy: MembershipPolicy,
        now: UnixSeconds,
    ) -> Result<MembershipOutcome, MembershipError> {
        self.check_preamble(lifecycle, snapshot, policy, now)?;

        if let Some(last) = self.last_matching(operation_id) {
            let MembershipOperationFingerprint::Leave {
                owner,
                member,
                member_device_id,
                choice: recorded_choice,
                expected_epoch,
                expected_policy_version,
                ..
            } = last.fingerprint
            else {
                return Err(MembershipError::OperationConflict);
            };
            if choice != recorded_choice
                || snapshot.actor != member
                || snapshot.device_id != member_device_id
            {
                return Err(MembershipError::OperationConflict);
            }
            if snapshot.epoch != expected_epoch
                || snapshot.policy_version != expected_policy_version
                || snapshot.expected_owner != owner
                || lifecycle.owner() != owner
                || lifecycle.member().is_some()
                || self.current.is_some()
            {
                return Err(MembershipError::SnapshotMismatch);
            }
            Self::check_account_active(snapshot)?;
            if snapshot.membership != MembershipState::NotMember {
                return Err(MembershipError::SnapshotMismatch);
            }
            match choice {
                LeaveChoice::KeepItems => Self::check_device_active(snapshot)?,
                LeaveChoice::WithdrawOwnItems => Self::check_device_primary(snapshot)?,
            }
            return Ok(MembershipOutcome::AlreadyApplied);
        }

        let current = self.current_for_departure(lifecycle)?;
        if snapshot.actor != current.account {
            return Err(MembershipError::NotAuthorized);
        }
        Self::check_account_active(snapshot)?;
        if snapshot.membership != MembershipState::Active(Role::Member) {
            return Err(MembershipError::SnapshotMismatch);
        }
        Self::check_device_active(snapshot)?;
        if !lifecycle.authorize_action(snapshot, Action::Leave, now) {
            return Err(MembershipError::NotAuthorized);
        }
        if choice == LeaveChoice::WithdrawOwnItems
            && !lifecycle.authorize_action(snapshot, Action::WithdrawOwnItemsOnLeave, now)
        {
            return Err(MembershipError::NotAuthorized);
        }
        let (generation, expected_epoch, expected_policy_version) =
            self.departure_fence(snapshot)?;
        let fingerprint = MembershipOperationFingerprint::Leave {
            owner: lifecycle.owner(),
            member: current.account,
            member_device_id: snapshot.device_id,
            choice,
            invite_id: current.invite_id,
            join_attempt_id: current.join_attempt_id,
            alias: current.alias,
            base_epoch: snapshot.epoch,
            base_policy_version: snapshot.policy_version,
            expected_epoch,
            expected_policy_version,
        };
        let effects = departure_effects(
            current,
            snapshot.epoch,
            Some((expected_epoch, expected_policy_version)),
            choice == LeaveChoice::WithdrawOwnItems,
        );
        let cause = match choice {
            LeaveChoice::KeepItems => DepartureCause::LeftKeepItems,
            LeaveChoice::WithdrawOwnItems => DepartureCause::LeftWithdrawOwnItems,
        };
        self.finish_departure(current, cause, now);
        self.record_operation(
            generation,
            operation_id,
            fingerprint,
            MembershipRecordedOutcome::Left,
            now,
        );
        Ok(MembershipOutcome::Left { effects })
    }

    /// Chốt trạng thái rời: thành viên hiện tại thành lần rời gần
    /// nhất. Chỉ gọi sau mọi cổng/overflow.
    fn finish_departure(
        &mut self,
        current: CurrentMember,
        cause: DepartureCause,
        now: UnixSeconds,
    ) {
        self.current = None;
        self.last_departure = Some(LastDeparture {
            account: current.account,
            alias: current.alias,
            invite_id: current.invite_id,
            join_attempt_id: current.join_attempt_id,
            cause,
            departed_at: now,
        });
    }

    /// Ghi nhận rời hệ thống theo nguyên nhân đóng, trên vòng đời
    /// **tiền chuyển** cùng giao dịch với chuyển vòng đời nguyên
    /// nhân. Ảnh chụp là của thành viên sắp rời (chủ thể bị ảnh
    /// hưởng), không phải thẩm quyền hệ thống: nguyên nhân được đối
    /// chiếu pha vòng đời nên ảnh chụp bịa một mình không loại được
    /// thành viên. Riêng nguyên nhân đóng tài khoản là **đường nội
    /// bộ tin cậy**: ảnh chụp tài khoản/thiết bị suy từ CSDL trong
    /// job/flow đóng tài khoản phía server, **cấm endpoint người
    /// dùng** gọi trực tiếp (người dùng chỉ chọn giữ/rút tệp trong
    /// flow đóng tài khoản đã xác thực; ghi nhận rời là bước nội bộ
    /// sau lựa chọn đó).
    ///
    /// - Khôi phục sau xóa: pha giữ khôi phục, người yêu cầu không
    ///   phải chủ, chưa quá deadline, thành viên còn hiện diện lúc
    ///   yêu cầu; tài khoản `Active`|`Inactive`, thiết bị hoạt động
    ///   (chính/phụ)|đã thu hồi, chỉ `Unknown` fail-closed. Tầng gọi
    ///   khôi phục vòng đời cùng giao dịch.
    /// - Commit chuyển chủ: đang chép chuyển chủ tới đúng thành viên
    ///   hiện tại, chưa quá deadline đóng tài khoản (nếu có), không
    ///   nghĩa vụ xóa nguồn đang chờ, không khóa bảo mật, hết hạn chờ
    ///   gia hạn chỉ chặn chuyển tự nguyện; thành viên `Active` trên
    ///   thiết bị chính (chủ thể commit). Tầng gọi commit vòng đời
    ///   cùng giao dịch.
    /// - Đóng tài khoản thành viên: pha chưa `Deleted`. Giữ tệp: ảnh
    ///   chụp hậu đóng `Inactive` + thiết bị đã thu hồi. Rút tệp:
    ///   lựa chọn tiền rời như tự rời — `Active` + thiết bị chính +
    ///   ủy quyền vòng đời `Leave`/`WithdrawOwnItemsOnLeave`, không
    ///   phụ thuộc `can_delete_own_items`, thiếu điều kiện từ chối
    ///   toàn bộ (thiết bị phụ/không máy chính là điểm chờ Smith,
    ///   hiện giữ tệp); hiệu ứng `WithdrawOwnItems` đứng đầu, tầng
    ///   gọi rút tệp rồi mới quan sát rời vòng đời + đóng tài
    ///   khoản/thu hồi thiết bị trong cùng giao dịch. Nguyên nhân
    ///   còn lại trình lựa chọn rút bị từ chối.
    /// - Space sắp `Deleted`: pha chờ xóa provider; tài khoản
    ///   `Active`|`Inactive`, thiết bị hoạt động|đã thu hồi, chỉ
    ///   `Unknown` fail-closed. Tầng gọi quan sát rời vòng đời rồi
    ///   xác nhận xóa provider cùng giao dịch.
    ///
    /// Hiệu ứng suất/bí danh/gắn kết khóa (thêm rút tệp đứng đầu khi
    /// đóng tài khoản chọn rút), không audit/thông báo/epoch riêng
    /// (chuyển nguyên nhân đã phát); tầng gọi đặt
    /// `member_joined_at = None` cùng giao dịch như mọi lần rời.
    /// Hàng rào kỳ vọng epoch +1/`policy_version` +1 như mọi lần rời;
    /// riêng space sắp `Deleted`, đó là hàng rào trung gian sau quan
    /// sát rời, xác nhận xóa provider cùng giao dịch tiến
    /// `policy_version` thêm một nữa. Thử lại exact nhận
    /// `AlreadyApplied` chỉ sau ảnh chụp hiện tại đúng người đã
    /// rời/thiết bị/lựa chọn đã ghi còn hợp lệ theo nguyên nhân +
    /// lựa chọn (đóng tài khoản rút tệp nhận cả tiền đóng `Active` +
    /// thiết bị chính lẫn hậu đóng `Inactive` + thiết bị thu hồi) và
    /// hàng rào/chủ hiện tại đúng kỳ vọng sau chuyển (space đã
    /// `Deleted`: epoch kỳ vọng, `policy_version` kỳ vọng +1 của xác
    /// nhận xóa; thử lại trước xác nhận dùng hàng rào trung gian).
    ///
    /// # Errors
    ///
    /// [`MembershipError`] theo thứ tự kiểm ở doc module; ra ngoài
    /// chỉ trả `public_code` generic.
    #[allow(clippy::too_many_arguments)]
    pub fn observe_system_departure(
        &mut self,
        operation_id: MembershipOperationId,
        lifecycle: &SpaceLifecycle,
        snapshot: &LifecycleSnapshot,
        cause: SystemDepartureCause,
        choice: LeaveChoice,
        policy: MembershipPolicy,
        now: UnixSeconds,
    ) -> Result<MembershipOutcome, MembershipError> {
        self.check_preamble(lifecycle, snapshot, policy, now)?;

        if let Some(last) = self.last_matching(operation_id) {
            let MembershipOperationFingerprint::SystemDeparture {
                owner,
                member,
                member_device_id,
                cause: recorded_cause,
                choice: recorded_choice,
                expected_epoch,
                expected_policy_version,
                ..
            } = last.fingerprint
            else {
                return Err(MembershipError::OperationConflict);
            };
            if cause != recorded_cause
                || choice != recorded_choice
                || snapshot.actor != member
                || snapshot.device_id != member_device_id
            {
                return Err(MembershipError::OperationConflict);
            }
            // Chủ sau chuyển: commit thì người đã rời thành chủ, còn
            // lại chủ tiền chuyển giữ nguyên.
            let expected_owner = match cause {
                SystemDepartureCause::OwnershipTransferCommitted => member,
                _ => owner,
            };
            // Space đã Deleted: xác nhận xóa provider cùng giao dịch
            // đã tiến policy_version thêm một sau hàng rào kỳ vọng
            // trung gian của quan sát rời.
            let final_policy_version = match cause {
                SystemDepartureCause::SpaceDeleted
                    if matches!(lifecycle.phase(), LifecyclePhase::Deleted { .. }) =>
                {
                    Self::next_policy(expected_policy_version)?
                }
                _ => expected_policy_version,
            };
            if snapshot.epoch != expected_epoch
                || snapshot.policy_version != final_policy_version
                || snapshot.expected_owner != expected_owner
                || lifecycle.owner() != expected_owner
                || lifecycle.member().is_some()
                || self.current.is_some()
            {
                return Err(MembershipError::SnapshotMismatch);
            }
            Self::check_system_snapshot(snapshot, cause, choice, true)?;
            return Ok(MembershipOutcome::AlreadyApplied);
        }

        let current = self.current_for_departure(lifecycle)?;
        if snapshot.actor != current.account {
            return Err(MembershipError::NotAuthorized);
        }
        if snapshot.membership != MembershipState::Active(Role::Member) {
            return Err(MembershipError::SnapshotMismatch);
        }
        // Rút tệp chỉ là lựa chọn của đóng tài khoản thành viên
        // (FR-06: tự rời hoặc xóa tài khoản mới được chọn rút);
        // khôi phục/commit/xóa space không hỏi thành viên nên tệp
        // luôn giữ, trình lựa chọn rút cho chúng là từ chối toàn bộ.
        if choice == LeaveChoice::WithdrawOwnItems
            && cause != SystemDepartureCause::MemberAccountClosed
        {
            return Err(MembershipError::NotAuthorized);
        }
        Self::check_system_snapshot(snapshot, cause, choice, false)?;
        // Đối chiếu nguyên nhân với pha vòng đời tiền chuyển.
        let cause_ok = match (cause, lifecycle.phase()) {
            (
                SystemDepartureCause::SpaceRecoveredAfterDeletion,
                LifecyclePhase::RecoveryHold {
                    requested_by,
                    deadline,
                    member_present_at_request,
                    ..
                },
            ) => {
                requested_by != DeleteRequester::Owner
                    && member_present_at_request
                    && now < deadline
            }
            (
                SystemDepartureCause::OwnershipTransferCommitted,
                LifecyclePhase::TransferCopying {
                    transfer,
                    origin,
                    closure_deadline,
                    ..
                },
            ) => {
                transfer.from_owner == lifecycle.owner()
                    && transfer.to_member == current.account
                    && closure_deadline.is_none_or(|deadline| now < deadline)
                    && lifecycle.pending_source_deletion().is_none()
                    && !lifecycle.security_lock()
                    && !(origin == TransferOrigin::Voluntary
                        && lifecycle.expired_awaiting_extension())
            }
            (SystemDepartureCause::MemberAccountClosed, phase) => {
                !matches!(phase, LifecyclePhase::Deleted { .. })
            }
            (SystemDepartureCause::SpaceDeleted, LifecyclePhase::DeletePendingProvider { .. }) => {
                true
            }
            _ => false,
        };
        if !cause_ok {
            return Err(MembershipError::InvalidPhase);
        }
        // Rút tệp tiền rời khi đóng tài khoản xét đúng cổng như tự
        // rời rút tệp trên vòng đời tiền rời/tiền đóng: ủy quyền
        // `Leave` + `WithdrawOwnItemsOnLeave` (pha/khóa/hết hạn thu
        // hẹp đúng bảng vòng đời, `Active` + thiết bị chính đã kiểm
        // ở ảnh chụp, không phụ thuộc `can_delete_own_items`).
        // Thiếu điều kiện thì từ chối toàn bộ, không tự đổi sang giữ
        // tệp và không đóng tài khoản một phần.
        if choice == LeaveChoice::WithdrawOwnItems
            && (!lifecycle.authorize_action(snapshot, Action::Leave, now)
                || !lifecycle.authorize_action(snapshot, Action::WithdrawOwnItemsOnLeave, now))
        {
            return Err(MembershipError::NotAuthorized);
        }
        let (generation, expected_epoch, expected_policy_version) =
            self.departure_fence(snapshot)?;
        let fingerprint = MembershipOperationFingerprint::SystemDeparture {
            owner: lifecycle.owner(),
            member: current.account,
            member_device_id: snapshot.device_id,
            cause,
            choice,
            invite_id: current.invite_id,
            join_attempt_id: current.join_attempt_id,
            alias: current.alias,
            base_epoch: snapshot.epoch,
            base_policy_version: snapshot.policy_version,
            expected_epoch,
            expected_policy_version,
        };
        // Rời hệ thống không phát hiệu ứng vòng đời riêng (chuyển
        // nguyên nhân đã phát); rút tệp vẫn đứng đầu, trước quan sát
        // rời vòng đời/đóng tài khoản cùng giao dịch: đóng xong
        // (Inactive/thiết bị thu hồi) thì không còn thẩm quyền rút.
        let effects = departure_effects(
            current,
            snapshot.epoch,
            None,
            choice == LeaveChoice::WithdrawOwnItems,
        );
        self.finish_departure(current, DepartureCause::System(cause), now);
        self.record_operation(
            generation,
            operation_id,
            fingerprint,
            MembershipRecordedOutcome::SystemDepartureRecorded,
            now,
        );
        Ok(MembershipOutcome::SystemDepartureRecorded { effects })
    }

    /// Tài khoản/thiết bị/tư cách trong ảnh chụp thành viên sắp rời
    /// (hoặc đã rời khi thử lại, `retry = true`) theo nguyên nhân +
    /// lựa chọn tệp. Tư cách thử lại: commit thành chủ, còn lại
    /// không còn thành viên.
    ///
    /// - Khôi phục sau xóa / space sắp `Deleted`: thành viên bị loại
    ///   bởi chuyển vòng đời, không phải bởi thẩm quyền của chính
    ///   họ, nên tài khoản `Active` **hoặc** `Inactive` và thiết bị
    ///   đang hoạt động (chính/phụ) **hoặc** đã thu hồi đều ghi nhận
    ///   được — đòi `Active` + thiết bị hoạt động sẽ chặn khôi
    ///   phục/xóa space chỉ vì thành viên đã đóng tài khoản/thu hồi
    ///   thiết bị trước. Chỉ `Unknown` fail-closed.
    /// - Commit chuyển chủ: chủ thể commit nên giữ nguyên `Active`
    ///   + thiết bị chính, cả mới lẫn thử lại.
    /// - Đóng tài khoản giữ tệp: chứng cứ nhất quán hậu đóng
    ///   `Inactive` + thiết bị đã thu hồi.
    /// - Đóng tài khoản rút tệp: lựa chọn tiền rời như tự rời —
    ///   thao tác mới đòi `Active` + thiết bị chính (thiết bị phụ/
    ///   không máy chính không rút được, xem điểm chờ Smith ở doc
    ///   module); thử lại nhận cả trạng thái tiền đóng đó lẫn hậu
    ///   đóng `Inactive` + thiết bị đã thu hồi, vì giao dịch đóng
    ///   tài khoản cùng lúc đã thu hồi thiết bị khi thử lại tới.
    fn check_system_snapshot(
        snapshot: &LifecycleSnapshot,
        cause: SystemDepartureCause,
        choice: LeaveChoice,
        retry: bool,
    ) -> Result<(), MembershipError> {
        if retry {
            let expected_membership = match cause {
                SystemDepartureCause::OwnershipTransferCommitted => {
                    MembershipState::Active(Role::Owner)
                }
                _ => MembershipState::NotMember,
            };
            if snapshot.membership != expected_membership {
                return Err(MembershipError::SnapshotMismatch);
            }
        }
        match cause {
            SystemDepartureCause::MemberAccountClosed => {
                if choice == LeaveChoice::WithdrawOwnItems && !retry {
                    Self::check_account_active(snapshot)?;
                    return Self::check_device_primary(snapshot);
                }
                if choice == LeaveChoice::WithdrawOwnItems
                    && snapshot.account == AccountState::Active
                {
                    // Thử lại trước khi giao dịch đóng tài khoản kịp
                    // thu hồi: vẫn phải là thiết bị chính đã ghi.
                    return Self::check_device_primary(snapshot);
                }
                match snapshot.account {
                    AccountState::Inactive => {}
                    AccountState::Active => return Err(MembershipError::NotAuthorized),
                    AccountState::Unknown => {
                        return Err(MembershipError::AccountStateUnknown);
                    }
                }
                match snapshot.device {
                    DeviceState::Revoked => Ok(()),
                    DeviceState::Active(_) => Err(MembershipError::NotAuthorized),
                    DeviceState::Unknown => Err(MembershipError::DeviceUnknown),
                }
            }
            SystemDepartureCause::OwnershipTransferCommitted => {
                Self::check_account_active(snapshot)?;
                Self::check_device_primary(snapshot)
            }
            SystemDepartureCause::SpaceRecoveredAfterDeletion
            | SystemDepartureCause::SpaceDeleted => {
                match snapshot.account {
                    AccountState::Active | AccountState::Inactive => {}
                    AccountState::Unknown => {
                        return Err(MembershipError::AccountStateUnknown);
                    }
                }
                match snapshot.device {
                    DeviceState::Active(_) | DeviceState::Revoked => Ok(()),
                    DeviceState::Unknown => Err(MembershipError::DeviceUnknown),
                }
            }
        }
    }

    /// Bản ghi để tầng lưu trữ ghi CSDL trong cùng giao dịch/CAS
    /// `generation` với hiệu ứng đã phát. Không dùng để sao chép/
    /// cache aggregate qua request.
    #[must_use]
    pub fn to_record(&self) -> SpaceMembershipRecord {
        SpaceMembershipRecord {
            space_id: self.space_id,
            current: self.current,
            last_departure: self.last_departure,
            generation: self.generation,
            last_event_at: self.last_event_at,
            last_operation: self.last_operation,
        }
    }

    /// Dựng lại aggregate từ bản ghi CSDL, đối chiếu hàng rào kỳ vọng
    /// độc lập và kiểm bản ghi bất khả thi fail-closed:
    ///
    /// - hàng rào space/thành viên hiện tại khớp bản ghi, chủ khác
    ///   thành viên hiện tại, `policy_version` >= 1, hàng rào hiện
    ///   tại không thấp hơn hàng rào kỳ vọng của thao tác cuối;
    /// - sàn `generation` theo trạng thái + thao tác cuối: genesis
    ///   rỗng đúng 1 và không thao tác cuối, đang có thành viên chưa
    ///   từng rời ít nhất 2, đã rời ít nhất 3, đang có thành viên kèm
    ///   lần rời gần nhất (tham gia lại) ít nhất 4. Sàn này chỉ chứng
    ///   minh số lần ghi
    ///   tối thiểu, **không** chứng minh toàn bộ lịch sử:
    ///   `generation` lớn hơn sàn được chấp nhận nếu mọi nhất quán
    ///   khác khớp;
    /// - đang có thành viên thì thao tác cuối phải là tham gia khớp
    ///   exact thành viên/bí danh/lời mời/lần thử và
    ///   `joined_at = recorded_at = last_event_at`; đã rời thì thao
    ///   tác cuối phải là lần rời khớp exact lần rời gần nhất và
    ///   `departed_at = recorded_at = last_event_at`; rỗng genesis
    ///   thì không thành viên/lần rời/thao tác cuối;
    /// - fingerprint hàng rào nhất quán (tham gia epoch nguyên/
    ///   `policy_version` +1, rời epoch +1/`policy_version` +1, chủ
    ///   khác thành viên, kết cục khớp loại), chủ trong hàng rào
    ///   khớp chủ fingerprint trừ commit chuyển chủ (chủ là người đã
    ///   rời);
    /// - mốc thời gian đơn điệu: lần rời không sau lần tham gia hiện
    ///   tại, cả hai không sau mốc sự kiện cuối; bí danh/lời mời/lần
    ///   thử của lần tham gia hiện tại khác lần rời gần nhất vô điều
    ///   kiện (kể cả người khác); thành viên hiện tại không tồn tại
    ///   sau lần rời `SpaceDeleted`, chính tài khoản đã đóng
    ///   (`MemberAccountClosed`) không là thành viên hiện tại, và
    ///   người đã rời do commit chuyển chủ (đã thành chủ mới) cũng
    ///   không đồng thời là thành viên hiện tại;
    ///   fingerprint rời hệ thống rút tệp chỉ hợp lệ với nguyên nhân
    ///   đóng tài khoản.
    ///
    /// # Errors
    ///
    /// [`MembershipError::SnapshotMismatch`] khi hàng rào kỳ vọng
    /// lệch; [`MembershipError::InvalidRecord`] khi bất biến bản ghi
    /// vỡ.
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) fn rehydrate(
        record: SpaceMembershipRecord,
        expected_binding: &ExpectedMembershipBinding,
    ) -> Result<Self, MembershipError> {
        if record.space_id != expected_binding.space_id
            || record.current.map(|current| current.account) != expected_binding.current_member
            || expected_binding.policy_version.get() == 0
        {
            return Err(MembershipError::SnapshotMismatch);
        }
        let invalid = MembershipError::InvalidRecord;
        if expected_binding.current_member == Some(expected_binding.owner) {
            return Err(invalid);
        }
        // Sàn generation + hình dạng trạng thái/thao tác cuối:
        // genesis 1, tham gia đầu 2, rời 3, tham gia lại sau một lần
        // rời ít nhất 4 (genesis + tham gia + rời + tham gia lại).
        match (record.current, record.last_departure, record.last_operation) {
            (None, None, None) => {
                if record.generation != 1 {
                    return Err(invalid);
                }
            }
            (Some(_), None, Some(_)) => {
                if record.generation < 2 {
                    return Err(invalid);
                }
            }
            (Some(_), Some(_), Some(_)) => {
                if record.generation < 4 {
                    return Err(invalid);
                }
            }
            (None, Some(_), Some(_)) => {
                if record.generation < 3 {
                    return Err(invalid);
                }
            }
            _ => return Err(invalid),
        }
        if let Some(departure) = record.last_departure
            && departure.departed_at > record.last_event_at
        {
            return Err(invalid);
        }
        if let Some(current) = record.current {
            if current.joined_at > record.last_event_at {
                return Err(invalid);
            }
            if let Some(departure) = record.last_departure
                && (departure.departed_at > current.joined_at
                    || departure.invite_id == current.invite_id
                    || departure.join_attempt_id == current.join_attempt_id
                    // Bí danh khác vô điều kiện, kể cả người khác:
                    // dấu vết watermark không chuyển chủ được.
                    || departure.alias == current.alias
                    // Space đã xóa thì không ai tham gia lại được;
                    // tài khoản đã đóng thì chính tài khoản đó không
                    // tham gia lại được (người khác thì được); người
                    // đã rời do commit chuyển chủ đã thành chủ mới
                    // nên không đồng thời là thành viên hiện tại.
                    || departure.cause
                        == DepartureCause::System(SystemDepartureCause::SpaceDeleted)
                    || (departure.account == current.account
                        && matches!(
                            departure.cause,
                            DepartureCause::System(
                                SystemDepartureCause::MemberAccountClosed
                                    | SystemDepartureCause::OwnershipTransferCommitted,
                            )
                        )))
            {
                return Err(invalid);
            }
        }
        if let Some(last) = record.last_operation {
            if last.recorded_at != record.last_event_at
                || !fingerprint_consistent(last.fingerprint, last.outcome)
            {
                return Err(invalid);
            }
            let (expected_epoch, expected_policy) = last.fingerprint.expected_fence();
            if expected_binding.epoch < expected_epoch
                || expected_binding.policy_version < expected_policy
            {
                return Err(invalid);
            }
            // Chủ hàng rào khớp fingerprint; commit chuyển chủ là
            // ngoại lệ duy nhất (người đã rời thành chủ).
            if expected_binding.owner != continuity_owner(last.fingerprint) {
                return Err(invalid);
            }
            // Thao tác cuối khớp exact trạng thái hiện tại.
            let state_ok = match (last.fingerprint, record.current, record.last_departure) {
                (
                    MembershipOperationFingerprint::Join {
                        member,
                        invite_id,
                        join_attempt_id,
                        alias,
                        ..
                    },
                    Some(current),
                    _,
                ) => {
                    current.account == member
                        && current.invite_id == invite_id
                        && current.join_attempt_id == join_attempt_id
                        && current.alias == alias
                        && current.joined_at == last.recorded_at
                }
                (fingerprint, None, Some(departure)) => {
                    departure_matches_fingerprint(departure, fingerprint)
                        && departure.departed_at == last.recorded_at
                }
                _ => false,
            };
            if !state_ok {
                return Err(invalid);
            }
        }
        Ok(Self {
            space_id: record.space_id,
            current: record.current,
            last_departure: record.last_departure,
            generation: record.generation,
            last_event_at: record.last_event_at,
            last_operation: record.last_operation,
        })
    }
}

/// Hiệu ứng rời dùng chung mọi lần rời đúng thứ tự đóng; rút tệp
/// đứng trước quan sát rời vòng đời. `lifecycle_departure` là hàng
/// rào kỳ vọng của hiệu ứng quan sát rời vòng đời (thu hồi/tự rời);
/// rời hệ thống truyền `None` vì chuyển nguyên nhân đã phát
/// audit/thông báo/epoch, không phát hiệu ứng vòng đời riêng.
fn departure_effects(
    current: CurrentMember,
    base_epoch: Epoch,
    lifecycle_departure: Option<(Epoch, PolicyVersion)>,
    withdraw: bool,
) -> Vec<MembershipEffect> {
    let mut effects = Vec::with_capacity(5);
    if withdraw {
        effects.push(MembershipEffect::WithdrawOwnItems {
            member: current.account,
        });
    }
    if let Some((expected_epoch, expected_policy_version)) = lifecycle_departure {
        effects.push(MembershipEffect::ApplyLifecycleMemberDeparture {
            member: current.account,
            expected_epoch,
            expected_policy_version,
        });
    }
    effects.push(MembershipEffect::ReleaseJoinedSpaceSlot {
        member: current.account,
    });
    effects.push(MembershipEffect::RetireWatermarkAlias {
        member: current.account,
        alias: current.alias,
    });
    effects.push(MembershipEffect::InvalidateMemberKeyBinding {
        member: current.account,
        epoch: base_epoch,
    });
    effects
}

/// Chủ tiền thao tác + thành viên của fingerprint.
fn fingerprint_parties(fingerprint: MembershipOperationFingerprint) -> (AccountId, AccountId) {
    match fingerprint {
        MembershipOperationFingerprint::Join { owner, member, .. }
        | MembershipOperationFingerprint::Revoke { owner, member, .. }
        | MembershipOperationFingerprint::Leave { owner, member, .. }
        | MembershipOperationFingerprint::SystemDeparture { owner, member, .. } => (owner, member),
    }
}

/// Chủ phải liên tục sau thao tác đã ghi: chủ fingerprint, ngoại lệ
/// duy nhất commit chuyển chủ thì người đã rời thành chủ mới. Dùng
/// chung neo hàng rào ảnh chụp và đối chiếu hàng rào khi dựng lại.
fn continuity_owner(fingerprint: MembershipOperationFingerprint) -> AccountId {
    let (owner, member) = fingerprint_parties(fingerprint);
    match fingerprint {
        MembershipOperationFingerprint::SystemDeparture {
            cause: SystemDepartureCause::OwnershipTransferCommitted,
            ..
        } => member,
        _ => owner,
    }
}

/// Hàng rào fingerprint nhất quán + kết cục khớp loại + chủ khác
/// thành viên + phương thức thu hồi hợp lệ.
fn fingerprint_consistent(
    fingerprint: MembershipOperationFingerprint,
    outcome: MembershipRecordedOutcome,
) -> bool {
    let (owner, member) = fingerprint_parties(fingerprint);
    if owner == member {
        return false;
    }
    match fingerprint {
        MembershipOperationFingerprint::Join {
            base_epoch,
            base_policy_version,
            expected_epoch,
            expected_policy_version,
            ..
        } => {
            outcome == MembershipRecordedOutcome::Joined
                && base_policy_version.get() >= 1
                && expected_epoch == base_epoch
                && policy_successor(base_policy_version) == Some(expected_policy_version)
        }
        MembershipOperationFingerprint::Revoke {
            method,
            base_epoch,
            base_policy_version,
            expected_epoch,
            expected_policy_version,
            ..
        } => {
            outcome == MembershipRecordedOutcome::Revoked
                && matches!(
                    method,
                    ReauthenticationMethod::VaultPassword
                        | ReauthenticationMethod::BiometricCurrentSet
                )
                && departure_fence_consistent(
                    base_epoch,
                    base_policy_version,
                    expected_epoch,
                    expected_policy_version,
                )
        }
        MembershipOperationFingerprint::Leave {
            base_epoch,
            base_policy_version,
            expected_epoch,
            expected_policy_version,
            ..
        } => {
            outcome == MembershipRecordedOutcome::Left
                && departure_fence_consistent(
                    base_epoch,
                    base_policy_version,
                    expected_epoch,
                    expected_policy_version,
                )
        }
        MembershipOperationFingerprint::SystemDeparture {
            cause,
            choice,
            base_epoch,
            base_policy_version,
            expected_epoch,
            expected_policy_version,
            ..
        } => {
            outcome == MembershipRecordedOutcome::SystemDepartureRecorded
                // Rút tệp chỉ thuộc đóng tài khoản thành viên; mọi
                // nguyên nhân hệ thống còn lại ghi giữ tệp.
                && (choice == LeaveChoice::KeepItems
                    || cause == SystemDepartureCause::MemberAccountClosed)
                && departure_fence_consistent(
                    base_epoch,
                    base_policy_version,
                    expected_epoch,
                    expected_policy_version,
                )
        }
    }
}

/// `policy_version` kế tiếp checked; `None` khi tràn.
fn policy_successor(policy_version: PolicyVersion) -> Option<PolicyVersion> {
    policy_version.get().checked_add(1).map(PolicyVersion::new)
}

fn departure_fence_consistent(
    base_epoch: Epoch,
    base_policy_version: PolicyVersion,
    expected_epoch: Epoch,
    expected_policy_version: PolicyVersion,
) -> bool {
    base_policy_version.get() >= 1
        && base_epoch.next().ok() == Some(expected_epoch)
        && policy_successor(base_policy_version) == Some(expected_policy_version)
}

/// Lần rời gần nhất khớp exact fingerprint lần rời (tài khoản/bí
/// danh/lời mời/lần thử/nguyên nhân).
fn departure_matches_fingerprint(
    departure: LastDeparture,
    fingerprint: MembershipOperationFingerprint,
) -> bool {
    let (member, invite_id, join_attempt_id, alias, cause) = match fingerprint {
        MembershipOperationFingerprint::Revoke {
            member,
            invite_id,
            join_attempt_id,
            alias,
            ..
        } => (
            member,
            invite_id,
            join_attempt_id,
            alias,
            DepartureCause::Revoked,
        ),
        MembershipOperationFingerprint::Leave {
            member,
            invite_id,
            join_attempt_id,
            alias,
            choice,
            ..
        } => (
            member,
            invite_id,
            join_attempt_id,
            alias,
            match choice {
                LeaveChoice::KeepItems => DepartureCause::LeftKeepItems,
                LeaveChoice::WithdrawOwnItems => DepartureCause::LeftWithdrawOwnItems,
            },
        ),
        MembershipOperationFingerprint::SystemDeparture {
            member,
            invite_id,
            join_attempt_id,
            alias,
            cause,
            ..
        } => (
            member,
            invite_id,
            join_attempt_id,
            alias,
            DepartureCause::System(cause),
        ),
        MembershipOperationFingerprint::Join { .. } => return false,
    };
    departure.account == member
        && departure.invite_id == invite_id
        && departure.join_attempt_id == join_attempt_id
        && departure.alias == alias
        && departure.cause == cause
}

/// Bản ghi lưu trữ của aggregate tư cách thành viên. Không `Clone`:
/// một bản sao trong bộ nhớ là một tư cách thành viên song song sau
/// khi bản gốc đã đổi. Chỉ đến từ CSDL, không bao giờ nhận từ
/// request, không chứa khóa/mã watermark/nội dung.
pub struct SpaceMembershipRecord {
    space_id: SpaceId,
    current: Option<CurrentMember>,
    last_departure: Option<LastDeparture>,
    generation: u64,
    last_event_at: UnixSeconds,
    last_operation: Option<MembershipLastOperation>,
}

impl SpaceMembershipRecord {
    /// Dựng bản ghi từ một hàng CSDL. Tính nhất quán kiểm ở
    /// `SpaceMembership::rehydrate`, không ở đây.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_storage(
        space_id: SpaceId,
        current: Option<CurrentMember>,
        last_departure: Option<LastDeparture>,
        generation: u64,
        last_event_at: UnixSeconds,
        last_operation: Option<MembershipLastOperation>,
    ) -> Self {
        Self {
            space_id,
            current,
            last_departure,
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
    pub const fn current(&self) -> Option<CurrentMember> {
        self.current
    }

    #[must_use]
    pub const fn last_departure(&self) -> Option<LastDeparture> {
        self.last_departure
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
    pub const fn last_operation(&self) -> Option<MembershipLastOperation> {
        self.last_operation
    }
}

/// Prepared fresh join. Only this purpose-built path can hold staged copies
/// of sealed aggregates; none of the underlying rehydrate APIs is widened.
/// Dropping the token leaves all live aggregate values untouched.
#[must_use]
pub struct PreparedMembershipJoin<'a> {
    membership: &'a mut SpaceMembership,
    lifecycle: &'a mut SpaceLifecycle,
    invite_slot: &'a mut crate::invite::SpaceInviteSlot,
    audit_log: &'a mut crate::space_audit_log::SpaceAuditLog,
    next_membership: SpaceMembership,
    next_lifecycle: SpaceLifecycle,
    next_invite: crate::invite::SpaceInviteSlot,
    next_audit: crate::space_audit_log::SpaceAuditLog,
    ledger_record: crate::operation_ledger::AccountOperationLedgerRecord,
}

impl PreparedMembershipJoin<'_> {
    /// Read-only staged account ledger record; caller checks its destination
    /// generation and policy before committing any of the live values.
    #[must_use]
    pub const fn ledger_record(&self) -> &crate::operation_ledger::AccountOperationLedgerRecord {
        &self.ledger_record
    }

    /// Every fallible domain operation has already completed on staged
    /// values. Borrowed destinations cannot have changed while held.
    #[must_use]
    pub fn commit(self) -> crate::operation_ledger::AccountOperationLedgerRecord {
        *self.membership = self.next_membership;
        *self.lifecycle = self.next_lifecycle;
        *self.invite_slot = self.next_invite;
        *self.audit_log = self.next_audit;
        self.ledger_record
    }
}

/// Stage exactly one fresh membership join and all domain effects, without
/// mutating the live aggregates. The enclosing store owns quota/journal
/// checks, caller/session/authority resolution and atomic grant reservation.
///
/// # Errors
/// Fails closed for invalid current state, non-fresh join, invalid evidence,
/// effect mismatch, overflow, audit or ledger rejection.
#[allow(clippy::too_many_arguments)]
pub fn prepare_membership_join<'a>(
    membership: &'a mut SpaceMembership,
    lifecycle: &'a mut SpaceLifecycle,
    invite_slot: &'a mut crate::invite::SpaceInviteSlot,
    audit_log: &'a mut crate::space_audit_log::SpaceAuditLog,
    ledger: &crate::operation_ledger::AccountOperationLedger,
    snapshot: &LifecycleSnapshot,
    candidate: AccountId,
    candidate_account_state: AccountState,
    eligibility: JoinEligibility,
    alias: WatermarkAliasId,
    lifecycle_operation_id: crate::ids::LifecycleOperationId,
    fingerprint: crate::operation_ledger::OperationIntentFingerprint,
    assertion: VerifiedMemberKeyProvisionAssertion,
    now: UnixSeconds,
) -> Result<PreparedMembershipJoin<'a>, MembershipError> {
    use crate::invite::{JoinOutcomeRecorder, SpaceInviteSlot};
    use crate::lifecycle::{
        ExpectedLifecycleBinding, LifecycleEffect, LifecycleEventKind, NotifyTarget,
        TransitionOutcome,
    };
    use crate::operation_ledger::{
        AccountOperationLedger, AccountOperationLedgerEffect, AccountOperationLedgerOutcome,
        ExpectedAccountOperationLedgerBinding, MembershipOperationKind, OperationFamily,
        OperationKind, OperationRecordedOutcome, OperationTarget, VerifiedOperationRecordAssertion,
    };
    use crate::space_audit_log::{ExpectedSpaceAuditLogBinding, SpaceAuditLog};
    let space = lifecycle.space_id();
    let owner = lifecycle.owner();
    let epoch = lifecycle.epoch();
    let policy_version = lifecycle.policy_version();
    let member = lifecycle.member();
    let operation = assertion.operation_id();
    let invite_id = assertion.invite_id();
    let attempt = assertion.join_attempt_id();
    let expected_policy = PolicyVersion::new(
        policy_version
            .get()
            .checked_add(1)
            .ok_or(MembershipError::Overflow)?,
    );
    let mut next_membership = SpaceMembership::rehydrate(
        membership.to_record(),
        &ExpectedMembershipBinding {
            space_id: space,
            owner,
            current_member: member,
            epoch,
            policy_version,
        },
    )?;
    let mut next_lifecycle = SpaceLifecycle::rehydrate(
        lifecycle.to_record(),
        &ExpectedLifecycleBinding {
            space_id: space,
            owner,
            member,
            epoch,
            policy_version,
        },
        now,
    )
    .map_err(|_| MembershipError::InvalidRecord)?;
    let mut next_invite =
        SpaceInviteSlot::from_record(space, owner, invite_slot.current().map(Invite::to_record))
            .map_err(|_| MembershipError::InvalidRecord)?;
    let mut next_audit = SpaceAuditLog::rehydrate(
        audit_log.to_record(),
        ExpectedSpaceAuditLogBinding {
            space_id: space,
            policy: audit_log.policy(),
        },
        now,
    )
    .map_err(|_| MembershipError::InvalidRecord)?;
    let mut next_ledger = AccountOperationLedger::rehydrate(
        ledger.to_record(),
        ExpectedAccountOperationLedgerBinding {
            account_id: candidate,
            policy: ledger.policy(),
            generation: ledger.generation(),
        },
    )
    .map_err(|_| MembershipError::InvalidRecord)?;
    let outcome = next_membership.complete_join(
        operation,
        &next_lifecycle,
        snapshot,
        candidate,
        candidate_account_state,
        eligibility,
        next_invite
            .current()
            .ok_or(MembershipError::InviteMismatch)?,
        alias,
        assertion,
        MembershipPolicy::cto(),
        now,
    )?;
    let expected_effects = [
        MembershipEffect::RecordInviteAccepted {
            invite_id,
            join_attempt_id: attempt,
            member: candidate,
        },
        MembershipEffect::ApplyLifecycleMemberJoined {
            member: candidate,
            joined_at: now,
            expected_epoch: epoch,
            expected_policy_version: expected_policy,
        },
        MembershipEffect::ConsumeJoinedSpaceSlot { member: candidate },
        MembershipEffect::AssignWatermarkAlias {
            member: candidate,
            alias,
        },
    ];
    if !matches!(outcome, MembershipOutcome::Joined { effects } if effects.as_slice() == expected_effects)
    {
        return Err(MembershipError::OperationConflict);
    }
    next_invite
        .record_current_join_outcome(
            JoinOutcomeRecorder::Owner(owner),
            JoinOutcome::Accepted,
            now,
        )
        .map_err(|_| MembershipError::InvalidRecord)?;
    let lifecycle_outcome = next_lifecycle
        .observe_member_joined_with_audit(&mut next_audit, lifecycle_operation_id, candidate, now)
        .map_err(|_| MembershipError::InvalidRecord)?;
    let lifecycle_effects = [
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
    if !matches!(lifecycle_outcome, TransitionOutcome::Applied { effects } if effects.as_slice() == lifecycle_effects)
        || next_lifecycle.epoch() != epoch
        || next_lifecycle.policy_version() != expected_policy
        || next_lifecycle.member() != Some(candidate)
        || next_membership.current_member().is_none_or(|entry| {
            entry.account != candidate || entry.joined_at != now || entry.alias != alias
        })
        || next_invite.current().is_none_or(|invite| {
            invite.state_at(now)
                != InviteState::Consumed {
                    by: candidate,
                    attempt,
                    outcome: JoinOutcome::Accepted,
                }
        })
    {
        return Err(MembershipError::InvalidRecord);
    }
    let expected_sequence = next_ledger
        .last_sequence()
        .checked_add(1)
        .ok_or(MembershipError::Overflow)?;
    let expected_generation = next_ledger
        .generation()
        .checked_add(1)
        .ok_or(MembershipError::Overflow)?;
    let record = VerifiedOperationRecordAssertion::from_server_verification(
        candidate,
        operation.as_uuid(),
        OperationFamily::Membership,
        OperationKind::Membership(MembershipOperationKind::Join),
        OperationTarget::Membership {
            space_id: space,
            member: candidate,
        },
        None,
        fingerprint,
        OperationRecordedOutcome::Membership(MembershipRecordedOutcome::Joined),
        Some(next_membership.generation()),
    );
    let record_outcome = next_ledger
        .record(record, now)
        .map_err(|_| MembershipError::InvalidRecord)?;
    if !matches!(record_outcome, AccountOperationLedgerOutcome::Applied { effects } if matches!(effects.as_slice(), [AccountOperationLedgerEffect::OperationRecorded { sequence }] if *sequence == expected_sequence))
        || next_ledger.generation() != expected_generation
    {
        return Err(MembershipError::InvalidRecord);
    }
    let ledger_record = next_ledger.to_record();
    Ok(PreparedMembershipJoin {
        membership,
        lifecycle,
        invite_slot,
        audit_log,
        next_membership,
        next_lifecycle,
        next_invite,
        next_audit,
        ledger_record,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::{
        EmailIdentityId, ItemId, ItemOperationId, LifecycleOperationId, SensitiveOperationId,
        SpaceConfigOperationId, TransferId,
    };
    use crate::invite::{InviteDeadlineMode, InviteRecord, JoinOutcomeRecorder, SpaceJoinContext};
    use crate::item_deletion::{
        ItemDeletion, ItemDeletionCause, ItemDeletionOutcome, ItemSensitiveEvidence,
        ItemSensitiveKind,
    };
    use crate::lease::AccessMode;
    use crate::lifecycle::{
        CopyVerification, DeleteCause, DeleteMode, ExpectedLifecycleBinding,
        ProviderDeletionEvidence, ProviderDeletionOutcome, RecipientCapacityEvidence,
        RecipientOwnershipEvidence, RetainedToken, RetainedTokenPurpose,
        SensitiveOperationEvidence, SensitiveOperationKind, SpaceLifecycleRecord, Transfer,
        TransferOrigin, TransitionOutcome,
    };
    use crate::permission::MemberPermissions;
    use crate::quota::ByteCount;
    use crate::sensitive_action::{
        AccountRestriction, DeviceTrustState, EmailChangeVariant, RestrictionInitiator,
        SensitiveActionContext, SensitiveActionPolicy, SessionAuthentication,
        VerifiedReauthentication, authorize_sensitive_action,
    };
    use crate::space_config::{
        ConfigurationReauthenticationEvidence, ConfigureAuthorizationEvidence, SpaceConfig,
        SpaceConfigError, SpaceConfiguration, SpaceConfigurationSnapshot, UnknownDevicePolicy,
    };
    use crate::status::SpaceStatus;
    use uuid::Uuid;

    const SPACE: u128 = 1;
    const OWNER: u128 = 2;
    const MEMBER: u128 = 3;
    const OTHER: u128 = 4;
    const OWNER_DEVICE: u128 = 5;
    const MEMBER_DEVICE: u128 = 6;
    const OTHER_DEVICE: u128 = 7;
    const INVITE: u128 = 8;
    const ATTEMPT: u128 = 9;
    const ALIAS: u128 = 10;
    const ALIAS2: u128 = 11;
    const INVITE2: u128 = 12;
    const ATTEMPT2: u128 = 13;
    const TRANSFER: u128 = 20;

    fn account(n: u128) -> AccountId {
        AccountId::from_uuid(Uuid::from_u128(n)).unwrap()
    }
    fn device(n: u128) -> DeviceId {
        DeviceId::from_uuid(Uuid::from_u128(n)).unwrap()
    }
    fn space() -> SpaceId {
        SpaceId::from_uuid(Uuid::from_u128(SPACE)).unwrap()
    }
    fn owner() -> AccountId {
        account(OWNER)
    }
    fn member() -> AccountId {
        account(MEMBER)
    }
    fn other() -> AccountId {
        account(OTHER)
    }
    fn invite_id() -> InviteId {
        InviteId::from_uuid(Uuid::from_u128(INVITE)).unwrap()
    }
    fn attempt_id() -> JoinAttemptId {
        JoinAttemptId::from_uuid(Uuid::from_u128(ATTEMPT)).unwrap()
    }
    fn alias() -> WatermarkAliasId {
        WatermarkAliasId::from_uuid(Uuid::from_u128(ALIAS)).unwrap()
    }
    fn alias2() -> WatermarkAliasId {
        WatermarkAliasId::from_uuid(Uuid::from_u128(ALIAS2)).unwrap()
    }
    fn op(n: u128) -> MembershipOperationId {
        MembershipOperationId::from_uuid(Uuid::from_u128(1000 + n)).unwrap()
    }
    fn at(secs: i64) -> UnixSeconds {
        UnixSeconds::new(secs)
    }
    fn epoch(n: u32) -> Epoch {
        Epoch::from_raw(n).unwrap()
    }
    fn policy() -> MembershipPolicy {
        MembershipPolicy {
            max_evidence_window_secs: 300,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn snapshot(
        actor: AccountId,
        device_id: DeviceId,
        account_state: AccountState,
        membership: MembershipState,
        device_state: DeviceState,
        expected_owner: AccountId,
        expected_member: Option<AccountId>,
        epoch_value: Epoch,
        policy_version: PolicyVersion,
    ) -> LifecycleSnapshot {
        LifecycleSnapshot {
            space_id: space(),
            actor,
            device_id,
            account: account_state,
            membership,
            // can_delete_own_items = false: rút tệp khi rời phải
            // không phụ thuộc quyền này.
            member_permissions: MemberPermissions::default(),
            device: device_state,
            expected_owner,
            expected_member,
            epoch: epoch_value,
            policy_version,
            restriction: AccountRestriction::None,
        }
    }

    fn owner_snapshot(expected_member: Option<AccountId>) -> LifecycleSnapshot {
        snapshot(
            owner(),
            device(OWNER_DEVICE),
            AccountState::Active,
            MembershipState::Active(Role::Owner),
            DeviceState::Active(DeviceContext::Primary),
            owner(),
            expected_member,
            epoch(5),
            PolicyVersion::new(7),
        )
    }

    fn member_snapshot(context: DeviceContext) -> LifecycleSnapshot {
        snapshot(
            member(),
            device(MEMBER_DEVICE),
            AccountState::Active,
            MembershipState::Active(Role::Member),
            DeviceState::Active(context),
            owner(),
            Some(member()),
            epoch(5),
            PolicyVersion::new(7),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn lifecycle_custom(
        phase: LifecyclePhase,
        member_value: Option<AccountId>,
        security_lock: bool,
        cloud_lock: bool,
        over_limit: bool,
        expired: bool,
        pending_source: bool,
        epoch_value: Epoch,
        policy_version: PolicyVersion,
        retained_tokens: Vec<RetainedToken>,
    ) -> SpaceLifecycle {
        let record = SpaceLifecycleRecord::from_storage(
            space(),
            owner(),
            member_value,
            DeleteMode::Recovery24h,
            phase,
            security_lock,
            cloud_lock,
            over_limit.then_some(crate::lifecycle::OverLimit {
                since: at(800),
                resolve_by: at(800 + 7 * 24 * 60 * 60),
                overdue_noted: false,
            }),
            expired,
            epoch_value,
            policy_version,
            10,
            at(900),
            None,
            pending_source.then_some(crate::lifecycle::PendingSourceDeletion {
                transfer_id: TransferId::from_uuid(Uuid::from_u128(TRANSFER)).unwrap(),
                former_owner: other(),
                failure_noted: false,
            }),
            None,
            retained_tokens,
            None,
        );
        SpaceLifecycle::rehydrate(
            record,
            &ExpectedLifecycleBinding {
                space_id: space(),
                owner: owner(),
                member: member_value,
                epoch: epoch_value,
                policy_version,
            },
            at(1000),
        )
        .unwrap()
    }

    fn lifecycle_open(member_value: Option<AccountId>) -> SpaceLifecycle {
        lifecycle_custom(
            LifecyclePhase::Open,
            member_value,
            false,
            false,
            false,
            false,
            false,
            epoch(5),
            PolicyVersion::new(7),
            Vec::new(),
        )
    }

    fn transfer() -> Transfer {
        Transfer {
            id: TransferId::from_uuid(Uuid::from_u128(TRANSFER)).unwrap(),
            from_owner: owner(),
            to_member: member(),
            requested_at: at(800),
        }
    }

    fn phase_recovery(requested_by: DeleteRequester, member_present: bool) -> LifecyclePhase {
        LifecyclePhase::RecoveryHold {
            cause: DeleteCause::Requested,
            requested_by,
            requested_at: at(900),
            deadline: at(900 + 24 * 60 * 60),
            member_present_at_request: member_present,
        }
    }

    fn phase_delete_pending() -> LifecyclePhase {
        LifecyclePhase::DeletePendingProvider {
            cause: DeleteCause::Requested,
            requested_by: DeleteRequester::Owner,
            provider_progress: None,
            definitive_failure: false,
        }
    }

    fn phase_copying(origin: TransferOrigin) -> (LifecyclePhase, Vec<RetainedToken>) {
        let closure_deadline = match origin {
            TransferOrigin::Voluntary => None,
            TransferOrigin::AccountClosure => Some(at(800 + 7 * 24 * 60 * 60)),
        };
        let tokens = closure_deadline
            .map(|deadline| RetainedToken {
                former_owner: owner(),
                until: deadline,
                purpose: RetainedTokenPurpose::TransferCopy {
                    transfer_id: transfer().id,
                },
            })
            .into_iter()
            .collect();
        (
            LifecyclePhase::TransferCopying {
                transfer: transfer(),
                origin,
                copy_started_at: at(850),
                closure_deadline,
                required_copy_total: ByteCount::ZERO,
            },
            tokens,
        )
    }

    fn phase_pending_closure() -> (LifecyclePhase, Vec<RetainedToken>) {
        let deadline = at(800 + 7 * 24 * 60 * 60);
        (
            LifecyclePhase::TransferPendingClosure {
                transfer: transfer(),
                deadline,
            },
            vec![RetainedToken {
                former_owner: owner(),
                until: deadline,
                purpose: RetainedTokenPurpose::TransferCopy {
                    transfer_id: transfer().id,
                },
            }],
        )
    }

    fn membership_empty() -> SpaceMembership {
        SpaceMembership::create(space(), at(900))
    }

    fn join_fingerprint() -> MembershipOperationFingerprint {
        MembershipOperationFingerprint::Join {
            owner: owner(),
            owner_device_id: device(OWNER_DEVICE),
            member: member(),
            invite_id: invite_id(),
            join_attempt_id: attempt_id(),
            alias: alias(),
            base_epoch: epoch(5),
            base_policy_version: PolicyVersion::new(6),
            expected_epoch: epoch(5),
            expected_policy_version: PolicyVersion::new(7),
        }
    }

    fn membership_joined() -> SpaceMembership {
        let record = SpaceMembershipRecord::from_storage(
            space(),
            Some(CurrentMember {
                account: member(),
                joined_at: at(900),
                alias: alias(),
                invite_id: invite_id(),
                join_attempt_id: attempt_id(),
            }),
            None,
            2,
            at(900),
            Some(MembershipLastOperation {
                id: op(1),
                fingerprint: join_fingerprint(),
                outcome: MembershipRecordedOutcome::Joined,
                recorded_at: at(900),
            }),
        );
        SpaceMembership::rehydrate(
            record,
            &ExpectedMembershipBinding {
                space_id: space(),
                owner: owner(),
                current_member: Some(member()),
                epoch: epoch(5),
                policy_version: PolicyVersion::new(7),
            },
        )
        .unwrap()
    }

    fn invite_pending() -> Invite {
        invite_pending_for(invite_id(), attempt_id(), member())
    }

    fn invite_pending_for(id: InviteId, attempt: JoinAttemptId, candidate: AccountId) -> Invite {
        let context = SpaceJoinContext {
            status: SpaceStatus::DraftOrInvited,
            participant_count: 1,
        };
        let mut invite = Invite::issue(
            id,
            space(),
            owner(),
            at(800),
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
                at(850),
            )
            .unwrap();
        invite
    }

    #[allow(clippy::too_many_arguments)]
    fn assertion_custom(
        space_id: SpaceId,
        owner_value: AccountId,
        owner_device_id: DeviceId,
        candidate: AccountId,
        invite: InviteId,
        attempt: JoinAttemptId,
        epoch_value: Epoch,
        policy_version: PolicyVersion,
        operation_id: MembershipOperationId,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> VerifiedMemberKeyProvisionAssertion {
        VerifiedMemberKeyProvisionAssertion::from_server_verification(
            space_id,
            owner_value,
            owner_device_id,
            candidate,
            invite,
            attempt,
            epoch_value,
            policy_version,
            operation_id,
            observed_at,
            valid_until,
        )
    }

    fn assertion(operation_id: MembershipOperationId) -> VerifiedMemberKeyProvisionAssertion {
        assertion_custom(
            space(),
            owner(),
            device(OWNER_DEVICE),
            member(),
            invite_id(),
            attempt_id(),
            epoch(5),
            PolicyVersion::new(7),
            operation_id,
            at(1000),
            at(1100),
        )
    }

    fn grant_at(
        operation_id: MembershipOperationId,
        target: AccountId,
        method: ReauthenticationMethod,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
        mint_now: UnixSeconds,
    ) -> SensitiveActionGrant {
        let context = SensitiveActionContext {
            account_id: owner(),
            account_state: AccountState::Active,
            device_id: Some(device(OWNER_DEVICE)),
            device_trust: DeviceTrustState::TrustedPrimary,
            session_authentication: SessionAuthentication::TrustedDevice,
            restriction: AccountRestriction::None,
        };
        let evidence = VerifiedReauthentication::from_server_verification_with_binding(
            owner(),
            Some(device(OWNER_DEVICE)),
            SensitiveOperationId::from_uuid(operation_id.as_uuid()).unwrap(),
            SensitiveAction::RevokeMember {
                space: space(),
                member: target,
            },
            method,
            observed_at,
            valid_until,
            crate::sensitive_action::SensitiveGrantBinding {
                param_digest: [1; 32],
                fence_digest: [2; 32],
                audience_digest: [3; 32],
                digest_version: 1,
            },
        );
        authorize_sensitive_action(
            context,
            SensitiveAction::RevokeMember {
                space: space(),
                member: target,
            },
            Some(evidence),
            SensitiveActionPolicy {
                max_reauthentication_window_secs: 300,
            },
            mint_now,
        )
        .unwrap()
    }

    fn grant(operation_id: MembershipOperationId) -> SensitiveActionGrant {
        grant_at(
            operation_id,
            member(),
            ReauthenticationMethod::VaultPassword,
            at(1000),
            at(1100),
            at(1000),
        )
    }

    fn try_join(
        membership: &mut SpaceMembership,
        lifecycle: &SpaceLifecycle,
        snapshot_value: &LifecycleSnapshot,
        operation_id: MembershipOperationId,
    ) -> Result<MembershipOutcome, MembershipError> {
        membership.complete_join(
            operation_id,
            lifecycle,
            snapshot_value,
            member(),
            AccountState::Active,
            JoinEligibility::Eligible,
            &invite_pending(),
            alias(),
            assertion(operation_id),
            policy(),
            at(1000),
        )
    }

    /// Vòng đời `Open` với chủ/hàng rào tùy biến (sau commit chuyển
    /// chủ chủ là người đã rời; hàng rào tiến/rollback cho PoC neo
    /// lịch sử).
    fn lifecycle_open_owned(
        owner_value: AccountId,
        member_value: Option<AccountId>,
        epoch_value: Epoch,
        policy_version: PolicyVersion,
    ) -> SpaceLifecycle {
        let record = SpaceLifecycleRecord::from_storage(
            space(),
            owner_value,
            member_value,
            DeleteMode::Recovery24h,
            LifecyclePhase::Open,
            false,
            false,
            None,
            false,
            epoch_value,
            policy_version,
            10,
            at(900),
            None,
            None,
            None,
            Vec::new(),
            None,
        );
        SpaceLifecycle::rehydrate(
            record,
            &ExpectedLifecycleBinding {
                space_id: space(),
                owner: owner_value,
                member: member_value,
                epoch: epoch_value,
                policy_version,
            },
            at(1000),
        )
        .unwrap()
    }

    /// Lời mời đã tiêu hao `Pending` với chủ/mốc tạo tùy biến.
    fn invite_pending_owned(
        owner_value: AccountId,
        id: InviteId,
        attempt: JoinAttemptId,
        candidate: AccountId,
        created_at: UnixSeconds,
        consumed_at: UnixSeconds,
    ) -> Invite {
        let context = SpaceJoinContext {
            status: SpaceStatus::DraftOrInvited,
            participant_count: 1,
        };
        let mut invite = Invite::issue(
            id,
            space(),
            owner_value,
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
                consumed_at,
            )
            .unwrap();
        invite
    }

    /// Ảnh chụp trạng thái aggregate để khóa "từ chối không đổi
    /// trạng thái": generation/thành viên/lần rời/thao tác cuối/mốc
    /// sự kiện cuối.
    fn membership_state(
        membership: &SpaceMembership,
    ) -> (
        u64,
        Option<CurrentMember>,
        Option<LastDeparture>,
        Option<MembershipLastOperation>,
        UnixSeconds,
    ) {
        (
            membership.generation(),
            membership.current_member(),
            membership.last_departure(),
            membership.last_operation(),
            membership.last_event_at(),
        )
    }

    #[test]
    fn genesis_is_empty_generation_one() {
        let membership = membership_empty();
        assert_eq!(membership.space_id(), space());
        assert_eq!(membership.current_member(), None);
        assert_eq!(membership.last_departure(), None);
        assert_eq!(membership.generation(), 1);
        assert_eq!(membership.last_event_at(), at(900));
        assert_eq!(membership.last_operation(), None);
        let record = membership.to_record();
        assert_eq!(record.generation(), 1);
        assert_eq!(record.current(), None);
    }

    #[test]
    fn join_success_effects_exact_and_state() {
        let mut membership = membership_empty();
        let lifecycle = lifecycle_open(None);
        let outcome = try_join(&mut membership, &lifecycle, &owner_snapshot(None), op(2)).unwrap();
        assert_eq!(
            outcome,
            MembershipOutcome::Joined {
                effects: vec![
                    MembershipEffect::RecordInviteAccepted {
                        invite_id: invite_id(),
                        join_attempt_id: attempt_id(),
                        member: member(),
                    },
                    MembershipEffect::ApplyLifecycleMemberJoined {
                        member: member(),
                        joined_at: at(1000),
                        expected_epoch: epoch(5),
                        expected_policy_version: PolicyVersion::new(8),
                    },
                    MembershipEffect::ConsumeJoinedSpaceSlot { member: member() },
                    MembershipEffect::AssignWatermarkAlias {
                        member: member(),
                        alias: alias(),
                    },
                ],
            }
        );
        let current = membership.current_member().unwrap();
        assert_eq!(current.account, member());
        assert_eq!(current.joined_at, at(1000));
        assert_eq!(current.alias, alias());
        assert_eq!(membership.generation(), 2);
        assert_eq!(membership.last_event_at(), at(1000));
    }

    #[test]
    #[allow(clippy::type_complexity)]
    fn join_phase_and_lock_matrix() {
        let (copying, copying_tokens) = phase_copying(TransferOrigin::Voluntary);
        let (pending_closure, pending_tokens) = phase_pending_closure();
        // (phase, member, security, cloud, over, expired, pending_source, tokens, expected)
        let cases: Vec<(
            LifecyclePhase,
            Option<AccountId>,
            bool,
            bool,
            bool,
            bool,
            bool,
            Vec<RetainedToken>,
            MembershipError,
        )> = vec![
            (
                phase_recovery(DeleteRequester::Owner, false),
                None,
                false,
                false,
                false,
                false,
                false,
                Vec::new(),
                MembershipError::InvalidPhase,
            ),
            (
                phase_delete_pending(),
                None,
                false,
                false,
                false,
                false,
                false,
                Vec::new(),
                MembershipError::InvalidPhase,
            ),
            (
                LifecyclePhase::Deleted {
                    cause: DeleteCause::Requested,
                    deleted_at: at(900),
                },
                None,
                false,
                false,
                false,
                false,
                false,
                Vec::new(),
                MembershipError::InvalidPhase,
            ),
            (
                pending_closure,
                None,
                false,
                false,
                false,
                false,
                false,
                pending_tokens,
                MembershipError::InvalidPhase,
            ),
            (
                LifecyclePhase::TransferWaiting {
                    transfer: transfer(),
                },
                Some(member()),
                false,
                false,
                false,
                false,
                false,
                Vec::new(),
                MembershipError::MemberAlreadyPresent,
            ),
            (
                copying,
                Some(member()),
                false,
                false,
                false,
                false,
                false,
                copying_tokens,
                MembershipError::MemberAlreadyPresent,
            ),
            (
                LifecyclePhase::Open,
                Some(other()),
                false,
                false,
                false,
                false,
                false,
                Vec::new(),
                MembershipError::MemberAlreadyPresent,
            ),
            (
                LifecyclePhase::Open,
                None,
                true,
                false,
                false,
                false,
                false,
                Vec::new(),
                MembershipError::SecurityLocked,
            ),
            (
                LifecyclePhase::Open,
                None,
                false,
                true,
                false,
                false,
                false,
                Vec::new(),
                MembershipError::CloudLocked,
            ),
            (
                LifecyclePhase::Open,
                None,
                false,
                false,
                true,
                false,
                false,
                Vec::new(),
                MembershipError::OverLimit,
            ),
            (
                LifecyclePhase::Open,
                None,
                false,
                false,
                false,
                true,
                false,
                Vec::new(),
                MembershipError::ExpiredAwaitingRenewal,
            ),
            (
                LifecyclePhase::Open,
                None,
                false,
                false,
                false,
                false,
                true,
                Vec::new(),
                MembershipError::PendingSourceDeletion,
            ),
        ];
        for (phase, member_value, security, cloud, over, expired, pending, tokens, expected) in
            cases
        {
            let mut membership = membership_empty();
            let lifecycle = lifecycle_custom(
                phase,
                member_value,
                security,
                cloud,
                over,
                expired,
                pending,
                epoch(5),
                PolicyVersion::new(7),
                tokens,
            );
            let snapshot_value = owner_snapshot(member_value);
            assert_eq!(
                try_join(&mut membership, &lifecycle, &snapshot_value, op(3)),
                Err(expected),
                "{expected:?}"
            );
            assert_eq!(membership.generation(), 1);
            assert_eq!(membership.current_member(), None);
        }
    }

    #[test]
    fn join_actor_device_and_fence_matrix() {
        let lifecycle = lifecycle_open(None);
        let base = owner_snapshot(None);
        let mut variants: Vec<(LifecycleSnapshot, MembershipError)> = Vec::new();
        let mut push = |mutate: &dyn Fn(&mut LifecycleSnapshot), error: MembershipError| {
            let mut snapshot_value = base;
            mutate(&mut snapshot_value);
            variants.push((snapshot_value, error));
        };
        push(
            &|s| s.device = DeviceState::Active(DeviceContext::Secondary),
            MembershipError::DeviceNotPrimary,
        );
        push(&|s| s.actor = member(), MembershipError::NotAuthorized);
        push(&|s| s.actor = other(), MembershipError::NotAuthorized);
        push(
            &|s| s.account = AccountState::Inactive,
            MembershipError::AccountNotActive,
        );
        push(
            &|s| s.account = AccountState::Unknown,
            MembershipError::AccountStateUnknown,
        );
        push(
            &|s| s.device = DeviceState::Revoked,
            MembershipError::DeviceUnavailable,
        );
        push(
            &|s| s.device = DeviceState::Unknown,
            MembershipError::DeviceUnknown,
        );
        push(
            &|s| s.membership = MembershipState::Active(Role::Member),
            MembershipError::SnapshotMismatch,
        );
        push(
            &|s| s.membership = MembershipState::NotMember,
            MembershipError::SnapshotMismatch,
        );
        push(
            &|s| s.membership = MembershipState::Unknown,
            MembershipError::SnapshotMismatch,
        );
        push(
            &|s| s.space_id = SpaceId::from_uuid(Uuid::from_u128(99)).unwrap(),
            MembershipError::SnapshotMismatch,
        );
        push(
            &|s| s.expected_owner = other(),
            MembershipError::SnapshotMismatch,
        );
        push(
            &|s| s.expected_member = Some(member()),
            MembershipError::SnapshotMismatch,
        );
        push(&|s| s.epoch = epoch(6), MembershipError::SnapshotMismatch);
        push(
            &|s| s.policy_version = PolicyVersion::new(8),
            MembershipError::SnapshotMismatch,
        );
        push(
            &|s| s.policy_version = PolicyVersion::new(0),
            MembershipError::SnapshotMismatch,
        );
        for (snapshot_value, expected) in variants {
            let mut membership = membership_empty();
            assert_eq!(
                try_join(&mut membership, &lifecycle, &snapshot_value, op(4)),
                Err(expected)
            );
            assert_eq!(membership.generation(), 1);
        }
    }

    #[test]
    fn join_candidate_eligibility_and_invite_matrix() {
        let lifecycle = lifecycle_open(None);
        let snapshot_value = owner_snapshot(None);
        // Ứng viên là chủ / không Active / Unknown / đầy hạn mức.
        for (candidate, state, eligibility, expected) in [
            (
                owner(),
                AccountState::Active,
                JoinEligibility::Eligible,
                MembershipError::CandidateIsOwner,
            ),
            (
                member(),
                AccountState::Inactive,
                JoinEligibility::Eligible,
                MembershipError::CandidateNotActive,
            ),
            (
                member(),
                AccountState::Unknown,
                JoinEligibility::Eligible,
                MembershipError::CandidateStateUnknown,
            ),
            (
                member(),
                AccountState::Active,
                JoinEligibility::JoinLimitReached,
                MembershipError::JoinLimitReached,
            ),
        ] {
            let mut membership = membership_empty();
            let invite = invite_pending();
            let result = membership.complete_join(
                op(5),
                &lifecycle,
                &snapshot_value,
                candidate,
                state,
                eligibility,
                &invite,
                alias(),
                assertion(op(5)),
                policy(),
                at(1000),
            );
            assert_eq!(result, Err(expected));
            // Không đổi trạng thái, lời mời vẫn Pending.
            assert_eq!(membership.generation(), 1);
            assert_eq!(membership.current_member(), None);
            assert!(matches!(
                invite.state_at(at(1000)),
                InviteState::Consumed {
                    outcome: JoinOutcome::Pending,
                    ..
                }
            ));
        }
        // Lời mời chưa tiêu hao / đã hủy / đã có kết cục / của người khác.
        let context = SpaceJoinContext {
            status: SpaceStatus::DraftOrInvited,
            participant_count: 1,
        };
        let active_invite = Invite::issue(
            invite_id(),
            space(),
            owner(),
            at(800),
            InviteDeadlineMode::FromJoin,
            context,
        )
        .unwrap();
        let mut cancelled = invite_pending();
        // Lời mời đã tiêu hao không hủy được; dựng lời mời hủy riêng.
        let mut cancelled_invite = Invite::issue(
            invite_id(),
            space(),
            owner(),
            at(800),
            InviteDeadlineMode::FromJoin,
            context,
        )
        .unwrap();
        cancelled_invite.cancel(owner(), at(810)).unwrap();
        let _ = &mut cancelled;
        let mut accepted = invite_pending();
        accepted
            .record_join_outcome(
                JoinOutcomeRecorder::Owner(owner()),
                JoinOutcome::Accepted,
                at(1000),
            )
            .unwrap();
        let mut rejected = invite_pending();
        rejected
            .record_join_outcome(
                JoinOutcomeRecorder::Owner(owner()),
                JoinOutcome::Rejected,
                at(1000),
            )
            .unwrap();
        let other_invite = invite_pending_for(invite_id(), attempt_id(), other());
        for (invite, expected) in [
            (active_invite, MembershipError::InviteNotPending),
            (cancelled_invite, MembershipError::InviteNotPending),
            (accepted, MembershipError::InviteNotPending),
            (rejected, MembershipError::InviteNotPending),
            (other_invite, MembershipError::InviteMismatch),
        ] {
            let mut membership = membership_empty();
            let result = membership.complete_join(
                op(6),
                &lifecycle,
                &snapshot_value,
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite,
                alias(),
                assertion(op(6)),
                policy(),
                at(1000),
            );
            assert_eq!(result, Err(expected));
            assert_eq!(membership.current_member(), None);
        }
    }

    #[test]
    fn security_poc_join_assertion_transplant_each_axis() {
        let lifecycle = lifecycle_open(None);
        let snapshot_value = owner_snapshot(None);
        let invite = invite_pending();
        // Ghép ứng viên với khẳng định của lời mời/lần thử/chủ/thiết
        // bị/hàng rào/thao tác khác đều bị chặn gắn kết exact.
        let variants: Vec<VerifiedMemberKeyProvisionAssertion> = vec![
            assertion_custom(
                SpaceId::from_uuid(Uuid::from_u128(99)).unwrap(),
                owner(),
                device(OWNER_DEVICE),
                member(),
                invite_id(),
                attempt_id(),
                epoch(5),
                PolicyVersion::new(7),
                op(7),
                at(1000),
                at(1100),
            ),
            assertion_custom(
                space(),
                other(),
                device(OWNER_DEVICE),
                member(),
                invite_id(),
                attempt_id(),
                epoch(5),
                PolicyVersion::new(7),
                op(7),
                at(1000),
                at(1100),
            ),
            assertion_custom(
                space(),
                owner(),
                device(OTHER_DEVICE),
                member(),
                invite_id(),
                attempt_id(),
                epoch(5),
                PolicyVersion::new(7),
                op(7),
                at(1000),
                at(1100),
            ),
            assertion_custom(
                space(),
                owner(),
                device(OWNER_DEVICE),
                other(),
                invite_id(),
                attempt_id(),
                epoch(5),
                PolicyVersion::new(7),
                op(7),
                at(1000),
                at(1100),
            ),
            assertion_custom(
                space(),
                owner(),
                device(OWNER_DEVICE),
                member(),
                InviteId::from_uuid(Uuid::from_u128(INVITE2)).unwrap(),
                attempt_id(),
                epoch(5),
                PolicyVersion::new(7),
                op(7),
                at(1000),
                at(1100),
            ),
            assertion_custom(
                space(),
                owner(),
                device(OWNER_DEVICE),
                member(),
                invite_id(),
                JoinAttemptId::from_uuid(Uuid::from_u128(ATTEMPT2)).unwrap(),
                epoch(5),
                PolicyVersion::new(7),
                op(7),
                at(1000),
                at(1100),
            ),
            assertion_custom(
                space(),
                owner(),
                device(OWNER_DEVICE),
                member(),
                invite_id(),
                attempt_id(),
                epoch(6),
                PolicyVersion::new(7),
                op(7),
                at(1000),
                at(1100),
            ),
            assertion_custom(
                space(),
                owner(),
                device(OWNER_DEVICE),
                member(),
                invite_id(),
                attempt_id(),
                epoch(5),
                PolicyVersion::new(8),
                op(7),
                at(1000),
                at(1100),
            ),
            assertion(op(8)),
        ];
        for assertion_value in variants {
            let mut membership = membership_empty();
            let result = membership.complete_join(
                op(7),
                &lifecycle,
                &snapshot_value,
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite,
                alias(),
                assertion_value,
                policy(),
                at(1000),
            );
            assert_eq!(result, Err(MembershipError::AssertionMismatch));
            assert_eq!(membership.current_member(), None);
            assert_eq!(membership.generation(), 1);
        }
        // Lời mời vẫn Pending sau mọi lần ghép bị chặn.
        assert!(matches!(
            invite.state_at(at(1000)),
            InviteState::Consumed {
                outcome: JoinOutcome::Pending,
                ..
            }
        ));
    }

    #[test]
    fn join_window_and_policy_boundaries() {
        let lifecycle = lifecycle_open(None);
        let snapshot_value = owner_snapshot(None);
        let invite = invite_pending();
        // Đúng trần cửa sổ + observed == now: được.
        let mut membership = membership_empty();
        assert!(
            membership
                .complete_join(
                    op(9),
                    &lifecycle,
                    &snapshot_value,
                    member(),
                    AccountState::Active,
                    JoinEligibility::Eligible,
                    &invite,
                    alias(),
                    assertion_custom(
                        space(),
                        owner(),
                        device(OWNER_DEVICE),
                        member(),
                        invite_id(),
                        attempt_id(),
                        epoch(5),
                        PolicyVersion::new(7),
                        op(9),
                        at(1000),
                        at(1300),
                    ),
                    policy(),
                    at(1000),
                )
                .is_ok()
        );
        for (observed, valid, expected) in [
            (1000, 1301, MembershipError::AssertionWindowTooLong),
            (900, 1000, MembershipError::AssertionOutsideValidityWindow),
            (1001, 1100, MembershipError::AssertionOutsideValidityWindow),
            // observed trước mốc sự kiện cuối genesis (900) dù cửa sổ
            // chứa now: phát lại bằng chứng cũ bị chặn.
            (899, 1100, MembershipError::AssertionOutsideValidityWindow),
            (1000, 1000, MembershipError::AssertionOutsideValidityWindow),
        ] {
            let mut membership = membership_empty();
            let result = membership.complete_join(
                op(10),
                &lifecycle,
                &snapshot_value,
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite,
                alias(),
                assertion_custom(
                    space(),
                    owner(),
                    device(OWNER_DEVICE),
                    member(),
                    invite_id(),
                    attempt_id(),
                    epoch(5),
                    PolicyVersion::new(7),
                    op(10),
                    at(observed),
                    at(valid),
                ),
                policy(),
                at(1000),
            );
            assert_eq!(result, Err(expected), "{observed} {valid}");
        }
        for bad_policy in [0, -1] {
            let mut membership = membership_empty();
            let result = membership.complete_join(
                op(11),
                &lifecycle,
                &snapshot_value,
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite,
                alias(),
                assertion(op(11)),
                MembershipPolicy {
                    max_evidence_window_secs: bad_policy,
                },
                at(1000),
            );
            assert_eq!(result, Err(MembershipError::InvalidPolicy));
        }
    }

    fn departure_effects_expected(withdraw: bool) -> Vec<MembershipEffect> {
        let mut effects = Vec::new();
        if withdraw {
            effects.push(MembershipEffect::WithdrawOwnItems { member: member() });
        }
        effects.push(MembershipEffect::ApplyLifecycleMemberDeparture {
            member: member(),
            expected_epoch: epoch(6),
            expected_policy_version: PolicyVersion::new(8),
        });
        effects.push(MembershipEffect::ReleaseJoinedSpaceSlot { member: member() });
        effects.push(MembershipEffect::RetireWatermarkAlias {
            member: member(),
            alias: alias(),
        });
        effects.push(MembershipEffect::InvalidateMemberKeyBinding {
            member: member(),
            epoch: epoch(5),
        });
        effects
    }

    #[test]
    fn revoke_success_effects_exact_and_files_kept() {
        let mut membership = membership_joined();
        let lifecycle = lifecycle_open(Some(member()));
        let outcome = membership
            .revoke_member(
                op(20),
                &lifecycle,
                &owner_snapshot(Some(member())),
                grant(op(20)),
                policy(),
                at(1000),
            )
            .unwrap();
        // Không hiệu ứng rút tệp: tệp thành viên thêm được giữ lại.
        assert_eq!(
            outcome,
            MembershipOutcome::Revoked {
                effects: departure_effects_expected(false),
            }
        );
        assert_eq!(membership.current_member(), None);
        let departure = membership.last_departure().unwrap();
        assert_eq!(departure.account, member());
        assert_eq!(departure.cause, DepartureCause::Revoked);
        assert_eq!(departure.departed_at, at(1000));
        assert_eq!(membership.generation(), 3);
    }

    #[test]
    fn revoke_phase_matrix() {
        let (copying, copying_tokens) = phase_copying(TransferOrigin::Voluntary);
        let (pending_closure, pending_tokens) = phase_pending_closure();
        // (phase, security, cloud, expired, tokens, được phép)
        let cases: Vec<(LifecyclePhase, bool, bool, bool, Vec<RetainedToken>, bool)> = vec![
            (LifecyclePhase::Open, false, false, false, Vec::new(), true),
            (
                LifecyclePhase::TransferWaiting {
                    transfer: transfer(),
                },
                false,
                false,
                false,
                Vec::new(),
                true,
            ),
            (LifecyclePhase::Open, true, false, false, Vec::new(), true),
            (LifecyclePhase::Open, false, true, false, Vec::new(), true),
            (LifecyclePhase::Open, false, false, true, Vec::new(), true),
            (
                phase_recovery(DeleteRequester::Owner, true),
                false,
                false,
                false,
                Vec::new(),
                false,
            ),
            (pending_closure, false, false, false, pending_tokens, false),
            (copying, false, false, false, copying_tokens, false),
            (
                phase_delete_pending(),
                false,
                false,
                false,
                Vec::new(),
                false,
            ),
            (
                LifecyclePhase::Deleted {
                    cause: DeleteCause::Requested,
                    deleted_at: at(900),
                },
                false,
                false,
                false,
                Vec::new(),
                false,
            ),
        ];
        for (phase, security, cloud, expired, tokens, allowed) in cases {
            let mut membership = membership_joined();
            let lifecycle = lifecycle_custom(
                phase,
                Some(member()),
                security,
                cloud,
                false,
                expired,
                false,
                epoch(5),
                PolicyVersion::new(7),
                tokens,
            );
            let result = membership.revoke_member(
                op(21),
                &lifecycle,
                &owner_snapshot(Some(member())),
                grant(op(21)),
                policy(),
                at(1000),
            );
            assert_eq!(result.is_ok(), allowed, "{result:?}");
            if !allowed {
                assert_eq!(result, Err(MembershipError::NotAuthorized));
                assert_eq!(
                    membership.current_member().map(|c| c.account),
                    Some(member())
                );
                assert_eq!(membership.generation(), 2);
            }
        }
    }

    #[test]
    fn revoke_actor_device_and_grant_matrix() {
        let lifecycle = lifecycle_open(Some(member()));
        // Ảnh chụp: thiết bị phụ / thành viên / không Active / thiết
        // bị thu hồi-Unknown đều bị chặn trước grant.
        let base = owner_snapshot(Some(member()));
        let mut variants: Vec<(LifecycleSnapshot, MembershipError)> = Vec::new();
        let mut push = |mutate: &dyn Fn(&mut LifecycleSnapshot), error: MembershipError| {
            let mut snapshot_value = base;
            mutate(&mut snapshot_value);
            variants.push((snapshot_value, error));
        };
        push(
            &|s| s.device = DeviceState::Active(DeviceContext::Secondary),
            MembershipError::DeviceNotPrimary,
        );
        push(&|s| s.actor = member(), MembershipError::NotAuthorized);
        push(
            &|s| s.account = AccountState::Inactive,
            MembershipError::AccountNotActive,
        );
        push(
            &|s| s.account = AccountState::Unknown,
            MembershipError::AccountStateUnknown,
        );
        push(
            &|s| s.device = DeviceState::Revoked,
            MembershipError::DeviceUnavailable,
        );
        push(
            &|s| s.device = DeviceState::Unknown,
            MembershipError::DeviceUnknown,
        );
        for (snapshot_value, expected) in variants {
            let mut membership = membership_joined();
            assert_eq!(
                membership.revoke_member(
                    op(22),
                    &lifecycle,
                    &snapshot_value,
                    grant(op(22)),
                    policy(),
                    at(1000),
                ),
                Err(expected)
            );
        }
        // Grant đích người khác / UUID khác / phương thức sinh trắc
        // được, khóa khôi phục không mint được ở cổng §4.4.
        let mut membership = membership_joined();
        assert_eq!(
            membership.revoke_member(
                op(23),
                &lifecycle,
                &base,
                grant_at(
                    op(23),
                    other(),
                    ReauthenticationMethod::VaultPassword,
                    at(1000),
                    at(1100),
                    at(1000),
                ),
                policy(),
                at(1000),
            ),
            Err(MembershipError::MemberMismatch)
        );
        let mut membership = membership_joined();
        assert_eq!(
            membership.revoke_member(op(24), &lifecycle, &base, grant(op(25)), policy(), at(1000),),
            Err(MembershipError::GrantMismatch)
        );
        let mut membership = membership_joined();
        assert!(
            membership
                .revoke_member(
                    op(26),
                    &lifecycle,
                    &base,
                    grant_at(
                        op(26),
                        member(),
                        ReauthenticationMethod::BiometricCurrentSet,
                        at(1000),
                        at(1100),
                        at(1000),
                    ),
                    policy(),
                    at(1000),
                )
                .is_ok()
        );
        // Grant của action khác (đổi email, có nghĩa vụ) trình cho
        // thu hồi: lệch action. Nghĩa vụ/cờ thử lại sai trên đúng
        // action RevokeMember không mint được qua cổng thật nên kiểm
        // ở aggregate là defense-in-depth không tới được qua API
        // công khai.
        let email_context = SensitiveActionContext {
            account_id: owner(),
            account_state: AccountState::Active,
            device_id: Some(device(OWNER_DEVICE)),
            device_trust: DeviceTrustState::TrustedPrimary,
            session_authentication: SessionAuthentication::TrustedDevice,
            restriction: AccountRestriction::None,
        };
        let email_action = SensitiveAction::ChangeEmail {
            variant: EmailChangeVariant::WithOldEmailAccess,
            current_email: EmailIdentityId::from_uuid(Uuid::from_u128(30)).unwrap(),
            new_email: EmailIdentityId::from_uuid(Uuid::from_u128(31)).unwrap(),
        };
        let email_grant = authorize_sensitive_action(
            email_context,
            email_action,
            Some(
                VerifiedReauthentication::from_server_verification_with_binding(
                    owner(),
                    Some(device(OWNER_DEVICE)),
                    SensitiveOperationId::from_uuid(op(27).as_uuid()).unwrap(),
                    email_action,
                    ReauthenticationMethod::VaultPassword,
                    at(1000),
                    at(1100),
                    crate::sensitive_action::SensitiveGrantBinding {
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
            at(1000),
        )
        .unwrap();
        assert!(!email_grant.obligations().is_empty());
        let mut membership = membership_joined();
        assert_eq!(
            membership.revoke_member(op(27), &lifecycle, &base, email_grant, policy(), at(1000)),
            Err(MembershipError::GrantMismatch)
        );
    }

    #[test]
    fn security_poc_revoke_otp_only_and_secondary_cannot_mint_grant() {
        // Phiên chỉ-OTP trên máy lạ và thiết bị phụ đều không mint
        // được grant RevokeMember ở cổng §4.4; thu hồi không grant bị
        // chặn theo kiểu (không đường nào khác trong aggregate).
        for (context, evidence) in [
            (
                SensitiveActionContext {
                    account_id: owner(),
                    account_state: AccountState::Active,
                    device_id: None,
                    device_trust: DeviceTrustState::Untrusted,
                    session_authentication: SessionAuthentication::OtpOnly,
                    restriction: AccountRestriction::None,
                },
                None,
            ),
            (
                SensitiveActionContext {
                    account_id: owner(),
                    account_state: AccountState::Active,
                    device_id: Some(device(OTHER_DEVICE)),
                    device_trust: DeviceTrustState::TrustedSecondary,
                    session_authentication: SessionAuthentication::TrustedDevice,
                    restriction: AccountRestriction::None,
                },
                Some(
                    VerifiedReauthentication::from_server_verification_with_binding(
                        owner(),
                        Some(device(OTHER_DEVICE)),
                        SensitiveOperationId::from_uuid(op(28).as_uuid()).unwrap(),
                        SensitiveAction::RevokeMember {
                            space: space(),
                            member: member(),
                        },
                        ReauthenticationMethod::VaultPassword,
                        at(1000),
                        at(1100),
                        crate::sensitive_action::SensitiveGrantBinding {
                            param_digest: [1; 32],
                            fence_digest: [2; 32],
                            audience_digest: [3; 32],
                            digest_version: 1,
                        },
                    ),
                ),
            ),
        ] {
            assert!(
                authorize_sensitive_action(
                    context,
                    SensitiveAction::RevokeMember {
                        space: space(),
                        member: member(),
                    },
                    evidence,
                    SensitiveActionPolicy {
                        max_reauthentication_window_secs: 300,
                    },
                    at(1000),
                )
                .is_err()
            );
        }
    }

    #[test]
    fn revoke_window_boundaries() {
        let lifecycle = lifecycle_open(Some(member()));
        let snapshot_value = owner_snapshot(Some(member()));
        for (observed, valid, mint_now, cap, expected) in [
            (1000, 1101, 1000, 100, MembershipError::GrantWindowTooLong),
            (
                900,
                1000,
                950,
                300,
                MembershipError::GrantOutsideValidityWindow,
            ),
            (
                1001,
                1100,
                1001,
                300,
                MembershipError::GrantOutsideValidityWindow,
            ),
            // observed trước mốc sự kiện cuối (900) dù chứa now.
            (
                899,
                1100,
                1000,
                300,
                MembershipError::GrantOutsideValidityWindow,
            ),
        ] {
            let mut membership = membership_joined();
            let result = membership.revoke_member(
                op(29),
                &lifecycle,
                &snapshot_value,
                grant_at(
                    op(29),
                    member(),
                    ReauthenticationMethod::VaultPassword,
                    at(observed),
                    at(valid),
                    at(mint_now),
                ),
                MembershipPolicy {
                    max_evidence_window_secs: cap,
                },
                at(1000),
            );
            assert_eq!(result, Err(expected), "{observed} {valid}");
            assert_eq!(
                membership.current_member().map(|c| c.account),
                Some(member())
            );
        }
        // Đúng trần cửa sổ được chấp nhận.
        let mut membership = membership_joined();
        assert!(
            membership
                .revoke_member(
                    op(30),
                    &lifecycle,
                    &snapshot_value,
                    grant_at(
                        op(30),
                        member(),
                        ReauthenticationMethod::VaultPassword,
                        at(1000),
                        at(1300),
                        at(1000),
                    ),
                    policy(),
                    at(1000),
                )
                .is_ok()
        );
    }

    #[test]
    fn leave_keep_items_phase_and_device_matrix() {
        let (copying, copying_tokens) = phase_copying(TransferOrigin::Voluntary);
        let (pending_closure, pending_tokens) = phase_pending_closure();
        let cases: Vec<(LifecyclePhase, bool, bool, bool, Vec<RetainedToken>, bool)> = vec![
            (LifecyclePhase::Open, false, false, false, Vec::new(), true),
            (
                phase_recovery(DeleteRequester::Owner, true),
                false,
                false,
                false,
                Vec::new(),
                true,
            ),
            (pending_closure, false, false, false, pending_tokens, true),
            (copying, false, false, false, copying_tokens, true),
            (
                phase_delete_pending(),
                false,
                false,
                false,
                Vec::new(),
                true,
            ),
            (LifecyclePhase::Open, true, false, false, Vec::new(), true),
            (LifecyclePhase::Open, false, true, false, Vec::new(), true),
            (LifecyclePhase::Open, false, false, true, Vec::new(), true),
            (
                LifecyclePhase::Deleted {
                    cause: DeleteCause::Requested,
                    deleted_at: at(900),
                },
                false,
                false,
                false,
                Vec::new(),
                false,
            ),
        ];
        for (phase, security, cloud, expired, tokens, allowed) in cases {
            for context in [DeviceContext::Primary, DeviceContext::Secondary] {
                let mut membership = membership_joined();
                let lifecycle = lifecycle_custom(
                    phase,
                    Some(member()),
                    security,
                    cloud,
                    false,
                    expired,
                    false,
                    epoch(5),
                    PolicyVersion::new(7),
                    tokens.clone(),
                );
                let result = membership.leave(
                    op(40),
                    &lifecycle,
                    &member_snapshot(context),
                    LeaveChoice::KeepItems,
                    policy(),
                    at(1000),
                );
                assert_eq!(result.is_ok(), allowed, "{context:?} {result:?}");
                if allowed {
                    assert_eq!(
                        result.unwrap(),
                        MembershipOutcome::Left {
                            effects: departure_effects_expected(false),
                        }
                    );
                }
            }
        }
    }

    #[test]
    #[allow(clippy::type_complexity)]
    fn security_poc_leave_withdraw_secondary_or_locked_rejected_wholesale() {
        let (copying, copying_tokens) = phase_copying(TransferOrigin::Voluntary);
        let (pending_closure, pending_tokens) = phase_pending_closure();
        // (phase, security, cloud, expired, tokens, context, được phép)
        // can_delete_own_items = false trong mọi ảnh chụp: rút tệp
        // không phụ thuộc quyền đó.
        let cases: Vec<(
            LifecyclePhase,
            bool,
            bool,
            bool,
            Vec<RetainedToken>,
            DeviceContext,
            bool,
        )> = vec![
            (
                LifecyclePhase::Open,
                false,
                false,
                false,
                Vec::new(),
                DeviceContext::Primary,
                true,
            ),
            (
                LifecyclePhase::TransferWaiting {
                    transfer: transfer(),
                },
                false,
                false,
                false,
                Vec::new(),
                DeviceContext::Primary,
                true,
            ),
            (
                LifecyclePhase::Open,
                false,
                false,
                false,
                Vec::new(),
                DeviceContext::Secondary,
                false,
            ),
            (
                phase_recovery(DeleteRequester::Owner, true),
                false,
                false,
                false,
                Vec::new(),
                DeviceContext::Primary,
                false,
            ),
            (
                pending_closure,
                false,
                false,
                false,
                pending_tokens,
                DeviceContext::Primary,
                false,
            ),
            (
                copying,
                false,
                false,
                false,
                copying_tokens,
                DeviceContext::Primary,
                false,
            ),
            (
                phase_delete_pending(),
                false,
                false,
                false,
                Vec::new(),
                DeviceContext::Primary,
                false,
            ),
            (
                LifecyclePhase::Open,
                true,
                false,
                false,
                Vec::new(),
                DeviceContext::Primary,
                false,
            ),
            (
                LifecyclePhase::Open,
                false,
                true,
                false,
                Vec::new(),
                DeviceContext::Primary,
                false,
            ),
            (
                LifecyclePhase::Open,
                false,
                false,
                true,
                Vec::new(),
                DeviceContext::Primary,
                false,
            ),
            (
                LifecyclePhase::Deleted {
                    cause: DeleteCause::Requested,
                    deleted_at: at(900),
                },
                false,
                false,
                false,
                Vec::new(),
                DeviceContext::Primary,
                false,
            ),
        ];
        for (phase, security, cloud, expired, tokens, context, allowed) in cases {
            let mut membership = membership_joined();
            let lifecycle = lifecycle_custom(
                phase,
                Some(member()),
                security,
                cloud,
                false,
                expired,
                false,
                epoch(5),
                PolicyVersion::new(7),
                tokens,
            );
            let result = membership.leave(
                op(41),
                &lifecycle,
                &member_snapshot(context),
                LeaveChoice::WithdrawOwnItems,
                policy(),
                at(1000),
            );
            assert_eq!(result.is_ok(), allowed, "{context:?} {result:?}");
            if allowed {
                assert_eq!(
                    result.unwrap(),
                    MembershipOutcome::Left {
                        effects: departure_effects_expected(true),
                    }
                );
                assert_eq!(
                    membership.last_departure().unwrap().cause,
                    DepartureCause::LeftWithdrawOwnItems
                );
            } else {
                // Từ chối toàn bộ: không tự đổi sang giữ tệp, thành
                // viên vẫn còn, generation không đổi.
                assert_eq!(result, Err(MembershipError::NotAuthorized));
                assert_eq!(
                    membership.current_member().map(|c| c.account),
                    Some(member())
                );
                assert_eq!(membership.generation(), 2);
                assert_eq!(membership.last_departure(), None);
            }
        }
    }

    #[test]
    fn leave_actor_matrix() {
        let lifecycle = lifecycle_open(Some(member()));
        let base = member_snapshot(DeviceContext::Primary);
        let mut variants: Vec<(LifecycleSnapshot, MembershipError)> = Vec::new();
        let mut push = |mutate: &dyn Fn(&mut LifecycleSnapshot), error: MembershipError| {
            let mut snapshot_value = base;
            mutate(&mut snapshot_value);
            variants.push((snapshot_value, error));
        };
        push(&|s| s.actor = owner(), MembershipError::NotAuthorized);
        push(&|s| s.actor = other(), MembershipError::NotAuthorized);
        push(
            &|s| s.account = AccountState::Inactive,
            MembershipError::AccountNotActive,
        );
        push(
            &|s| s.account = AccountState::Unknown,
            MembershipError::AccountStateUnknown,
        );
        push(
            &|s| s.device = DeviceState::Revoked,
            MembershipError::DeviceUnavailable,
        );
        push(
            &|s| s.device = DeviceState::Unknown,
            MembershipError::DeviceUnknown,
        );
        push(
            &|s| s.membership = MembershipState::Active(Role::Owner),
            MembershipError::SnapshotMismatch,
        );
        push(
            &|s| s.membership = MembershipState::NotMember,
            MembershipError::SnapshotMismatch,
        );
        push(
            &|s| s.membership = MembershipState::Unknown,
            MembershipError::SnapshotMismatch,
        );
        for (snapshot_value, expected) in variants {
            let mut membership = membership_joined();
            assert_eq!(
                membership.leave(
                    op(42),
                    &lifecycle,
                    &snapshot_value,
                    LeaveChoice::KeepItems,
                    policy(),
                    at(1000),
                ),
                Err(expected)
            );
        }
        // Không thành viên: mọi đường loại thành viên đều từ chối.
        let empty_lifecycle = lifecycle_open(None);
        let mut membership = membership_empty();
        assert_eq!(
            membership.leave(
                op(43),
                &empty_lifecycle,
                &member_snapshot(DeviceContext::Primary),
                LeaveChoice::KeepItems,
                policy(),
                at(1000),
            ),
            Err(MembershipError::SnapshotMismatch)
        );
        let mut membership = membership_empty();
        let mut snapshot_value = member_snapshot(DeviceContext::Primary);
        snapshot_value.expected_member = None;
        assert_eq!(
            membership.leave(
                op(43),
                &empty_lifecycle,
                &snapshot_value,
                LeaveChoice::KeepItems,
                policy(),
                at(1000),
            ),
            Err(MembershipError::NoCurrentMember)
        );
        let mut membership = membership_empty();
        assert_eq!(
            membership.revoke_member(
                op(44),
                &empty_lifecycle,
                &owner_snapshot(None),
                grant(op(44)),
                policy(),
                at(1000),
            ),
            Err(MembershipError::NoCurrentMember)
        );
    }

    fn system_snapshot(cause: SystemDepartureCause) -> LifecycleSnapshot {
        match cause {
            SystemDepartureCause::MemberAccountClosed => snapshot(
                member(),
                device(MEMBER_DEVICE),
                AccountState::Inactive,
                MembershipState::Active(Role::Member),
                DeviceState::Revoked,
                owner(),
                Some(member()),
                epoch(5),
                PolicyVersion::new(7),
            ),
            SystemDepartureCause::OwnershipTransferCommitted => {
                member_snapshot(DeviceContext::Primary)
            }
            _ => member_snapshot(DeviceContext::Secondary),
        }
    }

    fn system_lifecycle(cause: SystemDepartureCause) -> SpaceLifecycle {
        match cause {
            SystemDepartureCause::SpaceRecoveredAfterDeletion => lifecycle_custom(
                phase_recovery(DeleteRequester::Member, true),
                Some(member()),
                false,
                false,
                false,
                false,
                false,
                epoch(5),
                PolicyVersion::new(7),
                Vec::new(),
            ),
            SystemDepartureCause::OwnershipTransferCommitted => {
                let (phase, tokens) = phase_copying(TransferOrigin::Voluntary);
                lifecycle_custom(
                    phase,
                    Some(member()),
                    false,
                    false,
                    false,
                    false,
                    false,
                    epoch(5),
                    PolicyVersion::new(7),
                    tokens,
                )
            }
            SystemDepartureCause::MemberAccountClosed => lifecycle_open(Some(member())),
            SystemDepartureCause::SpaceDeleted => lifecycle_custom(
                phase_delete_pending(),
                Some(member()),
                false,
                false,
                false,
                false,
                false,
                epoch(5),
                PolicyVersion::new(7),
                Vec::new(),
            ),
        }
    }

    #[test]
    fn system_departure_each_cause_effects_exact_no_lifecycle_effect() {
        for cause in [
            SystemDepartureCause::SpaceRecoveredAfterDeletion,
            SystemDepartureCause::OwnershipTransferCommitted,
            SystemDepartureCause::MemberAccountClosed,
            SystemDepartureCause::SpaceDeleted,
        ] {
            let mut membership = membership_joined();
            let lifecycle = system_lifecycle(cause);
            let outcome = membership
                .observe_system_departure(
                    op(50),
                    &lifecycle,
                    &system_snapshot(cause),
                    cause,
                    LeaveChoice::KeepItems,
                    policy(),
                    at(1000),
                )
                .unwrap();
            // Không hiệu ứng vòng đời/audit/thông báo riêng.
            assert_eq!(
                outcome,
                MembershipOutcome::SystemDepartureRecorded {
                    effects: vec![
                        MembershipEffect::ReleaseJoinedSpaceSlot { member: member() },
                        MembershipEffect::RetireWatermarkAlias {
                            member: member(),
                            alias: alias(),
                        },
                        MembershipEffect::InvalidateMemberKeyBinding {
                            member: member(),
                            epoch: epoch(5),
                        },
                    ],
                },
                "{cause:?}"
            );
            assert_eq!(membership.current_member(), None);
            assert_eq!(
                membership.last_departure().unwrap().cause,
                DepartureCause::System(cause)
            );
            assert_eq!(membership.generation(), 3);
        }
    }

    #[test]
    fn security_poc_fake_system_departure_contract() {
        // Nguyên nhân bịa trên pha Open không loại được thành viên.
        for cause in [
            SystemDepartureCause::SpaceRecoveredAfterDeletion,
            SystemDepartureCause::OwnershipTransferCommitted,
            SystemDepartureCause::SpaceDeleted,
        ] {
            let mut membership = membership_joined();
            let lifecycle = lifecycle_open(Some(member()));
            assert_eq!(
                membership.observe_system_departure(
                    op(51),
                    &lifecycle,
                    &system_snapshot(cause),
                    cause,
                    LeaveChoice::KeepItems,
                    policy(),
                    at(1000),
                ),
                Err(MembershipError::InvalidPhase),
                "{cause:?}"
            );
            assert_eq!(
                membership.current_member().map(|c| c.account),
                Some(member())
            );
        }
        // Khôi phục sau yêu cầu xóa của chính chủ: thành viên ở lại.
        let mut membership = membership_joined();
        let lifecycle = lifecycle_custom(
            phase_recovery(DeleteRequester::Owner, true),
            Some(member()),
            false,
            false,
            false,
            false,
            false,
            epoch(5),
            PolicyVersion::new(7),
            Vec::new(),
        );
        assert_eq!(
            membership.observe_system_departure(
                op(52),
                &lifecycle,
                &system_snapshot(SystemDepartureCause::SpaceRecoveredAfterDeletion),
                SystemDepartureCause::SpaceRecoveredAfterDeletion,
                LeaveChoice::KeepItems,
                policy(),
                at(1000),
            ),
            Err(MembershipError::InvalidPhase)
        );
        // Đóng tài khoản nhưng ảnh chụp còn Active/thiết bị còn hoạt
        // động: chứng cứ không nhất quán.
        let mut membership = membership_joined();
        let lifecycle = lifecycle_open(Some(member()));
        assert_eq!(
            membership.observe_system_departure(
                op(53),
                &lifecycle,
                &member_snapshot(DeviceContext::Primary),
                SystemDepartureCause::MemberAccountClosed,
                LeaveChoice::KeepItems,
                policy(),
                at(1000),
            ),
            Err(MembershipError::NotAuthorized)
        );
        // Commit khi mới chờ chuyển (chưa chép) và commit tới người
        // khác thành viên hiện tại đều bị chặn.
        let mut membership = membership_joined();
        let lifecycle = lifecycle_custom(
            LifecyclePhase::TransferWaiting {
                transfer: transfer(),
            },
            Some(member()),
            false,
            false,
            false,
            false,
            false,
            epoch(5),
            PolicyVersion::new(7),
            Vec::new(),
        );
        assert_eq!(
            membership.observe_system_departure(
                op(54),
                &lifecycle,
                &system_snapshot(SystemDepartureCause::OwnershipTransferCommitted),
                SystemDepartureCause::OwnershipTransferCommitted,
                LeaveChoice::KeepItems,
                policy(),
                at(1000),
            ),
            Err(MembershipError::InvalidPhase)
        );
        // Ảnh chụp của chủ/chủ thể khác không ghi nhận rời hệ thống.
        let mut membership = membership_joined();
        let lifecycle = system_lifecycle(SystemDepartureCause::SpaceDeleted);
        assert_eq!(
            membership.observe_system_departure(
                op(55),
                &lifecycle,
                &owner_snapshot(Some(member())),
                SystemDepartureCause::SpaceDeleted,
                LeaveChoice::KeepItems,
                policy(),
                at(1000),
            ),
            Err(MembershipError::NotAuthorized)
        );
        assert_eq!(membership.generation(), 2);
    }

    #[test]
    fn alias_reuse_rejected_new_alias_rejoin_ok() {
        // Tham gia -> rời -> tham gia lại cùng bí danh bị chặn, bí
        // danh mới + lời mời/lần thử mới được.
        let mut membership = membership_empty();
        let lifecycle = lifecycle_open(None);
        try_join(&mut membership, &lifecycle, &owner_snapshot(None), op(60)).unwrap();
        let mut lifecycle = lifecycle_open(None);
        lifecycle
            .observe_member_joined(
                LifecycleOperationId::from_uuid(Uuid::from_u128(2001)).unwrap(),
                member(),
                at(1000),
            )
            .unwrap();
        // Hàng rào sau tham gia: epoch 5, policy 8. Dựng lại vòng đời
        // + ảnh chụp đúng hàng rào đó cho lần rời.
        let lifecycle = lifecycle_custom(
            LifecyclePhase::Open,
            Some(member()),
            false,
            false,
            false,
            false,
            false,
            epoch(5),
            PolicyVersion::new(8),
            Vec::new(),
        );
        let mut leave_snapshot = member_snapshot(DeviceContext::Primary);
        leave_snapshot.policy_version = PolicyVersion::new(8);
        membership
            .leave(
                op(61),
                &lifecycle,
                &leave_snapshot,
                LeaveChoice::KeepItems,
                policy(),
                at(1010),
            )
            .unwrap();
        // Sau rời: epoch 6, policy 9.
        let lifecycle = lifecycle_custom(
            LifecyclePhase::Open,
            None,
            false,
            false,
            false,
            false,
            false,
            epoch(6),
            PolicyVersion::new(9),
            Vec::new(),
        );
        let mut join_snapshot = owner_snapshot(None);
        join_snapshot.epoch = epoch(6);
        join_snapshot.policy_version = PolicyVersion::new(9);
        let invite2 = invite_pending_for(
            InviteId::from_uuid(Uuid::from_u128(INVITE2)).unwrap(),
            JoinAttemptId::from_uuid(Uuid::from_u128(ATTEMPT2)).unwrap(),
            member(),
        );
        let assertion2 = |operation_id: MembershipOperationId| {
            assertion_custom(
                space(),
                owner(),
                device(OWNER_DEVICE),
                member(),
                InviteId::from_uuid(Uuid::from_u128(INVITE2)).unwrap(),
                JoinAttemptId::from_uuid(Uuid::from_u128(ATTEMPT2)).unwrap(),
                epoch(6),
                PolicyVersion::new(9),
                operation_id,
                at(1020),
                at(1120),
            )
        };
        assert_eq!(
            membership.complete_join(
                op(62),
                &lifecycle,
                &join_snapshot,
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite2,
                alias(),
                assertion2(op(62)),
                policy(),
                at(1020),
            ),
            Err(MembershipError::AliasReused)
        );
        assert_eq!(membership.current_member(), None);
        let outcome = membership
            .complete_join(
                op(63),
                &lifecycle,
                &join_snapshot,
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite2,
                alias2(),
                assertion2(op(63)),
                policy(),
                at(1020),
            )
            .unwrap();
        assert!(matches!(outcome, MembershipOutcome::Joined { .. }));
        assert_eq!(membership.current_member().unwrap().alias, alias2());
        assert_eq!(membership.generation(), 4);
    }

    #[test]
    fn idempotency_join_exact_conflict_and_lost_authority() {
        let mut membership = membership_empty();
        let mut lifecycle = lifecycle_open(None);
        let mut invite = invite_pending();
        membership
            .complete_join(
                op(70),
                &lifecycle,
                &owner_snapshot(None),
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite,
                alias(),
                assertion(op(70)),
                policy(),
                at(1000),
            )
            .unwrap();
        invite
            .record_join_outcome(
                JoinOutcomeRecorder::Owner(owner()),
                JoinOutcome::Accepted,
                at(1000),
            )
            .unwrap();
        lifecycle
            .observe_member_joined(
                LifecycleOperationId::from_uuid(Uuid::from_u128(2002)).unwrap(),
                member(),
                at(1000),
            )
            .unwrap();
        assert_eq!(lifecycle.epoch(), epoch(5));
        assert_eq!(lifecycle.policy_version(), PolicyVersion::new(8));
        // Ảnh chụp hiện tại sau tham gia.
        let mut current_snapshot = owner_snapshot(Some(member()));
        current_snapshot.policy_version = PolicyVersion::new(8);
        let fresh_assertion = |operation_id: MembershipOperationId| {
            assertion_custom(
                space(),
                owner(),
                device(OWNER_DEVICE),
                member(),
                invite_id(),
                attempt_id(),
                epoch(5),
                PolicyVersion::new(8),
                operation_id,
                at(1001),
                at(1101),
            )
        };
        let retry = membership.complete_join(
            op(70),
            &lifecycle,
            &current_snapshot,
            member(),
            AccountState::Active,
            JoinEligibility::Eligible,
            &invite,
            alias(),
            fresh_assertion(op(70)),
            policy(),
            at(1001),
        );
        assert_eq!(retry, Ok(MembershipOutcome::AlreadyApplied));
        assert_eq!(membership.generation(), 2);
        assert_eq!(membership.last_event_at(), at(1000));
        // Khác trục: bí danh / ứng viên là xung đột.
        assert_eq!(
            membership.complete_join(
                op(70),
                &lifecycle,
                &current_snapshot,
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite,
                alias2(),
                fresh_assertion(op(70)),
                policy(),
                at(1001),
            ),
            Err(MembershipError::OperationConflict)
        );
        assert_eq!(
            membership.complete_join(
                op(70),
                &lifecycle,
                &current_snapshot,
                other(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite,
                alias(),
                fresh_assertion(op(70)),
                policy(),
                at(1001),
            ),
            Err(MembershipError::OperationConflict)
        );
        // Mất quyền: thiết bị phụ thử lại bị từ chối.
        let mut secondary_snapshot = current_snapshot;
        secondary_snapshot.device = DeviceState::Active(DeviceContext::Secondary);
        assert_eq!(
            membership.complete_join(
                op(70),
                &lifecycle,
                &secondary_snapshot,
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite,
                alias(),
                fresh_assertion(op(70)),
                policy(),
                at(1001),
            ),
            Err(MembershipError::DeviceNotPrimary)
        );
        // Khẳng định cũ (hàng rào tiền tham gia) trình lại bị chặn.
        assert_eq!(
            membership.complete_join(
                op(70),
                &lifecycle,
                &current_snapshot,
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite,
                alias(),
                assertion(op(70)),
                policy(),
                at(1001),
            ),
            Err(MembershipError::AssertionMismatch)
        );
    }

    #[test]
    fn security_poc_revoke_departed_no_second_epoch_rotation() {
        let mut membership = membership_joined();
        let mut lifecycle = lifecycle_open(Some(member()));
        membership
            .revoke_member(
                op(80),
                &lifecycle,
                &owner_snapshot(Some(member())),
                grant(op(80)),
                policy(),
                at(1000),
            )
            .unwrap();
        lifecycle
            .observe_member_departure(
                LifecycleOperationId::from_uuid(Uuid::from_u128(2003)).unwrap(),
                member(),
                at(1000),
            )
            .unwrap();
        assert_eq!(lifecycle.epoch(), epoch(6));
        assert_eq!(lifecycle.policy_version(), PolicyVersion::new(8));
        // Thử lại exact grant tươi cùng UUID: AlreadyApplied, không
        // hiệu ứng, không xoay epoch lần hai (ngoại lệ tiêu hao thứ
        // ba phía tầng gọi: không tiêu hao SensitiveOperationId lại).
        let mut current_snapshot = owner_snapshot(None);
        current_snapshot.epoch = epoch(6);
        current_snapshot.policy_version = PolicyVersion::new(8);
        let retry = membership.revoke_member(
            op(80),
            &lifecycle,
            &current_snapshot,
            grant_at(
                op(80),
                member(),
                ReauthenticationMethod::VaultPassword,
                at(1001),
                at(1101),
                at(1001),
            ),
            policy(),
            at(1001),
        );
        assert_eq!(retry, Ok(MembershipOutcome::AlreadyApplied));
        assert_eq!(membership.generation(), 3);
        assert_eq!(lifecycle.epoch(), epoch(6));
        // Thu hồi người đã rời bằng thao tác mới: từ chối, epoch giữ.
        assert_eq!(
            membership.revoke_member(
                op(81),
                &lifecycle,
                &current_snapshot,
                grant_at(
                    op(81),
                    member(),
                    ReauthenticationMethod::VaultPassword,
                    at(1001),
                    at(1101),
                    at(1001),
                ),
                policy(),
                at(1001),
            ),
            Err(MembershipError::NoCurrentMember)
        );
        assert_eq!(lifecycle.epoch(), epoch(6));
        // Khác phương thức là xung đột fingerprint.
        assert_eq!(
            membership.revoke_member(
                op(80),
                &lifecycle,
                &current_snapshot,
                grant_at(
                    op(80),
                    member(),
                    ReauthenticationMethod::BiometricCurrentSet,
                    at(1001),
                    at(1101),
                    at(1001),
                ),
                policy(),
                at(1001),
            ),
            Err(MembershipError::OperationConflict)
        );
        // Mất quyền hiện tại (RecoveryHold): thử lại bị từ chối.
        let hold_lifecycle = lifecycle_custom(
            phase_recovery(DeleteRequester::Owner, false),
            None,
            false,
            false,
            false,
            false,
            false,
            epoch(6),
            PolicyVersion::new(8),
            Vec::new(),
        );
        assert_eq!(
            membership.revoke_member(
                op(80),
                &hold_lifecycle,
                &current_snapshot,
                grant_at(
                    op(80),
                    member(),
                    ReauthenticationMethod::VaultPassword,
                    at(1001),
                    at(1101),
                    at(1001),
                ),
                policy(),
                at(1001),
            ),
            Err(MembershipError::NotAuthorized)
        );
    }

    #[test]
    fn idempotency_leave_and_system_exact_conflict() {
        // Tự rời rút tệp: thử lại exact, khác lựa chọn/thiết bị xung
        // đột, thiết bị phụ thử lại rút tệp bị từ chối.
        let mut membership = membership_joined();
        let mut lifecycle = lifecycle_open(Some(member()));
        membership
            .leave(
                op(90),
                &lifecycle,
                &member_snapshot(DeviceContext::Primary),
                LeaveChoice::WithdrawOwnItems,
                policy(),
                at(1000),
            )
            .unwrap();
        lifecycle
            .observe_member_departure(
                LifecycleOperationId::from_uuid(Uuid::from_u128(2004)).unwrap(),
                member(),
                at(1000),
            )
            .unwrap();
        let retry_snapshot = snapshot(
            member(),
            device(MEMBER_DEVICE),
            AccountState::Active,
            MembershipState::NotMember,
            DeviceState::Active(DeviceContext::Primary),
            owner(),
            None,
            epoch(6),
            PolicyVersion::new(8),
        );
        assert_eq!(
            membership.leave(
                op(90),
                &lifecycle,
                &retry_snapshot,
                LeaveChoice::WithdrawOwnItems,
                policy(),
                at(1001),
            ),
            Ok(MembershipOutcome::AlreadyApplied)
        );
        assert_eq!(membership.generation(), 3);
        assert_eq!(
            membership.leave(
                op(90),
                &lifecycle,
                &retry_snapshot,
                LeaveChoice::KeepItems,
                policy(),
                at(1001),
            ),
            Err(MembershipError::OperationConflict)
        );
        let mut other_device_snapshot = retry_snapshot;
        other_device_snapshot.device_id = device(OTHER_DEVICE);
        assert_eq!(
            membership.leave(
                op(90),
                &lifecycle,
                &other_device_snapshot,
                LeaveChoice::WithdrawOwnItems,
                policy(),
                at(1001),
            ),
            Err(MembershipError::OperationConflict)
        );
        let mut secondary_snapshot = retry_snapshot;
        secondary_snapshot.device = DeviceState::Active(DeviceContext::Secondary);
        assert_eq!(
            membership.leave(
                op(90),
                &lifecycle,
                &secondary_snapshot,
                LeaveChoice::WithdrawOwnItems,
                policy(),
                at(1001),
            ),
            Err(MembershipError::DeviceNotPrimary)
        );
        let mut inactive_snapshot = retry_snapshot;
        inactive_snapshot.account = AccountState::Inactive;
        assert_eq!(
            membership.leave(
                op(90),
                &lifecycle,
                &inactive_snapshot,
                LeaveChoice::WithdrawOwnItems,
                policy(),
                at(1001),
            ),
            Err(MembershipError::AccountNotActive)
        );

        // Rời hệ thống đóng tài khoản: thử lại exact + xung đột
        // nguyên nhân.
        let cause = SystemDepartureCause::MemberAccountClosed;
        let mut membership = membership_joined();
        let mut lifecycle = lifecycle_open(Some(member()));
        membership
            .observe_system_departure(
                op(91),
                &lifecycle,
                &system_snapshot(cause),
                cause,
                LeaveChoice::KeepItems,
                policy(),
                at(1000),
            )
            .unwrap();
        lifecycle
            .observe_member_departure(
                LifecycleOperationId::from_uuid(Uuid::from_u128(2005)).unwrap(),
                member(),
                at(1000),
            )
            .unwrap();
        let retry_snapshot = snapshot(
            member(),
            device(MEMBER_DEVICE),
            AccountState::Inactive,
            MembershipState::NotMember,
            DeviceState::Revoked,
            owner(),
            None,
            epoch(6),
            PolicyVersion::new(8),
        );
        assert_eq!(
            membership.observe_system_departure(
                op(91),
                &lifecycle,
                &retry_snapshot,
                cause,
                LeaveChoice::KeepItems,
                policy(),
                at(1001),
            ),
            Ok(MembershipOutcome::AlreadyApplied)
        );
        assert_eq!(
            membership.observe_system_departure(
                op(91),
                &lifecycle,
                &retry_snapshot,
                SystemDepartureCause::SpaceDeleted,
                LeaveChoice::KeepItems,
                policy(),
                at(1001),
            ),
            Err(MembershipError::OperationConflict)
        );
    }

    #[test]
    fn integration_join_invite_accepted_and_lifecycle_fence() {
        let mut membership = membership_empty();
        let mut lifecycle = lifecycle_open(None);
        let mut invite = invite_pending();
        let outcome = membership
            .complete_join(
                op(100),
                &lifecycle,
                &owner_snapshot(None),
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite,
                alias(),
                assertion(op(100)),
                policy(),
                at(1000),
            )
            .unwrap();
        assert!(matches!(outcome, MembershipOutcome::Joined { .. }));
        // Hiệu ứng RecordInviteAccepted + ApplyLifecycleMemberJoined
        // cùng giao dịch; hàng rào kết quả epoch nguyên, policy +1.
        invite
            .record_join_outcome(
                JoinOutcomeRecorder::Owner(owner()),
                JoinOutcome::Accepted,
                at(1000),
            )
            .unwrap();
        assert!(matches!(
            invite.state_at(at(1000)),
            InviteState::Consumed {
                outcome: JoinOutcome::Accepted,
                ..
            }
        ));
        let transition = lifecycle
            .observe_member_joined(
                LifecycleOperationId::from_uuid(Uuid::from_u128(2006)).unwrap(),
                member(),
                at(1000),
            )
            .unwrap();
        assert!(matches!(transition, TransitionOutcome::Applied { .. }));
        assert_eq!(lifecycle.member(), Some(member()));
        assert_eq!(lifecycle.epoch(), epoch(5));
        assert_eq!(lifecycle.policy_version(), PolicyVersion::new(8));
    }

    #[test]
    fn integration_departure_epoch_policy_plus_one() {
        for withdraw in [false, true] {
            let mut membership = membership_joined();
            let mut lifecycle = lifecycle_open(Some(member()));
            let choice = if withdraw {
                LeaveChoice::WithdrawOwnItems
            } else {
                LeaveChoice::KeepItems
            };
            membership
                .leave(
                    op(101),
                    &lifecycle,
                    &member_snapshot(DeviceContext::Primary),
                    choice,
                    policy(),
                    at(1000),
                )
                .unwrap();
            lifecycle
                .observe_member_departure(
                    LifecycleOperationId::from_uuid(Uuid::from_u128(2007)).unwrap(),
                    member(),
                    at(1000),
                )
                .unwrap();
            assert_eq!(lifecycle.member(), None);
            assert_eq!(lifecycle.epoch(), epoch(6));
            assert_eq!(lifecycle.policy_version(), PolicyVersion::new(8));
        }
    }

    #[test]
    fn integration_withdraw_own_items_before_lifecycle_departure() {
        let mut membership = membership_joined();
        let mut lifecycle = lifecycle_open(Some(member()));
        let snapshot_value = member_snapshot(DeviceContext::Primary);
        let outcome = membership
            .leave(
                op(102),
                &lifecycle,
                &snapshot_value,
                LeaveChoice::WithdrawOwnItems,
                policy(),
                at(1000),
            )
            .unwrap();
        let MembershipOutcome::Left { effects } = outcome else {
            panic!("expected Left");
        };
        // Rút tệp đứng trước quan sát rời vòng đời.
        assert_eq!(
            effects.first(),
            Some(&MembershipEffect::WithdrawOwnItems { member: member() })
        );
        assert!(matches!(
            effects.get(1),
            Some(MembershipEffect::ApplyLifecycleMemberDeparture { .. })
        ));
        // Rút từng tệp Present của mình trên vòng đời tiền rời.
        let item_id = ItemId::from_uuid(Uuid::from_u128(40)).unwrap();
        let mut item =
            ItemDeletion::new_present(space(), item_id, member(), ByteCount::new(10), at(900));
        let evidence = ItemSensitiveEvidence {
            actor: member(),
            device_id: device(MEMBER_DEVICE),
            space_id: space(),
            item_id,
            operation_id: ItemOperationId::from_uuid(Uuid::from_u128(41)).unwrap(),
            kind: ItemSensitiveKind::WithdrawOwnItemsOnLeave,
            observed_at: at(1000),
            valid_until: at(1100),
        };
        let item_outcome = item
            .request_deletion(
                &lifecycle,
                &snapshot_value,
                evidence.operation_id,
                &evidence,
                ItemDeletionCause::WithdrawOnLeave,
                at(1000),
            )
            .unwrap();
        assert!(matches!(item_outcome, ItemDeletionOutcome::Applied { .. }));
        assert!(!item.is_visible());
        // Rồi mới quan sát rời vòng đời.
        lifecycle
            .observe_member_departure(
                LifecycleOperationId::from_uuid(Uuid::from_u128(2008)).unwrap(),
                member(),
                at(1000),
            )
            .unwrap();
        assert_eq!(lifecycle.epoch(), epoch(6));
        // Sau rời không rút được nữa: thứ tự hiệu ứng là bắt buộc.
        let item2_id = ItemId::from_uuid(Uuid::from_u128(42)).unwrap();
        let mut item2 =
            ItemDeletion::new_present(space(), item2_id, member(), ByteCount::new(10), at(900));
        let evidence2 = ItemSensitiveEvidence {
            item_id: item2_id,
            operation_id: ItemOperationId::from_uuid(Uuid::from_u128(43)).unwrap(),
            ..evidence
        };
        let mut after_snapshot = snapshot_value;
        after_snapshot.expected_member = None;
        after_snapshot.epoch = epoch(6);
        after_snapshot.policy_version = PolicyVersion::new(8);
        after_snapshot.membership = MembershipState::NotMember;
        assert!(
            item2
                .request_deletion(
                    &lifecycle,
                    &after_snapshot,
                    evidence2.operation_id,
                    &evidence2,
                    ItemDeletionCause::WithdrawOnLeave,
                    at(1000),
                )
                .is_err()
        );
        assert!(item2.is_visible());
    }

    #[test]
    fn d3_transfer_commit_must_rebind_invite_slot() {
        // Commit chuyển chủ: thành viên thành chủ, epoch/policy +1.
        let cause = SystemDepartureCause::OwnershipTransferCommitted;
        let mut membership = membership_joined();
        let mut lifecycle = system_lifecycle(cause);
        let mut invite_slot = crate::invite::SpaceInviteSlot::new(space(), owner());
        membership
            .observe_system_departure(
                op(111),
                &lifecycle,
                &system_snapshot(cause),
                cause,
                LeaveChoice::KeepItems,
                policy(),
                at(1000),
            )
            .unwrap();
        let commit_operation = LifecycleOperationId::from_uuid(Uuid::from_u128(2010)).unwrap();
        let commit_evidence = SensitiveOperationEvidence {
            actor: member(),
            device_id: device(MEMBER_DEVICE),
            space_id: space(),
            operation_id: commit_operation,
            kind: SensitiveOperationKind::CommitTransfer,
            observed_at: at(1000),
            valid_until: at(1100),
        };
        let outcome = lifecycle
            .commit_transfer_with_invite(
                &mut invite_slot,
                &member_snapshot(DeviceContext::Primary),
                commit_operation,
                &commit_evidence,
                &CopyVerification::Complete {
                    space_id: space(),
                    transfer_id: transfer().id,
                    total: ByteCount::ZERO,
                    verified: ByteCount::ZERO,
                    destination_still_connected: true,
                    observed_at: at(1000),
                    valid_until: at(1100),
                },
                &RecipientCapacityEvidence {
                    space_id: space(),
                    recipient: member(),
                    used_after: ByteCount::ZERO,
                    limit: ByteCount::new(100),
                    observed_at: at(1000),
                    valid_until: at(1100),
                },
                &RecipientOwnershipEvidence {
                    space_id: space(),
                    recipient: member(),
                    owned_spaces_before_transfer: 0,
                    max_owned_spaces: 1,
                    observed_at: at(1000),
                    valid_until: at(1100),
                },
                at(1000),
            )
            .unwrap();
        assert_eq!(lifecycle.owner(), member());
        assert_eq!(lifecycle.member(), None);
        assert_eq!(lifecycle.epoch(), epoch(6));
        assert_eq!(lifecycle.policy_version(), PolicyVersion::new(8));

        assert_eq!(invite_slot.owner_id(), lifecycle.owner());
        let (transition, terminal, audit) = outcome.into_parts();
        assert!(matches!(transition, TransitionOutcome::Applied { .. }));
        assert!(terminal.is_none() && audit.is_none());
    }

    fn d3_commit_fixture(
        lifecycle: &mut SpaceLifecycle,
        invite_slot: &mut crate::invite::SpaceInviteSlot,
        snapshot: &LifecycleSnapshot,
        connected: bool,
    ) -> Result<
        crate::lifecycle::OwnershipTransferWithInviteOutcome,
        crate::lifecycle::LifecycleError,
    > {
        let commit_operation = LifecycleOperationId::from_uuid(Uuid::from_u128(2010)).unwrap();
        let commit_evidence = SensitiveOperationEvidence {
            actor: member(),
            device_id: device(MEMBER_DEVICE),
            space_id: space(),
            operation_id: commit_operation,
            kind: SensitiveOperationKind::CommitTransfer,
            observed_at: at(1000),
            valid_until: at(1100),
        };
        lifecycle.commit_transfer_with_invite(
            invite_slot,
            snapshot,
            commit_operation,
            &commit_evidence,
            &CopyVerification::Complete {
                space_id: space(),
                transfer_id: transfer().id,
                total: ByteCount::ZERO,
                verified: ByteCount::ZERO,
                destination_still_connected: connected,
                observed_at: at(1000),
                valid_until: at(1100),
            },
            &RecipientCapacityEvidence {
                space_id: space(),
                recipient: member(),
                used_after: ByteCount::ZERO,
                limit: ByteCount::new(100),
                observed_at: at(1000),
                valid_until: at(1100),
            },
            &RecipientOwnershipEvidence {
                space_id: space(),
                recipient: member(),
                owned_spaces_before_transfer: 0,
                max_owned_spaces: 1,
                observed_at: at(1000),
                valid_until: at(1100),
            },
            at(1000),
        )
    }

    fn d3_invite_slot(
        state: InviteState,
        expiry: i64,
        created: i64,
    ) -> crate::invite::SpaceInviteSlot {
        crate::invite::SpaceInviteSlot::from_record(
            space(),
            owner(),
            Some(InviteRecord {
                id: invite_id(),
                space_id: space(),
                owner_id: owner(),
                created_at: at(created),
                expires_at: at(expiry),
                consumed_at: matches!(state, InviteState::Consumed { .. }).then_some(at(created)),
                state,
            }),
        )
        .unwrap()
    }

    #[test]
    fn d3_transfer_invite_terminal_matrix_and_new_owner() {
        use crate::invite::OwnershipTransferInviteAuditKind::{
            ActiveCancelledOnOwnershipTransfer, PendingRejectedOnOwnershipTransfer,
        };
        let consumed = |outcome| InviteState::Consumed {
            by: member(),
            attempt: attempt_id(),
            outcome,
        };
        let cases = [
            (
                InviteState::Active,
                2000,
                InviteState::Cancelled,
                Some(ActiveCancelledOnOwnershipTransfer),
            ),
            (InviteState::Active, 1000, InviteState::Expired, None),
            (
                consumed(JoinOutcome::Pending),
                2000,
                consumed(JoinOutcome::Rejected),
                Some(PendingRejectedOnOwnershipTransfer),
            ),
            (
                consumed(JoinOutcome::Accepted),
                2000,
                consumed(JoinOutcome::Accepted),
                None,
            ),
            (
                consumed(JoinOutcome::Rejected),
                2000,
                consumed(JoinOutcome::Rejected),
                None,
            ),
            (
                consumed(JoinOutcome::VerificationFailed),
                2000,
                consumed(JoinOutcome::VerificationFailed),
                None,
            ),
            (InviteState::Cancelled, 2000, InviteState::Cancelled, None),
            (InviteState::Superseded, 2000, InviteState::Superseded, None),
            (InviteState::Expired, 1000, InviteState::Expired, None),
        ];
        for (initial, expiry, expected, expected_audit) in cases {
            let mut lifecycle = system_lifecycle(SystemDepartureCause::OwnershipTransferCommitted);
            let mut slot = d3_invite_slot(initial, expiry, 800);
            let (transition, terminal, audit) = d3_commit_fixture(
                &mut lifecycle,
                &mut slot,
                &member_snapshot(DeviceContext::Primary),
                true,
            )
            .unwrap()
            .into_parts();
            assert!(matches!(transition, TransitionOutcome::Applied { .. }));
            let terminal = terminal.unwrap();
            assert_eq!(terminal.owner_id(), owner());
            assert_eq!(terminal.id(), invite_id());
            assert_eq!(terminal.space_id(), space());
            assert_eq!(terminal.state_at(at(1000)), expected);
            assert_eq!(
                terminal.to_record().state,
                expected,
                "persist terminal, including time-derived expiry"
            );
            assert_eq!(audit, expected_audit);
            assert_eq!(slot.owner_id(), member());
            assert_eq!(lifecycle.owner(), member());
            assert_eq!(lifecycle.epoch(), epoch(6));
            assert_eq!(lifecycle.policy_version(), PolicyVersion::new(8));
            assert!(slot.current().is_none());
            assert!(crate::invite::SpaceInviteSlot::from_record(space(), member(), None).is_ok());
            assert!(
                crate::invite::SpaceInviteSlot::from_record(
                    space(),
                    member(),
                    Some(terminal.to_record())
                )
                .is_err(),
                "historical invite must not be relabelled as new owner"
            );
            let context = SpaceJoinContext {
                status: SpaceStatus::DraftOrInvited,
                participant_count: 1,
            };
            let next_id = InviteId::new();
            assert_eq!(
                slot.issue_new(
                    owner(),
                    next_id,
                    at(1010),
                    InviteDeadlineMode::FromJoin,
                    context,
                    at(1010)
                ),
                Err(crate::invite::InviteError::NotOwner)
            );
            slot.issue_new(
                member(),
                next_id,
                at(1010),
                InviteDeadlineMode::FromJoin,
                context,
                at(1010),
            )
            .unwrap();
            assert_eq!(slot.current().unwrap().owner_id(), member());
            assert_eq!(slot.current().unwrap().id(), next_id);
            let record = slot.current().unwrap().to_record();
            assert!(
                crate::invite::SpaceInviteSlot::from_record(space(), member(), Some(record))
                    .is_ok()
            );
        }
    }

    #[test]
    fn d3_transfer_failures_leave_both_aggregates_intact() {
        use crate::invite::SpaceInviteSlot;
        let slots = [
            SpaceInviteSlot::new(SpaceId::new(), owner()),
            SpaceInviteSlot::new(space(), other()),
            d3_invite_slot(InviteState::Active, 2000, 1001),
            d3_invite_slot(
                InviteState::Consumed {
                    by: member(),
                    attempt: attempt_id(),
                    outcome: JoinOutcome::Pending,
                },
                2000,
                800,
            ),
        ];
        for (index, mut slot) in slots.into_iter().enumerate() {
            let mut lifecycle = system_lifecycle(SystemDepartureCause::OwnershipTransferCommitted);
            let before = (
                lifecycle.owner(),
                lifecycle.member(),
                lifecycle.epoch(),
                lifecycle.policy_version(),
                lifecycle.generation(),
                lifecycle.phase(),
                lifecycle.last_event_at(),
                lifecycle.to_record().last_operation(),
            );
            let invite_before = (
                slot.space_id(),
                slot.owner_id(),
                slot.current().map(Invite::to_record),
            );
            assert!(
                d3_commit_fixture(
                    &mut lifecycle,
                    &mut slot,
                    &member_snapshot(DeviceContext::Primary),
                    index != 3
                )
                .is_err()
            );
            assert_eq!(
                (
                    lifecycle.owner(),
                    lifecycle.member(),
                    lifecycle.epoch(),
                    lifecycle.policy_version(),
                    lifecycle.generation(),
                    lifecycle.phase(),
                    lifecycle.last_event_at(),
                    lifecycle.to_record().last_operation()
                ),
                before
            );
            assert_eq!(
                (
                    slot.space_id(),
                    slot.owner_id(),
                    slot.current().map(Invite::to_record)
                ),
                invite_before
            );
        }
    }

    #[test]
    fn d3_transfer_exact_retry_preserves_new_owner_invite() {
        let mut lifecycle = system_lifecycle(SystemDepartureCause::OwnershipTransferCommitted);
        let mut slot = d3_invite_slot(InviteState::Active, 2000, 800);
        let first = d3_commit_fixture(
            &mut lifecycle,
            &mut slot,
            &member_snapshot(DeviceContext::Primary),
            true,
        )
        .unwrap();
        assert!(matches!(
            first.transition(),
            TransitionOutcome::Applied { .. }
        ));
        let context = SpaceJoinContext {
            status: SpaceStatus::DraftOrInvited,
            participant_count: 1,
        };
        let new_invite = InviteId::new();
        slot.issue_new(
            member(),
            new_invite,
            at(1000),
            InviteDeadlineMode::FromJoin,
            context,
            at(1000),
        )
        .unwrap();
        let before = slot.current().unwrap().to_record();
        let generation = lifecycle.generation();
        let mut retry = member_snapshot(DeviceContext::Primary);
        retry.expected_owner = member();
        retry.expected_member = None;
        retry.membership = MembershipState::Active(Role::Owner);
        retry.epoch = lifecycle.epoch();
        retry.policy_version = lifecycle.policy_version();
        let (transition, terminal, audit) =
            d3_commit_fixture(&mut lifecycle, &mut slot, &retry, true)
                .unwrap()
                .into_parts();
        assert_eq!(transition, TransitionOutcome::AlreadyApplied);
        assert!(terminal.is_none() && audit.is_none());
        assert_eq!(slot.current().unwrap().to_record(), before);
        assert_eq!(lifecycle.generation(), generation);
    }

    #[test]
    fn integration_system_recover_commit_and_space_deleted() {
        // Khôi phục sau yêu cầu xóa của thành viên.
        let cause = SystemDepartureCause::SpaceRecoveredAfterDeletion;
        let mut membership = membership_joined();
        let mut lifecycle = system_lifecycle(cause);
        membership
            .observe_system_departure(
                op(110),
                &lifecycle,
                &system_snapshot(cause),
                cause,
                LeaveChoice::KeepItems,
                policy(),
                at(1000),
            )
            .unwrap();
        let recover_evidence = SensitiveOperationEvidence {
            actor: owner(),
            device_id: device(OWNER_DEVICE),
            space_id: space(),
            operation_id: LifecycleOperationId::from_uuid(Uuid::from_u128(2009)).unwrap(),
            kind: SensitiveOperationKind::Recover,
            observed_at: at(1000),
            valid_until: at(1100),
        };
        lifecycle
            .recover(
                &owner_snapshot(Some(member())),
                recover_evidence.operation_id,
                &recover_evidence,
                at(1000),
            )
            .unwrap();
        assert_eq!(lifecycle.member(), None);
        assert_eq!(lifecycle.epoch(), epoch(6));
        assert_eq!(lifecycle.policy_version(), PolicyVersion::new(8));

        // Commit chuyển chủ: thành viên thành chủ, epoch/policy +1.
        let cause = SystemDepartureCause::OwnershipTransferCommitted;
        let mut membership = membership_joined();
        let mut lifecycle = system_lifecycle(cause);
        membership
            .observe_system_departure(
                op(111),
                &lifecycle,
                &system_snapshot(cause),
                cause,
                LeaveChoice::KeepItems,
                policy(),
                at(1000),
            )
            .unwrap();
        let commit_operation = LifecycleOperationId::from_uuid(Uuid::from_u128(2010)).unwrap();
        let commit_evidence = SensitiveOperationEvidence {
            actor: member(),
            device_id: device(MEMBER_DEVICE),
            space_id: space(),
            operation_id: commit_operation,
            kind: SensitiveOperationKind::CommitTransfer,
            observed_at: at(1000),
            valid_until: at(1100),
        };
        let mut slot = crate::invite::SpaceInviteSlot::new(space(), owner());
        let transfer_outcome = lifecycle
            .commit_transfer_with_invite(
                &mut slot,
                &member_snapshot(DeviceContext::Primary),
                commit_operation,
                &commit_evidence,
                &CopyVerification::Complete {
                    space_id: space(),
                    transfer_id: transfer().id,
                    total: ByteCount::ZERO,
                    verified: ByteCount::ZERO,
                    destination_still_connected: true,
                    observed_at: at(1000),
                    valid_until: at(1100),
                },
                &RecipientCapacityEvidence {
                    space_id: space(),
                    recipient: member(),
                    used_after: ByteCount::ZERO,
                    limit: ByteCount::new(100),
                    observed_at: at(1000),
                    valid_until: at(1100),
                },
                &RecipientOwnershipEvidence {
                    space_id: space(),
                    recipient: member(),
                    owned_spaces_before_transfer: 0,
                    max_owned_spaces: 1,
                    observed_at: at(1000),
                    valid_until: at(1100),
                },
                at(1000),
            )
            .unwrap();
        assert_eq!(lifecycle.owner(), member());
        assert_eq!(lifecycle.member(), None);
        assert_eq!(lifecycle.epoch(), epoch(6));
        assert_eq!(lifecycle.policy_version(), PolicyVersion::new(8));
        assert_eq!(slot.owner_id(), lifecycle.owner());
        assert!(matches!(
            transfer_outcome.transition(),
            TransitionOutcome::Applied { .. }
        ));

        // Space sắp Deleted: quan sát rời rồi xác nhận xóa provider.
        let cause = SystemDepartureCause::SpaceDeleted;
        let mut membership = membership_joined();
        let mut lifecycle = system_lifecycle(cause);
        membership
            .observe_system_departure(
                op(112),
                &lifecycle,
                &system_snapshot(cause),
                cause,
                LeaveChoice::KeepItems,
                policy(),
                at(1000),
            )
            .unwrap();
        lifecycle
            .observe_member_departure(
                LifecycleOperationId::from_uuid(Uuid::from_u128(2011)).unwrap(),
                member(),
                at(1000),
            )
            .unwrap();
        assert_eq!(lifecycle.epoch(), epoch(6));
        assert_eq!(lifecycle.policy_version(), PolicyVersion::new(8));
        lifecycle
            .confirm_provider_deletion(
                &ProviderDeletionEvidence {
                    space_id: space(),
                    total: ByteCount::ZERO,
                    deleted: ByteCount::ZERO,
                    outcome: ProviderDeletionOutcome::Complete,
                    observed_at: at(1000),
                    valid_until: at(1100),
                },
                at(1000),
            )
            .unwrap();
        assert!(matches!(lifecycle.phase(), LifecyclePhase::Deleted { .. }));
    }

    #[test]
    fn idempotency_system_space_deleted_retry_after_provider_confirm() {
        let cause = SystemDepartureCause::SpaceDeleted;
        let mut membership = membership_joined();
        let mut lifecycle = system_lifecycle(cause);
        membership
            .observe_system_departure(
                op(115),
                &lifecycle,
                &system_snapshot(cause),
                cause,
                LeaveChoice::KeepItems,
                policy(),
                at(1000),
            )
            .unwrap();
        lifecycle
            .observe_member_departure(
                LifecycleOperationId::from_uuid(Uuid::from_u128(2012)).unwrap(),
                member(),
                at(1000),
            )
            .unwrap();
        lifecycle
            .confirm_provider_deletion(
                &ProviderDeletionEvidence {
                    space_id: space(),
                    total: ByteCount::ZERO,
                    deleted: ByteCount::ZERO,
                    outcome: ProviderDeletionOutcome::Complete,
                    observed_at: at(1000),
                    valid_until: at(1100),
                },
                at(1000),
            )
            .unwrap();
        // Hàng rào cuối: epoch 6, policy 9 (rời +1/+1, xác nhận xóa
        // policy +1 nữa).
        assert_eq!(lifecycle.epoch(), epoch(6));
        assert_eq!(lifecycle.policy_version(), PolicyVersion::new(9));
        let retry_snapshot = snapshot(
            member(),
            device(MEMBER_DEVICE),
            AccountState::Active,
            MembershipState::NotMember,
            DeviceState::Active(DeviceContext::Secondary),
            owner(),
            None,
            epoch(6),
            PolicyVersion::new(9),
        );
        assert_eq!(
            membership.observe_system_departure(
                op(115),
                &lifecycle,
                &retry_snapshot,
                cause,
                LeaveChoice::KeepItems,
                policy(),
                at(1001),
            ),
            Ok(MembershipOutcome::AlreadyApplied)
        );
        assert_eq!(membership.generation(), 3);
    }

    fn departed_record(generation: u64) -> SpaceMembershipRecord {
        SpaceMembershipRecord::from_storage(
            space(),
            None,
            Some(LastDeparture {
                account: member(),
                alias: alias(),
                invite_id: invite_id(),
                join_attempt_id: attempt_id(),
                cause: DepartureCause::Revoked,
                departed_at: at(1000),
            }),
            generation,
            at(1000),
            Some(MembershipLastOperation {
                id: op(120),
                fingerprint: MembershipOperationFingerprint::Revoke {
                    owner: owner(),
                    owner_device_id: device(OWNER_DEVICE),
                    member: member(),
                    invite_id: invite_id(),
                    join_attempt_id: attempt_id(),
                    alias: alias(),
                    method: ReauthenticationMethod::VaultPassword,
                    base_epoch: epoch(5),
                    base_policy_version: PolicyVersion::new(7),
                    expected_epoch: epoch(6),
                    expected_policy_version: PolicyVersion::new(8),
                },
                outcome: MembershipRecordedOutcome::Revoked,
                recorded_at: at(1000),
            }),
        )
    }

    fn departed_binding() -> ExpectedMembershipBinding {
        ExpectedMembershipBinding {
            space_id: space(),
            owner: owner(),
            current_member: None,
            epoch: epoch(6),
            policy_version: PolicyVersion::new(8),
        }
    }

    #[test]
    fn rehydrate_minimum_generation_and_floor_only() {
        // Genesis đúng 1, đang có thành viên tối thiểu 2, đã rời tối
        // thiểu 3; generation lớn hơn sàn được chấp nhận (chỉ chứng
        // minh sàn đếm, không chứng minh toàn bộ lịch sử).
        let genesis = SpaceMembership::rehydrate(
            SpaceMembershipRecord::from_storage(space(), None, None, 1, at(900), None),
            &ExpectedMembershipBinding {
                space_id: space(),
                owner: owner(),
                current_member: None,
                epoch: epoch(1),
                policy_version: PolicyVersion::new(1),
            },
        )
        .unwrap();
        assert_eq!(genesis.generation(), 1);
        assert_eq!(membership_joined().generation(), 2);
        let departed = SpaceMembership::rehydrate(departed_record(3), &departed_binding()).unwrap();
        assert_eq!(departed.generation(), 3);
        let departed_high =
            SpaceMembership::rehydrate(departed_record(99), &departed_binding()).unwrap();
        assert_eq!(departed_high.generation(), 99);
        // Hàng rào hiện tại đã tiến qua kỳ vọng thao tác cuối (đổi
        // cấu hình/xoay epoch) vẫn dựng lại được.
        let mut advanced = departed_binding();
        advanced.epoch = epoch(9);
        advanced.policy_version = PolicyVersion::new(20);
        assert!(SpaceMembership::rehydrate(departed_record(3), &advanced).is_ok());
    }

    #[test]
    fn rehydrate_corrupt_record_matrix() {
        // Hàng rào lệch.
        for binding in [
            ExpectedMembershipBinding {
                space_id: SpaceId::from_uuid(Uuid::from_u128(99)).unwrap(),
                ..departed_binding()
            },
            ExpectedMembershipBinding {
                current_member: Some(member()),
                ..departed_binding()
            },
            ExpectedMembershipBinding {
                policy_version: PolicyVersion::new(0),
                ..departed_binding()
            },
        ] {
            assert_eq!(
                SpaceMembership::rehydrate(departed_record(3), &binding).err(),
                Some(MembershipError::SnapshotMismatch)
            );
        }
        // Sàn generation / hình dạng bất khả thi / hàng rào thấp hơn
        // kỳ vọng / chủ lệch fingerprint.
        assert_eq!(
            SpaceMembership::rehydrate(departed_record(2), &departed_binding()).err(),
            Some(MembershipError::InvalidRecord)
        );
        let mut low_epoch = departed_binding();
        low_epoch.epoch = epoch(5);
        assert_eq!(
            SpaceMembership::rehydrate(departed_record(3), &low_epoch).err(),
            Some(MembershipError::InvalidRecord)
        );
        let mut low_policy = departed_binding();
        low_policy.policy_version = PolicyVersion::new(7);
        assert_eq!(
            SpaceMembership::rehydrate(departed_record(3), &low_policy).err(),
            Some(MembershipError::InvalidRecord)
        );
        let mut wrong_owner = departed_binding();
        wrong_owner.owner = other();
        assert_eq!(
            SpaceMembership::rehydrate(departed_record(3), &wrong_owner).err(),
            Some(MembershipError::InvalidRecord)
        );
        // Genesis generation khác 1 / có thao tác cuối mà rỗng.
        assert_eq!(
            SpaceMembership::rehydrate(
                SpaceMembershipRecord::from_storage(space(), None, None, 2, at(900), None),
                &ExpectedMembershipBinding {
                    space_id: space(),
                    owner: owner(),
                    current_member: None,
                    epoch: epoch(1),
                    policy_version: PolicyVersion::new(1),
                },
            )
            .err(),
            Some(MembershipError::InvalidRecord)
        );
        // Đang có thành viên nhưng thao tác cuối là lần rời; đã rời
        // nhưng thao tác cuối là tham gia; fingerprint hàng rào sai;
        // kết cục lệch loại; mốc ghi lệch.
        let current = CurrentMember {
            account: member(),
            joined_at: at(900),
            alias: alias(),
            invite_id: invite_id(),
            join_attempt_id: attempt_id(),
        };
        let binding = ExpectedMembershipBinding {
            space_id: space(),
            owner: owner(),
            current_member: Some(member()),
            epoch: epoch(5),
            policy_version: PolicyVersion::new(7),
        };
        let revoke_last = MembershipLastOperation {
            id: op(121),
            fingerprint: MembershipOperationFingerprint::Revoke {
                owner: owner(),
                owner_device_id: device(OWNER_DEVICE),
                member: member(),
                invite_id: invite_id(),
                join_attempt_id: attempt_id(),
                alias: alias(),
                method: ReauthenticationMethod::VaultPassword,
                base_epoch: epoch(4),
                base_policy_version: PolicyVersion::new(6),
                expected_epoch: epoch(5),
                expected_policy_version: PolicyVersion::new(7),
            },
            outcome: MembershipRecordedOutcome::Revoked,
            recorded_at: at(900),
        };
        assert_eq!(
            SpaceMembership::rehydrate(
                SpaceMembershipRecord::from_storage(
                    space(),
                    Some(current),
                    None,
                    2,
                    at(900),
                    Some(revoke_last),
                ),
                &binding,
            )
            .err(),
            Some(MembershipError::InvalidRecord)
        );
        for (fingerprint, outcome, recorded_at) in [
            (
                MembershipOperationFingerprint::Join {
                    owner: owner(),
                    owner_device_id: device(OWNER_DEVICE),
                    member: member(),
                    invite_id: invite_id(),
                    join_attempt_id: attempt_id(),
                    alias: alias(),
                    base_epoch: epoch(5),
                    base_policy_version: PolicyVersion::new(6),
                    expected_epoch: epoch(6),
                    expected_policy_version: PolicyVersion::new(7),
                },
                MembershipRecordedOutcome::Joined,
                at(900),
            ),
            (
                join_fingerprint(),
                MembershipRecordedOutcome::Revoked,
                at(900),
            ),
            (
                join_fingerprint(),
                MembershipRecordedOutcome::Joined,
                at(899),
            ),
        ] {
            assert_eq!(
                SpaceMembership::rehydrate(
                    SpaceMembershipRecord::from_storage(
                        space(),
                        Some(current),
                        None,
                        2,
                        at(900),
                        Some(MembershipLastOperation {
                            id: op(122),
                            fingerprint,
                            outcome,
                            recorded_at,
                        }),
                    ),
                    &binding,
                )
                .err(),
                Some(MembershipError::InvalidRecord)
            );
        }
        // joined_at lệch recorded_at; bí danh/lời mời trùng lần rời
        // gần nhất cùng tài khoản; chủ trùng thành viên hiện tại.
        let mut wrong_joined = current;
        wrong_joined.joined_at = at(899);
        assert_eq!(
            SpaceMembership::rehydrate(
                SpaceMembershipRecord::from_storage(
                    space(),
                    Some(wrong_joined),
                    None,
                    2,
                    at(900),
                    Some(MembershipLastOperation {
                        id: op(123),
                        fingerprint: join_fingerprint(),
                        outcome: MembershipRecordedOutcome::Joined,
                        recorded_at: at(900),
                    }),
                ),
                &binding,
            )
            .err(),
            Some(MembershipError::InvalidRecord)
        );
        assert_eq!(
            SpaceMembership::rehydrate(
                SpaceMembershipRecord::from_storage(
                    space(),
                    Some(current),
                    Some(LastDeparture {
                        account: member(),
                        alias: alias(),
                        invite_id: InviteId::from_uuid(Uuid::from_u128(INVITE2)).unwrap(),
                        join_attempt_id: JoinAttemptId::from_uuid(Uuid::from_u128(ATTEMPT2))
                            .unwrap(),
                        cause: DepartureCause::LeftKeepItems,
                        departed_at: at(850),
                    }),
                    4,
                    at(900),
                    Some(MembershipLastOperation {
                        id: op(124),
                        fingerprint: join_fingerprint(),
                        outcome: MembershipRecordedOutcome::Joined,
                        recorded_at: at(900),
                    }),
                ),
                &binding,
            )
            .err(),
            Some(MembershipError::InvalidRecord)
        );
        let mut owner_is_member = binding;
        owner_is_member.owner = member();
        assert_eq!(
            SpaceMembership::rehydrate(
                SpaceMembershipRecord::from_storage(
                    space(),
                    Some(current),
                    None,
                    2,
                    at(900),
                    Some(MembershipLastOperation {
                        id: op(125),
                        fingerprint: join_fingerprint(),
                        outcome: MembershipRecordedOutcome::Joined,
                        recorded_at: at(900),
                    }),
                ),
                &owner_is_member,
            )
            .err(),
            Some(MembershipError::InvalidRecord)
        );
    }

    #[test]
    fn overflow_and_clock_rollback_fail_closed() {
        // generation MAX: thu hồi tràn, không đổi trạng thái.
        let record = SpaceMembershipRecord::from_storage(
            space(),
            Some(CurrentMember {
                account: member(),
                joined_at: at(900),
                alias: alias(),
                invite_id: invite_id(),
                join_attempt_id: attempt_id(),
            }),
            None,
            u64::MAX,
            at(900),
            Some(MembershipLastOperation {
                id: op(1),
                fingerprint: join_fingerprint(),
                outcome: MembershipRecordedOutcome::Joined,
                recorded_at: at(900),
            }),
        );
        let mut membership = SpaceMembership::rehydrate(
            record,
            &ExpectedMembershipBinding {
                space_id: space(),
                owner: owner(),
                current_member: Some(member()),
                epoch: epoch(5),
                policy_version: PolicyVersion::new(7),
            },
        )
        .unwrap();
        let lifecycle = lifecycle_open(Some(member()));
        assert_eq!(
            membership.revoke_member(
                op(130),
                &lifecycle,
                &owner_snapshot(Some(member())),
                grant(op(130)),
                policy(),
                at(1000),
            ),
            Err(MembershipError::Overflow)
        );
        assert_eq!(
            membership.current_member().map(|c| c.account),
            Some(member())
        );

        // epoch MAX khi rời và policy MAX khi tham gia đều tràn
        // checked trước ghi.
        let mut membership = membership_joined();
        let lifecycle = lifecycle_custom(
            LifecyclePhase::Open,
            Some(member()),
            false,
            false,
            false,
            false,
            false,
            epoch(u32::MAX),
            PolicyVersion::new(7),
            Vec::new(),
        );
        let mut snapshot_value = owner_snapshot(Some(member()));
        snapshot_value.epoch = epoch(u32::MAX);
        assert_eq!(
            membership.revoke_member(
                op(131),
                &lifecycle,
                &snapshot_value,
                grant(op(131)),
                policy(),
                at(1000),
            ),
            Err(MembershipError::Overflow)
        );
        let mut membership = membership_empty();
        let lifecycle = lifecycle_custom(
            LifecyclePhase::Open,
            None,
            false,
            false,
            false,
            false,
            false,
            epoch(5),
            PolicyVersion::new(u64::MAX),
            Vec::new(),
        );
        let mut snapshot_value = owner_snapshot(None);
        snapshot_value.policy_version = PolicyVersion::new(u64::MAX);
        assert_eq!(
            membership.complete_join(
                op(132),
                &lifecycle,
                &snapshot_value,
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite_pending(),
                alias(),
                assertion_custom(
                    space(),
                    owner(),
                    device(OWNER_DEVICE),
                    member(),
                    invite_id(),
                    attempt_id(),
                    epoch(5),
                    PolicyVersion::new(u64::MAX),
                    op(132),
                    at(1000),
                    at(1100),
                ),
                policy(),
                at(1000),
            ),
            Err(MembershipError::Overflow)
        );
        assert_eq!(membership.current_member(), None);

        // Clock rollback so với mốc tư cách thành viên và vòng đời.
        let mut membership = membership_joined();
        let lifecycle = lifecycle_open(Some(member()));
        assert_eq!(
            membership.leave(
                op(133),
                &lifecycle,
                &member_snapshot(DeviceContext::Primary),
                LeaveChoice::KeepItems,
                policy(),
                at(899),
            ),
            Err(MembershipError::ClockRollback)
        );
        let mut membership = SpaceMembership::create(space(), at(800));
        assert_eq!(
            membership.complete_join(
                op(134),
                &lifecycle_open(None),
                &owner_snapshot(None),
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite_pending(),
                alias(),
                assertion_custom(
                    space(),
                    owner(),
                    device(OWNER_DEVICE),
                    member(),
                    invite_id(),
                    attempt_id(),
                    epoch(5),
                    PolicyVersion::new(7),
                    op(134),
                    at(899),
                    at(999),
                ),
                policy(),
                at(899),
            ),
            Err(MembershipError::ClockRollback)
        );
    }

    #[test]
    fn public_code_and_debug_redacted_for_every_public_type() {
        // Mọi biến thể lỗi: public_code/Display/Debug generic duy
        // nhất, không lộ lý do nội bộ.
        for error in [
            MembershipError::InvalidPolicy,
            MembershipError::ClockRollback,
            MembershipError::OperationConflict,
            MembershipError::SnapshotMismatch,
            MembershipError::AccountNotActive,
            MembershipError::AccountStateUnknown,
            MembershipError::CandidateNotActive,
            MembershipError::CandidateStateUnknown,
            MembershipError::NotAuthorized,
            MembershipError::DeviceUnavailable,
            MembershipError::DeviceUnknown,
            MembershipError::DeviceNotPrimary,
            MembershipError::MemberAlreadyPresent,
            MembershipError::NoCurrentMember,
            MembershipError::MemberMismatch,
            MembershipError::InvalidPhase,
            MembershipError::SecurityLocked,
            MembershipError::CloudLocked,
            MembershipError::OverLimit,
            MembershipError::ExpiredAwaitingRenewal,
            MembershipError::PendingSourceDeletion,
            MembershipError::JoinLimitReached,
            MembershipError::CandidateIsOwner,
            MembershipError::InviteMismatch,
            MembershipError::InviteNotPending,
            MembershipError::AliasReused,
            MembershipError::AssertionMismatch,
            MembershipError::AssertionWindowTooLong,
            MembershipError::AssertionOutsideValidityWindow,
            MembershipError::GrantMismatch,
            MembershipError::ObligationsMismatch,
            MembershipError::GrantMethodNotAllowed,
            MembershipError::GrantWindowTooLong,
            MembershipError::GrantOutsideValidityWindow,
            MembershipError::Overflow,
            MembershipError::InvalidRecord,
            MembershipError::AccountRestricted,
            MembershipError::RestrictionUnknown,
        ] {
            assert_eq!(error.public_code(), "space.membership_not_available");
            assert_eq!(error.to_string(), "space membership not available");
            assert_eq!(format!("{error:?}"), "MembershipError(..)");
        }
        let membership = membership_joined();
        assert_eq!(format!("{membership:?}"), "SpaceMembership(..)");
        assert_eq!(
            format!("{:?}", membership.to_record()),
            "SpaceMembershipRecord(..)"
        );
        assert_eq!(
            format!("{:?}", assertion(op(140))),
            "VerifiedMemberKeyProvisionAssertion(..)"
        );
        assert_eq!(format!("{:?}", policy()), "MembershipPolicy(..)");
        for choice in [LeaveChoice::KeepItems, LeaveChoice::WithdrawOwnItems] {
            assert_eq!(format!("{choice:?}"), "LeaveChoice(..)");
        }
        for cause in [
            SystemDepartureCause::SpaceRecoveredAfterDeletion,
            SystemDepartureCause::OwnershipTransferCommitted,
            SystemDepartureCause::MemberAccountClosed,
            SystemDepartureCause::SpaceDeleted,
        ] {
            assert_eq!(format!("{cause:?}"), "SystemDepartureCause(..)");
            assert_eq!(
                format!("{:?}", DepartureCause::System(cause)),
                "DepartureCause(..)"
            );
        }
        for cause in [
            DepartureCause::Revoked,
            DepartureCause::LeftKeepItems,
            DepartureCause::LeftWithdrawOwnItems,
        ] {
            assert_eq!(format!("{cause:?}"), "DepartureCause(..)");
        }
        assert_eq!(
            format!("{:?}", membership.current_member().unwrap()),
            "CurrentMember(..)"
        );
        assert_eq!(
            format!(
                "{:?}",
                LastDeparture {
                    account: member(),
                    alias: alias(),
                    invite_id: invite_id(),
                    join_attempt_id: attempt_id(),
                    cause: DepartureCause::Revoked,
                    departed_at: at(1000),
                }
            ),
            "LastDeparture(..)"
        );
        for effect in [
            MembershipEffect::RecordInviteAccepted {
                invite_id: invite_id(),
                join_attempt_id: attempt_id(),
                member: member(),
            },
            MembershipEffect::ApplyLifecycleMemberJoined {
                member: member(),
                joined_at: at(1000),
                expected_epoch: epoch(5),
                expected_policy_version: PolicyVersion::new(8),
            },
            MembershipEffect::ConsumeJoinedSpaceSlot { member: member() },
            MembershipEffect::AssignWatermarkAlias {
                member: member(),
                alias: alias(),
            },
            MembershipEffect::WithdrawOwnItems { member: member() },
            MembershipEffect::ApplyLifecycleMemberDeparture {
                member: member(),
                expected_epoch: epoch(6),
                expected_policy_version: PolicyVersion::new(8),
            },
            MembershipEffect::ReleaseJoinedSpaceSlot { member: member() },
            MembershipEffect::RetireWatermarkAlias {
                member: member(),
                alias: alias(),
            },
            MembershipEffect::InvalidateMemberKeyBinding {
                member: member(),
                epoch: epoch(5),
            },
        ] {
            assert_eq!(format!("{effect:?}"), "MembershipEffect(..)");
        }
        for outcome in [
            MembershipOutcome::Joined {
                effects: Vec::new(),
            },
            MembershipOutcome::Revoked {
                effects: Vec::new(),
            },
            MembershipOutcome::Left {
                effects: Vec::new(),
            },
            MembershipOutcome::SystemDepartureRecorded {
                effects: Vec::new(),
            },
            MembershipOutcome::AlreadyApplied,
        ] {
            assert_eq!(format!("{outcome:?}"), "MembershipOutcome(..)");
        }
        for recorded in [
            MembershipRecordedOutcome::Joined,
            MembershipRecordedOutcome::Revoked,
            MembershipRecordedOutcome::Left,
            MembershipRecordedOutcome::SystemDepartureRecorded,
        ] {
            assert_eq!(format!("{recorded:?}"), "MembershipRecordedOutcome(..)");
        }
        assert_eq!(
            format!("{:?}", join_fingerprint()),
            "MembershipOperationFingerprint(..)"
        );
        for fingerprint in [
            MembershipOperationFingerprint::Revoke {
                owner: owner(),
                owner_device_id: device(OWNER_DEVICE),
                member: member(),
                invite_id: invite_id(),
                join_attempt_id: attempt_id(),
                alias: alias(),
                method: ReauthenticationMethod::VaultPassword,
                base_epoch: epoch(5),
                base_policy_version: PolicyVersion::new(7),
                expected_epoch: epoch(6),
                expected_policy_version: PolicyVersion::new(8),
            },
            MembershipOperationFingerprint::Leave {
                owner: owner(),
                member: member(),
                member_device_id: device(MEMBER_DEVICE),
                choice: LeaveChoice::WithdrawOwnItems,
                invite_id: invite_id(),
                join_attempt_id: attempt_id(),
                alias: alias(),
                base_epoch: epoch(5),
                base_policy_version: PolicyVersion::new(7),
                expected_epoch: epoch(6),
                expected_policy_version: PolicyVersion::new(8),
            },
            MembershipOperationFingerprint::SystemDeparture {
                owner: owner(),
                member: member(),
                member_device_id: device(MEMBER_DEVICE),
                cause: SystemDepartureCause::MemberAccountClosed,
                choice: LeaveChoice::WithdrawOwnItems,
                invite_id: invite_id(),
                join_attempt_id: attempt_id(),
                alias: alias(),
                base_epoch: epoch(5),
                base_policy_version: PolicyVersion::new(7),
                expected_epoch: epoch(6),
                expected_policy_version: PolicyVersion::new(8),
            },
        ] {
            assert_eq!(
                format!("{fingerprint:?}"),
                "MembershipOperationFingerprint(..)"
            );
        }
        assert_eq!(
            format!("{:?}", membership.last_operation().unwrap()),
            "MembershipLastOperation(..)"
        );
        assert_eq!(
            format!("{:?}", departed_binding()),
            "ExpectedMembershipBinding(..)"
        );
        // Khẳng định getter gắn exact, không chứa khóa.
        let assertion_value = assertion(op(141));
        assert_eq!(assertion_value.candidate(), member());
        assert_eq!(assertion_value.invite_id(), invite_id());
        assert_eq!(assertion_value.operation_id(), op(141));
    }

    #[test]
    fn system_departure_revoked_inactive_recovered_and_deleted_new_and_retry() {
        // Khôi phục/xóa space không đòi thành viên còn Active/thiết
        // bị còn hoạt động: thiết bị đã thu hồi + tài khoản Inactive
        // vẫn ghi nhận được, cả thao tác mới lẫn thử lại; Unknown
        // vẫn fail-closed. Commit giữ nguyên Active + máy chính.
        for cause in [
            SystemDepartureCause::SpaceRecoveredAfterDeletion,
            SystemDepartureCause::SpaceDeleted,
        ] {
            let mut membership = membership_joined();
            let lifecycle = system_lifecycle(cause);
            let mut snapshot_value = system_snapshot(cause);
            snapshot_value.account = AccountState::Inactive;
            snapshot_value.device = DeviceState::Revoked;
            let outcome = membership
                .observe_system_departure(
                    op(160),
                    &lifecycle,
                    &snapshot_value,
                    cause,
                    LeaveChoice::KeepItems,
                    policy(),
                    at(1000),
                )
                .unwrap();
            assert!(matches!(
                outcome,
                MembershipOutcome::SystemDepartureRecorded { .. }
            ));
            // Thử lại trên hàng rào hậu chuyển (epoch 6, policy 8;
            // SpaceDeleted ở đây là trước xác nhận xóa provider),
            // vẫn Inactive + thiết bị đã thu hồi.
            let retry_lifecycle = match cause {
                SystemDepartureCause::SpaceDeleted => lifecycle_custom(
                    phase_delete_pending(),
                    None,
                    false,
                    false,
                    false,
                    false,
                    false,
                    epoch(6),
                    PolicyVersion::new(8),
                    Vec::new(),
                ),
                _ => lifecycle_custom(
                    LifecyclePhase::Open,
                    None,
                    false,
                    false,
                    false,
                    false,
                    false,
                    epoch(6),
                    PolicyVersion::new(8),
                    Vec::new(),
                ),
            };
            let retry_snapshot = snapshot(
                member(),
                device(MEMBER_DEVICE),
                AccountState::Inactive,
                MembershipState::NotMember,
                DeviceState::Revoked,
                owner(),
                None,
                epoch(6),
                PolicyVersion::new(8),
            );
            assert_eq!(
                membership.observe_system_departure(
                    op(160),
                    &retry_lifecycle,
                    &retry_snapshot,
                    cause,
                    LeaveChoice::KeepItems,
                    policy(),
                    at(1001),
                ),
                Ok(MembershipOutcome::AlreadyApplied),
                "{cause:?}"
            );
            assert_eq!(membership.generation(), 3);
            // Unknown tài khoản/thiết bị bị từ chối ở thao tác mới.
            for (account_state, device_state, expected) in [
                (
                    AccountState::Unknown,
                    DeviceState::Revoked,
                    MembershipError::AccountStateUnknown,
                ),
                (
                    AccountState::Inactive,
                    DeviceState::Unknown,
                    MembershipError::DeviceUnknown,
                ),
            ] {
                let mut membership = membership_joined();
                let mut snapshot_value = system_snapshot(cause);
                snapshot_value.account = account_state;
                snapshot_value.device = device_state;
                assert_eq!(
                    membership.observe_system_departure(
                        op(161),
                        &lifecycle,
                        &snapshot_value,
                        cause,
                        LeaveChoice::KeepItems,
                        policy(),
                        at(1000),
                    ),
                    Err(expected),
                    "{cause:?}"
                );
                assert_eq!(
                    membership.current_member().map(|c| c.account),
                    Some(member())
                );
            }
        }
        // Commit chuyển chủ giữ primary: Inactive/thu hồi/phụ đều
        // bị từ chối, thành viên vẫn còn.
        let cause = SystemDepartureCause::OwnershipTransferCommitted;
        let lifecycle = system_lifecycle(cause);
        for (account_state, device_state, expected) in [
            (
                AccountState::Inactive,
                DeviceState::Revoked,
                MembershipError::AccountNotActive,
            ),
            (
                AccountState::Active,
                DeviceState::Revoked,
                MembershipError::DeviceUnavailable,
            ),
            (
                AccountState::Active,
                DeviceState::Active(DeviceContext::Secondary),
                MembershipError::DeviceNotPrimary,
            ),
            (
                AccountState::Unknown,
                DeviceState::Active(DeviceContext::Primary),
                MembershipError::AccountStateUnknown,
            ),
        ] {
            let mut membership = membership_joined();
            let mut snapshot_value = system_snapshot(cause);
            snapshot_value.account = account_state;
            snapshot_value.device = device_state;
            assert_eq!(
                membership.observe_system_departure(
                    op(162),
                    &lifecycle,
                    &snapshot_value,
                    cause,
                    LeaveChoice::KeepItems,
                    policy(),
                    at(1000),
                ),
                Err(expected)
            );
            assert_eq!(
                membership.current_member().map(|c| c.account),
                Some(member())
            );
        }
    }

    #[test]
    fn system_departure_cause_ok_recover_and_commit_branches() {
        // Khôi phục: người yêu cầu System (hết hạn space) được,
        // đúng/sau deadline bị từ chối. Nhánh
        // member_present_at_request = false không dựng được qua
        // rehydrate vòng đời (cờ bằng đúng thành viên hiện tại) nên
        // là defense-in-depth không tới được ở trạng thái nhất quán.
        let cause = SystemDepartureCause::SpaceRecoveredAfterDeletion;
        let deadline = 900 + 24 * 60 * 60;
        for (phase, now, allowed) in [
            (
                LifecyclePhase::RecoveryHold {
                    cause: DeleteCause::SpaceExpiry,
                    requested_by: DeleteRequester::System,
                    requested_at: at(900),
                    deadline: at(deadline),
                    member_present_at_request: true,
                },
                1000,
                true,
            ),
            (
                phase_recovery(DeleteRequester::Member, true),
                deadline - 1,
                true,
            ),
            (
                phase_recovery(DeleteRequester::Member, true),
                deadline,
                false,
            ),
            (
                phase_recovery(DeleteRequester::Member, true),
                deadline + 1,
                false,
            ),
        ] {
            let mut membership = membership_joined();
            let lifecycle = lifecycle_custom(
                phase,
                Some(member()),
                false,
                false,
                false,
                false,
                false,
                epoch(5),
                PolicyVersion::new(7),
                Vec::new(),
            );
            let result = membership.observe_system_departure(
                op(165),
                &lifecycle,
                &system_snapshot(cause),
                cause,
                LeaveChoice::KeepItems,
                policy(),
                at(now),
            );
            assert_eq!(result.is_ok(), allowed, "{now}");
            if !allowed {
                assert_eq!(result, Err(MembershipError::InvalidPhase));
            }
        }
        // Commit: nguồn đóng tài khoản trong deadline được, quá
        // deadline/khóa bảo mật bị từ chối; hết hạn chờ gia hạn chỉ
        // chặn chuyển tự nguyện. Nghĩa vụ xóa nguồn đang chờ kèm
        // pha chép là bản ghi vòng đời bất khả thi (rehydrate từ
        // chối) nên nhánh đó là defense-in-depth.
        let cause = SystemDepartureCause::OwnershipTransferCommitted;
        let closure_deadline = 800 + 7 * 24 * 60 * 60;
        // (origin, security, expired, pending_source, now, allowed)
        for (origin, security, expired, pending_source, now, allowed) in [
            (
                TransferOrigin::AccountClosure,
                false,
                false,
                false,
                1000,
                true,
            ),
            (
                TransferOrigin::AccountClosure,
                false,
                false,
                false,
                closure_deadline - 1,
                true,
            ),
            (
                TransferOrigin::AccountClosure,
                false,
                false,
                false,
                closure_deadline,
                false,
            ),
            (TransferOrigin::Voluntary, true, false, false, 1000, false),
            (
                TransferOrigin::AccountClosure,
                true,
                false,
                false,
                1000,
                false,
            ),
            (TransferOrigin::Voluntary, false, true, false, 1000, false),
            (
                TransferOrigin::AccountClosure,
                false,
                true,
                false,
                1000,
                true,
            ),
        ] {
            let (phase, tokens) = phase_copying(origin);
            let mut membership = membership_joined();
            let lifecycle = lifecycle_custom(
                phase,
                Some(member()),
                security,
                false,
                false,
                expired,
                pending_source,
                epoch(5),
                PolicyVersion::new(7),
                tokens,
            );
            let result = membership.observe_system_departure(
                op(166),
                &lifecycle,
                &system_snapshot(cause),
                cause,
                LeaveChoice::KeepItems,
                policy(),
                at(now),
            );
            assert_eq!(result.is_ok(), allowed, "{origin:?} {now} {result:?}");
            if !allowed {
                assert_eq!(result, Err(MembershipError::InvalidPhase));
                assert_eq!(
                    membership.current_member().map(|c| c.account),
                    Some(member())
                );
            }
        }
    }

    #[test]
    fn member_account_closed_withdraw_choice_pre_departure_and_retry() {
        let cause = SystemDepartureCause::MemberAccountClosed;
        // Rút tệp tiền rời: Active + máy chính, hiệu ứng rút đứng
        // đầu, fingerprint ghi lựa chọn.
        let mut membership = membership_joined();
        let mut lifecycle = lifecycle_open(Some(member()));
        let outcome = membership
            .observe_system_departure(
                op(170),
                &lifecycle,
                &member_snapshot(DeviceContext::Primary),
                cause,
                LeaveChoice::WithdrawOwnItems,
                policy(),
                at(1000),
            )
            .unwrap();
        assert_eq!(
            outcome,
            MembershipOutcome::SystemDepartureRecorded {
                effects: vec![
                    MembershipEffect::WithdrawOwnItems { member: member() },
                    MembershipEffect::ReleaseJoinedSpaceSlot { member: member() },
                    MembershipEffect::RetireWatermarkAlias {
                        member: member(),
                        alias: alias(),
                    },
                    MembershipEffect::InvalidateMemberKeyBinding {
                        member: member(),
                        epoch: epoch(5),
                    },
                ],
            }
        );
        assert_eq!(
            membership.last_departure().unwrap().cause,
            DepartureCause::System(cause)
        );
        assert!(matches!(
            membership.last_operation().unwrap().fingerprint,
            MembershipOperationFingerprint::SystemDeparture {
                cause: SystemDepartureCause::MemberAccountClosed,
                choice: LeaveChoice::WithdrawOwnItems,
                ..
            }
        ));
        lifecycle
            .observe_member_departure(
                LifecycleOperationId::from_uuid(Uuid::from_u128(2020)).unwrap(),
                member(),
                at(1000),
            )
            .unwrap();
        // Thử lại hậu đóng (Inactive + thiết bị thu hồi) và tiền
        // đóng (Active + máy chính) đều AlreadyApplied; khác lựa
        // chọn xung đột; thiết bị phụ thử lại bị từ chối.
        for (account_state, device_state, choice, expected) in [
            (
                AccountState::Inactive,
                DeviceState::Revoked,
                LeaveChoice::WithdrawOwnItems,
                Ok(MembershipOutcome::AlreadyApplied),
            ),
            (
                AccountState::Active,
                DeviceState::Active(DeviceContext::Primary),
                LeaveChoice::WithdrawOwnItems,
                Ok(MembershipOutcome::AlreadyApplied),
            ),
            (
                AccountState::Inactive,
                DeviceState::Revoked,
                LeaveChoice::KeepItems,
                Err(MembershipError::OperationConflict),
            ),
            (
                AccountState::Active,
                DeviceState::Active(DeviceContext::Secondary),
                LeaveChoice::WithdrawOwnItems,
                Err(MembershipError::DeviceNotPrimary),
            ),
            (
                AccountState::Unknown,
                DeviceState::Revoked,
                LeaveChoice::WithdrawOwnItems,
                Err(MembershipError::AccountStateUnknown),
            ),
        ] {
            let retry_snapshot = snapshot(
                member(),
                device(MEMBER_DEVICE),
                account_state,
                MembershipState::NotMember,
                device_state,
                owner(),
                None,
                epoch(6),
                PolicyVersion::new(8),
            );
            assert_eq!(
                membership.observe_system_departure(
                    op(170),
                    &lifecycle,
                    &retry_snapshot,
                    cause,
                    choice,
                    policy(),
                    at(1001),
                ),
                expected
            );
        }
        assert_eq!(membership.generation(), 3);
        // Thiếu điều kiện rút ở thao tác mới: từ chối toàn bộ,
        // không tự đổi giữ tệp.
        for (account_state, device_state, expected) in [
            (
                AccountState::Active,
                DeviceState::Active(DeviceContext::Secondary),
                MembershipError::DeviceNotPrimary,
            ),
            (
                AccountState::Active,
                DeviceState::Revoked,
                MembershipError::DeviceUnavailable,
            ),
            (
                AccountState::Inactive,
                DeviceState::Revoked,
                MembershipError::AccountNotActive,
            ),
            (
                AccountState::Unknown,
                DeviceState::Active(DeviceContext::Primary),
                MembershipError::AccountStateUnknown,
            ),
            (
                AccountState::Active,
                DeviceState::Unknown,
                MembershipError::DeviceUnknown,
            ),
        ] {
            let mut membership = membership_joined();
            let lifecycle = lifecycle_open(Some(member()));
            let mut snapshot_value = member_snapshot(DeviceContext::Primary);
            snapshot_value.account = account_state;
            snapshot_value.device = device_state;
            assert_eq!(
                membership.observe_system_departure(
                    op(171),
                    &lifecycle,
                    &snapshot_value,
                    cause,
                    LeaveChoice::WithdrawOwnItems,
                    policy(),
                    at(1000),
                ),
                Err(expected)
            );
            assert_eq!(
                membership.current_member().map(|c| c.account),
                Some(member())
            );
            assert_eq!(membership.generation(), 2);
            assert_eq!(membership.last_departure(), None);
        }
        // Nguyên nhân hệ thống còn lại trình lựa chọn rút bị từ
        // chối toàn bộ (tệp luôn giữ, không hỏi thành viên).
        for other_cause in [
            SystemDepartureCause::SpaceRecoveredAfterDeletion,
            SystemDepartureCause::OwnershipTransferCommitted,
            SystemDepartureCause::SpaceDeleted,
        ] {
            let mut membership = membership_joined();
            let lifecycle = system_lifecycle(other_cause);
            assert_eq!(
                membership.observe_system_departure(
                    op(172),
                    &lifecycle,
                    &member_snapshot(DeviceContext::Primary),
                    other_cause,
                    LeaveChoice::WithdrawOwnItems,
                    policy(),
                    at(1000),
                ),
                Err(MembershipError::NotAuthorized),
                "{other_cause:?}"
            );
            assert_eq!(
                membership.current_member().map(|c| c.account),
                Some(member())
            );
        }
    }

    #[test]
    fn member_account_closed_phase_matrix_keep_and_withdraw() {
        let cause = SystemDepartureCause::MemberAccountClosed;
        let (copying, copying_tokens) = phase_copying(TransferOrigin::Voluntary);
        let (pending_closure, pending_tokens) = phase_pending_closure();
        // (phase, tokens, giữ tệp được, rút tệp được)
        let cases: Vec<(LifecyclePhase, Vec<RetainedToken>, bool, bool)> = vec![
            (LifecyclePhase::Open, Vec::new(), true, true),
            (
                LifecyclePhase::TransferWaiting {
                    transfer: transfer(),
                },
                Vec::new(),
                true,
                true,
            ),
            (
                phase_recovery(DeleteRequester::Owner, true),
                Vec::new(),
                true,
                false,
            ),
            (pending_closure, pending_tokens, true, false),
            (copying, copying_tokens, true, false),
            (phase_delete_pending(), Vec::new(), true, false),
            (
                LifecyclePhase::Deleted {
                    cause: DeleteCause::Requested,
                    deleted_at: at(900),
                },
                Vec::new(),
                false,
                false,
            ),
        ];
        for (phase, tokens, keep_allowed, withdraw_allowed) in cases {
            let lifecycle = lifecycle_custom(
                phase,
                Some(member()),
                false,
                false,
                false,
                false,
                false,
                epoch(5),
                PolicyVersion::new(7),
                tokens,
            );
            let mut membership = membership_joined();
            let keep = membership.observe_system_departure(
                op(175),
                &lifecycle,
                &system_snapshot(cause),
                cause,
                LeaveChoice::KeepItems,
                policy(),
                at(1000),
            );
            assert_eq!(keep.is_ok(), keep_allowed, "keep {keep:?}");
            if !keep_allowed {
                assert_eq!(keep, Err(MembershipError::InvalidPhase));
            }
            let mut membership = membership_joined();
            let withdraw = membership.observe_system_departure(
                op(176),
                &lifecycle,
                &member_snapshot(DeviceContext::Primary),
                cause,
                LeaveChoice::WithdrawOwnItems,
                policy(),
                at(1000),
            );
            assert_eq!(withdraw.is_ok(), withdraw_allowed, "withdraw {withdraw:?}");
            if !withdraw_allowed {
                // Pha Deleted: nguyên nhân không khớp pha; pha còn
                // lại: ủy quyền rút tệp thu hẹp như tự rời.
                let expected = if keep_allowed {
                    MembershipError::NotAuthorized
                } else {
                    MembershipError::InvalidPhase
                };
                assert_eq!(withdraw, Err(expected));
                assert_eq!(
                    membership.current_member().map(|c| c.account),
                    Some(member())
                );
            }
        }
    }

    #[test]
    fn rejoin_other_account_trace_reuse_each_axis_rejected() {
        // Người khác tham gia sau lần rời: trùng từng trục bí
        // danh/lời mời/lần thử của lần rời gần nhất đều bị chặn;
        // dấu vết mới hoàn toàn thì tham gia được.
        let mut membership = membership_joined();
        let lifecycle = lifecycle_open(Some(member()));
        membership
            .leave(
                op(180),
                &lifecycle,
                &member_snapshot(DeviceContext::Primary),
                LeaveChoice::KeepItems,
                policy(),
                at(1000),
            )
            .unwrap();
        // Sau rời: epoch 6, policy 8.
        let lifecycle = lifecycle_custom(
            LifecyclePhase::Open,
            None,
            false,
            false,
            false,
            false,
            false,
            epoch(6),
            PolicyVersion::new(8),
            Vec::new(),
        );
        let mut join_snapshot = owner_snapshot(None);
        join_snapshot.epoch = epoch(6);
        join_snapshot.policy_version = PolicyVersion::new(8);
        let invite2 = InviteId::from_uuid(Uuid::from_u128(INVITE2)).unwrap();
        let attempt2 = JoinAttemptId::from_uuid(Uuid::from_u128(ATTEMPT2)).unwrap();
        // (invite, attempt, alias trình, lỗi kỳ vọng)
        for (invite_value, attempt_value, alias_value, expected) in [
            (invite2, attempt2, alias(), MembershipError::AliasReused),
            (
                invite_id(),
                attempt2,
                alias2(),
                MembershipError::InviteMismatch,
            ),
            (
                invite2,
                attempt_id(),
                alias2(),
                MembershipError::InviteMismatch,
            ),
        ] {
            let invite = invite_pending_for(invite_value, attempt_value, other());
            let assertion_value = assertion_custom(
                space(),
                owner(),
                device(OWNER_DEVICE),
                other(),
                invite_value,
                attempt_value,
                epoch(6),
                PolicyVersion::new(8),
                op(181),
                at(1010),
                at(1110),
            );
            assert_eq!(
                membership.complete_join(
                    op(181),
                    &lifecycle,
                    &join_snapshot,
                    other(),
                    AccountState::Active,
                    JoinEligibility::Eligible,
                    &invite,
                    alias_value,
                    assertion_value,
                    policy(),
                    at(1010),
                ),
                Err(expected)
            );
            assert_eq!(membership.current_member(), None);
            assert_eq!(membership.generation(), 3);
        }
        let invite = invite_pending_for(invite2, attempt2, other());
        let outcome = membership
            .complete_join(
                op(182),
                &lifecycle,
                &join_snapshot,
                other(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite,
                alias2(),
                assertion_custom(
                    space(),
                    owner(),
                    device(OWNER_DEVICE),
                    other(),
                    invite2,
                    attempt2,
                    epoch(6),
                    PolicyVersion::new(8),
                    op(182),
                    at(1010),
                    at(1110),
                ),
                policy(),
                at(1010),
            )
            .unwrap();
        assert!(matches!(outcome, MembershipOutcome::Joined { .. }));
        assert_eq!(
            membership.current_member().map(|c| c.account),
            Some(other())
        );
        assert_eq!(membership.generation(), 4);
        // Bản ghi sau tham gia lại dựng lại được (không tự reject).
        let record = membership.to_record();
        let rebuilt = SpaceMembership::rehydrate(
            record,
            &ExpectedMembershipBinding {
                space_id: space(),
                owner: owner(),
                current_member: Some(other()),
                epoch: epoch(6),
                policy_version: PolicyVersion::new(9),
            },
        )
        .unwrap();
        assert_eq!(rebuilt.generation(), 4);
    }

    #[test]
    fn integration_config_snapshot_member_joined_at_none_after_departure() {
        // Sau rời, tầng gọi đặt member_joined_at = None cùng giao
        // dịch: ảnh chụp cấu hình expected_member None + mốc None
        // đổi cấu hình được; mốc cũ còn lại bị cấu hình từ chối.
        let mut membership = membership_joined();
        let mut lifecycle = lifecycle_open(Some(member()));
        membership
            .leave(
                op(185),
                &lifecycle,
                &member_snapshot(DeviceContext::Primary),
                LeaveChoice::KeepItems,
                policy(),
                at(1000),
            )
            .unwrap();
        lifecycle
            .observe_member_departure(
                LifecycleOperationId::from_uuid(Uuid::from_u128(2021)).unwrap(),
                member(),
                at(1000),
            )
            .unwrap();
        assert_eq!(membership.current_member(), None);
        let base_config = SpaceConfig::new(
            MemberPermissions::default(),
            AccessMode::Free,
            None,
            true,
            true,
            UnknownDevicePolicy::Block,
        )
        .unwrap();
        let proposed = SpaceConfig::new(
            MemberPermissions::default(),
            AccessMode::Free,
            None,
            false,
            true,
            UnknownDevicePolicy::Block,
        )
        .unwrap();
        let config_snapshot = |member_joined_at: Option<UnixSeconds>| SpaceConfigurationSnapshot {
            space_id: space(),
            actor: owner(),
            device_id: device(OWNER_DEVICE),
            account: AccountState::Active,
            membership: MembershipState::Active(Role::Owner),
            device: DeviceState::Active(DeviceContext::Primary),
            expected_owner: owner(),
            expected_member: None,
            member_joined_at,
            epoch: epoch(6),
            policy_version: PolicyVersion::new(8),
            restriction: AccountRestriction::None,
        };
        let change = |configuration: &mut SpaceConfiguration,
                      operation: u128,
                      member_joined_at: Option<UnixSeconds>| {
            let operation_id =
                SpaceConfigOperationId::from_uuid(Uuid::from_u128(operation)).unwrap();
            let evidence = ConfigureAuthorizationEvidence::new(
                space(),
                owner(),
                device(OWNER_DEVICE),
                epoch(6),
                PolicyVersion::new(8),
                None,
                member_joined_at,
                operation_id,
                proposed,
                at(1001),
                at(1301),
            );
            let reauthentication = ConfigurationReauthenticationEvidence::new(
                space(),
                owner(),
                device(OWNER_DEVICE),
                operation_id,
                proposed,
                at(1001),
                at(1301),
            );
            configuration.change_configuration(
                operation_id,
                &config_snapshot(member_joined_at),
                evidence,
                reauthentication,
                proposed,
                at(1001),
            )
        };
        let mut configuration = SpaceConfiguration::create(space(), owner(), base_config, at(800))
            .unwrap()
            .configuration;
        assert!(change(&mut configuration, 3001, None).is_ok());
        // Mốc tham gia cũ (900) không xóa sau rời: ảnh chụp tự mâu
        // thuẫn, cấu hình từ chối fail-closed.
        let mut stale = SpaceConfiguration::create(space(), owner(), base_config, at(800))
            .unwrap()
            .configuration;
        assert_eq!(
            change(&mut stale, 3002, Some(at(900))).err(),
            Some(SpaceConfigError::SnapshotMismatch)
        );
    }

    #[test]
    fn retry_fence_advanced_by_config_or_epoch_rejected() {
        // Hàng rào thử lại exact: policy_version tiến vì đổi cấu
        // hình hoặc epoch tiến vì xoay epoch đều SnapshotMismatch,
        // không nhận AlreadyApplied trên hàng rào mới.
        // Tự rời.
        let mut membership = membership_joined();
        let mut lifecycle = lifecycle_open(Some(member()));
        membership
            .leave(
                op(190),
                &lifecycle,
                &member_snapshot(DeviceContext::Primary),
                LeaveChoice::KeepItems,
                policy(),
                at(1000),
            )
            .unwrap();
        lifecycle
            .observe_member_departure(
                LifecycleOperationId::from_uuid(Uuid::from_u128(2022)).unwrap(),
                member(),
                at(1000),
            )
            .unwrap();
        for (epoch_value, policy_value) in [
            (epoch(6), PolicyVersion::new(9)),
            (epoch(7), PolicyVersion::new(8)),
        ] {
            // Vòng đời hiện tại đã tiến đúng hàng rào trình lại.
            let advanced = lifecycle_custom(
                LifecyclePhase::Open,
                None,
                false,
                false,
                false,
                false,
                false,
                epoch_value,
                policy_value,
                Vec::new(),
            );
            let retry_snapshot = snapshot(
                member(),
                device(MEMBER_DEVICE),
                AccountState::Active,
                MembershipState::NotMember,
                DeviceState::Active(DeviceContext::Primary),
                owner(),
                None,
                epoch_value,
                policy_value,
            );
            assert_eq!(
                membership.leave(
                    op(190),
                    &advanced,
                    &retry_snapshot,
                    LeaveChoice::KeepItems,
                    policy(),
                    at(1001),
                ),
                Err(MembershipError::SnapshotMismatch)
            );
        }
        // Thu hồi.
        let mut membership = membership_joined();
        let mut lifecycle = lifecycle_open(Some(member()));
        membership
            .revoke_member(
                op(191),
                &lifecycle,
                &owner_snapshot(Some(member())),
                grant(op(191)),
                policy(),
                at(1000),
            )
            .unwrap();
        lifecycle
            .observe_member_departure(
                LifecycleOperationId::from_uuid(Uuid::from_u128(2023)).unwrap(),
                member(),
                at(1000),
            )
            .unwrap();
        for (epoch_value, policy_value) in [
            (epoch(6), PolicyVersion::new(9)),
            (epoch(7), PolicyVersion::new(8)),
        ] {
            let advanced = lifecycle_custom(
                LifecyclePhase::Open,
                None,
                false,
                false,
                false,
                false,
                false,
                epoch_value,
                policy_value,
                Vec::new(),
            );
            let mut retry_snapshot = owner_snapshot(None);
            retry_snapshot.epoch = epoch_value;
            retry_snapshot.policy_version = policy_value;
            assert_eq!(
                membership.revoke_member(
                    op(191),
                    &advanced,
                    &retry_snapshot,
                    grant_at(
                        op(191),
                        member(),
                        ReauthenticationMethod::VaultPassword,
                        at(1001),
                        at(1101),
                        at(1001),
                    ),
                    policy(),
                    at(1001),
                ),
                Err(MembershipError::SnapshotMismatch)
            );
        }
        // Tham gia.
        let mut membership = membership_empty();
        let mut lifecycle = lifecycle_open(None);
        let mut invite = invite_pending();
        membership
            .complete_join(
                op(192),
                &lifecycle,
                &owner_snapshot(None),
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite,
                alias(),
                assertion(op(192)),
                policy(),
                at(1000),
            )
            .unwrap();
        invite
            .record_join_outcome(
                JoinOutcomeRecorder::Owner(owner()),
                JoinOutcome::Accepted,
                at(1000),
            )
            .unwrap();
        lifecycle
            .observe_member_joined(
                LifecycleOperationId::from_uuid(Uuid::from_u128(2024)).unwrap(),
                member(),
                at(1000),
            )
            .unwrap();
        for (epoch_value, policy_value) in [
            (epoch(5), PolicyVersion::new(9)),
            (epoch(6), PolicyVersion::new(8)),
        ] {
            let advanced = lifecycle_custom(
                LifecyclePhase::Open,
                Some(member()),
                false,
                false,
                false,
                false,
                false,
                epoch_value,
                policy_value,
                Vec::new(),
            );
            let mut retry_snapshot = owner_snapshot(Some(member()));
            retry_snapshot.epoch = epoch_value;
            retry_snapshot.policy_version = policy_value;
            assert_eq!(
                membership.complete_join(
                    op(192),
                    &advanced,
                    &retry_snapshot,
                    member(),
                    AccountState::Active,
                    JoinEligibility::Eligible,
                    &invite,
                    alias(),
                    assertion_custom(
                        space(),
                        owner(),
                        device(OWNER_DEVICE),
                        member(),
                        invite_id(),
                        attempt_id(),
                        epoch_value,
                        policy_value,
                        op(192),
                        at(1001),
                        at(1101),
                    ),
                    policy(),
                    at(1001),
                ),
                Err(MembershipError::SnapshotMismatch)
            );
        }
        // Rời hệ thống space đã Deleted: policy tiến quá hàng rào
        // cuối (9) cũng bị từ chối.
        let cause = SystemDepartureCause::SpaceDeleted;
        let mut membership = membership_joined();
        let mut lifecycle = system_lifecycle(cause);
        membership
            .observe_system_departure(
                op(193),
                &lifecycle,
                &system_snapshot(cause),
                cause,
                LeaveChoice::KeepItems,
                policy(),
                at(1000),
            )
            .unwrap();
        lifecycle
            .observe_member_departure(
                LifecycleOperationId::from_uuid(Uuid::from_u128(2025)).unwrap(),
                member(),
                at(1000),
            )
            .unwrap();
        lifecycle
            .confirm_provider_deletion(
                &ProviderDeletionEvidence {
                    space_id: space(),
                    total: ByteCount::ZERO,
                    deleted: ByteCount::ZERO,
                    outcome: ProviderDeletionOutcome::Complete,
                    observed_at: at(1000),
                    valid_until: at(1100),
                },
                at(1000),
            )
            .unwrap();
        for (epoch_value, policy_value) in [
            (epoch(6), PolicyVersion::new(10)),
            (epoch(7), PolicyVersion::new(9)),
        ] {
            let advanced = lifecycle_custom(
                LifecyclePhase::Deleted {
                    cause: DeleteCause::Requested,
                    deleted_at: at(900),
                },
                None,
                false,
                false,
                false,
                false,
                false,
                epoch_value,
                policy_value,
                Vec::new(),
            );
            let retry_snapshot = snapshot(
                member(),
                device(MEMBER_DEVICE),
                AccountState::Active,
                MembershipState::NotMember,
                DeviceState::Active(DeviceContext::Secondary),
                owner(),
                None,
                epoch_value,
                policy_value,
            );
            assert_eq!(
                membership.observe_system_departure(
                    op(193),
                    &advanced,
                    &retry_snapshot,
                    cause,
                    LeaveChoice::KeepItems,
                    policy(),
                    at(1001),
                ),
                Err(MembershipError::SnapshotMismatch)
            );
        }
    }

    #[test]
    fn rehydrate_floor_four_and_impossible_departure_current() {
        let invite2 = InviteId::from_uuid(Uuid::from_u128(INVITE2)).unwrap();
        let attempt2 = JoinAttemptId::from_uuid(Uuid::from_u128(ATTEMPT2)).unwrap();
        // Bản ghi tham gia lại: current + last_departure + thao tác
        // cuối Join đòi generation >= 4.
        let rejoin_record = |generation: u64,
                             current_account: AccountId,
                             departure_account: AccountId,
                             departure_cause: DepartureCause| {
            SpaceMembershipRecord::from_storage(
                space(),
                Some(CurrentMember {
                    account: current_account,
                    joined_at: at(1000),
                    alias: alias2(),
                    invite_id: invite2,
                    join_attempt_id: attempt2,
                }),
                Some(LastDeparture {
                    account: departure_account,
                    alias: alias(),
                    invite_id: invite_id(),
                    join_attempt_id: attempt_id(),
                    cause: departure_cause,
                    departed_at: at(950),
                }),
                generation,
                at(1000),
                Some(MembershipLastOperation {
                    id: op(195),
                    fingerprint: MembershipOperationFingerprint::Join {
                        owner: owner(),
                        owner_device_id: device(OWNER_DEVICE),
                        member: current_account,
                        invite_id: invite2,
                        join_attempt_id: attempt2,
                        alias: alias2(),
                        base_epoch: epoch(6),
                        base_policy_version: PolicyVersion::new(8),
                        expected_epoch: epoch(6),
                        expected_policy_version: PolicyVersion::new(9),
                    },
                    outcome: MembershipRecordedOutcome::Joined,
                    recorded_at: at(1000),
                }),
            )
        };
        let binding = |current_account: AccountId| ExpectedMembershipBinding {
            space_id: space(),
            owner: owner(),
            current_member: Some(current_account),
            epoch: epoch(6),
            policy_version: PolicyVersion::new(9),
        };
        assert_eq!(
            SpaceMembership::rehydrate(
                rejoin_record(3, member(), member(), DepartureCause::LeftKeepItems),
                &binding(member()),
            )
            .err(),
            Some(MembershipError::InvalidRecord)
        );
        assert!(
            SpaceMembership::rehydrate(
                rejoin_record(4, member(), member(), DepartureCause::LeftKeepItems),
                &binding(member()),
            )
            .is_ok()
        );
        // Sau SpaceDeleted không ai là thành viên hiện tại.
        assert_eq!(
            SpaceMembership::rehydrate(
                rejoin_record(
                    4,
                    other(),
                    member(),
                    DepartureCause::System(SystemDepartureCause::SpaceDeleted),
                ),
                &binding(other()),
            )
            .err(),
            Some(MembershipError::InvalidRecord)
        );
        // Tài khoản đã đóng không tham gia lại; người khác thì được.
        assert_eq!(
            SpaceMembership::rehydrate(
                rejoin_record(
                    4,
                    member(),
                    member(),
                    DepartureCause::System(SystemDepartureCause::MemberAccountClosed),
                ),
                &binding(member()),
            )
            .err(),
            Some(MembershipError::InvalidRecord)
        );
        assert!(
            SpaceMembership::rehydrate(
                rejoin_record(
                    4,
                    other(),
                    member(),
                    DepartureCause::System(SystemDepartureCause::MemberAccountClosed),
                ),
                &binding(other()),
            )
            .is_ok()
        );
        // Bí danh trùng lần rời của người khác cũng corrupt.
        let mut alias_reuse = rejoin_record(4, other(), member(), DepartureCause::LeftKeepItems);
        alias_reuse = SpaceMembershipRecord::from_storage(
            space(),
            Some(CurrentMember {
                account: other(),
                joined_at: at(1000),
                alias: alias(),
                invite_id: invite2,
                join_attempt_id: attempt2,
            }),
            alias_reuse.last_departure(),
            4,
            at(1000),
            Some(MembershipLastOperation {
                id: op(196),
                fingerprint: MembershipOperationFingerprint::Join {
                    owner: owner(),
                    owner_device_id: device(OWNER_DEVICE),
                    member: other(),
                    invite_id: invite2,
                    join_attempt_id: attempt2,
                    alias: alias(),
                    base_epoch: epoch(6),
                    base_policy_version: PolicyVersion::new(8),
                    expected_epoch: epoch(6),
                    expected_policy_version: PolicyVersion::new(9),
                },
                outcome: MembershipRecordedOutcome::Joined,
                recorded_at: at(1000),
            }),
        );
        assert_eq!(
            SpaceMembership::rehydrate(alias_reuse, &binding(other())).err(),
            Some(MembershipError::InvalidRecord)
        );
        // Fingerprint rời hệ thống rút tệp chỉ hợp lệ với đóng tài
        // khoản; đóng tài khoản rút tệp dựng lại được.
        let system_record = |cause: SystemDepartureCause, choice: LeaveChoice| {
            SpaceMembershipRecord::from_storage(
                space(),
                None,
                Some(LastDeparture {
                    account: member(),
                    alias: alias(),
                    invite_id: invite_id(),
                    join_attempt_id: attempt_id(),
                    cause: DepartureCause::System(cause),
                    departed_at: at(1000),
                }),
                3,
                at(1000),
                Some(MembershipLastOperation {
                    id: op(197),
                    fingerprint: MembershipOperationFingerprint::SystemDeparture {
                        owner: owner(),
                        member: member(),
                        member_device_id: device(MEMBER_DEVICE),
                        cause,
                        choice,
                        invite_id: invite_id(),
                        join_attempt_id: attempt_id(),
                        alias: alias(),
                        base_epoch: epoch(5),
                        base_policy_version: PolicyVersion::new(7),
                        expected_epoch: epoch(6),
                        expected_policy_version: PolicyVersion::new(8),
                    },
                    outcome: MembershipRecordedOutcome::SystemDepartureRecorded,
                    recorded_at: at(1000),
                }),
            )
        };
        assert_eq!(
            SpaceMembership::rehydrate(
                system_record(
                    SystemDepartureCause::SpaceDeleted,
                    LeaveChoice::WithdrawOwnItems,
                ),
                &departed_binding(),
            )
            .err(),
            Some(MembershipError::InvalidRecord)
        );
        assert!(
            SpaceMembership::rehydrate(
                system_record(
                    SystemDepartureCause::MemberAccountClosed,
                    LeaveChoice::WithdrawOwnItems,
                ),
                &departed_binding(),
            )
            .is_ok()
        );
    }

    #[test]
    fn security_poc_a_join_after_space_deleted_rejected_all_candidates() {
        // PoC A: sau rời hệ thống SpaceDeleted, trình vòng đời Open
        // hàng rào đã đúng kỳ vọng (epoch 6/policy 8) + lời mời/bí
        // danh mới vẫn không ai tham gia lại được; trạng thái không
        // đổi khi từ chối.
        let cause = SystemDepartureCause::SpaceDeleted;
        let mut membership = membership_joined();
        membership
            .observe_system_departure(
                op(210),
                &system_lifecycle(cause),
                &system_snapshot(cause),
                cause,
                LeaveChoice::KeepItems,
                policy(),
                at(1000),
            )
            .unwrap();
        let state = membership_state(&membership);
        assert_eq!(membership.generation(), 3);
        assert_eq!(membership.current_member(), None);
        let lifecycle = lifecycle_open_owned(owner(), None, epoch(6), PolicyVersion::new(8));
        let mut join_snapshot = owner_snapshot(None);
        join_snapshot.epoch = epoch(6);
        join_snapshot.policy_version = PolicyVersion::new(8);
        for (index, candidate) in [member(), other()].into_iter().enumerate() {
            let operation_id = op(211 + index as u128);
            let invite = invite_pending_for(
                InviteId::from_uuid(Uuid::from_u128(INVITE2)).unwrap(),
                JoinAttemptId::from_uuid(Uuid::from_u128(ATTEMPT2)).unwrap(),
                candidate,
            );
            assert_eq!(
                membership.complete_join(
                    operation_id,
                    &lifecycle,
                    &join_snapshot,
                    candidate,
                    AccountState::Active,
                    JoinEligibility::Eligible,
                    &invite,
                    alias2(),
                    assertion_custom(
                        space(),
                        owner(),
                        device(OWNER_DEVICE),
                        candidate,
                        InviteId::from_uuid(Uuid::from_u128(INVITE2)).unwrap(),
                        JoinAttemptId::from_uuid(Uuid::from_u128(ATTEMPT2)).unwrap(),
                        epoch(6),
                        PolicyVersion::new(8),
                        operation_id,
                        at(1010),
                        at(1110),
                    ),
                    policy(),
                    at(1010),
                ),
                Err(MembershipError::InvalidPhase)
            );
            assert_eq!(membership_state(&membership), state);
        }
    }

    #[test]
    fn security_poc_b_join_closed_account_same_candidate_rejected_other_ok() {
        // PoC B: tài khoản đã đóng trình Active tham gia lại bị từ
        // chối không đổi trạng thái; người khác tham gia hợp lệ và
        // bản ghi dựng lại được.
        let cause = SystemDepartureCause::MemberAccountClosed;
        let mut membership = membership_joined();
        membership
            .observe_system_departure(
                op(220),
                &system_lifecycle(cause),
                &system_snapshot(cause),
                cause,
                LeaveChoice::KeepItems,
                policy(),
                at(1000),
            )
            .unwrap();
        let state = membership_state(&membership);
        let lifecycle = lifecycle_open_owned(owner(), None, epoch(6), PolicyVersion::new(8));
        let mut join_snapshot = owner_snapshot(None);
        join_snapshot.epoch = epoch(6);
        join_snapshot.policy_version = PolicyVersion::new(8);
        let invite2 = InviteId::from_uuid(Uuid::from_u128(INVITE2)).unwrap();
        let attempt2 = JoinAttemptId::from_uuid(Uuid::from_u128(ATTEMPT2)).unwrap();
        let assertion_for = |candidate: AccountId, operation_id: MembershipOperationId| {
            assertion_custom(
                space(),
                owner(),
                device(OWNER_DEVICE),
                candidate,
                invite2,
                attempt2,
                epoch(6),
                PolicyVersion::new(8),
                operation_id,
                at(1010),
                at(1110),
            )
        };
        assert_eq!(
            membership.complete_join(
                op(221),
                &lifecycle,
                &join_snapshot,
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite_pending_for(invite2, attempt2, member()),
                alias2(),
                assertion_for(member(), op(221)),
                policy(),
                at(1010),
            ),
            Err(MembershipError::CandidateNotActive)
        );
        assert_eq!(membership_state(&membership), state);
        let outcome = membership
            .complete_join(
                op(222),
                &lifecycle,
                &join_snapshot,
                other(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite_pending_for(invite2, attempt2, other()),
                alias2(),
                assertion_for(other(), op(222)),
                policy(),
                at(1010),
            )
            .unwrap();
        assert!(matches!(outcome, MembershipOutcome::Joined { .. }));
        assert_eq!(membership.current_member().unwrap().account, other());
        assert_eq!(membership.generation(), 4);
        let rehydrated = SpaceMembership::rehydrate(
            membership.to_record(),
            &ExpectedMembershipBinding {
                space_id: space(),
                owner: owner(),
                current_member: Some(other()),
                epoch: epoch(6),
                policy_version: PolicyVersion::new(9),
            },
        )
        .unwrap();
        assert_eq!(rehydrated.generation(), 4);
    }

    #[test]
    fn security_poc_c_join_after_ownership_transfer_commit_old_owner_rejected() {
        // PoC C: sau commit chuyển chủ, trình chủ cũ + ứng viên là
        // người thành chủ mới (hàng rào đã tiến đúng kỳ vọng) bị neo
        // liên tục chủ chặn; bản ghi current trùng người đã rời do
        // commit cũng corrupt. Chủ mới mời người khác hợp lệ.
        let cause = SystemDepartureCause::OwnershipTransferCommitted;
        let mut membership = membership_joined();
        membership
            .observe_system_departure(
                op(230),
                &system_lifecycle(cause),
                &system_snapshot(cause),
                cause,
                LeaveChoice::KeepItems,
                policy(),
                at(1000),
            )
            .unwrap();
        let state = membership_state(&membership);
        let invite2 = InviteId::from_uuid(Uuid::from_u128(INVITE2)).unwrap();
        let attempt2 = JoinAttemptId::from_uuid(Uuid::from_u128(ATTEMPT2)).unwrap();
        let stale_lifecycle = lifecycle_open_owned(owner(), None, epoch(6), PolicyVersion::new(8));
        let mut stale_snapshot = owner_snapshot(None);
        stale_snapshot.epoch = epoch(6);
        stale_snapshot.policy_version = PolicyVersion::new(8);
        assert_eq!(
            membership.complete_join(
                op(231),
                &stale_lifecycle,
                &stale_snapshot,
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite_pending_for(invite2, attempt2, member()),
                alias2(),
                assertion_custom(
                    space(),
                    owner(),
                    device(OWNER_DEVICE),
                    member(),
                    invite2,
                    attempt2,
                    epoch(6),
                    PolicyVersion::new(8),
                    op(231),
                    at(1010),
                    at(1110),
                ),
                policy(),
                at(1010),
            ),
            Err(MembershipError::SnapshotMismatch)
        );
        assert_eq!(membership_state(&membership), state);
        // Dựng lại: current == last_departure.account với nguyên
        // nhân commit chuyển chủ là InvalidRecord.
        assert_eq!(
            SpaceMembership::rehydrate(
                SpaceMembershipRecord::from_storage(
                    space(),
                    Some(CurrentMember {
                        account: member(),
                        joined_at: at(1010),
                        alias: alias2(),
                        invite_id: invite2,
                        join_attempt_id: attempt2,
                    }),
                    Some(LastDeparture {
                        account: member(),
                        alias: alias(),
                        invite_id: invite_id(),
                        join_attempt_id: attempt_id(),
                        cause: DepartureCause::System(cause),
                        departed_at: at(1000),
                    }),
                    4,
                    at(1010),
                    Some(MembershipLastOperation {
                        id: op(231),
                        fingerprint: MembershipOperationFingerprint::Join {
                            owner: owner(),
                            owner_device_id: device(OWNER_DEVICE),
                            member: member(),
                            invite_id: invite2,
                            join_attempt_id: attempt2,
                            alias: alias2(),
                            base_epoch: epoch(6),
                            base_policy_version: PolicyVersion::new(8),
                            expected_epoch: epoch(6),
                            expected_policy_version: PolicyVersion::new(9),
                        },
                        outcome: MembershipRecordedOutcome::Joined,
                        recorded_at: at(1010),
                    }),
                ),
                &ExpectedMembershipBinding {
                    space_id: space(),
                    owner: owner(),
                    current_member: Some(member()),
                    epoch: epoch(6),
                    policy_version: PolicyVersion::new(9),
                },
            )
            .err(),
            Some(MembershipError::InvalidRecord)
        );
        // Hợp lệ: chủ mới (người đã rời) mời người khác, hàng rào
        // đúng kỳ vọng commit; bản ghi dựng lại được.
        let lifecycle = lifecycle_open_owned(member(), None, epoch(6), PolicyVersion::new(8));
        let join_snapshot = snapshot(
            member(),
            device(MEMBER_DEVICE),
            AccountState::Active,
            MembershipState::Active(Role::Owner),
            DeviceState::Active(DeviceContext::Primary),
            member(),
            None,
            epoch(6),
            PolicyVersion::new(8),
        );
        let outcome = membership
            .complete_join(
                op(232),
                &lifecycle,
                &join_snapshot,
                other(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite_pending_owned(member(), invite2, attempt2, other(), at(800), at(850)),
                alias2(),
                assertion_custom(
                    space(),
                    member(),
                    device(MEMBER_DEVICE),
                    other(),
                    invite2,
                    attempt2,
                    epoch(6),
                    PolicyVersion::new(8),
                    op(232),
                    at(1010),
                    at(1110),
                ),
                policy(),
                at(1010),
            )
            .unwrap();
        assert!(matches!(outcome, MembershipOutcome::Joined { .. }));
        assert_eq!(membership.current_member().unwrap().account, other());
        assert_eq!(membership.generation(), 4);
        assert!(
            SpaceMembership::rehydrate(
                membership.to_record(),
                &ExpectedMembershipBinding {
                    space_id: space(),
                    owner: member(),
                    current_member: Some(other()),
                    epoch: epoch(6),
                    policy_version: PolicyVersion::new(9),
                },
            )
            .is_ok()
        );
    }

    #[test]
    fn security_poc_f_join_fence_rollback_after_leave_rejected_advanced_ok() {
        // PoC F: rời ở epoch 5/policy 7 (kỳ vọng 6/8) rồi tham gia
        // trình hàng rào quay lui 5/7 — hoặc thấp một trục — tái
        // dùng epoch bị chặn không đổi trạng thái; thao tác mới hàng
        // rào tiến (đổi cấu hình/xoay epoch) hợp lệ, dựng lại được.
        let mut membership = membership_joined();
        membership
            .leave(
                op(240),
                &lifecycle_open(Some(member())),
                &member_snapshot(DeviceContext::Primary),
                LeaveChoice::KeepItems,
                policy(),
                at(1000),
            )
            .unwrap();
        let state = membership_state(&membership);
        assert_eq!(membership.generation(), 3);
        let invite2 = InviteId::from_uuid(Uuid::from_u128(INVITE2)).unwrap();
        let attempt2 = JoinAttemptId::from_uuid(Uuid::from_u128(ATTEMPT2)).unwrap();
        for (index, (epoch_value, policy_value)) in [
            (epoch(5), PolicyVersion::new(7)),
            (epoch(6), PolicyVersion::new(7)),
            (epoch(5), PolicyVersion::new(8)),
        ]
        .into_iter()
        .enumerate()
        {
            let operation_id = op(241 + index as u128);
            let lifecycle = lifecycle_open_owned(owner(), None, epoch_value, policy_value);
            let mut join_snapshot = owner_snapshot(None);
            join_snapshot.epoch = epoch_value;
            join_snapshot.policy_version = policy_value;
            assert_eq!(
                membership.complete_join(
                    operation_id,
                    &lifecycle,
                    &join_snapshot,
                    member(),
                    AccountState::Active,
                    JoinEligibility::Eligible,
                    &invite_pending_for(invite2, attempt2, member()),
                    alias2(),
                    assertion_custom(
                        space(),
                        owner(),
                        device(OWNER_DEVICE),
                        member(),
                        invite2,
                        attempt2,
                        epoch_value,
                        policy_value,
                        operation_id,
                        at(1010),
                        at(1110),
                    ),
                    policy(),
                    at(1010),
                ),
                Err(MembershipError::SnapshotMismatch)
            );
            assert_eq!(membership_state(&membership), state);
        }
        let lifecycle = lifecycle_open_owned(owner(), None, epoch(7), PolicyVersion::new(10));
        let mut join_snapshot = owner_snapshot(None);
        join_snapshot.epoch = epoch(7);
        join_snapshot.policy_version = PolicyVersion::new(10);
        let outcome = membership
            .complete_join(
                op(244),
                &lifecycle,
                &join_snapshot,
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite_pending_for(invite2, attempt2, member()),
                alias2(),
                assertion_custom(
                    space(),
                    owner(),
                    device(OWNER_DEVICE),
                    member(),
                    invite2,
                    attempt2,
                    epoch(7),
                    PolicyVersion::new(10),
                    op(244),
                    at(1010),
                    at(1110),
                ),
                policy(),
                at(1010),
            )
            .unwrap();
        assert!(matches!(outcome, MembershipOutcome::Joined { .. }));
        assert_eq!(membership.generation(), 4);
        assert!(
            SpaceMembership::rehydrate(
                membership.to_record(),
                &ExpectedMembershipBinding {
                    space_id: space(),
                    owner: owner(),
                    current_member: Some(member()),
                    epoch: epoch(7),
                    policy_version: PolicyVersion::new(11),
                },
            )
            .is_ok()
        );
    }

    #[test]
    fn security_poc_d_assertion_before_invite_created_rejected_new_and_retry() {
        // PoC D: khẳng định quan sát trước mốc tạo lời mời bị chặn
        // ở tham gia mới lẫn thử lại, không đổi trạng thái; quan sát
        // đúng mốc tạo hợp lệ và dựng lại được, thử lại exact tươi
        // nhận AlreadyApplied.
        let mut membership = membership_empty();
        let mut lifecycle = lifecycle_open(None);
        let mut invite = invite_pending_owned(
            owner(),
            invite_id(),
            attempt_id(),
            member(),
            at(950),
            at(960),
        );
        let state = membership_state(&membership);
        assert_eq!(
            membership.complete_join(
                op(250),
                &lifecycle,
                &owner_snapshot(None),
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite,
                alias(),
                assertion_custom(
                    space(),
                    owner(),
                    device(OWNER_DEVICE),
                    member(),
                    invite_id(),
                    attempt_id(),
                    epoch(5),
                    PolicyVersion::new(7),
                    op(250),
                    at(920),
                    at(1020),
                ),
                policy(),
                at(1000),
            ),
            Err(MembershipError::AssertionMismatch)
        );
        assert_eq!(membership_state(&membership), state);
        let outcome = membership
            .complete_join(
                op(251),
                &lifecycle,
                &owner_snapshot(None),
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite,
                alias(),
                assertion_custom(
                    space(),
                    owner(),
                    device(OWNER_DEVICE),
                    member(),
                    invite_id(),
                    attempt_id(),
                    epoch(5),
                    PolicyVersion::new(7),
                    op(251),
                    at(950),
                    at(1050),
                ),
                policy(),
                at(1000),
            )
            .unwrap();
        assert!(matches!(outcome, MembershipOutcome::Joined { .. }));
        assert!(
            SpaceMembership::rehydrate(
                membership.to_record(),
                &ExpectedMembershipBinding {
                    space_id: space(),
                    owner: owner(),
                    current_member: Some(member()),
                    epoch: epoch(5),
                    policy_version: PolicyVersion::new(8),
                },
            )
            .is_ok()
        );
        invite
            .record_join_outcome(
                JoinOutcomeRecorder::Owner(owner()),
                JoinOutcome::Accepted,
                at(1000),
            )
            .unwrap();
        lifecycle
            .observe_member_joined(
                LifecycleOperationId::from_uuid(Uuid::from_u128(2030)).unwrap(),
                member(),
                at(1000),
            )
            .unwrap();
        let mut retry_snapshot = owner_snapshot(Some(member()));
        retry_snapshot.policy_version = PolicyVersion::new(8);
        let joined_state = membership_state(&membership);
        let retry_assertion = |observed_at: UnixSeconds, valid_until: UnixSeconds| {
            assertion_custom(
                space(),
                owner(),
                device(OWNER_DEVICE),
                member(),
                invite_id(),
                attempt_id(),
                epoch(5),
                PolicyVersion::new(8),
                op(251),
                observed_at,
                valid_until,
            )
        };
        assert_eq!(
            membership.complete_join(
                op(251),
                &lifecycle,
                &retry_snapshot,
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite,
                alias(),
                retry_assertion(at(940), at(1040)),
                policy(),
                at(1001),
            ),
            Err(MembershipError::AssertionMismatch)
        );
        assert_eq!(membership_state(&membership), joined_state);
        assert_eq!(
            membership.complete_join(
                op(251),
                &lifecycle,
                &retry_snapshot,
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite,
                alias(),
                retry_assertion(at(1001), at(1101)),
                policy(),
                at(1001),
            ),
            Ok(MembershipOutcome::AlreadyApplied)
        );
        assert_eq!(membership_state(&membership), joined_state);
    }

    #[test]
    fn security_poc_e_invite_created_in_future_rejected_new_and_retry() {
        // PoC E: lời mời created_at ở tương lai trình Pending (mới)
        // hoặc Accepted (thử lại) đều bị chặn không đổi trạng thái;
        // created_at đúng now hợp lệ, dựng lại được, thử lại exact
        // nhận AlreadyApplied. Không TTL chờ: chỉ mốc tạo tương lai
        // bị chặn.
        let mut membership = membership_empty();
        let mut lifecycle = lifecycle_open(None);
        let future_invite = |outcome: JoinOutcome| {
            Invite::rehydrate(InviteRecord {
                id: invite_id(),
                space_id: space(),
                owner_id: owner(),
                created_at: at(1050),
                expires_at: at(1050 + 72 * 60 * 60),
                consumed_at: Some(at(1050)),
                state: InviteState::Consumed {
                    by: member(),
                    attempt: attempt_id(),
                    outcome,
                },
            })
            .unwrap()
        };
        let state = membership_state(&membership);
        assert_eq!(
            membership.complete_join(
                op(260),
                &lifecycle,
                &owner_snapshot(None),
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &future_invite(JoinOutcome::Pending),
                alias(),
                assertion(op(260)),
                policy(),
                at(1000),
            ),
            Err(MembershipError::InviteMismatch)
        );
        assert_eq!(membership_state(&membership), state);
        let mut invite = invite_pending_owned(
            owner(),
            invite_id(),
            attempt_id(),
            member(),
            at(1000),
            at(1000),
        );
        let outcome = membership
            .complete_join(
                op(261),
                &lifecycle,
                &owner_snapshot(None),
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite,
                alias(),
                assertion(op(261)),
                policy(),
                at(1000),
            )
            .unwrap();
        assert!(matches!(outcome, MembershipOutcome::Joined { .. }));
        assert!(
            SpaceMembership::rehydrate(
                membership.to_record(),
                &ExpectedMembershipBinding {
                    space_id: space(),
                    owner: owner(),
                    current_member: Some(member()),
                    epoch: epoch(5),
                    policy_version: PolicyVersion::new(8),
                },
            )
            .is_ok()
        );
        invite
            .record_join_outcome(
                JoinOutcomeRecorder::Owner(owner()),
                JoinOutcome::Accepted,
                at(1000),
            )
            .unwrap();
        lifecycle
            .observe_member_joined(
                LifecycleOperationId::from_uuid(Uuid::from_u128(2031)).unwrap(),
                member(),
                at(1000),
            )
            .unwrap();
        let mut retry_snapshot = owner_snapshot(Some(member()));
        retry_snapshot.policy_version = PolicyVersion::new(8);
        let joined_state = membership_state(&membership);
        let retry_assertion = || {
            assertion_custom(
                space(),
                owner(),
                device(OWNER_DEVICE),
                member(),
                invite_id(),
                attempt_id(),
                epoch(5),
                PolicyVersion::new(8),
                op(261),
                at(1001),
                at(1101),
            )
        };
        assert_eq!(
            membership.complete_join(
                op(261),
                &lifecycle,
                &retry_snapshot,
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &future_invite(JoinOutcome::Accepted),
                alias(),
                retry_assertion(),
                policy(),
                at(1001),
            ),
            Err(MembershipError::InviteMismatch)
        );
        assert_eq!(membership_state(&membership), joined_state);
        assert_eq!(
            membership.complete_join(
                op(261),
                &lifecycle,
                &retry_snapshot,
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite,
                alias(),
                retry_assertion(),
                policy(),
                at(1001),
            ),
            Ok(MembershipOutcome::AlreadyApplied)
        );
        assert_eq!(membership_state(&membership), joined_state);
    }

    #[test]
    fn security_poc_owner_continuity_transplant_variants_advanced_fence() {
        // Biến thể C/F: hàng rào tiến cao không cứu chủ đứt liên tục
        // với fingerprint thao tác cuối (Join/Leave/commit chuyển
        // chủ, chủ cấy ghép là thành viên cũ hay người thứ ba); chủ
        // liên tục + hàng rào tiến một trục cho thao tác mới hợp lệ
        // và bản ghi dựng lại được.
        let invite2 = InviteId::from_uuid(Uuid::from_u128(INVITE2)).unwrap();
        let attempt2 = JoinAttemptId::from_uuid(Uuid::from_u128(ATTEMPT2)).unwrap();
        // Fingerprint Join (chủ owner, kỳ vọng 5/7): chủ cấy ghép
        // member trình tham gia người khác bị chặn trước cả
        // MemberAlreadyPresent.
        let mut membership = membership_joined();
        let state = membership_state(&membership);
        let lifecycle = lifecycle_open_owned(member(), None, epoch(5), PolicyVersion::new(7));
        let join_snapshot = snapshot(
            member(),
            device(MEMBER_DEVICE),
            AccountState::Active,
            MembershipState::Active(Role::Owner),
            DeviceState::Active(DeviceContext::Primary),
            member(),
            None,
            epoch(5),
            PolicyVersion::new(7),
        );
        assert_eq!(
            membership.complete_join(
                op(270),
                &lifecycle,
                &join_snapshot,
                other(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite_pending_owned(member(), invite2, attempt2, other(), at(800), at(850)),
                alias2(),
                assertion_custom(
                    space(),
                    member(),
                    device(MEMBER_DEVICE),
                    other(),
                    invite2,
                    attempt2,
                    epoch(5),
                    PolicyVersion::new(7),
                    op(270),
                    at(1000),
                    at(1100),
                ),
                policy(),
                at(1000),
            ),
            Err(MembershipError::SnapshotMismatch)
        );
        assert_eq!(membership_state(&membership), state);
        // Fingerprint Leave (kỳ vọng 6/8): cả member lẫn người thứ
        // ba làm chủ ở hàng rào tiến 7/10 đều bị chặn.
        let mut membership = membership_joined();
        membership
            .leave(
                op(271),
                &lifecycle_open(Some(member())),
                &member_snapshot(DeviceContext::Primary),
                LeaveChoice::KeepItems,
                policy(),
                at(1000),
            )
            .unwrap();
        let state = membership_state(&membership);
        for (index, (transplant, transplant_device, candidate)) in [
            (member(), MEMBER_DEVICE, other()),
            (other(), OTHER_DEVICE, member()),
        ]
        .into_iter()
        .enumerate()
        {
            let operation_id = op(272 + index as u128);
            let lifecycle =
                lifecycle_open_owned(transplant, None, epoch(7), PolicyVersion::new(10));
            let join_snapshot = snapshot(
                transplant,
                device(transplant_device),
                AccountState::Active,
                MembershipState::Active(Role::Owner),
                DeviceState::Active(DeviceContext::Primary),
                transplant,
                None,
                epoch(7),
                PolicyVersion::new(10),
            );
            assert_eq!(
                membership.complete_join(
                    operation_id,
                    &lifecycle,
                    &join_snapshot,
                    candidate,
                    AccountState::Active,
                    JoinEligibility::Eligible,
                    &invite_pending_owned(
                        transplant,
                        invite2,
                        attempt2,
                        candidate,
                        at(800),
                        at(850),
                    ),
                    alias2(),
                    assertion_custom(
                        space(),
                        transplant,
                        device(transplant_device),
                        candidate,
                        invite2,
                        attempt2,
                        epoch(7),
                        PolicyVersion::new(10),
                        operation_id,
                        at(1010),
                        at(1110),
                    ),
                    policy(),
                    at(1010),
                ),
                Err(MembershipError::SnapshotMismatch)
            );
            assert_eq!(membership_state(&membership), state);
        }
        // Chủ liên tục, hàng rào tiến một trục (epoch đúng kỳ vọng,
        // policy tiến): thao tác mới hợp lệ, dựng lại được.
        let lifecycle = lifecycle_open_owned(owner(), None, epoch(6), PolicyVersion::new(10));
        let mut join_snapshot = owner_snapshot(None);
        join_snapshot.epoch = epoch(6);
        join_snapshot.policy_version = PolicyVersion::new(10);
        assert!(matches!(
            membership.complete_join(
                op(274),
                &lifecycle,
                &join_snapshot,
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite_pending_for(invite2, attempt2, member()),
                alias2(),
                assertion_custom(
                    space(),
                    owner(),
                    device(OWNER_DEVICE),
                    member(),
                    invite2,
                    attempt2,
                    epoch(6),
                    PolicyVersion::new(10),
                    op(274),
                    at(1010),
                    at(1110),
                ),
                policy(),
                at(1010),
            ),
            Ok(MembershipOutcome::Joined { .. })
        ));
        assert!(
            SpaceMembership::rehydrate(
                membership.to_record(),
                &ExpectedMembershipBinding {
                    space_id: space(),
                    owner: owner(),
                    current_member: Some(member()),
                    epoch: epoch(6),
                    policy_version: PolicyVersion::new(11),
                },
            )
            .is_ok()
        );
        // Fingerprint commit chuyển chủ (kỳ vọng 6/8, chủ liên tục
        // là member): người thứ ba làm chủ ở hàng rào tiến bị chặn;
        // chủ mới hàng rào tiến một trục (epoch) mời hợp lệ.
        let cause = SystemDepartureCause::OwnershipTransferCommitted;
        let mut membership = membership_joined();
        membership
            .observe_system_departure(
                op(275),
                &system_lifecycle(cause),
                &system_snapshot(cause),
                cause,
                LeaveChoice::KeepItems,
                policy(),
                at(1000),
            )
            .unwrap();
        let state = membership_state(&membership);
        let lifecycle = lifecycle_open_owned(other(), None, epoch(7), PolicyVersion::new(10));
        let join_snapshot = snapshot(
            other(),
            device(OTHER_DEVICE),
            AccountState::Active,
            MembershipState::Active(Role::Owner),
            DeviceState::Active(DeviceContext::Primary),
            other(),
            None,
            epoch(7),
            PolicyVersion::new(10),
        );
        assert_eq!(
            membership.complete_join(
                op(276),
                &lifecycle,
                &join_snapshot,
                owner(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite_pending_owned(other(), invite2, attempt2, owner(), at(800), at(850)),
                alias2(),
                assertion_custom(
                    space(),
                    other(),
                    device(OTHER_DEVICE),
                    owner(),
                    invite2,
                    attempt2,
                    epoch(7),
                    PolicyVersion::new(10),
                    op(276),
                    at(1010),
                    at(1110),
                ),
                policy(),
                at(1010),
            ),
            Err(MembershipError::SnapshotMismatch)
        );
        assert_eq!(membership_state(&membership), state);
        let lifecycle = lifecycle_open_owned(member(), None, epoch(7), PolicyVersion::new(8));
        let join_snapshot = snapshot(
            member(),
            device(MEMBER_DEVICE),
            AccountState::Active,
            MembershipState::Active(Role::Owner),
            DeviceState::Active(DeviceContext::Primary),
            member(),
            None,
            epoch(7),
            PolicyVersion::new(8),
        );
        assert!(matches!(
            membership.complete_join(
                op(277),
                &lifecycle,
                &join_snapshot,
                other(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite_pending_owned(member(), invite2, attempt2, other(), at(800), at(850)),
                alias2(),
                assertion_custom(
                    space(),
                    member(),
                    device(MEMBER_DEVICE),
                    other(),
                    invite2,
                    attempt2,
                    epoch(7),
                    PolicyVersion::new(8),
                    op(277),
                    at(1010),
                    at(1110),
                ),
                policy(),
                at(1010),
            ),
            Ok(MembershipOutcome::Joined { .. })
        ));
        assert!(
            SpaceMembership::rehydrate(
                membership.to_record(),
                &ExpectedMembershipBinding {
                    space_id: space(),
                    owner: member(),
                    current_member: Some(other()),
                    epoch: epoch(7),
                    policy_version: PolicyVersion::new(9),
                },
            )
            .is_ok()
        );
    }

    #[test]
    fn security_poc_fence_low_one_axis_departure_ops_and_rehydrate() {
        // Biến thể F ngoài tham gia: thấp một trục (trục còn lại
        // tiến rất cao) chặn tự rời/rời hệ thống và dựng lại; thao
        // tác rời mới hàng rào tiến một trục hợp lệ, dựng lại được.
        // Đóng tài khoản (B) hàng rào tiến vẫn đóng chính tài khoản
        // đã đóng và bí danh lần rời của người khác.
        for (epoch_value, policy_value) in [
            (epoch(4), PolicyVersion::new(100)),
            (epoch(100), PolicyVersion::new(6)),
        ] {
            let mut membership = membership_joined();
            let state = membership_state(&membership);
            let lifecycle = lifecycle_custom(
                LifecyclePhase::Open,
                Some(member()),
                false,
                false,
                false,
                false,
                false,
                epoch_value,
                policy_value,
                Vec::new(),
            );
            let mut leave_snapshot = member_snapshot(DeviceContext::Primary);
            leave_snapshot.epoch = epoch_value;
            leave_snapshot.policy_version = policy_value;
            assert_eq!(
                membership.leave(
                    op(280),
                    &lifecycle,
                    &leave_snapshot,
                    LeaveChoice::KeepItems,
                    policy(),
                    at(1000),
                ),
                Err(MembershipError::SnapshotMismatch)
            );
            let mut closed_snapshot = system_snapshot(SystemDepartureCause::MemberAccountClosed);
            closed_snapshot.epoch = epoch_value;
            closed_snapshot.policy_version = policy_value;
            assert_eq!(
                membership.observe_system_departure(
                    op(281),
                    &lifecycle,
                    &closed_snapshot,
                    SystemDepartureCause::MemberAccountClosed,
                    LeaveChoice::KeepItems,
                    policy(),
                    at(1000),
                ),
                Err(MembershipError::SnapshotMismatch)
            );
            assert_eq!(membership_state(&membership), state);
            // Dựng lại: hàng rào thấp một trục, trục còn lại tiến
            // cao, vẫn InvalidRecord (kỳ vọng rời 6/8).
            let mut binding = departed_binding();
            binding.epoch = if epoch_value == epoch(4) {
                epoch(5)
            } else {
                epoch(100)
            };
            binding.policy_version = if policy_value == PolicyVersion::new(6) {
                PolicyVersion::new(7)
            } else {
                PolicyVersion::new(100)
            };
            assert_eq!(
                SpaceMembership::rehydrate(departed_record(3), &binding).err(),
                Some(MembershipError::InvalidRecord)
            );
            // Chủ hàng rào cấy ghép khi dựng lại cũng InvalidRecord.
            let mut binding = departed_binding();
            binding.owner = other();
            assert_eq!(
                SpaceMembership::rehydrate(departed_record(3), &binding).err(),
                Some(MembershipError::InvalidRecord)
            );
        }
        // Thao tác rời mới hàng rào tiến một trục (epoch 6/policy
        // đúng kỳ vọng 7) hợp lệ và dựng lại được ở 7/8.
        let mut membership = membership_joined();
        let lifecycle = lifecycle_custom(
            LifecyclePhase::Open,
            Some(member()),
            false,
            false,
            false,
            false,
            false,
            epoch(6),
            PolicyVersion::new(7),
            Vec::new(),
        );
        let mut leave_snapshot = member_snapshot(DeviceContext::Primary);
        leave_snapshot.epoch = epoch(6);
        assert!(matches!(
            membership.leave(
                op(282),
                &lifecycle,
                &leave_snapshot,
                LeaveChoice::KeepItems,
                policy(),
                at(1000),
            ),
            Ok(MembershipOutcome::Left { .. })
        ));
        assert!(
            SpaceMembership::rehydrate(
                membership.to_record(),
                &ExpectedMembershipBinding {
                    space_id: space(),
                    owner: owner(),
                    current_member: None,
                    epoch: epoch(7),
                    policy_version: PolicyVersion::new(8),
                },
            )
            .is_ok()
        );
        // B biến thể hàng rào tiến: tài khoản đã đóng vẫn bị đóng,
        // người khác dùng lại bí danh lần rời bị chặn vô điều kiện.
        let cause = SystemDepartureCause::MemberAccountClosed;
        let mut membership = membership_joined();
        membership
            .observe_system_departure(
                op(283),
                &system_lifecycle(cause),
                &system_snapshot(cause),
                cause,
                LeaveChoice::KeepItems,
                policy(),
                at(1000),
            )
            .unwrap();
        let state = membership_state(&membership);
        let invite2 = InviteId::from_uuid(Uuid::from_u128(INVITE2)).unwrap();
        let attempt2 = JoinAttemptId::from_uuid(Uuid::from_u128(ATTEMPT2)).unwrap();
        let lifecycle = lifecycle_open_owned(owner(), None, epoch(7), PolicyVersion::new(10));
        let mut join_snapshot = owner_snapshot(None);
        join_snapshot.epoch = epoch(7);
        join_snapshot.policy_version = PolicyVersion::new(10);
        for (operation_id, candidate, alias_value, expected) in [
            (
                op(284),
                member(),
                alias2(),
                MembershipError::CandidateNotActive,
            ),
            (op(285), other(), alias(), MembershipError::AliasReused),
        ] {
            assert_eq!(
                membership.complete_join(
                    operation_id,
                    &lifecycle,
                    &join_snapshot,
                    candidate,
                    AccountState::Active,
                    JoinEligibility::Eligible,
                    &invite_pending_for(invite2, attempt2, candidate),
                    alias_value,
                    assertion_custom(
                        space(),
                        owner(),
                        device(OWNER_DEVICE),
                        candidate,
                        invite2,
                        attempt2,
                        epoch(7),
                        PolicyVersion::new(10),
                        operation_id,
                        at(1010),
                        at(1110),
                    ),
                    policy(),
                    at(1010),
                ),
                Err(expected)
            );
            assert_eq!(membership_state(&membership), state);
        }
    }

    #[test]
    fn security_poc_space_deleted_retry_policy_plus_one_exact_only() {
        // Thử lại SpaceDeleted: policy kỳ vọng +1 chỉ khi pha đã
        // Deleted và epoch đúng kỳ vọng; +1 ở pha khác, thiếu +1,
        // +2, thấp một trục đều SnapshotMismatch không đổi trạng
        // thái. Tham gia mới ở hàng rào đã tiến +1 vẫn InvalidPhase
        // (biến thể A). Đúng Deleted + policy +1 nhận AlreadyApplied.
        let cause = SystemDepartureCause::SpaceDeleted;
        let mut membership = membership_joined();
        membership
            .observe_system_departure(
                op(290),
                &system_lifecycle(cause),
                &system_snapshot(cause),
                cause,
                LeaveChoice::KeepItems,
                policy(),
                at(1000),
            )
            .unwrap();
        let state = membership_state(&membership);
        let deleted_phase = LifecyclePhase::Deleted {
            cause: DeleteCause::Requested,
            deleted_at: at(900),
        };
        let retry_snapshot = |epoch_value: Epoch, policy_value: PolicyVersion| {
            snapshot(
                member(),
                device(MEMBER_DEVICE),
                AccountState::Active,
                MembershipState::NotMember,
                DeviceState::Active(DeviceContext::Secondary),
                owner(),
                None,
                epoch_value,
                policy_value,
            )
        };
        for (phase, epoch_value, policy_value) in [
            (phase_delete_pending(), epoch(6), PolicyVersion::new(9)),
            (LifecyclePhase::Open, epoch(6), PolicyVersion::new(9)),
            (deleted_phase, epoch(6), PolicyVersion::new(8)),
            (deleted_phase, epoch(6), PolicyVersion::new(10)),
            (deleted_phase, epoch(5), PolicyVersion::new(9)),
            (deleted_phase, epoch(6), PolicyVersion::new(7)),
        ] {
            let lifecycle = lifecycle_custom(
                phase,
                None,
                false,
                false,
                false,
                false,
                false,
                epoch_value,
                policy_value,
                Vec::new(),
            );
            assert_eq!(
                membership.observe_system_departure(
                    op(290),
                    &lifecycle,
                    &retry_snapshot(epoch_value, policy_value),
                    cause,
                    LeaveChoice::KeepItems,
                    policy(),
                    at(1001),
                ),
                Err(MembershipError::SnapshotMismatch)
            );
            assert_eq!(membership_state(&membership), state);
        }
        // Tham gia mới hàng rào tiến (6/9) vẫn đóng mọi ứng viên.
        let invite2 = InviteId::from_uuid(Uuid::from_u128(INVITE2)).unwrap();
        let attempt2 = JoinAttemptId::from_uuid(Uuid::from_u128(ATTEMPT2)).unwrap();
        let lifecycle = lifecycle_open_owned(owner(), None, epoch(6), PolicyVersion::new(9));
        let mut join_snapshot = owner_snapshot(None);
        join_snapshot.epoch = epoch(6);
        join_snapshot.policy_version = PolicyVersion::new(9);
        assert_eq!(
            membership.complete_join(
                op(291),
                &lifecycle,
                &join_snapshot,
                other(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite_pending_for(invite2, attempt2, other()),
                alias2(),
                assertion_custom(
                    space(),
                    owner(),
                    device(OWNER_DEVICE),
                    other(),
                    invite2,
                    attempt2,
                    epoch(6),
                    PolicyVersion::new(9),
                    op(291),
                    at(1010),
                    at(1110),
                ),
                policy(),
                at(1010),
            ),
            Err(MembershipError::InvalidPhase)
        );
        assert_eq!(membership_state(&membership), state);
        // Đúng Deleted + policy kỳ vọng +1: AlreadyApplied.
        let lifecycle = lifecycle_custom(
            deleted_phase,
            None,
            false,
            false,
            false,
            false,
            false,
            epoch(6),
            PolicyVersion::new(9),
            Vec::new(),
        );
        assert_eq!(
            membership.observe_system_departure(
                op(290),
                &lifecycle,
                &retry_snapshot(epoch(6), PolicyVersion::new(9)),
                cause,
                LeaveChoice::KeepItems,
                policy(),
                at(1001),
            ),
            Ok(MembershipOutcome::AlreadyApplied)
        );
        assert_eq!(membership_state(&membership), state);
    }

    #[test]
    fn security_poc_rehydrate_transfer_commit_same_current_variants() {
        // Dựng lại sau commit chuyển chủ: chủ hàng rào phải là
        // người đã rời (chủ cũ/người thứ ba InvalidRecord, hàng rào
        // tiến hợp lệ); current trùng người đã rời, current cấy
        // ghép không qua tham gia, hay fingerprint Join chủ ==
        // thành viên đều InvalidRecord.
        let cause = SystemDepartureCause::OwnershipTransferCommitted;
        let invite2 = InviteId::from_uuid(Uuid::from_u128(INVITE2)).unwrap();
        let attempt2 = JoinAttemptId::from_uuid(Uuid::from_u128(ATTEMPT2)).unwrap();
        let departure = LastDeparture {
            account: member(),
            alias: alias(),
            invite_id: invite_id(),
            join_attempt_id: attempt_id(),
            cause: DepartureCause::System(cause),
            departed_at: at(1000),
        };
        let transfer_fingerprint = MembershipOperationFingerprint::SystemDeparture {
            owner: owner(),
            member: member(),
            member_device_id: device(MEMBER_DEVICE),
            cause,
            choice: LeaveChoice::KeepItems,
            invite_id: invite_id(),
            join_attempt_id: attempt_id(),
            alias: alias(),
            base_epoch: epoch(5),
            base_policy_version: PolicyVersion::new(7),
            expected_epoch: epoch(6),
            expected_policy_version: PolicyVersion::new(8),
        };
        let departed = || {
            SpaceMembershipRecord::from_storage(
                space(),
                None,
                Some(departure),
                3,
                at(1000),
                Some(MembershipLastOperation {
                    id: op(295),
                    fingerprint: transfer_fingerprint,
                    outcome: MembershipRecordedOutcome::SystemDepartureRecorded,
                    recorded_at: at(1000),
                }),
            )
        };
        let binding =
            |owner_value: AccountId,
             current_member: Option<AccountId>,
             epoch_value: Epoch,
             policy_value: PolicyVersion| ExpectedMembershipBinding {
                space_id: space(),
                owner: owner_value,
                current_member,
                epoch: epoch_value,
                policy_version: policy_value,
            };
        assert!(
            SpaceMembership::rehydrate(
                departed(),
                &binding(member(), None, epoch(7), PolicyVersion::new(10)),
            )
            .is_ok()
        );
        for transplant in [owner(), other()] {
            assert_eq!(
                SpaceMembership::rehydrate(
                    departed(),
                    &binding(transplant, None, epoch(6), PolicyVersion::new(8)),
                )
                .err(),
                Some(MembershipError::InvalidRecord)
            );
        }
        // current trùng người đã rời do commit, thao tác cuối vẫn
        // là rời hệ thống commit, chủ hàng rào là chính người đó.
        let same_current = SpaceMembershipRecord::from_storage(
            space(),
            Some(CurrentMember {
                account: member(),
                joined_at: at(1000),
                alias: alias2(),
                invite_id: invite2,
                join_attempt_id: attempt2,
            }),
            Some(departure),
            4,
            at(1000),
            Some(MembershipLastOperation {
                id: op(295),
                fingerprint: transfer_fingerprint,
                outcome: MembershipRecordedOutcome::SystemDepartureRecorded,
                recorded_at: at(1000),
            }),
        );
        assert_eq!(
            SpaceMembership::rehydrate(
                same_current,
                &binding(member(), Some(member()), epoch(6), PolicyVersion::new(8)),
            )
            .err(),
            Some(MembershipError::InvalidRecord)
        );
        // current người khác xuất hiện không qua fingerprint tham
        // gia (thao tác cuối vẫn là commit).
        let transplanted_current = SpaceMembershipRecord::from_storage(
            space(),
            Some(CurrentMember {
                account: other(),
                joined_at: at(1000),
                alias: alias2(),
                invite_id: invite2,
                join_attempt_id: attempt2,
            }),
            Some(departure),
            4,
            at(1000),
            Some(MembershipLastOperation {
                id: op(295),
                fingerprint: transfer_fingerprint,
                outcome: MembershipRecordedOutcome::SystemDepartureRecorded,
                recorded_at: at(1000),
            }),
        );
        assert_eq!(
            SpaceMembership::rehydrate(
                transplanted_current,
                &binding(member(), Some(other()), epoch(6), PolicyVersion::new(8)),
            )
            .err(),
            Some(MembershipError::InvalidRecord)
        );
        // Fingerprint Join chủ mới == thành viên hiện tại trùng
        // người đã rời do commit.
        let join_same = SpaceMembershipRecord::from_storage(
            space(),
            Some(CurrentMember {
                account: member(),
                joined_at: at(1010),
                alias: alias2(),
                invite_id: invite2,
                join_attempt_id: attempt2,
            }),
            Some(departure),
            4,
            at(1010),
            Some(MembershipLastOperation {
                id: op(296),
                fingerprint: MembershipOperationFingerprint::Join {
                    owner: member(),
                    owner_device_id: device(MEMBER_DEVICE),
                    member: member(),
                    invite_id: invite2,
                    join_attempt_id: attempt2,
                    alias: alias2(),
                    base_epoch: epoch(6),
                    base_policy_version: PolicyVersion::new(8),
                    expected_epoch: epoch(6),
                    expected_policy_version: PolicyVersion::new(9),
                },
                outcome: MembershipRecordedOutcome::Joined,
                recorded_at: at(1010),
            }),
        );
        assert_eq!(
            SpaceMembership::rehydrate(
                join_same,
                &binding(member(), Some(member()), epoch(6), PolicyVersion::new(9)),
            )
            .err(),
            Some(MembershipError::InvalidRecord)
        );
    }

    #[test]
    fn qa_join_at_exact_last_event_and_leave_at_joined_at() {
        // now == last_event_at không phải rollback.
        let mut membership = SpaceMembership::create(space(), at(1000));
        let lifecycle = lifecycle_open(None);
        assert!(try_join(&mut membership, &lifecycle, &owner_snapshot(None), op(150)).is_ok());
        let mut membership = membership_joined();
        let lifecycle = lifecycle_open(Some(member()));
        assert!(
            membership
                .leave(
                    op(151),
                    &lifecycle,
                    &member_snapshot(DeviceContext::Secondary),
                    LeaveChoice::KeepItems,
                    policy(),
                    at(900),
                )
                .is_ok()
        );
    }

    #[test]
    fn cto_window_cap_matrix_entry_boundaries_and_exact_retry() {
        // Ma trận trần CTO 300 qua entry thật complete_join (cửa sổ
        // khẳng định dài 100): 299/300 qua, 301/0/-1/i64::MAX là
        // InvalidPolicy không mutate; struct-literal và gán lại
        // trường pub từ constructor cto() đều bị chặn.
        let lifecycle = lifecycle_open(None);
        let snapshot_value = owner_snapshot(None);
        let invite = invite_pending();
        let join = |membership: &mut SpaceMembership,
                    observed: i64,
                    valid: i64,
                    now: i64,
                    policy_value: MembershipPolicy| {
            membership.complete_join(
                op(900),
                &lifecycle,
                &snapshot_value,
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite,
                alias(),
                assertion_custom(
                    space(),
                    owner(),
                    device(OWNER_DEVICE),
                    member(),
                    invite_id(),
                    attempt_id(),
                    epoch(5),
                    PolicyVersion::new(7),
                    op(900),
                    at(observed),
                    at(valid),
                ),
                policy_value,
                at(now),
            )
        };
        for cap in [299, 300] {
            let mut membership = membership_empty();
            assert!(
                join(
                    &mut membership,
                    1000,
                    1100,
                    1000,
                    MembershipPolicy {
                        max_evidence_window_secs: cap,
                    },
                )
                .is_ok(),
                "cap={cap}"
            );
        }
        let mut pub_policy = MembershipPolicy::cto();
        pub_policy.max_evidence_window_secs = 301;
        for policy_value in [
            MembershipPolicy {
                max_evidence_window_secs: 301,
            },
            MembershipPolicy {
                max_evidence_window_secs: 0,
            },
            MembershipPolicy {
                max_evidence_window_secs: -1,
            },
            MembershipPolicy {
                max_evidence_window_secs: i64::MAX,
            },
            pub_policy,
        ] {
            let mut membership = membership_empty();
            let state = membership_state(&membership);
            assert_eq!(
                join(&mut membership, 1000, 1100, 1000, policy_value),
                Err(MembershipError::InvalidPolicy)
            );
            assert_eq!(membership_state(&membership), state);
        }
        // Biên độ dài đúng trần/quá 1, now = valid-1/valid,
        // observed > now.
        let mut membership = membership_empty();
        assert!(join(&mut membership, 1000, 1300, 1000, policy()).is_ok());
        let mut membership = membership_empty();
        assert_eq!(
            join(&mut membership, 1000, 1301, 1000, policy()),
            Err(MembershipError::AssertionWindowTooLong)
        );
        let mut membership = membership_empty();
        assert!(join(&mut membership, 1000, 1100, 1099, policy()).is_ok());
        for (observed, valid, now) in [(1000, 1100, 1100), (1001, 1100, 1000)] {
            let mut membership = membership_empty();
            assert_eq!(
                join(&mut membership, observed, valid, now, policy()),
                Err(MembershipError::AssertionOutsideValidityWindow)
            );
        }
        // Thử lại exact thu hồi: chính sách 301 bị InvalidPolicy
        // không đổi trạng thái, chính sách đúng trần 300 nhận
        // AlreadyApplied.
        let mut membership = membership_joined();
        let mut lifecycle = lifecycle_open(Some(member()));
        membership
            .revoke_member(
                op(901),
                &lifecycle,
                &owner_snapshot(Some(member())),
                grant(op(901)),
                policy(),
                at(1000),
            )
            .unwrap();
        lifecycle
            .observe_member_departure(
                LifecycleOperationId::from_uuid(Uuid::from_u128(2901)).unwrap(),
                member(),
                at(1000),
            )
            .unwrap();
        let mut current_snapshot = owner_snapshot(None);
        current_snapshot.epoch = epoch(6);
        current_snapshot.policy_version = PolicyVersion::new(8);
        let state = membership_state(&membership);
        assert_eq!(
            membership.revoke_member(
                op(901),
                &lifecycle,
                &current_snapshot,
                grant_at(
                    op(901),
                    member(),
                    ReauthenticationMethod::VaultPassword,
                    at(1001),
                    at(1101),
                    at(1001),
                ),
                MembershipPolicy {
                    max_evidence_window_secs: 301,
                },
                at(1001),
            ),
            Err(MembershipError::InvalidPolicy)
        );
        assert_eq!(membership_state(&membership), state);
        // Chính sách chặt hơn (99 < cửa sổ grant 100) ở thử lại
        // exact: lỗi cửa sổ trước AlreadyApplied.
        assert_eq!(
            membership.revoke_member(
                op(901),
                &lifecycle,
                &current_snapshot,
                grant_at(
                    op(901),
                    member(),
                    ReauthenticationMethod::VaultPassword,
                    at(1001),
                    at(1101),
                    at(1001),
                ),
                MembershipPolicy {
                    max_evidence_window_secs: 99,
                },
                at(1001),
            ),
            Err(MembershipError::GrantWindowTooLong)
        );
        assert_eq!(membership_state(&membership), state);
        assert_eq!(
            membership.revoke_member(
                op(901),
                &lifecycle,
                &current_snapshot,
                grant_at(
                    op(901),
                    member(),
                    ReauthenticationMethod::VaultPassword,
                    at(1001),
                    at(1101),
                    at(1001),
                ),
                policy(),
                at(1001),
            ),
            Ok(MembershipOutcome::AlreadyApplied)
        );
        assert_eq!(membership_state(&membership), state);
    }

    #[test]
    fn qa_window_cap_one_negative_zero_and_extreme_exact() {
        let lifecycle = lifecycle_open(None);
        let snapshot_value = owner_snapshot(None);
        let invite = invite_pending();
        let cap_one = MembershipPolicy {
            max_evidence_window_secs: 1,
        };
        let join_with = |membership: &mut SpaceMembership,
                         observed: i64,
                         valid: i64,
                         policy_value: MembershipPolicy| {
            membership.complete_join(
                op(400),
                &lifecycle,
                &snapshot_value,
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite,
                alias(),
                assertion_custom(
                    space(),
                    owner(),
                    device(OWNER_DEVICE),
                    member(),
                    invite_id(),
                    attempt_id(),
                    epoch(5),
                    PolicyVersion::new(7),
                    op(400),
                    at(observed),
                    at(valid),
                ),
                policy_value,
                at(1000),
            )
        };
        // Cap nhỏ nhất dương: observed == now, valid == now + 1.
        let mut membership = membership_empty();
        assert!(join_with(&mut membership, 1000, 1001, cap_one).is_ok());
        assert_eq!(membership.current_member().unwrap().joined_at, at(1000));
        for (observed, valid, policy_value, expected) in [
            // Window 2 > cap 1.
            (1000, 1002, cap_one, MembershipError::AssertionWindowTooLong),
            // valid == now: nửa mở [observed, valid) đã đóng.
            (
                999,
                1000,
                cap_one,
                MembershipError::AssertionOutsideValidityWindow,
            ),
            // Window 0 và window âm không phải "quá dài", nhưng
            // không bao giờ chứa now.
            (
                1000,
                1000,
                cap_one,
                MembershipError::AssertionOutsideValidityWindow,
            ),
            (
                1000,
                999,
                cap_one,
                MembershipError::AssertionOutsideValidityWindow,
            ),
            // Cap âm cực trị vẫn chỉ là InvalidPolicy.
            (
                1000,
                1001,
                MembershipPolicy {
                    max_evidence_window_secs: i64::MIN,
                },
                MembershipError::InvalidPolicy,
            ),
        ] {
            let mut membership = membership_empty();
            let state = membership_state(&membership);
            assert_eq!(
                join_with(&mut membership, observed, valid, policy_value),
                Err(expected),
                "{observed} {valid}"
            );
            assert_eq!(membership_state(&membership), state);
        }
        // Cap đúng trần CTO 300 + window đúng 300 qua, observed
        // đúng last_event_at; cap vượt trần (301/i64::MAX) là
        // InvalidPolicy không mutate.
        let mut membership = membership_empty();
        assert!(
            join_with(
                &mut membership,
                900,
                1200,
                MembershipPolicy {
                    max_evidence_window_secs: 300,
                },
            )
            .is_ok()
        );
        for cap in [301, i64::MAX] {
            let mut membership = membership_empty();
            let state = membership_state(&membership);
            assert_eq!(
                join_with(
                    &mut membership,
                    900,
                    1200,
                    MembershipPolicy {
                        max_evidence_window_secs: cap,
                    },
                ),
                Err(MembershipError::InvalidPolicy)
            );
            assert_eq!(membership_state(&membership), state);
        }
        // Subtraction tràn (MIN..MAX) fail-closed là WindowTooLong
        // ở cap CTO 300, không panic/wrap thành window âm lọt cap.
        let ancient_invite = Invite::rehydrate(InviteRecord {
            id: invite_id(),
            space_id: space(),
            owner_id: owner(),
            created_at: at(i64::MIN),
            expires_at: at(i64::MIN + 72 * 60 * 60),
            consumed_at: Some(at(i64::MIN)),
            state: InviteState::Consumed {
                by: member(),
                attempt: attempt_id(),
                outcome: JoinOutcome::Pending,
            },
        })
        .unwrap();
        let mut membership = membership_empty();
        assert_eq!(
            membership.complete_join(
                op(401),
                &lifecycle,
                &snapshot_value,
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &ancient_invite,
                alias(),
                assertion_custom(
                    space(),
                    owner(),
                    device(OWNER_DEVICE),
                    member(),
                    invite_id(),
                    attempt_id(),
                    epoch(5),
                    PolicyVersion::new(7),
                    op(401),
                    at(i64::MIN),
                    at(i64::MAX),
                ),
                MembershipPolicy {
                    max_evidence_window_secs: 300,
                },
                at(1000),
            ),
            Err(MembershipError::InviteNotPending)
        );
        assert_eq!(membership.current_member(), None);

        // Preserve the original extreme-window assertion separately: expiry
        // now rejects the ancient pending attempt before the proof-window gate.
        assert_eq!(
            membership.check_assertion_window(
                &assertion_custom(
                    space(),
                    owner(),
                    device(OWNER_DEVICE),
                    member(),
                    invite_id(),
                    attempt_id(),
                    epoch(5),
                    PolicyVersion::new(7),
                    op(401),
                    at(i64::MIN),
                    at(i64::MAX),
                ),
                MembershipPolicy {
                    max_evidence_window_secs: 300
                },
                at(1000)
            ),
            Err(MembershipError::AssertionWindowTooLong)
        );

        // Grant thu hồi cùng biên cap 1 / valid == now / window 2.
        let lifecycle = lifecycle_open(Some(member()));
        let snapshot_value = owner_snapshot(Some(member()));
        let mut membership = membership_joined();
        assert!(
            membership
                .revoke_member(
                    op(402),
                    &lifecycle,
                    &snapshot_value,
                    grant_at(
                        op(402),
                        member(),
                        ReauthenticationMethod::VaultPassword,
                        at(1000),
                        at(1001),
                        at(1000),
                    ),
                    cap_one,
                    at(1000),
                )
                .is_ok()
        );
        for (observed, valid, mint_now, expected) in [
            (1000, 1002, 1000, MembershipError::GrantWindowTooLong),
            (999, 1000, 999, MembershipError::GrantOutsideValidityWindow),
        ] {
            let mut membership = membership_joined();
            let state = membership_state(&membership);
            assert_eq!(
                membership.revoke_member(
                    op(403),
                    &lifecycle,
                    &snapshot_value,
                    grant_at(
                        op(403),
                        member(),
                        ReauthenticationMethod::VaultPassword,
                        at(observed),
                        at(valid),
                        at(mint_now),
                    ),
                    cap_one,
                    at(1000),
                ),
                Err(expected)
            );
            assert_eq!(membership_state(&membership), state);
        }
    }

    #[test]
    fn qa_invite_all_states_binding_and_pending_deadline() {
        let lifecycle = lifecycle_open(None);
        let snapshot_value = owner_snapshot(None);
        let invite_record = |space_id: SpaceId, owner_id: AccountId, state: InviteState| {
            Invite::rehydrate(InviteRecord {
                id: invite_id(),
                space_id,
                owner_id,
                created_at: at(800),
                expires_at: at(800 + 72 * 60 * 60),
                consumed_at: matches!(state, InviteState::Consumed { .. }).then_some(at(800)),
                state,
            })
            .unwrap()
        };
        let consumed =
            |by: AccountId, attempt: JoinAttemptId, outcome: JoinOutcome| InviteState::Consumed {
                by,
                attempt,
                outcome,
            };
        // Mọi trạng thái không phải Pending đúng ứng viên/lần thử
        // đều bị chặn; sai space/chủ là InviteMismatch và thắng
        // kiểm trạng thái (kể cả khi trạng thái cũng sai).
        for (invite, expected) in [
            (
                invite_record(space(), owner(), InviteState::Active),
                MembershipError::InviteNotPending,
            ),
            (
                invite_record(space(), owner(), InviteState::Cancelled),
                MembershipError::InviteNotPending,
            ),
            (
                invite_record(space(), owner(), InviteState::Superseded),
                MembershipError::InviteNotPending,
            ),
            (
                invite_record(space(), owner(), InviteState::Expired),
                MembershipError::InviteNotPending,
            ),
            (
                invite_record(
                    space(),
                    owner(),
                    consumed(member(), attempt_id(), JoinOutcome::Accepted),
                ),
                MembershipError::InviteNotPending,
            ),
            (
                invite_record(
                    space(),
                    owner(),
                    consumed(member(), attempt_id(), JoinOutcome::Rejected),
                ),
                MembershipError::InviteNotPending,
            ),
            (
                invite_record(
                    space(),
                    owner(),
                    consumed(member(), attempt_id(), JoinOutcome::VerificationFailed),
                ),
                MembershipError::InviteNotPending,
            ),
            (
                invite_record(
                    space(),
                    owner(),
                    consumed(other(), attempt_id(), JoinOutcome::Pending),
                ),
                MembershipError::InviteMismatch,
            ),
            (
                invite_record(
                    SpaceId::from_uuid(Uuid::from_u128(99)).unwrap(),
                    owner(),
                    consumed(member(), attempt_id(), JoinOutcome::Pending),
                ),
                MembershipError::InviteMismatch,
            ),
            (
                invite_record(
                    space(),
                    other(),
                    consumed(member(), attempt_id(), JoinOutcome::Pending),
                ),
                MembershipError::InviteMismatch,
            ),
            (
                invite_record(
                    SpaceId::from_uuid(Uuid::from_u128(99)).unwrap(),
                    other(),
                    InviteState::Cancelled,
                ),
                MembershipError::InviteMismatch,
            ),
        ] {
            let mut membership = membership_empty();
            let state = membership_state(&membership);
            assert_eq!(
                membership.complete_join(
                    op(410),
                    &lifecycle,
                    &snapshot_value,
                    member(),
                    AccountState::Active,
                    JoinEligibility::Eligible,
                    &invite,
                    alias(),
                    assertion(op(410)),
                    policy(),
                    at(1000),
                ),
                Err(expected)
            );
            assert_eq!(membership_state(&membership), state);
        }
        // Lần thử suy từ lời mời: Pending đúng ứng viên nhưng lần
        // thử khác thì khẳng định gắn lần thử cũ bị chặn exact.
        let invite = invite_record(
            space(),
            owner(),
            consumed(
                member(),
                JoinAttemptId::from_uuid(Uuid::from_u128(ATTEMPT2)).unwrap(),
                JoinOutcome::Pending,
            ),
        );
        let mut membership = membership_empty();
        assert_eq!(
            membership.complete_join(
                op(411),
                &lifecycle,
                &snapshot_value,
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite,
                alias(),
                assertion(op(411)),
                policy(),
                at(1000),
            ),
            Err(MembershipError::AssertionMismatch)
        );
        // CTO: pending deadline starts at consumption (850), not issue (800).
        // The original invite may be expired but pending is still valid.
        let invite = invite_pending();
        let now = 800 + 72 * 60 * 60 + 1;
        let mut membership = membership_empty();
        let outcome = membership
            .complete_join(
                op(412),
                &lifecycle,
                &snapshot_value,
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite,
                alias(),
                assertion_custom(
                    space(),
                    owner(),
                    device(OWNER_DEVICE),
                    member(),
                    invite_id(),
                    attempt_id(),
                    epoch(5),
                    PolicyVersion::new(7),
                    op(412),
                    at(now),
                    at(now + 100),
                ),
                policy(),
                at(now),
            )
            .unwrap();
        assert!(matches!(outcome, MembershipOutcome::Joined { .. }));
        assert_eq!(membership.current_member().unwrap().joined_at, at(now));
        let deadline = invite.pending_deadline().unwrap();
        let mut membership = membership_empty();
        assert_eq!(
            membership.complete_join(
                op(413),
                &lifecycle,
                &snapshot_value,
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite,
                alias(),
                assertion_custom(
                    space(),
                    owner(),
                    device(OWNER_DEVICE),
                    member(),
                    invite_id(),
                    attempt_id(),
                    epoch(5),
                    PolicyVersion::new(7),
                    op(413),
                    deadline,
                    at(deadline.get() + 100)
                ),
                policy(),
                deadline
            ),
            Err(MembershipError::InviteNotPending)
        );
        assert_eq!(membership.current_member(), None);
    }

    #[test]
    fn qa_rejected_operation_id_reusable_with_fresh_evidence_each_path() {
        // Bị từ chối không ghi thao tác cuối/không tiêu hao định
        // danh: cùng UUID + bằng chứng/điều kiện tươi sửa đúng trục
        // lỗi thì thao tác mới thành công ở cả bốn đường.
        // Tham gia: đầy hạn mức -> còn suất.
        let mut membership = membership_empty();
        let lifecycle = lifecycle_open(None);
        let invite = invite_pending();
        let state = membership_state(&membership);
        assert_eq!(
            membership.complete_join(
                op(420),
                &lifecycle,
                &owner_snapshot(None),
                member(),
                AccountState::Active,
                JoinEligibility::JoinLimitReached,
                &invite,
                alias(),
                assertion(op(420)),
                policy(),
                at(1000),
            ),
            Err(MembershipError::JoinLimitReached)
        );
        assert_eq!(membership_state(&membership), state);
        assert!(matches!(
            invite.state_at(at(1000)),
            InviteState::Consumed {
                outcome: JoinOutcome::Pending,
                ..
            }
        ));
        assert!(
            membership
                .complete_join(
                    op(420),
                    &lifecycle,
                    &owner_snapshot(None),
                    member(),
                    AccountState::Active,
                    JoinEligibility::Eligible,
                    &invite,
                    alias(),
                    assertion(op(420)),
                    policy(),
                    at(1000),
                )
                .is_ok()
        );
        // Thu hồi: grant đích sai -> grant tươi đúng đích cùng UUID.
        let mut membership = membership_joined();
        let lifecycle = lifecycle_open(Some(member()));
        let state = membership_state(&membership);
        assert_eq!(
            membership.revoke_member(
                op(421),
                &lifecycle,
                &owner_snapshot(Some(member())),
                grant_at(
                    op(421),
                    other(),
                    ReauthenticationMethod::VaultPassword,
                    at(1000),
                    at(1100),
                    at(1000),
                ),
                policy(),
                at(1000),
            ),
            Err(MembershipError::MemberMismatch)
        );
        assert_eq!(membership_state(&membership), state);
        assert!(
            membership
                .revoke_member(
                    op(421),
                    &lifecycle,
                    &owner_snapshot(Some(member())),
                    grant(op(421)),
                    policy(),
                    at(1000),
                )
                .is_ok()
        );
        // Tự rời rút tệp: thiết bị phụ bị từ chối toàn bộ -> máy
        // chính cùng UUID rút được, không bị ghi thành giữ tệp.
        let mut membership = membership_joined();
        let state = membership_state(&membership);
        assert_eq!(
            membership.leave(
                op(422),
                &lifecycle,
                &member_snapshot(DeviceContext::Secondary),
                LeaveChoice::WithdrawOwnItems,
                policy(),
                at(1000),
            ),
            Err(MembershipError::NotAuthorized)
        );
        assert_eq!(membership_state(&membership), state);
        let outcome = membership
            .leave(
                op(422),
                &lifecycle,
                &member_snapshot(DeviceContext::Primary),
                LeaveChoice::WithdrawOwnItems,
                policy(),
                at(1000),
            )
            .unwrap();
        assert_eq!(
            outcome,
            MembershipOutcome::Left {
                effects: departure_effects_expected(true),
            }
        );
        // Rời hệ thống: nguyên nhân khác trình rút tệp bị từ chối ->
        // cùng UUID giữ tệp thành công; đóng tài khoản rút tệp
        // thiết bị phụ bị từ chối -> máy chính cùng UUID thành công.
        let cause = SystemDepartureCause::SpaceDeleted;
        let mut membership = membership_joined();
        let lifecycle = system_lifecycle(cause);
        let state = membership_state(&membership);
        assert_eq!(
            membership.observe_system_departure(
                op(423),
                &lifecycle,
                &member_snapshot(DeviceContext::Primary),
                cause,
                LeaveChoice::WithdrawOwnItems,
                policy(),
                at(1000),
            ),
            Err(MembershipError::NotAuthorized)
        );
        assert_eq!(membership_state(&membership), state);
        assert!(
            membership
                .observe_system_departure(
                    op(423),
                    &lifecycle,
                    &system_snapshot(cause),
                    cause,
                    LeaveChoice::KeepItems,
                    policy(),
                    at(1000),
                )
                .is_ok()
        );
        let cause = SystemDepartureCause::MemberAccountClosed;
        let mut membership = membership_joined();
        let lifecycle = lifecycle_open(Some(member()));
        assert_eq!(
            membership.observe_system_departure(
                op(424),
                &lifecycle,
                &member_snapshot(DeviceContext::Secondary),
                cause,
                LeaveChoice::WithdrawOwnItems,
                policy(),
                at(1000),
            ),
            Err(MembershipError::DeviceNotPrimary)
        );
        assert!(
            membership
                .observe_system_departure(
                    op(424),
                    &lifecycle,
                    &member_snapshot(DeviceContext::Primary),
                    cause,
                    LeaveChoice::WithdrawOwnItems,
                    policy(),
                    at(1000),
                )
                .is_ok()
        );
    }

    #[test]
    fn qa_cross_operation_same_id_conflict_and_join_retry_ignored_axes() {
        // Cùng định danh thao tác cuối nhưng gọi đường khác là xung
        // đột fingerprint, không phải thao tác mới.
        let mut membership = membership_empty();
        let mut lifecycle = lifecycle_open(None);
        let mut invite = invite_pending();
        membership
            .complete_join(
                op(430),
                &lifecycle,
                &owner_snapshot(None),
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite,
                alias(),
                assertion(op(430)),
                policy(),
                at(1000),
            )
            .unwrap();
        invite
            .record_join_outcome(
                JoinOutcomeRecorder::Owner(owner()),
                JoinOutcome::Accepted,
                at(1000),
            )
            .unwrap();
        lifecycle
            .observe_member_joined(
                LifecycleOperationId::from_uuid(Uuid::from_u128(2100)).unwrap(),
                member(),
                at(1000),
            )
            .unwrap();
        let joined_state = membership_state(&membership);
        let mut owner_current = owner_snapshot(Some(member()));
        owner_current.policy_version = PolicyVersion::new(8);
        let mut member_current = member_snapshot(DeviceContext::Primary);
        member_current.policy_version = PolicyVersion::new(8);
        assert_eq!(
            membership.revoke_member(
                op(430),
                &lifecycle,
                &owner_current,
                grant_at(
                    op(430),
                    member(),
                    ReauthenticationMethod::VaultPassword,
                    at(1001),
                    at(1101),
                    at(1001),
                ),
                policy(),
                at(1001),
            ),
            Err(MembershipError::OperationConflict)
        );
        assert_eq!(
            membership.leave(
                op(430),
                &lifecycle,
                &member_current,
                LeaveChoice::KeepItems,
                policy(),
                at(1001),
            ),
            Err(MembershipError::OperationConflict)
        );
        assert_eq!(
            membership.observe_system_departure(
                op(430),
                &lifecycle,
                &member_current,
                SystemDepartureCause::MemberAccountClosed,
                LeaveChoice::KeepItems,
                policy(),
                at(1001),
            ),
            Err(MembershipError::OperationConflict)
        );
        assert_eq!(membership_state(&membership), joined_state);
        // Thử lại tham gia exact: trạng thái tài khoản ứng viên và
        // điều kiện hạn mức không thuộc fingerprint, không xét lại
        // (suất đã tiêu ở lần ghi gốc) — trình Inactive/Unknown/
        // đầy hạn mức vẫn AlreadyApplied, không xung đột/cấp lại.
        for (candidate_state, eligibility) in [
            (AccountState::Inactive, JoinEligibility::JoinLimitReached),
            (AccountState::Unknown, JoinEligibility::JoinLimitReached),
            (AccountState::Active, JoinEligibility::JoinLimitReached),
        ] {
            assert_eq!(
                membership.complete_join(
                    op(430),
                    &lifecycle,
                    &owner_current,
                    member(),
                    candidate_state,
                    eligibility,
                    &invite,
                    alias(),
                    assertion_custom(
                        space(),
                        owner(),
                        device(OWNER_DEVICE),
                        member(),
                        invite_id(),
                        attempt_id(),
                        epoch(5),
                        PolicyVersion::new(8),
                        op(430),
                        at(1001),
                        at(1101),
                    ),
                    policy(),
                    at(1001),
                ),
                Ok(MembershipOutcome::AlreadyApplied)
            );
        }
        assert_eq!(membership_state(&membership), joined_state);
        // Ngược lại: định danh của lần rời trình cho tham gia mới
        // cũng xung đột, kể cả ứng viên/dấu vết hoàn toàn mới.
        let mut membership = membership_joined();
        let mut lifecycle = lifecycle_open(Some(member()));
        membership
            .leave(
                op(431),
                &lifecycle,
                &member_snapshot(DeviceContext::Primary),
                LeaveChoice::KeepItems,
                policy(),
                at(1000),
            )
            .unwrap();
        lifecycle
            .observe_member_departure(
                LifecycleOperationId::from_uuid(Uuid::from_u128(2101)).unwrap(),
                member(),
                at(1000),
            )
            .unwrap();
        let departed_state = membership_state(&membership);
        let invite2 = invite_pending_for(
            InviteId::from_uuid(Uuid::from_u128(INVITE2)).unwrap(),
            JoinAttemptId::from_uuid(Uuid::from_u128(ATTEMPT2)).unwrap(),
            other(),
        );
        let mut owner_current = owner_snapshot(None);
        owner_current.epoch = epoch(6);
        owner_current.policy_version = PolicyVersion::new(8);
        assert_eq!(
            membership.complete_join(
                op(431),
                &lifecycle,
                &owner_current,
                other(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite2,
                alias2(),
                assertion_custom(
                    space(),
                    owner(),
                    device(OWNER_DEVICE),
                    other(),
                    InviteId::from_uuid(Uuid::from_u128(INVITE2)).unwrap(),
                    JoinAttemptId::from_uuid(Uuid::from_u128(ATTEMPT2)).unwrap(),
                    epoch(6),
                    PolicyVersion::new(8),
                    op(431),
                    at(1001),
                    at(1101),
                ),
                policy(),
                at(1001),
            ),
            Err(MembershipError::OperationConflict)
        );
        assert_eq!(membership_state(&membership), departed_state);
    }

    #[test]
    fn qa_join_retry_invite_outcome_binding_and_order() {
        let mut membership = membership_empty();
        let mut lifecycle = lifecycle_open(None);
        let mut invite = invite_pending();
        membership
            .complete_join(
                op(440),
                &lifecycle,
                &owner_snapshot(None),
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite,
                alias(),
                assertion(op(440)),
                policy(),
                at(1000),
            )
            .unwrap();
        invite
            .record_join_outcome(
                JoinOutcomeRecorder::Owner(owner()),
                JoinOutcome::Accepted,
                at(1000),
            )
            .unwrap();
        lifecycle
            .observe_member_joined(
                LifecycleOperationId::from_uuid(Uuid::from_u128(2102)).unwrap(),
                member(),
                at(1000),
            )
            .unwrap();
        let joined_state = membership_state(&membership);
        let mut retry_snapshot = owner_snapshot(Some(member()));
        retry_snapshot.policy_version = PolicyVersion::new(8);
        let fresh_assertion = |observed: i64, valid: i64| {
            assertion_custom(
                space(),
                owner(),
                device(OWNER_DEVICE),
                member(),
                invite_id(),
                attempt_id(),
                epoch(5),
                PolicyVersion::new(8),
                op(440),
                at(observed),
                at(valid),
            )
        };
        let retry_invite = |space_id: SpaceId,
                            owner_id: AccountId,
                            by: AccountId,
                            attempt: JoinAttemptId,
                            outcome: JoinOutcome| {
            Invite::rehydrate(InviteRecord {
                id: invite_id(),
                space_id,
                owner_id,
                created_at: at(800),
                expires_at: at(800 + 72 * 60 * 60),
                consumed_at: Some(at(800)),
                state: InviteState::Consumed {
                    by,
                    attempt,
                    outcome,
                },
            })
            .unwrap()
        };
        // Thử lại chỉ nhận đúng Accepted đúng ứng viên/lần thử/
        // space/chủ; Pending/Rejected/VerificationFailed và mọi
        // lệch gắn kết đều InviteMismatch, không AlreadyApplied.
        for invite_value in [
            retry_invite(
                space(),
                owner(),
                member(),
                attempt_id(),
                JoinOutcome::Pending,
            ),
            retry_invite(
                space(),
                owner(),
                member(),
                attempt_id(),
                JoinOutcome::Rejected,
            ),
            retry_invite(
                space(),
                owner(),
                member(),
                attempt_id(),
                JoinOutcome::VerificationFailed,
            ),
            retry_invite(
                space(),
                owner(),
                other(),
                attempt_id(),
                JoinOutcome::Accepted,
            ),
            retry_invite(
                space(),
                owner(),
                member(),
                JoinAttemptId::from_uuid(Uuid::from_u128(ATTEMPT2)).unwrap(),
                JoinOutcome::Accepted,
            ),
            retry_invite(
                SpaceId::from_uuid(Uuid::from_u128(99)).unwrap(),
                owner(),
                member(),
                attempt_id(),
                JoinOutcome::Accepted,
            ),
            retry_invite(
                space(),
                other(),
                member(),
                attempt_id(),
                JoinOutcome::Accepted,
            ),
            retry_invite(
                space(),
                owner(),
                member(),
                attempt_id(),
                JoinOutcome::Accepted,
            ),
        ] {
            let is_exact = invite_value.space_id() == space()
                && invite_value.owner_id() == owner()
                && invite_value.state_at(at(1001))
                    == InviteState::Consumed {
                        by: member(),
                        attempt: attempt_id(),
                        outcome: JoinOutcome::Accepted,
                    };
            let result = membership.complete_join(
                op(440),
                &lifecycle,
                &retry_snapshot,
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite_value,
                alias(),
                fresh_assertion(1001, 1101),
                policy(),
                at(1001),
            );
            if is_exact {
                assert_eq!(result, Ok(MembershipOutcome::AlreadyApplied));
            } else {
                assert_eq!(result, Err(MembershipError::InviteMismatch));
            }
            assert_eq!(membership_state(&membership), joined_state);
        }
        // Thứ tự: cửa sổ khẳng định kiểm trước trạng thái lời mời
        // khi thử lại (Pending + window quá dài -> WindowTooLong).
        let pending = retry_invite(
            space(),
            owner(),
            member(),
            attempt_id(),
            JoinOutcome::Pending,
        );
        assert_eq!(
            membership.complete_join(
                op(440),
                &lifecycle,
                &retry_snapshot,
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &pending,
                alias(),
                fresh_assertion(1001, 1302),
                policy(),
                at(1001),
            ),
            Err(MembershipError::AssertionWindowTooLong)
        );
        assert_eq!(membership_state(&membership), joined_state);
    }

    #[test]
    fn qa_same_second_join_leave_rejoin_revoke_rejoin_rehydrate_each_step() {
        // Mọi chuyển trạng thái cùng một giây: mốc bằng nhau không
        // phải rollback, departed_at == joined_at của lần tham gia
        // kế tiếp hợp lệ, và bản ghi sau mỗi bước dựng lại được với
        // hàng rào kỳ vọng của bước đó.
        let invite2_id = InviteId::from_uuid(Uuid::from_u128(INVITE2)).unwrap();
        let attempt2_id = JoinAttemptId::from_uuid(Uuid::from_u128(ATTEMPT2)).unwrap();
        let invite3_id = InviteId::from_uuid(Uuid::from_u128(14)).unwrap();
        let attempt3_id = JoinAttemptId::from_uuid(Uuid::from_u128(15)).unwrap();
        let alias3 = WatermarkAliasId::from_uuid(Uuid::from_u128(16)).unwrap();
        let binding =
            |current_member: Option<AccountId>,
             epoch_value: Epoch,
             policy_version: PolicyVersion| ExpectedMembershipBinding {
                space_id: space(),
                owner: owner(),
                current_member,
                epoch: epoch_value,
                policy_version,
            };
        let mut membership = membership_empty();
        let lifecycle = lifecycle_open(None);
        membership
            .complete_join(
                op(450),
                &lifecycle,
                &owner_snapshot(None),
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite_pending(),
                alias(),
                assertion(op(450)),
                policy(),
                at(1000),
            )
            .unwrap();
        assert_eq!(membership.generation(), 2);
        assert!(
            SpaceMembership::rehydrate(
                membership.to_record(),
                &binding(Some(member()), epoch(5), PolicyVersion::new(8)),
            )
            .is_ok()
        );
        // Rời đúng giây tham gia.
        let lifecycle = lifecycle_custom(
            LifecyclePhase::Open,
            Some(member()),
            false,
            false,
            false,
            false,
            false,
            epoch(5),
            PolicyVersion::new(8),
            Vec::new(),
        );
        let mut member_current = member_snapshot(DeviceContext::Secondary);
        member_current.policy_version = PolicyVersion::new(8);
        membership
            .leave(
                op(451),
                &lifecycle,
                &member_current,
                LeaveChoice::KeepItems,
                policy(),
                at(1000),
            )
            .unwrap();
        assert_eq!(membership.generation(), 3);
        assert_eq!(membership.last_departure().unwrap().departed_at, at(1000));
        assert!(
            SpaceMembership::rehydrate(
                membership.to_record(),
                &binding(None, epoch(6), PolicyVersion::new(9)),
            )
            .is_ok()
        );
        // Người khác tham gia lại đúng giây rời, dấu vết hoàn toàn
        // mới, khẳng định observed đúng last_event_at.
        let lifecycle = lifecycle_custom(
            LifecyclePhase::Open,
            None,
            false,
            false,
            false,
            false,
            false,
            epoch(6),
            PolicyVersion::new(9),
            Vec::new(),
        );
        let mut owner_current = owner_snapshot(None);
        owner_current.epoch = epoch(6);
        owner_current.policy_version = PolicyVersion::new(9);
        let invite2 =
            invite_pending_owned(owner(), invite2_id, attempt2_id, other(), at(950), at(960));
        let outcome = membership
            .complete_join(
                op(452),
                &lifecycle,
                &owner_current,
                other(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite2,
                alias2(),
                assertion_custom(
                    space(),
                    owner(),
                    device(OWNER_DEVICE),
                    other(),
                    invite2_id,
                    attempt2_id,
                    epoch(6),
                    PolicyVersion::new(9),
                    op(452),
                    at(1000),
                    at(1100),
                ),
                policy(),
                at(1000),
            )
            .unwrap();
        assert_eq!(
            outcome,
            MembershipOutcome::Joined {
                effects: vec![
                    MembershipEffect::RecordInviteAccepted {
                        invite_id: invite2_id,
                        join_attempt_id: attempt2_id,
                        member: other(),
                    },
                    MembershipEffect::ApplyLifecycleMemberJoined {
                        member: other(),
                        joined_at: at(1000),
                        expected_epoch: epoch(6),
                        expected_policy_version: PolicyVersion::new(10),
                    },
                    MembershipEffect::ConsumeJoinedSpaceSlot { member: other() },
                    MembershipEffect::AssignWatermarkAlias {
                        member: other(),
                        alias: alias2(),
                    },
                ],
            }
        );
        assert_eq!(membership.generation(), 4);
        assert_eq!(
            membership.last_departure().unwrap().departed_at,
            membership.current_member().unwrap().joined_at
        );
        assert!(
            SpaceMembership::rehydrate(
                membership.to_record(),
                &binding(Some(other()), epoch(6), PolicyVersion::new(10)),
            )
            .is_ok()
        );
        // Thu hồi đúng giây tham gia lại, rồi thành viên đầu tiên
        // tham gia lại cũng đúng giây đó bằng dấu vết thứ ba.
        let lifecycle = lifecycle_custom(
            LifecyclePhase::Open,
            Some(other()),
            false,
            false,
            false,
            false,
            false,
            epoch(6),
            PolicyVersion::new(10),
            Vec::new(),
        );
        let mut owner_current = owner_snapshot(Some(other()));
        owner_current.epoch = epoch(6);
        owner_current.policy_version = PolicyVersion::new(10);
        membership
            .revoke_member(
                op(453),
                &lifecycle,
                &owner_current,
                grant_at(
                    op(453),
                    other(),
                    ReauthenticationMethod::BiometricCurrentSet,
                    at(1000),
                    at(1100),
                    at(1000),
                ),
                policy(),
                at(1000),
            )
            .unwrap();
        assert_eq!(membership.generation(), 5);
        assert!(
            SpaceMembership::rehydrate(
                membership.to_record(),
                &binding(None, epoch(7), PolicyVersion::new(11)),
            )
            .is_ok()
        );
        let lifecycle = lifecycle_custom(
            LifecyclePhase::Open,
            None,
            false,
            false,
            false,
            false,
            false,
            epoch(7),
            PolicyVersion::new(11),
            Vec::new(),
        );
        let mut owner_current = owner_snapshot(None);
        owner_current.epoch = epoch(7);
        owner_current.policy_version = PolicyVersion::new(11);
        let invite3 =
            invite_pending_owned(owner(), invite3_id, attempt3_id, member(), at(970), at(980));
        membership
            .complete_join(
                op(454),
                &lifecycle,
                &owner_current,
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite3,
                alias3,
                assertion_custom(
                    space(),
                    owner(),
                    device(OWNER_DEVICE),
                    member(),
                    invite3_id,
                    attempt3_id,
                    epoch(7),
                    PolicyVersion::new(11),
                    op(454),
                    at(1000),
                    at(1100),
                ),
                policy(),
                at(1000),
            )
            .unwrap();
        assert_eq!(membership.generation(), 6);
        assert_eq!(membership.last_event_at(), at(1000));
        assert_eq!(membership.current_member().unwrap().alias, alias3);
        assert!(
            SpaceMembership::rehydrate(
                membership.to_record(),
                &binding(Some(member()), epoch(7), PolicyVersion::new(12)),
            )
            .is_ok()
        );
    }

    #[test]
    fn qa_near_max_generation_epoch_policy_success_then_overflow() {
        // Hàng rào khởi tạo epoch 1/policy 1: tham gia giữ epoch,
        // policy 1 -> 2, generation 1 -> 2.
        let lifecycle = lifecycle_custom(
            LifecyclePhase::Open,
            None,
            false,
            false,
            false,
            false,
            false,
            epoch(1),
            PolicyVersion::new(1),
            Vec::new(),
        );
        let mut snapshot_value = owner_snapshot(None);
        snapshot_value.epoch = epoch(1);
        snapshot_value.policy_version = PolicyVersion::new(1);
        let mut membership = membership_empty();
        let outcome = membership
            .complete_join(
                op(460),
                &lifecycle,
                &snapshot_value,
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite_pending(),
                alias(),
                assertion_custom(
                    space(),
                    owner(),
                    device(OWNER_DEVICE),
                    member(),
                    invite_id(),
                    attempt_id(),
                    epoch(1),
                    PolicyVersion::new(1),
                    op(460),
                    at(1000),
                    at(1100),
                ),
                policy(),
                at(1000),
            )
            .unwrap();
        assert!(matches!(
            outcome,
            MembershipOutcome::Joined { ref effects }
                if effects.get(1)
                    == Some(&MembershipEffect::ApplyLifecycleMemberJoined {
                        member: member(),
                        joined_at: at(1000),
                        expected_epoch: epoch(1),
                        expected_policy_version: PolicyVersion::new(2),
                    })
        ));
        assert_eq!(membership.generation(), 2);

        // generation/epoch/policy đều MAX-1 ở tiền rời: rời thành
        // công chạm đúng MAX cả ba trục; thao tác kế tiếp tràn
        // generation trước mọi ghi.
        let record = SpaceMembershipRecord::from_storage(
            space(),
            Some(CurrentMember {
                account: member(),
                joined_at: at(900),
                alias: alias(),
                invite_id: invite_id(),
                join_attempt_id: attempt_id(),
            }),
            None,
            u64::MAX - 1,
            at(900),
            Some(MembershipLastOperation {
                id: op(461),
                fingerprint: MembershipOperationFingerprint::Join {
                    owner: owner(),
                    owner_device_id: device(OWNER_DEVICE),
                    member: member(),
                    invite_id: invite_id(),
                    join_attempt_id: attempt_id(),
                    alias: alias(),
                    base_epoch: epoch(u32::MAX - 1),
                    base_policy_version: PolicyVersion::new(u64::MAX - 2),
                    expected_epoch: epoch(u32::MAX - 1),
                    expected_policy_version: PolicyVersion::new(u64::MAX - 1),
                },
                outcome: MembershipRecordedOutcome::Joined,
                recorded_at: at(900),
            }),
        );
        let mut membership = SpaceMembership::rehydrate(
            record,
            &ExpectedMembershipBinding {
                space_id: space(),
                owner: owner(),
                current_member: Some(member()),
                epoch: epoch(u32::MAX - 1),
                policy_version: PolicyVersion::new(u64::MAX - 1),
            },
        )
        .unwrap();
        let lifecycle = lifecycle_custom(
            LifecyclePhase::Open,
            Some(member()),
            false,
            false,
            false,
            false,
            false,
            epoch(u32::MAX - 1),
            PolicyVersion::new(u64::MAX - 1),
            Vec::new(),
        );
        let mut snapshot_value = owner_snapshot(Some(member()));
        snapshot_value.epoch = epoch(u32::MAX - 1);
        snapshot_value.policy_version = PolicyVersion::new(u64::MAX - 1);
        let outcome = membership
            .revoke_member(
                op(462),
                &lifecycle,
                &snapshot_value,
                grant(op(462)),
                policy(),
                at(1000),
            )
            .unwrap();
        assert_eq!(
            outcome,
            MembershipOutcome::Revoked {
                effects: vec![
                    MembershipEffect::ApplyLifecycleMemberDeparture {
                        member: member(),
                        expected_epoch: epoch(u32::MAX),
                        expected_policy_version: PolicyVersion::new(u64::MAX),
                    },
                    MembershipEffect::ReleaseJoinedSpaceSlot { member: member() },
                    MembershipEffect::RetireWatermarkAlias {
                        member: member(),
                        alias: alias(),
                    },
                    MembershipEffect::InvalidateMemberKeyBinding {
                        member: member(),
                        epoch: epoch(u32::MAX - 1),
                    },
                ],
            }
        );
        assert_eq!(membership.generation(), u64::MAX);
        let lifecycle = lifecycle_custom(
            LifecyclePhase::Open,
            None,
            false,
            false,
            false,
            false,
            false,
            epoch(u32::MAX),
            PolicyVersion::new(u64::MAX),
            Vec::new(),
        );
        let mut snapshot_value = owner_snapshot(None);
        snapshot_value.epoch = epoch(u32::MAX);
        snapshot_value.policy_version = PolicyVersion::new(u64::MAX);
        let state = membership_state(&membership);
        assert_eq!(
            membership.complete_join(
                op(463),
                &lifecycle,
                &snapshot_value,
                other(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite_pending_for(
                    InviteId::from_uuid(Uuid::from_u128(INVITE2)).unwrap(),
                    JoinAttemptId::from_uuid(Uuid::from_u128(ATTEMPT2)).unwrap(),
                    other(),
                ),
                alias2(),
                assertion_custom(
                    space(),
                    owner(),
                    device(OWNER_DEVICE),
                    other(),
                    InviteId::from_uuid(Uuid::from_u128(INVITE2)).unwrap(),
                    JoinAttemptId::from_uuid(Uuid::from_u128(ATTEMPT2)).unwrap(),
                    epoch(u32::MAX),
                    PolicyVersion::new(u64::MAX),
                    op(463),
                    at(1001),
                    at(1101),
                ),
                policy(),
                at(1001),
            ),
            Err(MembershipError::Overflow)
        );
        assert_eq!(membership_state(&membership), state);

        // Tham gia ở epoch MAX/policy MAX-1 thành công (epoch giữ
        // nguyên); rời sau đó tràn epoch, không đổi trạng thái.
        let lifecycle = lifecycle_custom(
            LifecyclePhase::Open,
            None,
            false,
            false,
            false,
            false,
            false,
            epoch(u32::MAX),
            PolicyVersion::new(u64::MAX - 1),
            Vec::new(),
        );
        let mut snapshot_value = owner_snapshot(None);
        snapshot_value.epoch = epoch(u32::MAX);
        snapshot_value.policy_version = PolicyVersion::new(u64::MAX - 1);
        let mut membership = membership_empty();
        membership
            .complete_join(
                op(464),
                &lifecycle,
                &snapshot_value,
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite_pending(),
                alias(),
                assertion_custom(
                    space(),
                    owner(),
                    device(OWNER_DEVICE),
                    member(),
                    invite_id(),
                    attempt_id(),
                    epoch(u32::MAX),
                    PolicyVersion::new(u64::MAX - 1),
                    op(464),
                    at(1000),
                    at(1100),
                ),
                policy(),
                at(1000),
            )
            .unwrap();
        let lifecycle = lifecycle_custom(
            LifecyclePhase::Open,
            Some(member()),
            false,
            false,
            false,
            false,
            false,
            epoch(u32::MAX),
            PolicyVersion::new(u64::MAX),
            Vec::new(),
        );
        let mut member_current = member_snapshot(DeviceContext::Primary);
        member_current.epoch = epoch(u32::MAX);
        member_current.policy_version = PolicyVersion::new(u64::MAX);
        let state = membership_state(&membership);
        assert_eq!(
            membership.leave(
                op(465),
                &lifecycle,
                &member_current,
                LeaveChoice::KeepItems,
                policy(),
                at(1001),
            ),
            Err(MembershipError::Overflow)
        );
        assert_eq!(membership_state(&membership), state);
    }

    #[test]
    fn qa_rehydrate_shape_generation_zero_time_equality_and_fingerprint_corrupt() {
        let current = CurrentMember {
            account: member(),
            joined_at: at(1000),
            alias: alias2(),
            invite_id: InviteId::from_uuid(Uuid::from_u128(INVITE2)).unwrap(),
            join_attempt_id: JoinAttemptId::from_uuid(Uuid::from_u128(ATTEMPT2)).unwrap(),
        };
        let departure = LastDeparture {
            account: other(),
            alias: alias(),
            invite_id: invite_id(),
            join_attempt_id: attempt_id(),
            cause: DepartureCause::LeftKeepItems,
            departed_at: at(1000),
        };
        let join_last = MembershipLastOperation {
            id: op(470),
            fingerprint: MembershipOperationFingerprint::Join {
                owner: owner(),
                owner_device_id: device(OWNER_DEVICE),
                member: member(),
                invite_id: current.invite_id,
                join_attempt_id: current.join_attempt_id,
                alias: alias2(),
                base_epoch: epoch(6),
                base_policy_version: PolicyVersion::new(8),
                expected_epoch: epoch(6),
                expected_policy_version: PolicyVersion::new(9),
            },
            outcome: MembershipRecordedOutcome::Joined,
            recorded_at: at(1000),
        };
        let binding = |current_member: Option<AccountId>| ExpectedMembershipBinding {
            space_id: space(),
            owner: owner(),
            current_member,
            epoch: epoch(6),
            policy_version: PolicyVersion::new(9),
        };
        let record = |current_value: Option<CurrentMember>,
                      departure_value: Option<LastDeparture>,
                      generation: u64,
                      last_operation: Option<MembershipLastOperation>| {
            SpaceMembershipRecord::from_storage(
                space(),
                current_value,
                departure_value,
                generation,
                at(1000),
                last_operation,
            )
        };
        // departed_at == joined_at == recorded_at == last_event_at
        // ở generation tối thiểu 4 là bản ghi tham gia lại hợp lệ.
        let rejoined = SpaceMembership::rehydrate(
            record(Some(current), Some(departure), 4, Some(join_last)),
            &binding(Some(member())),
        )
        .unwrap();
        assert_eq!(rejoined.generation(), 4);
        // Hình dạng bất khả thi + generation 0/dưới sàn ở mọi hình
        // dạng đều InvalidRecord (không panic, không tự sửa).
        for (record_value, current_member) in [
            (record(None, None, 0, None), None),
            (
                record(Some(current), None, 0, Some(join_last)),
                Some(member()),
            ),
            (
                record(Some(current), None, 1, Some(join_last)),
                Some(member()),
            ),
            (record(None, Some(departure), 0, None), None),
            (
                record(Some(current), Some(departure), 3, Some(join_last)),
                Some(member()),
            ),
            (record(Some(current), None, 2, None), Some(member())),
            (record(None, Some(departure), 3, None), None),
            (
                record(Some(current), Some(departure), 4, None),
                Some(member()),
            ),
            (record(None, None, 2, Some(join_last)), None),
        ] {
            assert_eq!(
                SpaceMembership::rehydrate(record_value, &binding(current_member)).err(),
                Some(MembershipError::InvalidRecord)
            );
        }
        // Rời sau lần tham gia hiện tại đúng 1 giây là bất khả thi.
        let mut late_departure = departure;
        late_departure.departed_at = at(1001);
        assert_eq!(
            SpaceMembership::rehydrate(
                record(Some(current), Some(late_departure), 4, Some(join_last)),
                &binding(Some(member())),
            )
            .err(),
            Some(MembershipError::InvalidRecord)
        );
        // Fingerprint hỏng: base policy 0, phương thức thu hồi
        // không được phép, rút tệp ở nguyên nhân hệ thống khác đóng
        // tài khoản, base epoch MAX không có epoch kế tiếp.
        let departed_binding_qa = ExpectedMembershipBinding {
            space_id: space(),
            owner: owner(),
            current_member: None,
            epoch: epoch(6),
            policy_version: PolicyVersion::new(8),
        };
        let departed_with = |fingerprint: MembershipOperationFingerprint,
                             outcome: MembershipRecordedOutcome,
                             cause: DepartureCause| {
            SpaceMembershipRecord::from_storage(
                space(),
                None,
                Some(LastDeparture {
                    account: member(),
                    alias: alias(),
                    invite_id: invite_id(),
                    join_attempt_id: attempt_id(),
                    cause,
                    departed_at: at(1000),
                }),
                3,
                at(1000),
                Some(MembershipLastOperation {
                    id: op(471),
                    fingerprint,
                    outcome,
                    recorded_at: at(1000),
                }),
            )
        };
        for (record_value, binding_value) in [
            (
                record(
                    Some(CurrentMember {
                        joined_at: at(1000),
                        alias: alias(),
                        invite_id: invite_id(),
                        join_attempt_id: attempt_id(),
                        ..current
                    }),
                    None,
                    2,
                    Some(MembershipLastOperation {
                        fingerprint: MembershipOperationFingerprint::Join {
                            owner: owner(),
                            owner_device_id: device(OWNER_DEVICE),
                            member: member(),
                            invite_id: invite_id(),
                            join_attempt_id: attempt_id(),
                            alias: alias(),
                            base_epoch: epoch(5),
                            base_policy_version: PolicyVersion::new(0),
                            expected_epoch: epoch(5),
                            expected_policy_version: PolicyVersion::new(1),
                        },
                        ..join_last
                    }),
                ),
                ExpectedMembershipBinding {
                    space_id: space(),
                    owner: owner(),
                    current_member: Some(member()),
                    epoch: epoch(5),
                    policy_version: PolicyVersion::new(1),
                },
            ),
            (
                departed_with(
                    MembershipOperationFingerprint::Revoke {
                        owner: owner(),
                        owner_device_id: device(OWNER_DEVICE),
                        member: member(),
                        invite_id: invite_id(),
                        join_attempt_id: attempt_id(),
                        alias: alias(),
                        method: ReauthenticationMethod::RecoveryKey,
                        base_epoch: epoch(5),
                        base_policy_version: PolicyVersion::new(7),
                        expected_epoch: epoch(6),
                        expected_policy_version: PolicyVersion::new(8),
                    },
                    MembershipRecordedOutcome::Revoked,
                    DepartureCause::Revoked,
                ),
                departed_binding_qa,
            ),
            (
                departed_with(
                    MembershipOperationFingerprint::Revoke {
                        owner: owner(),
                        owner_device_id: device(OWNER_DEVICE),
                        member: member(),
                        invite_id: invite_id(),
                        join_attempt_id: attempt_id(),
                        alias: alias(),
                        method: ReauthenticationMethod::Unknown,
                        base_epoch: epoch(5),
                        base_policy_version: PolicyVersion::new(7),
                        expected_epoch: epoch(6),
                        expected_policy_version: PolicyVersion::new(8),
                    },
                    MembershipRecordedOutcome::Revoked,
                    DepartureCause::Revoked,
                ),
                departed_binding_qa,
            ),
            (
                departed_with(
                    MembershipOperationFingerprint::SystemDeparture {
                        owner: owner(),
                        member: member(),
                        member_device_id: device(MEMBER_DEVICE),
                        cause: SystemDepartureCause::SpaceDeleted,
                        choice: LeaveChoice::WithdrawOwnItems,
                        invite_id: invite_id(),
                        join_attempt_id: attempt_id(),
                        alias: alias(),
                        base_epoch: epoch(5),
                        base_policy_version: PolicyVersion::new(7),
                        expected_epoch: epoch(6),
                        expected_policy_version: PolicyVersion::new(8),
                    },
                    MembershipRecordedOutcome::SystemDepartureRecorded,
                    DepartureCause::System(SystemDepartureCause::SpaceDeleted),
                ),
                departed_binding_qa,
            ),
            (
                departed_with(
                    MembershipOperationFingerprint::Leave {
                        owner: owner(),
                        member: member(),
                        member_device_id: device(MEMBER_DEVICE),
                        choice: LeaveChoice::KeepItems,
                        invite_id: invite_id(),
                        join_attempt_id: attempt_id(),
                        alias: alias(),
                        base_epoch: epoch(u32::MAX),
                        base_policy_version: PolicyVersion::new(7),
                        expected_epoch: epoch(u32::MAX),
                        expected_policy_version: PolicyVersion::new(8),
                    },
                    MembershipRecordedOutcome::Left,
                    DepartureCause::LeftKeepItems,
                ),
                ExpectedMembershipBinding {
                    epoch: epoch(u32::MAX),
                    ..departed_binding_qa
                },
            ),
        ] {
            assert_eq!(
                SpaceMembership::rehydrate(record_value, &binding_value).err(),
                Some(MembershipError::InvalidRecord)
            );
        }
    }

    #[test]
    fn qa_lock_combinations_keep_withdraw_revoke_and_account_closed() {
        // Mọi khóa cùng lúc ở Open khi đang có thành viên:
        // security + cloud + over-limit + expired (pending-source
        // chỉ tồn tại khi chưa có thành viên mới theo bất biến vòng
        // đời, nên chỉ xét ở ma trận tham gia dưới đây).
        let locked = |member_value: Option<AccountId>| {
            lifecycle_custom(
                LifecyclePhase::Open,
                member_value,
                true,
                true,
                true,
                true,
                false,
                epoch(5),
                PolicyVersion::new(7),
                Vec::new(),
            )
        };
        // Tham gia: thứ tự lỗi khóa cố định security -> cloud ->
        // over-limit -> expired -> pending-source.
        for (security, cloud, over, expired, pending, expected) in [
            (
                true,
                true,
                true,
                true,
                true,
                MembershipError::SecurityLocked,
            ),
            (false, true, true, true, true, MembershipError::CloudLocked),
            (false, false, true, true, true, MembershipError::OverLimit),
            (
                false,
                false,
                false,
                true,
                true,
                MembershipError::ExpiredAwaitingRenewal,
            ),
            (
                false,
                false,
                false,
                false,
                true,
                MembershipError::PendingSourceDeletion,
            ),
        ] {
            let mut membership = membership_empty();
            let lifecycle = lifecycle_custom(
                LifecyclePhase::Open,
                None,
                security,
                cloud,
                over,
                expired,
                pending,
                epoch(5),
                PolicyVersion::new(7),
                Vec::new(),
            );
            assert_eq!(
                try_join(&mut membership, &lifecycle, &owner_snapshot(None), op(480)),
                Err(expected)
            );
            assert_eq!(membership.generation(), 1);
        }
        // Thu hồi vẫn được khi mọi khóa cùng lúc (bảng vòng đời cho
        // chủ thu hồi ở trạng thái khóa/hết hạn).
        let mut membership = membership_joined();
        assert!(
            membership
                .revoke_member(
                    op(481),
                    &locked(Some(member())),
                    &owner_snapshot(Some(member())),
                    grant(op(481)),
                    policy(),
                    at(1000),
                )
                .is_ok()
        );
        // Tự rời giữ tệp được trên cả máy chính/phụ khi mọi khóa;
        // rút tệp bị từ chối toàn bộ.
        for context in [DeviceContext::Primary, DeviceContext::Secondary] {
            let mut membership = membership_joined();
            assert!(
                membership
                    .leave(
                        op(482),
                        &locked(Some(member())),
                        &member_snapshot(context),
                        LeaveChoice::KeepItems,
                        policy(),
                        at(1000),
                    )
                    .is_ok(),
                "{context:?}"
            );
            let mut membership = membership_joined();
            let state = membership_state(&membership);
            assert_eq!(
                membership.leave(
                    op(483),
                    &locked(Some(member())),
                    &member_snapshot(context),
                    LeaveChoice::WithdrawOwnItems,
                    policy(),
                    at(1000),
                ),
                Err(MembershipError::NotAuthorized)
            );
            assert_eq!(membership_state(&membership), state);
        }
        // Đóng tài khoản: giữ tệp hậu đóng ghi được khi mọi khóa;
        // rút tệp tiền rời bị ủy quyền vòng đời chặn, không tự đổi
        // sang giữ tệp.
        let cause = SystemDepartureCause::MemberAccountClosed;
        let mut membership = membership_joined();
        assert!(
            membership
                .observe_system_departure(
                    op(484),
                    &locked(Some(member())),
                    &system_snapshot(cause),
                    cause,
                    LeaveChoice::KeepItems,
                    policy(),
                    at(1000),
                )
                .is_ok()
        );
        let mut membership = membership_joined();
        let state = membership_state(&membership);
        assert_eq!(
            membership.observe_system_departure(
                op(485),
                &locked(Some(member())),
                &member_snapshot(DeviceContext::Primary),
                cause,
                LeaveChoice::WithdrawOwnItems,
                policy(),
                at(1000),
            ),
            Err(MembershipError::NotAuthorized)
        );
        assert_eq!(membership_state(&membership), state);
        // TransferWaiting: tự rời giữ tệp được cả máy chính/phụ
        // (rút tệp đã có trong matrix withdraw).
        let lifecycle = lifecycle_custom(
            LifecyclePhase::TransferWaiting {
                transfer: transfer(),
            },
            Some(member()),
            false,
            false,
            false,
            false,
            false,
            epoch(5),
            PolicyVersion::new(7),
            Vec::new(),
        );
        for context in [DeviceContext::Primary, DeviceContext::Secondary] {
            let mut membership = membership_joined();
            assert!(
                membership
                    .leave(
                        op(486),
                        &lifecycle,
                        &member_snapshot(context),
                        LeaveChoice::KeepItems,
                        policy(),
                        at(1000),
                    )
                    .is_ok(),
                "{context:?}"
            );
        }
    }

    #[test]
    fn qa_error_precedence_policy_clock_fence_actor_conflict() {
        // Thứ tự cổng đầu cố định: policy -> clock -> fence ->
        // actor/device (join/revoke) -> conflict.
        let bad_policy = MembershipPolicy {
            max_evidence_window_secs: 0,
        };
        let mut membership = membership_empty();
        assert_eq!(
            membership.complete_join(
                op(490),
                &lifecycle_open(None),
                &owner_snapshot(None),
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite_pending(),
                alias(),
                assertion(op(490)),
                bad_policy,
                at(899),
            ),
            Err(MembershipError::InvalidPolicy)
        );
        let mut wrong_fence = owner_snapshot(None);
        wrong_fence.epoch = epoch(6);
        wrong_fence.device = DeviceState::Active(DeviceContext::Secondary);
        assert_eq!(
            membership.complete_join(
                op(490),
                &lifecycle_open(None),
                &wrong_fence,
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite_pending(),
                alias(),
                assertion(op(490)),
                policy(),
                at(899),
            ),
            Err(MembershipError::ClockRollback)
        );
        assert_eq!(
            membership.complete_join(
                op(490),
                &lifecycle_open(None),
                &wrong_fence,
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite_pending(),
                alias(),
                assertion(op(490)),
                policy(),
                at(1000),
            ),
            Err(MembershipError::SnapshotMismatch)
        );
        // Actor/device thắng xung đột thử lại: cùng ID khác bí danh
        // nhưng thiết bị phụ -> DeviceNotPrimary, không conflict.
        let mut membership = membership_empty();
        let mut lifecycle = lifecycle_open(None);
        let mut invite = invite_pending();
        membership
            .complete_join(
                op(491),
                &lifecycle,
                &owner_snapshot(None),
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite,
                alias(),
                assertion(op(491)),
                policy(),
                at(1000),
            )
            .unwrap();
        invite
            .record_join_outcome(
                JoinOutcomeRecorder::Owner(owner()),
                JoinOutcome::Accepted,
                at(1000),
            )
            .unwrap();
        lifecycle
            .observe_member_joined(
                LifecycleOperationId::from_uuid(Uuid::from_u128(2103)).unwrap(),
                member(),
                at(1000),
            )
            .unwrap();
        let mut secondary = owner_snapshot(Some(member()));
        secondary.policy_version = PolicyVersion::new(8);
        secondary.device = DeviceState::Active(DeviceContext::Secondary);
        assert_eq!(
            membership.complete_join(
                op(491),
                &lifecycle,
                &secondary,
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite,
                alias2(),
                assertion_custom(
                    space(),
                    owner(),
                    device(OWNER_DEVICE),
                    member(),
                    invite_id(),
                    attempt_id(),
                    epoch(5),
                    PolicyVersion::new(8),
                    op(491),
                    at(1001),
                    at(1101),
                ),
                policy(),
                at(1001),
            ),
            Err(MembershipError::DeviceNotPrimary)
        );
        // Thu hồi: grant action khác thắng xung đột thử lại (đích
        // suy từ grant trước nhận diện thử lại).
        let mut membership = membership_joined();
        let lifecycle = lifecycle_open(Some(member()));
        membership
            .revoke_member(
                op(492),
                &lifecycle,
                &owner_snapshot(Some(member())),
                grant(op(492)),
                policy(),
                at(1000),
            )
            .unwrap();
        let departed_lifecycle = lifecycle_custom(
            LifecyclePhase::Open,
            None,
            false,
            false,
            false,
            false,
            false,
            epoch(6),
            PolicyVersion::new(8),
            Vec::new(),
        );
        let mut retry_snapshot = owner_snapshot(None);
        retry_snapshot.epoch = epoch(6);
        retry_snapshot.policy_version = PolicyVersion::new(8);
        let email_action = SensitiveAction::ChangeEmail {
            variant: EmailChangeVariant::WithOldEmailAccess,
            current_email: EmailIdentityId::from_uuid(Uuid::from_u128(30)).unwrap(),
            new_email: EmailIdentityId::from_uuid(Uuid::from_u128(31)).unwrap(),
        };
        let email_grant = authorize_sensitive_action(
            SensitiveActionContext {
                account_id: owner(),
                account_state: AccountState::Active,
                device_id: Some(device(OWNER_DEVICE)),
                device_trust: DeviceTrustState::TrustedPrimary,
                session_authentication: SessionAuthentication::TrustedDevice,
                restriction: AccountRestriction::None,
            },
            email_action,
            Some(
                VerifiedReauthentication::from_server_verification_with_binding(
                    owner(),
                    Some(device(OWNER_DEVICE)),
                    SensitiveOperationId::from_uuid(op(492).as_uuid()).unwrap(),
                    email_action,
                    ReauthenticationMethod::VaultPassword,
                    at(1001),
                    at(1101),
                    crate::sensitive_action::SensitiveGrantBinding {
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
            at(1001),
        )
        .unwrap();
        assert_eq!(
            membership.revoke_member(
                op(492),
                &departed_lifecycle,
                &retry_snapshot,
                email_grant,
                policy(),
                at(1001),
            ),
            Err(MembershipError::GrantMismatch)
        );
        // Lệch aggregate/vòng đời: join MemberAlreadyPresent khi
        // một phía có thành viên; departure SnapshotMismatch khi
        // aggregate có mà vòng đời không (và ngược lại NoCurrent
        // khi aggregate rỗng dù vòng đời còn thành viên).
        let mut membership = membership_joined();
        assert_eq!(
            try_join(
                &mut membership,
                &lifecycle_open(None),
                &owner_snapshot(None),
                op(493),
            ),
            Err(MembershipError::MemberAlreadyPresent)
        );
        let mut membership = membership_empty();
        assert_eq!(
            try_join(
                &mut membership,
                &lifecycle_open(Some(other())),
                &owner_snapshot(Some(other())),
                op(493),
            ),
            Err(MembershipError::MemberAlreadyPresent)
        );
        let mut membership = membership_joined();
        assert_eq!(
            membership.leave(
                op(494),
                &lifecycle_open(None),
                &snapshot(
                    member(),
                    device(MEMBER_DEVICE),
                    AccountState::Active,
                    MembershipState::Active(Role::Member),
                    DeviceState::Active(DeviceContext::Primary),
                    owner(),
                    None,
                    epoch(5),
                    PolicyVersion::new(7),
                ),
                LeaveChoice::KeepItems,
                policy(),
                at(1000),
            ),
            Err(MembershipError::SnapshotMismatch)
        );
        let mut membership = membership_empty();
        assert_eq!(
            membership.leave(
                op(495),
                &lifecycle_open(Some(member())),
                &member_snapshot(DeviceContext::Primary),
                LeaveChoice::KeepItems,
                policy(),
                at(1000),
            ),
            Err(MembershipError::NoCurrentMember)
        );
    }

    #[test]
    fn qa_integration_quota_join_invite_lifecycle_config_exact_joined_at() {
        // Hạn mức tham gia đúng biên gói miễn phí: 2/3 còn suất,
        // 3/3 và 4/3 đầy. Đầy hạn mức ở complete_join không đổi
        // trạng thái/lời mời; suất trống lại thì cùng thao tác qua.
        assert_eq!(
            crate::quota::join_eligibility(2, crate::quota::FREE_MAX_JOINED_SPACES),
            JoinEligibility::Eligible
        );
        for joined_spaces in [3, 4, u32::MAX] {
            assert_eq!(
                crate::quota::join_eligibility(joined_spaces, crate::quota::FREE_MAX_JOINED_SPACES),
                JoinEligibility::JoinLimitReached
            );
        }
        let mut membership = membership_empty();
        let mut lifecycle = lifecycle_open(None);
        let mut invite = invite_pending();
        assert_eq!(
            membership.complete_join(
                op(500),
                &lifecycle,
                &owner_snapshot(None),
                member(),
                AccountState::Active,
                crate::quota::join_eligibility(3, crate::quota::FREE_MAX_JOINED_SPACES),
                &invite,
                alias(),
                assertion(op(500)),
                policy(),
                at(1000),
            ),
            Err(MembershipError::JoinLimitReached)
        );
        assert_eq!(membership.generation(), 1);
        assert!(matches!(
            invite.state_at(at(1000)),
            InviteState::Consumed {
                outcome: JoinOutcome::Pending,
                ..
            }
        ));
        let outcome = membership
            .complete_join(
                op(500),
                &lifecycle,
                &owner_snapshot(None),
                member(),
                AccountState::Active,
                crate::quota::join_eligibility(2, crate::quota::FREE_MAX_JOINED_SPACES),
                &invite,
                alias(),
                assertion(op(500)),
                policy(),
                at(1000),
            )
            .unwrap();
        let MembershipOutcome::Joined { effects } = outcome else {
            panic!("expected Joined");
        };
        assert_eq!(
            effects.get(1),
            Some(&MembershipEffect::ApplyLifecycleMemberJoined {
                member: member(),
                joined_at: at(1000),
                expected_epoch: epoch(5),
                expected_policy_version: PolicyVersion::new(8),
            })
        );
        // Người ghi kết cục lời mời là chủ đúng hiệu ứng: chủ khác
        // bị chặn và lời mời vẫn Pending, chủ đúng ghi Accepted.
        assert!(
            invite
                .record_join_outcome(
                    JoinOutcomeRecorder::Owner(other()),
                    JoinOutcome::Accepted,
                    at(1000)
                )
                .is_err()
        );
        assert!(matches!(
            invite.state_at(at(1000)),
            InviteState::Consumed {
                outcome: JoinOutcome::Pending,
                ..
            }
        ));
        invite
            .record_join_outcome(
                JoinOutcomeRecorder::Owner(owner()),
                JoinOutcome::Accepted,
                at(1000),
            )
            .unwrap();
        lifecycle
            .observe_member_joined(
                LifecycleOperationId::from_uuid(Uuid::from_u128(2104)).unwrap(),
                member(),
                at(1000),
            )
            .unwrap();
        assert_eq!(lifecycle.epoch(), epoch(5));
        assert_eq!(lifecycle.policy_version(), PolicyVersion::new(8));
        // Đồng bộ cấu hình cùng giao dịch: member_joined_at đúng
        // Some(joined_at) từ hiệu ứng đổi cấu hình được; None khi
        // đang có thành viên là ảnh chụp tự mâu thuẫn bị từ chối.
        // Cấu hình chỉ kiểm hiện diện của mốc, giá trị exact là
        // nghĩa vụ tầng gọi suy từ thành viên hiện tại/hiệu ứng.
        let base_config = SpaceConfig::new(
            MemberPermissions::default(),
            AccessMode::Free,
            None,
            true,
            true,
            UnknownDevicePolicy::Block,
        )
        .unwrap();
        let proposed = SpaceConfig::new(
            MemberPermissions::default(),
            AccessMode::Free,
            None,
            false,
            true,
            UnknownDevicePolicy::Block,
        )
        .unwrap();
        let change = |configuration: &mut SpaceConfiguration,
                      operation: u128,
                      member_joined_at: Option<UnixSeconds>| {
            let operation_id =
                SpaceConfigOperationId::from_uuid(Uuid::from_u128(operation)).unwrap();
            let snapshot_value = SpaceConfigurationSnapshot {
                space_id: space(),
                actor: owner(),
                device_id: device(OWNER_DEVICE),
                account: AccountState::Active,
                membership: MembershipState::Active(Role::Owner),
                device: DeviceState::Active(DeviceContext::Primary),
                expected_owner: owner(),
                expected_member: Some(member()),
                member_joined_at,
                epoch: epoch(5),
                policy_version: PolicyVersion::new(8),
                restriction: AccountRestriction::None,
            };
            let evidence = ConfigureAuthorizationEvidence::new(
                space(),
                owner(),
                device(OWNER_DEVICE),
                epoch(5),
                PolicyVersion::new(8),
                Some(member()),
                member_joined_at,
                operation_id,
                proposed,
                at(1001),
                at(1301),
            );
            let reauthentication = ConfigurationReauthenticationEvidence::new(
                space(),
                owner(),
                device(OWNER_DEVICE),
                operation_id,
                proposed,
                at(1001),
                at(1301),
            );
            configuration.change_configuration(
                operation_id,
                &snapshot_value,
                evidence,
                reauthentication,
                proposed,
                at(1001),
            )
        };
        let mut configuration = SpaceConfiguration::create(space(), owner(), base_config, at(800))
            .unwrap()
            .configuration;
        assert!(change(&mut configuration, 3100, Some(at(1000))).is_ok());
        let mut stale = SpaceConfiguration::create(space(), owner(), base_config, at(800))
            .unwrap()
            .configuration;
        assert_eq!(
            change(&mut stale, 3101, None).err(),
            Some(SpaceConfigError::SnapshotMismatch)
        );
    }

    #[test]
    fn qa_integration_account_closed_withdraw_own_item_only_pre_close() {
        // Đóng tài khoản rút tệp: hiệu ứng rút đứng đầu, rút đúng
        // tệp Present của mình trên ảnh chụp tiền đóng, tệp của chủ
        // không rút được, sau quan sát rời + đóng tài khoản thì
        // không rút hồi tố được nữa.
        let cause = SystemDepartureCause::MemberAccountClosed;
        let mut membership = membership_joined();
        let mut lifecycle = lifecycle_open(Some(member()));
        let snapshot_value = member_snapshot(DeviceContext::Primary);
        let outcome = membership
            .observe_system_departure(
                op(510),
                &lifecycle,
                &snapshot_value,
                cause,
                LeaveChoice::WithdrawOwnItems,
                policy(),
                at(1000),
            )
            .unwrap();
        assert_eq!(
            outcome,
            MembershipOutcome::SystemDepartureRecorded {
                effects: vec![
                    MembershipEffect::WithdrawOwnItems { member: member() },
                    MembershipEffect::ReleaseJoinedSpaceSlot { member: member() },
                    MembershipEffect::RetireWatermarkAlias {
                        member: member(),
                        alias: alias(),
                    },
                    MembershipEffect::InvalidateMemberKeyBinding {
                        member: member(),
                        epoch: epoch(5),
                    },
                ],
            }
        );
        let own_item_id = ItemId::from_uuid(Uuid::from_u128(50)).unwrap();
        let mut own_item =
            ItemDeletion::new_present(space(), own_item_id, member(), ByteCount::new(10), at(900));
        let evidence = ItemSensitiveEvidence {
            actor: member(),
            device_id: device(MEMBER_DEVICE),
            space_id: space(),
            item_id: own_item_id,
            operation_id: ItemOperationId::from_uuid(Uuid::from_u128(51)).unwrap(),
            kind: ItemSensitiveKind::WithdrawOwnItemsOnLeave,
            observed_at: at(1000),
            valid_until: at(1100),
        };
        assert!(
            own_item
                .request_deletion(
                    &lifecycle,
                    &snapshot_value,
                    evidence.operation_id,
                    &evidence,
                    ItemDeletionCause::WithdrawOnLeave,
                    at(1000),
                )
                .is_ok()
        );
        assert!(!own_item.is_visible());
        // Tệp do chủ thêm không thuộc nghĩa vụ rút của thành viên.
        let owner_item_id = ItemId::from_uuid(Uuid::from_u128(52)).unwrap();
        let mut owner_item =
            ItemDeletion::new_present(space(), owner_item_id, owner(), ByteCount::new(10), at(900));
        let owner_evidence = ItemSensitiveEvidence {
            item_id: owner_item_id,
            operation_id: ItemOperationId::from_uuid(Uuid::from_u128(53)).unwrap(),
            ..evidence
        };
        assert!(
            owner_item
                .request_deletion(
                    &lifecycle,
                    &snapshot_value,
                    owner_evidence.operation_id,
                    &owner_evidence,
                    ItemDeletionCause::WithdrawOnLeave,
                    at(1000),
                )
                .is_err()
        );
        assert!(owner_item.is_visible());
        // Quan sát rời vòng đời cùng giao dịch, rồi đóng tài khoản:
        // ảnh chụp hậu đóng không rút được tệp còn lại.
        lifecycle
            .observe_member_departure(
                LifecycleOperationId::from_uuid(Uuid::from_u128(2105)).unwrap(),
                member(),
                at(1000),
            )
            .unwrap();
        assert_eq!(lifecycle.epoch(), epoch(6));
        assert_eq!(lifecycle.policy_version(), PolicyVersion::new(8));
        let late_item_id = ItemId::from_uuid(Uuid::from_u128(54)).unwrap();
        let mut late_item =
            ItemDeletion::new_present(space(), late_item_id, member(), ByteCount::new(10), at(900));
        let late_evidence = ItemSensitiveEvidence {
            item_id: late_item_id,
            operation_id: ItemOperationId::from_uuid(Uuid::from_u128(55)).unwrap(),
            ..evidence
        };
        let after_snapshot = snapshot(
            member(),
            device(MEMBER_DEVICE),
            AccountState::Inactive,
            MembershipState::NotMember,
            DeviceState::Revoked,
            owner(),
            None,
            epoch(6),
            PolicyVersion::new(8),
        );
        assert!(
            late_item
                .request_deletion(
                    &lifecycle,
                    &after_snapshot,
                    late_evidence.operation_id,
                    &late_evidence,
                    ItemDeletionCause::WithdrawOnLeave,
                    at(1000),
                )
                .is_err()
        );
        assert!(late_item.is_visible());
    }

    #[test]
    fn qa_fingerprints_record_roundtrip_and_assertion_getters_exact() {
        // Khẳng định cấp khóa: mọi getter đúng trục đã mint.
        let assertion_value = assertion(op(520));
        assert_eq!(assertion_value.space_id(), space());
        assert_eq!(assertion_value.owner(), owner());
        assert_eq!(assertion_value.owner_device_id(), device(OWNER_DEVICE));
        assert_eq!(assertion_value.candidate(), member());
        assert_eq!(assertion_value.invite_id(), invite_id());
        assert_eq!(assertion_value.join_attempt_id(), attempt_id());
        assert_eq!(assertion_value.epoch(), epoch(5));
        assert_eq!(assertion_value.policy_version(), PolicyVersion::new(7));
        assert_eq!(assertion_value.operation_id(), op(520));
        assert_eq!(assertion_value.observed_at(), at(1000));
        assert_eq!(assertion_value.valid_until(), at(1100));
        // Fingerprint từng đường đúng mọi trục + hàng rào base/
        // expected; bản ghi round-trip qua rehydrate giữ nguyên
        // mọi trường công khai.
        let mut membership = membership_empty();
        let lifecycle = lifecycle_open(None);
        membership
            .complete_join(
                op(521),
                &lifecycle,
                &owner_snapshot(None),
                member(),
                AccountState::Active,
                JoinEligibility::Eligible,
                &invite_pending(),
                alias(),
                assertion(op(521)),
                policy(),
                at(1000),
            )
            .unwrap();
        assert_eq!(
            membership.last_operation(),
            Some(MembershipLastOperation {
                id: op(521),
                fingerprint: MembershipOperationFingerprint::Join {
                    owner: owner(),
                    owner_device_id: device(OWNER_DEVICE),
                    member: member(),
                    invite_id: invite_id(),
                    join_attempt_id: attempt_id(),
                    alias: alias(),
                    base_epoch: epoch(5),
                    base_policy_version: PolicyVersion::new(7),
                    expected_epoch: epoch(5),
                    expected_policy_version: PolicyVersion::new(8),
                },
                outcome: MembershipRecordedOutcome::Joined,
                recorded_at: at(1000),
            })
        );
        let record = membership.to_record();
        assert_eq!(record.space_id(), space());
        assert_eq!(record.current(), membership.current_member());
        assert_eq!(record.last_departure(), None);
        assert_eq!(record.generation(), 2);
        assert_eq!(record.last_event_at(), at(1000));
        assert_eq!(record.last_operation(), membership.last_operation());
        let restored = SpaceMembership::rehydrate(
            record,
            &ExpectedMembershipBinding {
                space_id: space(),
                owner: owner(),
                current_member: Some(member()),
                epoch: epoch(5),
                policy_version: PolicyVersion::new(8),
            },
        )
        .unwrap();
        assert_eq!(membership_state(&restored), membership_state(&membership));

        let mut membership = membership_joined();
        let lifecycle = lifecycle_open(Some(member()));
        membership
            .revoke_member(
                op(522),
                &lifecycle,
                &owner_snapshot(Some(member())),
                grant_at(
                    op(522),
                    member(),
                    ReauthenticationMethod::BiometricCurrentSet,
                    at(1000),
                    at(1100),
                    at(1000),
                ),
                policy(),
                at(1000),
            )
            .unwrap();
        assert_eq!(
            membership.last_operation().unwrap().fingerprint,
            MembershipOperationFingerprint::Revoke {
                owner: owner(),
                owner_device_id: device(OWNER_DEVICE),
                member: member(),
                invite_id: invite_id(),
                join_attempt_id: attempt_id(),
                alias: alias(),
                method: ReauthenticationMethod::BiometricCurrentSet,
                base_epoch: epoch(5),
                base_policy_version: PolicyVersion::new(7),
                expected_epoch: epoch(6),
                expected_policy_version: PolicyVersion::new(8),
            }
        );
        let mut membership = membership_joined();
        membership
            .leave(
                op(523),
                &lifecycle,
                &member_snapshot(DeviceContext::Secondary),
                LeaveChoice::KeepItems,
                policy(),
                at(1000),
            )
            .unwrap();
        assert_eq!(
            membership.last_operation().unwrap().fingerprint,
            MembershipOperationFingerprint::Leave {
                owner: owner(),
                member: member(),
                member_device_id: device(MEMBER_DEVICE),
                choice: LeaveChoice::KeepItems,
                invite_id: invite_id(),
                join_attempt_id: attempt_id(),
                alias: alias(),
                base_epoch: epoch(5),
                base_policy_version: PolicyVersion::new(7),
                expected_epoch: epoch(6),
                expected_policy_version: PolicyVersion::new(8),
            }
        );
        let cause = SystemDepartureCause::MemberAccountClosed;
        let mut membership = membership_joined();
        membership
            .observe_system_departure(
                op(524),
                &lifecycle,
                &member_snapshot(DeviceContext::Primary),
                cause,
                LeaveChoice::WithdrawOwnItems,
                policy(),
                at(1000),
            )
            .unwrap();
        assert_eq!(
            membership.last_operation(),
            Some(MembershipLastOperation {
                id: op(524),
                fingerprint: MembershipOperationFingerprint::SystemDeparture {
                    owner: owner(),
                    member: member(),
                    member_device_id: device(MEMBER_DEVICE),
                    cause,
                    choice: LeaveChoice::WithdrawOwnItems,
                    invite_id: invite_id(),
                    join_attempt_id: attempt_id(),
                    alias: alias(),
                    base_epoch: epoch(5),
                    base_policy_version: PolicyVersion::new(7),
                    expected_epoch: epoch(6),
                    expected_policy_version: PolicyVersion::new(8),
                },
                outcome: MembershipRecordedOutcome::SystemDepartureRecorded,
                recorded_at: at(1000),
            })
        );
        let record = membership.to_record();
        assert_eq!(record.current(), None);
        assert_eq!(record.last_departure(), membership.last_departure());
        assert_eq!(record.generation(), 3);
        assert_eq!(record.last_event_at(), at(1000));
        assert_eq!(record.last_operation(), membership.last_operation());
    }

    #[test]
    fn revoke_member_restriction_matrix_first_apply_and_exact_retry() {
        // Part B: RevokeMember lớp phòng thủ kiểm lúc tiêu thụ grant
        // (presenter grant.device_id()) — phía khởi tạo chờ đổi email
        // chặn kể cả thử lại exact, thiết bị khác/Known(None) qua,
        // khóa thuần Locked(None) vẫn thu hồi được (khác lifecycle/
        // item), Locked kèm chờ chỉ chặn phía khởi tạo, Unknown
        // fail-closed. Từ chối không đổi trạng thái và không tiêu
        // hao định danh.
        let pending =
            |initiator| AccountRestriction::PendingEmailChangeWithoutOldEmail { initiator };
        let locked = |initiator| AccountRestriction::Locked {
            pending_email_change_initiator: initiator,
        };
        let presenter = RestrictionInitiator::Known(Some(device(OWNER_DEVICE)));
        let other = RestrictionInitiator::Known(Some(device(OTHER_DEVICE)));
        let cases: Vec<(AccountRestriction, Option<MembershipError>)> = vec![
            (AccountRestriction::None, None),
            (pending(presenter), Some(MembershipError::AccountRestricted)),
            (pending(other), None),
            (pending(RestrictionInitiator::Known(None)), None),
            (
                pending(RestrictionInitiator::Unknown),
                Some(MembershipError::AccountRestricted),
            ),
            (locked(None), None),
            (
                locked(Some(presenter)),
                Some(MembershipError::AccountRestricted),
            ),
            (locked(Some(other)), None),
            (
                AccountRestriction::Unknown,
                Some(MembershipError::RestrictionUnknown),
            ),
        ];
        let owner_r = |restriction, expected_member| {
            let mut snapshot = owner_snapshot(expected_member);
            snapshot.restriction = restriction;
            snapshot
        };

        for (restriction, expected) in &cases {
            // Lần áp dụng đầu, grant mint không hạn chế.
            let mut membership = membership_joined();
            let lifecycle = lifecycle_open(Some(member()));
            let before = membership_state(&membership);
            let result = membership.revoke_member(
                op(60),
                &lifecycle,
                &owner_r(*restriction, Some(member())),
                grant(op(60)),
                policy(),
                at(1000),
            );
            match expected {
                None => assert!(
                    matches!(result, Ok(MembershipOutcome::Revoked { .. })),
                    "{restriction:?} {result:?}"
                ),
                Some(error) => {
                    assert_eq!(result.err(), Some(*error), "{restriction:?}");
                    assert_eq!(membership_state(&membership), before, "{restriction:?}");
                    // Cùng định danh qua khi hết hạn chế.
                    let retry = membership.revoke_member(
                        op(60),
                        &lifecycle,
                        &owner_snapshot(Some(member())),
                        grant(op(60)),
                        policy(),
                        at(1000),
                    );
                    assert!(
                        matches!(retry, Ok(MembershipOutcome::Revoked { .. })),
                        "{restriction:?} {retry:?}"
                    );
                }
            }

            // Thử lại exact: đã thu hồi không hạn chế, hàng rào sau
            // thu hồi epoch 6/policy 8, thành viên trống.
            let mut membership = membership_joined();
            let lifecycle = lifecycle_open(Some(member()));
            membership
                .revoke_member(
                    op(61),
                    &lifecycle,
                    &owner_snapshot(Some(member())),
                    grant(op(61)),
                    policy(),
                    at(1000),
                )
                .unwrap();
            let applied = membership_state(&membership);
            let lifecycle_after = lifecycle_custom(
                LifecyclePhase::Open,
                None,
                false,
                false,
                false,
                false,
                false,
                epoch(6),
                PolicyVersion::new(8),
                Vec::new(),
            );
            let mut retry_snapshot = snapshot(
                owner(),
                device(OWNER_DEVICE),
                AccountState::Active,
                MembershipState::Active(Role::Owner),
                DeviceState::Active(DeviceContext::Primary),
                owner(),
                None,
                epoch(6),
                PolicyVersion::new(8),
            );
            retry_snapshot.restriction = *restriction;
            let result = membership.revoke_member(
                op(61),
                &lifecycle_after,
                &retry_snapshot,
                grant(op(61)),
                policy(),
                at(1000),
            );
            match expected {
                None => assert_eq!(
                    result.unwrap(),
                    MembershipOutcome::AlreadyApplied,
                    "{restriction:?}"
                ),
                Some(error) => {
                    assert_eq!(result.err(), Some(*error), "{restriction:?}");
                    assert_eq!(membership_state(&membership), applied, "{restriction:?}");
                }
            }
        }
    }

    #[test]
    fn restriction_inert_for_join_leave_and_system_departure_with_unknown() {
        // Chống blanket: hoàn tất tham gia/tự rời/rời hệ thống không
        // xét restriction, kể cả Unknown.
        let mut membership = membership_empty();
        let lifecycle = lifecycle_open(None);
        let mut join_snapshot = owner_snapshot(None);
        join_snapshot.restriction = AccountRestriction::Unknown;
        let outcome = try_join(&mut membership, &lifecycle, &join_snapshot, op(62)).unwrap();
        assert!(matches!(outcome, MembershipOutcome::Joined { .. }));

        let mut membership = membership_joined();
        let lifecycle = lifecycle_open(Some(member()));
        let mut leave_snapshot = member_snapshot(DeviceContext::Primary);
        leave_snapshot.restriction = AccountRestriction::Unknown;
        let outcome = membership
            .leave(
                op(63),
                &lifecycle,
                &leave_snapshot,
                LeaveChoice::KeepItems,
                policy(),
                at(1000),
            )
            .unwrap();
        assert!(matches!(outcome, MembershipOutcome::Left { .. }));

        let cause = SystemDepartureCause::SpaceRecoveredAfterDeletion;
        let mut membership = membership_joined();
        let lifecycle = system_lifecycle(cause);
        let mut system_snapshot = system_snapshot(cause);
        system_snapshot.restriction = AccountRestriction::Unknown;
        let outcome = membership
            .observe_system_departure(
                op(64),
                &lifecycle,
                &system_snapshot,
                cause,
                LeaveChoice::KeepItems,
                policy(),
                at(1000),
            )
            .unwrap();
        assert!(matches!(
            outcome,
            MembershipOutcome::SystemDepartureRecorded { .. }
        ));
    }
}
