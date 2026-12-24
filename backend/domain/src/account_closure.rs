//! Đóng tài khoản + tác vụ xóa nền `CloudDeletionTask` (FR-15/R9,
//! AC-16/41/42/49 chính, AC-51 biên; module này **không** tuyên bố các
//! AC đó đạt): aggregate [`AccountClosure`] sở hữu đúng một câu hỏi —
//! tài khoản đã đóng chưa, kế hoạch xử lý mọi space/sao lưu khi đóng là
//! gì, và nghĩa vụ xóa/chuyển nào còn chờ trong tối đa 30 ngày. Đóng là
//! **ngay và terminal**: không ân hạn, không mở lại, không gia hạn tác
//! vụ. OAuth/token thật, DB/HTTP/push/email, quota/giá/gói và mật mã
//! đều ngoài phạm vi (không mật mã sản phẩm trước G2).
//!
//! Domain **cấm** nhận địa chỉ email, token, tên tệp, tên space hay PII
//! nào vào aggregate, bản ghi, hiệu ứng, lỗi hay log: email liên hệ chỉ
//! là [`EmailIdentityId`], kết nối chỉ là [`CloudConnectionId`], space
//! chỉ là [`SpaceId`]. Token refresh do broker giữ ngoài domain; hiệu
//! ứng [`AccountClosureEffect::DestroyStoredRefreshToken`] chỉ là nghĩa
//! vụ broker hủy vật liệu đã lưu, không mang vật liệu nào.
//!
//! # Kế hoạch đóng tường minh, đầy đủ
//!
//! [`AccountClosure::confirm_closure`] nhận kế hoạch tường minh: mỗi
//! space sở hữu đúng một lựa chọn xóa ([`PlanItem::OwnedSpaceDelete`])
//! hoặc chuyển chủ ([`PlanItem::OwnedSpaceTransfer`]), mỗi space đã
//! tham gia đúng một lựa chọn rời ([`PlanItem::JoinedSpaceDeparture`]
//! kèm [`LeaveChoice`]), và **đúng một** hạng mục sao lưu két
//! ([`PlanItem::Backup`]) với disposition tường minh — thiếu sao lưu
//! hoặc disposition mặc định đều bị từ chối, không có biến thể "tự
//! đoán". Một space xuất hiện tối đa một lần trên cả hai vai, `transfer_id`
//! duy nhất, danh sách kết nối duy nhất, mọi kết nối được tham chiếu
//! phải nằm trong danh sách, và tổng hạng mục + kết nối không vượt
//! `max_plan_items` của chính sách (vượt là từ chối toàn bộ, không cắt
//! bớt). Kế hoạch được chuẩn hóa thứ tự (loại, space, kết nối) trước
//! mọi so sánh fingerprint. **Tính đầy đủ của inventory là bất biến
//! tầng gọi**: domain không tự tuyên bố kế hoạch đã liệt kê mọi space/
//! sao lưu/kết nối của tài khoản — tầng gọi liệt kê từ CSDL trong cùng
//! giao dịch (xem mục Hợp đồng giao dịch); kế hoạch thiếu một space mà
//! tầng gọi không liệt kê là lỗi tầng gọi, domain không phát hiện được.
//!
//! # Đóng ngay, nghĩa vụ và hai mốc 7/30 ngày
//!
//! Xác nhận đóng chuyển `Active` → `Closed` ngay trong cùng giao dịch:
//! phiên/thiết bị/passkey/push token bị thu hồi qua hiệu ứng đóng thứ
//! tự cố định. `deletion_deadline = closed_at + 30 ngày` tái dùng hằng
//! [`crate::lifecycle::BACKGROUND_DELETION_RETENTION_SECS`] (checked,
//! tràn fail-closed, không gia hạn); hạn chuyển chủ là `closed_at + 7
//! ngày` ([`crate::lifecycle::ACCOUNT_CLOSURE_TRANSFER_SECS`]);
//! `now == deadline` là đã hết hạn ở cả hai mốc. Nghĩa vụ ban đầu:
//! space sở hữu chọn xóa và sao lưu `DeleteViaServer` chờ xóa
//! (`PendingDeletion`), space chuyển chủ chờ chuyển
//! (`PendingTransfer`), space đã tham gia hoàn tất rời ngay
//! (`Completed(Departed)`), sao lưu `NoBackup`/`Keep`/
//! `DeleteOnDeviceOnly` hoàn tất ngay (`NoBackup`/`Kept`/
//! `SelfDeleteRequired` — `Keep` không đụng sao lưu, tự xóa trên thiết
//! bị không phải xóa qua server). Không còn nghĩa vụ chờ lúc đóng thì
//! tác vụ `NotRequired`: **không giữ email liên hệ, không giữ token,
//! không email kết quả**. Còn nghĩa vụ chờ thì giữ đúng email liên hệ
//! và token của các kết nối được nghĩa vụ chờ tham chiếu; kết nối
//! không được tham chiếu bị hủy token ngay lúc đóng, kết nối được tham
//! chiếu chỉ hủy khi nghĩa vụ chờ cuối cùng trên nó tới terminal, đúng
//! một lần trên mọi đường kết thúc.
//!
//! Chuyển chủ đi đủ pha: `PendingTransfer` → bằng chứng
//! `TransferCommitted` (chỉ trước hạn 7 ngày) →
//! `PendingSourceDeletion` → bằng chứng `SourceDeletionConfirmed` →
//! `Completed(Transferred)`; chưa xóa nguồn thì chưa hoàn tất.
//! `TransferTimedOut` chỉ hợp lệ khi `now >=` hạn chuyển và bằng
//! chứng được quan sát tại/sau hạn đó (`observed_at >=` hạn chuyển:
//! kết cục timeout chưa thể tồn tại trước hạn, trình muộn không cứu
//! bằng chứng quan sát sớm), chuyển nghĩa vụ sang `PendingDeletion`
//! trong cùng tác vụ 30 ngày. Xóa phía
//! provider chỉ hoàn tất bằng bằng chứng xác nhận
//! (`ProviderDeletionConfirmed`) — không bằng chứng thì không tuyên bố
//! đã xóa. Thu hồi ủy quyền trên một kết nối làm mọi nghĩa vụ chờ trên
//! kết nối đó `FailedUndeleted(AuthorizationRevoked)` và hủy token kết
//! nối đó; kết nối khác còn chờ thì tác vụ tiếp tục, một kết nối duy
//! nhất thì kết thúc ngay. [`AccountClosure::observe_time`] tại/sau
//! `deletion_deadline` làm mọi nghĩa vụ chờ
//! `FailedUndeleted(DeadlineExpired)` và kết thúc tác vụ: không giữ
//! token/email quá 30 ngày. Kết thúc phát đúng thứ tự: hủy token còn
//! giữ, xóa email liên hệ đã giữ, một email kết quả (chỉ kết cục + danh
//! sách nghĩa vụ chưa xóa dạng định danh/loại), audit kết thúc.
//!
//! Phi-hiệu-ứng tường minh: không xóa két/space của người khác, `Keep`
//! không đụng sao lưu, không hủy thuê bao/gói, không giải phóng danh
//! tính email, không hủy lời mời đã nhận. Các biến thể lỏng bị chặn
//! (BLOCK): OTP/passkey/thiết bị phụ/khóa khôi phục đóng tài khoản;
//! thiếu hạng mục sao lưu hoặc disposition mặc định; tuyên bố inventory
//! đầy đủ ở domain; giữ email/token khi không còn chờ hoặc quá 30
//! ngày; báo đã xóa khi chưa có bằng chứng; chuyển chủ hoàn tất trước
//! xóa nguồn; gia hạn/mở lại/ân hạn; `ExactRetry` thành endpoint công
//! khai dò trạng thái; hủy token còn nghĩa vụ vòng đời chờ; hủy thuê
//! bao/giải phóng email; PII vào domain/log; nhiều `public_code`.
//!
//! # Grant tươi và thứ tự kiểm cố định
//!
//! Đóng mới chỉ qua grant §4.4 `DeleteAccount` cấp tài khoản mà
//! aggregate này tiêu hao: đúng tài khoản, máy chính kiểm lại từ ảnh
//! chụp (độ tin cậy suy qua sổ thiết bị, phiên chỉ-OTP không bao giờ
//! thành máy chính), phương thức mật khẩu két/sinh trắc tập hiện tại,
//! nghĩa vụ rỗng, cờ thử lại đổi email `false`, UUID grant trùng UUID
//! thao tác, cửa sổ trong trần chính sách và chứa `now`, không quan sát
//! trước mốc sự kiện cuối. Hạn chế chờ đổi email mất email cũ chặn đóng
//! (theo §4.4), hạn chế `Unknown` fail-closed; chuyển két đang hoạt
//! động (`active_vault_transfer != None`, kể cả `Unknown`) chặn đóng
//! fail-closed. `active_vault_transfer` suy từ aggregate chuyển
//! két ([`crate::vault_transfer::VaultTransfer::closure_state`]:
//! chưa terminal hoặc cleanup relay còn `Pending` là `Active`)
//! đọc trong cùng giao dịch khóa hàng; `None` chỉ khi CSDL chứng
//! minh không còn lần chuyển active nào của tài khoản (không có
//! hàng chuyển active, không phải mặc định khi chưa tra cứu —
//! chưa chứng minh được là `Unknown`). Thứ tự kiểm: chính sách dương → đồng hồ đơn điệu →
//! chuẩn hóa/kiểm kế hoạch → nhận diện thử lại/xung đột fingerprint →
//! ảnh chụp/trạng thái/hạn chế/chặn → gắn kết exact grant **trước** cửa
//! sổ → độ dài cửa sổ checked không vượt trần → cửa sổ chứa `now` →
//! pha. Bằng chứng/grant tiêu hao theo giá trị kể cả khi bị từ chối.
//! Quan sát kết cục/thu hồi là đường hệ thống nội bộ (bằng chứng
//! [`VerifiedClosureObligationEvidence`] từ broker/vòng đời, cấm
//! endpoint người dùng) với `expected_generation` exact, cùng nguyên
//! tắc gắn kết trước cửa sổ theo trần bằng chứng của chính sách.
//!
//! # Idempotency
//!
//! Aggregate nhớ một thao tác cuối + fingerprint mọi trục (loại,
//! `closure_id`, kế hoạch chuẩn đầy đủ, kết nối, email liên hệ, thiết
//! bị/phương thức grant, `generation` kết quả). Thử lại exact của xác
//! nhận đóng chỉ trình [`ClosureConfirmationEvidence::ExactRetry`]
//! **không grant** — đây không phải ngoại lệ tiêu hao thứ bảy của sổ
//! nhạy cảm (bảy ngoại lệ gồm tắt sao lưu két FR-13
//! [`crate::vault_backup`] và khởi tạo chuyển két FR-02a
//! [`crate::vault_transfer`]; disposition sao lưu trong kế hoạch đóng
//! là khai tường minh, không suy từ aggregate sao lưu két; không
//! trình grant nên không có gì để miễn tiêu hao lại) —
//! nhận `AlreadyApplied` không hiệu ứng; cấm biến đường này thành
//! endpoint công khai dò trạng thái đóng. Cùng định danh khác trục là
//! `OperationConflict`; đóng mới sau `Closed` bị từ chối và grant đã
//! trình bị cháy. Tầng gọi khử trùng lặp vĩnh viễn `(account_id, UUID)`
//! (A-B-A), không tái dùng UUID giữa các không gian định danh thao tác
//! cùng tài khoản, và tiêu hao [`crate::ids::SensitiveOperationId`]
//! lần đầu nguyên tử cùng giao dịch. Quan sát kết cục/thu hồi mang
//! [`AccountClosureOperationId`] riêng; lặp lại trên tác vụ đã terminal
//! bằng định danh mới là `NoChange` không tăng `generation`;
//! `observe_time` trước hạn cũng `NoChange`. Mutation thật tăng
//! `generation` checked, tràn fail-closed không đổi trạng thái.
//!
//! # Hợp đồng giao dịch phía tầng gọi
//!
//! Một giao dịch duy nhất, khóa các hàng liên quan: đọc ảnh chụp +
//! inventory đầy đủ từ CSDL (space sở hữu/đã tham gia, sao lưu, kết nối)
//! → mint grant cấp tài khoản + grant từng space theo §4.4 → ghi nhận
//! rời tư cách thành viên ([`crate::membership`], nguyên nhân đóng tài
//! khoản, rút tệp tiền rời nếu chọn) → chuyển vòng đời từng space
//! ([`crate::lifecycle`] xóa/chuyển chủ) →
//! [`AccountClosure::confirm_closure`] **cuối cùng** → CAS `generation`
//! kèm audit, outbox hiệu ứng đúng một lần và sổ khử trùng lặp, cùng giao
//! dịch đó. Bất kỳ bước nào lỗi hủy toàn bộ và tài khoản giữ `Active`:
//! không đóng một phần. Hiệu ứng `RevokeAccountSessionsAndDevices`
//! trùng với hiệu ứng tương ứng của vòng đời phải khử trùng lặp ở
//! outbox theo (tài khoản, loại hiệu ứng) để không thu hồi hai lần.
//! Bằng chứng kết cục/thu hồi chỉ mint từ xác minh nội bộ của
//! broker/vòng đời; job nền gọi `observe_time` tại `deletion_deadline`
//! (backoff thử lại xóa thuộc tầng gọi, chờ Smith) và nộp bằng chứng
//! kết cục khi provider xác nhận. Token broker dùng chung vật liệu với
//! vòng đời chỉ hủy khi **cả** vòng đời lẫn aggregate này hết nghĩa vụ
//! trên kết nối đó — hiệu ứng hủy token ở đây không tự nó cho phép hủy
//! vật liệu còn nghĩa vụ xóa nguồn/xóa provider của vòng đời. Endpoint
//! xác nhận đóng phải rate-limit và cảnh báo AC-51 thuộc tầng gọi.
//! Aggregate/bản ghi/bằng chứng/kế hoạch/hiệu ứng/kết cục không
//! `Clone`/`Copy`/`Default`/`Serialize`, không cache qua request, dựng
//! lại bằng `AccountClosure::rehydrate` đối chiếu hàng rào kỳ vọng
//! độc lập; `Debug` che toàn bộ, ra ngoài chỉ `public_code` generic duy
//! nhất `account.closure_not_available`.
//!
//! Đích tiêu thụ khử trùng lặp: sổ
//! [`crate::operation_ledger::AccountOperationLedger`] của tài
//! khoản, họ `AccountClosure` (xác nhận cặp `DeleteAccount`, quan
//! sát kết cục/thu hồi/thời gian kết cục `Applied` không cặp;
//! `NoChange` không ghi sổ) — tra trước thao tác, ghi sau kết cục
//! đã ghi trong cùng giao dịch; mục bất biến kể cả sau đóng tài
//! khoản. Module này không đổi hành vi/API vì đích đó.
//!
//! # Điểm chờ Smith, đóng fail-closed/tham số
//!
//! Mốc 30 ngày tính từ `closed_at`, không gia hạn (diễn giải hiện tại);
//! giá trị trần số hạng mục kế hoạch (cửa sổ grant 300/bằng chứng
//! 900 đã chốt CTO, xem [`AccountClosurePolicy`]); thuê bao O12
//! không hủy/không hoàn/không chặn
//! đóng; danh tính email không giải phóng sau đóng; nội dung email kết
//! quả; backoff job xóa nền; sao lưu không có kết nối server phải khai
//! `DeleteOnDeviceOnly` (không khai `DeleteViaServer` thiếu kết nối).
//! Các điểm này chưa phải quyết định sản phẩm đã thống nhất.
//!
//!
//! Liên aggregate chuyển cloud FR-12
//! ([`crate::space_cloud_migration::SpaceCloudStorage`]): khi
//! `write_freeze` của aggregate chuyển bật, tầng gọi đóng băng bắt
//! đầu đóng tài khoản cho space đó; `referenced_connections` của
//! aggregate chuyển (nguồn + đích khi đang chuyển) là tập kết nối
//! còn tham chiếu mà nghĩa vụ hủy token/vật liệu broker của đóng
//! tài khoản không được hủy trước khi lần chuyển terminal/dọn
//! xong. Đóng tài khoản không tự hủy lần chuyển cloud; thứ tự
//! đóng băng/hủy thuộc điểm chờ Smith ở doc aggregate chuyển.
//! ```compile_fail
//! use duovault_domain::account_closure::AccountClosure;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<AccountClosure>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_closure::AccountClosureRecord;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<AccountClosureRecord>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_closure::VerifiedClosureObligationEvidence;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VerifiedClosureObligationEvidence>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_closure::PlanItem;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<PlanItem>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_closure::AccountClosureEffect;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<AccountClosureEffect>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_closure::AccountClosureOutcome;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<AccountClosureOutcome>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_closure::ClosureConfirmationEvidence;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<ClosureConfirmationEvidence>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_closure::AccountClosure;
//! fn needs_copy<T: Copy>() {}
//! needs_copy::<AccountClosure>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_closure::PlanItem;
//! fn needs_copy<T: Copy>() {}
//! needs_copy::<PlanItem>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_closure::AccountClosure;
//! let _closure = AccountClosure::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_closure::AccountClosurePolicy;
//! let _policy = AccountClosurePolicy::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_closure::AccountClosureSnapshot;
//! let _snapshot = AccountClosureSnapshot::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_closure::VerifiedClosureObligationEvidence;
//! let _evidence = VerifiedClosureObligationEvidence::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_closure::AccountClosure;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<AccountClosure>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_closure::AccountClosureRecord;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<AccountClosureRecord>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_closure::PlanItem;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<PlanItem>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_closure::AccountClosureEffect;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<AccountClosureEffect>();
//! ```
//!
//! # Tripwire visibility `rehydrate`/`from_storage` đã thu hẹp
//!
//! `AccountClosureRecord::from_storage` (arity 16),
//! `AccountClosure::rehydrate` (arity 2)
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
//! use duovault_domain::account_closure::AccountClosureRecord;
//! let _ = AccountClosureRecord::from_storage(
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(), todo!(),
//! );
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_closure::AccountClosure;
//! let _ = AccountClosure::rehydrate(todo!(), todo!());
//! ```
//!
//! # Tripwire visibility mint đã thu hẹp (đợt narrow 48 hàm, Tier B)
//!
//! `VerifiedClosureObligationEvidence::from_server_verification` đã thu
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
//! ```compile_fail
//! let _ = duovault_domain::account_closure::VerifiedClosureObligationEvidence::from_server_verification;
//! ```

use std::fmt;

use thiserror::Error;

use crate::ids::{
    AccountClosureId, AccountClosureOperationId, AccountId, CloudConnectionId, DeviceId,
    EmailIdentityId, SpaceId, TransferId,
};
use crate::invite::UnixSeconds;
use crate::lease::AccountState;
use crate::lifecycle::{ACCOUNT_CLOSURE_TRANSFER_SECS, BACKGROUND_DELETION_RETENTION_SECS};
use crate::membership::LeaveChoice;
use crate::sensitive_action::{
    AccountRestriction, DeviceTrustState, ReauthenticationMethod, SensitiveAction,
    SensitiveActionGrant,
};

const PUBLIC_CODE: &str = "account.closure_not_available";

macro_rules! redacted_debug {
    ($($name:ident),+ $(,)?) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    )+};
}

/// Chính sách đóng tài khoản do tầng gọi truyền tường minh: trần độ dài
/// cửa sổ grant, trần độ dài cửa sổ bằng chứng hệ thống (giây) và trần
/// tổng hạng mục kế hoạch + kết nối. Trần cửa sổ grant đã chốt ở
/// [`crate::cto_policy::SENSITIVE_GRANT_WINDOW_SECS`] 300 giây và
/// trần cửa sổ bằng chứng đã chốt
/// [`crate::cto_policy::SYSTEM_EVIDENCE_WINDOW_SECS`] 900 giây
/// (CTO-AUTH-01, CTO bổ sung bằng chứng hệ thống/broker; constructor
/// [`AccountClosurePolicy::cto_with`] chỉ nhận `max_plan_items`);
/// chỉ trần hạng mục kế hoạch chưa chốt nên tầng gọi truyền; không
/// `Default`; mọi mutation kiểm tính dương đầu tiên và `validate`
/// thực thi cả hai trần cửa sổ CTO (phủ struct-literal/gán lại
/// trường `pub`/thử lại exact). Trần cửa sổ grant
/// phối hợp với trần
/// [`crate::sensitive_action::SensitiveActionPolicy`] lúc mint nên trần
/// hiệu dụng cho grant là trần nhỏ hơn trong hai trần.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct AccountClosurePolicy {
    pub max_grant_window_secs: i64,
    pub max_evidence_window_secs: i64,
    pub max_plan_items: u64,
}

impl AccountClosurePolicy {
    fn validate(self) -> Result<(), AccountClosureError> {
        if self.max_grant_window_secs <= 0
            || self.max_grant_window_secs > crate::cto_policy::SENSITIVE_GRANT_WINDOW_SECS
            || self.max_evidence_window_secs <= 0
            || self.max_evidence_window_secs > crate::cto_policy::SYSTEM_EVIDENCE_WINDOW_SECS
            || self.max_plan_items == 0
        {
            return Err(AccountClosureError::InvalidPolicy);
        }
        Ok(())
    }
}

/// Hiện diện chuyển két đang hoạt động theo ảnh chụp server. Chỉ
/// `None` cho phép đóng, và `None` chỉ khi CSDL chứng minh không
/// còn lần chuyển active nào (chưa terminal hoặc cleanup relay
/// còn `Pending`) của tài khoản; `Active` và `Unknown` (chưa
/// chứng minh được) đều chặn fail-closed (không đóng giữa lúc két
/// đang chuyển sang máy chính mới, không mặc định `None`). Suy từ
/// aggregate chuyển két
/// ([`crate::vault_transfer::VaultTransfer::closure_state`]) trong
/// cùng giao dịch.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum ActiveVaultTransferState {
    Unknown,
    None,
    Active,
}

/// Ảnh chụp thẩm quyền tại thời điểm xét, do server suy độc lập từ hàng
/// tài khoản/sổ thiết bị/hạn chế/chuyển két trong cùng giao dịch; không
/// trường nào lấy từ request hay chép từ bản ghi đóng tài khoản.
/// `contact_email` chỉ là định danh danh tính email hiện tại (không địa
/// chỉ); `active_vault_transfer` suy từ aggregate chuyển két như
/// [`ActiveVaultTransferState`]; `device_trust` chỉ suy qua
/// [`crate::device_registry::AccountDeviceRegistry::trust_state`],
/// phiên chỉ-OTP là `Untrusted` với `device_id` có thể `None`, không
/// bao giờ ánh xạ thành máy chính. Trường riêng tư, không
/// `Default`/`Clone`.
pub struct AccountClosureSnapshot {
    account_id: AccountId,
    account_state: AccountState,
    restriction: AccountRestriction,
    contact_email: EmailIdentityId,
    active_vault_transfer: ActiveVaultTransferState,
    device_id: Option<DeviceId>,
    device_trust: DeviceTrustState,
}

impl AccountClosureSnapshot {
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        account_id: AccountId,
        account_state: AccountState,
        restriction: AccountRestriction,
        contact_email: EmailIdentityId,
        active_vault_transfer: ActiveVaultTransferState,
        device_id: Option<DeviceId>,
        device_trust: DeviceTrustState,
    ) -> Self {
        Self {
            account_id,
            account_state,
            restriction,
            contact_email,
            active_vault_transfer,
            device_id,
            device_trust,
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
    pub const fn contact_email(&self) -> EmailIdentityId {
        self.contact_email
    }

    #[must_use]
    pub const fn active_vault_transfer(&self) -> ActiveVaultTransferState {
        self.active_vault_transfer
    }

    #[must_use]
    pub const fn device_id(&self) -> Option<DeviceId> {
        self.device_id
    }

    #[must_use]
    pub const fn device_trust(&self) -> DeviceTrustState {
        self.device_trust
    }
}

/// Disposition tường minh của sao lưu két khi đóng tài khoản. Không
/// biến thể mặc định: người dùng/tầng gọi phải khai đúng một disposition
/// trong kế hoạch; sao lưu không có kết nối server (ví dụ iCloud chỉ
/// thiết bị truy cập) phải khai `DeleteOnDeviceOnly`, không khai
/// `DeleteViaServer` thiếu kết nối.
#[derive(PartialEq, Eq)]
pub enum BackupDisposition {
    /// Không có sao lưu két.
    NoBackup,
    /// Giữ nguyên sao lưu; đóng tài khoản không đụng tới nó.
    Keep,
    /// Server xóa sao lưu bằng token giữ riêng của kết nối này trong
    /// tác vụ xóa nền 30 ngày.
    DeleteViaServer { connection: CloudConnectionId },
    /// Chỉ thiết bị xóa được; người dùng tự xóa, domain không tuyên bố
    /// đã xóa.
    DeleteOnDeviceOnly,
}

/// Một hạng mục kế hoạch đóng tường minh. Không `Clone`/`Copy`/
/// `Default`/`Serialize`: kế hoạch tiêu hao theo giá trị khi trình,
/// kể cả khi bị từ chối. Chỉ định danh/loại đóng, không tên space/tệp,
/// email hay token.
#[derive(PartialEq, Eq)]
pub enum PlanItem {
    /// Space sở hữu chọn xóa ngay cùng tài khoản qua kết nối này.
    OwnedSpaceDelete {
        space: SpaceId,
        connection: CloudConnectionId,
    },
    /// Space sở hữu chọn chuyển chủ; `transfer_id` gắn đúng lần chuyển
    /// của vòng đời, token kết nối giữ riêng tối đa 7 ngày để chép rồi
    /// xóa nguồn.
    OwnedSpaceTransfer {
        space: SpaceId,
        connection: CloudConnectionId,
        transfer_id: TransferId,
    },
    /// Space đã tham gia: rời với lựa chọn giữ/rút tệp của chính mình.
    JoinedSpaceDeparture { space: SpaceId, choice: LeaveChoice },
    /// Sao lưu két: đúng một hạng mục này trong mọi kế hoạch.
    Backup { disposition: BackupDisposition },
}

/// Tham chiếu một nghĩa vụ trong kế hoạch, chỉ định danh/loại: dùng cho
/// bằng chứng kết cục và danh sách chưa xóa trong email kết quả. Không
/// tên space/tệp/email/token.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum ObligationRef {
    OwnedSpace(SpaceId),
    Backup,
}

/// Cách một nghĩa vụ hoàn tất.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum ObligationCompletedKind {
    /// Provider xác nhận đã xóa.
    Deleted,
    /// Chuyển chủ xong và nguồn đã xóa xác nhận.
    Transferred,
    /// Đã rời space tham gia.
    Departed,
    /// Sao lưu giữ nguyên theo lựa chọn.
    Kept,
    /// Sao lưu chỉ thiết bị xóa được; người dùng tự xóa.
    SelfDeleteRequired,
    /// Không có sao lưu.
    NoBackup,
}

/// Lý do một nghĩa vụ không xóa được trong tác vụ nền.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum ObligationFailedKind {
    /// Ủy quyền provider bị thu hồi/token không còn dùng được.
    AuthorizationRevoked,
    /// Hết mốc 30 ngày mà chưa xác nhận xóa/chuyển xong.
    DeadlineExpired,
}

/// Trạng thái đóng của một nghĩa vụ trong kế hoạch.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum ObligationStatus {
    /// Chờ chuyển chủ tới `deadline` (đóng + 7 ngày); tại/sau deadline
    /// chỉ còn đường timeout sang xóa.
    PendingTransfer {
        deadline: UnixSeconds,
    },
    /// Chờ provider xác nhận xóa (space chọn xóa, chuyển chủ timeout,
    /// hoặc sao lưu xóa qua server).
    PendingDeletion,
    /// Chuyển chủ đã commit, chờ xác nhận xóa bản nguồn.
    PendingSourceDeletion,
    Completed(ObligationCompletedKind),
    FailedUndeleted(ObligationFailedKind),
}

impl ObligationStatus {
    const fn is_pending(self) -> bool {
        matches!(
            self,
            Self::PendingTransfer { .. } | Self::PendingDeletion | Self::PendingSourceDeletion
        )
    }
}

/// Một nghĩa vụ đã ghi: hạng mục kế hoạch chuẩn hóa + trạng thái hiện
/// tại. Không `Clone`/`Copy`/`Default`/`Serialize`.
#[derive(PartialEq, Eq)]
pub struct ClosureObligation {
    item: PlanItem,
    status: ObligationStatus,
}

impl ClosureObligation {
    #[must_use]
    pub const fn item(&self) -> &PlanItem {
        &self.item
    }

    #[must_use]
    pub const fn status(&self) -> ObligationStatus {
        self.status
    }

    /// Tham chiếu định danh/loại của nghĩa vụ này, `None` cho space đã
    /// tham gia (hoàn tất rời ngay lúc đóng, không bao giờ là đích bằng
    /// chứng kết cục hay mục chưa xóa).
    #[must_use]
    pub const fn obligation_ref(&self) -> Option<ObligationRef> {
        item_obligation_ref(&self.item)
    }
}

/// Kết cục đóng của tác vụ xóa nền.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeletionTaskOutcome {
    /// Mọi nghĩa vụ hoàn tất (xóa/chuyển/rời/giữ/tự xóa/không sao lưu).
    AllObligationsCompleted,
    /// Ít nhất một nghĩa vụ không xóa được; email kết quả liệt kê đúng
    /// các nghĩa vụ đó.
    SomeObjectsUndeleted,
}

/// Trạng thái đóng của tác vụ xóa nền sau khi đóng tài khoản.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeletionTaskState {
    /// Không nghĩa vụ chờ lúc đóng: không giữ email/token, không email
    /// kết quả.
    NotRequired,
    Pending,
    Finished {
        finished_at: UnixSeconds,
        outcome: DeletionTaskOutcome,
    },
}

/// Trạng thái đóng của tài khoản. `Closed` là terminal: không biến thể
/// mở lại/ân hạn nào tồn tại. `contact_email` chỉ `Some` khi tác vụ còn
/// chờ; kết thúc/không cần tác vụ thì `None` (email đã xóa khỏi tác vụ).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountClosureState {
    Active,
    Closed {
        closure_id: AccountClosureId,
        closed_at: UnixSeconds,
        deletion_deadline: UnixSeconds,
        contact_email: Option<EmailIdentityId>,
        task: DeletionTaskState,
    },
}

/// Loại trạng thái phẳng cho bản ghi lưu trữ, để bản ghi hỏng (ví dụ
/// `Active` mang `closure_id`) biểu diễn được và bị dựng lại từ chối.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountClosureStateKind {
    Active,
    Closed,
}

/// Loại trạng thái tác vụ phẳng cho bản ghi lưu trữ.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeletionTaskKind {
    NotRequired,
    Pending,
    Finished,
}

/// Bằng chứng trình cho xác nhận đóng: grant tươi cho đóng mới, hoặc
/// thử lại exact không grant cho thao tác cuối đã ghi. `ExactRetry`
/// không phải capability và cấm biến thành endpoint công khai dò trạng
/// thái: tầng gọi chỉ trình sau khi sổ khử trùng lặp + bản ghi nhận
/// diện exact thao tác cuối trong cùng giao dịch, và đường này không
/// miễn tiêu hao grant nào vì không trình grant.
pub enum ClosureConfirmationEvidence {
    FreshGrant(SensitiveActionGrant),
    ExactRetry,
}

/// Kết cục hệ thống của một nghĩa vụ/kết nối, đóng: mỗi biến thể gắn
/// đúng đích của nó, bằng chứng cho đích khác không trình được.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClosureObligationEvidenceKind {
    /// Provider xác nhận đã xóa đích này (space chọn xóa/chuyển timeout
    /// hoặc sao lưu xóa qua server).
    ProviderDeletionConfirmed { target: ObligationRef },
    /// Chép + đổi chủ đã commit cho space chuyển chủ này; còn chờ xóa
    /// nguồn.
    TransferCommitted { space: SpaceId },
    /// Bản nguồn của space chuyển chủ này đã xóa xác nhận.
    SourceDeletionConfirmed { space: SpaceId },
    /// Hết hạn 7 ngày chưa chuyển được; nghĩa vụ chuyển sang xóa nền.
    TransferTimedOut { space: SpaceId },
    /// Ủy quyền của kết nối này bị thu hồi/token không còn dùng được.
    AuthorizationRevoked { connection: CloudConnectionId },
}

/// Bằng chứng kết cục nghĩa vụ đã được **server/broker/vòng đời xác
/// minh**, gắn chặt tài khoản/`closure_id`/thao tác/
/// `expected_generation`/đích trong cửa sổ `observed_at <= now <
/// valid_until`. Đường hệ thống nội bộ, cấm endpoint người dùng.
/// Trường riêng tư, không `Clone`/`Copy`/`Serialize`, `Debug` đã che,
/// tiêu hao theo giá trị kể cả khi bị từ chối. Không chứa token/email/
/// tên tệp/space.
pub struct VerifiedClosureObligationEvidence {
    account_id: AccountId,
    closure_id: AccountClosureId,
    operation_id: AccountClosureOperationId,
    expected_generation: u64,
    kind: ClosureObligationEvidenceKind,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedClosureObligationEvidence {
    /// Dựng bằng chứng từ kết quả **server đã xác minh** (broker xác
    /// nhận xóa/thu hồi, vòng đời xác nhận commit/xóa nguồn/timeout).
    /// Đây là khẳng định của tầng gọi, không phải kiểm chứng của
    /// domain: chỉ gọi sau xác minh thật ở server/broker, với
    /// `observed_at` là giờ server ghi nhận, không bao giờ từ
    /// cờ/bool máy khách hay request người dùng. Rủi ro tồn dư: domain
    /// không tự thẩm định được provider; tầng gọi mint sai là kết cục
    /// giả — aggregate chỉ kiểm gắn kết exact, cửa sổ và pha.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        account_id: AccountId,
        closure_id: AccountClosureId,
        operation_id: AccountClosureOperationId,
        expected_generation: u64,
        kind: ClosureObligationEvidenceKind,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            account_id,
            closure_id,
            operation_id,
            expected_generation,
            kind,
            observed_at,
            valid_until,
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn closure_id(&self) -> AccountClosureId {
        self.closure_id
    }

    #[must_use]
    pub const fn operation_id(&self) -> AccountClosureOperationId {
        self.operation_id
    }

    #[must_use]
    pub const fn expected_generation(&self) -> u64 {
        self.expected_generation
    }

    #[must_use]
    pub const fn kind(&self) -> ClosureObligationEvidenceKind {
        self.kind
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

/// Loại sự kiện audit của đóng tài khoản/tác vụ xóa nền.
/// Đích tiêu thụ là sổ nhật ký bảo mật cấp tài khoản
/// [`crate::account_audit_log::AccountAuditLog`]: tầng gọi mint khẳng
/// định append từ kết cục `Applied` phát hiệu ứng audit này trong
/// cùng giao dịch, actor/chủ thể/mốc của chính thao tác nguồn.
/// Ba đường không mang định danh thao tác trong chữ ký hiện có đóng
/// fail-closed bằng nghĩa vụ tầng gọi ở doc
/// [`crate::account_audit_log`].
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountClosureAuditKind {
    AccountClosed,
    DeletionTaskFinished,
}

/// Hiệu ứng tầng gọi phải thực thi đúng một lần, cùng giao dịch/CAS
/// `generation`, theo đúng thứ tự phát ra (thứ tự đóng ở doc module).
/// Enum đóng, không email/token/tên tệp/space. Phi-hiệu-ứng tường
/// minh: không biến thể nào xóa két người khác, đụng sao lưu `Keep`,
/// hủy thuê bao, giải phóng danh tính email hay hủy lời mời đã nhận.
#[derive(PartialEq, Eq)]
pub enum AccountClosureEffect {
    Audit(AccountClosureAuditKind),
    /// Thu hồi mọi phiên + thiết bị tin cậy của tài khoản. Trùng hiệu
    /// ứng tương ứng của vòng đời phải khử trùng lặp ở outbox theo
    /// (tài khoản, loại hiệu ứng).
    RevokeAccountSessionsAndDevices,
    RevokePasskeyCredentials,
    DeletePushTokens,
    /// Nghĩa vụ broker hủy refresh token đã lưu của kết nối này; chỉ
    /// hủy vật liệu dùng chung khi cả vòng đời lẫn aggregate này hết
    /// nghĩa vụ trên kết nối đó.
    DestroyStoredRefreshToken {
        connection: CloudConnectionId,
    },
    /// Giữ email liên hệ (chỉ định danh ở domain) tách khỏi tài khoản
    /// đã đóng cho tác vụ xóa nền; chỉ phát khi còn nghĩa vụ chờ.
    RetainDeletionTaskContactEmail,
    /// Xóa email liên hệ đã giữ khỏi tác vụ khi kết thúc.
    DeleteRetainedContactEmail,
    /// Một email kết quả duy nhất khi tác vụ kết thúc: chỉ kết cục +
    /// nghĩa vụ chưa xóa dạng định danh/loại; nội dung chờ Smith.
    /// Đích tiêu thụ giao email là sổ
    /// [`crate::notification_delivery::NotificationDelivery`] với
    /// người nhận liên hệ giữ lại của đúng lần đóng này.
    SendClosureResultEmail {
        outcome: DeletionTaskOutcome,
        undeleted: Vec<ObligationRef>,
    },
}

/// Kết cục một thao tác đóng tài khoản. `NoChange` không ghi bản ghi,
/// không tăng `generation`, không hiệu ứng; `AlreadyApplied` là thử
/// lại exact thao tác cuối, cũng không hiệu ứng/`generation`. Tầng gọi
/// chỉ ghi/thực thi khi kết cục là `Applied`.
#[derive(PartialEq, Eq)]
pub enum AccountClosureOutcome {
    Applied { effects: Vec<AccountClosureEffect> },
    NoChange,
    AlreadyApplied,
}

/// Fingerprint đóng của thao tác cuối đã ghi, cho thử lại/xung đột và
/// đối chiếu khi dựng lại: loại thao tác, mọi trục gắn kết (kế hoạch
/// chuẩn đầy đủ, kết nối, email liên hệ, thiết bị/phương thức grant
/// hoặc đích/kết nối bằng chứng) và `generation` nền/kết quả (kết quả =
/// nền + 1 checked, bằng exact `generation` bản ghi). Cửa sổ bằng
/// chứng không nằm trong fingerprint.
#[derive(PartialEq, Eq)]
pub enum AccountClosureOperationFingerprint {
    ConfirmClosure {
        closure_id: AccountClosureId,
        plan: Vec<PlanItem>,
        connections: Vec<CloudConnectionId>,
        contact_email: EmailIdentityId,
        device_id: DeviceId,
        method: ReauthenticationMethod,
        base_generation: u64,
        resulting_generation: u64,
    },
    ObserveOutcome {
        closure_id: AccountClosureId,
        kind: ClosureObligationEvidenceKind,
        base_generation: u64,
        resulting_generation: u64,
    },
    ObserveAuthorizationRevoked {
        closure_id: AccountClosureId,
        connection: CloudConnectionId,
        base_generation: u64,
        resulting_generation: u64,
    },
}

/// Ba trục fingerprint có cùng tên ở cả ba biến thể: một macro sinh
/// getter thay ba match viết tay từng trục (cùng mẫu
/// `cloud_connection`).
macro_rules! fingerprint_field {
    ($($name:ident: $ty:ty),+ $(,)?) => {$(
        const fn $name(&self) -> $ty {
            match self {
                Self::ConfirmClosure { $name, .. }
                | Self::ObserveOutcome { $name, .. }
                | Self::ObserveAuthorizationRevoked { $name, .. } => *$name,
            }
        }
    )+};
}

impl AccountClosureOperationFingerprint {
    fingerprint_field!(
        closure_id: AccountClosureId,
        base_generation: u64,
        resulting_generation: u64
    );
}

/// Kết cục đã ghi của thao tác cuối (chỉ mutation thật mới ghi thao tác
/// cuối; `NoChange`/`AlreadyApplied` không ghi).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountClosureRecordedOutcome {
    Applied,
}

/// Thao tác cuối đã ghi, cho idempotency thử lại ngay sau nó. Tầng gọi
/// vẫn khử trùng lặp định danh vĩnh viễn (A-B-A) theo khóa ở doc
/// module. `None` ở genesis và sau kết thúc bằng `observe_time` hết
/// hạn (job hệ thống không mang định danh thao tác người dùng).
#[derive(PartialEq, Eq)]
pub struct AccountClosureLastOperation {
    pub id: AccountClosureOperationId,
    pub fingerprint: AccountClosureOperationFingerprint,
    pub outcome: AccountClosureRecordedOutcome,
    pub recorded_at: UnixSeconds,
}

/// Lỗi đóng tài khoản phía server. Phân biệt lý do cho nội bộ; ra ngoài
/// chỉ [`AccountClosureError::public_code`] generic duy nhất và
/// `Display`/`Debug` đã che, cấm đưa ra API hay log — nhất là không lộ
/// tài khoản/space/kết nối/trạng thái đóng có tồn tại hay không.
#[derive(Clone, Copy, PartialEq, Eq, Error)]
pub enum AccountClosureError {
    #[error("account closure not available")]
    InvalidPolicy,
    #[error("account closure not available")]
    ClockRollback,
    #[error("account closure not available")]
    InvalidPlan,
    #[error("account closure not available")]
    OperationConflict,
    #[error("account closure not available")]
    SnapshotMismatch,
    #[error("account closure not available")]
    AccountNotActive,
    #[error("account closure not available")]
    AccountStateUnknown,
    #[error("account closure not available")]
    AccountRestricted,
    #[error("account closure not available")]
    RestrictionUnknown,
    #[error("account closure not available")]
    VaultTransferActive,
    #[error("account closure not available")]
    VaultTransferUnknown,
    #[error("account closure not available")]
    DeviceNotPrimary,
    #[error("account closure not available")]
    DeviceNotTrusted,
    #[error("account closure not available")]
    DeviceUnavailable,
    #[error("account closure not available")]
    DeviceUnknown,
    #[error("account closure not available")]
    GrantMismatch,
    #[error("account closure not available")]
    ObligationsMismatch,
    #[error("account closure not available")]
    GrantMethodNotAllowed,
    #[error("account closure not available")]
    GrantWindowTooLong,
    #[error("account closure not available")]
    GrantOutsideValidityWindow,
    #[error("account closure not available")]
    EvidenceMismatch,
    #[error("account closure not available")]
    EvidenceWindowTooLong,
    #[error("account closure not available")]
    EvidenceOutsideValidityWindow,
    #[error("account closure not available")]
    InvalidPhase,
    #[error("account closure not available")]
    Overflow,
    #[error("account closure not available")]
    InvalidRecord,
}

impl AccountClosureError {
    /// Mã lỗi công khai duy nhất được phép trả ra ngoài, giống nhau cho
    /// mọi lý do.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        PUBLIC_CODE
    }
}

redacted_debug!(
    AccountClosurePolicy,
    ActiveVaultTransferState,
    AccountClosureSnapshot,
    BackupDisposition,
    PlanItem,
    ObligationRef,
    ObligationCompletedKind,
    ObligationFailedKind,
    ObligationStatus,
    ClosureObligation,
    DeletionTaskOutcome,
    DeletionTaskState,
    AccountClosureState,
    AccountClosureStateKind,
    DeletionTaskKind,
    ClosureConfirmationEvidence,
    ClosureObligationEvidenceKind,
    VerifiedClosureObligationEvidence,
    AccountClosureAuditKind,
    AccountClosureEffect,
    AccountClosureOutcome,
    AccountClosureOperationFingerprint,
    AccountClosureRecordedOutcome,
    AccountClosureLastOperation,
    AccountClosureError,
    ExpectedAccountClosureBinding,
    ClosureObligationRecord,
    AccountClosureRecord,
);

/// Aggregate đóng tài khoản của một tài khoản. Không `Clone`, không
/// `Default`: genesis qua [`AccountClosure::create`] nguyên tử cùng tài
/// khoản, hoặc `AccountClosure::rehydrate` từ bản ghi CSDL trong giao
/// dịch của thao tác. Không chứa email/token/tên tệp/space/PII.
/// `Debug` chỉ tên kiểu + `generation`.
pub struct AccountClosure {
    account_id: AccountId,
    state: AccountClosureState,
    obligations: Vec<ClosureObligation>,
    connections: Vec<CloudConnectionId>,
    retained_connections: Vec<CloudConnectionId>,
    created_at: UnixSeconds,
    generation: u64,
    last_event_at: UnixSeconds,
    last_operation: Option<AccountClosureLastOperation>,
}

impl fmt::Debug for AccountClosure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AccountClosure(generation={})", self.generation)
    }
}

/// Hàng rào kỳ vọng độc lập khi dựng lại từ bản ghi, suy từ hàng tài
/// khoản + hàng tác vụ xóa nền trong CSDL (không chép từ bản ghi hay
/// request): tài khoản, `generation` hiện tại, `closure_id` hiện tại
/// (`None` khi còn `Active`) và email liên hệ đang giữ (`None` khi
/// không giữ).
#[derive(PartialEq, Eq)]
pub struct ExpectedAccountClosureBinding {
    pub account_id: AccountId,
    pub generation: u64,
    pub closure_id: Option<AccountClosureId>,
    pub contact_email: Option<EmailIdentityId>,
}

impl AccountClosure {
    /// Genesis `Active`, `generation` 1, nguyên tử cùng tài khoản ở
    /// tầng gọi qua kế hoạch genesis
    /// [`crate::account_creation::plan_account_creation`]. Không phát
    /// hiệu ứng genesis; tầng gọi audit genesis cùng giao dịch tạo
    /// tài khoản.
    #[must_use]
    pub const fn create(account_id: AccountId, now: UnixSeconds) -> Self {
        Self {
            account_id,
            state: AccountClosureState::Active,
            obligations: Vec::new(),
            connections: Vec::new(),
            retained_connections: Vec::new(),
            created_at: now,
            generation: 1,
            last_event_at: now,
            last_operation: None,
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn state(&self) -> AccountClosureState {
        self.state
    }

    /// Trạng thái tài khoản suy từ aggregate cho ảnh chụp của cổng
    /// khác: `Active` khi chưa đóng, `Inactive` khi đã đóng (terminal,
    /// không đường quay lại `Active`).
    #[must_use]
    pub const fn account_state(&self) -> AccountState {
        match self.state {
            AccountClosureState::Active => AccountState::Active,
            AccountClosureState::Closed { .. } => AccountState::Inactive,
        }
    }

    #[must_use]
    pub fn obligations(&self) -> &[ClosureObligation] {
        &self.obligations
    }

    /// Mọi kết nối trong kế hoạch đóng đã chuẩn hóa (rỗng khi còn
    /// `Active`).
    #[must_use]
    pub fn connections(&self) -> &[CloudConnectionId] {
        &self.connections
    }

    /// Kết nối còn giữ token cho nghĩa vụ chờ, thứ tự chuẩn hóa.
    #[must_use]
    pub fn retained_connections(&self) -> &[CloudConnectionId] {
        &self.retained_connections
    }

    #[must_use]
    pub const fn created_at(&self) -> UnixSeconds {
        self.created_at
    }

    /// Phiên bản bản ghi cho CAS: genesis 1, tăng checked mỗi mutation
    /// thật.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub const fn last_event_at(&self) -> UnixSeconds {
        self.last_event_at
    }

    #[must_use]
    pub const fn last_operation(&self) -> Option<&AccountClosureLastOperation> {
        self.last_operation.as_ref()
    }

    fn next_generation(&self) -> Result<u64, AccountClosureError> {
        self.generation
            .checked_add(1)
            .ok_or(AccountClosureError::Overflow)
    }

    fn check_clock(&self, now: UnixSeconds) -> Result<(), AccountClosureError> {
        if now < self.last_event_at {
            return Err(AccountClosureError::ClockRollback);
        }
        Ok(())
    }

    /// Thao tác cuối đã ghi nếu đúng định danh trình vào: nhận diện
    /// thử lại/xung đột fingerprint trước mọi kiểm gắn kết khác.
    fn last_operation_if(
        &self,
        operation_id: AccountClosureOperationId,
    ) -> Option<&AccountClosureLastOperation> {
        self.last_operation
            .as_ref()
            .filter(|last| last.id == operation_id)
    }

    /// Ghi một mutation thật: `generation` mới, mốc sự kiện và thao
    /// tác cuối `Applied` cho idempotency. Chỉ gọi sau mọi kiểm đã
    /// qua và trạng thái nghĩa vụ đã áp.
    fn record_applied(
        &mut self,
        operation_id: AccountClosureOperationId,
        fingerprint: AccountClosureOperationFingerprint,
        generation: u64,
        now: UnixSeconds,
    ) {
        self.generation = generation;
        self.last_event_at = now;
        self.last_operation = Some(AccountClosureLastOperation {
            id: operation_id,
            fingerprint,
            outcome: AccountClosureRecordedOutcome::Applied,
            recorded_at: now,
        });
    }

    /// Xác nhận đóng tài khoản ngay theo kế hoạch tường minh đầy đủ
    /// (tính đầy đủ inventory là bất biến tầng gọi, doc module). Đóng
    /// mới chỉ qua grant tươi `DeleteAccount` máy chính; thử lại exact
    /// thao tác cuối chỉ qua `ExactRetry` không grant nhận
    /// `AlreadyApplied`. Thứ tự kiểm cố định ở doc module; kế hoạch/
    /// bằng chứng tiêu hao theo giá trị kể cả khi bị từ chối. Hiệu ứng
    /// đóng thứ tự cố định đúng một lần; không nghĩa vụ chờ thì không
    /// giữ email/token và không email kết quả.
    ///
    /// # Errors
    ///
    /// [`AccountClosureError`] phân biệt lý do cho phía server theo thứ
    /// tự kiểm ở doc module; ra ngoài chỉ trả `public_code` generic.
    #[allow(clippy::too_many_arguments)]
    pub fn confirm_closure(
        &mut self,
        snapshot: &AccountClosureSnapshot,
        operation_id: AccountClosureOperationId,
        closure_id: AccountClosureId,
        plan: Vec<PlanItem>,
        connections: Vec<CloudConnectionId>,
        evidence: ClosureConfirmationEvidence,
        policy: AccountClosurePolicy,
        now: UnixSeconds,
    ) -> Result<AccountClosureOutcome, AccountClosureError> {
        policy.validate()?;
        self.check_clock(now)?;
        let (plan, connections) = normalize_plan(plan, connections, policy.max_plan_items)?;
        // Nhận diện thử lại/xung đột fingerprint trước ảnh chụp/grant:
        // cùng định danh thao tác cuối mà khác bất kỳ trục nào trình
        // được (closure, kế hoạch, kết nối, email liên hệ, thiết bị/
        // phương thức grant) là xung đột.
        let last = self.last_operation_if(operation_id);
        let is_last = last.is_some();
        if let Some(last) = last {
            let exact = match &last.fingerprint {
                AccountClosureOperationFingerprint::ConfirmClosure {
                    closure_id: recorded_closure,
                    plan: recorded_plan,
                    connections: recorded_connections,
                    contact_email,
                    device_id,
                    method,
                    ..
                } => {
                    *recorded_closure == closure_id
                        && recorded_plan == &plan
                        && recorded_connections == &connections
                        && *contact_email == snapshot.contact_email
                        && match &evidence {
                            ClosureConfirmationEvidence::FreshGrant(grant) => {
                                grant.device_id() == Some(*device_id) && grant.method() == *method
                            }
                            ClosureConfirmationEvidence::ExactRetry => true,
                        }
                }
                _ => false,
            };
            if !exact {
                return Err(AccountClosureError::OperationConflict);
            }
        }
        // Ảnh chụp/trạng thái/hạn chế/chặn.
        if snapshot.account_id != self.account_id {
            return Err(AccountClosureError::SnapshotMismatch);
        }
        if matches!(evidence, ClosureConfirmationEvidence::ExactRetry) {
            // Chỉ thử lại exact thao tác cuối đã đóng mới nhận kết cục
            // đã ghi; mọi trình ExactRetry khác bị từ chối (không phải
            // đường dò trạng thái, không thay grant đóng mới).
            if is_last && matches!(self.state, AccountClosureState::Closed { .. }) {
                return Ok(AccountClosureOutcome::AlreadyApplied);
            }
            return Err(AccountClosureError::GrantMismatch);
        }
        let ClosureConfirmationEvidence::FreshGrant(grant) = evidence else {
            unreachable!("exact retry handled above")
        };
        match snapshot.account_state {
            AccountState::Active => {}
            AccountState::Inactive => return Err(AccountClosureError::AccountNotActive),
            AccountState::Unknown => return Err(AccountClosureError::AccountStateUnknown),
        }
        match snapshot.restriction {
            AccountRestriction::None => {}
            // Đang khóa phòng thủ cũng chặn đóng/xóa tài khoản:
            // chỉ danh sách phòng thủ của cổng §4.4 đi được.
            AccountRestriction::PendingEmailChangeWithoutOldEmail { .. }
            | AccountRestriction::Locked { .. } => {
                return Err(AccountClosureError::AccountRestricted);
            }
            AccountRestriction::Unknown => {
                return Err(AccountClosureError::RestrictionUnknown);
            }
        }
        match snapshot.active_vault_transfer {
            ActiveVaultTransferState::None => {}
            ActiveVaultTransferState::Active => {
                return Err(AccountClosureError::VaultTransferActive);
            }
            ActiveVaultTransferState::Unknown => {
                return Err(AccountClosureError::VaultTransferUnknown);
            }
        }
        let primary_device = match snapshot.device_trust {
            DeviceTrustState::TrustedPrimary => snapshot
                .device_id
                .ok_or(AccountClosureError::SnapshotMismatch)?,
            DeviceTrustState::TrustedSecondary => {
                return Err(AccountClosureError::DeviceNotPrimary);
            }
            DeviceTrustState::Untrusted => return Err(AccountClosureError::DeviceNotTrusted),
            DeviceTrustState::Revoked => return Err(AccountClosureError::DeviceUnavailable),
            DeviceTrustState::Unknown => return Err(AccountClosureError::DeviceUnknown),
        };
        // Gắn kết exact grant trước cửa sổ.
        if grant.action() != SensitiveAction::DeleteAccount
            || grant.account_id() != self.account_id
            || grant.device_id() != Some(primary_device)
            || grant.operation_id().as_uuid() != operation_id.as_uuid()
            || grant.is_pending_email_change_retry()
        {
            return Err(AccountClosureError::GrantMismatch);
        }
        if !grant.obligations().is_empty() {
            return Err(AccountClosureError::ObligationsMismatch);
        }
        if !closure_method_allowed(grant.method()) {
            return Err(AccountClosureError::GrantMethodNotAllowed);
        }
        check_window(
            grant.observed_at(),
            grant.valid_until(),
            policy.max_grant_window_secs,
            now,
            self.last_event_at,
            AccountClosureError::GrantWindowTooLong,
            AccountClosureError::GrantOutsideValidityWindow,
        )?;
        // Pha cuối cùng, sau ảnh chụp/trạng thái/hạn chế/chặn thiết bị
        // + gắn kết grant + cửa sổ: đóng mới sau Closed (kể cả trình
        // lại grant tươi cùng trục thao tác cuối) là terminal, grant
        // đã trình bị cháy.
        if matches!(self.state, AccountClosureState::Closed { .. }) {
            return Err(AccountClosureError::InvalidPhase);
        }
        // Deadline checked trước mọi mutation.
        let generation = self.next_generation()?;
        let deletion_deadline = deadline_from(now, BACKGROUND_DELETION_RETENTION_SECS)?;
        let transfer_deadline = deadline_from(now, ACCOUNT_CLOSURE_TRANSFER_SECS)?;
        let obligations: Vec<ClosureObligation> = plan
            .iter()
            .map(|item| ClosureObligation {
                item: copy_plan_item(item),
                status: initial_status(item, transfer_deadline),
            })
            .collect();
        let has_pending = obligations.iter().any(|o| o.status.is_pending());
        let retained: Vec<CloudConnectionId> = connections
            .iter()
            .copied()
            .filter(|connection| {
                obligations
                    .iter()
                    .any(|o| is_pending_on(&o.item, o.status, *connection))
            })
            .collect();
        let mut effects = vec![
            AccountClosureEffect::Audit(AccountClosureAuditKind::AccountClosed),
            AccountClosureEffect::RevokeAccountSessionsAndDevices,
            AccountClosureEffect::RevokePasskeyCredentials,
            AccountClosureEffect::DeletePushTokens,
        ];
        for connection in &connections {
            if !retained.contains(connection) {
                effects.push(AccountClosureEffect::DestroyStoredRefreshToken {
                    connection: *connection,
                });
            }
        }
        if has_pending {
            effects.push(AccountClosureEffect::RetainDeletionTaskContactEmail);
        }
        let fingerprint = AccountClosureOperationFingerprint::ConfirmClosure {
            closure_id,
            plan,
            connections: connections.clone(),
            contact_email: snapshot.contact_email,
            device_id: primary_device,
            method: grant.method(),
            base_generation: self.generation,
            resulting_generation: generation,
        };
        self.state = AccountClosureState::Closed {
            closure_id,
            closed_at: now,
            deletion_deadline,
            contact_email: has_pending.then_some(snapshot.contact_email),
            task: if has_pending {
                DeletionTaskState::Pending
            } else {
                DeletionTaskState::NotRequired
            },
        };
        self.obligations = obligations;
        self.connections = connections;
        self.retained_connections = retained;
        self.record_applied(operation_id, fingerprint, generation, now);
        Ok(AccountClosureOutcome::Applied { effects })
    }

    /// Quan sát kết cục một nghĩa vụ từ bằng chứng hệ thống đã xác minh
    /// (xóa provider xác nhận, chuyển commit, xóa nguồn xác nhận,
    /// chuyển timeout). Đường nội bộ tin cậy, cấm endpoint người dùng.
    /// Thử lại exact thao tác cuối nhận `AlreadyApplied` sau bằng chứng
    /// tươi; tác vụ đã terminal với định danh mới là `NoChange` không
    /// tăng `generation`; khác trục cùng định danh là xung đột. Bằng
    /// chứng tiêu hao theo giá trị kể cả khi bị từ chối.
    ///
    /// # Errors
    ///
    /// [`AccountClosureError`] theo thứ tự kiểm ở doc module; ra ngoài
    /// chỉ trả `public_code` generic.
    pub fn observe_obligation_outcome(
        &mut self,
        evidence: VerifiedClosureObligationEvidence,
        policy: AccountClosurePolicy,
        now: UnixSeconds,
    ) -> Result<AccountClosureOutcome, AccountClosureError> {
        self.observe_evidence(evidence, policy, now, false)
    }

    /// Quan sát thu hồi ủy quyền một kết nối từ bằng chứng hệ thống đã
    /// xác minh: mọi nghĩa vụ chờ trên kết nối đó không xóa được, token
    /// kết nối đó bị hủy đúng một lần, tác vụ tiếp tục nếu kết nối khác
    /// còn chờ và kết thúc ngay nếu không. Đường nội bộ tin cậy, cấm
    /// endpoint người dùng; idempotency như
    /// [`AccountClosure::observe_obligation_outcome`].
    ///
    /// # Errors
    ///
    /// [`AccountClosureError`] theo thứ tự kiểm ở doc module; ra ngoài
    /// chỉ trả `public_code` generic.
    pub fn observe_authorization_revoked(
        &mut self,
        evidence: VerifiedClosureObligationEvidence,
        policy: AccountClosurePolicy,
        now: UnixSeconds,
    ) -> Result<AccountClosureOutcome, AccountClosureError> {
        self.observe_evidence(evidence, policy, now, true)
    }

    fn observe_evidence(
        &mut self,
        evidence: VerifiedClosureObligationEvidence,
        policy: AccountClosurePolicy,
        now: UnixSeconds,
        expect_revoked: bool,
    ) -> Result<AccountClosureOutcome, AccountClosureError> {
        policy.validate()?;
        self.check_clock(now)?;
        // Nhận diện thử lại/xung đột fingerprint.
        let last = self.last_operation_if(evidence.operation_id);
        let is_last = last.is_some();
        if let Some(last) = last {
            let exact = match &last.fingerprint {
                AccountClosureOperationFingerprint::ObserveOutcome {
                    closure_id, kind, ..
                } => {
                    !expect_revoked && *closure_id == evidence.closure_id && *kind == evidence.kind
                }
                AccountClosureOperationFingerprint::ObserveAuthorizationRevoked {
                    closure_id,
                    connection,
                    ..
                } => {
                    expect_revoked
                        && *closure_id == evidence.closure_id
                        && evidence.kind
                            == ClosureObligationEvidenceKind::AuthorizationRevoked {
                                connection: *connection,
                            }
                }
                AccountClosureOperationFingerprint::ConfirmClosure { .. } => false,
            };
            if !exact {
                return Err(AccountClosureError::OperationConflict);
            }
        }
        // Gắn kết exact trước cửa sổ.
        let AccountClosureState::Closed {
            closure_id,
            closed_at,
            deletion_deadline,
            task,
            ..
        } = self.state
        else {
            return Err(AccountClosureError::EvidenceMismatch);
        };
        if evidence.account_id != self.account_id
            || evidence.closure_id != closure_id
            || evidence.expected_generation != self.generation
        {
            return Err(AccountClosureError::EvidenceMismatch);
        }
        let revoked_connection = match evidence.kind {
            ClosureObligationEvidenceKind::AuthorizationRevoked { connection } => {
                if !expect_revoked || !self.connections.contains(&connection) {
                    return Err(AccountClosureError::EvidenceMismatch);
                }
                Some(connection)
            }
            kind => {
                if expect_revoked || !self.obligation_exists(kind) {
                    return Err(AccountClosureError::EvidenceMismatch);
                }
                None
            }
        };
        check_window(
            evidence.observed_at,
            evidence.valid_until,
            policy.max_evidence_window_secs,
            now,
            self.last_event_at,
            AccountClosureError::EvidenceWindowTooLong,
            AccountClosureError::EvidenceOutsideValidityWindow,
        )?;
        if is_last {
            return Ok(AccountClosureOutcome::AlreadyApplied);
        }
        // Kết cục timeout chưa thể tồn tại trước hạn chuyển: bằng
        // chứng quan sát trước hạn đó là sai pha kể cả khi trình
        // tại/sau hạn hay tác vụ đã terminal (thử lại exact ở trên
        // không lọt qua đây vì cửa sổ buộc observed_at >= mốc ghi
        // timeout vốn đã tại/sau hạn). Không đổi trạng thái/generation.
        if matches!(
            evidence.kind,
            ClosureObligationEvidenceKind::TransferTimedOut { .. }
        ) && evidence.observed_at < deadline_from(closed_at, ACCOUNT_CLOSURE_TRANSFER_SECS)?
        {
            return Err(AccountClosureError::InvalidPhase);
        }
        // Pha: terminal lặp định danh mới là NoChange; quá mốc 30 ngày
        // chỉ observe_time kết thúc (bằng chứng kết cục muộn bị từ chối
        // fail-closed, job nền phải observe_time tại deadline).
        if task != DeletionTaskState::Pending {
            return Ok(AccountClosureOutcome::NoChange);
        }
        if now >= deletion_deadline {
            return Err(AccountClosureError::InvalidPhase);
        }
        // Tính chuyển trạng thái trên bản sao trạng thái nghĩa vụ trước
        // khi mutation để từ chối không đổi gì.
        let mut statuses: Vec<ObligationStatus> =
            self.obligations.iter().map(|o| o.status).collect();
        let changed = if let Some(connection) = revoked_connection {
            let mut changed = false;
            for (obligation, status) in self.obligations.iter().zip(statuses.iter_mut()) {
                if is_pending_on(&obligation.item, *status, connection) {
                    *status = ObligationStatus::FailedUndeleted(
                        ObligationFailedKind::AuthorizationRevoked,
                    );
                    changed = true;
                }
            }
            changed
        } else {
            self.apply_outcome_kind(evidence.kind, now, &mut statuses)?
        };
        if !changed {
            return Ok(AccountClosureOutcome::NoChange);
        }
        let generation = self.next_generation()?;
        for (obligation, status) in self.obligations.iter_mut().zip(statuses) {
            obligation.status = status;
        }
        let fingerprint = if let Some(connection) = revoked_connection {
            AccountClosureOperationFingerprint::ObserveAuthorizationRevoked {
                closure_id,
                connection,
                base_generation: self.generation,
                resulting_generation: generation,
            }
        } else {
            AccountClosureOperationFingerprint::ObserveOutcome {
                closure_id,
                kind: evidence.kind,
                base_generation: self.generation,
                resulting_generation: generation,
            }
        };
        self.record_applied(evidence.operation_id, fingerprint, generation, now);
        let effects = self.finish_or_release_tokens(now);
        Ok(AccountClosureOutcome::Applied { effects })
    }

    fn obligation_exists(&self, kind: ClosureObligationEvidenceKind) -> bool {
        let target = match kind {
            ClosureObligationEvidenceKind::ProviderDeletionConfirmed { target } => target,
            ClosureObligationEvidenceKind::TransferCommitted { space }
            | ClosureObligationEvidenceKind::SourceDeletionConfirmed { space }
            | ClosureObligationEvidenceKind::TransferTimedOut { space } => {
                ObligationRef::OwnedSpace(space)
            }
            ClosureObligationEvidenceKind::AuthorizationRevoked { .. } => return false,
        };
        self.obligations
            .iter()
            .any(|o| o.obligation_ref() == Some(target))
    }

    /// Áp kết cục vào `statuses` (bản sao), trả `true` khi có chuyển
    /// trạng thái thật. Sai pha là `InvalidPhase` không đổi gì.
    fn apply_outcome_kind(
        &self,
        kind: ClosureObligationEvidenceKind,
        now: UnixSeconds,
        statuses: &mut [ObligationStatus],
    ) -> Result<bool, AccountClosureError> {
        type Transition = fn(ObligationStatus, UnixSeconds) -> Option<ObligationStatus>;
        let (target, transition): (ObligationRef, Transition) = match kind {
            ClosureObligationEvidenceKind::ProviderDeletionConfirmed { target } => {
                (target, |status, _now| match status {
                    ObligationStatus::PendingDeletion => Some(ObligationStatus::Completed(
                        ObligationCompletedKind::Deleted,
                    )),
                    _ => None,
                })
            }
            ClosureObligationEvidenceKind::TransferCommitted { space } => (
                ObligationRef::OwnedSpace(space),
                |status, now| match status {
                    ObligationStatus::PendingTransfer { deadline } if now < deadline => {
                        Some(ObligationStatus::PendingSourceDeletion)
                    }
                    _ => None,
                },
            ),
            ClosureObligationEvidenceKind::SourceDeletionConfirmed { space } => (
                ObligationRef::OwnedSpace(space),
                |status, _now| match status {
                    ObligationStatus::PendingSourceDeletion => Some(ObligationStatus::Completed(
                        ObligationCompletedKind::Transferred,
                    )),
                    _ => None,
                },
            ),
            ClosureObligationEvidenceKind::TransferTimedOut { space } => (
                ObligationRef::OwnedSpace(space),
                |status, now| match status {
                    ObligationStatus::PendingTransfer { deadline } if now >= deadline => {
                        Some(ObligationStatus::PendingDeletion)
                    }
                    _ => None,
                },
            ),
            ClosureObligationEvidenceKind::AuthorizationRevoked { .. } => {
                return Err(AccountClosureError::EvidenceMismatch);
            }
        };
        for (obligation, status) in self.obligations.iter().zip(statuses.iter_mut()) {
            if obligation.obligation_ref() == Some(target) {
                // Đích chuyển chủ phải đúng hạng mục chuyển; đích xóa
                // không áp cho space đã tham gia (không có ref) và sao
                // lưu giữ/tự xóa không ở PendingDeletion nên sai pha.
                let kind_matches = match kind {
                    ClosureObligationEvidenceKind::TransferCommitted { .. }
                    | ClosureObligationEvidenceKind::SourceDeletionConfirmed { .. }
                    | ClosureObligationEvidenceKind::TransferTimedOut { .. } => {
                        matches!(obligation.item, PlanItem::OwnedSpaceTransfer { .. })
                    }
                    _ => true,
                };
                if !kind_matches {
                    return Err(AccountClosureError::InvalidPhase);
                }
                *status = transition(*status, now).ok_or(AccountClosureError::InvalidPhase)?;
                return Ok(true);
            }
        }
        Err(AccountClosureError::EvidenceMismatch)
    }

    /// Quan sát thời gian của job nền: tại/sau `deletion_deadline` mọi
    /// nghĩa vụ chờ hết hạn không xóa được và tác vụ kết thúc (hủy
    /// token/email, email kết quả, audit — đúng một lần). Trước hạn
    /// hoặc đã terminal/không cần tác vụ là `NoChange` không tăng
    /// `generation`. Không gia hạn dưới mọi hình thức.
    ///
    /// # Errors
    ///
    /// [`AccountClosureError::ClockRollback`] khi `now` trước mốc sự
    /// kiện cuối; [`AccountClosureError::Overflow`] khi `generation`
    /// tràn (fail-closed, không đổi trạng thái).
    pub fn observe_time(
        &mut self,
        now: UnixSeconds,
    ) -> Result<AccountClosureOutcome, AccountClosureError> {
        self.check_clock(now)?;
        let AccountClosureState::Closed {
            deletion_deadline,
            task,
            ..
        } = self.state
        else {
            return Ok(AccountClosureOutcome::NoChange);
        };
        if task != DeletionTaskState::Pending || now < deletion_deadline {
            return Ok(AccountClosureOutcome::NoChange);
        }
        let generation = self.next_generation()?;
        for obligation in &mut self.obligations {
            if obligation.status.is_pending() {
                obligation.status =
                    ObligationStatus::FailedUndeleted(ObligationFailedKind::DeadlineExpired);
            }
        }
        self.generation = generation;
        self.last_event_at = now;
        // Job hệ thống không mang định danh thao tác: thao tác cuối
        // trống, dựng lại nhận diện kết thúc hết hạn qua dấu vết nghĩa
        // vụ DeadlineExpired + finished_at tại/sau deadline.
        self.last_operation = None;
        let effects = self.finish_or_release_tokens(now);
        Ok(AccountClosureOutcome::Applied { effects })
    }

    /// Sau một mutation nghĩa vụ: nếu không còn chờ thì kết thúc tác vụ
    /// với hiệu ứng kết thúc thứ tự cố định; nếu còn chờ thì hủy token
    /// các kết nối không còn nghĩa vụ chờ tham chiếu (đúng một lần vì
    /// kết nối rời danh sách giữ ngay khi hủy).
    fn finish_or_release_tokens(&mut self, now: UnixSeconds) -> Vec<AccountClosureEffect> {
        let has_pending = self.obligations.iter().any(|o| o.status.is_pending());
        if has_pending {
            let mut effects = Vec::new();
            let mut still_retained = Vec::new();
            for connection in std::mem::take(&mut self.retained_connections) {
                let still_needed = self
                    .obligations
                    .iter()
                    .any(|o| is_pending_on(&o.item, o.status, connection));
                if still_needed {
                    still_retained.push(connection);
                } else {
                    effects.push(AccountClosureEffect::DestroyStoredRefreshToken { connection });
                }
            }
            self.retained_connections = still_retained;
            return effects;
        }
        let undeleted: Vec<ObligationRef> = self
            .obligations
            .iter()
            .filter(|o| matches!(o.status, ObligationStatus::FailedUndeleted(_)))
            .filter_map(ClosureObligation::obligation_ref)
            .collect();
        let outcome = if undeleted.is_empty() {
            DeletionTaskOutcome::AllObligationsCompleted
        } else {
            DeletionTaskOutcome::SomeObjectsUndeleted
        };
        let mut effects: Vec<AccountClosureEffect> = std::mem::take(&mut self.retained_connections)
            .into_iter()
            .map(|connection| AccountClosureEffect::DestroyStoredRefreshToken { connection })
            .collect();
        effects.push(AccountClosureEffect::DeleteRetainedContactEmail);
        effects.push(AccountClosureEffect::SendClosureResultEmail { outcome, undeleted });
        effects.push(AccountClosureEffect::Audit(
            AccountClosureAuditKind::DeletionTaskFinished,
        ));
        if let AccountClosureState::Closed {
            contact_email,
            task,
            ..
        } = &mut self.state
        {
            *contact_email = None;
            *task = DeletionTaskState::Finished {
                finished_at: now,
                outcome,
            };
        }
        effects
    }
}

/// Phương thức xác thực lại được phép đóng tài khoản theo §4.4: mật
/// khẩu két hoặc sinh trắc tập hiện tại. OTP/passkey/thiết bị phụ/khóa
/// khôi phục không có đường nào tới đây (grant chỉ mint ở cổng §4.4
/// máy chính, aggregate kiểm lại phương thức + máy chính).
const fn closure_method_allowed(method: ReauthenticationMethod) -> bool {
    matches!(
        method,
        ReauthenticationMethod::VaultPassword | ReauthenticationMethod::BiometricCurrentSet
    )
}

fn deadline_from(now: UnixSeconds, secs: i64) -> Result<UnixSeconds, AccountClosureError> {
    now.get()
        .checked_add(secs)
        .map(UnixSeconds::new)
        .ok_or(AccountClosureError::Overflow)
}

/// Cửa sổ bằng chứng/grant: độ dài checked không vượt trần (đúng trần
/// được chấp nhận), chứa `now`, không quan sát trước mốc sự kiện cuối.
fn check_window(
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
    cap_secs: i64,
    now: UnixSeconds,
    floor: UnixSeconds,
    too_long: AccountClosureError,
    outside: AccountClosureError,
) -> Result<(), AccountClosureError> {
    match valid_until.get().checked_sub(observed_at.get()) {
        Some(window) if window <= cap_secs => {}
        Some(_) | None => return Err(too_long),
    }
    if observed_at < floor || !(observed_at <= now && now < valid_until) {
        return Err(outside);
    }
    Ok(())
}

/// Tham chiếu định danh/loại của một hạng mục kế hoạch, `None` cho
/// space đã tham gia: định nghĩa duy nhất cho cả nghĩa vụ aggregate
/// lẫn đối chiếu bản ghi khi dựng lại.
const fn item_obligation_ref(item: &PlanItem) -> Option<ObligationRef> {
    match item {
        PlanItem::OwnedSpaceDelete { space, .. } | PlanItem::OwnedSpaceTransfer { space, .. } => {
            Some(ObligationRef::OwnedSpace(*space))
        }
        PlanItem::JoinedSpaceDeparture { .. } => None,
        PlanItem::Backup { .. } => Some(ObligationRef::Backup),
    }
}

/// Nghĩa vụ còn chờ trên đúng kết nối này: predicate giữ token dùng
/// chung lúc đóng, quan sát thu hồi, giải phóng token và đối chiếu
/// tập giữ token khi dựng lại.
fn is_pending_on(item: &PlanItem, status: ObligationStatus, connection: CloudConnectionId) -> bool {
    status.is_pending() && item_connection(item) == Some(connection)
}

const fn item_connection(item: &PlanItem) -> Option<CloudConnectionId> {
    match item {
        PlanItem::OwnedSpaceDelete { connection, .. }
        | PlanItem::OwnedSpaceTransfer { connection, .. } => Some(*connection),
        PlanItem::JoinedSpaceDeparture { .. } => None,
        PlanItem::Backup { disposition } => match disposition {
            BackupDisposition::DeleteViaServer { connection } => Some(*connection),
            BackupDisposition::NoBackup
            | BackupDisposition::Keep
            | BackupDisposition::DeleteOnDeviceOnly => None,
        },
    }
}

const fn item_space(item: &PlanItem) -> Option<SpaceId> {
    match item {
        PlanItem::OwnedSpaceDelete { space, .. }
        | PlanItem::OwnedSpaceTransfer { space, .. }
        | PlanItem::JoinedSpaceDeparture { space, .. } => Some(*space),
        PlanItem::Backup { .. } => None,
    }
}

/// Khóa chuẩn hóa thứ tự kế hoạch: (loại, space, kết nối).
fn plan_key(item: &PlanItem) -> (u8, Option<SpaceId>, Option<CloudConnectionId>) {
    let kind = match item {
        PlanItem::OwnedSpaceDelete { .. } => 0,
        PlanItem::OwnedSpaceTransfer { .. } => 1,
        PlanItem::JoinedSpaceDeparture { .. } => 2,
        PlanItem::Backup { .. } => 3,
    };
    (kind, item_space(item), item_connection(item))
}

fn initial_status(item: &PlanItem, transfer_deadline: UnixSeconds) -> ObligationStatus {
    match item {
        PlanItem::OwnedSpaceDelete { .. } => ObligationStatus::PendingDeletion,
        PlanItem::OwnedSpaceTransfer { .. } => ObligationStatus::PendingTransfer {
            deadline: transfer_deadline,
        },
        PlanItem::JoinedSpaceDeparture { .. } => {
            ObligationStatus::Completed(ObligationCompletedKind::Departed)
        }
        PlanItem::Backup { disposition } => match disposition {
            BackupDisposition::NoBackup => {
                ObligationStatus::Completed(ObligationCompletedKind::NoBackup)
            }
            BackupDisposition::Keep => ObligationStatus::Completed(ObligationCompletedKind::Kept),
            BackupDisposition::DeleteViaServer { .. } => ObligationStatus::PendingDeletion,
            BackupDisposition::DeleteOnDeviceOnly => {
                ObligationStatus::Completed(ObligationCompletedKind::SelfDeleteRequired)
            }
        },
    }
}

/// Sắp xếp tại chỗ và cho biết mọi phần tử có duy nhất không (kiểm
/// trùng space/`transfer_id`/kết nối của kế hoạch; danh sách kết nối
/// giữ thứ tự chuẩn đã sắp này).
fn sorted_unique<T: Ord>(values: &mut [T]) -> bool {
    values.sort_unstable();
    !values.windows(2).any(|pair| pair[0] == pair[1])
}

/// Chuẩn hóa + kiểm kế hoạch: đúng một sao lưu, space tối đa một lần
/// trên cả hai vai, `transfer_id` duy nhất, kết nối duy nhất, kết nối
/// tham chiếu nằm trong danh sách, tổng hạng mục + kết nối trong trần
/// (vượt từ chối, không cắt). Trả kế hoạch + kết nối đã sắp thứ tự
/// chuẩn.
fn normalize_plan(
    mut plan: Vec<PlanItem>,
    mut connections: Vec<CloudConnectionId>,
    max_plan_items: u64,
) -> Result<(Vec<PlanItem>, Vec<CloudConnectionId>), AccountClosureError> {
    let invalid = AccountClosureError::InvalidPlan;
    let total = (plan.len() as u64)
        .checked_add(connections.len() as u64)
        .ok_or(invalid)?;
    if total > max_plan_items {
        return Err(invalid);
    }
    if plan
        .iter()
        .filter(|item| matches!(item, PlanItem::Backup { .. }))
        .count()
        != 1
    {
        return Err(invalid);
    }
    let mut spaces: Vec<SpaceId> = plan.iter().filter_map(item_space).collect();
    if !sorted_unique(&mut spaces) {
        return Err(invalid);
    }
    let mut transfers: Vec<TransferId> = plan
        .iter()
        .filter_map(|item| match item {
            PlanItem::OwnedSpaceTransfer { transfer_id, .. } => Some(*transfer_id),
            _ => None,
        })
        .collect();
    if !sorted_unique(&mut transfers) {
        return Err(invalid);
    }
    if !sorted_unique(&mut connections) {
        return Err(invalid);
    }
    if plan
        .iter()
        .filter_map(item_connection)
        .any(|connection| !connections.contains(&connection))
    {
        return Err(invalid);
    }
    plan.sort_by_key(plan_key);
    Ok((plan, connections))
}

/// Dựng lại một hạng mục kế hoạch từ các trường định danh/loại của nó:
/// kiểu cố ý không `Clone`/`Copy` để không ai nhân bản kế hoạch ngoài
/// đường ghi nghĩa vụ/bản ghi/fingerprint này.
fn copy_plan_item(item: &PlanItem) -> PlanItem {
    match item {
        PlanItem::OwnedSpaceDelete { space, connection } => PlanItem::OwnedSpaceDelete {
            space: *space,
            connection: *connection,
        },
        PlanItem::OwnedSpaceTransfer {
            space,
            connection,
            transfer_id,
        } => PlanItem::OwnedSpaceTransfer {
            space: *space,
            connection: *connection,
            transfer_id: *transfer_id,
        },
        PlanItem::JoinedSpaceDeparture { space, choice } => PlanItem::JoinedSpaceDeparture {
            space: *space,
            choice: *choice,
        },
        PlanItem::Backup { disposition } => PlanItem::Backup {
            disposition: match disposition {
                BackupDisposition::NoBackup => BackupDisposition::NoBackup,
                BackupDisposition::Keep => BackupDisposition::Keep,
                BackupDisposition::DeleteViaServer { connection } => {
                    BackupDisposition::DeleteViaServer {
                        connection: *connection,
                    }
                }
                BackupDisposition::DeleteOnDeviceOnly => BackupDisposition::DeleteOnDeviceOnly,
            },
        },
    }
}

fn copy_fingerprint(
    fingerprint: &AccountClosureOperationFingerprint,
) -> AccountClosureOperationFingerprint {
    match fingerprint {
        AccountClosureOperationFingerprint::ConfirmClosure {
            closure_id,
            plan,
            connections,
            contact_email,
            device_id,
            method,
            base_generation,
            resulting_generation,
        } => AccountClosureOperationFingerprint::ConfirmClosure {
            closure_id: *closure_id,
            plan: plan.iter().map(copy_plan_item).collect(),
            connections: connections.clone(),
            contact_email: *contact_email,
            device_id: *device_id,
            method: *method,
            base_generation: *base_generation,
            resulting_generation: *resulting_generation,
        },
        AccountClosureOperationFingerprint::ObserveOutcome {
            closure_id,
            kind,
            base_generation,
            resulting_generation,
        } => AccountClosureOperationFingerprint::ObserveOutcome {
            closure_id: *closure_id,
            kind: *kind,
            base_generation: *base_generation,
            resulting_generation: *resulting_generation,
        },
        AccountClosureOperationFingerprint::ObserveAuthorizationRevoked {
            closure_id,
            connection,
            base_generation,
            resulting_generation,
        } => AccountClosureOperationFingerprint::ObserveAuthorizationRevoked {
            closure_id: *closure_id,
            connection: *connection,
            base_generation: *base_generation,
            resulting_generation: *resulting_generation,
        },
    }
}

fn copy_last_operation(last: &AccountClosureLastOperation) -> AccountClosureLastOperation {
    AccountClosureLastOperation {
        id: last.id,
        fingerprint: copy_fingerprint(&last.fingerprint),
        outcome: last.outcome,
        recorded_at: last.recorded_at,
    }
}

/// Một nghĩa vụ trong bản ghi lưu trữ: hạng mục kế hoạch + trạng thái.
/// Trường công khai cho tầng lưu trữ ghi/đọc hàng nghĩa vụ; tính nhất
/// quán kiểm ở `AccountClosure::rehydrate`. Không
/// `Clone`/`Copy`/`Default`/`Serialize`.
#[derive(PartialEq, Eq)]
pub struct ClosureObligationRecord {
    pub item: PlanItem,
    pub status: ObligationStatus,
}

/// Bản ghi lưu trữ của aggregate đóng tài khoản. Không `Clone`: một bản
/// sao trong bộ nhớ là một tài khoản song song sau khi bản gốc đã đổi.
/// Chỉ đến từ CSDL, không bao giờ nhận từ request, không chứa
/// email/token/tên tệp/space/PII. Trạng thái phẳng (loại + trường
/// riêng) để bản ghi hỏng biểu diễn được và bị dựng lại từ chối.
pub struct AccountClosureRecord {
    account_id: AccountId,
    state_kind: AccountClosureStateKind,
    closure_id: Option<AccountClosureId>,
    closed_at: Option<UnixSeconds>,
    deletion_deadline: Option<UnixSeconds>,
    contact_email: Option<EmailIdentityId>,
    task_kind: DeletionTaskKind,
    finished_at: Option<UnixSeconds>,
    task_outcome: Option<DeletionTaskOutcome>,
    obligations: Vec<ClosureObligationRecord>,
    connections: Vec<CloudConnectionId>,
    retained_connections: Vec<CloudConnectionId>,
    created_at: UnixSeconds,
    generation: u64,
    last_event_at: UnixSeconds,
    last_operation: Option<AccountClosureLastOperation>,
}

impl AccountClosureRecord {
    /// Dựng bản ghi từ một hàng CSDL + hàng nghĩa vụ/kết nối của nó.
    /// Tính nhất quán kiểm ở `AccountClosure::rehydrate`, không ở
    /// đây.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_storage(
        account_id: AccountId,
        state_kind: AccountClosureStateKind,
        closure_id: Option<AccountClosureId>,
        closed_at: Option<UnixSeconds>,
        deletion_deadline: Option<UnixSeconds>,
        contact_email: Option<EmailIdentityId>,
        task_kind: DeletionTaskKind,
        finished_at: Option<UnixSeconds>,
        task_outcome: Option<DeletionTaskOutcome>,
        obligations: Vec<ClosureObligationRecord>,
        connections: Vec<CloudConnectionId>,
        retained_connections: Vec<CloudConnectionId>,
        created_at: UnixSeconds,
        generation: u64,
        last_event_at: UnixSeconds,
        last_operation: Option<AccountClosureLastOperation>,
    ) -> Self {
        Self {
            account_id,
            state_kind,
            closure_id,
            closed_at,
            deletion_deadline,
            contact_email,
            task_kind,
            finished_at,
            task_outcome,
            obligations,
            connections,
            retained_connections,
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
    pub const fn state_kind(&self) -> AccountClosureStateKind {
        self.state_kind
    }

    #[must_use]
    pub const fn closure_id(&self) -> Option<AccountClosureId> {
        self.closure_id
    }

    #[must_use]
    pub const fn closed_at(&self) -> Option<UnixSeconds> {
        self.closed_at
    }

    #[must_use]
    pub const fn deletion_deadline(&self) -> Option<UnixSeconds> {
        self.deletion_deadline
    }

    #[must_use]
    pub const fn contact_email(&self) -> Option<EmailIdentityId> {
        self.contact_email
    }

    #[must_use]
    pub const fn task_kind(&self) -> DeletionTaskKind {
        self.task_kind
    }

    #[must_use]
    pub const fn finished_at(&self) -> Option<UnixSeconds> {
        self.finished_at
    }

    #[must_use]
    pub const fn task_outcome(&self) -> Option<DeletionTaskOutcome> {
        self.task_outcome
    }

    #[must_use]
    pub fn obligations(&self) -> &[ClosureObligationRecord] {
        &self.obligations
    }

    #[must_use]
    pub fn connections(&self) -> &[CloudConnectionId] {
        &self.connections
    }

    #[must_use]
    pub fn retained_connections(&self) -> &[CloudConnectionId] {
        &self.retained_connections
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
    pub const fn last_operation(&self) -> Option<&AccountClosureLastOperation> {
        self.last_operation.as_ref()
    }
}

impl AccountClosure {
    /// Bản ghi để tầng lưu trữ ghi CSDL trong cùng giao dịch/CAS
    /// `generation` với hiệu ứng đã phát. Không dùng để sao chép/cache
    /// aggregate qua request.
    #[must_use]
    pub fn to_record(&self) -> AccountClosureRecord {
        let (state_kind, closure_id, closed_at, deletion_deadline, contact_email, task) =
            match self.state {
                AccountClosureState::Active => (
                    AccountClosureStateKind::Active,
                    None,
                    None,
                    None,
                    None,
                    DeletionTaskState::NotRequired,
                ),
                AccountClosureState::Closed {
                    closure_id,
                    closed_at,
                    deletion_deadline,
                    contact_email,
                    task,
                } => (
                    AccountClosureStateKind::Closed,
                    Some(closure_id),
                    Some(closed_at),
                    Some(deletion_deadline),
                    contact_email,
                    task,
                ),
            };
        let (task_kind, finished_at, task_outcome) = match task {
            DeletionTaskState::NotRequired => (DeletionTaskKind::NotRequired, None, None),
            DeletionTaskState::Pending => (DeletionTaskKind::Pending, None, None),
            DeletionTaskState::Finished {
                finished_at,
                outcome,
            } => (DeletionTaskKind::Finished, Some(finished_at), Some(outcome)),
        };
        AccountClosureRecord {
            account_id: self.account_id,
            state_kind,
            closure_id,
            closed_at,
            deletion_deadline,
            contact_email,
            task_kind,
            finished_at,
            task_outcome,
            obligations: self
                .obligations
                .iter()
                .map(|o| ClosureObligationRecord {
                    item: copy_plan_item(&o.item),
                    status: o.status,
                })
                .collect(),
            connections: self.connections.clone(),
            retained_connections: self.retained_connections.clone(),
            created_at: self.created_at,
            generation: self.generation,
            last_event_at: self.last_event_at,
            last_operation: self.last_operation.as_ref().map(copy_last_operation),
        }
    }

    /// Dựng lại aggregate từ bản ghi CSDL, đối chiếu hàng rào kỳ vọng
    /// độc lập và kiểm bản ghi bất khả thi fail-closed:
    ///
    /// - hàng rào (tài khoản, `generation`, `closure_id`, email liên hệ
    ///   đang giữ) khớp bản ghi exact, lệch là `SnapshotMismatch`;
    /// - `generation` >= 1, `created_at <= last_event_at`; `Active`
    ///   không mang closure/kế hoạch/deadline/email/token, đúng
    ///   `generation` 1 và không thao tác cuối; `Closed` đủ
    ///   closure/`closed_at`, `deletion_deadline = closed_at + 30 ngày`
    ///   exact checked;
    /// - kế hoạch chuẩn hóa (thứ tự chuẩn, đúng một sao lưu, space/
    ///   `transfer_id`/kết nối duy nhất, kết nối tham chiếu trong danh
    ///   sách), trạng thái nghĩa vụ tương thích loại hạng mục và hạn
    ///   chuyển = đóng + 7 ngày;
    /// - tác vụ nhất quán: chờ khi và chỉ khi còn nghĩa vụ chờ, email
    ///   liên hệ + token giữ đúng tập kết nối nghĩa vụ chờ tham chiếu;
    ///   `NotRequired` không nghĩa vụ nào từng chờ; `Finished` không
    ///   chờ/email/token, kết cục khớp dấu vết thất bại;
    /// - bất biến toàn cục độc lập thao tác cuối: dấu vết
    ///   `AuthorizationRevoked` trên kết nối nào thì không nghĩa vụ
    ///   chờ nào còn trên kết nối đó; space chuyển chủ
    ///   `PendingDeletion`/`Deleted` (chỉ qua timeout) buộc mốc sự
    ///   kiện cuối tại/sau hạn chuyển; sàn `generation` = 2 (đóng)
    ///   cộng mutation tối thiểu suy từ trạng thái (mỗi kết cục từng
    ///   nghĩa vụ một, chuyển chủ `Deleted`/`Transferred` hai,
    ///   `PendingSourceDeletion`/`PendingDeletion` một, thu hồi gộp
    ///   theo kết nối phân biệt, hết hạn một `observe_time` chung);
    /// - fingerprint thao tác cuối khớp mọi trục của bản ghi,
    ///   `generation` kết quả bằng exact `generation` bản ghi (nâng
    ///   `generation` bản ghi không lách được bất biến trên), và trạng
    ///   thái bản ghi là exact trạng thái ngay sau thao tác cuối đó
    ///   (đóng: trạng thái ban đầu + `Pending`/`NotRequired`, không
    ///   `Finished`; kết cục: đích ở đúng trạng thái thao tác tạo ra,
    ///   đích commit/xóa nguồn/timeout phải là hạng mục chuyển chủ,
    ///   mốc ghi commit trước hạn chuyển và timeout tại/sau hạn đó;
    ///   thu hồi: không nghĩa vụ chờ nào còn trên kết nối đó;
    ///   `Finished` kết thúc đúng tại mutation cuối, trước deadline);
    ///   `DeadlineExpired` chỉ ở kết thúc hết hạn `observe_time` thao
    ///   tác cuối trống, thao tác cuối trống chỉ ở genesis hoặc kết
    ///   thúc đó.
    ///
    /// # Errors
    ///
    /// [`AccountClosureError::SnapshotMismatch`] khi hàng rào kỳ vọng
    /// lệch; [`AccountClosureError::InvalidRecord`] khi bất biến bản
    /// ghi vỡ.
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) fn rehydrate(
        record: AccountClosureRecord,
        expected_binding: &ExpectedAccountClosureBinding,
    ) -> Result<Self, AccountClosureError> {
        if record.account_id != expected_binding.account_id
            || record.generation != expected_binding.generation
            || record.closure_id != expected_binding.closure_id
            || record.contact_email != expected_binding.contact_email
        {
            return Err(AccountClosureError::SnapshotMismatch);
        }
        let invalid = AccountClosureError::InvalidRecord;
        if record.generation == 0 || record.created_at > record.last_event_at {
            return Err(invalid);
        }
        match record.state_kind {
            AccountClosureStateKind::Active => {
                if record.closure_id.is_some()
                    || record.closed_at.is_some()
                    || record.deletion_deadline.is_some()
                    || record.contact_email.is_some()
                    || record.task_kind != DeletionTaskKind::NotRequired
                    || record.finished_at.is_some()
                    || record.task_outcome.is_some()
                    || !record.obligations.is_empty()
                    || !record.connections.is_empty()
                    || !record.retained_connections.is_empty()
                    || record.generation != 1
                    || record.last_event_at != record.created_at
                    || record.last_operation.is_some()
                {
                    return Err(invalid);
                }
                return Ok(Self {
                    account_id: record.account_id,
                    state: AccountClosureState::Active,
                    obligations: Vec::new(),
                    connections: Vec::new(),
                    retained_connections: Vec::new(),
                    created_at: record.created_at,
                    generation: record.generation,
                    last_event_at: record.last_event_at,
                    last_operation: None,
                });
            }
            AccountClosureStateKind::Closed => {}
        }
        let (Some(closure_id), Some(closed_at), Some(deletion_deadline)) = (
            record.closure_id,
            record.closed_at,
            record.deletion_deadline,
        ) else {
            return Err(invalid);
        };
        if closed_at < record.created_at
            || record.last_event_at < closed_at
            || deadline_from(closed_at, BACKGROUND_DELETION_RETENTION_SECS) != Ok(deletion_deadline)
        {
            return Err(invalid);
        }
        let transfer_deadline =
            deadline_from(closed_at, ACCOUNT_CLOSURE_TRANSFER_SECS).map_err(|_| invalid)?;
        // Kế hoạch chuẩn hóa + tương thích trạng thái từng nghĩa vụ.
        let plan: Vec<PlanItem> = record
            .obligations
            .iter()
            .map(|o| copy_plan_item(&o.item))
            .collect();
        if plan
            .windows(2)
            .any(|pair| plan_key(&pair[0]) >= plan_key(&pair[1]))
        {
            return Err(invalid);
        }
        let (normalized_plan, normalized_connections) =
            normalize_plan(plan, record.connections.clone(), u64::MAX).map_err(|_| invalid)?;
        if normalized_connections != record.connections
            || normalized_plan.len() != record.obligations.len()
            || normalized_plan
                .iter()
                .zip(record.obligations.iter())
                .any(|(item, obligation)| item != &obligation.item)
        {
            return Err(invalid);
        }
        for obligation in &record.obligations {
            if !status_compatible(&obligation.item, obligation.status, transfer_deadline) {
                return Err(invalid);
            }
        }
        let has_pending = record.obligations.iter().any(|o| o.status.is_pending());
        let has_failed = record
            .obligations
            .iter()
            .any(|o| matches!(o.status, ObligationStatus::FailedUndeleted(_)));
        let has_deadline_expired = record.obligations.iter().any(|o| {
            o.status == ObligationStatus::FailedUndeleted(ObligationFailedKind::DeadlineExpired)
        });
        let expected_retained: Vec<CloudConnectionId> = record
            .connections
            .iter()
            .copied()
            .filter(|connection| {
                record
                    .obligations
                    .iter()
                    .any(|o| is_pending_on(&o.item, o.status, *connection))
            })
            .collect();
        if record.retained_connections != expected_retained {
            return Err(invalid);
        }
        let task = match record.task_kind {
            DeletionTaskKind::NotRequired => {
                // Không nghĩa vụ chờ lúc đóng: không hạng mục nào từng
                // chờ (space sở hữu/sao lưu server luôn chờ lúc đóng),
                // không giữ email/token.
                if has_pending
                    || has_failed
                    || record.contact_email.is_some()
                    || record.finished_at.is_some()
                    || record.task_outcome.is_some()
                    || record.obligations.iter().any(|o| {
                        !matches!(
                            o.status,
                            ObligationStatus::Completed(
                                ObligationCompletedKind::Departed
                                    | ObligationCompletedKind::Kept
                                    | ObligationCompletedKind::SelfDeleteRequired
                                    | ObligationCompletedKind::NoBackup
                            )
                        )
                    })
                {
                    return Err(invalid);
                }
                DeletionTaskState::NotRequired
            }
            DeletionTaskKind::Pending => {
                if !has_pending
                    || record.contact_email.is_none()
                    || record.finished_at.is_some()
                    || record.task_outcome.is_some()
                    || record.last_event_at >= deletion_deadline
                {
                    return Err(invalid);
                }
                DeletionTaskState::Pending
            }
            DeletionTaskKind::Finished => {
                let (Some(finished_at), Some(outcome)) = (record.finished_at, record.task_outcome)
                else {
                    return Err(invalid);
                };
                if has_pending
                    || record.contact_email.is_some()
                    || finished_at < closed_at
                    || finished_at > record.last_event_at
                    || (outcome == DeletionTaskOutcome::AllObligationsCompleted) == has_failed
                {
                    return Err(invalid);
                }
                DeletionTaskState::Finished {
                    finished_at,
                    outcome,
                }
            }
        };
        // Bất biến toàn cục + sàn generation, độc lập thao tác cuối:
        // nâng generation/fingerprint không lách được các bất biến
        // này. Thu hồi một kết nối làm mọi nghĩa vụ chờ trên nó thất
        // bại trong cùng mutation và không nghĩa vụ nào quay lại chờ,
        // nên dấu vết thu hồi trên kết nối nào thì không nghĩa vụ chờ
        // nào còn trên kết nối đó. Space chuyển chủ ở
        // PendingDeletion/Deleted chỉ tới được qua timeout tại/sau
        // hạn chuyển, nên mốc sự kiện cuối phải tại/sau hạn đó.
        // Generation tối thiểu là đóng (2) cộng số mutation tối thiểu
        // suy từ trạng thái hiện tại (xem `minimum_generation`).
        let revoked_connections: Vec<CloudConnectionId> = record
            .obligations
            .iter()
            .filter(|o| {
                o.status
                    == ObligationStatus::FailedUndeleted(ObligationFailedKind::AuthorizationRevoked)
            })
            .filter_map(|o| item_connection(&o.item))
            .collect();
        if record.obligations.iter().any(|o| {
            o.status.is_pending()
                && item_connection(&o.item)
                    .is_some_and(|connection| revoked_connections.contains(&connection))
        }) || (record.obligations.iter().any(|o| {
            matches!(o.item, PlanItem::OwnedSpaceTransfer { .. })
                && matches!(
                    o.status,
                    ObligationStatus::PendingDeletion
                        | ObligationStatus::Completed(ObligationCompletedKind::Deleted)
                )
        }) && record.last_event_at < transfer_deadline)
            || record.generation < minimum_generation(&record)
        {
            return Err(invalid);
        }
        // Thao tác cuối + sàn generation.
        match &record.last_operation {
            Some(last) => {
                // `DeadlineExpired` chỉ sinh ở kết thúc hết hạn
                // `observe_time` (thao tác cuối trống, nhánh dưới): bản
                // ghi còn thao tác cuối mà mang dấu vết đó là bất khả
                // thi, kể cả khi tác vụ còn chờ nghĩa vụ khác. Tác vụ
                // `Finished` với thao tác cuối phải kết thúc đúng tại
                // mutation cuối đó và trước deadline xóa (bằng chứng
                // kết cục tại/sau deadline bị từ chối, chỉ
                // `observe_time` mới kết thúc ở đó).
                if last.recorded_at != record.last_event_at
                    || last.outcome != AccountClosureRecordedOutcome::Applied
                    || last.fingerprint.closure_id() != closure_id
                    || last.fingerprint.base_generation().checked_add(1)
                        != Some(last.fingerprint.resulting_generation())
                    || last.fingerprint.resulting_generation() != record.generation
                    || has_deadline_expired
                    || (record.task_kind == DeletionTaskKind::Finished
                        && (record.finished_at != Some(record.last_event_at)
                            || record
                                .finished_at
                                .is_none_or(|finished_at| finished_at >= deletion_deadline)))
                {
                    return Err(invalid);
                }
                match &last.fingerprint {
                    AccountClosureOperationFingerprint::ConfirmClosure {
                        plan,
                        connections,
                        contact_email,
                        method,
                        base_generation,
                        ..
                    } => {
                        // Đóng là mutation đầu tiên sau genesis; email
                        // liên hệ fingerprint là email lúc đóng (bản ghi
                        // chỉ còn giữ khi tác vụ chờ). Trạng thái ngay
                        // sau đóng là exact trạng thái ban đầu của từng
                        // hạng mục — chưa nghĩa vụ nào kịp hoàn tất/thất
                        // bại — và tác vụ chỉ `Pending` khi còn nghĩa vụ
                        // chờ ban đầu, ngược lại `NotRequired`, không
                        // bao giờ `Finished` ở generation này.
                        let initial_pending = record
                            .obligations
                            .iter()
                            .any(|o| initial_status(&o.item, transfer_deadline).is_pending());
                        if *base_generation != 1
                            || record.generation != 2
                            || last.recorded_at != closed_at
                            || !closure_method_allowed(*method)
                            || plan.len() != record.obligations.len()
                            || plan
                                .iter()
                                .zip(record.obligations.iter())
                                .any(|(item, obligation)| item != &obligation.item)
                            || connections != &record.connections
                            || record
                                .obligations
                                .iter()
                                .any(|o| o.status != initial_status(&o.item, transfer_deadline))
                            || record.task_kind
                                != if initial_pending {
                                    DeletionTaskKind::Pending
                                } else {
                                    DeletionTaskKind::NotRequired
                                }
                            || (record.task_kind == DeletionTaskKind::Pending
                                && record.contact_email != Some(*contact_email))
                        {
                            return Err(invalid);
                        }
                    }
                    AccountClosureOperationFingerprint::ObserveOutcome { kind, .. } => {
                        // Mốc ghi commit phải trước hạn chuyển, mốc ghi
                        // timeout phải tại/sau hạn chuyển: hai thao tác
                        // chỉ xảy ra ở hai phía của hạn đó.
                        let timing_plausible = match kind {
                            ClosureObligationEvidenceKind::TransferCommitted { .. } => {
                                last.recorded_at < transfer_deadline
                            }
                            ClosureObligationEvidenceKind::TransferTimedOut { .. } => {
                                last.recorded_at >= transfer_deadline
                            }
                            _ => true,
                        };
                        if record.generation < 3
                            || record.task_kind == DeletionTaskKind::NotRequired
                            || !timing_plausible
                            || !recorded_outcome_plausible(kind, &record)
                        {
                            return Err(invalid);
                        }
                    }
                    AccountClosureOperationFingerprint::ObserveAuthorizationRevoked {
                        connection,
                        ..
                    } => {
                        // Thu hồi làm mọi nghĩa vụ chờ trên kết nối đó
                        // thất bại trong cùng mutation: ngay sau thao
                        // tác không nghĩa vụ chờ nào còn trên kết nối
                        // đó (nghĩa vụ kết nối khác còn chờ được).
                        if record.generation < 3
                            || record.task_kind == DeletionTaskKind::NotRequired
                            || !record.connections.contains(connection)
                            || !record.obligations.iter().any(|o| {
                                item_connection(&o.item) == Some(*connection)
                                    && o.status
                                        == ObligationStatus::FailedUndeleted(
                                            ObligationFailedKind::AuthorizationRevoked,
                                        )
                            })
                            || record.obligations.iter().any(|o| {
                                item_connection(&o.item) == Some(*connection)
                                    && o.status.is_pending()
                            })
                        {
                            return Err(invalid);
                        }
                    }
                }
            }
            None => {
                // Chỉ kết thúc hết hạn observe_time mới trống thao tác
                // cuối ở Closed: Finished tại/sau deadline, dấu vết
                // DeadlineExpired, ít nhất đóng + hết hạn hai lần ghi.
                let expiry_finish = record.task_kind == DeletionTaskKind::Finished
                    && record.generation >= 3
                    && record.finished_at == Some(record.last_event_at)
                    && record
                        .finished_at
                        .is_some_and(|finished_at| finished_at >= deletion_deadline)
                    && record.obligations.iter().any(|o| {
                        o.status
                            == ObligationStatus::FailedUndeleted(
                                ObligationFailedKind::DeadlineExpired,
                            )
                    });
                if !expiry_finish {
                    return Err(invalid);
                }
            }
        }
        Ok(Self {
            account_id: record.account_id,
            state: AccountClosureState::Closed {
                closure_id,
                closed_at,
                deletion_deadline,
                contact_email: record.contact_email,
                task,
            },
            obligations: record
                .obligations
                .into_iter()
                .map(|o| ClosureObligation {
                    item: o.item,
                    status: o.status,
                })
                .collect(),
            connections: record.connections,
            retained_connections: record.retained_connections,
            created_at: record.created_at,
            generation: record.generation,
            last_event_at: record.last_event_at,
            last_operation: record.last_operation,
        })
    }
}

/// Trạng thái đạt được của nghĩa vụ xóa qua server (space chọn xóa,
/// sao lưu `DeleteViaServer`): chờ xóa, đã xóa xác nhận, hoặc không
/// xóa được.
const fn deletion_status_compatible(status: ObligationStatus) -> bool {
    matches!(
        status,
        ObligationStatus::PendingDeletion
            | ObligationStatus::Completed(ObligationCompletedKind::Deleted)
            | ObligationStatus::FailedUndeleted(_)
    )
}

/// Trạng thái nghĩa vụ có đạt được từ loại hạng mục hay không (hạn
/// chuyển exact đóng + 7 ngày).
fn status_compatible(
    item: &PlanItem,
    status: ObligationStatus,
    transfer_deadline: UnixSeconds,
) -> bool {
    use ObligationCompletedKind as Completed;
    use ObligationStatus as Status;
    match item {
        PlanItem::OwnedSpaceDelete { .. } => deletion_status_compatible(status),
        PlanItem::OwnedSpaceTransfer { .. } => match status {
            Status::PendingTransfer { deadline } => deadline == transfer_deadline,
            Status::PendingDeletion
            | Status::PendingSourceDeletion
            | Status::Completed(Completed::Deleted | Completed::Transferred)
            | Status::FailedUndeleted(_) => true,
            Status::Completed(_) => false,
        },
        PlanItem::JoinedSpaceDeparture { .. } => status == Status::Completed(Completed::Departed),
        PlanItem::Backup { disposition } => match disposition {
            BackupDisposition::NoBackup => status == Status::Completed(Completed::NoBackup),
            BackupDisposition::Keep => status == Status::Completed(Completed::Kept),
            BackupDisposition::DeleteOnDeviceOnly => {
                status == Status::Completed(Completed::SelfDeleteRequired)
            }
            BackupDisposition::DeleteViaServer { .. } => deletion_status_compatible(status),
        },
    }
}

/// Sàn `generation` của bản ghi đã đóng: đóng là mutation đưa
/// `generation` genesis 1 lên 2, cộng số mutation tối thiểu suy từ
/// trạng thái nghĩa vụ hiện tại. Mỗi kết cục từng nghĩa vụ một
/// mutation (xóa provider xác nhận của space chọn xóa/sao lưu server
/// một); space chuyển chủ `Deleted`/`Transferred` hai (timeout rồi
/// xóa, hoặc commit rồi xóa nguồn), `PendingSourceDeletion`/
/// `PendingDeletion` một (commit hoặc timeout); dấu vết
/// `AuthorizationRevoked` gộp theo từng kết nối phân biệt (một lần
/// thu hồi làm mọi nghĩa vụ chờ trên kết nối đó thất bại trong cùng
/// mutation); dấu vết `DeadlineExpired` cộng một mutation
/// `observe_time` hết hạn duy nhất cho mọi nghĩa vụ hết hạn. Trạng
/// thái ban đầu lúc đóng (chờ xóa/chuyển, rời/giữ/tự xóa/không sao
/// lưu) không cộng. Generation cao hơn sàn vẫn hợp lệ: mutation
/// trung gian không còn dấu vết phân biệt được (ví dụ commit rồi thu
/// hồi) làm generation thật vượt sàn tối thiểu này.
fn minimum_generation(record: &AccountClosureRecord) -> u64 {
    let mut mutations: u64 = 0;
    let mut revoked_connections: Vec<CloudConnectionId> = Vec::new();
    let mut expiry_observed = false;
    for obligation in &record.obligations {
        let is_transfer = matches!(obligation.item, PlanItem::OwnedSpaceTransfer { .. });
        match obligation.status {
            ObligationStatus::Completed(ObligationCompletedKind::Deleted) => {
                mutations = mutations.saturating_add(if is_transfer { 2 } else { 1 });
            }
            ObligationStatus::Completed(ObligationCompletedKind::Transferred) => {
                mutations = mutations.saturating_add(2);
            }
            ObligationStatus::PendingSourceDeletion => {
                mutations = mutations.saturating_add(1);
            }
            ObligationStatus::PendingDeletion if is_transfer => {
                mutations = mutations.saturating_add(1);
            }
            ObligationStatus::FailedUndeleted(ObligationFailedKind::AuthorizationRevoked) => {
                match item_connection(&obligation.item) {
                    Some(connection) => {
                        if !revoked_connections.contains(&connection) {
                            revoked_connections.push(connection);
                        }
                    }
                    // Không đạt được sau kiểm tương thích trạng thái;
                    // đếm riêng từng nghĩa vụ để sàn không thấp đi.
                    None => mutations = mutations.saturating_add(1),
                }
            }
            ObligationStatus::FailedUndeleted(ObligationFailedKind::DeadlineExpired) => {
                expiry_observed = true;
            }
            ObligationStatus::PendingTransfer { .. }
            | ObligationStatus::PendingDeletion
            | ObligationStatus::Completed(_) => {}
        }
    }
    mutations = mutations.saturating_add(revoked_connections.len() as u64);
    if expiry_observed {
        mutations = mutations.saturating_add(1);
    }
    2_u64.saturating_add(mutations)
}

/// Trạng thái đích exact ngay sau thao tác quan sát kết cục đã ghi:
/// thao tác cuối là mutation gần nhất nên đích phải ở đúng trạng thái
/// thao tác đó tạo ra, không chấp nhận trạng thái cần một mutation
/// sau nữa mới tới được (chuyển commit chưa hoàn tất khi chưa xóa
/// nguồn, chuyển timeout chưa xóa/thất bại). Đích của
/// `TransferCommitted`/`SourceDeletionConfirmed`/`TransferTimedOut`
/// phải là hạng mục chuyển chủ: trạng thái trùng hợp của hạng mục
/// khác (ví dụ space chọn xóa vốn `PendingDeletion` từ lúc đóng)
/// không làm fingerprint timeout thành thao tác từng xảy ra.
/// `AuthorizationRevoked` không đi đường fingerprint này.
fn recorded_outcome_plausible(
    kind: &ClosureObligationEvidenceKind,
    record: &AccountClosureRecord,
) -> bool {
    let obligation_of = |target: ObligationRef| {
        record
            .obligations
            .iter()
            .find(|o| item_obligation_ref(&o.item) == Some(target))
            .map(|o| (&o.item, o.status))
    };
    let transfer_status = |space: SpaceId, expected: ObligationStatus| {
        matches!(
            obligation_of(ObligationRef::OwnedSpace(space)),
            Some((PlanItem::OwnedSpaceTransfer { .. }, status)) if status == expected
        )
    };
    match kind {
        ClosureObligationEvidenceKind::ProviderDeletionConfirmed { target } => {
            matches!(
                obligation_of(*target),
                Some((
                    _,
                    ObligationStatus::Completed(ObligationCompletedKind::Deleted)
                ))
            )
        }
        ClosureObligationEvidenceKind::TransferCommitted { space } => {
            transfer_status(*space, ObligationStatus::PendingSourceDeletion)
        }
        ClosureObligationEvidenceKind::SourceDeletionConfirmed { space } => transfer_status(
            *space,
            ObligationStatus::Completed(ObligationCompletedKind::Transferred),
        ),
        ClosureObligationEvidenceKind::TransferTimedOut { space } => {
            transfer_status(*space, ObligationStatus::PendingDeletion)
        }
        ClosureObligationEvidenceKind::AuthorizationRevoked { .. } => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::SensitiveOperationId;
    use crate::sensitive_action::{
        EmailChangeVariant, RestrictionInitiator, SensitiveActionContext, SensitiveActionPolicy,
        SessionAuthentication, VerifiedReauthentication, authorize_sensitive_action,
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
        id(10, DeviceId::from_uuid)
    }
    fn secondary() -> DeviceId {
        id(11, DeviceId::from_uuid)
    }
    fn email() -> EmailIdentityId {
        id(20, EmailIdentityId::from_uuid)
    }
    fn other_email() -> EmailIdentityId {
        id(21, EmailIdentityId::from_uuid)
    }
    fn space(raw: u128) -> SpaceId {
        id(100 + raw, SpaceId::from_uuid)
    }
    fn conn(raw: u128) -> CloudConnectionId {
        id(200 + raw, CloudConnectionId::from_uuid)
    }
    fn transfer(raw: u128) -> TransferId {
        id(300 + raw, TransferId::from_uuid)
    }
    fn closure_id() -> AccountClosureId {
        id(400, AccountClosureId::from_uuid)
    }
    fn op(raw: u128) -> AccountClosureOperationId {
        id(500 + raw, AccountClosureOperationId::from_uuid)
    }
    fn at(secs: i64) -> UnixSeconds {
        UnixSeconds::new(secs)
    }
    fn policy() -> AccountClosurePolicy {
        AccountClosurePolicy {
            max_grant_window_secs: 300,
            max_evidence_window_secs: 300,
            max_plan_items: 100,
        }
    }
    #[allow(clippy::too_many_arguments)]
    fn snapshot_axes(
        account_id: AccountId,
        account_state: AccountState,
        restriction: AccountRestriction,
        contact_email: EmailIdentityId,
        active_vault_transfer: ActiveVaultTransferState,
        device_id: Option<DeviceId>,
        device_trust: DeviceTrustState,
    ) -> AccountClosureSnapshot {
        AccountClosureSnapshot::new(
            account_id,
            account_state,
            restriction,
            contact_email,
            active_vault_transfer,
            device_id,
            device_trust,
        )
    }
    fn snapshot() -> AccountClosureSnapshot {
        snapshot_axes(
            account(),
            AccountState::Active,
            AccountRestriction::None,
            email(),
            ActiveVaultTransferState::None,
            Some(primary()),
            DeviceTrustState::TrustedPrimary,
        )
    }
    fn grant_axes(
        operation_id: AccountClosureOperationId,
        account_id: AccountId,
        device_id: DeviceId,
        action: SensitiveAction,
        method: ReauthenticationMethod,
        observed_at: i64,
        valid_until: i64,
    ) -> SensitiveActionGrant {
        let context = SensitiveActionContext {
            account_id,
            account_state: AccountState::Active,
            device_id: Some(device_id),
            device_trust: DeviceTrustState::TrustedPrimary,
            session_authentication: SessionAuthentication::TrustedDevice,
            restriction: AccountRestriction::None,
        };
        let evidence = VerifiedReauthentication::from_server_verification_with_binding(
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
            crate::sensitive_action::SensitiveGrantBinding {
                param_digest: [1; 32],
                fence_digest: [2; 32],
                audience_digest: [3; 32],
                digest_version: 1,
            },
        );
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
    fn grant(operation_id: AccountClosureOperationId, now: i64) -> SensitiveActionGrant {
        grant_axes(
            operation_id,
            account(),
            primary(),
            SensitiveAction::DeleteAccount,
            ReauthenticationMethod::VaultPassword,
            now,
            now + 100,
        )
    }
    fn backup(disposition: BackupDisposition) -> PlanItem {
        PlanItem::Backup { disposition }
    }
    fn plan_delete() -> Vec<PlanItem> {
        vec![
            PlanItem::OwnedSpaceDelete {
                space: space(1),
                connection: conn(1),
            },
            backup(BackupDisposition::NoBackup),
        ]
    }
    fn created() -> AccountClosure {
        AccountClosure::create(account(), at(1000))
    }
    fn close_with(
        agg: &mut AccountClosure,
        operation_id: AccountClosureOperationId,
        plan: Vec<PlanItem>,
        connections: Vec<CloudConnectionId>,
        now: i64,
    ) -> Result<AccountClosureOutcome, AccountClosureError> {
        agg.confirm_closure(
            &snapshot(),
            operation_id,
            closure_id(),
            plan,
            connections,
            ClosureConfirmationEvidence::FreshGrant(grant(operation_id, now)),
            policy(),
            at(now),
        )
    }
    fn closed_delete() -> AccountClosure {
        let mut agg = created();
        close_with(&mut agg, op(1), plan_delete(), vec![conn(1)], 1100).unwrap();
        agg
    }
    fn closed_transfer() -> AccountClosure {
        let mut agg = created();
        close_with(
            &mut agg,
            op(1),
            vec![
                PlanItem::OwnedSpaceTransfer {
                    space: space(1),
                    connection: conn(1),
                    transfer_id: transfer(1),
                },
                backup(BackupDisposition::NoBackup),
            ],
            vec![conn(1)],
            1100,
        )
        .unwrap();
        agg
    }
    fn evidence_axes(
        account_id: AccountId,
        closure: AccountClosureId,
        operation_id: AccountClosureOperationId,
        expected_generation: u64,
        kind: ClosureObligationEvidenceKind,
        observed_at: i64,
        valid_until: i64,
    ) -> VerifiedClosureObligationEvidence {
        VerifiedClosureObligationEvidence::from_server_verification(
            account_id,
            closure,
            operation_id,
            expected_generation,
            kind,
            at(observed_at),
            at(valid_until),
        )
    }
    fn evidence(
        agg: &AccountClosure,
        operation_id: AccountClosureOperationId,
        kind: ClosureObligationEvidenceKind,
        now: i64,
    ) -> VerifiedClosureObligationEvidence {
        evidence_axes(
            account(),
            closure_id(),
            operation_id,
            agg.generation(),
            kind,
            now,
            now + 100,
        )
    }
    fn delete_confirmed() -> ClosureObligationEvidenceKind {
        ClosureObligationEvidenceKind::ProviderDeletionConfirmed {
            target: ObligationRef::OwnedSpace(space(1)),
        }
    }
    fn status_of(agg: &AccountClosure, target: ObligationRef) -> ObligationStatus {
        agg.obligations()
            .iter()
            .find(|o| o.obligation_ref() == Some(target))
            .unwrap()
            .status()
    }
    fn binding(agg: &AccountClosure) -> ExpectedAccountClosureBinding {
        let (closure, contact) = match agg.state() {
            AccountClosureState::Active => (None, None),
            AccountClosureState::Closed {
                closure_id,
                contact_email,
                ..
            } => (Some(closure_id), contact_email),
        };
        ExpectedAccountClosureBinding {
            account_id: agg.account_id(),
            generation: agg.generation(),
            closure_id: closure,
            contact_email: contact,
        }
    }
    fn closure_effects_pending() -> Vec<AccountClosureEffect> {
        vec![
            AccountClosureEffect::Audit(AccountClosureAuditKind::AccountClosed),
            AccountClosureEffect::RevokeAccountSessionsAndDevices,
            AccountClosureEffect::RevokePasskeyCredentials,
            AccountClosureEffect::DeletePushTokens,
            AccountClosureEffect::RetainDeletionTaskContactEmail,
        ]
    }
    fn finish_effects(
        connections: &[CloudConnectionId],
        outcome: DeletionTaskOutcome,
        undeleted: Vec<ObligationRef>,
    ) -> Vec<AccountClosureEffect> {
        let mut effects: Vec<AccountClosureEffect> = connections
            .iter()
            .map(
                |connection| AccountClosureEffect::DestroyStoredRefreshToken {
                    connection: *connection,
                },
            )
            .collect();
        effects.push(AccountClosureEffect::DeleteRetainedContactEmail);
        effects.push(AccountClosureEffect::SendClosureResultEmail { outcome, undeleted });
        effects.push(AccountClosureEffect::Audit(
            AccountClosureAuditKind::DeletionTaskFinished,
        ));
        effects
    }

    #[test]
    fn cto_window_cap_matrix_entry_and_boundaries() {
        // Ma trận trần bằng chứng CTO 900 qua entry thật
        // confirm_closure (grant dài 100): 899/900 qua, 901/0/-1/
        // i64::MAX InvalidPolicy không mutate; struct-literal và
        // gán lại trường pub đều bị chặn.
        let confirm = |agg: &mut AccountClosure, policy_value: AccountClosurePolicy| {
            agg.confirm_closure(
                &snapshot(),
                op(1),
                closure_id(),
                vec![backup(BackupDisposition::NoBackup)],
                vec![],
                ClosureConfirmationEvidence::FreshGrant(grant(op(1), 1100)),
                policy_value,
                at(1100),
            )
        };
        for cap in [899, 900] {
            let mut agg = created();
            assert!(
                confirm(
                    &mut agg,
                    AccountClosurePolicy {
                        max_evidence_window_secs: cap,
                        ..policy()
                    },
                )
                .is_ok(),
                "cap={cap}"
            );
        }
        let mut pub_policy = AccountClosurePolicy::cto_with(100);
        pub_policy.max_evidence_window_secs = 901;
        for policy_value in [
            AccountClosurePolicy {
                max_evidence_window_secs: 901,
                ..policy()
            },
            AccountClosurePolicy {
                max_evidence_window_secs: 0,
                ..policy()
            },
            AccountClosurePolicy {
                max_evidence_window_secs: -1,
                ..policy()
            },
            AccountClosurePolicy {
                max_evidence_window_secs: i64::MAX,
                ..policy()
            },
            pub_policy,
        ] {
            let mut agg = created();
            let generation = agg.generation();
            assert_eq!(
                confirm(&mut agg, policy_value),
                Err(AccountClosureError::InvalidPolicy)
            );
            assert_eq!(agg.generation(), generation);
            assert_eq!(agg.state(), AccountClosureState::Active);
        }
        // Biên cửa sổ bằng chứng ở trần 900: độ dài đúng trần qua,
        // 901 quá dài, now = valid-1 qua, now = valid và
        // observed > now ngoài cửa sổ, tràn MIN..MAX không panic.
        let cap_policy = AccountClosurePolicy {
            max_evidence_window_secs: 900,
            ..policy()
        };
        let observe = |observed: i64, valid: i64, now: i64| {
            let mut agg = closed_delete();
            let ev = evidence_axes(
                account(),
                closure_id(),
                op(2),
                agg.generation(),
                delete_confirmed(),
                observed,
                valid,
            );
            let generation = agg.generation();
            let result = agg.observe_obligation_outcome(ev, cap_policy, at(now));
            (result.map(|_| ()), agg.generation(), generation)
        };
        assert!(observe(1200, 2100, 1200).0.is_ok());
        let (result, generation, before) = observe(1200, 2101, 1200);
        assert_eq!(result, Err(AccountClosureError::EvidenceWindowTooLong));
        assert_eq!(generation, before);
        assert!(observe(1200, 1300, 1299).0.is_ok());
        for (observed, valid, now) in [(1200, 1300, 1300), (1201, 1300, 1200)] {
            assert_eq!(
                observe(observed, valid, now).0,
                Err(AccountClosureError::EvidenceOutsideValidityWindow)
            );
        }
        assert_eq!(
            observe(i64::MIN, i64::MAX, 1200).0,
            Err(AccountClosureError::EvidenceWindowTooLong)
        );
    }

    #[test]
    fn genesis_and_empty_plan_backup_no_backup_not_required() {
        let mut agg = created();
        assert_eq!(agg.generation(), 1);
        assert_eq!(agg.account_state(), AccountState::Active);
        let outcome = close_with(
            &mut agg,
            op(1),
            vec![backup(BackupDisposition::NoBackup)],
            vec![],
            1100,
        )
        .unwrap();
        assert_eq!(
            outcome,
            AccountClosureOutcome::Applied {
                effects: vec![
                    AccountClosureEffect::Audit(AccountClosureAuditKind::AccountClosed),
                    AccountClosureEffect::RevokeAccountSessionsAndDevices,
                    AccountClosureEffect::RevokePasskeyCredentials,
                    AccountClosureEffect::DeletePushTokens,
                ],
            }
        );
        assert_eq!(agg.generation(), 2);
        assert_eq!(agg.account_state(), AccountState::Inactive);
        assert_eq!(
            agg.state(),
            AccountClosureState::Closed {
                closure_id: closure_id(),
                closed_at: at(1100),
                deletion_deadline: at(1100 + BACKGROUND_DELETION_RETENTION_SECS),
                contact_email: None,
                task: DeletionTaskState::NotRequired,
            }
        );
        assert!(agg.retained_connections().is_empty());
        // Không tác vụ: observe_time và bằng chứng terminal đều NoChange.
        assert_eq!(
            agg.observe_time(at(1200)),
            Ok(AccountClosureOutcome::NoChange)
        );
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::ProviderDeletionConfirmed {
                target: ObligationRef::Backup,
            },
            1200,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(1200)),
            Ok(AccountClosureOutcome::NoChange)
        );
        assert_eq!(agg.generation(), 2);
    }

    #[test]
    fn cto_policy_bound_grant_window_plus_minus_one_extreme() {
        for (cap, ok) in [
            (299_i64, true),
            (300, true),
            (301, false),
            (i64::MAX, false),
        ] {
            let mut agg = created();
            let result = qa_confirm(
                &mut agg,
                op(1),
                plan_delete(),
                vec![conn(1)],
                qa_policy(cap, 300, 100),
                1100,
                1100,
                1100 + cap.min(300),
            );
            assert_eq!(result.is_ok(), ok, "cap={cap}");
            if !ok {
                assert_eq!(result, Err(AccountClosureError::InvalidPolicy));
                assert_eq!(agg.state(), AccountClosureState::Active);
            }
        }
    }

    #[test]
    fn plan_validation_each_axis_and_normalization() {
        let invalid = AccountClosureError::InvalidPlan;
        let cases: Vec<(Vec<PlanItem>, Vec<CloudConnectionId>)> = vec![
            // Thiếu sao lưu / thừa sao lưu.
            (vec![], vec![]),
            (
                vec![
                    backup(BackupDisposition::NoBackup),
                    backup(BackupDisposition::Keep),
                ],
                vec![],
            ),
            // Trùng space sở hữu + tham gia.
            (
                vec![
                    PlanItem::OwnedSpaceDelete {
                        space: space(1),
                        connection: conn(1),
                    },
                    PlanItem::JoinedSpaceDeparture {
                        space: space(1),
                        choice: LeaveChoice::KeepItems,
                    },
                    backup(BackupDisposition::NoBackup),
                ],
                vec![conn(1)],
            ),
            // Trùng transfer_id.
            (
                vec![
                    PlanItem::OwnedSpaceTransfer {
                        space: space(1),
                        connection: conn(1),
                        transfer_id: transfer(1),
                    },
                    PlanItem::OwnedSpaceTransfer {
                        space: space(2),
                        connection: conn(1),
                        transfer_id: transfer(1),
                    },
                    backup(BackupDisposition::NoBackup),
                ],
                vec![conn(1)],
            ),
            // Kết nối trùng / tham chiếu ngoài danh sách.
            (plan_delete(), vec![conn(1), conn(1)]),
            (plan_delete(), vec![conn(2)]),
            (plan_delete(), vec![]),
        ];
        for (plan, connections) in cases {
            let mut agg = created();
            assert_eq!(
                close_with(&mut agg, op(1), plan, connections, 1100),
                Err(invalid)
            );
            assert_eq!(agg.state(), AccountClosureState::Active);
            assert_eq!(agg.generation(), 1);
        }
        // Vượt max_plan_items: từ chối không cắt; đúng trần được chấp nhận.
        let mut agg = created();
        let tight = AccountClosurePolicy {
            max_plan_items: 2,
            ..policy()
        };
        assert_eq!(
            agg.confirm_closure(
                &snapshot(),
                op(1),
                closure_id(),
                plan_delete(),
                vec![conn(1)],
                ClosureConfirmationEvidence::FreshGrant(grant(op(1), 1100)),
                tight,
                at(1100),
            ),
            Err(invalid)
        );
        let exact = AccountClosurePolicy {
            max_plan_items: 3,
            ..policy()
        };
        assert!(matches!(
            agg.confirm_closure(
                &snapshot(),
                op(1),
                closure_id(),
                plan_delete(),
                vec![conn(1)],
                ClosureConfirmationEvidence::FreshGrant(grant(op(1), 1100)),
                exact,
                at(1100),
            ),
            Ok(AccountClosureOutcome::Applied { .. })
        ));
        // Chuẩn hóa thứ tự (loại, space, kết nối) bất kể thứ tự trình.
        let mut agg = created();
        close_with(
            &mut agg,
            op(1),
            vec![
                backup(BackupDisposition::DeleteViaServer {
                    connection: conn(2),
                }),
                PlanItem::JoinedSpaceDeparture {
                    space: space(3),
                    choice: LeaveChoice::WithdrawOwnItems,
                },
                PlanItem::OwnedSpaceTransfer {
                    space: space(2),
                    connection: conn(1),
                    transfer_id: transfer(1),
                },
                PlanItem::OwnedSpaceDelete {
                    space: space(1),
                    connection: conn(1),
                },
            ],
            vec![conn(2), conn(1)],
            1100,
        )
        .unwrap();
        let kinds: Vec<&PlanItem> = agg.obligations().iter().map(|o| o.item()).collect();
        assert!(matches!(kinds[0], PlanItem::OwnedSpaceDelete { .. }));
        assert!(matches!(kinds[1], PlanItem::OwnedSpaceTransfer { .. }));
        assert!(matches!(kinds[2], PlanItem::JoinedSpaceDeparture { .. }));
        assert!(matches!(kinds[3], PlanItem::Backup { .. }));
        assert_eq!(agg.connections(), [conn(1), conn(2)]);
        assert_eq!(agg.retained_connections(), [conn(1), conn(2)]);
    }

    #[test]
    fn disposition_matrix_pending_token_and_email_retention() {
        // Keep/DeleteOnDeviceOnly/NoBackup: không chờ, kết nối không
        // tham chiếu hủy token ngay, không giữ email, không email kết quả.
        for (disposition, completed) in [
            (BackupDisposition::Keep, ObligationCompletedKind::Kept),
            (
                BackupDisposition::DeleteOnDeviceOnly,
                ObligationCompletedKind::SelfDeleteRequired,
            ),
            (
                BackupDisposition::NoBackup,
                ObligationCompletedKind::NoBackup,
            ),
        ] {
            let mut agg = created();
            let outcome = close_with(
                &mut agg,
                op(1),
                vec![backup(disposition)],
                vec![conn(1)],
                1100,
            )
            .unwrap();
            assert_eq!(
                outcome,
                AccountClosureOutcome::Applied {
                    effects: vec![
                        AccountClosureEffect::Audit(AccountClosureAuditKind::AccountClosed),
                        AccountClosureEffect::RevokeAccountSessionsAndDevices,
                        AccountClosureEffect::RevokePasskeyCredentials,
                        AccountClosureEffect::DeletePushTokens,
                        AccountClosureEffect::DestroyStoredRefreshToken {
                            connection: conn(1),
                        },
                    ],
                }
            );
            assert_eq!(
                status_of(&agg, ObligationRef::Backup),
                ObligationStatus::Completed(completed)
            );
            assert!(matches!(
                agg.state(),
                AccountClosureState::Closed {
                    contact_email: None,
                    task: DeletionTaskState::NotRequired,
                    ..
                }
            ));
        }
        // DeleteViaServer: chờ, giữ email + token đúng kết nối tham
        // chiếu, kết nối thừa hủy ngay theo thứ tự chuẩn.
        let mut agg = created();
        let outcome = close_with(
            &mut agg,
            op(1),
            vec![backup(BackupDisposition::DeleteViaServer {
                connection: conn(2),
            })],
            vec![conn(2), conn(1)],
            1100,
        )
        .unwrap();
        let mut expected = closure_effects_pending();
        expected.insert(
            4,
            AccountClosureEffect::DestroyStoredRefreshToken {
                connection: conn(1),
            },
        );
        assert_eq!(
            outcome,
            AccountClosureOutcome::Applied { effects: expected }
        );
        assert_eq!(agg.retained_connections(), [conn(2)]);
        assert!(matches!(
            agg.state(),
            AccountClosureState::Closed {
                contact_email: Some(e),
                task: DeletionTaskState::Pending,
                ..
            } if e == email()
        ));
    }

    #[test]
    fn snapshot_blockers_policy_and_clock() {
        let mut agg = created();
        for bad_policy in [
            AccountClosurePolicy {
                max_grant_window_secs: 0,
                ..policy()
            },
            AccountClosurePolicy {
                max_evidence_window_secs: -1,
                ..policy()
            },
            AccountClosurePolicy {
                max_plan_items: 0,
                ..policy()
            },
        ] {
            assert_eq!(
                agg.confirm_closure(
                    &snapshot(),
                    op(1),
                    closure_id(),
                    plan_delete(),
                    vec![conn(1)],
                    ClosureConfirmationEvidence::FreshGrant(grant(op(1), 1100)),
                    bad_policy,
                    at(1100),
                ),
                Err(AccountClosureError::InvalidPolicy)
            );
        }
        // Đồng hồ lùi trước mốc sự kiện cuối (genesis 1000).
        assert_eq!(
            close_with(&mut agg, op(1), plan_delete(), vec![conn(1)], 999),
            Err(AccountClosureError::ClockRollback)
        );
        let blockers: Vec<(AccountClosureSnapshot, AccountClosureError)> = vec![
            (
                snapshot_axes(
                    other_account(),
                    AccountState::Active,
                    AccountRestriction::None,
                    email(),
                    ActiveVaultTransferState::None,
                    Some(primary()),
                    DeviceTrustState::TrustedPrimary,
                ),
                AccountClosureError::SnapshotMismatch,
            ),
            (
                snapshot_axes(
                    account(),
                    AccountState::Inactive,
                    AccountRestriction::None,
                    email(),
                    ActiveVaultTransferState::None,
                    Some(primary()),
                    DeviceTrustState::TrustedPrimary,
                ),
                AccountClosureError::AccountNotActive,
            ),
            (
                snapshot_axes(
                    account(),
                    AccountState::Unknown,
                    AccountRestriction::None,
                    email(),
                    ActiveVaultTransferState::None,
                    Some(primary()),
                    DeviceTrustState::TrustedPrimary,
                ),
                AccountClosureError::AccountStateUnknown,
            ),
            (
                snapshot_axes(
                    account(),
                    AccountState::Active,
                    AccountRestriction::PendingEmailChangeWithoutOldEmail {
                        initiator: RestrictionInitiator::Unknown,
                    },
                    email(),
                    ActiveVaultTransferState::None,
                    Some(primary()),
                    DeviceTrustState::TrustedPrimary,
                ),
                AccountClosureError::AccountRestricted,
            ),
            (
                snapshot_axes(
                    account(),
                    AccountState::Active,
                    AccountRestriction::Unknown,
                    email(),
                    ActiveVaultTransferState::None,
                    Some(primary()),
                    DeviceTrustState::TrustedPrimary,
                ),
                AccountClosureError::RestrictionUnknown,
            ),
            (
                snapshot_axes(
                    account(),
                    AccountState::Active,
                    AccountRestriction::None,
                    email(),
                    ActiveVaultTransferState::Active,
                    Some(primary()),
                    DeviceTrustState::TrustedPrimary,
                ),
                AccountClosureError::VaultTransferActive,
            ),
            (
                snapshot_axes(
                    account(),
                    AccountState::Active,
                    AccountRestriction::None,
                    email(),
                    ActiveVaultTransferState::Unknown,
                    Some(primary()),
                    DeviceTrustState::TrustedPrimary,
                ),
                AccountClosureError::VaultTransferUnknown,
            ),
            (
                snapshot_axes(
                    account(),
                    AccountState::Active,
                    AccountRestriction::None,
                    email(),
                    ActiveVaultTransferState::None,
                    Some(secondary()),
                    DeviceTrustState::TrustedSecondary,
                ),
                AccountClosureError::DeviceNotPrimary,
            ),
            (
                snapshot_axes(
                    account(),
                    AccountState::Active,
                    AccountRestriction::None,
                    email(),
                    ActiveVaultTransferState::None,
                    None,
                    DeviceTrustState::Untrusted,
                ),
                AccountClosureError::DeviceNotTrusted,
            ),
            (
                snapshot_axes(
                    account(),
                    AccountState::Active,
                    AccountRestriction::None,
                    email(),
                    ActiveVaultTransferState::None,
                    Some(primary()),
                    DeviceTrustState::Revoked,
                ),
                AccountClosureError::DeviceUnavailable,
            ),
            (
                snapshot_axes(
                    account(),
                    AccountState::Active,
                    AccountRestriction::None,
                    email(),
                    ActiveVaultTransferState::None,
                    Some(primary()),
                    DeviceTrustState::Unknown,
                ),
                AccountClosureError::DeviceUnknown,
            ),
        ];
        for (snap, expected) in blockers {
            let mut agg = created();
            assert_eq!(
                agg.confirm_closure(
                    &snap,
                    op(1),
                    closure_id(),
                    plan_delete(),
                    vec![conn(1)],
                    ClosureConfirmationEvidence::FreshGrant(grant(op(1), 1100)),
                    policy(),
                    at(1100),
                ),
                Err(expected)
            );
            assert_eq!(agg.state(), AccountClosureState::Active);
        }
    }

    #[test]
    fn grant_binding_each_axis_before_window_and_boundaries() {
        let mismatch = AccountClosureError::GrantMismatch;
        // Sai loại thao tác / tài khoản / thiết bị / UUID.
        let grants = vec![
            grant_axes(
                op(1),
                account(),
                primary(),
                SensitiveAction::DisableBackup,
                ReauthenticationMethod::VaultPassword,
                1100,
                1200,
            ),
            grant_axes(
                op(1),
                other_account(),
                primary(),
                SensitiveAction::DeleteAccount,
                ReauthenticationMethod::VaultPassword,
                1100,
                1200,
            ),
            grant_axes(
                op(1),
                account(),
                secondary(),
                SensitiveAction::DeleteAccount,
                ReauthenticationMethod::VaultPassword,
                1100,
                1200,
            ),
            grant(op(2), 1100),
            // Grant đổi email mang nghĩa vụ + phương thức khóa khôi phục:
            // không bao giờ đóng được tài khoản.
            grant_axes(
                op(1),
                account(),
                primary(),
                SensitiveAction::ChangeEmail {
                    variant: EmailChangeVariant::WithOldEmailAccess,
                    current_email: email(),
                    new_email: other_email(),
                },
                ReauthenticationMethod::VaultPassword,
                1100,
                1200,
            ),
        ];
        for grant in grants {
            let mut agg = created();
            assert_eq!(
                agg.confirm_closure(
                    &snapshot(),
                    op(1),
                    closure_id(),
                    plan_delete(),
                    vec![conn(1)],
                    ClosureConfirmationEvidence::FreshGrant(grant),
                    policy(),
                    at(1100),
                ),
                Err(mismatch)
            );
        }
        // Gắn kết sai + cửa sổ quá dài: lỗi gắn kết trước.
        let mut agg = created();
        assert_eq!(
            agg.confirm_closure(
                &snapshot(),
                op(1),
                closure_id(),
                plan_delete(),
                vec![conn(1)],
                ClosureConfirmationEvidence::FreshGrant(grant_axes(
                    op(1),
                    other_account(),
                    primary(),
                    SensitiveAction::DeleteAccount,
                    ReauthenticationMethod::VaultPassword,
                    1100,
                    1201,
                )),
                qa_policy(100, 300, 100),
                at(1100),
            ),
            Err(mismatch)
        );
        // Độ dài cửa sổ đúng trần qua, trần + 1 quá dài (kể cả khi chứa now).
        let mut agg = created();
        assert!(matches!(
            agg.confirm_closure(
                &snapshot(),
                op(1),
                closure_id(),
                plan_delete(),
                vec![conn(1)],
                ClosureConfirmationEvidence::FreshGrant(grant_axes(
                    op(1),
                    account(),
                    primary(),
                    SensitiveAction::DeleteAccount,
                    ReauthenticationMethod::BiometricCurrentSet,
                    1100,
                    1400,
                )),
                policy(),
                at(1100),
            ),
            Ok(AccountClosureOutcome::Applied { .. })
        ));
        let mut agg = created();
        assert_eq!(
            agg.confirm_closure(
                &snapshot(),
                op(1),
                closure_id(),
                plan_delete(),
                vec![conn(1)],
                ClosureConfirmationEvidence::FreshGrant(grant_axes(
                    op(1),
                    account(),
                    primary(),
                    SensitiveAction::DeleteAccount,
                    ReauthenticationMethod::VaultPassword,
                    1100,
                    1201,
                )),
                qa_policy(100, 300, 100),
                at(1100),
            ),
            Err(AccountClosureError::GrantWindowTooLong)
        );
        // Chứa now: now == valid_until ngoài, observed tương lai ngoài,
        // observed trước mốc sự kiện cuối ngoài.
        for (observed, valid, now) in [(1100, 1200, 1200), (1150, 1250, 1100), (999, 1099, 1050)] {
            let mut agg = created();
            assert_eq!(
                agg.confirm_closure(
                    &snapshot(),
                    op(1),
                    closure_id(),
                    plan_delete(),
                    vec![conn(1)],
                    ClosureConfirmationEvidence::FreshGrant(grant_axes(
                        op(1),
                        account(),
                        primary(),
                        SensitiveAction::DeleteAccount,
                        ReauthenticationMethod::VaultPassword,
                        observed,
                        valid,
                    )),
                    policy(),
                    at(now),
                ),
                Err(AccountClosureError::GrantOutsideValidityWindow)
            );
        }
        // Deadline tràn miền thời gian fail-closed không đóng.
        let mut agg = AccountClosure::create(account(), at(i64::MAX - 2000));
        let now = i64::MAX - 1000;
        assert_eq!(
            agg.confirm_closure(
                &snapshot(),
                op(1),
                closure_id(),
                plan_delete(),
                vec![conn(1)],
                ClosureConfirmationEvidence::FreshGrant(grant_axes(
                    op(1),
                    account(),
                    primary(),
                    SensitiveAction::DeleteAccount,
                    ReauthenticationMethod::VaultPassword,
                    now,
                    now + 100,
                )),
                policy(),
                at(now),
            ),
            Err(AccountClosureError::Overflow)
        );
        assert_eq!(agg.state(), AccountClosureState::Active);
    }

    #[test]
    fn delete_flow_finish_effects_exact_and_once() {
        let mut agg = closed_delete();
        assert_eq!(
            status_of(&agg, ObligationRef::OwnedSpace(space(1))),
            ObligationStatus::PendingDeletion
        );
        let ev = evidence(&agg, op(2), delete_confirmed(), 1200);
        let outcome = agg
            .observe_obligation_outcome(ev, policy(), at(1200))
            .unwrap();
        assert_eq!(
            outcome,
            AccountClosureOutcome::Applied {
                effects: finish_effects(
                    &[conn(1)],
                    DeletionTaskOutcome::AllObligationsCompleted,
                    vec![],
                ),
            }
        );
        assert_eq!(agg.generation(), 3);
        assert!(agg.retained_connections().is_empty());
        assert!(matches!(
            agg.state(),
            AccountClosureState::Closed {
                contact_email: None,
                task: DeletionTaskState::Finished {
                    finished_at,
                    outcome: DeletionTaskOutcome::AllObligationsCompleted,
                },
                ..
            } if finished_at == at(1200)
        ));
        // Token/email kết thúc đúng một lần: lặp terminal NoChange,
        // thử lại exact AlreadyApplied, đều không hiệu ứng.
        let ev = evidence(&agg, op(3), delete_confirmed(), 1300);
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(1300)),
            Ok(AccountClosureOutcome::NoChange)
        );
        let ev = evidence(&agg, op(2), delete_confirmed(), 1300);
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(1300)),
            Ok(AccountClosureOutcome::AlreadyApplied)
        );
        assert_eq!(
            agg.observe_time(at(1100 + BACKGROUND_DELETION_RETENTION_SECS)),
            Ok(AccountClosureOutcome::NoChange)
        );
        assert_eq!(agg.generation(), 3);
    }

    #[test]
    fn transfer_full_phases_and_timeout_boundaries() {
        let transfer_deadline = 1100 + ACCOUNT_CLOSURE_TRANSFER_SECS;
        // Đủ pha: commit trước hạn -> chờ xóa nguồn -> xác nhận -> xong.
        let mut agg = closed_transfer();
        assert_eq!(
            status_of(&agg, ObligationRef::OwnedSpace(space(1))),
            ObligationStatus::PendingTransfer {
                deadline: at(transfer_deadline),
            }
        );
        // Xóa nguồn/provider xác nhận trước commit đều sai pha.
        for kind in [
            ClosureObligationEvidenceKind::SourceDeletionConfirmed { space: space(1) },
            delete_confirmed(),
            ClosureObligationEvidenceKind::TransferTimedOut { space: space(1) },
        ] {
            let ev = evidence(&agg, op(2), kind, transfer_deadline - 1);
            assert_eq!(
                agg.observe_obligation_outcome(ev, policy(), at(transfer_deadline - 1)),
                Err(AccountClosureError::InvalidPhase)
            );
        }
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::TransferCommitted { space: space(1) },
            transfer_deadline - 1,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(transfer_deadline - 1)),
            Ok(AccountClosureOutcome::Applied { effects: vec![] })
        );
        assert_eq!(
            status_of(&agg, ObligationRef::OwnedSpace(space(1))),
            ObligationStatus::PendingSourceDeletion
        );
        // Provider xác nhận không thay xóa nguồn.
        let ev = evidence(&agg, op(3), delete_confirmed(), transfer_deadline);
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(transfer_deadline)),
            Err(AccountClosureError::InvalidPhase)
        );
        let ev = evidence(
            &agg,
            op(3),
            ClosureObligationEvidenceKind::SourceDeletionConfirmed { space: space(1) },
            transfer_deadline,
        );
        let outcome = agg
            .observe_obligation_outcome(ev, policy(), at(transfer_deadline))
            .unwrap();
        assert_eq!(
            outcome,
            AccountClosureOutcome::Applied {
                effects: finish_effects(
                    &[conn(1)],
                    DeletionTaskOutcome::AllObligationsCompleted,
                    vec![],
                ),
            }
        );
        assert_eq!(
            status_of(&agg, ObligationRef::OwnedSpace(space(1))),
            ObligationStatus::Completed(ObligationCompletedKind::Transferred)
        );
        // Timeout: tại deadline commit sai pha, timeout sang xóa cùng
        // tác vụ 30 ngày rồi provider xác nhận hoàn tất Deleted.
        let mut agg = closed_transfer();
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::TransferCommitted { space: space(1) },
            transfer_deadline,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(transfer_deadline)),
            Err(AccountClosureError::InvalidPhase)
        );
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::TransferTimedOut { space: space(1) },
            transfer_deadline,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(transfer_deadline)),
            Ok(AccountClosureOutcome::Applied { effects: vec![] })
        );
        assert_eq!(
            status_of(&agg, ObligationRef::OwnedSpace(space(1))),
            ObligationStatus::PendingDeletion
        );
        assert_eq!(agg.retained_connections(), [conn(1)]);
        let ev = evidence(&agg, op(3), delete_confirmed(), transfer_deadline + 100);
        assert!(matches!(
            agg.observe_obligation_outcome(ev, policy(), at(transfer_deadline + 100)),
            Ok(AccountClosureOutcome::Applied { .. })
        ));
        assert_eq!(
            status_of(&agg, ObligationRef::OwnedSpace(space(1))),
            ObligationStatus::Completed(ObligationCompletedKind::Deleted)
        );
    }

    #[test]
    fn revoked_one_and_two_connections() {
        // Hai kết nối: thu hồi một, tác vụ tiếp tục, token kết nối đó
        // hủy ngay; kết nối còn lại xong thì kết thúc undeleted exact.
        let mut agg = created();
        close_with(
            &mut agg,
            op(1),
            vec![
                PlanItem::OwnedSpaceDelete {
                    space: space(1),
                    connection: conn(1),
                },
                PlanItem::OwnedSpaceDelete {
                    space: space(2),
                    connection: conn(2),
                },
                backup(BackupDisposition::NoBackup),
            ],
            vec![conn(1), conn(2)],
            1100,
        )
        .unwrap();
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::AuthorizationRevoked {
                connection: conn(1),
            },
            1200,
        );
        assert_eq!(
            agg.observe_authorization_revoked(ev, policy(), at(1200)),
            Ok(AccountClosureOutcome::Applied {
                effects: vec![AccountClosureEffect::DestroyStoredRefreshToken {
                    connection: conn(1),
                }],
            })
        );
        assert_eq!(
            status_of(&agg, ObligationRef::OwnedSpace(space(1))),
            ObligationStatus::FailedUndeleted(ObligationFailedKind::AuthorizationRevoked)
        );
        assert_eq!(agg.retained_connections(), [conn(2)]);
        // Thu hồi lại kết nối đã terminal: NoChange không tăng generation.
        let generation = agg.generation();
        let ev = evidence(
            &agg,
            op(3),
            ClosureObligationEvidenceKind::AuthorizationRevoked {
                connection: conn(1),
            },
            1250,
        );
        assert_eq!(
            agg.observe_authorization_revoked(ev, policy(), at(1250)),
            Ok(AccountClosureOutcome::NoChange)
        );
        assert_eq!(agg.generation(), generation);
        let ev = evidence(
            &agg,
            op(4),
            ClosureObligationEvidenceKind::ProviderDeletionConfirmed {
                target: ObligationRef::OwnedSpace(space(2)),
            },
            1300,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(1300)),
            Ok(AccountClosureOutcome::Applied {
                effects: finish_effects(
                    &[conn(2)],
                    DeletionTaskOutcome::SomeObjectsUndeleted,
                    vec![ObligationRef::OwnedSpace(space(1))],
                ),
            })
        );
        // Một kết nối: thu hồi kết thúc ngay, không báo xóa hoàn tất.
        let mut agg = closed_delete();
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::AuthorizationRevoked {
                connection: conn(1),
            },
            1200,
        );
        assert_eq!(
            agg.observe_authorization_revoked(ev, policy(), at(1200)),
            Ok(AccountClosureOutcome::Applied {
                effects: finish_effects(
                    &[conn(1)],
                    DeletionTaskOutcome::SomeObjectsUndeleted,
                    vec![ObligationRef::OwnedSpace(space(1))],
                ),
            })
        );
        // Kết nối ngoài kế hoạch: bằng chứng lệch gắn kết.
        let mut agg = closed_delete();
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::AuthorizationRevoked {
                connection: conn(9),
            },
            1200,
        );
        assert_eq!(
            agg.observe_authorization_revoked(ev, policy(), at(1200)),
            Err(AccountClosureError::EvidenceMismatch)
        );
        // Sai đường: kết cục trình cho revoked và ngược lại.
        let ev = evidence(&agg, op(2), delete_confirmed(), 1200);
        assert_eq!(
            agg.observe_authorization_revoked(ev, policy(), at(1200)),
            Err(AccountClosureError::EvidenceMismatch)
        );
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::AuthorizationRevoked {
                connection: conn(1),
            },
            1200,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(1200)),
            Err(AccountClosureError::EvidenceMismatch)
        );
    }

    #[test]
    fn expiry_mixed_deadline_boundaries_and_result_email() {
        let deadline = 1100 + BACKGROUND_DELETION_RETENTION_SECS;
        let mut agg = created();
        close_with(
            &mut agg,
            op(1),
            vec![
                PlanItem::OwnedSpaceDelete {
                    space: space(1),
                    connection: conn(1),
                },
                PlanItem::OwnedSpaceTransfer {
                    space: space(2),
                    connection: conn(2),
                    transfer_id: transfer(1),
                },
                PlanItem::JoinedSpaceDeparture {
                    space: space(3),
                    choice: LeaveChoice::KeepItems,
                },
                backup(BackupDisposition::DeleteViaServer {
                    connection: conn(1),
                }),
            ],
            vec![conn(1), conn(2)],
            1100,
        )
        .unwrap();
        // Một nghĩa vụ xong trước hạn; còn lại hết hạn hỗn hợp.
        let ev = evidence(&agg, op(2), delete_confirmed(), 1200);
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(1200)),
            Ok(AccountClosureOutcome::Applied { effects: vec![] })
        );
        assert_eq!(agg.retained_connections(), [conn(1), conn(2)]);
        assert_eq!(
            agg.observe_time(at(deadline - 1)),
            Ok(AccountClosureOutcome::NoChange)
        );
        // Bằng chứng kết cục tại deadline bị từ chối; chỉ observe_time
        // kết thúc, không giữ token/email quá 30 ngày.
        let ev = evidence(
            &agg,
            op(3),
            ClosureObligationEvidenceKind::ProviderDeletionConfirmed {
                target: ObligationRef::Backup,
            },
            deadline,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(deadline)),
            Err(AccountClosureError::InvalidPhase)
        );
        assert_eq!(
            agg.observe_time(at(deadline)),
            Ok(AccountClosureOutcome::Applied {
                effects: finish_effects(
                    &[conn(1), conn(2)],
                    DeletionTaskOutcome::SomeObjectsUndeleted,
                    vec![ObligationRef::OwnedSpace(space(2)), ObligationRef::Backup],
                ),
            })
        );
        assert_eq!(
            status_of(&agg, ObligationRef::OwnedSpace(space(1))),
            ObligationStatus::Completed(ObligationCompletedKind::Deleted)
        );
        assert_eq!(
            status_of(&agg, ObligationRef::OwnedSpace(space(2))),
            ObligationStatus::FailedUndeleted(ObligationFailedKind::DeadlineExpired)
        );
        assert!(agg.retained_connections().is_empty());
        assert!(matches!(
            agg.state(),
            AccountClosureState::Closed {
                contact_email: None,
                task: DeletionTaskState::Finished { .. },
                ..
            }
        ));
        assert_eq!(
            agg.observe_time(at(deadline + 100)),
            Ok(AccountClosureOutcome::NoChange)
        );
        // Đồng hồ lùi ở observe_time.
        assert_eq!(
            agg.observe_time(at(1000)),
            Err(AccountClosureError::ClockRollback)
        );
    }

    #[test]
    fn idempotency_confirm_exact_retry_conflicts_and_second_closure() {
        let mut agg = closed_delete();
        // Thử lại exact chỉ ExactRetry không grant.
        assert_eq!(
            agg.confirm_closure(
                &snapshot(),
                op(1),
                closure_id(),
                plan_delete(),
                vec![conn(1)],
                ClosureConfirmationEvidence::ExactRetry,
                policy(),
                at(1200),
            ),
            Ok(AccountClosureOutcome::AlreadyApplied)
        );
        assert_eq!(agg.generation(), 2);
        // Xung đột từng trục cùng định danh: closure/kế hoạch/kết nối/
        // email liên hệ/thiết bị/phương thức.
        let conflict = AccountClosureError::OperationConflict;
        assert_eq!(
            agg.confirm_closure(
                &snapshot(),
                op(1),
                id(401, AccountClosureId::from_uuid),
                plan_delete(),
                vec![conn(1)],
                ClosureConfirmationEvidence::ExactRetry,
                policy(),
                at(1200),
            ),
            Err(conflict)
        );
        assert_eq!(
            agg.confirm_closure(
                &snapshot(),
                op(1),
                closure_id(),
                vec![backup(BackupDisposition::NoBackup)],
                vec![],
                ClosureConfirmationEvidence::ExactRetry,
                policy(),
                at(1200),
            ),
            Err(conflict)
        );
        assert_eq!(
            agg.confirm_closure(
                &snapshot(),
                op(1),
                closure_id(),
                plan_delete(),
                vec![conn(1), conn(2)],
                ClosureConfirmationEvidence::ExactRetry,
                policy(),
                at(1200),
            ),
            Err(conflict)
        );
        let other_contact = snapshot_axes(
            account(),
            AccountState::Active,
            AccountRestriction::None,
            other_email(),
            ActiveVaultTransferState::None,
            Some(primary()),
            DeviceTrustState::TrustedPrimary,
        );
        assert_eq!(
            agg.confirm_closure(
                &other_contact,
                op(1),
                closure_id(),
                plan_delete(),
                vec![conn(1)],
                ClosureConfirmationEvidence::ExactRetry,
                policy(),
                at(1200),
            ),
            Err(conflict)
        );
        for grant in [
            grant_axes(
                op(1),
                account(),
                secondary(),
                SensitiveAction::DeleteAccount,
                ReauthenticationMethod::VaultPassword,
                1200,
                1300,
            ),
            grant_axes(
                op(1),
                account(),
                primary(),
                SensitiveAction::DeleteAccount,
                ReauthenticationMethod::BiometricCurrentSet,
                1200,
                1300,
            ),
        ] {
            assert_eq!(
                agg.confirm_closure(
                    &snapshot(),
                    op(1),
                    closure_id(),
                    plan_delete(),
                    vec![conn(1)],
                    ClosureConfirmationEvidence::FreshGrant(grant),
                    policy(),
                    at(1200),
                ),
                Err(conflict)
            );
        }
        // Grant tươi đúng mọi trục sau Closed vẫn từ chối (chỉ ExactRetry
        // mới thử lại được); đóng lần hai định danh mới cũng từ chối.
        assert_eq!(
            close_with(&mut agg, op(1), plan_delete(), vec![conn(1)], 1200),
            Err(AccountClosureError::InvalidPhase)
        );
        assert_eq!(
            close_with(&mut agg, op(9), plan_delete(), vec![conn(1)], 1200),
            Err(AccountClosureError::InvalidPhase)
        );
        // ExactRetry định danh mới / trên Active không phải đường dò.
        assert_eq!(
            agg.confirm_closure(
                &snapshot(),
                op(9),
                closure_id(),
                plan_delete(),
                vec![conn(1)],
                ClosureConfirmationEvidence::ExactRetry,
                policy(),
                at(1200),
            ),
            Err(AccountClosureError::GrantMismatch)
        );
        let mut active = created();
        assert_eq!(
            active.confirm_closure(
                &snapshot(),
                op(1),
                closure_id(),
                plan_delete(),
                vec![conn(1)],
                ClosureConfirmationEvidence::ExactRetry,
                policy(),
                at(1100),
            ),
            Err(AccountClosureError::GrantMismatch)
        );
    }

    #[test]
    fn observe_idempotency_conflict_replay_and_transplant() {
        let mut agg = created();
        close_with(
            &mut agg,
            op(1),
            vec![
                PlanItem::OwnedSpaceDelete {
                    space: space(1),
                    connection: conn(1),
                },
                PlanItem::OwnedSpaceDelete {
                    space: space(2),
                    connection: conn(1),
                },
                backup(BackupDisposition::NoBackup),
            ],
            vec![conn(1)],
            1100,
        )
        .unwrap();
        let ev = evidence(&agg, op(2), delete_confirmed(), 1200);
        assert!(matches!(
            agg.observe_obligation_outcome(ev, policy(), at(1200)),
            Ok(AccountClosureOutcome::Applied { .. })
        ));
        // Thử lại exact bằng chứng tươi generation hiện tại.
        let ev = evidence(&agg, op(2), delete_confirmed(), 1250);
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(1250)),
            Ok(AccountClosureOutcome::AlreadyApplied)
        );
        // Cùng định danh khác đích/loại: xung đột.
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::ProviderDeletionConfirmed {
                target: ObligationRef::OwnedSpace(space(2)),
            },
            1250,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(1250)),
            Err(AccountClosureError::OperationConflict)
        );
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::AuthorizationRevoked {
                connection: conn(1),
            },
            1250,
        );
        assert_eq!(
            agg.observe_authorization_revoked(ev, policy(), at(1250)),
            Err(AccountClosureError::OperationConflict)
        );
        // Phát lại bằng chứng cũ generation lệch / transplant tài khoản,
        // closure, space khác: gắn kết lệch.
        let stale = evidence_axes(
            account(),
            closure_id(),
            op(3),
            2,
            delete_confirmed(),
            1250,
            1350,
        );
        assert_eq!(
            agg.observe_obligation_outcome(stale, policy(), at(1250)),
            Err(AccountClosureError::EvidenceMismatch)
        );
        for ev in [
            evidence_axes(
                other_account(),
                closure_id(),
                op(3),
                agg.generation(),
                delete_confirmed(),
                1250,
                1350,
            ),
            evidence_axes(
                account(),
                id(401, AccountClosureId::from_uuid),
                op(3),
                agg.generation(),
                delete_confirmed(),
                1250,
                1350,
            ),
            evidence(
                &agg,
                op(3),
                ClosureObligationEvidenceKind::ProviderDeletionConfirmed {
                    target: ObligationRef::OwnedSpace(space(9)),
                },
                1250,
            ),
        ] {
            assert_eq!(
                agg.observe_obligation_outcome(ev, policy(), at(1250)),
                Err(AccountClosureError::EvidenceMismatch)
            );
        }
        // Cửa sổ bằng chứng: quá trần trước chứa now; biên đúng trần qua.
        let ev = evidence_axes(
            account(),
            closure_id(),
            op(3),
            agg.generation(),
            ClosureObligationEvidenceKind::ProviderDeletionConfirmed {
                target: ObligationRef::OwnedSpace(space(2)),
            },
            1250,
            1551,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(1250)),
            Err(AccountClosureError::EvidenceWindowTooLong)
        );
        let ev = evidence_axes(
            account(),
            closure_id(),
            op(3),
            agg.generation(),
            ClosureObligationEvidenceKind::ProviderDeletionConfirmed {
                target: ObligationRef::OwnedSpace(space(2)),
            },
            1250,
            1550,
        );
        assert!(matches!(
            agg.observe_obligation_outcome(ev, policy(), at(1250)),
            Ok(AccountClosureOutcome::Applied { .. })
        ));
    }

    #[test]
    fn check_order_policy_clock_plan_conflict_snapshot_binding_window_phase() {
        // Chính sách trước đồng hồ/kế hoạch.
        let mut agg = created();
        assert_eq!(
            agg.confirm_closure(
                &snapshot(),
                op(1),
                closure_id(),
                vec![],
                vec![],
                ClosureConfirmationEvidence::ExactRetry,
                AccountClosurePolicy {
                    max_plan_items: 0,
                    ..policy()
                },
                at(999),
            ),
            Err(AccountClosureError::InvalidPolicy)
        );
        // Đồng hồ trước kế hoạch.
        assert_eq!(
            agg.confirm_closure(
                &snapshot(),
                op(1),
                closure_id(),
                vec![],
                vec![],
                ClosureConfirmationEvidence::ExactRetry,
                policy(),
                at(999),
            ),
            Err(AccountClosureError::ClockRollback)
        );
        // Kế hoạch trước xung đột fingerprint.
        let mut agg = closed_delete();
        assert_eq!(
            agg.confirm_closure(
                &snapshot(),
                op(1),
                closure_id(),
                vec![],
                vec![],
                ClosureConfirmationEvidence::ExactRetry,
                policy(),
                at(1200),
            ),
            Err(AccountClosureError::InvalidPlan)
        );
        // Xung đột trước ảnh chụp lệch tài khoản.
        let wrong_account = snapshot_axes(
            other_account(),
            AccountState::Active,
            AccountRestriction::None,
            email(),
            ActiveVaultTransferState::None,
            Some(primary()),
            DeviceTrustState::TrustedPrimary,
        );
        assert_eq!(
            agg.confirm_closure(
                &wrong_account,
                op(1),
                closure_id(),
                vec![backup(BackupDisposition::Keep)],
                vec![],
                ClosureConfirmationEvidence::ExactRetry,
                policy(),
                at(1200),
            ),
            Err(AccountClosureError::OperationConflict)
        );
        // Chặn snapshot trước gắn kết grant; gắn kết trước cửa sổ; độ
        // dài cửa sổ trước chứa now (đã khóa ở test grant).
        let mut agg = created();
        let restricted = snapshot_axes(
            account(),
            AccountState::Active,
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Unknown,
            },
            email(),
            ActiveVaultTransferState::None,
            Some(primary()),
            DeviceTrustState::TrustedPrimary,
        );
        assert_eq!(
            agg.confirm_closure(
                &restricted,
                op(1),
                closure_id(),
                plan_delete(),
                vec![conn(1)],
                ClosureConfirmationEvidence::FreshGrant(grant_axes(
                    op(1),
                    other_account(),
                    primary(),
                    SensitiveAction::DeleteAccount,
                    ReauthenticationMethod::VaultPassword,
                    1100,
                    1200,
                )),
                policy(),
                at(1100),
            ),
            Err(AccountClosureError::AccountRestricted)
        );
        // Pha `Closed` cuối cùng khi đóng lần hai bằng grant tươi:
        // chặn ảnh chụp, thiết bị, gắn kết grant và cửa sổ đều báo
        // trước `InvalidPhase`; mọi trục đúng mới tới pha.
        let mut agg = closed_delete();
        assert_eq!(
            agg.confirm_closure(
                &restricted,
                op(9),
                closure_id(),
                plan_delete(),
                vec![conn(1)],
                ClosureConfirmationEvidence::FreshGrant(grant(op(9), 1200)),
                policy(),
                at(1200),
            ),
            Err(AccountClosureError::AccountRestricted)
        );
        let secondary_snapshot = snapshot_axes(
            account(),
            AccountState::Active,
            AccountRestriction::None,
            email(),
            ActiveVaultTransferState::None,
            Some(secondary()),
            DeviceTrustState::TrustedSecondary,
        );
        assert_eq!(
            agg.confirm_closure(
                &secondary_snapshot,
                op(9),
                closure_id(),
                plan_delete(),
                vec![conn(1)],
                ClosureConfirmationEvidence::FreshGrant(grant(op(9), 1200)),
                policy(),
                at(1200),
            ),
            Err(AccountClosureError::DeviceNotPrimary)
        );
        assert_eq!(
            agg.confirm_closure(
                &snapshot(),
                op(9),
                closure_id(),
                plan_delete(),
                vec![conn(1)],
                ClosureConfirmationEvidence::FreshGrant(grant_axes(
                    op(9),
                    other_account(),
                    primary(),
                    SensitiveAction::DeleteAccount,
                    ReauthenticationMethod::VaultPassword,
                    1200,
                    1300,
                )),
                policy(),
                at(1200),
            ),
            Err(AccountClosureError::GrantMismatch)
        );
        assert_eq!(
            agg.confirm_closure(
                &snapshot(),
                op(9),
                closure_id(),
                plan_delete(),
                vec![conn(1)],
                ClosureConfirmationEvidence::FreshGrant(grant_axes(
                    op(9),
                    account(),
                    primary(),
                    SensitiveAction::DeleteAccount,
                    ReauthenticationMethod::VaultPassword,
                    1100,
                    1200,
                )),
                policy(),
                at(1200),
            ),
            Err(AccountClosureError::GrantOutsideValidityWindow)
        );
        assert_eq!(
            close_with(&mut agg, op(9), plan_delete(), vec![conn(1)], 1200),
            Err(AccountClosureError::InvalidPhase)
        );
        assert_eq!(agg.generation(), 2);
    }

    #[test]
    fn generation_max_overflow_fail_closed() {
        let mut agg = closed_delete();
        agg.generation = u64::MAX;
        let ev = evidence(&agg, op(2), delete_confirmed(), 1200);
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(1200)),
            Err(AccountClosureError::Overflow)
        );
        assert_eq!(
            status_of(&agg, ObligationRef::OwnedSpace(space(1))),
            ObligationStatus::PendingDeletion
        );
        assert_eq!(
            agg.observe_time(at(1100 + BACKGROUND_DELETION_RETENTION_SECS)),
            Err(AccountClosureError::Overflow)
        );
        assert_eq!(agg.generation(), u64::MAX);
    }

    #[test]
    fn rehydrate_roundtrip_each_phase_and_binding_axes() {
        // Active / Pending / NotRequired / Finished đủ / Finished undeleted
        // / Finished hết hạn.
        let mut aggregates = vec![created(), closed_delete()];
        let mut not_required = created();
        close_with(
            &mut not_required,
            op(1),
            vec![backup(BackupDisposition::Keep)],
            vec![],
            1100,
        )
        .unwrap();
        aggregates.push(not_required);
        let mut finished = closed_delete();
        let ev = evidence(&finished, op(2), delete_confirmed(), 1200);
        finished
            .observe_obligation_outcome(ev, policy(), at(1200))
            .unwrap();
        aggregates.push(finished);
        let mut undeleted = closed_delete();
        let ev = evidence(
            &undeleted,
            op(2),
            ClosureObligationEvidenceKind::AuthorizationRevoked {
                connection: conn(1),
            },
            1200,
        );
        undeleted
            .observe_authorization_revoked(ev, policy(), at(1200))
            .unwrap();
        aggregates.push(undeleted);
        let mut expired = closed_delete();
        expired
            .observe_time(at(1100 + BACKGROUND_DELETION_RETENTION_SECS))
            .unwrap();
        aggregates.push(expired);
        for agg in &aggregates {
            let restored = AccountClosure::rehydrate(agg.to_record(), &binding(agg)).unwrap();
            assert_eq!(restored.state(), agg.state());
            assert_eq!(restored.generation(), agg.generation());
            assert_eq!(restored.obligations().len(), agg.obligations().len());
            assert_eq!(restored.retained_connections(), agg.retained_connections());
        }
        // Hàng rào lệch từng trục: SnapshotMismatch.
        let agg = closed_delete();
        for bad in [
            ExpectedAccountClosureBinding {
                account_id: other_account(),
                ..binding(&agg)
            },
            ExpectedAccountClosureBinding {
                generation: agg.generation() + 1,
                ..binding(&agg)
            },
            ExpectedAccountClosureBinding {
                closure_id: Some(id(401, AccountClosureId::from_uuid)),
                ..binding(&agg)
            },
            ExpectedAccountClosureBinding {
                contact_email: Some(other_email()),
                ..binding(&agg)
            },
            ExpectedAccountClosureBinding {
                contact_email: None,
                ..binding(&agg)
            },
        ] {
            assert_eq!(
                AccountClosure::rehydrate(agg.to_record(), &bad).err(),
                Some(AccountClosureError::SnapshotMismatch)
            );
        }
    }

    #[test]
    fn rehydrate_corrupt_record_each_axis() {
        let invalid = Some(AccountClosureError::InvalidRecord);
        // generation 0.
        let agg = created();
        let mut record = agg.to_record();
        record.generation = 0;
        let mut bad_binding = binding(&agg);
        bad_binding.generation = 0;
        assert_eq!(
            AccountClosure::rehydrate(record, &bad_binding).err(),
            invalid
        );
        // Active mang closure/kế hoạch.
        let mut record = agg.to_record();
        record.closure_id = Some(closure_id());
        let mut bad_binding = binding(&agg);
        bad_binding.closure_id = Some(closure_id());
        assert_eq!(
            AccountClosure::rehydrate(record, &bad_binding).err(),
            invalid
        );
        // Closed thiếu closure / closed_at / deadline lệch 30 ngày.
        let agg = closed_delete();
        let mut record = agg.to_record();
        record.closure_id = None;
        let mut bad_binding = binding(&agg);
        bad_binding.closure_id = None;
        assert_eq!(
            AccountClosure::rehydrate(record, &bad_binding).err(),
            invalid
        );
        let mut record = agg.to_record();
        record.closed_at = None;
        assert_eq!(
            AccountClosure::rehydrate(record, &binding(&agg)).err(),
            invalid
        );
        let mut record = agg.to_record();
        record.deletion_deadline = Some(at(1100 + BACKGROUND_DELETION_RETENTION_SECS + 1));
        assert_eq!(
            AccountClosure::rehydrate(record, &binding(&agg)).err(),
            invalid
        );
        // Sao lưu != 1 (bỏ hạng mục sao lưu) / trùng space / trùng kết nối.
        let mut record = agg.to_record();
        record
            .obligations
            .retain(|o| !matches!(o.item, PlanItem::Backup { .. }));
        assert_eq!(
            AccountClosure::rehydrate(record, &binding(&agg)).err(),
            invalid
        );
        let mut record = agg.to_record();
        record.obligations.insert(
            1,
            ClosureObligationRecord {
                item: PlanItem::JoinedSpaceDeparture {
                    space: space(1),
                    choice: LeaveChoice::KeepItems,
                },
                status: ObligationStatus::Completed(ObligationCompletedKind::Departed),
            },
        );
        assert_eq!(
            AccountClosure::rehydrate(record, &binding(&agg)).err(),
            invalid
        );
        let mut record = agg.to_record();
        record.connections.push(conn(1));
        assert_eq!(
            AccountClosure::rehydrate(record, &binding(&agg)).err(),
            invalid
        );
        // Pending thiếu email / retained lệch / thao tác cuối trống.
        let mut record = agg.to_record();
        record.contact_email = None;
        let mut bad_binding = binding(&agg);
        bad_binding.contact_email = None;
        assert_eq!(
            AccountClosure::rehydrate(record, &bad_binding).err(),
            invalid
        );
        let mut record = agg.to_record();
        record.retained_connections.clear();
        assert_eq!(
            AccountClosure::rehydrate(record, &binding(&agg)).err(),
            invalid
        );
        let mut record = agg.to_record();
        record.last_operation = None;
        assert_eq!(
            AccountClosure::rehydrate(record, &binding(&agg)).err(),
            invalid
        );
        // Fingerprint lệch trục kế hoạch / resulting generation nâng
        // generation bản ghi không lách được.
        let mut record = agg.to_record();
        if let Some(last) = &mut record.last_operation
            && let AccountClosureOperationFingerprint::ConfirmClosure { plan, .. } =
                &mut last.fingerprint
        {
            plan[0] = PlanItem::OwnedSpaceDelete {
                space: space(9),
                connection: conn(1),
            };
        }
        assert_eq!(
            AccountClosure::rehydrate(record, &binding(&agg)).err(),
            invalid
        );
        let mut record = agg.to_record();
        record.generation = 10;
        let mut bad_binding = binding(&agg);
        bad_binding.generation = 10;
        assert_eq!(
            AccountClosure::rehydrate(record, &bad_binding).err(),
            invalid
        );
        // Finished còn pending / còn email liên hệ.
        let mut finished = closed_delete();
        let ev = evidence(&finished, op(2), delete_confirmed(), 1200);
        finished
            .observe_obligation_outcome(ev, policy(), at(1200))
            .unwrap();
        let mut record = finished.to_record();
        record.obligations[0].status = ObligationStatus::PendingDeletion;
        assert_eq!(
            AccountClosure::rehydrate(record, &binding(&finished)).err(),
            invalid
        );
        let mut record = finished.to_record();
        record.contact_email = Some(email());
        let mut bad_binding = binding(&finished);
        bad_binding.contact_email = Some(email());
        assert_eq!(
            AccountClosure::rehydrate(record, &bad_binding).err(),
            invalid
        );
        // Hạn chuyển lệch đóng + 7 ngày / trạng thái không tương thích.
        let agg = closed_transfer();
        let mut record = agg.to_record();
        record.obligations[0].status = ObligationStatus::PendingTransfer {
            deadline: at(1100 + ACCOUNT_CLOSURE_TRANSFER_SECS + 1),
        };
        assert_eq!(
            AccountClosure::rehydrate(record, &binding(&agg)).err(),
            invalid
        );
        let mut record = agg.to_record();
        record.obligations[0].status = ObligationStatus::Completed(ObligationCompletedKind::Kept);
        assert_eq!(
            AccountClosure::rehydrate(record, &binding(&agg)).err(),
            invalid
        );
    }

    #[test]
    fn rehydrate_corrupt_impossible_last_operation_states() {
        let invalid = Some(AccountClosureError::InvalidRecord);
        // Generation 2 fingerprint đóng mà nghĩa vụ đã Deleted và tác
        // vụ Finished: đóng chưa kịp có mutation kết cục nào.
        let agg = closed_delete();
        let mut record = agg.to_record();
        record.obligations[0].status =
            ObligationStatus::Completed(ObligationCompletedKind::Deleted);
        record.task_kind = DeletionTaskKind::Finished;
        record.finished_at = Some(at(1100));
        record.task_outcome = Some(DeletionTaskOutcome::AllObligationsCompleted);
        record.contact_email = None;
        record.retained_connections.clear();
        let mut bad_binding = binding(&agg);
        bad_binding.contact_email = None;
        assert_eq!(
            AccountClosure::rehydrate(record, &bad_binding).err(),
            invalid
        );
        // Generation 2 trạng thái lệch ban đầu dù tác vụ còn Pending
        // nhờ nghĩa vụ sao lưu chờ.
        let mut agg = created();
        close_with(
            &mut agg,
            op(1),
            vec![
                PlanItem::OwnedSpaceDelete {
                    space: space(1),
                    connection: conn(1),
                },
                backup(BackupDisposition::DeleteViaServer {
                    connection: conn(2),
                }),
            ],
            vec![conn(1), conn(2)],
            1100,
        )
        .unwrap();
        let mut record = agg.to_record();
        record.obligations[0].status =
            ObligationStatus::Completed(ObligationCompletedKind::Deleted);
        record.retained_connections = vec![conn(2)];
        assert_eq!(
            AccountClosure::rehydrate(record, &binding(&agg)).err(),
            invalid
        );
        // Generation 2 không nghĩa vụ chờ ban đầu mà tác vụ Finished
        // thay vì NotRequired.
        let mut agg = created();
        close_with(
            &mut agg,
            op(1),
            vec![backup(BackupDisposition::Keep)],
            vec![],
            1100,
        )
        .unwrap();
        let mut record = agg.to_record();
        record.task_kind = DeletionTaskKind::Finished;
        record.finished_at = Some(at(1100));
        record.task_outcome = Some(DeletionTaskOutcome::AllObligationsCompleted);
        assert_eq!(
            AccountClosure::rehydrate(record, &binding(&agg)).err(),
            invalid
        );
        // Pending mang DeadlineExpired cạnh nghĩa vụ còn chờ, thao tác
        // cuối là quan sát kết cục: hết hạn chỉ kết thúc observe_time
        // thao tác cuối trống.
        let mut agg = created();
        close_with(
            &mut agg,
            op(1),
            vec![
                PlanItem::OwnedSpaceDelete {
                    space: space(1),
                    connection: conn(1),
                },
                PlanItem::OwnedSpaceDelete {
                    space: space(2),
                    connection: conn(1),
                },
                PlanItem::OwnedSpaceDelete {
                    space: space(3),
                    connection: conn(1),
                },
                backup(BackupDisposition::NoBackup),
            ],
            vec![conn(1)],
            1100,
        )
        .unwrap();
        let ev = evidence(&agg, op(2), delete_confirmed(), 1200);
        agg.observe_obligation_outcome(ev, policy(), at(1200))
            .unwrap();
        let mut record = agg.to_record();
        record.obligations[1].status =
            ObligationStatus::FailedUndeleted(ObligationFailedKind::DeadlineExpired);
        assert_eq!(
            AccountClosure::rehydrate(record, &binding(&agg)).err(),
            invalid
        );
        // Finished quan sát kết cục: finished_at lệch mốc mutation
        // cuối, hoặc tại deadline mà không dấu vết DeadlineExpired.
        let mut finished = closed_delete();
        let ev = evidence(&finished, op(2), delete_confirmed(), 1200);
        finished
            .observe_obligation_outcome(ev, policy(), at(1200))
            .unwrap();
        let mut record = finished.to_record();
        record.finished_at = Some(at(1150));
        assert_eq!(
            AccountClosure::rehydrate(record, &binding(&finished)).err(),
            invalid
        );
        let deadline = at(1100 + BACKGROUND_DELETION_RETENTION_SECS);
        let mut record = finished.to_record();
        record.finished_at = Some(deadline);
        record.last_event_at = deadline;
        record.last_operation.as_mut().unwrap().recorded_at = deadline;
        assert_eq!(
            AccountClosure::rehydrate(record, &binding(&finished)).err(),
            invalid
        );
        // Thu hồi ủy quyền mà nghĩa vụ cùng kết nối còn chờ.
        let mut agg = created();
        close_with(
            &mut agg,
            op(1),
            vec![
                PlanItem::OwnedSpaceDelete {
                    space: space(1),
                    connection: conn(1),
                },
                PlanItem::OwnedSpaceDelete {
                    space: space(2),
                    connection: conn(1),
                },
                backup(BackupDisposition::NoBackup),
            ],
            vec![conn(1)],
            1100,
        )
        .unwrap();
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::AuthorizationRevoked {
                connection: conn(1),
            },
            1200,
        );
        agg.observe_authorization_revoked(ev, policy(), at(1200))
            .unwrap();
        let mut record = agg.to_record();
        record.obligations[1].status = ObligationStatus::PendingDeletion;
        record.task_kind = DeletionTaskKind::Pending;
        record.finished_at = None;
        record.task_outcome = None;
        record.contact_email = Some(email());
        record.retained_connections = vec![conn(1)];
        let mut bad_binding = binding(&agg);
        bad_binding.contact_email = Some(email());
        assert_eq!(
            AccountClosure::rehydrate(record, &bad_binding).err(),
            invalid
        );
        // TransferCommitted mà đích đã Completed: hoàn tất cần thêm
        // mutation xóa nguồn sau đó.
        let mut agg = closed_transfer();
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::TransferCommitted { space: space(1) },
            1200,
        );
        agg.observe_obligation_outcome(ev, policy(), at(1200))
            .unwrap();
        let mut record = agg.to_record();
        record.obligations[0].status =
            ObligationStatus::Completed(ObligationCompletedKind::Transferred);
        record.task_kind = DeletionTaskKind::Finished;
        record.finished_at = Some(at(1200));
        record.task_outcome = Some(DeletionTaskOutcome::AllObligationsCompleted);
        record.contact_email = None;
        record.retained_connections.clear();
        let mut bad_binding = binding(&agg);
        bad_binding.contact_email = None;
        assert_eq!(
            AccountClosure::rehydrate(record, &bad_binding).err(),
            invalid
        );
        // TransferTimedOut mà đích đã Deleted/Failed: cả hai cần thêm
        // mutation sau timeout.
        for (status, outcome) in [
            (
                ObligationStatus::Completed(ObligationCompletedKind::Deleted),
                DeletionTaskOutcome::AllObligationsCompleted,
            ),
            (
                ObligationStatus::FailedUndeleted(ObligationFailedKind::AuthorizationRevoked),
                DeletionTaskOutcome::SomeObjectsUndeleted,
            ),
        ] {
            let mut agg = closed_transfer();
            let timeout_at = 1100 + ACCOUNT_CLOSURE_TRANSFER_SECS;
            let ev = evidence(
                &agg,
                op(2),
                ClosureObligationEvidenceKind::TransferTimedOut { space: space(1) },
                timeout_at,
            );
            agg.observe_obligation_outcome(ev, policy(), at(timeout_at))
                .unwrap();
            let mut record = agg.to_record();
            record.obligations[0].status = status;
            record.task_kind = DeletionTaskKind::Finished;
            record.finished_at = Some(at(timeout_at));
            record.task_outcome = Some(outcome);
            record.contact_email = None;
            record.retained_connections.clear();
            let mut bad_binding = binding(&agg);
            bad_binding.contact_email = None;
            assert_eq!(
                AccountClosure::rehydrate(record, &bad_binding).err(),
                invalid
            );
        }
    }

    #[test]
    fn debug_redacted_exact_and_public_code_unique() {
        let agg = closed_delete();
        assert_eq!(format!("{agg:?}"), "AccountClosure(generation=2)");
        assert_eq!(format!("{:?}", agg.to_record()), "AccountClosureRecord(..)");
        assert_eq!(format!("{:?}", policy()), "AccountClosurePolicy(..)");
        assert_eq!(format!("{:?}", snapshot()), "AccountClosureSnapshot(..)");
        assert_eq!(
            format!("{:?}", backup(BackupDisposition::Keep)),
            "PlanItem(..)"
        );
        assert_eq!(
            format!("{:?}", AccountClosureEffect::DeletePushTokens),
            "AccountClosureEffect(..)"
        );
        assert_eq!(
            format!("{:?}", AccountClosureOutcome::NoChange),
            "AccountClosureOutcome(..)"
        );
        let errors = [
            AccountClosureError::InvalidPolicy,
            AccountClosureError::ClockRollback,
            AccountClosureError::InvalidPlan,
            AccountClosureError::OperationConflict,
            AccountClosureError::SnapshotMismatch,
            AccountClosureError::AccountNotActive,
            AccountClosureError::AccountStateUnknown,
            AccountClosureError::AccountRestricted,
            AccountClosureError::RestrictionUnknown,
            AccountClosureError::VaultTransferActive,
            AccountClosureError::VaultTransferUnknown,
            AccountClosureError::DeviceNotPrimary,
            AccountClosureError::DeviceNotTrusted,
            AccountClosureError::DeviceUnavailable,
            AccountClosureError::DeviceUnknown,
            AccountClosureError::GrantMismatch,
            AccountClosureError::ObligationsMismatch,
            AccountClosureError::GrantMethodNotAllowed,
            AccountClosureError::GrantWindowTooLong,
            AccountClosureError::GrantOutsideValidityWindow,
            AccountClosureError::EvidenceMismatch,
            AccountClosureError::EvidenceWindowTooLong,
            AccountClosureError::EvidenceOutsideValidityWindow,
            AccountClosureError::InvalidPhase,
            AccountClosureError::Overflow,
            AccountClosureError::InvalidRecord,
        ];
        for error in errors {
            assert_eq!(error.public_code(), "account.closure_not_available");
            assert_eq!(error.to_string(), "account closure not available");
            assert_eq!(format!("{error:?}"), "AccountClosureError(..)");
        }
    }

    #[test]
    fn integration_real_grant_registry_delete_transfer_joined_backup() {
        use crate::device_registry::AccountDeviceRegistry;
        // Độ tin cậy máy chính suy từ sổ thiết bị, grant mint thật §4.4.
        let registry = AccountDeviceRegistry::create(account(), primary(), at(900));
        assert_eq!(
            registry.trust_state(Some(primary())),
            DeviceTrustState::TrustedPrimary
        );
        assert_eq!(
            registry.trust_state(Some(secondary())),
            DeviceTrustState::Unknown
        );
        let snap = snapshot_axes(
            account(),
            AccountState::Active,
            AccountRestriction::None,
            email(),
            ActiveVaultTransferState::None,
            Some(primary()),
            registry.trust_state(Some(primary())),
        );
        let mut agg = created();
        let outcome = agg
            .confirm_closure(
                &snap,
                op(1),
                closure_id(),
                vec![
                    PlanItem::OwnedSpaceDelete {
                        space: space(1),
                        connection: conn(1),
                    },
                    PlanItem::OwnedSpaceTransfer {
                        space: space(2),
                        connection: conn(1),
                        transfer_id: transfer(1),
                    },
                    PlanItem::JoinedSpaceDeparture {
                        space: space(3),
                        choice: LeaveChoice::WithdrawOwnItems,
                    },
                    backup(BackupDisposition::DeleteViaServer {
                        connection: conn(2),
                    }),
                ],
                vec![conn(1), conn(2)],
                ClosureConfirmationEvidence::FreshGrant(grant(op(1), 1100)),
                policy(),
                at(1100),
            )
            .unwrap();
        assert_eq!(
            outcome,
            AccountClosureOutcome::Applied {
                effects: closure_effects_pending(),
            }
        );
        // Chuyển đủ pha, xóa space, xóa sao lưu: token mỗi kết nối hủy
        // đúng một lần ở bước nghĩa vụ chờ cuối của nó.
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::TransferCommitted { space: space(2) },
            1200,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(1200)),
            Ok(AccountClosureOutcome::Applied { effects: vec![] })
        );
        let ev = evidence(
            &agg,
            op(3),
            ClosureObligationEvidenceKind::SourceDeletionConfirmed { space: space(2) },
            1300,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(1300)),
            Ok(AccountClosureOutcome::Applied { effects: vec![] })
        );
        let ev = evidence(&agg, op(4), delete_confirmed(), 1400);
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(1400)),
            Ok(AccountClosureOutcome::Applied {
                effects: vec![AccountClosureEffect::DestroyStoredRefreshToken {
                    connection: conn(1),
                }],
            })
        );
        let ev = evidence(
            &agg,
            op(5),
            ClosureObligationEvidenceKind::ProviderDeletionConfirmed {
                target: ObligationRef::Backup,
            },
            1500,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(1500)),
            Ok(AccountClosureOutcome::Applied {
                effects: finish_effects(
                    &[conn(2)],
                    DeletionTaskOutcome::AllObligationsCompleted,
                    vec![],
                ),
            })
        );
    }

    #[test]
    fn security_poc_otp_passkey_secondary_recovery_cannot_close() {
        // AC-51 biên: phiên chỉ-OTP/passkey, thiết bị phụ và khóa khôi
        // phục không mint được grant DeleteAccount ở cổng §4.4 thật.
        for (trust, session, method) in [
            (
                DeviceTrustState::Untrusted,
                SessionAuthentication::OtpOnly,
                ReauthenticationMethod::VaultPassword,
            ),
            (
                DeviceTrustState::Untrusted,
                SessionAuthentication::PasskeyOnly,
                ReauthenticationMethod::VaultPassword,
            ),
            (
                DeviceTrustState::TrustedSecondary,
                SessionAuthentication::TrustedDevice,
                ReauthenticationMethod::VaultPassword,
            ),
            (
                DeviceTrustState::TrustedPrimary,
                SessionAuthentication::TrustedDevice,
                ReauthenticationMethod::RecoveryKey,
            ),
            (
                DeviceTrustState::TrustedPrimary,
                SessionAuthentication::TrustedDevice,
                ReauthenticationMethod::Unknown,
            ),
        ] {
            let context = SensitiveActionContext {
                account_id: account(),
                account_state: AccountState::Active,
                device_id: Some(primary()),
                device_trust: trust,
                session_authentication: session,
                restriction: AccountRestriction::None,
            };
            let evidence = VerifiedReauthentication::from_server_verification_with_binding(
                account(),
                Some(primary()),
                id(op(1).as_uuid().as_u128(), SensitiveOperationId::from_uuid),
                SensitiveAction::DeleteAccount,
                method,
                at(1100),
                at(1200),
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
                    SensitiveAction::DeleteAccount,
                    Some(evidence),
                    SensitiveActionPolicy {
                        max_reauthentication_window_secs: 300,
                    },
                    at(1100),
                )
                .is_err()
            );
        }
        // Transplant grant tài khoản khác / bằng chứng closure khác đều
        // bị chặn và public_code không thành oracle phân biệt.
        let mut agg = created();
        let err = agg
            .confirm_closure(
                &snapshot(),
                op(1),
                closure_id(),
                plan_delete(),
                vec![conn(1)],
                ClosureConfirmationEvidence::FreshGrant(grant_axes(
                    op(1),
                    other_account(),
                    primary(),
                    SensitiveAction::DeleteAccount,
                    ReauthenticationMethod::VaultPassword,
                    1100,
                    1200,
                )),
                policy(),
                at(1100),
            )
            .err()
            .unwrap();
        assert_eq!(err.public_code(), "account.closure_not_available");
        assert_eq!(agg.state(), AccountClosureState::Active);
    }

    #[test]
    fn security_poc_rehydrate_generation_floor_counts_each_transition() {
        // Sàn generation phải đếm từng chuyển trạng thái nghĩa vụ:
        // mỗi kết cục một mutation, thu hồi gộp theo kết nối, chuyển
        // chủ hai bước, hết hạn thêm một mutation observe_time. Bản
        // ghi generation thấp hơn sàn là trạng thái bịa (báo đã
        // xóa/chuyển/thất bại khi chưa đủ mutation sinh ra chúng).
        let invalid = Some(AccountClosureError::InvalidRecord);
        let mut results = Vec::new();
        // Hai space Deleted ở generation 3 (đóng + một lần xóa).
        let mut agg = created();
        close_with(
            &mut agg,
            op(1),
            vec![
                PlanItem::OwnedSpaceDelete {
                    space: space(1),
                    connection: conn(1),
                },
                PlanItem::OwnedSpaceDelete {
                    space: space(2),
                    connection: conn(1),
                },
                backup(BackupDisposition::NoBackup),
            ],
            vec![conn(1)],
            1100,
        )
        .unwrap();
        let ev = evidence(&agg, op(2), delete_confirmed(), 1200);
        agg.observe_obligation_outcome(ev, policy(), at(1200))
            .unwrap();
        let mut record = agg.to_record();
        record.obligations[1].status =
            ObligationStatus::Completed(ObligationCompletedKind::Deleted);
        record.task_kind = DeletionTaskKind::Finished;
        record.finished_at = Some(at(1200));
        record.task_outcome = Some(DeletionTaskOutcome::AllObligationsCompleted);
        record.contact_email = None;
        record.retained_connections.clear();
        let mut bind = binding(&agg);
        bind.contact_email = None;
        results.push(AccountClosure::rehydrate(record, &bind).err());
        // Transferred ở generation 3 (thiếu mutation commit).
        let agg = closed_transfer();
        let mut record = agg.to_record();
        record.obligations[0].status =
            ObligationStatus::Completed(ObligationCompletedKind::Transferred);
        record.task_kind = DeletionTaskKind::Finished;
        record.finished_at = Some(at(1200));
        record.task_outcome = Some(DeletionTaskOutcome::AllObligationsCompleted);
        record.contact_email = None;
        record.retained_connections.clear();
        record.generation = 3;
        record.last_event_at = at(1200);
        record.last_operation = Some(AccountClosureLastOperation {
            id: op(2),
            fingerprint: AccountClosureOperationFingerprint::ObserveOutcome {
                closure_id: closure_id(),
                kind: ClosureObligationEvidenceKind::SourceDeletionConfirmed { space: space(1) },
                base_generation: 2,
                resulting_generation: 3,
            },
            outcome: AccountClosureRecordedOutcome::Applied,
            recorded_at: at(1200),
        });
        let mut bind = binding(&agg);
        bind.generation = 3;
        bind.contact_email = None;
        results.push(AccountClosure::rehydrate(record, &bind).err());
        // Thu hồi hai kết nối ở generation 3 (một lần thu hồi chỉ
        // chạm một kết nối).
        let mut agg = created();
        close_with(
            &mut agg,
            op(1),
            vec![
                PlanItem::OwnedSpaceDelete {
                    space: space(1),
                    connection: conn(1),
                },
                PlanItem::OwnedSpaceDelete {
                    space: space(2),
                    connection: conn(2),
                },
                backup(BackupDisposition::NoBackup),
            ],
            vec![conn(1), conn(2)],
            1100,
        )
        .unwrap();
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::AuthorizationRevoked {
                connection: conn(1),
            },
            1200,
        );
        agg.observe_authorization_revoked(ev, policy(), at(1200))
            .unwrap();
        let mut record = agg.to_record();
        record.obligations[1].status =
            ObligationStatus::FailedUndeleted(ObligationFailedKind::AuthorizationRevoked);
        record.task_kind = DeletionTaskKind::Finished;
        record.finished_at = Some(at(1200));
        record.task_outcome = Some(DeletionTaskOutcome::SomeObjectsUndeleted);
        record.contact_email = None;
        record.retained_connections.clear();
        let mut bind = binding(&agg);
        bind.contact_email = None;
        results.push(AccountClosure::rehydrate(record, &bind).err());
        // Hết hạn ở generation 3 mà hai nghĩa vụ đã Deleted (cần hai
        // lần xóa + observe_time sau đóng: generation tối thiểu 5).
        let mut agg = created();
        close_with(
            &mut agg,
            op(1),
            vec![
                PlanItem::OwnedSpaceDelete {
                    space: space(1),
                    connection: conn(1),
                },
                PlanItem::OwnedSpaceDelete {
                    space: space(2),
                    connection: conn(1),
                },
                PlanItem::OwnedSpaceDelete {
                    space: space(3),
                    connection: conn(1),
                },
                backup(BackupDisposition::NoBackup),
            ],
            vec![conn(1)],
            1100,
        )
        .unwrap();
        agg.observe_time(at(1100 + BACKGROUND_DELETION_RETENTION_SECS))
            .unwrap();
        let mut record = agg.to_record();
        record.obligations[0].status =
            ObligationStatus::Completed(ObligationCompletedKind::Deleted);
        record.obligations[1].status =
            ObligationStatus::Completed(ObligationCompletedKind::Deleted);
        results.push(AccountClosure::rehydrate(record, &binding(&agg)).err());
        // Space chuyển chủ Deleted ở generation 3 (thiếu timeout
        // trước lần xóa), mốc ghi sau hạn chuyển để cô lập sàn.
        let mut agg = closed_transfer();
        let timeout_at = 1100 + ACCOUNT_CLOSURE_TRANSFER_SECS;
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::TransferTimedOut { space: space(1) },
            timeout_at,
        );
        agg.observe_obligation_outcome(ev, policy(), at(timeout_at))
            .unwrap();
        let mut record = agg.to_record();
        record.obligations[0].status =
            ObligationStatus::Completed(ObligationCompletedKind::Deleted);
        record.task_kind = DeletionTaskKind::Finished;
        record.finished_at = Some(at(timeout_at));
        record.task_outcome = Some(DeletionTaskOutcome::AllObligationsCompleted);
        record.contact_email = None;
        record.retained_connections.clear();
        if let Some(last) = &mut record.last_operation
            && let AccountClosureOperationFingerprint::ObserveOutcome { kind, .. } =
                &mut last.fingerprint
        {
            *kind = delete_confirmed();
        }
        let mut bind = binding(&agg);
        bind.contact_email = None;
        results.push(AccountClosure::rehydrate(record, &bind).err());
        // Còn Pending mà đã commit + một space Deleted ở generation 3
        // (hai mutation kết cục sau đóng).
        let mut agg = created();
        close_with(
            &mut agg,
            op(1),
            vec![
                PlanItem::OwnedSpaceTransfer {
                    space: space(1),
                    connection: conn(1),
                    transfer_id: transfer(1),
                },
                PlanItem::OwnedSpaceDelete {
                    space: space(2),
                    connection: conn(1),
                },
                backup(BackupDisposition::DeleteViaServer {
                    connection: conn(2),
                }),
            ],
            vec![conn(1), conn(2)],
            1100,
        )
        .unwrap();
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::TransferCommitted { space: space(1) },
            1200,
        );
        agg.observe_obligation_outcome(ev, policy(), at(1200))
            .unwrap();
        let mut record = agg.to_record();
        // Thứ tự chuẩn: xóa space(2), chuyển space(1), sao lưu.
        record.obligations[0].status =
            ObligationStatus::Completed(ObligationCompletedKind::Deleted);
        results.push(AccountClosure::rehydrate(record, &binding(&agg)).err());
        assert_eq!(results, vec![invalid; 6]);
    }

    #[test]
    fn security_poc_rehydrate_revoked_connection_cannot_still_have_pending() {
        // Thu hồi một kết nối làm mọi nghĩa vụ chờ trên nó thất bại
        // trong cùng mutation và không nghĩa vụ nào quay lại chờ:
        // bản ghi còn nghĩa vụ chờ trên kết nối đã có dấu vết thu hồi
        // là bất khả thi kể cả khi thao tác cuối là kết cục khác.
        // Generation 4 đủ sàn (thu hồi + xóa) để cô lập bất biến này.
        let mut agg = created();
        close_with(
            &mut agg,
            op(1),
            vec![
                PlanItem::OwnedSpaceDelete {
                    space: space(1),
                    connection: conn(1),
                },
                PlanItem::OwnedSpaceTransfer {
                    space: space(2),
                    connection: conn(1),
                    transfer_id: transfer(1),
                },
                PlanItem::OwnedSpaceDelete {
                    space: space(3),
                    connection: conn(2),
                },
                backup(BackupDisposition::DeleteViaServer {
                    connection: conn(2),
                }),
            ],
            vec![conn(1), conn(2)],
            1100,
        )
        .unwrap();
        let mut record = agg.to_record();
        // Thứ tự chuẩn: xóa space(1), xóa space(3), chuyển space(2),
        // sao lưu. space(2) vẫn PendingTransfer trên conn(1).
        record.obligations[0].status =
            ObligationStatus::FailedUndeleted(ObligationFailedKind::AuthorizationRevoked);
        record.obligations[1].status =
            ObligationStatus::Completed(ObligationCompletedKind::Deleted);
        record.generation = 4;
        record.last_event_at = at(1300);
        record.last_operation = Some(AccountClosureLastOperation {
            id: op(3),
            fingerprint: AccountClosureOperationFingerprint::ObserveOutcome {
                closure_id: closure_id(),
                kind: ClosureObligationEvidenceKind::ProviderDeletionConfirmed {
                    target: ObligationRef::OwnedSpace(space(3)),
                },
                base_generation: 3,
                resulting_generation: 4,
            },
            outcome: AccountClosureRecordedOutcome::Applied,
            recorded_at: at(1300),
        });
        let mut bind = binding(&agg);
        bind.generation = 4;
        assert_eq!(
            AccountClosure::rehydrate(record, &bind).err(),
            Some(AccountClosureError::InvalidRecord)
        );
    }

    #[test]
    fn security_poc_rehydrate_timeout_fingerprint_requires_transfer_item() {
        // Fingerprint TransferTimedOut đích là space chọn xóa (đang
        // PendingDeletion từ lúc đóng) không phải thao tác từng xảy
        // ra: timeout chỉ áp cho hạng mục chuyển chủ.
        let agg = closed_delete();
        let mut record = agg.to_record();
        record.generation = 3;
        record.last_event_at = at(1200);
        record.last_operation = Some(AccountClosureLastOperation {
            id: op(2),
            fingerprint: AccountClosureOperationFingerprint::ObserveOutcome {
                closure_id: closure_id(),
                kind: ClosureObligationEvidenceKind::TransferTimedOut { space: space(1) },
                base_generation: 2,
                resulting_generation: 3,
            },
            outcome: AccountClosureRecordedOutcome::Applied,
            recorded_at: at(1200),
        });
        let mut bind = binding(&agg);
        bind.generation = 3;
        assert_eq!(
            AccountClosure::rehydrate(record, &bind).err(),
            Some(AccountClosureError::InvalidRecord)
        );
    }

    #[test]
    fn security_poc_rehydrate_transfer_timing_exact_last_operation() {
        // Mốc chuyển chủ trong bản ghi phải khả thi: commit ghi trước
        // hạn 7 ngày, trạng thái sau timeout (PendingDeletion/Deleted
        // của space chuyển) chỉ tồn tại tại/sau hạn đó.
        let invalid = Some(AccountClosureError::InvalidRecord);
        let mut results = Vec::new();
        let transfer_deadline = 1100 + ACCOUNT_CLOSURE_TRANSFER_SECS;
        // Commit là thao tác cuối mà ghi tại hạn chuyển.
        let mut agg = closed_transfer();
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::TransferCommitted { space: space(1) },
            1200,
        );
        agg.observe_obligation_outcome(ev, policy(), at(1200))
            .unwrap();
        let mut record = agg.to_record();
        record.last_event_at = at(transfer_deadline);
        record.last_operation.as_mut().unwrap().recorded_at = at(transfer_deadline);
        results.push(AccountClosure::rehydrate(record, &binding(&agg)).err());
        // Timeout là thao tác cuối mà ghi trước hạn chuyển.
        let mut agg = closed_transfer();
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::TransferTimedOut { space: space(1) },
            transfer_deadline,
        );
        agg.observe_obligation_outcome(ev, policy(), at(transfer_deadline))
            .unwrap();
        let mut record = agg.to_record();
        record.last_event_at = at(1200);
        record.last_operation.as_mut().unwrap().recorded_at = at(1200);
        results.push(AccountClosure::rehydrate(record, &binding(&agg)).err());
        // Space chuyển Deleted kết thúc trước hạn chuyển, generation
        // 4 đủ sàn (timeout + xóa) để cô lập mốc thời gian.
        let agg = closed_transfer();
        let mut record = agg.to_record();
        record.obligations[0].status =
            ObligationStatus::Completed(ObligationCompletedKind::Deleted);
        record.task_kind = DeletionTaskKind::Finished;
        record.finished_at = Some(at(1200));
        record.task_outcome = Some(DeletionTaskOutcome::AllObligationsCompleted);
        record.contact_email = None;
        record.retained_connections.clear();
        record.generation = 4;
        record.last_event_at = at(1200);
        record.last_operation = Some(AccountClosureLastOperation {
            id: op(3),
            fingerprint: AccountClosureOperationFingerprint::ObserveOutcome {
                closure_id: closure_id(),
                kind: delete_confirmed(),
                base_generation: 3,
                resulting_generation: 4,
            },
            outcome: AccountClosureRecordedOutcome::Applied,
            recorded_at: at(1200),
        });
        let mut bind = binding(&agg);
        bind.generation = 4;
        bind.contact_email = None;
        results.push(AccountClosure::rehydrate(record, &bind).err());
        // Space chuyển PendingDeletion (đã timeout) cạnh thao tác
        // cuối xóa space khác ghi trước hạn chuyển, generation 4 đủ
        // sàn (timeout + xóa).
        let mut agg = created();
        close_with(
            &mut agg,
            op(1),
            vec![
                PlanItem::OwnedSpaceTransfer {
                    space: space(1),
                    connection: conn(1),
                    transfer_id: transfer(1),
                },
                PlanItem::OwnedSpaceDelete {
                    space: space(2),
                    connection: conn(1),
                },
                backup(BackupDisposition::DeleteViaServer {
                    connection: conn(2),
                }),
            ],
            vec![conn(1), conn(2)],
            1100,
        )
        .unwrap();
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::ProviderDeletionConfirmed {
                target: ObligationRef::OwnedSpace(space(2)),
            },
            1200,
        );
        agg.observe_obligation_outcome(ev, policy(), at(1200))
            .unwrap();
        let mut record = agg.to_record();
        // Thứ tự chuẩn: xóa space(2), chuyển space(1), sao lưu.
        record.obligations[1].status = ObligationStatus::PendingDeletion;
        record.generation = 4;
        if let Some(last) = &mut record.last_operation
            && let AccountClosureOperationFingerprint::ObserveOutcome {
                base_generation,
                resulting_generation,
                ..
            } = &mut last.fingerprint
        {
            *base_generation = 3;
            *resulting_generation = 4;
        }
        let mut bind = binding(&agg);
        bind.generation = 4;
        results.push(AccountClosure::rehydrate(record, &bind).err());
        assert_eq!(results, vec![invalid; 4]);
    }

    #[test]
    fn security_poc_transfer_timeout_evidence_observed_before_deadline() {
        // Bằng chứng timeout quan sát trước hạn 7 ngày là kết cục
        // chưa thể tồn tại lúc quan sát, kể cả trình tại/sau hạn.
        // Commit quan sát trước hạn nhưng trình tại hạn cũng bị từ
        // chối (pha theo now), khóa tính đối xứng fail-closed.
        let transfer_deadline = 1100 + ACCOUNT_CLOSURE_TRANSFER_SECS;
        let mut agg = closed_transfer();
        let ev = evidence_axes(
            account(),
            closure_id(),
            op(2),
            agg.generation(),
            ClosureObligationEvidenceKind::TransferCommitted { space: space(1) },
            transfer_deadline - 100,
            transfer_deadline + 100,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(transfer_deadline)),
            Err(AccountClosureError::InvalidPhase)
        );
        let ev = evidence_axes(
            account(),
            closure_id(),
            op(2),
            agg.generation(),
            ClosureObligationEvidenceKind::TransferTimedOut { space: space(1) },
            transfer_deadline - 100,
            transfer_deadline + 100,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(transfer_deadline)),
            Err(AccountClosureError::InvalidPhase)
        );
        assert_eq!(agg.generation(), 2);
        assert_eq!(
            status_of(&agg, ObligationRef::OwnedSpace(space(1))),
            ObligationStatus::PendingTransfer {
                deadline: at(transfer_deadline),
            }
        );
    }

    #[test]
    fn security_poc_exact_retry_and_evidence_replay_transplant_axes() {
        // ExactRetry: ảnh chụp tài khoản khác bị chặn, thứ tự kế hoạch
        // trình ngược vẫn exact sau chuẩn hóa, grant tươi cùng thiết
        // bị/phương thức nhưng sai tài khoản/loại thao tác không thành
        // AlreadyApplied.
        let mut agg = closed_delete();
        let wrong_account = snapshot_axes(
            other_account(),
            AccountState::Active,
            AccountRestriction::None,
            email(),
            ActiveVaultTransferState::None,
            Some(primary()),
            DeviceTrustState::TrustedPrimary,
        );
        assert_eq!(
            agg.confirm_closure(
                &wrong_account,
                op(1),
                closure_id(),
                plan_delete(),
                vec![conn(1)],
                ClosureConfirmationEvidence::ExactRetry,
                policy(),
                at(1200),
            ),
            Err(AccountClosureError::SnapshotMismatch)
        );
        assert_eq!(
            agg.confirm_closure(
                &snapshot(),
                op(1),
                closure_id(),
                vec![
                    backup(BackupDisposition::NoBackup),
                    PlanItem::OwnedSpaceDelete {
                        space: space(1),
                        connection: conn(1),
                    },
                ],
                vec![conn(1)],
                ClosureConfirmationEvidence::ExactRetry,
                policy(),
                at(1200),
            ),
            Ok(AccountClosureOutcome::AlreadyApplied)
        );
        for grant in [
            grant_axes(
                op(1),
                other_account(),
                primary(),
                SensitiveAction::DeleteAccount,
                ReauthenticationMethod::VaultPassword,
                1200,
                1300,
            ),
            grant_axes(
                op(1),
                account(),
                primary(),
                SensitiveAction::DisableBackup,
                ReauthenticationMethod::VaultPassword,
                1200,
                1300,
            ),
        ] {
            assert_eq!(
                agg.confirm_closure(
                    &snapshot(),
                    op(1),
                    closure_id(),
                    plan_delete(),
                    vec![conn(1)],
                    ClosureConfirmationEvidence::FreshGrant(grant),
                    policy(),
                    at(1200),
                ),
                Err(AccountClosureError::GrantMismatch)
            );
        }
        // A-B-A ở domain: ExactRetry đóng sau một quan sát kết cục
        // không còn là thao tác cuối, không hiệu ứng/generation.
        let mut agg = created();
        close_with(
            &mut agg,
            op(1),
            vec![
                PlanItem::OwnedSpaceDelete {
                    space: space(1),
                    connection: conn(1),
                },
                PlanItem::OwnedSpaceDelete {
                    space: space(2),
                    connection: conn(1),
                },
                backup(BackupDisposition::NoBackup),
            ],
            vec![conn(1)],
            1100,
        )
        .unwrap();
        let ev = evidence(&agg, op(2), delete_confirmed(), 1200);
        agg.observe_obligation_outcome(ev, policy(), at(1200))
            .unwrap();
        assert_eq!(
            agg.confirm_closure(
                &snapshot(),
                op(1),
                closure_id(),
                vec![
                    PlanItem::OwnedSpaceDelete {
                        space: space(1),
                        connection: conn(1),
                    },
                    PlanItem::OwnedSpaceDelete {
                        space: space(2),
                        connection: conn(1),
                    },
                    backup(BackupDisposition::NoBackup),
                ],
                vec![conn(1)],
                ClosureConfirmationEvidence::ExactRetry,
                policy(),
                at(1250),
            ),
            Err(AccountClosureError::GrantMismatch)
        );
        assert_eq!(agg.generation(), 3);
        // Phát lại nguyên bằng chứng đã chụp (generation nền cũ), cùng
        // định danh khác closure, cùng định danh sai tài khoản, thử
        // lại hết cửa sổ: không đường nào thành AlreadyApplied.
        let stale = evidence_axes(
            account(),
            closure_id(),
            op(2),
            2,
            delete_confirmed(),
            1200,
            1300,
        );
        assert_eq!(
            agg.observe_obligation_outcome(stale, policy(), at(1250)),
            Err(AccountClosureError::EvidenceMismatch)
        );
        let ev = evidence_axes(
            account(),
            id(401, AccountClosureId::from_uuid),
            op(2),
            agg.generation(),
            delete_confirmed(),
            1250,
            1350,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(1250)),
            Err(AccountClosureError::OperationConflict)
        );
        let ev = evidence_axes(
            other_account(),
            closure_id(),
            op(2),
            agg.generation(),
            delete_confirmed(),
            1250,
            1350,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(1250)),
            Err(AccountClosureError::EvidenceMismatch)
        );
        let ev = evidence_axes(
            account(),
            closure_id(),
            op(2),
            agg.generation(),
            delete_confirmed(),
            1200,
            1250,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(1300)),
            Err(AccountClosureError::EvidenceOutsideValidityWindow)
        );
        assert_eq!(agg.generation(), 3);
        // Đích bằng chứng sai loại hạng mục: space đã tham gia không
        // có ref, sao lưu Keep không chờ xóa, space chọn xóa không
        // nhận pha chuyển chủ.
        let mut agg = created();
        close_with(
            &mut agg,
            op(1),
            vec![
                PlanItem::OwnedSpaceDelete {
                    space: space(1),
                    connection: conn(1),
                },
                PlanItem::JoinedSpaceDeparture {
                    space: space(3),
                    choice: LeaveChoice::KeepItems,
                },
                backup(BackupDisposition::Keep),
            ],
            vec![conn(1)],
            1100,
        )
        .unwrap();
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::ProviderDeletionConfirmed {
                target: ObligationRef::OwnedSpace(space(3)),
            },
            1200,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(1200)),
            Err(AccountClosureError::EvidenceMismatch)
        );
        for kind in [
            ClosureObligationEvidenceKind::ProviderDeletionConfirmed {
                target: ObligationRef::Backup,
            },
            ClosureObligationEvidenceKind::TransferCommitted { space: space(1) },
            ClosureObligationEvidenceKind::SourceDeletionConfirmed { space: space(1) },
        ] {
            let ev = evidence(&agg, op(2), kind, 1200);
            assert_eq!(
                agg.observe_obligation_outcome(ev, policy(), at(1200)),
                Err(AccountClosureError::InvalidPhase)
            );
        }
        let timeout_at = 1100 + ACCOUNT_CLOSURE_TRANSFER_SECS;
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::TransferTimedOut { space: space(1) },
            timeout_at,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(timeout_at)),
            Err(AccountClosureError::InvalidPhase)
        );
        assert_eq!(agg.generation(), 2);
    }

    #[test]
    fn security_poc_shared_connection_token_email_effects_once() {
        // Kết nối dùng chung space xóa + sao lưu server: token/email
        // giữ tới nghĩa vụ chờ cuối trên nó, hủy đúng một lần; kết
        // nối không tham chiếu hủy ngay lúc đóng và thu hồi sau đó là
        // NoChange không hủy lần hai.
        let mut agg = created();
        let outcome = close_with(
            &mut agg,
            op(1),
            vec![
                PlanItem::OwnedSpaceDelete {
                    space: space(1),
                    connection: conn(1),
                },
                backup(BackupDisposition::DeleteViaServer {
                    connection: conn(1),
                }),
            ],
            vec![conn(1), conn(2)],
            1100,
        )
        .unwrap();
        let mut expected = closure_effects_pending();
        expected.insert(
            4,
            AccountClosureEffect::DestroyStoredRefreshToken {
                connection: conn(2),
            },
        );
        assert_eq!(
            outcome,
            AccountClosureOutcome::Applied { effects: expected }
        );
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::AuthorizationRevoked {
                connection: conn(2),
            },
            1150,
        );
        assert_eq!(
            agg.observe_authorization_revoked(ev, policy(), at(1150)),
            Ok(AccountClosureOutcome::NoChange)
        );
        assert_eq!(agg.generation(), 2);
        let ev = evidence(&agg, op(3), delete_confirmed(), 1200);
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(1200)),
            Ok(AccountClosureOutcome::Applied { effects: vec![] })
        );
        assert_eq!(agg.retained_connections(), [conn(1)]);
        assert!(matches!(
            agg.state(),
            AccountClosureState::Closed {
                contact_email: Some(e),
                task: DeletionTaskState::Pending,
                ..
            } if e == email()
        ));
        let ev = evidence(
            &agg,
            op(4),
            ClosureObligationEvidenceKind::AuthorizationRevoked {
                connection: conn(1),
            },
            1300,
        );
        assert_eq!(
            agg.observe_authorization_revoked(ev, policy(), at(1300)),
            Ok(AccountClosureOutcome::Applied {
                effects: finish_effects(
                    &[conn(1)],
                    DeletionTaskOutcome::SomeObjectsUndeleted,
                    vec![ObligationRef::Backup],
                ),
            })
        );
        assert_eq!(agg.generation(), 4);
        let ev = evidence(
            &agg,
            op(5),
            ClosureObligationEvidenceKind::AuthorizationRevoked {
                connection: conn(1),
            },
            1400,
        );
        assert_eq!(
            agg.observe_authorization_revoked(ev, policy(), at(1400)),
            Ok(AccountClosureOutcome::NoChange)
        );
        assert_eq!(
            agg.observe_time(at(1100 + BACKGROUND_DELETION_RETENTION_SECS)),
            Ok(AccountClosureOutcome::NoChange)
        );
        assert_eq!(agg.generation(), 4);
    }

    #[test]
    fn security_poc_plan_backup_connection_and_duplicate_roles() {
        // Sao lưu server tham chiếu kết nối ngoài danh sách, một space
        // hai vai/trùng hạng mục: kế hoạch bị từ chối toàn bộ.
        let cases: Vec<(Vec<PlanItem>, Vec<CloudConnectionId>)> = vec![
            (
                vec![backup(BackupDisposition::DeleteViaServer {
                    connection: conn(2),
                })],
                vec![conn(1)],
            ),
            (
                vec![
                    PlanItem::OwnedSpaceDelete {
                        space: space(1),
                        connection: conn(1),
                    },
                    PlanItem::OwnedSpaceTransfer {
                        space: space(1),
                        connection: conn(1),
                        transfer_id: transfer(1),
                    },
                    backup(BackupDisposition::NoBackup),
                ],
                vec![conn(1)],
            ),
            (
                vec![
                    PlanItem::OwnedSpaceDelete {
                        space: space(1),
                        connection: conn(1),
                    },
                    PlanItem::OwnedSpaceDelete {
                        space: space(1),
                        connection: conn(1),
                    },
                    backup(BackupDisposition::NoBackup),
                ],
                vec![conn(1)],
            ),
            (
                vec![
                    PlanItem::JoinedSpaceDeparture {
                        space: space(1),
                        choice: LeaveChoice::KeepItems,
                    },
                    PlanItem::JoinedSpaceDeparture {
                        space: space(1),
                        choice: LeaveChoice::WithdrawOwnItems,
                    },
                    backup(BackupDisposition::NoBackup),
                ],
                vec![],
            ),
        ];
        for (plan, connections) in cases {
            let mut agg = created();
            assert_eq!(
                close_with(&mut agg, op(1), plan, connections, 1100),
                Err(AccountClosureError::InvalidPlan)
            );
            assert_eq!(agg.state(), AccountClosureState::Active);
            assert_eq!(agg.generation(), 1);
        }
    }

    #[test]
    fn security_poc_recheck_generation_floor_combos_and_raised_fingerprint() {
        // Recheck biến thể sàn generation: tổ hợp Deleted/Transferred/
        // thu hồi nhiều kết nối/hết hạn cộng dồn đúng số mutation tối
        // thiểu; nâng generation + fingerprint nhất quán mà vẫn dưới
        // sàn, nhảy generation trong fingerprint, hay fingerprint
        // kết quả lệch generation bản ghi đều không lách được.
        let invalid = Some(AccountClosureError::InvalidRecord);
        let deletion_deadline = 1100 + BACKGROUND_DELETION_RETENTION_SECS;
        // Deleted(1) + thu hồi hai kết nối(2) + Transferred(2) +
        // hết hạn(1) sau đóng: sàn generation 8.
        let make_expiry = |generation: u64| {
            let mut agg = created();
            close_with(
                &mut agg,
                op(1),
                vec![
                    PlanItem::OwnedSpaceDelete {
                        space: space(1),
                        connection: conn(1),
                    },
                    PlanItem::OwnedSpaceDelete {
                        space: space(2),
                        connection: conn(2),
                    },
                    PlanItem::OwnedSpaceDelete {
                        space: space(3),
                        connection: conn(3),
                    },
                    PlanItem::OwnedSpaceTransfer {
                        space: space(4),
                        connection: conn(4),
                        transfer_id: transfer(4),
                    },
                    backup(BackupDisposition::DeleteViaServer {
                        connection: conn(5),
                    }),
                ],
                vec![conn(1), conn(2), conn(3), conn(4), conn(5)],
                1100,
            )
            .unwrap();
            let mut record = agg.to_record();
            // Thứ tự chuẩn: xóa 1/2/3, chuyển 4, sao lưu.
            record.obligations[0].status =
                ObligationStatus::Completed(ObligationCompletedKind::Deleted);
            record.obligations[1].status =
                ObligationStatus::FailedUndeleted(ObligationFailedKind::AuthorizationRevoked);
            record.obligations[2].status =
                ObligationStatus::FailedUndeleted(ObligationFailedKind::AuthorizationRevoked);
            record.obligations[3].status =
                ObligationStatus::Completed(ObligationCompletedKind::Transferred);
            record.obligations[4].status =
                ObligationStatus::FailedUndeleted(ObligationFailedKind::DeadlineExpired);
            record.task_kind = DeletionTaskKind::Finished;
            record.finished_at = Some(at(deletion_deadline));
            record.task_outcome = Some(DeletionTaskOutcome::SomeObjectsUndeleted);
            record.contact_email = None;
            record.retained_connections.clear();
            record.generation = generation;
            record.last_event_at = at(deletion_deadline);
            record.last_operation = None;
            let mut bind = binding(&agg);
            bind.generation = generation;
            bind.contact_email = None;
            (record, bind)
        };
        let (record, bind) = make_expiry(7);
        assert_eq!(AccountClosure::rehydrate(record, &bind).err(), invalid);
        let (record, bind) = make_expiry(8);
        assert!(AccountClosure::rehydrate(record, &bind).is_ok());
        // Nâng generation lên 100 kèm fingerprint nhất quán vẫn bị
        // chặn khi dấu vết DeadlineExpired đi cùng thao tác cuối:
        // hết hạn chỉ kết thúc qua observe_time không thao tác cuối.
        let (mut record, mut bind) = make_expiry(100);
        record.last_operation = Some(AccountClosureLastOperation {
            id: op(9),
            fingerprint: AccountClosureOperationFingerprint::ObserveOutcome {
                closure_id: closure_id(),
                kind: delete_confirmed(),
                base_generation: 99,
                resulting_generation: 100,
            },
            outcome: AccountClosureRecordedOutcome::Applied,
            recorded_at: at(deletion_deadline),
        });
        bind.generation = 100;
        assert_eq!(AccountClosure::rehydrate(record, &bind).err(), invalid);
        // PendingSourceDeletion(1) + Transferred(2) + sao lưu
        // Deleted(1) sau đóng: sàn generation 6, còn chờ nguồn.
        let make_pending_source = |generation: u64, base: u64, resulting: u64| {
            let mut agg = created();
            close_with(
                &mut agg,
                op(1),
                vec![
                    PlanItem::OwnedSpaceTransfer {
                        space: space(1),
                        connection: conn(1),
                        transfer_id: transfer(1),
                    },
                    PlanItem::OwnedSpaceTransfer {
                        space: space(2),
                        connection: conn(2),
                        transfer_id: transfer(2),
                    },
                    backup(BackupDisposition::DeleteViaServer {
                        connection: conn(3),
                    }),
                ],
                vec![conn(1), conn(2), conn(3)],
                1100,
            )
            .unwrap();
            let mut record = agg.to_record();
            record.obligations[0].status = ObligationStatus::PendingSourceDeletion;
            record.obligations[1].status =
                ObligationStatus::Completed(ObligationCompletedKind::Transferred);
            record.obligations[2].status =
                ObligationStatus::Completed(ObligationCompletedKind::Deleted);
            record.retained_connections = vec![conn(1)];
            record.generation = generation;
            record.last_event_at = at(1300);
            record.last_operation = Some(AccountClosureLastOperation {
                id: op(5),
                fingerprint: AccountClosureOperationFingerprint::ObserveOutcome {
                    closure_id: closure_id(),
                    kind: ClosureObligationEvidenceKind::ProviderDeletionConfirmed {
                        target: ObligationRef::Backup,
                    },
                    base_generation: base,
                    resulting_generation: resulting,
                },
                outcome: AccountClosureRecordedOutcome::Applied,
                recorded_at: at(1300),
            });
            let mut bind = binding(&agg);
            bind.generation = generation;
            (record, bind)
        };
        for (generation, base, resulting, ok) in [
            (5, 4, 5, false),
            (6, 5, 6, true),
            (6, 4, 6, false),
            (7, 5, 6, false),
        ] {
            let (record, bind) = make_pending_source(generation, base, resulting);
            assert_eq!(
                AccountClosure::rehydrate(record, &bind).is_ok(),
                ok,
                "generation={generation} base={base} resulting={resulting}"
            );
        }
        // Deleted cùng kết nối với hai dấu vết thu hồi gộp một lần
        // thu hồi: sàn 2 + 1 + 1 = 4.
        let make_grouped_revoke = |generation: u64| {
            let mut agg = created();
            close_with(
                &mut agg,
                op(1),
                vec![
                    PlanItem::OwnedSpaceDelete {
                        space: space(1),
                        connection: conn(1),
                    },
                    PlanItem::OwnedSpaceDelete {
                        space: space(2),
                        connection: conn(1),
                    },
                    PlanItem::OwnedSpaceTransfer {
                        space: space(3),
                        connection: conn(1),
                        transfer_id: transfer(3),
                    },
                    backup(BackupDisposition::NoBackup),
                ],
                vec![conn(1)],
                1100,
            )
            .unwrap();
            let mut record = agg.to_record();
            record.obligations[0].status =
                ObligationStatus::Completed(ObligationCompletedKind::Deleted);
            record.obligations[1].status =
                ObligationStatus::FailedUndeleted(ObligationFailedKind::AuthorizationRevoked);
            record.obligations[2].status =
                ObligationStatus::FailedUndeleted(ObligationFailedKind::AuthorizationRevoked);
            record.task_kind = DeletionTaskKind::Finished;
            record.finished_at = Some(at(1200));
            record.task_outcome = Some(DeletionTaskOutcome::SomeObjectsUndeleted);
            record.contact_email = None;
            record.retained_connections.clear();
            record.generation = generation;
            record.last_event_at = at(1200);
            record.last_operation = Some(AccountClosureLastOperation {
                id: op(3),
                fingerprint: AccountClosureOperationFingerprint::ObserveAuthorizationRevoked {
                    closure_id: closure_id(),
                    connection: conn(1),
                    base_generation: generation - 1,
                    resulting_generation: generation,
                },
                outcome: AccountClosureRecordedOutcome::Applied,
                recorded_at: at(1200),
            });
            let mut bind = binding(&agg);
            bind.generation = generation;
            bind.contact_email = None;
            (record, bind)
        };
        let (record, bind) = make_grouped_revoke(3);
        assert_eq!(AccountClosure::rehydrate(record, &bind).err(), invalid);
        let (record, bind) = make_grouped_revoke(4);
        assert!(AccountClosure::rehydrate(record, &bind).is_ok());
        // Chuyển Deleted(2) + Transferred(2) + thu hồi kết nối khác
        // (1) sau đóng: sàn generation 7.
        let make_transfer_combo = |generation: u64| {
            let mut agg = created();
            close_with(
                &mut agg,
                op(1),
                vec![
                    PlanItem::OwnedSpaceTransfer {
                        space: space(1),
                        connection: conn(1),
                        transfer_id: transfer(1),
                    },
                    PlanItem::OwnedSpaceTransfer {
                        space: space(2),
                        connection: conn(2),
                        transfer_id: transfer(2),
                    },
                    PlanItem::OwnedSpaceDelete {
                        space: space(3),
                        connection: conn(3),
                    },
                    backup(BackupDisposition::NoBackup),
                ],
                vec![conn(1), conn(2), conn(3)],
                1100,
            )
            .unwrap();
            let recorded = 1100 + ACCOUNT_CLOSURE_TRANSFER_SECS + 100;
            let mut record = agg.to_record();
            // Thứ tự chuẩn: xóa space(3), chuyển space(1), space(2).
            record.obligations[0].status =
                ObligationStatus::FailedUndeleted(ObligationFailedKind::AuthorizationRevoked);
            record.obligations[1].status =
                ObligationStatus::Completed(ObligationCompletedKind::Deleted);
            record.obligations[2].status =
                ObligationStatus::Completed(ObligationCompletedKind::Transferred);
            record.task_kind = DeletionTaskKind::Finished;
            record.finished_at = Some(at(recorded));
            record.task_outcome = Some(DeletionTaskOutcome::SomeObjectsUndeleted);
            record.contact_email = None;
            record.retained_connections.clear();
            record.generation = generation;
            record.last_event_at = at(recorded);
            record.last_operation = Some(AccountClosureLastOperation {
                id: op(6),
                fingerprint: AccountClosureOperationFingerprint::ObserveAuthorizationRevoked {
                    closure_id: closure_id(),
                    connection: conn(3),
                    base_generation: generation - 1,
                    resulting_generation: generation,
                },
                outcome: AccountClosureRecordedOutcome::Applied,
                recorded_at: at(recorded),
            });
            let mut bind = binding(&agg);
            bind.generation = generation;
            bind.contact_email = None;
            (record, bind)
        };
        let (record, bind) = make_transfer_combo(6);
        assert_eq!(AccountClosure::rehydrate(record, &bind).err(), invalid);
        let (record, bind) = make_transfer_combo(7);
        assert!(AccountClosure::rehydrate(record, &bind).is_ok());
    }

    #[test]
    fn security_poc_recheck_revoked_global_and_last_operation_axes() {
        // Recheck bất biến thu hồi toàn cục + thao tác cuối thu hồi
        // khác trục: dấu vết thu hồi (space hay sao lưu) trên kết nối
        // nào thì không nghĩa vụ chờ nào còn trên kết nối đó, kể cả
        // nâng generation/fingerprint; fingerprint thu hồi phải đúng
        // kết nối có dấu vết, trong danh sách, đúng biến thể
        // fingerprint.
        let transfer_deadline = 1100 + ACCOUNT_CLOSURE_TRANSFER_SECS;
        let pending_transfer = ObligationStatus::PendingTransfer {
            deadline: at(transfer_deadline),
        };
        let revoked = ObligationStatus::FailedUndeleted(ObligationFailedKind::AuthorizationRevoked);
        let deleted = ObligationStatus::Completed(ObligationCompletedKind::Deleted);
        let transferred = ObligationStatus::Completed(ObligationCompletedKind::Transferred);
        // Thứ tự chuẩn: xóa space(1) conn(1), xóa space(3) conn(2),
        // chuyển space(2) conn(1), sao lưu server conn(2).
        let make = |statuses: [ObligationStatus; 4],
                    fingerprint: AccountClosureOperationFingerprint,
                    generation: u64| {
            let mut agg = created();
            close_with(
                &mut agg,
                op(1),
                vec![
                    PlanItem::OwnedSpaceDelete {
                        space: space(1),
                        connection: conn(1),
                    },
                    PlanItem::OwnedSpaceTransfer {
                        space: space(2),
                        connection: conn(1),
                        transfer_id: transfer(2),
                    },
                    PlanItem::OwnedSpaceDelete {
                        space: space(3),
                        connection: conn(2),
                    },
                    backup(BackupDisposition::DeleteViaServer {
                        connection: conn(2),
                    }),
                ],
                vec![conn(1), conn(2)],
                1100,
            )
            .unwrap();
            let mut record = agg.to_record();
            for (obligation, status) in record.obligations.iter_mut().zip(statuses) {
                obligation.status = status;
            }
            let has_pending = statuses.iter().any(|status| status.is_pending());
            let has_failed = statuses
                .iter()
                .any(|status| matches!(status, ObligationStatus::FailedUndeleted(_)));
            record.retained_connections = record
                .connections
                .iter()
                .copied()
                .filter(|connection| {
                    record.obligations.iter().any(|obligation| {
                        obligation.status.is_pending()
                            && item_connection(&obligation.item) == Some(*connection)
                    })
                })
                .collect();
            if has_pending {
                record.task_kind = DeletionTaskKind::Pending;
            } else {
                record.task_kind = DeletionTaskKind::Finished;
                record.finished_at = Some(at(1300));
                record.task_outcome = Some(if has_failed {
                    DeletionTaskOutcome::SomeObjectsUndeleted
                } else {
                    DeletionTaskOutcome::AllObligationsCompleted
                });
                record.contact_email = None;
            }
            record.generation = generation;
            record.last_event_at = at(1300);
            record.last_operation = Some(AccountClosureLastOperation {
                id: op(9),
                fingerprint,
                outcome: AccountClosureRecordedOutcome::Applied,
                recorded_at: at(1300),
            });
            let mut bind = binding(&agg);
            bind.generation = generation;
            if !has_pending {
                bind.contact_email = None;
            }
            (record, bind)
        };
        let outcome_fp =
            |kind, generation: u64| AccountClosureOperationFingerprint::ObserveOutcome {
                closure_id: closure_id(),
                kind,
                base_generation: generation - 1,
                resulting_generation: generation,
            };
        let revoke_fp = |connection, generation: u64| {
            AccountClosureOperationFingerprint::ObserveAuthorizationRevoked {
                closure_id: closure_id(),
                connection,
                base_generation: generation - 1,
                resulting_generation: generation,
            }
        };
        let delete3 = ClosureObligationEvidenceKind::ProviderDeletionConfirmed {
            target: ObligationRef::OwnedSpace(space(3)),
        };
        let cases: Vec<(
            [ObligationStatus; 4],
            AccountClosureOperationFingerprint,
            u64,
            bool,
        )> = vec![
            // Dấu vết conn(1), chuyển conn(1) còn chờ; thao tác cuối
            // xóa conn(2), kể cả nâng generation lên 99.
            (
                [
                    revoked,
                    deleted,
                    pending_transfer,
                    ObligationStatus::PendingDeletion,
                ],
                outcome_fp(delete3, 4),
                4,
                false,
            ),
            (
                [
                    revoked,
                    deleted,
                    pending_transfer,
                    ObligationStatus::PendingDeletion,
                ],
                outcome_fp(delete3, 99),
                99,
                false,
            ),
            // Dấu vết sao lưu conn(2), xóa conn(2) còn chờ.
            (
                [
                    deleted,
                    ObligationStatus::PendingDeletion,
                    transferred,
                    revoked,
                ],
                outcome_fp(delete_confirmed(), 6),
                6,
                false,
            ),
            // Dấu vết chuyển conn(1), xóa conn(1) còn chờ.
            (
                [ObligationStatus::PendingDeletion, deleted, revoked, deleted],
                outcome_fp(
                    ClosureObligationEvidenceKind::ProviderDeletionConfirmed {
                        target: ObligationRef::Backup,
                    },
                    5,
                ),
                5,
                false,
            ),
            // Thao tác cuối thu hồi conn(1) nhưng dấu vết chỉ conn(2);
            // thu hồi đúng conn(2) là đối chứng đạt; kết nối ngoài
            // danh sách và fingerprint ObserveOutcome mang kind thu
            // hồi đều bị chặn.
            (
                [deleted, revoked, transferred, revoked],
                revoke_fp(conn(1), 6),
                6,
                false,
            ),
            (
                [deleted, revoked, transferred, revoked],
                revoke_fp(conn(2), 6),
                6,
                true,
            ),
            (
                [deleted, revoked, transferred, revoked],
                revoke_fp(conn(9), 6),
                6,
                false,
            ),
            (
                [deleted, revoked, transferred, revoked],
                outcome_fp(
                    ClosureObligationEvidenceKind::AuthorizationRevoked {
                        connection: conn(2),
                    },
                    6,
                ),
                6,
                false,
            ),
            // Thao tác cuối chính là thu hồi conn(1) mà chuyển conn(1)
            // vẫn còn chờ.
            (
                [revoked, deleted, pending_transfer, deleted],
                revoke_fp(conn(1), 5),
                5,
                false,
            ),
        ];
        for (index, (statuses, fingerprint, generation, ok)) in cases.into_iter().enumerate() {
            let (record, bind) = make(statuses, fingerprint, generation);
            assert_eq!(
                AccountClosure::rehydrate(record, &bind).is_ok(),
                ok,
                "case {index}"
            );
        }
    }
    #[test]
    fn security_poc_recheck_recorded_outcome_exact_targets() {
        // Recheck recorded outcome đích exact: fingerprint
        // commit/xóa nguồn/timeout chỉ đạt khi đích là hạng mục
        // chuyển chủ ở đúng trạng thái thao tác tạo ra; đích xóa/
        // tham gia/sao lưu/không tồn tại hay trạng thái cần thêm một
        // mutation đều bị chặn. Đối chứng đạt cho từng loại.
        let transfer_deadline = 1100 + ACCOUNT_CLOSURE_TRANSFER_SECS;
        let pending_transfer = ObligationStatus::PendingTransfer {
            deadline: at(transfer_deadline),
        };
        let pending_deletion = ObligationStatus::PendingDeletion;
        let pending_source = ObligationStatus::PendingSourceDeletion;
        let departed = ObligationStatus::Completed(ObligationCompletedKind::Departed);
        let deleted = ObligationStatus::Completed(ObligationCompletedKind::Deleted);
        let transferred = ObligationStatus::Completed(ObligationCompletedKind::Transferred);
        let revoked = ObligationStatus::FailedUndeleted(ObligationFailedKind::AuthorizationRevoked);
        let initial = [
            pending_deletion,
            pending_transfer,
            departed,
            pending_deletion,
        ];
        // Thứ tự chuẩn: xóa space(1) conn(1), chuyển space(2)
        // conn(2), tham gia space(3), sao lưu server conn(3).
        let make = |statuses: [ObligationStatus; 4],
                    kind: ClosureObligationEvidenceKind,
                    recorded_at: i64,
                    generation: u64| {
            let mut agg = created();
            close_with(
                &mut agg,
                op(1),
                vec![
                    PlanItem::OwnedSpaceDelete {
                        space: space(1),
                        connection: conn(1),
                    },
                    PlanItem::OwnedSpaceTransfer {
                        space: space(2),
                        connection: conn(2),
                        transfer_id: transfer(2),
                    },
                    PlanItem::JoinedSpaceDeparture {
                        space: space(3),
                        choice: LeaveChoice::KeepItems,
                    },
                    backup(BackupDisposition::DeleteViaServer {
                        connection: conn(3),
                    }),
                ],
                vec![conn(1), conn(2), conn(3)],
                1100,
            )
            .unwrap();
            let mut record = agg.to_record();
            for (obligation, status) in record.obligations.iter_mut().zip(statuses) {
                obligation.status = status;
            }
            let has_pending = statuses.iter().any(|status| status.is_pending());
            let has_failed = statuses
                .iter()
                .any(|status| matches!(status, ObligationStatus::FailedUndeleted(_)));
            record.retained_connections = record
                .connections
                .iter()
                .copied()
                .filter(|connection| {
                    record.obligations.iter().any(|obligation| {
                        obligation.status.is_pending()
                            && item_connection(&obligation.item) == Some(*connection)
                    })
                })
                .collect();
            if has_pending {
                record.task_kind = DeletionTaskKind::Pending;
            } else {
                record.task_kind = DeletionTaskKind::Finished;
                record.finished_at = Some(at(recorded_at));
                record.task_outcome = Some(if has_failed {
                    DeletionTaskOutcome::SomeObjectsUndeleted
                } else {
                    DeletionTaskOutcome::AllObligationsCompleted
                });
                record.contact_email = None;
            }
            record.generation = generation;
            record.last_event_at = at(recorded_at);
            record.last_operation = Some(AccountClosureLastOperation {
                id: op(9),
                fingerprint: AccountClosureOperationFingerprint::ObserveOutcome {
                    closure_id: closure_id(),
                    kind,
                    base_generation: generation - 1,
                    resulting_generation: generation,
                },
                outcome: AccountClosureRecordedOutcome::Applied,
                recorded_at: at(recorded_at),
            });
            let mut bind = binding(&agg);
            bind.generation = generation;
            if !has_pending {
                bind.contact_email = None;
            }
            (record, bind)
        };
        let commit = |space| ClosureObligationEvidenceKind::TransferCommitted { space };
        let source = |space| ClosureObligationEvidenceKind::SourceDeletionConfirmed { space };
        let timeout = |space| ClosureObligationEvidenceKind::TransferTimedOut { space };
        let provider = |target| ClosureObligationEvidenceKind::ProviderDeletionConfirmed { target };
        let cases: Vec<(
            [ObligationStatus; 4],
            ClosureObligationEvidenceKind,
            i64,
            u64,
            bool,
        )> = vec![
            // Timeout đích xóa/tham gia/sao lưu tại đúng hạn chuyển
            // (cô lập đích exact khỏi mốc thời gian).
            (initial, timeout(space(1)), transfer_deadline, 3, false),
            (initial, timeout(space(3)), transfer_deadline, 3, false),
            // Timeout đích chuyển nhưng trạng thái đã đi xa hơn một
            // mutation (Deleted/PendingSourceDeletion).
            (
                [deleted, deleted, departed, deleted],
                timeout(space(2)),
                transfer_deadline,
                6,
                false,
            ),
            (
                [deleted, pending_source, departed, deleted],
                timeout(space(2)),
                transfer_deadline,
                5,
                false,
            ),
            // Commit/xóa nguồn đích xóa/tham gia.
            (initial, commit(space(1)), 1200, 3, false),
            (initial, commit(space(3)), 1200, 3, false),
            (initial, source(space(1)), 1200, 3, false),
            (initial, source(space(3)), 1200, 3, false),
            // Commit mà đích đã Transferred; xóa nguồn mà đích còn
            // PendingSourceDeletion.
            (
                [deleted, transferred, departed, deleted],
                commit(space(2)),
                1200,
                6,
                false,
            ),
            (
                [deleted, pending_source, departed, deleted],
                source(space(2)),
                1200,
                5,
                false,
            ),
            // Xóa provider đích tham gia/chuyển còn chờ/sao lưu còn
            // chờ hoặc đã thu hồi/space không tồn tại.
            (
                initial,
                provider(ObligationRef::OwnedSpace(space(3))),
                1200,
                3,
                false,
            ),
            (
                initial,
                provider(ObligationRef::OwnedSpace(space(2))),
                1200,
                3,
                false,
            ),
            (initial, provider(ObligationRef::Backup), 1200, 3, false),
            (
                [pending_deletion, pending_transfer, departed, revoked],
                provider(ObligationRef::Backup),
                1200,
                3,
                false,
            ),
            (
                initial,
                provider(ObligationRef::OwnedSpace(space(9))),
                1200,
                3,
                false,
            ),
            // Đối chứng đạt từng loại thao tác.
            (
                [
                    pending_deletion,
                    pending_deletion,
                    departed,
                    pending_deletion,
                ],
                timeout(space(2)),
                transfer_deadline,
                3,
                true,
            ),
            (
                [pending_deletion, pending_source, departed, pending_deletion],
                commit(space(2)),
                transfer_deadline - 1,
                3,
                true,
            ),
            (
                [pending_deletion, transferred, departed, pending_deletion],
                source(space(2)),
                1200,
                4,
                true,
            ),
            (
                [pending_deletion, pending_transfer, departed, deleted],
                provider(ObligationRef::Backup),
                1200,
                3,
                true,
            ),
        ];
        for (index, (statuses, kind, recorded_at, generation, ok)) in cases.into_iter().enumerate()
        {
            let (record, bind) = make(statuses, kind, recorded_at, generation);
            assert_eq!(
                AccountClosure::rehydrate(record, &bind).is_ok(),
                ok,
                "case {index}"
            );
        }
        // Sao lưu/xóa PendingDeletion từ lúc đóng không làm
        // fingerprint timeout đích chuyển thành thao tác từng xảy
        // ra khi chính space chuyển còn PendingTransfer.
        let (record, bind) = make(initial, timeout(space(2)), transfer_deadline, 3);
        assert!(AccountClosure::rehydrate(record, &bind).is_err());
    }

    #[test]
    fn security_poc_recheck_transfer_timing_boundaries_minus_equal_plus() {
        // Recheck biên -1/=/+1: commit trước hạn chuyển, timeout tại/
        // sau hạn, chuyển PendingDeletion/Deleted chỉ tồn tại tại/
        // sau hạn kể cả thao tác cuối là kết cục khác; kết thúc bằng
        // bằng chứng trước hạn xóa 30 ngày, hết hạn observe_time tại/
        // sau hạn đó và phải có dấu vết DeadlineExpired.
        let transfer_deadline = 1100 + ACCOUNT_CLOSURE_TRANSFER_SECS;
        let deletion_deadline = 1100 + BACKGROUND_DELETION_RETENTION_SECS;
        let pending_deletion = ObligationStatus::PendingDeletion;
        let pending_source = ObligationStatus::PendingSourceDeletion;
        let deleted = ObligationStatus::Completed(ObligationCompletedKind::Deleted);
        let transferred = ObligationStatus::Completed(ObligationCompletedKind::Transferred);
        // Thứ tự chuẩn: xóa space(2) conn(2), chuyển space(1)
        // conn(1), sao lưu server conn(3).
        let make = |statuses: [ObligationStatus; 3],
                    kind: ClosureObligationEvidenceKind,
                    recorded_at: i64,
                    generation: u64| {
            let mut agg = created();
            close_with(
                &mut agg,
                op(1),
                vec![
                    PlanItem::OwnedSpaceTransfer {
                        space: space(1),
                        connection: conn(1),
                        transfer_id: transfer(1),
                    },
                    PlanItem::OwnedSpaceDelete {
                        space: space(2),
                        connection: conn(2),
                    },
                    backup(BackupDisposition::DeleteViaServer {
                        connection: conn(3),
                    }),
                ],
                vec![conn(1), conn(2), conn(3)],
                1100,
            )
            .unwrap();
            let mut record = agg.to_record();
            for (obligation, status) in record.obligations.iter_mut().zip(statuses) {
                obligation.status = status;
            }
            let has_pending = statuses.iter().any(|status| status.is_pending());
            record.retained_connections = record
                .connections
                .iter()
                .copied()
                .filter(|connection| {
                    record.obligations.iter().any(|obligation| {
                        obligation.status.is_pending()
                            && item_connection(&obligation.item) == Some(*connection)
                    })
                })
                .collect();
            if has_pending {
                record.task_kind = DeletionTaskKind::Pending;
            } else {
                record.task_kind = DeletionTaskKind::Finished;
                record.finished_at = Some(at(recorded_at));
                record.task_outcome = Some(DeletionTaskOutcome::AllObligationsCompleted);
                record.contact_email = None;
            }
            record.generation = generation;
            record.last_event_at = at(recorded_at);
            record.last_operation = Some(AccountClosureLastOperation {
                id: op(9),
                fingerprint: AccountClosureOperationFingerprint::ObserveOutcome {
                    closure_id: closure_id(),
                    kind,
                    base_generation: generation - 1,
                    resulting_generation: generation,
                },
                outcome: AccountClosureRecordedOutcome::Applied,
                recorded_at: at(recorded_at),
            });
            let mut bind = binding(&agg);
            bind.generation = generation;
            if !has_pending {
                bind.contact_email = None;
            }
            (record, bind)
        };
        let commit = ClosureObligationEvidenceKind::TransferCommitted { space: space(1) };
        let timeout = ClosureObligationEvidenceKind::TransferTimedOut { space: space(1) };
        let delete2 = ClosureObligationEvidenceKind::ProviderDeletionConfirmed {
            target: ObligationRef::OwnedSpace(space(2)),
        };
        let cases: Vec<(
            [ObligationStatus; 3],
            ClosureObligationEvidenceKind,
            i64,
            u64,
            bool,
        )> = vec![
            // Commit là thao tác cuối: -1 đạt, =/+1 chặn.
            (
                [pending_deletion, pending_source, pending_deletion],
                commit,
                transfer_deadline - 1,
                3,
                true,
            ),
            (
                [pending_deletion, pending_source, pending_deletion],
                commit,
                transfer_deadline,
                3,
                false,
            ),
            (
                [pending_deletion, pending_source, pending_deletion],
                commit,
                transfer_deadline + 1,
                3,
                false,
            ),
            // Timeout là thao tác cuối: -1 chặn, =/+1 đạt.
            (
                [pending_deletion, pending_deletion, pending_deletion],
                timeout,
                transfer_deadline - 1,
                3,
                false,
            ),
            (
                [pending_deletion, pending_deletion, pending_deletion],
                timeout,
                transfer_deadline,
                3,
                true,
            ),
            (
                [pending_deletion, pending_deletion, pending_deletion],
                timeout,
                transfer_deadline + 1,
                3,
                true,
            ),
            // Chuyển PendingDeletion cạnh thao tác cuối xóa khác:
            // mốc sự kiện cuối -1 chặn, =/+1 đạt.
            (
                [deleted, pending_deletion, pending_deletion],
                delete2,
                transfer_deadline - 1,
                4,
                false,
            ),
            (
                [deleted, pending_deletion, pending_deletion],
                delete2,
                transfer_deadline,
                4,
                true,
            ),
            (
                [deleted, pending_deletion, pending_deletion],
                delete2,
                transfer_deadline + 1,
                4,
                true,
            ),
            // Chuyển Deleted kết thúc: -1 chặn, =/+1 đạt.
            (
                [deleted, deleted, deleted],
                delete_confirmed(),
                transfer_deadline - 1,
                6,
                false,
            ),
            (
                [deleted, deleted, deleted],
                delete_confirmed(),
                transfer_deadline,
                6,
                true,
            ),
            (
                [deleted, deleted, deleted],
                delete_confirmed(),
                transfer_deadline + 1,
                6,
                true,
            ),
            // Xóa nguồn sau hạn chuyển vẫn đạt (commit trước hạn,
            // nguồn xóa muộn trong 30 ngày).
            (
                [pending_deletion, transferred, pending_deletion],
                ClosureObligationEvidenceKind::SourceDeletionConfirmed { space: space(1) },
                transfer_deadline + 100,
                4,
                true,
            ),
        ];
        for (index, (statuses, kind, recorded_at, generation, ok)) in cases.into_iter().enumerate()
        {
            let (record, bind) = make(statuses, kind, recorded_at, generation);
            assert_eq!(
                AccountClosure::rehydrate(record, &bind).is_ok(),
                ok,
                "case {index}"
            );
        }
        // Commit là thao tác cuối mà space chuyển khác đã Deleted:
        // trước hạn bị bất biến toàn cục chặn, tại hạn bị mốc commit
        // chặn — không phía nào của hạn lách được.
        for recorded_at in [transfer_deadline - 1, transfer_deadline] {
            let mut agg = created();
            close_with(
                &mut agg,
                op(1),
                vec![
                    PlanItem::OwnedSpaceTransfer {
                        space: space(1),
                        connection: conn(1),
                        transfer_id: transfer(1),
                    },
                    PlanItem::OwnedSpaceTransfer {
                        space: space(2),
                        connection: conn(2),
                        transfer_id: transfer(2),
                    },
                    backup(BackupDisposition::NoBackup),
                ],
                vec![conn(1), conn(2)],
                1100,
            )
            .unwrap();
            let mut record = agg.to_record();
            record.obligations[0].status = pending_source;
            record.obligations[1].status = deleted;
            record.retained_connections = vec![conn(1)];
            record.generation = 5;
            record.last_event_at = at(recorded_at);
            record.last_operation = Some(AccountClosureLastOperation {
                id: op(5),
                fingerprint: AccountClosureOperationFingerprint::ObserveOutcome {
                    closure_id: closure_id(),
                    kind: commit,
                    base_generation: 4,
                    resulting_generation: 5,
                },
                outcome: AccountClosureRecordedOutcome::Applied,
                recorded_at: at(recorded_at),
            });
            let mut bind = binding(&agg);
            bind.generation = 5;
            assert!(AccountClosure::rehydrate(record, &bind).is_err());
        }
        // Biên hạn xóa 30 ngày cho từng đường kết thúc.
        let make_finished = |status: ObligationStatus,
                             fingerprint: Option<AccountClosureOperationFingerprint>,
                             finished_at: i64| {
            let agg = closed_delete();
            let mut record = agg.to_record();
            record.obligations[0].status = status;
            record.task_kind = DeletionTaskKind::Finished;
            record.finished_at = Some(at(finished_at));
            record.task_outcome = Some(if matches!(status, ObligationStatus::FailedUndeleted(_)) {
                DeletionTaskOutcome::SomeObjectsUndeleted
            } else {
                DeletionTaskOutcome::AllObligationsCompleted
            });
            record.contact_email = None;
            record.retained_connections.clear();
            record.generation = 3;
            record.last_event_at = at(finished_at);
            record.last_operation = fingerprint.map(|fingerprint| AccountClosureLastOperation {
                id: op(2),
                fingerprint,
                outcome: AccountClosureRecordedOutcome::Applied,
                recorded_at: at(finished_at),
            });
            let mut bind = binding(&agg);
            bind.generation = 3;
            bind.contact_email = None;
            (record, bind)
        };
        let provider_fp = || AccountClosureOperationFingerprint::ObserveOutcome {
            closure_id: closure_id(),
            kind: delete_confirmed(),
            base_generation: 2,
            resulting_generation: 3,
        };
        let revoke_fp = || AccountClosureOperationFingerprint::ObserveAuthorizationRevoked {
            closure_id: closure_id(),
            connection: conn(1),
            base_generation: 2,
            resulting_generation: 3,
        };
        let revoked = ObligationStatus::FailedUndeleted(ObligationFailedKind::AuthorizationRevoked);
        let expired = ObligationStatus::FailedUndeleted(ObligationFailedKind::DeadlineExpired);
        for (status, fingerprint, finished_at, ok) in [
            (deleted, Some(provider_fp()), deletion_deadline - 1, true),
            (deleted, Some(provider_fp()), deletion_deadline, false),
            (deleted, Some(provider_fp()), deletion_deadline + 1, false),
            (revoked, Some(revoke_fp()), deletion_deadline - 1, true),
            (revoked, Some(revoke_fp()), deletion_deadline, false),
            (expired, None, deletion_deadline - 1, false),
            (expired, None, deletion_deadline, true),
            (expired, None, deletion_deadline + 1, true),
            // Hết hạn không dấu vết DeadlineExpired không phải kết
            // thúc observe_time.
            (deleted, None, deletion_deadline, false),
        ] {
            let (record, bind) = make_finished(status, fingerprint, finished_at);
            assert_eq!(
                AccountClosure::rehydrate(record, &bind).is_ok(),
                ok,
                "finished_at={finished_at}"
            );
        }
    }
    #[test]
    fn security_poc_recheck_live_timeout_window_terminal_and_exact_retry() {
        // Recheck timeout trực tiếp: observed_at tại/sau hạn chuyển
        // là điều kiện cần nhưng chưa đủ — cửa sổ bằng chứng (sàn
        // mốc sự kiện cuối, chứa now, trần độ dài), pha đích và hạn
        // xóa 30 ngày vẫn chặn; tác vụ terminal chỉ NoChange với
        // bằng chứng timeout khả thi, quan sát sớm vẫn InvalidPhase;
        // thử lại exact không nhân đôi hiệu ứng/generation.
        let transfer_deadline = 1100 + ACCOUNT_CLOSURE_TRANSFER_SECS;
        let deletion_deadline = 1100 + BACKGROUND_DELETION_RETENTION_SECS;
        let timeout = ClosureObligationEvidenceKind::TransferTimedOut { space: space(1) };
        // (observed, valid_until, now, kết quả kỳ vọng)
        let cases: Vec<(
            i64,
            i64,
            i64,
            Result<AccountClosureOutcome, AccountClosureError>,
        )> = vec![
            (
                transfer_deadline - 1,
                transfer_deadline + 100,
                transfer_deadline - 1,
                Err(AccountClosureError::InvalidPhase),
            ),
            (
                transfer_deadline - 1,
                transfer_deadline + 100,
                transfer_deadline,
                Err(AccountClosureError::InvalidPhase),
            ),
            (
                transfer_deadline - 1,
                transfer_deadline + 100,
                transfer_deadline + 50,
                Err(AccountClosureError::InvalidPhase),
            ),
            (
                transfer_deadline,
                transfer_deadline + 100,
                transfer_deadline - 1,
                Err(AccountClosureError::EvidenceOutsideValidityWindow),
            ),
            (
                transfer_deadline + 10,
                transfer_deadline + 110,
                transfer_deadline,
                Err(AccountClosureError::EvidenceOutsideValidityWindow),
            ),
            (
                transfer_deadline,
                transfer_deadline,
                transfer_deadline,
                Err(AccountClosureError::EvidenceOutsideValidityWindow),
            ),
            (
                transfer_deadline,
                transfer_deadline + 100,
                transfer_deadline + 100,
                Err(AccountClosureError::EvidenceOutsideValidityWindow),
            ),
            (
                transfer_deadline,
                transfer_deadline + 301,
                transfer_deadline,
                Err(AccountClosureError::EvidenceWindowTooLong),
            ),
            // Cửa sổ quá dài bị chặn trước pha timeout quan sát sớm.
            (
                transfer_deadline - 1,
                transfer_deadline + 300,
                transfer_deadline,
                Err(AccountClosureError::EvidenceWindowTooLong),
            ),
            (
                deletion_deadline - 10,
                deletion_deadline + 90,
                deletion_deadline,
                Err(AccountClosureError::InvalidPhase),
            ),
        ];
        for (observed, valid_until, now, expected) in cases {
            let mut agg = closed_transfer();
            let ev = evidence_axes(
                account(),
                closure_id(),
                op(2),
                agg.generation(),
                timeout,
                observed,
                valid_until,
            );
            assert_eq!(
                agg.observe_obligation_outcome(ev, policy(), at(now)),
                expected,
                "observed={observed} valid_until={valid_until} now={now}"
            );
            assert_eq!(agg.generation(), 2);
            assert_eq!(
                status_of(&agg, ObligationRef::OwnedSpace(space(1))),
                ObligationStatus::PendingTransfer {
                    deadline: at(transfer_deadline),
                }
            );
        }
        // Đối chứng đạt: tại hạn, trình muộn trong cửa sổ, và ngay
        // trước hạn xóa 30 ngày.
        for (observed, valid_until, now) in [
            (
                transfer_deadline,
                transfer_deadline + 100,
                transfer_deadline,
            ),
            (
                transfer_deadline,
                transfer_deadline + 100,
                transfer_deadline + 99,
            ),
            (
                transfer_deadline + 10,
                transfer_deadline + 110,
                transfer_deadline + 10,
            ),
            (
                deletion_deadline - 10,
                deletion_deadline + 90,
                deletion_deadline - 1,
            ),
        ] {
            let mut agg = closed_transfer();
            let ev = evidence_axes(
                account(),
                closure_id(),
                op(2),
                agg.generation(),
                timeout,
                observed,
                valid_until,
            );
            assert!(matches!(
                agg.observe_obligation_outcome(ev, policy(), at(now)),
                Ok(AccountClosureOutcome::Applied { .. })
            ));
            assert_eq!(agg.generation(), 3);
            assert_eq!(
                status_of(&agg, ObligationRef::OwnedSpace(space(1))),
                ObligationStatus::PendingDeletion
            );
        }
        // observed_at tại/sau hạn chuyển nhưng trước mốc sự kiện
        // cuối (một mutation khác đã ghi sau đó) vẫn ngoài cửa sổ.
        let mut agg = created();
        close_with(
            &mut agg,
            op(1),
            vec![
                PlanItem::OwnedSpaceTransfer {
                    space: space(1),
                    connection: conn(1),
                    transfer_id: transfer(1),
                },
                PlanItem::OwnedSpaceDelete {
                    space: space(2),
                    connection: conn(1),
                },
                backup(BackupDisposition::NoBackup),
            ],
            vec![conn(1)],
            1100,
        )
        .unwrap();
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::ProviderDeletionConfirmed {
                target: ObligationRef::OwnedSpace(space(2)),
            },
            transfer_deadline + 50,
        );
        agg.observe_obligation_outcome(ev, policy(), at(transfer_deadline + 50))
            .unwrap();
        let ev = evidence_axes(
            account(),
            closure_id(),
            op(3),
            agg.generation(),
            timeout,
            transfer_deadline,
            transfer_deadline + 300,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(transfer_deadline + 60)),
            Err(AccountClosureError::EvidenceOutsideValidityWindow)
        );
        assert_eq!(agg.generation(), 3);
        // Đích timeout sai loại hạng mục trực tiếp: xóa/sao lưu sai
        // pha, tham gia không có ref nghĩa vụ.
        let mut agg = created();
        close_with(
            &mut agg,
            op(1),
            vec![
                PlanItem::OwnedSpaceDelete {
                    space: space(1),
                    connection: conn(1),
                },
                PlanItem::JoinedSpaceDeparture {
                    space: space(3),
                    choice: LeaveChoice::KeepItems,
                },
                backup(BackupDisposition::DeleteViaServer {
                    connection: conn(1),
                }),
            ],
            vec![conn(1)],
            1100,
        )
        .unwrap();
        for (kind, expected) in [
            (
                ClosureObligationEvidenceKind::TransferTimedOut { space: space(1) },
                AccountClosureError::InvalidPhase,
            ),
            (
                ClosureObligationEvidenceKind::TransferTimedOut { space: space(3) },
                AccountClosureError::EvidenceMismatch,
            ),
        ] {
            let ev = evidence(&agg, op(2), kind, transfer_deadline);
            assert_eq!(
                agg.observe_obligation_outcome(ev, policy(), at(transfer_deadline)),
                Err(expected)
            );
        }
        assert_eq!(agg.generation(), 2);
        // Đã commit thì timeout không còn pha, kể cả tại/sau hạn.
        let mut agg = closed_transfer();
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::TransferCommitted { space: space(1) },
            1200,
        );
        agg.observe_obligation_outcome(ev, policy(), at(1200))
            .unwrap();
        let ev = evidence(&agg, op(3), timeout, transfer_deadline);
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(transfer_deadline)),
            Err(AccountClosureError::InvalidPhase)
        );
        assert_eq!(agg.generation(), 3);
        // Terminal (thu hồi hết / chuyển xong): timeout khả thi là
        // NoChange, quan sát sớm vẫn InvalidPhase, không tăng
        // generation hay phát hiệu ứng lần hai.
        let mut revoked_agg = closed_transfer();
        let ev = evidence(
            &revoked_agg,
            op(2),
            ClosureObligationEvidenceKind::AuthorizationRevoked {
                connection: conn(1),
            },
            1200,
        );
        revoked_agg
            .observe_authorization_revoked(ev, policy(), at(1200))
            .unwrap();
        let mut transferred_agg = closed_transfer();
        let ev = evidence(
            &transferred_agg,
            op(2),
            ClosureObligationEvidenceKind::TransferCommitted { space: space(1) },
            1200,
        );
        transferred_agg
            .observe_obligation_outcome(ev, policy(), at(1200))
            .unwrap();
        let ev = evidence(
            &transferred_agg,
            op(3),
            ClosureObligationEvidenceKind::SourceDeletionConfirmed { space: space(1) },
            1300,
        );
        transferred_agg
            .observe_obligation_outcome(ev, policy(), at(1300))
            .unwrap();
        for (agg, generation) in [(&mut revoked_agg, 3), (&mut transferred_agg, 4)] {
            let ev = evidence_axes(
                account(),
                closure_id(),
                op(9),
                generation,
                timeout,
                transfer_deadline - 1,
                transfer_deadline + 100,
            );
            assert_eq!(
                agg.observe_obligation_outcome(ev, policy(), at(transfer_deadline)),
                Err(AccountClosureError::InvalidPhase)
            );
            let ev = evidence_axes(
                account(),
                closure_id(),
                op(9),
                generation,
                timeout,
                transfer_deadline,
                transfer_deadline + 100,
            );
            assert_eq!(
                agg.observe_obligation_outcome(ev, policy(), at(transfer_deadline + 50)),
                Ok(AccountClosureOutcome::NoChange)
            );
            assert_eq!(agg.generation(), generation);
        }
        // Không cần tác vụ: đích timeout không tồn tại trong kế hoạch.
        let mut agg = created();
        close_with(
            &mut agg,
            op(1),
            vec![backup(BackupDisposition::NoBackup)],
            vec![],
            1100,
        )
        .unwrap();
        let ev = evidence(&agg, op(2), timeout, transfer_deadline);
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(transfer_deadline)),
            Err(AccountClosureError::EvidenceMismatch)
        );
        // Thử lại exact timeout: bằng chứng tươi cùng trục nhận
        // AlreadyApplied; quan sát sớm hơn mốc ghi bị cửa sổ chặn;
        // khác kind/đường thu hồi là xung đột; generation kỳ vọng
        // cũ/mới đều lệch gắn kết.
        let mut agg = closed_transfer();
        let ev = evidence(&agg, op(2), timeout, transfer_deadline);
        agg.observe_obligation_outcome(ev, policy(), at(transfer_deadline))
            .unwrap();
        let ev = evidence_axes(
            account(),
            closure_id(),
            op(2),
            3,
            timeout,
            transfer_deadline,
            transfer_deadline + 100,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(transfer_deadline + 10)),
            Ok(AccountClosureOutcome::AlreadyApplied)
        );
        let ev = evidence_axes(
            account(),
            closure_id(),
            op(2),
            3,
            timeout,
            transfer_deadline - 1,
            transfer_deadline + 100,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(transfer_deadline + 10)),
            Err(AccountClosureError::EvidenceOutsideValidityWindow)
        );
        for kind in [
            ClosureObligationEvidenceKind::TransferCommitted { space: space(1) },
            delete_confirmed(),
        ] {
            let ev = evidence_axes(
                account(),
                closure_id(),
                op(2),
                3,
                kind,
                transfer_deadline,
                transfer_deadline + 100,
            );
            assert_eq!(
                agg.observe_obligation_outcome(ev, policy(), at(transfer_deadline + 10)),
                Err(AccountClosureError::OperationConflict)
            );
        }
        let ev = evidence_axes(
            account(),
            closure_id(),
            op(2),
            3,
            ClosureObligationEvidenceKind::AuthorizationRevoked {
                connection: conn(1),
            },
            transfer_deadline,
            transfer_deadline + 100,
        );
        assert_eq!(
            agg.observe_authorization_revoked(ev, policy(), at(transfer_deadline + 10)),
            Err(AccountClosureError::OperationConflict)
        );
        for expected_generation in [2, 4] {
            let ev = evidence_axes(
                account(),
                closure_id(),
                op(2),
                expected_generation,
                timeout,
                transfer_deadline,
                transfer_deadline + 100,
            );
            assert_eq!(
                agg.observe_obligation_outcome(ev, policy(), at(transfer_deadline + 10)),
                Err(AccountClosureError::EvidenceMismatch)
            );
        }
        assert_eq!(agg.generation(), 3);
        // Phát lại timeout sau mutation tiếp theo: terminal là
        // NoChange, còn chờ nghĩa vụ khác là InvalidPhase — không
        // đường nào thành AlreadyApplied lần hai ở domain.
        let ev = evidence(&agg, op(3), delete_confirmed(), transfer_deadline + 10);
        agg.observe_obligation_outcome(ev, policy(), at(transfer_deadline + 10))
            .unwrap();
        let ev = evidence_axes(
            account(),
            closure_id(),
            op(2),
            agg.generation(),
            timeout,
            transfer_deadline + 10,
            transfer_deadline + 110,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(transfer_deadline + 20)),
            Ok(AccountClosureOutcome::NoChange)
        );
        assert_eq!(agg.generation(), 4);
        let mut agg = created();
        close_with(
            &mut agg,
            op(1),
            vec![
                PlanItem::OwnedSpaceTransfer {
                    space: space(1),
                    connection: conn(1),
                    transfer_id: transfer(1),
                },
                PlanItem::OwnedSpaceDelete {
                    space: space(2),
                    connection: conn(1),
                },
                backup(BackupDisposition::NoBackup),
            ],
            vec![conn(1)],
            1100,
        )
        .unwrap();
        let ev = evidence(&agg, op(2), timeout, transfer_deadline);
        agg.observe_obligation_outcome(ev, policy(), at(transfer_deadline))
            .unwrap();
        let ev = evidence(&agg, op(3), delete_confirmed(), transfer_deadline + 10);
        agg.observe_obligation_outcome(ev, policy(), at(transfer_deadline + 10))
            .unwrap();
        let ev = evidence_axes(
            account(),
            closure_id(),
            op(2),
            agg.generation(),
            timeout,
            transfer_deadline + 10,
            transfer_deadline + 110,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(transfer_deadline + 20)),
            Err(AccountClosureError::InvalidPhase)
        );
        assert_eq!(agg.generation(), 4);
        // Thử lại exact commit trình sau hạn chuyển vẫn
        // AlreadyApplied (commit đã ghi trước hạn).
        let mut agg = closed_transfer();
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::TransferCommitted { space: space(1) },
            transfer_deadline - 1,
        );
        agg.observe_obligation_outcome(ev, policy(), at(transfer_deadline - 1))
            .unwrap();
        let ev = evidence_axes(
            account(),
            closure_id(),
            op(2),
            3,
            ClosureObligationEvidenceKind::TransferCommitted { space: space(1) },
            transfer_deadline - 1,
            transfer_deadline + 50,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(transfer_deadline + 10)),
            Ok(AccountClosureOutcome::AlreadyApplied)
        );
        assert_eq!(agg.generation(), 3);
    }

    #[test]
    fn security_poc_recheck_exact_retry_confirm_and_revoke_axes() {
        // Recheck thử lại exact xác nhận đóng/thu hồi: khác closure/
        // kế hoạch/kết nối/email/thiết bị/phương thức cùng định danh
        // là xung đột; ExactRetry sau thao tác cuối khác (thu hồi,
        // hết hạn) không còn là thử lại exact.
        let mut agg = closed_delete();
        for (closure, plan, connections) in [
            (
                id(401, AccountClosureId::from_uuid),
                plan_delete(),
                vec![conn(1)],
            ),
            (
                closure_id(),
                vec![
                    PlanItem::OwnedSpaceDelete {
                        space: space(1),
                        connection: conn(1),
                    },
                    backup(BackupDisposition::Keep),
                ],
                vec![conn(1)],
            ),
            (closure_id(), plan_delete(), vec![conn(1), conn(2)]),
        ] {
            assert_eq!(
                agg.confirm_closure(
                    &snapshot(),
                    op(1),
                    closure,
                    plan,
                    connections,
                    ClosureConfirmationEvidence::ExactRetry,
                    policy(),
                    at(1200),
                ),
                Err(AccountClosureError::OperationConflict)
            );
        }
        let other_email_snapshot = snapshot_axes(
            account(),
            AccountState::Active,
            AccountRestriction::None,
            other_email(),
            ActiveVaultTransferState::None,
            Some(primary()),
            DeviceTrustState::TrustedPrimary,
        );
        assert_eq!(
            agg.confirm_closure(
                &other_email_snapshot,
                op(1),
                closure_id(),
                plan_delete(),
                vec![conn(1)],
                ClosureConfirmationEvidence::ExactRetry,
                policy(),
                at(1200),
            ),
            Err(AccountClosureError::OperationConflict)
        );
        for grant in [
            grant_axes(
                op(1),
                account(),
                secondary(),
                SensitiveAction::DeleteAccount,
                ReauthenticationMethod::VaultPassword,
                1200,
                1300,
            ),
            grant_axes(
                op(1),
                account(),
                primary(),
                SensitiveAction::DeleteAccount,
                ReauthenticationMethod::BiometricCurrentSet,
                1200,
                1300,
            ),
        ] {
            assert_eq!(
                agg.confirm_closure(
                    &snapshot(),
                    op(1),
                    closure_id(),
                    plan_delete(),
                    vec![conn(1)],
                    ClosureConfirmationEvidence::FreshGrant(grant),
                    policy(),
                    at(1200),
                ),
                Err(AccountClosureError::OperationConflict)
            );
        }
        assert_eq!(agg.generation(), 2);
        // ExactRetry đóng sau kết thúc thu hồi/hết hạn: thao tác
        // cuối không còn là xác nhận đóng.
        let mut agg = closed_delete();
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::AuthorizationRevoked {
                connection: conn(1),
            },
            1200,
        );
        agg.observe_authorization_revoked(ev, policy(), at(1200))
            .unwrap();
        assert_eq!(
            agg.confirm_closure(
                &snapshot(),
                op(1),
                closure_id(),
                plan_delete(),
                vec![conn(1)],
                ClosureConfirmationEvidence::ExactRetry,
                policy(),
                at(1300),
            ),
            Err(AccountClosureError::GrantMismatch)
        );
        // Thử lại exact thu hồi: cùng trục AlreadyApplied, khác kết
        // nối/đường kết cục là xung đột.
        let ev = evidence_axes(
            account(),
            closure_id(),
            op(2),
            3,
            ClosureObligationEvidenceKind::AuthorizationRevoked {
                connection: conn(1),
            },
            1200,
            1300,
        );
        assert_eq!(
            agg.observe_authorization_revoked(ev, policy(), at(1250)),
            Ok(AccountClosureOutcome::AlreadyApplied)
        );
        let ev = evidence_axes(
            account(),
            closure_id(),
            op(2),
            3,
            ClosureObligationEvidenceKind::AuthorizationRevoked {
                connection: conn(2),
            },
            1200,
            1300,
        );
        assert_eq!(
            agg.observe_authorization_revoked(ev, policy(), at(1250)),
            Err(AccountClosureError::OperationConflict)
        );
        let ev = evidence_axes(
            account(),
            closure_id(),
            op(2),
            3,
            ClosureObligationEvidenceKind::AuthorizationRevoked {
                connection: conn(1),
            },
            1200,
            1300,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(1250)),
            Err(AccountClosureError::OperationConflict)
        );
        assert_eq!(agg.generation(), 3);
        let mut agg = closed_delete();
        agg.observe_time(at(1100 + BACKGROUND_DELETION_RETENTION_SECS))
            .unwrap();
        assert_eq!(
            agg.confirm_closure(
                &snapshot(),
                op(1),
                closure_id(),
                plan_delete(),
                vec![conn(1)],
                ClosureConfirmationEvidence::ExactRetry,
                policy(),
                at(1100 + BACKGROUND_DELETION_RETENTION_SECS),
            ),
            Err(AccountClosureError::GrantMismatch)
        );
    }

    // ---- QA biên độc lập (Tester/QA, dữ liệu giả) ----
    fn qa_policy(
        max_grant_window_secs: i64,
        max_evidence_window_secs: i64,
        max_plan_items: u64,
    ) -> AccountClosurePolicy {
        AccountClosurePolicy {
            max_grant_window_secs,
            max_evidence_window_secs,
            max_plan_items,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn qa_confirm(
        agg: &mut AccountClosure,
        operation_id: AccountClosureOperationId,
        plan: Vec<PlanItem>,
        connections: Vec<CloudConnectionId>,
        policy: AccountClosurePolicy,
        now: i64,
        grant_observed: i64,
        grant_valid: i64,
    ) -> Result<AccountClosureOutcome, AccountClosureError> {
        agg.confirm_closure(
            &snapshot(),
            operation_id,
            closure_id(),
            plan,
            connections,
            ClosureConfirmationEvidence::FreshGrant(grant_axes(
                operation_id,
                account(),
                primary(),
                SensitiveAction::DeleteAccount,
                ReauthenticationMethod::VaultPassword,
                grant_observed,
                grant_valid,
            )),
            policy,
            at(now),
        )
    }

    fn qa_effects(outcome: AccountClosureOutcome) -> Vec<AccountClosureEffect> {
        match outcome {
            AccountClosureOutcome::Applied { effects } => effects,
            other => panic!("expected Applied, got {other:?}"),
        }
    }

    fn qa_state(
        agg: &AccountClosure,
    ) -> (
        AccountClosureState,
        u64,
        UnixSeconds,
        Vec<CloudConnectionId>,
        Vec<ObligationStatus>,
    ) {
        (
            agg.state(),
            agg.generation(),
            agg.last_event_at(),
            agg.retained_connections().to_vec(),
            agg.obligations().iter().map(|o| o.status()).collect(),
        )
    }

    fn qa_destroy(connection: CloudConnectionId) -> AccountClosureEffect {
        AccountClosureEffect::DestroyStoredRefreshToken { connection }
    }

    #[test]
    fn qa_policy_zero_one_max_and_plan_cap_exact_over() {
        // Từng trục policy 0/âm/MIN: InvalidPolicy trước mọi thứ, không đổi.
        for bad in [
            qa_policy(0, 300, 100),
            qa_policy(-1, 300, 100),
            qa_policy(i64::MIN, 300, 100),
            qa_policy(300, 0, 100),
            qa_policy(300, -1, 100),
            qa_policy(300, i64::MIN, 100),
            qa_policy(300, 300, 0),
        ] {
            let mut agg = created();
            let before = qa_state(&agg);
            assert_eq!(
                qa_confirm(
                    &mut agg,
                    op(1),
                    vec![backup(BackupDisposition::NoBackup)],
                    vec![],
                    bad,
                    1100,
                    1100,
                    1200,
                ),
                Err(AccountClosureError::InvalidPolicy)
            );
            assert_eq!(qa_state(&agg), before);
        }
        // Policy 1/1/1: cửa sổ grant đúng 1s, plan đúng 1 hạng mục.
        let mut agg = created();
        qa_confirm(
            &mut agg,
            op(1),
            vec![backup(BackupDisposition::NoBackup)],
            vec![],
            qa_policy(1, 1, 1),
            1100,
            1100,
            1101,
        )
        .unwrap();
        assert_eq!(agg.generation(), 2);
        // Policy evidence 1: cửa sổ đúng 1s qua, 2s bị chặn.
        let mut agg = closed_delete();
        let ev = evidence_axes(
            account(),
            closure_id(),
            op(2),
            agg.generation(),
            delete_confirmed(),
            1200,
            1202,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, qa_policy(1, 1, 1), at(1200)),
            Err(AccountClosureError::EvidenceWindowTooLong)
        );
        let ev = evidence_axes(
            account(),
            closure_id(),
            op(2),
            agg.generation(),
            delete_confirmed(),
            1200,
            1201,
        );
        agg.observe_obligation_outcome(ev, qa_policy(1, 1, 1), at(1200))
            .unwrap();
        // Policy grant đúng trần CTO 300, evidence đúng trần CTO
        // 900, plan MAX (chưa chốt trần CTO): grant cửa sổ 300,
        // evidence cửa sổ đúng 900 qua.
        let mut agg = created();
        qa_confirm(
            &mut agg,
            op(1),
            plan_delete(),
            vec![conn(1)],
            qa_policy(300, 900, u64::MAX),
            1100,
            1100,
            1400,
        )
        .unwrap();
        let ev = evidence_axes(
            account(),
            closure_id(),
            op(2),
            agg.generation(),
            delete_confirmed(),
            1200,
            2100,
        );
        agg.observe_obligation_outcome(ev, qa_policy(300, 900, u64::MAX), at(1200))
            .unwrap();
        // Cửa sổ evidence tràn i64 (MIN..MAX) dài hơn trần CTO 900: TooLong.
        let mut agg = closed_delete();
        let before = qa_state(&agg);
        let ev = evidence_axes(
            account(),
            closure_id(),
            op(2),
            agg.generation(),
            delete_confirmed(),
            i64::MIN,
            i64::MAX,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, qa_policy(300, 900, u64::MAX), at(1200),),
            Err(AccountClosureError::EvidenceWindowTooLong)
        );
        assert_eq!(qa_state(&agg), before);
        // max_plan_items đếm cả kết nối: đúng trần qua, trần-1 từ chối toàn bộ.
        for (cap, ok) in [(3_u64, true), (2, false), (1, false)] {
            let mut agg = created();
            let result = qa_confirm(
                &mut agg,
                op(1),
                plan_delete(),
                vec![conn(1)],
                qa_policy(300, 300, cap),
                1100,
                1100,
                1200,
            );
            assert_eq!(result.is_ok(), ok, "cap={cap}");
            if !ok {
                assert_eq!(agg.state(), AccountClosureState::Active);
                assert_eq!(agg.generation(), 1);
            }
        }
        // Kết nối không tham chiếu cũng đếm vào trần và bị hủy token ngay.
        let mut agg = created();
        let effects = qa_effects(
            qa_confirm(
                &mut agg,
                op(1),
                vec![backup(BackupDisposition::Keep)],
                vec![conn(2), conn(1)],
                qa_policy(300, 300, 3),
                1100,
                1100,
                1200,
            )
            .unwrap(),
        );
        assert_eq!(
            effects,
            vec![
                AccountClosureEffect::Audit(AccountClosureAuditKind::AccountClosed),
                AccountClosureEffect::RevokeAccountSessionsAndDevices,
                AccountClosureEffect::RevokePasskeyCredentials,
                AccountClosureEffect::DeletePushTokens,
                qa_destroy(conn(1)),
                qa_destroy(conn(2)),
            ]
        );
        assert_eq!(agg.connections(), &[conn(1), conn(2)]);
        assert!(agg.retained_connections().is_empty());
    }

    #[test]
    fn qa_plan_disposition_matrix_and_duplicate_roles() {
        // Ma trận disposition sao lưu × vai space; conn(3) luôn không
        // tham chiếu. Effects/trạng thái/giữ token-email exact từng ô.
        #[derive(Clone, Copy, PartialEq)]
        enum QaRole {
            None,
            Delete,
            Transfer,
            JoinedKeep,
            JoinedWithdraw,
        }
        for role in [
            QaRole::None,
            QaRole::Delete,
            QaRole::Transfer,
            QaRole::JoinedKeep,
            QaRole::JoinedWithdraw,
        ] {
            for backup_kind in 0..4_u8 {
                let disposition = match backup_kind {
                    0 => BackupDisposition::NoBackup,
                    1 => BackupDisposition::Keep,
                    2 => BackupDisposition::DeleteViaServer {
                        connection: conn(2),
                    },
                    _ => BackupDisposition::DeleteOnDeviceOnly,
                };
                let backup_status = match backup_kind {
                    0 => ObligationStatus::Completed(ObligationCompletedKind::NoBackup),
                    1 => ObligationStatus::Completed(ObligationCompletedKind::Kept),
                    2 => ObligationStatus::PendingDeletion,
                    _ => ObligationStatus::Completed(ObligationCompletedKind::SelfDeleteRequired),
                };
                let mut plan = vec![backup(disposition)];
                let mut connections = vec![conn(3)];
                let mut retained: Vec<CloudConnectionId> = Vec::new();
                if backup_kind == 2 {
                    connections.push(conn(2));
                    retained.push(conn(2));
                }
                let role_status = match role {
                    QaRole::None => None,
                    QaRole::Delete => {
                        plan.push(PlanItem::OwnedSpaceDelete {
                            space: space(1),
                            connection: conn(1),
                        });
                        connections.push(conn(1));
                        retained.push(conn(1));
                        Some(ObligationStatus::PendingDeletion)
                    }
                    QaRole::Transfer => {
                        plan.push(PlanItem::OwnedSpaceTransfer {
                            space: space(1),
                            connection: conn(1),
                            transfer_id: transfer(1),
                        });
                        connections.push(conn(1));
                        retained.push(conn(1));
                        Some(ObligationStatus::PendingTransfer {
                            deadline: at(1100 + ACCOUNT_CLOSURE_TRANSFER_SECS),
                        })
                    }
                    QaRole::JoinedKeep | QaRole::JoinedWithdraw => {
                        plan.push(PlanItem::JoinedSpaceDeparture {
                            space: space(1),
                            choice: if role == QaRole::JoinedKeep {
                                LeaveChoice::KeepItems
                            } else {
                                LeaveChoice::WithdrawOwnItems
                            },
                        });
                        Some(ObligationStatus::Completed(
                            ObligationCompletedKind::Departed,
                        ))
                    }
                };
                retained.sort_unstable();
                connections.sort_unstable();
                let has_pending = !retained.is_empty();
                let mut agg = created();
                let effects = qa_effects(
                    close_with(&mut agg, op(1), plan, connections.clone(), 1100).unwrap(),
                );
                let mut expected = vec![
                    AccountClosureEffect::Audit(AccountClosureAuditKind::AccountClosed),
                    AccountClosureEffect::RevokeAccountSessionsAndDevices,
                    AccountClosureEffect::RevokePasskeyCredentials,
                    AccountClosureEffect::DeletePushTokens,
                ];
                for connection in &connections {
                    if !retained.contains(connection) {
                        expected.push(qa_destroy(*connection));
                    }
                }
                if has_pending {
                    expected.push(AccountClosureEffect::RetainDeletionTaskContactEmail);
                }
                assert_eq!(
                    effects, expected,
                    "role={} backup={backup_kind}",
                    role as u8
                );
                assert_eq!(agg.retained_connections(), retained.as_slice());
                assert_eq!(
                    status_of(&agg, ObligationRef::Backup),
                    backup_status,
                    "backup={backup_kind}"
                );
                if let Some(status) = role_status {
                    let actual = agg
                        .obligations()
                        .iter()
                        .find(|o| item_space(o.item()) == Some(space(1)))
                        .unwrap()
                        .status();
                    assert_eq!(actual, status);
                }
                match agg.state() {
                    AccountClosureState::Closed {
                        contact_email,
                        task,
                        deletion_deadline,
                        ..
                    } => {
                        assert_eq!(
                            deletion_deadline,
                            at(1100 + BACKGROUND_DELETION_RETENTION_SECS)
                        );
                        if has_pending {
                            assert_eq!(contact_email, Some(email()));
                            assert_eq!(task, DeletionTaskState::Pending);
                        } else {
                            assert_eq!(contact_email, None);
                            assert_eq!(task, DeletionTaskState::NotRequired);
                        }
                    }
                    AccountClosureState::Active => panic!("must be closed"),
                }
            }
        }
        // Trùng vai/định danh/thiếu kết nối: InvalidPlan, không đổi trạng thái.
        let delete1 = || PlanItem::OwnedSpaceDelete {
            space: space(1),
            connection: conn(1),
        };
        let transfer1 = || PlanItem::OwnedSpaceTransfer {
            space: space(1),
            connection: conn(1),
            transfer_id: transfer(1),
        };
        let joined1 = |choice| PlanItem::JoinedSpaceDeparture {
            space: space(1),
            choice,
        };
        let bad_plans: Vec<(Vec<PlanItem>, Vec<CloudConnectionId>)> = vec![
            (
                vec![delete1(), transfer1(), backup(BackupDisposition::NoBackup)],
                vec![conn(1)],
            ),
            (
                vec![
                    delete1(),
                    joined1(LeaveChoice::KeepItems),
                    backup(BackupDisposition::NoBackup),
                ],
                vec![conn(1)],
            ),
            (
                vec![
                    transfer1(),
                    joined1(LeaveChoice::WithdrawOwnItems),
                    backup(BackupDisposition::NoBackup),
                ],
                vec![conn(1)],
            ),
            (
                vec![
                    joined1(LeaveChoice::KeepItems),
                    joined1(LeaveChoice::WithdrawOwnItems),
                    backup(BackupDisposition::NoBackup),
                ],
                vec![],
            ),
            (
                vec![
                    delete1(),
                    PlanItem::OwnedSpaceDelete {
                        space: space(1),
                        connection: conn(2),
                    },
                    backup(BackupDisposition::NoBackup),
                ],
                vec![conn(1), conn(2)],
            ),
            // transfer_id trùng trên hai space khác nhau.
            (
                vec![
                    transfer1(),
                    PlanItem::OwnedSpaceTransfer {
                        space: space(2),
                        connection: conn(1),
                        transfer_id: transfer(1),
                    },
                    backup(BackupDisposition::NoBackup),
                ],
                vec![conn(1)],
            ),
            // Hai hạng mục sao lưu / thiếu sao lưu / plan rỗng.
            (
                vec![
                    backup(BackupDisposition::NoBackup),
                    backup(BackupDisposition::Keep),
                ],
                vec![],
            ),
            (vec![delete1()], vec![conn(1)]),
            (vec![], vec![]),
            // Kết nối trùng; kết nối tham chiếu thiếu từng loại hạng mục.
            (
                vec![delete1(), backup(BackupDisposition::NoBackup)],
                vec![conn(1), conn(1)],
            ),
            (
                vec![delete1(), backup(BackupDisposition::NoBackup)],
                vec![conn(2)],
            ),
            (
                vec![transfer1(), backup(BackupDisposition::NoBackup)],
                vec![],
            ),
            (
                vec![backup(BackupDisposition::DeleteViaServer {
                    connection: conn(2),
                })],
                vec![conn(1)],
            ),
        ];
        for (plan, connections) in bad_plans {
            let mut agg = created();
            let before = qa_state(&agg);
            assert_eq!(
                close_with(&mut agg, op(1), plan, connections, 1100),
                Err(AccountClosureError::InvalidPlan)
            );
            assert_eq!(qa_state(&agg), before);
        }
    }
    #[test]
    fn qa_deadline_boundaries_transfer_and_deletion_minus_equal_plus() {
        let transfer_deadline = 1100 + ACCOUNT_CLOSURE_TRANSFER_SECS;
        let deletion_deadline = 1100 + BACKGROUND_DELETION_RETENTION_SECS;
        let commit = ClosureObligationEvidenceKind::TransferCommitted { space: space(1) };
        let timeout = ClosureObligationEvidenceKind::TransferTimedOut { space: space(1) };
        let source = ClosureObligationEvidenceKind::SourceDeletionConfirmed { space: space(1) };
        // Commit: deadline-1 qua; = và +1 sai pha, không đổi; sau đó
        // timeout tại deadline vẫn đi được trên cùng aggregate.
        let mut agg = closed_transfer();
        let ev = evidence(&agg, op(2), commit, transfer_deadline - 1);
        agg.observe_obligation_outcome(ev, policy(), at(transfer_deadline - 1))
            .unwrap();
        assert_eq!(
            status_of(&agg, ObligationRef::OwnedSpace(space(1))),
            ObligationStatus::PendingSourceDeletion
        );
        for now in [transfer_deadline, transfer_deadline + 1] {
            let mut agg = closed_transfer();
            let before = qa_state(&agg);
            let ev = evidence(&agg, op(2), commit, now);
            assert_eq!(
                agg.observe_obligation_outcome(ev, policy(), at(now)),
                Err(AccountClosureError::InvalidPhase),
                "commit now={now}"
            );
            assert_eq!(qa_state(&agg), before);
            let ev = evidence(&agg, op(3), timeout, transfer_deadline.max(now));
            // Trình tại now nhưng quan sát đúng deadline (<= now, cửa sổ
            // observed..observed+100 phải chứa now: chỉ dùng khi now =
            // deadline; now = deadline+1 nằm trong cửa sổ đó).
            agg.observe_obligation_outcome(ev, policy(), at(now))
                .unwrap();
            assert_eq!(
                status_of(&agg, ObligationRef::OwnedSpace(space(1))),
                ObligationStatus::PendingDeletion
            );
        }
        // Timeout: now/observed trước deadline đều sai pha kể cả trình muộn.
        for (observed, now) in [
            (transfer_deadline - 1, transfer_deadline - 1),
            (transfer_deadline - 1, transfer_deadline),
            (transfer_deadline - 1, transfer_deadline + 50),
        ] {
            let mut agg = closed_transfer();
            let before = qa_state(&agg);
            let ev = evidence_axes(
                account(),
                closure_id(),
                op(2),
                agg.generation(),
                timeout,
                observed,
                observed + 200,
            );
            assert_eq!(
                agg.observe_obligation_outcome(ev, policy(), at(now)),
                Err(AccountClosureError::InvalidPhase),
                "timeout observed={observed} now={now}"
            );
            assert_eq!(qa_state(&agg), before);
        }
        // Xóa nguồn sau commit: tại/sau hạn chuyển tới deletion-1 qua;
        // tại deletion sai pha rồi observe_time hết hạn đúng effects.
        for now in [
            transfer_deadline,
            transfer_deadline + 1,
            deletion_deadline - 1,
        ] {
            let mut agg = closed_transfer();
            let ev = evidence(&agg, op(2), commit, 1200);
            agg.observe_obligation_outcome(ev, policy(), at(1200))
                .unwrap();
            let ev = evidence(&agg, op(3), source, now);
            let effects = qa_effects(
                agg.observe_obligation_outcome(ev, policy(), at(now))
                    .unwrap(),
            );
            assert_eq!(
                effects,
                finish_effects(
                    &[conn(1)],
                    DeletionTaskOutcome::AllObligationsCompleted,
                    vec![]
                ),
                "source now={now}"
            );
        }
        let mut agg = closed_transfer();
        let ev = evidence(&agg, op(2), commit, 1200);
        agg.observe_obligation_outcome(ev, policy(), at(1200))
            .unwrap();
        let before = qa_state(&agg);
        let ev = evidence(&agg, op(3), source, deletion_deadline);
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(deletion_deadline)),
            Err(AccountClosureError::InvalidPhase)
        );
        assert_eq!(qa_state(&agg), before);
        assert_eq!(
            qa_effects(agg.observe_time(at(deletion_deadline)).unwrap()),
            finish_effects(
                &[conn(1)],
                DeletionTaskOutcome::SomeObjectsUndeleted,
                vec![ObligationRef::OwnedSpace(space(1))]
            )
        );
        // Xóa provider: deletion-1 qua; =/+1 sai pha, observe_time kết thúc.
        let mut agg = closed_delete();
        let ev = evidence(&agg, op(2), delete_confirmed(), deletion_deadline - 1);
        agg.observe_obligation_outcome(ev, policy(), at(deletion_deadline - 1))
            .unwrap();
        for now in [deletion_deadline, deletion_deadline + 1] {
            let mut agg = closed_delete();
            let before = qa_state(&agg);
            let ev = evidence(&agg, op(2), delete_confirmed(), now);
            assert_eq!(
                agg.observe_obligation_outcome(ev, policy(), at(now)),
                Err(AccountClosureError::InvalidPhase)
            );
            assert_eq!(qa_state(&agg), before);
            assert_eq!(
                qa_effects(agg.observe_time(at(now)).unwrap()),
                finish_effects(
                    &[conn(1)],
                    DeletionTaskOutcome::SomeObjectsUndeleted,
                    vec![ObligationRef::OwnedSpace(space(1))]
                )
            );
            assert_eq!(
                agg.observe_time(at(now + 1)).unwrap(),
                AccountClosureOutcome::NoChange
            );
        }
        // Thu hồi: deletion-1 kết thúc Revoked; = deletion sai pha và
        // dấu vết cuối là DeadlineExpired, không phải Revoked.
        let revoked = ClosureObligationEvidenceKind::AuthorizationRevoked {
            connection: conn(1),
        };
        let mut agg = closed_delete();
        let ev = evidence(&agg, op(2), revoked, deletion_deadline - 1);
        agg.observe_authorization_revoked(ev, policy(), at(deletion_deadline - 1))
            .unwrap();
        assert_eq!(
            status_of(&agg, ObligationRef::OwnedSpace(space(1))),
            ObligationStatus::FailedUndeleted(ObligationFailedKind::AuthorizationRevoked)
        );
        let mut agg = closed_delete();
        let ev = evidence(&agg, op(2), revoked, deletion_deadline);
        assert_eq!(
            agg.observe_authorization_revoked(ev, policy(), at(deletion_deadline)),
            Err(AccountClosureError::InvalidPhase)
        );
        agg.observe_time(at(deletion_deadline)).unwrap();
        assert_eq!(
            status_of(&agg, ObligationRef::OwnedSpace(space(1))),
            ObligationStatus::FailedUndeleted(ObligationFailedKind::DeadlineExpired)
        );
        // observe_time: deletion-1 NoChange không tăng generation.
        let mut agg = closed_delete();
        let before = qa_state(&agg);
        assert_eq!(
            agg.observe_time(at(deletion_deadline - 1)).unwrap(),
            AccountClosureOutcome::NoChange
        );
        assert_eq!(qa_state(&agg), before);
    }

    #[test]
    fn qa_grant_evidence_window_and_clock_boundaries() {
        // Grant: floor = created_at 1000, now = 1100.
        // (observed, valid, cap, kết quả kỳ vọng None = qua)
        let grant_cases: [(i64, i64, i64, Option<AccountClosureError>); 8] = [
            (1100, 1101, 1, None),
            (1000, 1300, 300, None), // đúng trần CTO, observed = floor
            (1000, 1201, 201, None),
            (
                1000,
                1201,
                200,
                Some(AccountClosureError::GrantWindowTooLong),
            ),
            (
                999,
                1200,
                300,
                Some(AccountClosureError::GrantOutsideValidityWindow),
            ),
            (
                1101,
                1200,
                300,
                Some(AccountClosureError::GrantOutsideValidityWindow),
            ),
            (
                1000,
                1100,
                300,
                Some(AccountClosureError::GrantOutsideValidityWindow),
            ),
            // Quá dài thắng cả khi now cũng ngoài cửa sổ.
            (
                1000,
                1300,
                100,
                Some(AccountClosureError::GrantWindowTooLong),
            ),
        ];
        for (observed, valid, cap, expected) in grant_cases {
            let mut agg = created();
            let result = qa_confirm(
                &mut agg,
                op(1),
                plan_delete(),
                vec![conn(1)],
                qa_policy(cap, 300, 100),
                1100,
                observed,
                valid,
            );
            assert_eq!(
                result.err(),
                expected,
                "grant {observed}..{valid} cap={cap}"
            );
            if expected.is_some() {
                assert_eq!(agg.state(), AccountClosureState::Active);
                assert_eq!(agg.generation(), 1);
            }
        }
        // Gắn kết grant trước cửa sổ: grant thiết bị khác + cửa sổ quá
        // dài vẫn GrantMismatch; snapshot blocker trước gắn kết/cửa sổ.
        let mut agg = created();
        assert_eq!(
            agg.confirm_closure(
                &snapshot(),
                op(1),
                closure_id(),
                plan_delete(),
                vec![conn(1)],
                ClosureConfirmationEvidence::FreshGrant(grant_axes(
                    op(1),
                    account(),
                    secondary(),
                    SensitiveAction::DeleteAccount,
                    ReauthenticationMethod::VaultPassword,
                    1000,
                    1300,
                )),
                qa_policy(100, 300, 100),
                at(1100),
            ),
            Err(AccountClosureError::GrantMismatch)
        );
        // Evidence: floor = last_event 1100, now = 1200.
        let evidence_cases: [(i64, i64, i64, Option<AccountClosureError>); 10] = [
            (1200, 1201, 1, None),
            (1100, 1400, 300, None),
            (1199, 1201, 300, None),
            (
                1100,
                1401,
                300,
                Some(AccountClosureError::EvidenceWindowTooLong),
            ),
            (
                1099,
                1399,
                300,
                Some(AccountClosureError::EvidenceOutsideValidityWindow),
            ),
            (
                1201,
                1300,
                300,
                Some(AccountClosureError::EvidenceOutsideValidityWindow),
            ),
            (
                1200,
                1200,
                300,
                Some(AccountClosureError::EvidenceOutsideValidityWindow),
            ),
            (
                1200,
                1199,
                300,
                Some(AccountClosureError::EvidenceOutsideValidityWindow),
            ),
            (
                1100,
                1200,
                300,
                Some(AccountClosureError::EvidenceOutsideValidityWindow),
            ),
            (
                1000,
                2000,
                300,
                Some(AccountClosureError::EvidenceWindowTooLong),
            ),
        ];
        for (observed, valid, cap, expected) in evidence_cases {
            let mut agg = closed_delete();
            let before = qa_state(&agg);
            let ev = evidence_axes(
                account(),
                closure_id(),
                op(2),
                agg.generation(),
                delete_confirmed(),
                observed,
                valid,
            );
            let result = agg.observe_obligation_outcome(ev, qa_policy(300, cap, 100), at(1200));
            assert_eq!(
                result.err(),
                expected,
                "evidence {observed}..{valid} cap={cap}"
            );
            if expected.is_some() {
                assert_eq!(qa_state(&agg), before);
            }
        }
        // Gắn kết evidence trước cửa sổ: sai tài khoản/generation/đích/
        // kết nối + cửa sổ quá dài đều EvidenceMismatch.
        let mut agg = closed_delete();
        for ev in [
            evidence_axes(
                other_account(),
                closure_id(),
                op(2),
                2,
                delete_confirmed(),
                1000,
                2000,
            ),
            evidence_axes(
                account(),
                closure_id(),
                op(2),
                99,
                delete_confirmed(),
                1000,
                2000,
            ),
            evidence_axes(
                account(),
                closure_id(),
                op(2),
                2,
                ClosureObligationEvidenceKind::ProviderDeletionConfirmed {
                    target: ObligationRef::OwnedSpace(space(9)),
                },
                1000,
                2000,
            ),
        ] {
            assert_eq!(
                agg.observe_obligation_outcome(ev, policy(), at(1200)),
                Err(AccountClosureError::EvidenceMismatch)
            );
        }
        let ev = evidence_axes(
            account(),
            closure_id(),
            op(2),
            2,
            ClosureObligationEvidenceKind::AuthorizationRevoked {
                connection: conn(9),
            },
            1000,
            2000,
        );
        assert_eq!(
            agg.observe_authorization_revoked(ev, policy(), at(1200)),
            Err(AccountClosureError::EvidenceMismatch)
        );
        assert_eq!(agg.generation(), 2);
        // Đồng hồ: policy thắng clock, clock thắng plan; mốc bằng nhau qua.
        let mut agg = created();
        assert_eq!(
            qa_confirm(
                &mut agg,
                op(1),
                vec![],
                vec![],
                qa_policy(0, 300, 100),
                999,
                999,
                1099,
            ),
            Err(AccountClosureError::InvalidPolicy)
        );
        assert_eq!(
            qa_confirm(&mut agg, op(1), vec![], vec![], policy(), 999, 999, 1099),
            Err(AccountClosureError::ClockRollback)
        );
        assert_eq!(
            agg.observe_time(at(999)),
            Err(AccountClosureError::ClockRollback)
        );
        assert_eq!(
            agg.observe_time(at(1000)).unwrap(),
            AccountClosureOutcome::NoChange
        );
        // Đóng đúng created_at; quan sát đúng last_event_at.
        qa_confirm(
            &mut agg,
            op(1),
            plan_delete(),
            vec![conn(1)],
            policy(),
            1000,
            1000,
            1100,
        )
        .unwrap();
        let ev = evidence(&agg, op(2), delete_confirmed(), 1000);
        agg.observe_obligation_outcome(ev, policy(), at(1000))
            .unwrap();
        assert_eq!(
            agg.observe_time(at(999)),
            Err(AccountClosureError::ClockRollback)
        );
        let mut agg = closed_delete();
        let ev = evidence(&agg, op(2), delete_confirmed(), 1099);
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(1099)),
            Err(AccountClosureError::ClockRollback)
        );
        assert_eq!(
            agg.observe_time(at(1099)),
            Err(AccountClosureError::ClockRollback)
        );
        assert_eq!(agg.generation(), 2);
    }
    fn qa_raise_generation(
        agg: &AccountClosure,
        generation: u64,
    ) -> (AccountClosureRecord, ExpectedAccountClosureBinding) {
        let mut record = agg.to_record();
        record.generation = generation;
        if let Some(last) = &mut record.last_operation {
            match &mut last.fingerprint {
                AccountClosureOperationFingerprint::ConfirmClosure {
                    base_generation,
                    resulting_generation,
                    ..
                }
                | AccountClosureOperationFingerprint::ObserveOutcome {
                    base_generation,
                    resulting_generation,
                    ..
                }
                | AccountClosureOperationFingerprint::ObserveAuthorizationRevoked {
                    base_generation,
                    resulting_generation,
                    ..
                } => {
                    *base_generation = generation - 1;
                    *resulting_generation = generation;
                }
            }
        }
        let mut expected = binding(agg);
        expected.generation = generation;
        (record, expected)
    }

    #[test]
    fn qa_generation_max_and_time_extremes() {
        let deletion_deadline = 1100 + BACKGROUND_DELETION_RETENTION_SECS;
        // Pending ở generation MAX (rehydrate hợp lệ; thao tác cuối là
        // quan sát vì fingerprint đóng bắt buộc generation 2): mọi
        // mutation thật Overflow không đổi; NoChange/AlreadyApplied
        // vẫn không tăng.
        let mut agg = created();
        close_with(
            &mut agg,
            op(1),
            vec![
                PlanItem::OwnedSpaceDelete {
                    space: space(1),
                    connection: conn(1),
                },
                backup(BackupDisposition::DeleteViaServer {
                    connection: conn(2),
                }),
            ],
            vec![conn(1), conn(2)],
            1100,
        )
        .unwrap();
        let ev = evidence(&agg, op(2), delete_confirmed(), 1200);
        agg.observe_obligation_outcome(ev, policy(), at(1200))
            .unwrap();
        let (record, expected) = qa_raise_generation(&agg, u64::MAX);
        let mut agg = AccountClosure::rehydrate(record, &expected).unwrap();
        assert_eq!(agg.generation(), u64::MAX);
        assert_eq!(
            agg.observe_time(at(deletion_deadline - 1)).unwrap(),
            AccountClosureOutcome::NoChange
        );
        let ev = evidence(&agg, op(2), delete_confirmed(), 1300);
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(1300))
                .unwrap(),
            AccountClosureOutcome::AlreadyApplied
        );
        let before = qa_state(&agg);
        let ev = evidence(
            &agg,
            op(3),
            ClosureObligationEvidenceKind::ProviderDeletionConfirmed {
                target: ObligationRef::Backup,
            },
            1300,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(1300)),
            Err(AccountClosureError::Overflow)
        );
        let ev = evidence(
            &agg,
            op(3),
            ClosureObligationEvidenceKind::AuthorizationRevoked {
                connection: conn(2),
            },
            1300,
        );
        assert_eq!(
            agg.observe_authorization_revoked(ev, policy(), at(1300)),
            Err(AccountClosureError::Overflow)
        );
        assert_eq!(
            agg.observe_time(at(deletion_deadline)),
            Err(AccountClosureError::Overflow)
        );
        assert_eq!(qa_state(&agg), before);
        // MAX-1: một mutation thật lên đúng MAX và kết thúc.
        let (record, expected) = qa_raise_generation(&agg, u64::MAX - 1);
        let mut agg = AccountClosure::rehydrate(record, &expected).unwrap();
        let ev = evidence(
            &agg,
            op(3),
            ClosureObligationEvidenceKind::ProviderDeletionConfirmed {
                target: ObligationRef::Backup,
            },
            1400,
        );
        agg.observe_obligation_outcome(ev, policy(), at(1400))
            .unwrap();
        assert_eq!(agg.generation(), u64::MAX);
        assert_eq!(
            agg.observe_time(at(deletion_deadline)).unwrap(),
            AccountClosureOutcome::NoChange
        );
        // Terminal ở MAX: định danh mới NoChange, thử lại exact AlreadyApplied.
        let (record, expected) = qa_raise_generation(&agg, u64::MAX);
        let mut agg = AccountClosure::rehydrate(record, &expected).unwrap();
        let ev = evidence(&agg, op(4), delete_confirmed(), 1500);
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(1500))
                .unwrap(),
            AccountClosureOutcome::NoChange
        );
        let ev = evidence(
            &agg,
            op(3),
            ClosureObligationEvidenceKind::ProviderDeletionConfirmed {
                target: ObligationRef::Backup,
            },
            1500,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(1500))
                .unwrap(),
            AccountClosureOutcome::AlreadyApplied
        );
        assert_eq!(agg.generation(), u64::MAX);
        // Deadline tràn i64: đóng gần MAX bị Overflow, giữ Active gen 1.
        let mut agg = AccountClosure::create(account(), at(i64::MAX - 1000));
        assert_eq!(
            qa_confirm(
                &mut agg,
                op(1),
                plan_delete(),
                vec![conn(1)],
                policy(),
                i64::MAX - 100,
                i64::MAX - 100,
                i64::MAX - 50,
            ),
            Err(AccountClosureError::Overflow)
        );
        assert_eq!(agg.state(), AccountClosureState::Active);
        assert_eq!(agg.generation(), 1);
        assert_eq!(agg.last_event_at(), at(i64::MAX - 1000));
        // Deadline đúng i64::MAX: đóng được, hết hạn đúng MAX kết thúc.
        let close_at = i64::MAX - BACKGROUND_DELETION_RETENTION_SECS;
        let mut agg = AccountClosure::create(account(), at(close_at - 100));
        qa_confirm(
            &mut agg,
            op(1),
            plan_delete(),
            vec![conn(1)],
            policy(),
            close_at,
            close_at,
            close_at + 100,
        )
        .unwrap();
        match agg.state() {
            AccountClosureState::Closed {
                deletion_deadline, ..
            } => assert_eq!(deletion_deadline, at(i64::MAX)),
            AccountClosureState::Active => panic!("must be closed"),
        }
        assert_eq!(
            agg.observe_time(at(i64::MAX - 1)).unwrap(),
            AccountClosureOutcome::NoChange
        );
        assert_eq!(
            qa_effects(agg.observe_time(at(i64::MAX)).unwrap()),
            finish_effects(
                &[conn(1)],
                DeletionTaskOutcome::SomeObjectsUndeleted,
                vec![ObligationRef::OwnedSpace(space(1))]
            )
        );
        // Đầu kia: tạo/đóng đúng i64::MIN, deadline cộng checked bình thường.
        let mut agg = AccountClosure::create(account(), at(i64::MIN));
        qa_confirm(
            &mut agg,
            op(1),
            plan_delete(),
            vec![conn(1)],
            policy(),
            i64::MIN,
            i64::MIN,
            i64::MIN + 100,
        )
        .unwrap();
        let deadline = i64::MIN + BACKGROUND_DELETION_RETENTION_SECS;
        assert_eq!(
            agg.observe_time(at(deadline - 1)).unwrap(),
            AccountClosureOutcome::NoChange
        );
        agg.observe_time(at(deadline)).unwrap();
        assert_eq!(agg.generation(), 3);
    }

    #[test]
    fn qa_effects_exact_every_terminal_path_token_email_once() {
        // (a) Không pending: hủy token kết nối không tham chiếu ngay,
        // không giữ/xóa email, không email kết quả bao giờ.
        let mut agg = created();
        let effects = qa_effects(
            close_with(
                &mut agg,
                op(1),
                vec![
                    PlanItem::JoinedSpaceDeparture {
                        space: space(1),
                        choice: LeaveChoice::WithdrawOwnItems,
                    },
                    backup(BackupDisposition::Keep),
                ],
                vec![conn(2), conn(1)],
                1100,
            )
            .unwrap(),
        );
        assert_eq!(
            effects,
            vec![
                AccountClosureEffect::Audit(AccountClosureAuditKind::AccountClosed),
                AccountClosureEffect::RevokeAccountSessionsAndDevices,
                AccountClosureEffect::RevokePasskeyCredentials,
                AccountClosureEffect::DeletePushTokens,
                qa_destroy(conn(1)),
                qa_destroy(conn(2)),
            ]
        );
        assert_eq!(
            agg.observe_time(at(i64::MAX)).unwrap(),
            AccountClosureOutcome::NoChange
        );
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::AuthorizationRevoked {
                connection: conn(1),
            },
            1200,
        );
        assert_eq!(
            agg.observe_authorization_revoked(ev, policy(), at(1200))
                .unwrap(),
            AccountClosureOutcome::NoChange
        );
        assert_eq!(agg.generation(), 2);
        // (b) Thu hồi một kết nối dùng chung (xóa + sao lưu): token một
        // lần, undeleted thứ tự chuẩn [space, backup], email một lần;
        // thử lại/NoChange sau kết thúc không phát lại.
        let mut agg = created();
        let mut all = qa_effects(
            close_with(
                &mut agg,
                op(1),
                vec![
                    backup(BackupDisposition::DeleteViaServer {
                        connection: conn(1),
                    }),
                    PlanItem::OwnedSpaceDelete {
                        space: space(1),
                        connection: conn(1),
                    },
                ],
                vec![conn(1)],
                1100,
            )
            .unwrap(),
        );
        assert_eq!(
            agg.confirm_closure(
                &snapshot(),
                op(1),
                closure_id(),
                vec![
                    PlanItem::OwnedSpaceDelete {
                        space: space(1),
                        connection: conn(1),
                    },
                    backup(BackupDisposition::DeleteViaServer {
                        connection: conn(1),
                    }),
                ],
                vec![conn(1)],
                ClosureConfirmationEvidence::ExactRetry,
                policy(),
                at(1150),
            )
            .unwrap(),
            AccountClosureOutcome::AlreadyApplied
        );
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::AuthorizationRevoked {
                connection: conn(1),
            },
            1200,
        );
        all.extend(qa_effects(
            agg.observe_authorization_revoked(ev, policy(), at(1200))
                .unwrap(),
        ));
        let mut expected = closure_effects_pending();
        expected.extend(finish_effects(
            &[conn(1)],
            DeletionTaskOutcome::SomeObjectsUndeleted,
            vec![ObligationRef::OwnedSpace(space(1)), ObligationRef::Backup],
        ));
        assert_eq!(all, expected);
        // (c) Thu hồi 1/2 kết nối rồi xóa kết nối còn lại: token trung
        // gian chỉ conn(1), kết thúc chỉ conn(2).
        let mut agg = created();
        close_with(
            &mut agg,
            op(1),
            vec![
                PlanItem::OwnedSpaceDelete {
                    space: space(1),
                    connection: conn(1),
                },
                backup(BackupDisposition::DeleteViaServer {
                    connection: conn(2),
                }),
            ],
            vec![conn(1), conn(2)],
            1100,
        )
        .unwrap();
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::AuthorizationRevoked {
                connection: conn(1),
            },
            1200,
        );
        assert_eq!(
            qa_effects(
                agg.observe_authorization_revoked(ev, policy(), at(1200))
                    .unwrap()
            ),
            vec![qa_destroy(conn(1))]
        );
        assert_eq!(agg.retained_connections(), &[conn(2)]);
        match agg.state() {
            AccountClosureState::Closed {
                contact_email,
                task,
                ..
            } => {
                assert_eq!(contact_email, Some(email()));
                assert_eq!(task, DeletionTaskState::Pending);
            }
            AccountClosureState::Active => panic!("must be closed"),
        }
        let ev = evidence(
            &agg,
            op(3),
            ClosureObligationEvidenceKind::ProviderDeletionConfirmed {
                target: ObligationRef::Backup,
            },
            1300,
        );
        assert_eq!(
            qa_effects(
                agg.observe_obligation_outcome(ev, policy(), at(1300))
                    .unwrap()
            ),
            finish_effects(
                &[conn(2)],
                DeletionTaskOutcome::SomeObjectsUndeleted,
                vec![ObligationRef::OwnedSpace(space(1))]
            )
        );
        // (d) Thu hồi cả hai kết nối tuần tự: conn(1) không hủy lại ở bước hai.
        let mut agg = created();
        close_with(
            &mut agg,
            op(1),
            vec![
                PlanItem::OwnedSpaceDelete {
                    space: space(1),
                    connection: conn(1),
                },
                PlanItem::OwnedSpaceDelete {
                    space: space(2),
                    connection: conn(2),
                },
                backup(BackupDisposition::NoBackup),
            ],
            vec![conn(1), conn(2)],
            1100,
        )
        .unwrap();
        for (raw, connection, now) in [(2_u128, conn(1), 1200_i64), (3, conn(2), 1300)] {
            let ev = evidence(
                &agg,
                op(raw),
                ClosureObligationEvidenceKind::AuthorizationRevoked { connection },
                now,
            );
            let effects = qa_effects(
                agg.observe_authorization_revoked(ev, policy(), at(now))
                    .unwrap(),
            );
            if raw == 2 {
                assert_eq!(effects, vec![qa_destroy(conn(1))]);
            } else {
                assert_eq!(
                    effects,
                    finish_effects(
                        &[conn(2)],
                        DeletionTaskOutcome::SomeObjectsUndeleted,
                        vec![
                            ObligationRef::OwnedSpace(space(1)),
                            ObligationRef::OwnedSpace(space(2)),
                        ],
                    )
                );
            }
        }
        // (e) Hết hạn hỗn hợp: một đã xóa (token conn1 trung gian), một
        // thu hồi (token conn2 trung gian), chuyển chủ chờ hết hạn
        // (token conn3 khi kết thúc); undeleted [space chuyển, backup].
        let mut agg = created();
        let mut all = qa_effects(
            close_with(
                &mut agg,
                op(1),
                vec![
                    PlanItem::OwnedSpaceDelete {
                        space: space(1),
                        connection: conn(1),
                    },
                    PlanItem::OwnedSpaceTransfer {
                        space: space(2),
                        connection: conn(3),
                        transfer_id: transfer(1),
                    },
                    backup(BackupDisposition::DeleteViaServer {
                        connection: conn(2),
                    }),
                ],
                vec![conn(1), conn(2), conn(3)],
                1100,
            )
            .unwrap(),
        );
        let ev = evidence(&agg, op(2), delete_confirmed(), 1200);
        all.extend(qa_effects(
            agg.observe_obligation_outcome(ev, policy(), at(1200))
                .unwrap(),
        ));
        let ev = evidence(
            &agg,
            op(3),
            ClosureObligationEvidenceKind::AuthorizationRevoked {
                connection: conn(2),
            },
            1300,
        );
        all.extend(qa_effects(
            agg.observe_authorization_revoked(ev, policy(), at(1300))
                .unwrap(),
        ));
        assert_eq!(agg.retained_connections(), &[conn(3)]);
        all.extend(qa_effects(
            agg.observe_time(at(1100 + BACKGROUND_DELETION_RETENTION_SECS))
                .unwrap(),
        ));
        let mut expected = closure_effects_pending();
        expected.extend([qa_destroy(conn(1)), qa_destroy(conn(2))]);
        expected.extend(finish_effects(
            &[conn(3)],
            DeletionTaskOutcome::SomeObjectsUndeleted,
            vec![ObligationRef::OwnedSpace(space(2)), ObligationRef::Backup],
        ));
        assert_eq!(all, expected);
        // Đếm toàn cục: mỗi token đúng một, giữ/xóa/email kết quả đúng một.
        for connection in [conn(1), conn(2), conn(3)] {
            assert_eq!(
                all.iter().filter(|e| **e == qa_destroy(connection)).count(),
                1
            );
        }
        assert_eq!(
            all.iter()
                .filter(|e| matches!(
                    e,
                    AccountClosureEffect::RetainDeletionTaskContactEmail
                        | AccountClosureEffect::DeleteRetainedContactEmail
                        | AccountClosureEffect::SendClosureResultEmail { .. }
                ))
                .count(),
            3
        );
        // (f) Dùng chung một kết nối cho xóa + chuyển + sao lưu: các
        // bước trung gian không hiệu ứng, token chỉ ở bước cuối.
        let mut agg = created();
        close_with(
            &mut agg,
            op(1),
            vec![
                PlanItem::OwnedSpaceDelete {
                    space: space(1),
                    connection: conn(1),
                },
                PlanItem::OwnedSpaceTransfer {
                    space: space(2),
                    connection: conn(1),
                    transfer_id: transfer(1),
                },
                backup(BackupDisposition::DeleteViaServer {
                    connection: conn(1),
                }),
            ],
            vec![conn(1)],
            1100,
        )
        .unwrap();
        let steps: [(u128, ClosureObligationEvidenceKind, i64); 4] = [
            (2, delete_confirmed(), 1200),
            (
                3,
                ClosureObligationEvidenceKind::TransferCommitted { space: space(2) },
                1300,
            ),
            (
                4,
                ClosureObligationEvidenceKind::SourceDeletionConfirmed { space: space(2) },
                1400,
            ),
            (
                5,
                ClosureObligationEvidenceKind::ProviderDeletionConfirmed {
                    target: ObligationRef::Backup,
                },
                1500,
            ),
        ];
        for (raw, kind, now) in steps {
            let ev = evidence(&agg, op(raw), kind, now);
            let effects = qa_effects(
                agg.observe_obligation_outcome(ev, policy(), at(now))
                    .unwrap(),
            );
            if raw < 5 {
                assert_eq!(effects, vec![], "step {raw}");
                assert_eq!(agg.retained_connections(), &[conn(1)]);
            } else {
                assert_eq!(
                    effects,
                    finish_effects(
                        &[conn(1)],
                        DeletionTaskOutcome::AllObligationsCompleted,
                        vec![]
                    )
                );
            }
        }
    }
    #[test]
    fn qa_idempotency_conflict_and_nochange_matrix() {
        // ExactRetry bỏ qua blocker snapshot hậu đóng (Inactive/thiết bị
        // thu hồi/hạn chế Unknown) nhưng vẫn qua policy/clock/plan/
        // fingerprint/email/tài khoản.
        let mut agg = closed_delete();
        let post_close = snapshot_axes(
            account(),
            AccountState::Inactive,
            AccountRestriction::Unknown,
            email(),
            ActiveVaultTransferState::Unknown,
            None,
            DeviceTrustState::Revoked,
        );
        assert_eq!(
            agg.confirm_closure(
                &post_close,
                op(1),
                closure_id(),
                plan_delete(),
                vec![conn(1)],
                ClosureConfirmationEvidence::ExactRetry,
                policy(),
                at(1200),
            )
            .unwrap(),
            AccountClosureOutcome::AlreadyApplied
        );
        assert_eq!(agg.generation(), 2);
        for (bad_policy, now, plan, expected) in [
            (
                qa_policy(0, 300, 100),
                1200,
                plan_delete(),
                AccountClosureError::InvalidPolicy,
            ),
            (
                policy(),
                1099,
                plan_delete(),
                AccountClosureError::ClockRollback,
            ),
            (
                policy(),
                1200,
                vec![backup(BackupDisposition::NoBackup)],
                AccountClosureError::OperationConflict,
            ),
            (policy(), 1200, vec![], AccountClosureError::InvalidPlan),
        ] {
            assert_eq!(
                agg.confirm_closure(
                    &snapshot(),
                    op(1),
                    closure_id(),
                    plan,
                    vec![conn(1)],
                    ClosureConfirmationEvidence::ExactRetry,
                    bad_policy,
                    at(now),
                ),
                Err(expected)
            );
        }
        // Snapshot tài khoản khác cùng email: SnapshotMismatch; email
        // khác: OperationConflict (fingerprint trước snapshot).
        let other_account_snap = snapshot_axes(
            other_account(),
            AccountState::Active,
            AccountRestriction::None,
            email(),
            ActiveVaultTransferState::None,
            Some(primary()),
            DeviceTrustState::TrustedPrimary,
        );
        assert_eq!(
            agg.confirm_closure(
                &other_account_snap,
                op(1),
                closure_id(),
                plan_delete(),
                vec![conn(1)],
                ClosureConfirmationEvidence::ExactRetry,
                policy(),
                at(1200),
            ),
            Err(AccountClosureError::SnapshotMismatch)
        );
        let other_email_snap = snapshot_axes(
            account(),
            AccountState::Active,
            AccountRestriction::None,
            other_email(),
            ActiveVaultTransferState::None,
            Some(primary()),
            DeviceTrustState::TrustedPrimary,
        );
        assert_eq!(
            agg.confirm_closure(
                &other_email_snap,
                op(1),
                closure_id(),
                plan_delete(),
                vec![conn(1)],
                ClosureConfirmationEvidence::ExactRetry,
                policy(),
                at(1200),
            ),
            Err(AccountClosureError::OperationConflict)
        );
        // Khác từng trục fingerprint cùng op: xung đột (closure/plan/
        // kết nối/disposition/transfer_id/choice/phương thức/thiết bị grant).
        let conflict_plans: Vec<(Vec<PlanItem>, Vec<CloudConnectionId>)> = vec![
            (plan_delete(), vec![conn(1), conn(2)]),
            (
                vec![
                    PlanItem::OwnedSpaceDelete {
                        space: space(1),
                        connection: conn(1),
                    },
                    backup(BackupDisposition::Keep),
                ],
                vec![conn(1)],
            ),
            (
                vec![
                    PlanItem::OwnedSpaceTransfer {
                        space: space(1),
                        connection: conn(1),
                        transfer_id: transfer(1),
                    },
                    backup(BackupDisposition::NoBackup),
                ],
                vec![conn(1)],
            ),
        ];
        for (plan, connections) in conflict_plans {
            assert_eq!(
                agg.confirm_closure(
                    &snapshot(),
                    op(1),
                    closure_id(),
                    plan,
                    connections,
                    ClosureConfirmationEvidence::ExactRetry,
                    policy(),
                    at(1200),
                ),
                Err(AccountClosureError::OperationConflict)
            );
        }
        assert_eq!(
            agg.confirm_closure(
                &snapshot(),
                op(1),
                id(401, AccountClosureId::from_uuid),
                plan_delete(),
                vec![conn(1)],
                ClosureConfirmationEvidence::ExactRetry,
                policy(),
                at(1200),
            ),
            Err(AccountClosureError::OperationConflict)
        );
        for grant in [
            grant_axes(
                op(1),
                account(),
                primary(),
                SensitiveAction::DeleteAccount,
                ReauthenticationMethod::BiometricCurrentSet,
                1200,
                1300,
            ),
            grant_axes(
                op(1),
                account(),
                secondary(),
                SensitiveAction::DeleteAccount,
                ReauthenticationMethod::VaultPassword,
                1200,
                1300,
            ),
        ] {
            assert_eq!(
                agg.confirm_closure(
                    &snapshot(),
                    op(1),
                    closure_id(),
                    plan_delete(),
                    vec![conn(1)],
                    ClosureConfirmationEvidence::FreshGrant(grant),
                    policy(),
                    at(1200),
                ),
                Err(AccountClosureError::OperationConflict)
            );
        }
        // ExactRetry không phải đường đóng mới / dò trạng thái.
        let mut active = created();
        assert_eq!(
            active.confirm_closure(
                &snapshot(),
                op(1),
                closure_id(),
                plan_delete(),
                vec![conn(1)],
                ClosureConfirmationEvidence::ExactRetry,
                policy(),
                at(1100),
            ),
            Err(AccountClosureError::GrantMismatch)
        );
        // Sau mutation quan sát, op đóng không còn là thao tác cuối.
        let mut agg = created();
        close_with(
            &mut agg,
            op(1),
            vec![
                PlanItem::OwnedSpaceDelete {
                    space: space(1),
                    connection: conn(1),
                },
                backup(BackupDisposition::DeleteViaServer {
                    connection: conn(2),
                }),
            ],
            vec![conn(1), conn(2)],
            1100,
        )
        .unwrap();
        let ev = evidence(&agg, op(2), delete_confirmed(), 1200);
        agg.observe_obligation_outcome(ev, policy(), at(1200))
            .unwrap();
        assert_eq!(
            agg.confirm_closure(
                &snapshot(),
                op(1),
                closure_id(),
                vec![
                    PlanItem::OwnedSpaceDelete {
                        space: space(1),
                        connection: conn(1),
                    },
                    backup(BackupDisposition::DeleteViaServer {
                        connection: conn(2),
                    }),
                ],
                vec![conn(1), conn(2)],
                ClosureConfirmationEvidence::ExactRetry,
                policy(),
                at(1300),
            ),
            Err(AccountClosureError::GrantMismatch)
        );
        // Observe exact retry: bằng chứng tươi cùng trục; khác trục/
        // sai cửa vào xung đột; generation cũ/cửa sổ cũ bị chặn trước.
        let mut agg = created();
        close_with(
            &mut agg,
            op(1),
            vec![
                PlanItem::OwnedSpaceDelete {
                    space: space(1),
                    connection: conn(1),
                },
                backup(BackupDisposition::DeleteViaServer {
                    connection: conn(2),
                }),
            ],
            vec![conn(1), conn(2)],
            1100,
        )
        .unwrap();
        let ev = evidence(&agg, op(2), delete_confirmed(), 1200);
        agg.observe_obligation_outcome(ev, policy(), at(1200))
            .unwrap();
        assert_eq!(agg.generation(), 3);
        let ev = evidence(&agg, op(2), delete_confirmed(), 1300);
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(1300))
                .unwrap(),
            AccountClosureOutcome::AlreadyApplied
        );
        // Cùng op khác đích: xung đột thắng cả gắn kết tài khoản sai.
        let ev = evidence_axes(
            other_account(),
            closure_id(),
            op(2),
            3,
            ClosureObligationEvidenceKind::ProviderDeletionConfirmed {
                target: ObligationRef::Backup,
            },
            1300,
            1400,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(1300)),
            Err(AccountClosureError::OperationConflict)
        );
        // Cùng op qua cửa thu hồi: xung đột.
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::AuthorizationRevoked {
                connection: conn(1),
            },
            1300,
        );
        assert_eq!(
            agg.observe_authorization_revoked(ev, policy(), at(1300)),
            Err(AccountClosureError::OperationConflict)
        );
        // Generation nền cũ (2) thay vì hiện tại (3): EvidenceMismatch.
        let ev = evidence_axes(
            account(),
            closure_id(),
            op(2),
            2,
            delete_confirmed(),
            1300,
            1400,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(1300)),
            Err(AccountClosureError::EvidenceMismatch)
        );
        // Quan sát trước mốc ghi cuối: ngoài cửa sổ.
        let ev = evidence_axes(
            account(),
            closure_id(),
            op(2),
            3,
            delete_confirmed(),
            1199,
            1400,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(1300)),
            Err(AccountClosureError::EvidenceOutsideValidityWindow)
        );
        assert_eq!(agg.generation(), 3);
        // NoChange: thu hồi kết nối không còn chờ khi kết nối khác còn
        // chờ; không ghi thao tác cuối/generation, op đó dùng lại cho
        // mutation thật ở domain (sổ khử trùng lặp tầng gọi vẫn chặn
        // tái dùng UUID ngoài domain).
        let before = qa_state(&agg);
        let ev = evidence(
            &agg,
            op(3),
            ClosureObligationEvidenceKind::AuthorizationRevoked {
                connection: conn(1),
            },
            1300,
        );
        assert_eq!(
            agg.observe_authorization_revoked(ev, policy(), at(1300))
                .unwrap(),
            AccountClosureOutcome::NoChange
        );
        assert_eq!(qa_state(&agg), before);
        assert_eq!(agg.last_operation().unwrap().id, op(2));
        let ev = evidence(
            &agg,
            op(3),
            ClosureObligationEvidenceKind::ProviderDeletionConfirmed {
                target: ObligationRef::Backup,
            },
            1400,
        );
        agg.observe_obligation_outcome(ev, policy(), at(1400))
            .unwrap();
        assert_eq!(agg.generation(), 4);
        // Đã hoàn tất mà còn nghĩa vụ khác chờ: sai pha, không NoChange.
        let mut agg = created();
        close_with(
            &mut agg,
            op(1),
            vec![
                PlanItem::OwnedSpaceDelete {
                    space: space(1),
                    connection: conn(1),
                },
                backup(BackupDisposition::DeleteViaServer {
                    connection: conn(2),
                }),
            ],
            vec![conn(1), conn(2)],
            1100,
        )
        .unwrap();
        let ev = evidence(&agg, op(2), delete_confirmed(), 1200);
        agg.observe_obligation_outcome(ev, policy(), at(1200))
            .unwrap();
        let ev = evidence(&agg, op(3), delete_confirmed(), 1300);
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(1300)),
            Err(AccountClosureError::InvalidPhase)
        );
        // Terminal định danh mới: NoChange; nhưng gắn kết/cửa sổ sai
        // vẫn bị chặn trước, timeout quan sát sớm vẫn sai pha.
        let mut agg = closed_transfer();
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::AuthorizationRevoked {
                connection: conn(1),
            },
            1200,
        );
        agg.observe_authorization_revoked(ev, policy(), at(1200))
            .unwrap();
        let ev = evidence(
            &agg,
            op(3),
            ClosureObligationEvidenceKind::TransferCommitted { space: space(1) },
            1300,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(1300))
                .unwrap(),
            AccountClosureOutcome::NoChange
        );
        let ev = evidence_axes(
            account(),
            closure_id(),
            op(4),
            agg.generation(),
            ClosureObligationEvidenceKind::TransferTimedOut { space: space(1) },
            1300,
            1400,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(1300)),
            Err(AccountClosureError::InvalidPhase)
        );
        let ev = evidence_axes(
            account(),
            closure_id(),
            op(5),
            99,
            delete_confirmed(),
            1300,
            1400,
        );
        assert_eq!(
            agg.observe_obligation_outcome(ev, policy(), at(1300)),
            Err(AccountClosureError::EvidenceMismatch)
        );
        assert_eq!(agg.generation(), 3);
    }
    #[test]
    fn qa_rehydrate_valid_each_phase_and_continue() {
        // Dựng từng pha, rehydrate, rồi tiếp tục mutation trên bản dựng
        // lại và kiểm effects/generation như aggregate gốc.
        // Active -> đóng.
        let agg = created();
        let mut agg = AccountClosure::rehydrate(agg.to_record(), &binding(&agg)).unwrap();
        close_with(&mut agg, op(1), plan_delete(), vec![conn(1)], 1100).unwrap();
        assert_eq!(agg.generation(), 2);
        // PendingTransfer -> commit -> (rehydrate) -> xóa nguồn.
        let agg = closed_transfer();
        let mut agg = AccountClosure::rehydrate(agg.to_record(), &binding(&agg)).unwrap();
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::TransferCommitted { space: space(1) },
            1200,
        );
        assert_eq!(
            qa_effects(
                agg.observe_obligation_outcome(ev, policy(), at(1200))
                    .unwrap()
            ),
            vec![]
        );
        let mut agg = AccountClosure::rehydrate(agg.to_record(), &binding(&agg)).unwrap();
        let ev = evidence(
            &agg,
            op(3),
            ClosureObligationEvidenceKind::SourceDeletionConfirmed { space: space(1) },
            1300,
        );
        assert_eq!(
            qa_effects(
                agg.observe_obligation_outcome(ev, policy(), at(1300))
                    .unwrap()
            ),
            finish_effects(
                &[conn(1)],
                DeletionTaskOutcome::AllObligationsCompleted,
                vec![]
            )
        );
        // PendingDeletion sau timeout -> (rehydrate) -> xóa provider.
        let mut agg = closed_transfer();
        let deadline = 1100 + ACCOUNT_CLOSURE_TRANSFER_SECS;
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::TransferTimedOut { space: space(1) },
            deadline,
        );
        agg.observe_obligation_outcome(ev, policy(), at(deadline))
            .unwrap();
        let mut agg = AccountClosure::rehydrate(agg.to_record(), &binding(&agg)).unwrap();
        let ev = evidence(&agg, op(3), delete_confirmed(), deadline + 100);
        agg.observe_obligation_outcome(ev, policy(), at(deadline + 100))
            .unwrap();
        assert_eq!(
            status_of(&agg, ObligationRef::OwnedSpace(space(1))),
            ObligationStatus::Completed(ObligationCompletedKind::Deleted)
        );
        // Hỗn hợp: một đã xóa, một chờ; retained/email qua rehydrate exact.
        let mut agg = created();
        close_with(
            &mut agg,
            op(1),
            vec![
                PlanItem::OwnedSpaceDelete {
                    space: space(1),
                    connection: conn(1),
                },
                backup(BackupDisposition::DeleteViaServer {
                    connection: conn(2),
                }),
            ],
            vec![conn(1), conn(2)],
            1100,
        )
        .unwrap();
        let ev = evidence(&agg, op(2), delete_confirmed(), 1200);
        agg.observe_obligation_outcome(ev, policy(), at(1200))
            .unwrap();
        let restored = AccountClosure::rehydrate(agg.to_record(), &binding(&agg)).unwrap();
        assert_eq!(qa_state(&restored), qa_state(&agg));
        assert_eq!(restored.connections(), agg.connections());
        assert_eq!(
            restored
                .obligations()
                .iter()
                .map(|o| o.item())
                .collect::<Vec<_>>(),
            agg.obligations()
                .iter()
                .map(|o| o.item())
                .collect::<Vec<_>>()
        );
        assert_eq!(
            restored
                .last_operation()
                .map(|last| (last.id, last.recorded_at)),
            agg.last_operation().map(|last| (last.id, last.recorded_at))
        );
        // NotRequired -> exact retry + observe_time NoChange.
        let mut agg = created();
        close_with(
            &mut agg,
            op(1),
            vec![backup(BackupDisposition::DeleteOnDeviceOnly)],
            vec![],
            1100,
        )
        .unwrap();
        let mut agg = AccountClosure::rehydrate(agg.to_record(), &binding(&agg)).unwrap();
        assert_eq!(
            agg.confirm_closure(
                &snapshot(),
                op(1),
                closure_id(),
                vec![backup(BackupDisposition::DeleteOnDeviceOnly)],
                vec![],
                ClosureConfirmationEvidence::ExactRetry,
                policy(),
                at(1200),
            )
            .unwrap(),
            AccountClosureOutcome::AlreadyApplied
        );
        assert_eq!(
            agg.observe_time(at(i64::MAX)).unwrap(),
            AccountClosureOutcome::NoChange
        );
        // Finished thu hồi -> thử lại exact thu hồi AlreadyApplied.
        let mut agg = closed_delete();
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::AuthorizationRevoked {
                connection: conn(1),
            },
            1200,
        );
        agg.observe_authorization_revoked(ev, policy(), at(1200))
            .unwrap();
        let mut agg = AccountClosure::rehydrate(agg.to_record(), &binding(&agg)).unwrap();
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::AuthorizationRevoked {
                connection: conn(1),
            },
            1300,
        );
        assert_eq!(
            agg.observe_authorization_revoked(ev, policy(), at(1300))
                .unwrap(),
            AccountClosureOutcome::AlreadyApplied
        );
        // Finished hết hạn hỗn hợp (xóa + thu hồi + hết hạn): sàn
        // generation = 2 + 1 + 1 + 1, rehydrate qua, không phát lại.
        let mut agg = created();
        close_with(
            &mut agg,
            op(1),
            vec![
                PlanItem::OwnedSpaceDelete {
                    space: space(1),
                    connection: conn(1),
                },
                PlanItem::OwnedSpaceTransfer {
                    space: space(2),
                    connection: conn(3),
                    transfer_id: transfer(1),
                },
                backup(BackupDisposition::DeleteViaServer {
                    connection: conn(2),
                }),
            ],
            vec![conn(1), conn(2), conn(3)],
            1100,
        )
        .unwrap();
        let ev = evidence(&agg, op(2), delete_confirmed(), 1200);
        agg.observe_obligation_outcome(ev, policy(), at(1200))
            .unwrap();
        let ev = evidence(
            &agg,
            op(3),
            ClosureObligationEvidenceKind::AuthorizationRevoked {
                connection: conn(2),
            },
            1300,
        );
        agg.observe_authorization_revoked(ev, policy(), at(1300))
            .unwrap();
        agg.observe_time(at(1100 + BACKGROUND_DELETION_RETENTION_SECS))
            .unwrap();
        assert_eq!(agg.generation(), 5);
        let mut agg = AccountClosure::rehydrate(agg.to_record(), &binding(&agg)).unwrap();
        assert_eq!(
            agg.observe_time(at(1100 + BACKGROUND_DELETION_RETENTION_SECS + 1))
                .unwrap(),
            AccountClosureOutcome::NoChange
        );
        assert_eq!(agg.generation(), 5);
        // Hàng rào lệch từng trục ở Active/NotRequired cũng SnapshotMismatch.
        let active = created();
        for bad in [
            ExpectedAccountClosureBinding {
                account_id: other_account(),
                ..binding(&active)
            },
            ExpectedAccountClosureBinding {
                generation: 2,
                ..binding(&active)
            },
            ExpectedAccountClosureBinding {
                closure_id: Some(closure_id()),
                ..binding(&active)
            },
            ExpectedAccountClosureBinding {
                contact_email: Some(email()),
                ..binding(&active)
            },
        ] {
            assert_eq!(
                AccountClosure::rehydrate(active.to_record(), &bad).err(),
                Some(AccountClosureError::SnapshotMismatch)
            );
        }
    }

    #[test]
    fn qa_rehydrate_corrupt_matrix() {
        let invalid = Some(AccountClosureError::InvalidRecord);
        // Helper: mutate bản ghi + hàng rào của một aggregate gốc.
        fn qa_corrupt(
            agg: &AccountClosure,
            mutate: impl FnOnce(&mut AccountClosureRecord, &mut ExpectedAccountClosureBinding),
        ) -> Option<AccountClosureError> {
            let mut record = agg.to_record();
            let mut expected = binding(agg);
            mutate(&mut record, &mut expected);
            AccountClosure::rehydrate(record, &expected).err()
        }
        // Active mang từng trường Closed/kế hoạch/generation/thao tác.
        let active = created();
        assert_eq!(
            qa_corrupt(&active, |r, _| r.closed_at = Some(at(1000))),
            invalid
        );
        assert_eq!(
            qa_corrupt(&active, |r, _| r.deletion_deadline = Some(at(2000))),
            invalid
        );
        assert_eq!(
            qa_corrupt(&active, |r, b| {
                r.contact_email = Some(email());
                b.contact_email = Some(email());
            }),
            invalid
        );
        assert_eq!(
            qa_corrupt(&active, |r, _| r.task_kind = DeletionTaskKind::Pending),
            invalid
        );
        assert_eq!(
            qa_corrupt(&active, |r, _| r.task_kind = DeletionTaskKind::Finished),
            invalid
        );
        assert_eq!(
            qa_corrupt(&active, |r, _| r.finished_at = Some(at(1000))),
            invalid
        );
        assert_eq!(
            qa_corrupt(&active, |r, _| {
                r.task_outcome = Some(DeletionTaskOutcome::AllObligationsCompleted)
            }),
            invalid
        );
        assert_eq!(
            qa_corrupt(&active, |r, _| r.connections = vec![conn(1)]),
            invalid
        );
        assert_eq!(
            qa_corrupt(&active, |r, _| r.retained_connections = vec![conn(1)]),
            invalid
        );
        assert_eq!(
            qa_corrupt(&active, |r, b| {
                r.generation = 2;
                b.generation = 2;
            }),
            invalid
        );
        assert_eq!(
            qa_corrupt(&active, |r, _| r.last_event_at = at(1001)),
            invalid
        );
        assert_eq!(qa_corrupt(&active, |r, _| r.created_at = at(1001)), invalid);
        // Closed: mốc/deadline lệch từng phía.
        let closed = closed_delete();
        assert_eq!(
            qa_corrupt(&closed, |r, _| r.closed_at = Some(at(999))),
            invalid
        );
        assert_eq!(
            qa_corrupt(&closed, |r, _| r.last_event_at = at(1099)),
            invalid
        );
        for delta in [-1_i64, 1] {
            assert_eq!(
                qa_corrupt(&closed, |r, _| {
                    r.deletion_deadline =
                        Some(at(1100 + BACKGROUND_DELETION_RETENTION_SECS + delta))
                }),
                invalid,
                "deadline delta={delta}"
            );
        }
        assert_eq!(qa_corrupt(&closed, |r, _| r.closed_at = None), invalid);
        assert_eq!(
            qa_corrupt(&closed, |r, _| r.deletion_deadline = None),
            invalid
        );
        // Kế hoạch/kết nối/retained hỏng.
        assert_eq!(qa_corrupt(&closed, |r, _| r.obligations.reverse()), invalid);
        assert_eq!(
            qa_corrupt(&closed, |r, _| r.connections = vec![conn(1), conn(1)]),
            invalid
        );
        assert_eq!(
            qa_corrupt(&closed, |r, _| r.connections = vec![conn(2), conn(1)]),
            invalid
        );
        assert_eq!(
            qa_corrupt(&closed, |r, _| r.connections = vec![conn(2)]),
            invalid
        );
        assert_eq!(
            qa_corrupt(&closed, |r, _| r.retained_connections = vec![]),
            invalid
        );
        assert_eq!(
            qa_corrupt(&closed, |r, _| {
                r.retained_connections = vec![conn(1), conn(1)]
            }),
            invalid
        );
        assert_eq!(qa_corrupt(&closed, |r, _| r.obligations.clear()), invalid);
        // Tác vụ/email không nhất quán.
        assert_eq!(
            qa_corrupt(&closed, |r, b| {
                r.contact_email = None;
                b.contact_email = None;
            }),
            invalid
        );
        assert_eq!(
            qa_corrupt(&closed, |r, _| r.task_kind = DeletionTaskKind::Finished),
            invalid
        );
        assert_eq!(
            qa_corrupt(&closed, |r, _| {
                r.task_kind = DeletionTaskKind::NotRequired
            }),
            invalid
        );
        assert_eq!(
            qa_corrupt(&closed, |r, _| {
                r.last_event_at = at(1100 + BACKGROUND_DELETION_RETENTION_SECS)
            }),
            invalid
        );
        // Trạng thái không tương thích loại hạng mục (xóa/chuyển/rời/sao lưu).
        for status in [
            ObligationStatus::PendingTransfer {
                deadline: at(1100 + ACCOUNT_CLOSURE_TRANSFER_SECS),
            },
            ObligationStatus::PendingSourceDeletion,
            ObligationStatus::Completed(ObligationCompletedKind::Transferred),
            ObligationStatus::Completed(ObligationCompletedKind::Departed),
            ObligationStatus::Completed(ObligationCompletedKind::Kept),
            ObligationStatus::Completed(ObligationCompletedKind::NoBackup),
        ] {
            assert_eq!(
                qa_corrupt(&closed, |r, _| r.obligations[0].status = status),
                invalid,
                "delete status={status:?}"
            );
        }
        let transfer_agg = closed_transfer();
        for delta in [-1_i64, 1] {
            assert_eq!(
                qa_corrupt(&transfer_agg, |r, _| {
                    r.obligations[0].status = ObligationStatus::PendingTransfer {
                        deadline: at(1100 + ACCOUNT_CLOSURE_TRANSFER_SECS + delta),
                    }
                }),
                invalid,
                "transfer deadline delta={delta}"
            );
        }
        for status in [
            ObligationStatus::Completed(ObligationCompletedKind::Departed),
            ObligationStatus::Completed(ObligationCompletedKind::Kept),
            ObligationStatus::Completed(ObligationCompletedKind::SelfDeleteRequired),
        ] {
            assert_eq!(
                qa_corrupt(&transfer_agg, |r, _| r.obligations[0].status = status),
                invalid
            );
        }
        // Fingerprint thao tác cuối hỏng từng trục.
        assert_eq!(
            qa_corrupt(&closed, |r, _| {
                r.last_operation.as_mut().unwrap().recorded_at = at(1101)
            }),
            invalid
        );
        assert_eq!(
            qa_corrupt(&closed, |r, b| {
                r.generation = 3;
                b.generation = 3;
            }),
            invalid
        );
        assert_eq!(
            qa_corrupt(&closed, |r, _| {
                if let AccountClosureOperationFingerprint::ConfirmClosure { method, .. } =
                    &mut r.last_operation.as_mut().unwrap().fingerprint
                {
                    *method = ReauthenticationMethod::RecoveryKey;
                }
            }),
            invalid
        );
        assert_eq!(
            qa_corrupt(&closed, |r, _| {
                if let AccountClosureOperationFingerprint::ConfirmClosure {
                    contact_email, ..
                } = &mut r.last_operation.as_mut().unwrap().fingerprint
                {
                    *contact_email = other_email();
                }
            }),
            invalid
        );
        assert_eq!(
            qa_corrupt(&closed, |r, _| {
                if let AccountClosureOperationFingerprint::ConfirmClosure { connections, .. } =
                    &mut r.last_operation.as_mut().unwrap().fingerprint
                {
                    *connections = vec![conn(2)];
                }
            }),
            invalid
        );
        // Finished: outcome lệch, finished_at ngoài [closed, last],
        // kết thúc tại deadline nhưng còn thao tác cuối.
        let mut finished = closed_delete();
        let ev = evidence(&finished, op(2), delete_confirmed(), 1200);
        finished
            .observe_obligation_outcome(ev, policy(), at(1200))
            .unwrap();
        assert_eq!(
            qa_corrupt(&finished, |r, _| {
                r.task_outcome = Some(DeletionTaskOutcome::SomeObjectsUndeleted)
            }),
            invalid
        );
        assert_eq!(
            qa_corrupt(&finished, |r, _| r.finished_at = Some(at(1099))),
            invalid
        );
        assert_eq!(
            qa_corrupt(&finished, |r, _| r.finished_at = Some(at(1201))),
            invalid
        );
        assert_eq!(
            qa_corrupt(&finished, |r, b| {
                r.contact_email = Some(email());
                b.contact_email = Some(email());
            }),
            invalid
        );
        assert_eq!(
            qa_corrupt(&finished, |r, _| {
                r.obligations[0].status =
                    ObligationStatus::FailedUndeleted(ObligationFailedKind::DeadlineExpired)
            }),
            invalid
        );
        // Sàn generation: hai space Deleted ở gen 3 (cần >= 4), chuyển
        // Transferred ở gen 3 (cần >= 4), hết hạn ở gen 2 (cần >= 3).
        let mut two_deleted = created();
        close_with(
            &mut two_deleted,
            op(1),
            vec![
                PlanItem::OwnedSpaceDelete {
                    space: space(1),
                    connection: conn(1),
                },
                PlanItem::OwnedSpaceDelete {
                    space: space(2),
                    connection: conn(1),
                },
                backup(BackupDisposition::NoBackup),
            ],
            vec![conn(1)],
            1100,
        )
        .unwrap();
        for (raw, target, now) in [
            (2_u128, ObligationRef::OwnedSpace(space(1)), 1200_i64),
            (3, ObligationRef::OwnedSpace(space(2)), 1300),
        ] {
            let ev = evidence(
                &two_deleted,
                op(raw),
                ClosureObligationEvidenceKind::ProviderDeletionConfirmed { target },
                now,
            );
            two_deleted
                .observe_obligation_outcome(ev, policy(), at(now))
                .unwrap();
        }
        assert_eq!(two_deleted.generation(), 4);
        assert_eq!(
            qa_corrupt(&two_deleted, |r, b| {
                r.generation = 3;
                b.generation = 3;
                if let AccountClosureOperationFingerprint::ObserveOutcome {
                    base_generation,
                    resulting_generation,
                    ..
                } = &mut r.last_operation.as_mut().unwrap().fingerprint
                {
                    *base_generation = 2;
                    *resulting_generation = 3;
                }
            }),
            invalid
        );
        // Dấu vết thu hồi + nghĩa vụ chờ cùng kết nối: bất khả thi toàn cục.
        let mut revoked_mixed = created();
        close_with(
            &mut revoked_mixed,
            op(1),
            vec![
                PlanItem::OwnedSpaceDelete {
                    space: space(1),
                    connection: conn(1),
                },
                backup(BackupDisposition::DeleteViaServer {
                    connection: conn(1),
                }),
            ],
            vec![conn(1)],
            1100,
        )
        .unwrap();
        assert_eq!(
            qa_corrupt(&revoked_mixed, |r, b| {
                r.obligations[0].status =
                    ObligationStatus::FailedUndeleted(ObligationFailedKind::AuthorizationRevoked);
                r.generation = 3;
                b.generation = 3;
                r.last_event_at = at(1200);
                r.last_operation = Some(AccountClosureLastOperation {
                    id: op(2),
                    fingerprint: AccountClosureOperationFingerprint::ObserveAuthorizationRevoked {
                        closure_id: closure_id(),
                        connection: conn(1),
                        base_generation: 2,
                        resulting_generation: 3,
                    },
                    outcome: AccountClosureRecordedOutcome::Applied,
                    recorded_at: at(1200),
                });
            }),
            invalid
        );
    }
    #[test]
    fn qa_snapshot_blocker_order_and_methods() {
        // Thứ tự: tài khoản -> trạng thái -> hạn chế -> chuyển két ->
        // thiết bị -> gắn kết grant. Mỗi cặp blocker lấy lỗi đầu tiên.
        let cases: Vec<(AccountClosureSnapshot, AccountClosureError)> = vec![
            (
                snapshot_axes(
                    other_account(),
                    AccountState::Unknown,
                    AccountRestriction::Unknown,
                    email(),
                    ActiveVaultTransferState::Unknown,
                    None,
                    DeviceTrustState::Unknown,
                ),
                AccountClosureError::SnapshotMismatch,
            ),
            (
                snapshot_axes(
                    account(),
                    AccountState::Inactive,
                    AccountRestriction::Unknown,
                    email(),
                    ActiveVaultTransferState::Unknown,
                    None,
                    DeviceTrustState::Unknown,
                ),
                AccountClosureError::AccountNotActive,
            ),
            (
                snapshot_axes(
                    account(),
                    AccountState::Unknown,
                    AccountRestriction::None,
                    email(),
                    ActiveVaultTransferState::None,
                    Some(primary()),
                    DeviceTrustState::TrustedPrimary,
                ),
                AccountClosureError::AccountStateUnknown,
            ),
            (
                snapshot_axes(
                    account(),
                    AccountState::Active,
                    AccountRestriction::PendingEmailChangeWithoutOldEmail {
                        initiator: RestrictionInitiator::Unknown,
                    },
                    email(),
                    ActiveVaultTransferState::Active,
                    None,
                    DeviceTrustState::Untrusted,
                ),
                AccountClosureError::AccountRestricted,
            ),
            (
                snapshot_axes(
                    account(),
                    AccountState::Active,
                    AccountRestriction::Unknown,
                    email(),
                    ActiveVaultTransferState::Unknown,
                    None,
                    DeviceTrustState::Unknown,
                ),
                AccountClosureError::RestrictionUnknown,
            ),
            (
                snapshot_axes(
                    account(),
                    AccountState::Active,
                    AccountRestriction::None,
                    email(),
                    ActiveVaultTransferState::Active,
                    Some(secondary()),
                    DeviceTrustState::TrustedSecondary,
                ),
                AccountClosureError::VaultTransferActive,
            ),
            (
                snapshot_axes(
                    account(),
                    AccountState::Active,
                    AccountRestriction::None,
                    email(),
                    ActiveVaultTransferState::Unknown,
                    Some(secondary()),
                    DeviceTrustState::TrustedSecondary,
                ),
                AccountClosureError::VaultTransferUnknown,
            ),
            (
                snapshot_axes(
                    account(),
                    AccountState::Active,
                    AccountRestriction::None,
                    email(),
                    ActiveVaultTransferState::None,
                    None,
                    DeviceTrustState::TrustedPrimary,
                ),
                AccountClosureError::SnapshotMismatch,
            ),
            (
                snapshot_axes(
                    account(),
                    AccountState::Active,
                    AccountRestriction::None,
                    email(),
                    ActiveVaultTransferState::None,
                    None,
                    DeviceTrustState::TrustedSecondary,
                ),
                AccountClosureError::DeviceNotPrimary,
            ),
            (
                snapshot_axes(
                    account(),
                    AccountState::Active,
                    AccountRestriction::None,
                    email(),
                    ActiveVaultTransferState::None,
                    Some(primary()),
                    DeviceTrustState::Untrusted,
                ),
                AccountClosureError::DeviceNotTrusted,
            ),
            (
                snapshot_axes(
                    account(),
                    AccountState::Active,
                    AccountRestriction::None,
                    email(),
                    ActiveVaultTransferState::None,
                    Some(primary()),
                    DeviceTrustState::Revoked,
                ),
                AccountClosureError::DeviceUnavailable,
            ),
            (
                snapshot_axes(
                    account(),
                    AccountState::Active,
                    AccountRestriction::None,
                    email(),
                    ActiveVaultTransferState::None,
                    Some(primary()),
                    DeviceTrustState::Unknown,
                ),
                AccountClosureError::DeviceUnknown,
            ),
        ];
        for (snap, expected) in cases {
            let mut agg = created();
            assert_eq!(
                agg.confirm_closure(
                    &snap,
                    op(1),
                    closure_id(),
                    plan_delete(),
                    vec![conn(1)],
                    ClosureConfirmationEvidence::FreshGrant(grant(op(1), 1100)),
                    policy(),
                    at(1100),
                ),
                Err(expected)
            );
            assert_eq!(agg.state(), AccountClosureState::Active);
            assert_eq!(agg.generation(), 1);
        }
        // Hai phương thức được phép đều đóng được; grant action khác bị
        // gắn kết chặn (phương thức cấm không mint được ở cổng §4.4).
        for method in [
            ReauthenticationMethod::VaultPassword,
            ReauthenticationMethod::BiometricCurrentSet,
        ] {
            let mut agg = created();
            agg.confirm_closure(
                &snapshot(),
                op(1),
                closure_id(),
                plan_delete(),
                vec![conn(1)],
                ClosureConfirmationEvidence::FreshGrant(grant_axes(
                    op(1),
                    account(),
                    primary(),
                    SensitiveAction::DeleteAccount,
                    method,
                    1100,
                    1200,
                )),
                policy(),
                at(1100),
            )
            .unwrap();
        }
        let mut agg = created();
        assert_eq!(
            agg.confirm_closure(
                &snapshot(),
                op(1),
                closure_id(),
                plan_delete(),
                vec![conn(1)],
                ClosureConfirmationEvidence::FreshGrant(grant_axes(
                    op(1),
                    account(),
                    primary(),
                    SensitiveAction::DeleteSpace { space: space(1) },
                    ReauthenticationMethod::VaultPassword,
                    1100,
                    1200,
                )),
                policy(),
                at(1100),
            ),
            Err(AccountClosureError::GrantMismatch)
        );
    }

    #[test]
    fn qa_large_plan_exact_cap_normalization_and_finish() {
        // 30 xóa (xen kẽ 2 kết nối) + 10 chuyển + 10 rời + sao lưu:
        // tổng hạng mục 51 + 2 kết nối = 53 đúng trần; trần-1 từ chối.
        let build_plan = || {
            let mut plan = vec![backup(BackupDisposition::DeleteViaServer {
                connection: conn(2),
            })];
            for raw in (1..=10_u128).rev() {
                plan.push(PlanItem::JoinedSpaceDeparture {
                    space: space(100 + raw),
                    choice: LeaveChoice::KeepItems,
                });
            }
            for raw in (1..=10_u128).rev() {
                plan.push(PlanItem::OwnedSpaceTransfer {
                    space: space(50 + raw),
                    connection: conn(1),
                    transfer_id: transfer(raw),
                });
            }
            for raw in (1..=30_u128).rev() {
                plan.push(PlanItem::OwnedSpaceDelete {
                    space: space(raw),
                    connection: if raw % 2 == 0 { conn(2) } else { conn(1) },
                });
            }
            plan
        };
        let mut agg = created();
        assert_eq!(
            qa_confirm(
                &mut agg,
                op(1),
                build_plan(),
                vec![conn(2), conn(1)],
                qa_policy(300, 300, 52),
                1100,
                1100,
                1200,
            ),
            Err(AccountClosureError::InvalidPlan)
        );
        assert_eq!(agg.state(), AccountClosureState::Active);
        qa_confirm(
            &mut agg,
            op(1),
            build_plan(),
            vec![conn(2), conn(1)],
            qa_policy(300, 300, 53),
            1100,
            1100,
            1200,
        )
        .unwrap();
        assert_eq!(agg.obligations().len(), 51);
        assert_eq!(agg.connections(), &[conn(1), conn(2)]);
        assert_eq!(agg.retained_connections(), &[conn(1), conn(2)]);
        // Thứ tự chuẩn: xóa space tăng dần, chuyển, rời, sao lưu cuối.
        let spaces: Vec<Option<SpaceId>> = agg
            .obligations()
            .iter()
            .map(|o| item_space(o.item()))
            .collect();
        assert_eq!(spaces[0], Some(space(1)));
        assert_eq!(spaces[29], Some(space(30)));
        assert_eq!(spaces[30], Some(space(51)));
        assert_eq!(spaces[39], Some(space(60)));
        assert_eq!(spaces[40], Some(space(101)));
        assert_eq!(spaces[49], Some(space(110)));
        assert_eq!(spaces[50], None);
        // Thu hồi conn(1) rồi conn(2): token mỗi kết nối một lần,
        // undeleted đúng 41 nghĩa vụ chờ theo thứ tự chuẩn.
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::AuthorizationRevoked {
                connection: conn(1),
            },
            1200,
        );
        assert_eq!(
            qa_effects(
                agg.observe_authorization_revoked(ev, policy(), at(1200))
                    .unwrap()
            ),
            vec![qa_destroy(conn(1))]
        );
        let ev = evidence(
            &agg,
            op(3),
            ClosureObligationEvidenceKind::AuthorizationRevoked {
                connection: conn(2),
            },
            1300,
        );
        let effects = qa_effects(
            agg.observe_authorization_revoked(ev, policy(), at(1300))
                .unwrap(),
        );
        match &effects[2] {
            AccountClosureEffect::SendClosureResultEmail { outcome, undeleted } => {
                assert_eq!(*outcome, DeletionTaskOutcome::SomeObjectsUndeleted);
                assert_eq!(undeleted.len(), 41);
                assert_eq!(undeleted[0], ObligationRef::OwnedSpace(space(1)));
                assert_eq!(undeleted[39], ObligationRef::OwnedSpace(space(60)));
                assert_eq!(undeleted[40], ObligationRef::Backup);
            }
            other => panic!("expected result email, got {other:?}"),
        }
        assert_eq!(effects[0], qa_destroy(conn(2)));
        assert_eq!(agg.generation(), 4);
    }
    #[test]
    fn qa_integration_real_lifecycle_membership_cloud_grant_registry() {
        use crate::cloud_connection::{
            AccountCloudConnection, AuthorizationLostCause, BrokerHealthConclusion,
            CloudConnectionAuditKind, CloudConnectionEffect, CloudConnectionNotificationKind,
            CloudConnectionOutcome, CloudConnectionPolicy, CloudConnectionSnapshot,
            CloudConnectionState, CloudProvider, CloudServingState, VerifiedBrokerHealthEvidence,
            VerifiedCloudConnectAssertion,
        };
        use crate::device_registry::AccountDeviceRegistry;
        use crate::ids::{
            CloudConnectionOperationId, InviteId, JoinAttemptId, LifecycleOperationId,
            MembershipOperationId, OAuthScopeBindingId, ProviderAccountRefId, StorageConnectionId,
            WatermarkAliasId,
        };
        use crate::lease::{DeviceState, MembershipState, PolicyVersion};
        use crate::lifecycle::{
            DeleteCause, DeleteMode, LifecycleEffect, LifecyclePhase, LifecycleSnapshot,
            ProviderDeletionEvidence, ProviderDeletionOutcome, RetainedTokenPurpose,
            SensitiveOperationKind, SpaceLifecycle, TransitionOutcome,
        };
        use crate::membership::{
            CurrentMember, DepartureCause, ExpectedMembershipBinding, MembershipEffect,
            MembershipLastOperation, MembershipOperationFingerprint, MembershipOutcome,
            MembershipPolicy, MembershipRecordedOutcome, SpaceMembership, SpaceMembershipRecord,
            SystemDepartureCause,
        };
        use crate::permission::{DeviceContext, MemberPermissions};
        use crate::quota::ByteCount;
        use crate::space::{Epoch, Role};

        let transfer_deadline = 1100 + ACCOUNT_CLOSURE_TRANSFER_SECS;
        let deletion_deadline = 1100 + BACKGROUND_DELETION_RETENTION_SECS;
        let no_perms = MemberPermissions {
            can_view: true,
            can_add: false,
            can_delete_own_items: false,
            can_delete_space: false,
        };
        let lifecycle_snapshot =
            |space_id: SpaceId,
             actor: AccountId,
             role: Role,
             expected_owner: AccountId,
             expected_member: Option<AccountId>,
             epoch: Epoch,
             policy_version: PolicyVersion| LifecycleSnapshot {
                space_id,
                actor,
                device_id: primary(),
                account: AccountState::Active,
                membership: MembershipState::Active(role),
                member_permissions: no_perms,
                device: DeviceState::Active(DeviceContext::Primary),
                expected_owner,
                expected_member,
                epoch,
                policy_version,
                restriction: AccountRestriction::None,
            };

        // Kết nối cloud thật conn(1)/conn(2) qua khẳng định broker.
        let cloud_policy = CloudConnectionPolicy {
            max_assertion_window_secs: 300,
        };
        let cloud_snapshot = CloudConnectionSnapshot::new(
            account(),
            AccountState::Active,
            Some(primary()),
            DeviceTrustState::TrustedPrimary,
            AccountRestriction::None,
        );
        let make_cloud = |raw: u128, provider: CloudProvider| {
            let operation = id(930 + raw, CloudConnectionOperationId::from_uuid);
            AccountCloudConnection::create(
                operation,
                &cloud_snapshot,
                VerifiedCloudConnectAssertion::from_server_verification(
                    account(),
                    primary(),
                    conn(raw),
                    id(900 + raw, StorageConnectionId::from_uuid),
                    provider,
                    id(910 + raw, ProviderAccountRefId::from_uuid),
                    id(920 + raw, OAuthScopeBindingId::from_uuid),
                    operation,
                    0,
                    at(1000),
                    at(1100),
                ),
                cloud_policy,
                at(1000),
            )
            .unwrap()
        };
        let cloud1 = make_cloud(1, CloudProvider::GoogleDrive);
        let mut cloud2 = make_cloud(2, CloudProvider::OneDrive);
        assert_eq!(cloud1.state(), CloudConnectionState::Connected);
        assert_eq!(cloud2.serving_state(), CloudServingState::Usable);

        // Space đã tham gia space(3): membership + lifecycle thật,
        // rời rút tệp do đóng tài khoản (không phụ thuộc can_delete_own).
        let epoch5 = Epoch::from_raw(5).unwrap();
        let alias = id(700, WatermarkAliasId::from_uuid);
        let invite = id(701, InviteId::from_uuid);
        let attempt = id(702, JoinAttemptId::from_uuid);
        let mut membership = SpaceMembership::rehydrate(
            SpaceMembershipRecord::from_storage(
                space(3),
                Some(CurrentMember {
                    account: account(),
                    joined_at: at(900),
                    alias,
                    invite_id: invite,
                    join_attempt_id: attempt,
                }),
                None,
                2,
                at(900),
                Some(MembershipLastOperation {
                    id: id(710, MembershipOperationId::from_uuid),
                    fingerprint: MembershipOperationFingerprint::Join {
                        owner: other_account(),
                        owner_device_id: secondary(),
                        member: account(),
                        invite_id: invite,
                        join_attempt_id: attempt,
                        alias,
                        base_epoch: epoch5,
                        base_policy_version: PolicyVersion::new(6),
                        expected_epoch: epoch5,
                        expected_policy_version: PolicyVersion::new(7),
                    },
                    outcome: MembershipRecordedOutcome::Joined,
                    recorded_at: at(900),
                }),
            ),
            &ExpectedMembershipBinding {
                space_id: space(3),
                owner: other_account(),
                current_member: Some(account()),
                epoch: epoch5,
                policy_version: PolicyVersion::new(7),
            },
        )
        .unwrap();
        let mut joined_lifecycle = SpaceLifecycle::new(
            space(3),
            other_account(),
            Some(account()),
            DeleteMode::Recovery24h,
            epoch5,
            PolicyVersion::new(7),
            at(900),
        )
        .unwrap();
        let joined_snapshot = lifecycle_snapshot(
            space(3),
            account(),
            Role::Member,
            other_account(),
            Some(account()),
            epoch5,
            PolicyVersion::new(7),
        );
        let outcome = membership
            .observe_system_departure(
                id(711, MembershipOperationId::from_uuid),
                &joined_lifecycle,
                &joined_snapshot,
                SystemDepartureCause::MemberAccountClosed,
                LeaveChoice::WithdrawOwnItems,
                MembershipPolicy {
                    max_evidence_window_secs: 300,
                },
                at(1100),
            )
            .unwrap();
        assert_eq!(
            outcome,
            MembershipOutcome::SystemDepartureRecorded {
                effects: vec![
                    MembershipEffect::WithdrawOwnItems { member: account() },
                    MembershipEffect::ReleaseJoinedSpaceSlot { member: account() },
                    MembershipEffect::RetireWatermarkAlias {
                        member: account(),
                        alias,
                    },
                    MembershipEffect::InvalidateMemberKeyBinding {
                        member: account(),
                        epoch: epoch5,
                    },
                ],
            }
        );
        assert_eq!(membership.current_member(), None);
        assert_eq!(
            membership.last_departure().unwrap().cause,
            DepartureCause::System(SystemDepartureCause::MemberAccountClosed)
        );
        joined_lifecycle
            .observe_member_departure(
                id(801, LifecycleOperationId::from_uuid),
                account(),
                at(1100),
            )
            .unwrap();
        assert_eq!(joined_lifecycle.member(), None);
        assert_eq!(joined_lifecycle.epoch(), Epoch::from_raw(6).unwrap());
        assert_eq!(joined_lifecycle.policy_version(), PolicyVersion::new(8));

        // Space sở hữu chọn xóa space(1): grant DeleteAccount từng
        // space -> biên nhận vòng đời thật.
        let mut delete_lifecycle = SpaceLifecycle::new(
            space(1),
            account(),
            None,
            DeleteMode::Recovery24h,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            at(900),
        )
        .unwrap();
        let delete_receipt = grant(op(80), 1100)
            .into_lifecycle_evidence(
                SensitiveOperationKind::CloseAccountDeleteSpace,
                space(1),
                at(1100),
            )
            .unwrap();
        let delete_snapshot = lifecycle_snapshot(
            space(1),
            account(),
            Role::Owner,
            account(),
            None,
            Epoch::INITIAL,
            PolicyVersion::new(1),
        );
        let outcome = delete_lifecycle
            .close_account_and_delete_space(
                &delete_snapshot,
                delete_receipt.operation_id,
                &delete_receipt,
                at(1100),
            )
            .unwrap();
        let TransitionOutcome::Applied { effects } = outcome else {
            panic!("expected lifecycle Applied");
        };
        assert!(effects.contains(&LifecycleEffect::BeginProviderDeletion));
        assert!(effects.contains(&LifecycleEffect::RevokeAccountSessionsAndDevices));
        assert!(effects.contains(&LifecycleEffect::RetainToken {
            former_owner: account(),
            until: at(deletion_deadline),
            purpose: RetainedTokenPurpose::ProviderDeletion,
        }));
        assert!(matches!(
            delete_lifecycle.phase(),
            LifecyclePhase::DeletePendingProvider {
                cause: DeleteCause::AccountClosureDelete,
                ..
            }
        ));

        // Space sở hữu chuyển chủ space(2) cùng conn(1).
        let mut transfer_lifecycle = SpaceLifecycle::new(
            space(2),
            account(),
            Some(other_account()),
            DeleteMode::Recovery24h,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            at(900),
        )
        .unwrap();
        let transfer_receipt = grant(op(81), 1100)
            .into_lifecycle_evidence(
                SensitiveOperationKind::AccountClosureTransfer,
                space(2),
                at(1100),
            )
            .unwrap();
        let transfer_snapshot = lifecycle_snapshot(
            space(2),
            account(),
            Role::Owner,
            account(),
            Some(other_account()),
            Epoch::INITIAL,
            PolicyVersion::new(1),
        );
        transfer_lifecycle
            .begin_account_closure_transfer(
                &transfer_snapshot,
                transfer_receipt.operation_id,
                transfer(1),
                &transfer_receipt,
                at(1100),
            )
            .unwrap();
        match transfer_lifecycle.phase() {
            LifecyclePhase::TransferPendingClosure { deadline, .. } => {
                assert_eq!(deadline, at(transfer_deadline));
            }
            _ => panic!("expected TransferPendingClosure"),
        }
        assert_eq!(transfer_lifecycle.retained_tokens().len(), 1);
        assert_eq!(
            transfer_lifecycle.retained_tokens()[0].until,
            at(transfer_deadline)
        );

        // Xác nhận đóng cuối cùng: độ tin cậy từ sổ thiết bị thật,
        // grant cấp tài khoản riêng (op(1) khác grant từng space).
        let registry = AccountDeviceRegistry::create(account(), primary(), at(900));
        let snap = snapshot_axes(
            account(),
            AccountState::Active,
            AccountRestriction::None,
            email(),
            ActiveVaultTransferState::None,
            Some(primary()),
            registry.trust_state(Some(primary())),
        );
        let mut agg = created();
        let effects = qa_effects(
            agg.confirm_closure(
                &snap,
                op(1),
                closure_id(),
                vec![
                    backup(BackupDisposition::DeleteViaServer {
                        connection: conn(2),
                    }),
                    PlanItem::JoinedSpaceDeparture {
                        space: space(3),
                        choice: LeaveChoice::WithdrawOwnItems,
                    },
                    PlanItem::OwnedSpaceTransfer {
                        space: space(2),
                        connection: conn(1),
                        transfer_id: transfer(1),
                    },
                    PlanItem::OwnedSpaceDelete {
                        space: space(1),
                        connection: conn(1),
                    },
                ],
                vec![conn(2), conn(1)],
                ClosureConfirmationEvidence::FreshGrant(grant(op(1), 1100)),
                policy(),
                at(1100),
            )
            .unwrap(),
        );
        assert_eq!(effects, closure_effects_pending());
        assert_eq!(agg.retained_connections(), &[conn(1), conn(2)]);
        assert_eq!(
            status_of(&agg, ObligationRef::OwnedSpace(space(2))),
            ObligationStatus::PendingTransfer {
                deadline: at(transfer_deadline)
            }
        );

        // Broker báo thu hồi conn(2) sau đóng (tài khoản Inactive vẫn
        // quan sát sức khỏe được) -> closure thu hồi sao lưu.
        let health_operation = id(933, CloudConnectionOperationId::from_uuid);
        let outcome = cloud2
            .observe_broker_health(
                health_operation,
                &CloudConnectionSnapshot::new(
                    account(),
                    AccountState::Inactive,
                    None,
                    DeviceTrustState::Revoked,
                    AccountRestriction::None,
                ),
                VerifiedBrokerHealthEvidence::from_server_verification(
                    account(),
                    conn(2),
                    id(902, StorageConnectionId::from_uuid),
                    CloudProvider::OneDrive,
                    id(912, ProviderAccountRefId::from_uuid),
                    id(922, OAuthScopeBindingId::from_uuid),
                    health_operation,
                    cloud2.generation(),
                    BrokerHealthConclusion::AuthorizationRevoked,
                    at(1200),
                    at(1300),
                ),
                cloud_policy,
                at(1200),
            )
            .unwrap();
        assert_eq!(
            outcome,
            CloudConnectionOutcome::Applied {
                effects: vec![
                    CloudConnectionEffect::Audit(CloudConnectionAuditKind::AuthorizationLost),
                    CloudConnectionEffect::LockSpacesUsingConnection,
                    CloudConnectionEffect::DestroyStoredRefreshToken,
                    CloudConnectionEffect::NotifyOwner(
                        CloudConnectionNotificationKind::ConnectionLost,
                    ),
                ],
            }
        );
        assert_eq!(
            cloud2.state(),
            CloudConnectionState::AuthorizationLost {
                since: at(1200),
                cause: AuthorizationLostCause::RevokedAtProvider,
            }
        );
        assert_eq!(cloud2.serving_state(), CloudServingState::LockedCloud);
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::AuthorizationRevoked {
                connection: conn(2),
            },
            1200,
        );
        assert_eq!(
            qa_effects(
                agg.observe_authorization_revoked(ev, policy(), at(1200))
                    .unwrap()
            ),
            vec![qa_destroy(conn(2))]
        );
        assert_eq!(
            status_of(&agg, ObligationRef::Backup),
            ObligationStatus::FailedUndeleted(ObligationFailedKind::AuthorizationRevoked)
        );

        // Provider xác nhận xóa space(1) ở vòng đời rồi mới closure.
        delete_lifecycle
            .confirm_provider_deletion(
                &ProviderDeletionEvidence {
                    space_id: space(1),
                    total: ByteCount::new(10),
                    deleted: ByteCount::new(10),
                    outcome: ProviderDeletionOutcome::Complete,
                    observed_at: at(1300),
                    valid_until: at(1400),
                },
                at(1300),
            )
            .unwrap();
        assert!(matches!(
            delete_lifecycle.phase(),
            LifecyclePhase::Deleted {
                cause: DeleteCause::AccountClosureDelete,
                ..
            }
        ));
        assert!(delete_lifecycle.retained_tokens().is_empty());
        let ev = evidence(&agg, op(3), delete_confirmed(), 1300);
        assert_eq!(
            qa_effects(
                agg.observe_obligation_outcome(ev, policy(), at(1300))
                    .unwrap()
            ),
            vec![]
        );
        assert_eq!(agg.retained_connections(), &[conn(1)]);

        // Chuyển chủ timeout đúng hạn ở cả vòng đời lẫn closure; token
        // vòng đời chuyển mục đích giữ tới deletion_deadline.
        assert_eq!(
            transfer_lifecycle
                .observe_time(at(transfer_deadline - 1))
                .unwrap(),
            TransitionOutcome::NoChange
        );
        transfer_lifecycle
            .observe_time(at(transfer_deadline))
            .unwrap();
        assert!(matches!(
            transfer_lifecycle.phase(),
            LifecyclePhase::DeletePendingProvider {
                cause: DeleteCause::TransferTimeout,
                ..
            }
        ));
        assert_eq!(transfer_lifecycle.retained_tokens().len(), 1);
        assert!(matches!(
            transfer_lifecycle.retained_tokens()[0].purpose,
            RetainedTokenPurpose::ProviderDeletion
        ));
        assert_eq!(
            transfer_lifecycle.retained_tokens()[0].until,
            at(deletion_deadline)
        );
        let ev = evidence(
            &agg,
            op(4),
            ClosureObligationEvidenceKind::TransferTimedOut { space: space(2) },
            transfer_deadline,
        );
        assert_eq!(
            qa_effects(
                agg.observe_obligation_outcome(ev, policy(), at(transfer_deadline))
                    .unwrap()
            ),
            vec![]
        );
        transfer_lifecycle
            .confirm_provider_deletion(
                &ProviderDeletionEvidence {
                    space_id: space(2),
                    total: ByteCount::new(5),
                    deleted: ByteCount::new(5),
                    outcome: ProviderDeletionOutcome::Complete,
                    observed_at: at(transfer_deadline + 100),
                    valid_until: at(transfer_deadline + 200),
                },
                at(transfer_deadline + 100),
            )
            .unwrap();
        let ev = evidence(
            &agg,
            op(5),
            ClosureObligationEvidenceKind::ProviderDeletionConfirmed {
                target: ObligationRef::OwnedSpace(space(2)),
            },
            transfer_deadline + 100,
        );
        assert_eq!(
            qa_effects(
                agg.observe_obligation_outcome(ev, policy(), at(transfer_deadline + 100))
                    .unwrap()
            ),
            finish_effects(
                &[conn(1)],
                DeletionTaskOutcome::SomeObjectsUndeleted,
                vec![ObligationRef::Backup]
            )
        );
        assert_eq!(agg.generation(), 6);
        assert!(agg.retained_connections().is_empty());
        // Đóng tài khoản không tự chuyển trạng thái cloud conn(1):
        // hủy token là nghĩa vụ broker qua effects, aggregate cloud
        // vẫn Connected cho tới quan sát broker riêng.
        assert_eq!(cloud1.state(), CloudConnectionState::Connected);
    }

    #[test]
    fn qa_observe_phase_target_matrix() {
        // Aggregate hỗn hợp: xóa space(1)/conn(1), chuyển space(2)/
        // conn(1), rời space(3), sao lưu server conn(2), conn(3) không
        // tham chiếu (token đã hủy lúc đóng).
        let build = || {
            let mut agg = created();
            close_with(
                &mut agg,
                op(1),
                vec![
                    PlanItem::OwnedSpaceDelete {
                        space: space(1),
                        connection: conn(1),
                    },
                    PlanItem::OwnedSpaceTransfer {
                        space: space(2),
                        connection: conn(1),
                        transfer_id: transfer(1),
                    },
                    PlanItem::JoinedSpaceDeparture {
                        space: space(3),
                        choice: LeaveChoice::KeepItems,
                    },
                    backup(BackupDisposition::DeleteViaServer {
                        connection: conn(2),
                    }),
                ],
                vec![conn(1), conn(2), conn(3)],
                1100,
            )
            .unwrap();
            agg
        };
        let provider = |target| ClosureObligationEvidenceKind::ProviderDeletionConfirmed { target };
        // Sai pha trên nghĩa vụ chờ khác loại / đã rời / không tồn tại.
        for (kind, expected) in [
            (
                provider(ObligationRef::OwnedSpace(space(2))),
                AccountClosureError::InvalidPhase,
            ),
            (
                ClosureObligationEvidenceKind::TransferCommitted { space: space(1) },
                AccountClosureError::InvalidPhase,
            ),
            (
                ClosureObligationEvidenceKind::SourceDeletionConfirmed { space: space(2) },
                AccountClosureError::InvalidPhase,
            ),
            (
                ClosureObligationEvidenceKind::TransferTimedOut { space: space(1) },
                AccountClosureError::InvalidPhase,
            ),
            (
                provider(ObligationRef::OwnedSpace(space(3))),
                AccountClosureError::EvidenceMismatch,
            ),
            (
                ClosureObligationEvidenceKind::TransferCommitted { space: space(3) },
                AccountClosureError::EvidenceMismatch,
            ),
            (
                provider(ObligationRef::OwnedSpace(space(9))),
                AccountClosureError::EvidenceMismatch,
            ),
        ] {
            let mut agg = build();
            let before = qa_state(&agg);
            let ev = evidence(&agg, op(2), kind, 1200);
            assert_eq!(
                agg.observe_obligation_outcome(ev, policy(), at(1200)),
                Err(expected),
                "kind={kind:?}"
            );
            assert_eq!(qa_state(&agg), before);
        }
        // Thu hồi kết nối không tham chiếu: NoChange; kết nối lạ: mismatch.
        let mut agg = build();
        let before = qa_state(&agg);
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::AuthorizationRevoked {
                connection: conn(3),
            },
            1200,
        );
        assert_eq!(
            agg.observe_authorization_revoked(ev, policy(), at(1200))
                .unwrap(),
            AccountClosureOutcome::NoChange
        );
        assert_eq!(qa_state(&agg), before);
        let ev = evidence(
            &agg,
            op(3),
            ClosureObligationEvidenceKind::AuthorizationRevoked {
                connection: conn(9),
            },
            1200,
        );
        assert_eq!(
            agg.observe_authorization_revoked(ev, policy(), at(1200)),
            Err(AccountClosureError::EvidenceMismatch)
        );
        // Sau commit: commit/timeout/provider-delete đều sai pha, chỉ
        // xóa nguồn đi tiếp.
        let mut agg = build();
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::TransferCommitted { space: space(2) },
            1200,
        );
        agg.observe_obligation_outcome(ev, policy(), at(1200))
            .unwrap();
        for kind in [
            ClosureObligationEvidenceKind::TransferCommitted { space: space(2) },
            ClosureObligationEvidenceKind::TransferTimedOut { space: space(2) },
            provider(ObligationRef::OwnedSpace(space(2))),
        ] {
            let before = qa_state(&agg);
            let ev = evidence(&agg, op(3), kind, 1300);
            assert_eq!(
                agg.observe_obligation_outcome(ev, policy(), at(1300)),
                Err(AccountClosureError::InvalidPhase),
                "after commit kind={kind:?}"
            );
            assert_eq!(qa_state(&agg), before);
        }
        // Sau timeout: commit/source/timeout lại sai pha, chỉ xóa provider.
        let mut agg = build();
        let deadline = 1100 + ACCOUNT_CLOSURE_TRANSFER_SECS;
        let ev = evidence(
            &agg,
            op(2),
            ClosureObligationEvidenceKind::TransferTimedOut { space: space(2) },
            deadline,
        );
        agg.observe_obligation_outcome(ev, policy(), at(deadline))
            .unwrap();
        for kind in [
            ClosureObligationEvidenceKind::TransferCommitted { space: space(2) },
            ClosureObligationEvidenceKind::SourceDeletionConfirmed { space: space(2) },
            ClosureObligationEvidenceKind::TransferTimedOut { space: space(2) },
        ] {
            let before = qa_state(&agg);
            let ev = evidence(&agg, op(3), kind, deadline + 100);
            assert_eq!(
                agg.observe_obligation_outcome(ev, policy(), at(deadline + 100)),
                Err(AccountClosureError::InvalidPhase),
                "after timeout kind={kind:?}"
            );
            assert_eq!(qa_state(&agg), before);
        }
        // Sao lưu Keep/tự xóa/không sao lưu: provider-delete đích backup
        // sai pha khi còn nghĩa vụ khác chờ (không tuyên bố đã xóa).
        for disposition in [
            BackupDisposition::Keep,
            BackupDisposition::DeleteOnDeviceOnly,
            BackupDisposition::NoBackup,
        ] {
            let mut agg = created();
            close_with(
                &mut agg,
                op(1),
                vec![
                    PlanItem::OwnedSpaceDelete {
                        space: space(1),
                        connection: conn(1),
                    },
                    backup(disposition),
                ],
                vec![conn(1)],
                1100,
            )
            .unwrap();
            let before = qa_state(&agg);
            let ev = evidence(&agg, op(2), provider(ObligationRef::Backup), 1200);
            assert_eq!(
                agg.observe_obligation_outcome(ev, policy(), at(1200)),
                Err(AccountClosureError::InvalidPhase)
            );
            assert_eq!(qa_state(&agg), before);
        }
    }
}
