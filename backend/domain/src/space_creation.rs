//! Tạo space FR-04: kế hoạch genesis nguyên tử [`plan_space_creation`]
//! là nơi duy nhất sở hữu câu hỏi "tài khoản này, trên thiết bị này,
//! với cấu hình và đích cloud này, có được tạo space này không, và
//! bundle genesis đúng gồm những gì". Kế hoạch thuần nhận yêu cầu tạo
//! tường minh cùng các aggregate thẩm quyền hiện có theo tham chiếu,
//! xét quyền tạo theo thứ tự kiểm cố định, rồi dựng một bundle genesis
//! nhất quán gồm vòng đời, cấu hình, tư cách thành viên rỗng, ô lời
//! mời rỗng, con trỏ cloud, sổ nhật ký đã ghi `SpaceCreated` và sổ
//! khử trùng lặp thao tác phía space
//! ([`crate::space_operation_ledger::SpaceOperationLedger`],
//! aggregate thứ bảy, hai mục genesis config→storage), kèm
//! fingerprint thao tác tạo cho khử trùng lặp phía tầng gọi.
//!
//! Phạm vi thu hẹp có chủ đích: chỉ kế hoạch domain thuần của một lần
//! tạo space. Module này **không** tuyên bố AC nào đạt; DB/HTTP/UI/
//! provider thật, giao dịch thật, sổ khử trùng lặp thật, phát hành/
//! tiêu hao lời mời, cấp khóa space, sinh khóa/vật liệu epoch (G2),
//! tạo đối tượng provider, OAuth/token, quota byte/GB-GiB, gói trả
//! phí/giá (O12), cloud ứng dụng (O11), iCloud (O13), tên space hay
//! metadata hiển thị, thông báo/email/push và mật mã sản phẩm trước
//! G2 đều ngoài phạm vi. Bundle chỉ chứa số [`Epoch::INITIAL`], không
//! vật liệu khóa. Tạo space không nằm trong danh sách thao tác nhạy
//! cảm §4.4: module này không thêm `SensitiveAction`, không đòi grant
//! xác thực lại và không mint grant mới.
//!
//! Domain **cấm** nhận tên space, tên tệp, email, token, đường dẫn
//! provider, khóa hay PII vào yêu cầu, bundle, fingerprint, hiệu ứng,
//! lỗi hay log. Cấu hình và `delete_mode` tường minh, không `Default`/
//! preselect ngầm: tầng tạo/UI preselect mặc định FR-04 rồi truyền
//! tường minh, hiển thị giới hạn quota và cảnh báo trước xác nhận là
//! việc của UI, domain không tuyên bố đã hiển thị.
//!
//! # Thẩm quyền chỉ qua aggregate thật
//!
//! [`SpaceCreationAuthority`] giữ tham chiếu tới sổ thiết bị
//! ([`AccountDeviceRegistry`]), trạng thái đóng tài khoản
//! ([`AccountClosure`]), vòng đời đổi email ([`AccountEmailChange`])
//! và kết nối cloud đích ([`AccountCloudConnection`]). Không nhận
//! boolean/ảnh chụp tự khai: không `DeviceTrustState`, `AccountState`,
//! `AccountRestriction` hay trạng thái phục vụ cloud rời rạc. Độ tin
//! cậy thiết bị chỉ suy qua
//! [`AccountDeviceRegistry::trust_state`], trạng thái tài khoản chỉ
//! qua [`AccountClosure::account_state`], sẵn sàng đích chỉ qua chính
//! constructor genesis `SpaceCloudStorage::create` trên aggregate
//! kết nối đích. Phiên chỉ-OTP không bao giờ ánh xạ thành thiết bị
//! chính: yêu cầu mang `device_id` tường minh và thiết bị đó phải là
//! máy chính tin cậy trong sổ.
//!
//! Mọi giá trị thẩm quyền trong [`SpaceCreationRequest`]
//! (`owned_spaces`, `max_owned_spaces`, `audit_policy`) do tầng gọi
//! suy từ CSDL/cấu hình trong cùng giao dịch tạo, không bao giờ từ
//! request của client; hạn mức gói trả phí (O12) và giá trị trần nhật
//! ký do tầng gọi truyền tường minh, domain không tự đặt hằng số gói
//! hay trần. Định nghĩa đếm `owned_spaces` theo trạng thái space vẫn
//! chờ Smith (xem điểm chờ dưới): domain chỉ nhận số đếm của tầng gọi.
//!
//! # Thứ tự kiểm cố định
//!
//! Kiểm theo đúng thứ tự, lỗi ở bước nào dừng ở đó, không dựng bundle
//! dở, không trả bundle một phần:
//!
//! 1. **Cấu trúc:** `max_owned_spaces > 0`, audit policy hợp lệ (trần
//!    entry theo dõi dương, qua [`SpaceAuditLogPolicy`] hiện có),
//!    chính sách sổ khử trùng lặp phía space trần `>= 2` (hai mục
//!    genesis) + hai fingerprint genesis config/storage khác 0
//!    (chính sách/fingerprint hỏng thắng gắn kết thẩm quyền, như sổ
//!    tài khoản; fingerprint không gồm chính sách), ba UUID thao tác
//!    (tạo/storage/config) đôi một khác nhau để không va khóa khử
//!    trùng lặp nguồn audit/sổ space.
//! 2. **Gắn kết thẩm quyền:** sổ thiết bị, đóng tài khoản, đổi email
//!    và kết nối cloud đều thuộc đúng `owner` của yêu cầu; lệch là
//!    lỗi generic, không lộ kết nối cloud của tài khoản khác tồn tại
//!    hay không.
//! 3. **Tài khoản:** [`AccountClosure::account_state`] phải `Active`;
//!    đã đóng là từ chối terminal. Hạn chế chờ đổi email mất email cũ
//!    (`PendingEmailChangeWithoutOldEmail`) **không** chặn tạo space:
//!    danh sách chặn của FR-02b là hẹp (thêm thiết bị, xóa tài khoản,
//!    chuyển chủ, chuyển két, đổi email nữa) và không gồm tạo space.
//!    Đây là mã hóa danh sách hẹp hiện hành, chờ Smith xác nhận thống
//!    nhất với câu chung AC-47 (điểm chờ dưới).
//! 4. **Thiết bị:** `trust_state(Some(device_id))` phải đúng
//!    `TrustedPrimary`; phụ/chưa tin cậy/thu hồi/không tra cứu được
//!    đều fail-closed. Chỉ-máy-chính là đóng fail-closed của phần
//!    này (spec FR-04 không nói rõ; tiền lệ đổi cấu hình và genesis
//!    sao lưu chỉ máy chính), chờ Smith chốt giữ hay nới cho thiết bị
//!    phụ trước khi nối endpoint.
//! 5. **Hạn mức sở hữu:**
//!    [`crate::quota::ownership_admission`] với
//!    `OwnershipSource::Created` phải `Allowed`; vượt hạn mức là lỗi
//!    duy nhất được phân biệt công khai (dưới). Không mượn đường
//!    `ReceivedByTransfer` của FR-15 cho tự tạo.
//! 6. **Dựng bundle** bằng chính constructor genesis hiện có, cùng
//!    một `space_id`/`owner`/`now`: vòng đời `member = None`,
//!    `epoch = Epoch::INITIAL`, `policy_version = 1`, pha `Open`,
//!    `generation` theo constructor hiện hành; cấu hình
//!    `generation = 1` với hiệu ứng `RecordAudit{SpaceCreated}`;
//!    thành viên rỗng `generation = 1`; ô lời mời rỗng đúng
//!    space/chủ; đích cloud qua `SpaceCloudStorage::create` (tự
//!    kiểm chủ/provider đóng/phục vụ, gồm cho phép `UsableDegraded`
//!    như genesis hiện hành — ngưỡng suy giảm thuộc broker/S1–S2,
//!    Smith xác nhận giữ hay siết chỉ `Usable`); sổ nhật ký genesis
//!    rồi append ngay `SpaceCreated` ở sequence 1, actor là chủ,
//!    `occurred_at = now`, nguồn
//!    `SpaceAuditSource::Config(config_operation_id)`, không
//!    `item_id`/`recovery_deadline`; sổ khử trùng lặp phía space
//!    genesis hai mục sequence 1–2 config→storage (`generation` 3,
//!    actor chủ, `resulting_generation` 1 cả hai, đích storage là
//!    cặp kết nối đích). Cấu hình không nhất quán, thời
//!    hạn đếm từ lúc tạo tràn deadline, đích sai chủ/provider
//!    `Unknown`/không phục vụ (`LockedCloud`) hay append bị từ chối
//!    đều làm cả kế hoạch thất bại.
//!
//! Bất biến bundle trả ra: bảy aggregate cùng space/chủ/mốc tạo (ô
//! lời mời không mang mốc riêng, rỗng đúng space/chủ); chưa thành
//! viên, chưa lời mời, chưa nội dung; epoch/`policy_version`/
//! `generation` genesis như trên; sổ nhật ký `Open`, đúng một entry
//! `SpaceCreated` ở sequence 1, sổ khử trùng lặp phía space đúng hai
//! mục genesis config→storage `generation` 3; fingerprint khớp mọi
//! trục ý định của
//! yêu cầu và đích cloud đã chọn. Bundle không `Clone`; tầng gọi truy
//! cập qua getter hoặc tiêu hao theo giá trị
//! ([`SpaceCreationBundle::into_parts`]) để ghi bản ghi từng
//! aggregate, không cache bundle/request qua request.
//!
//! # Fingerprint ý định và idempotency
//!
//! [`SpaceCreationFingerprint`] giữ mọi trục **ý định** tạo:
//! `operation_id`, `space_id`, `owner`, `device_id`, `config`,
//! `delete_mode`, cặp đích cloud (`CloudConnectionId` +
//! `StorageConnectionId` của kết nối đích), `storage_operation_id`,
//! `config_operation_id`,
//! `config_genesis_fingerprint`, `storage_genesis_fingerprint`. Cố ý
//! **không** chứa `owned_spaces`, `max_owned_spaces`, trạng thái phục
//! vụ cloud, `now` hay chính sách sổ audit/operation do server cấp:
//! đó là ảnh chụp tại lần xét đầu, không phải ý định; thử lại exact sau commit phải khớp dù các giá trị đó đã đổi.
//! [`SpaceCreationFingerprint::classify_retry`] phân loại fingerprint
//! đã lưu so với fingerprint trình lại: exact mọi trục là
//! `ExactRetry`, lệch bất kỳ trục nào là `Conflict`, không nới theo
//! loại trục. Hàng sổ hỏng/cấu trúc bất khả thi (fingerprint mờ toàn 0,
//! ba UUID thao tác va nhau, cấu hình không nhất quán/thời hạn không
//! dương — không bao giờ sinh ra từ kế hoạch này) bị
//! `SpaceCreationFingerprint::from_storage` từ chối ngay khi đọc
//! sổ, và phân loại thử lại cũng kiểm cấu trúc cả hai phía nên trình
//! lại y hệt trục hỏng vẫn `Conflict`, không bao giờ `ExactRetry`
//! trên một hàng sổ không thể tin.
//!
//! Kế hoạch thuần và xác định: cùng yêu cầu + cùng aggregate thẩm
//! quyền cho bundle có bản ghi từng aggregate bằng nhau và fingerprint
//! bằng nhau. Thử lại **trước** commit: tầng gọi trình lại đúng ý
//! định; domain không tự nhớ lần thử trước. Thử lại **sau** commit:
//! tầng gọi tra sổ khử trùng lặp vĩnh viễn theo `(owner,
//! operation_id)` **trước khi** gọi kế hoạch, so fingerprint đã lưu
//! bằng hàm phân loại của domain; exact thì trả space đã tạo, không
//! dựng/ghi bundle mới; xung đột thì từ chối generic. A-B-A (dùng lại
//! operation UUID sau thao tác khác) bị sổ khử trùng lặp vĩnh viễn
//! chặn, không chỉ thao tác cuối. `space_id` duy nhất vĩnh viễn ở
//! tầng gọi, kể cả space đã xóa; kế hoạch không tự sinh `space_id`/
//! `operation_id`.
//!
//! Rehydrate: tầng gọi dựng lại từng aggregate bằng API `rehydrate`/
//! `from_record` hiện có với hàng rào kỳ vọng độc lập suy từ hàng
//! space/CSDL, không chép từ bản ghi hay request; bất kỳ bản ghi
//! hỏng, lệch space/chủ, genesis bất khả thi (thành viên/lời mời/
//! epoch/`policy_version`/`generation`/entry đầu tiên sai) đều
//! fail-closed ở aggregate tương ứng và không được "sửa" thành bundle
//! genesis. Phần này không thêm đường rehydrate tắt bỏ qua kiểm tra
//! của aggregate con, và không coi kế hoạch thuần này là đã có giao
//! dịch DB/idempotency thật.
//!
//! # Hiệu ứng đóng, phi-hiệu-ứng, lỗi
//!
//! Hiệu ứng đóng của kế hoạch là
//! [`SpaceCreationEffect::AuditEntryRecorded`] `sequence: 1` (entry
//! `SpaceCreated` đã append trong bundle qua outcome của sổ nhật
//! ký) cộng hai [`SpaceCreationEffect::SpaceOperationRecorded`]
//! sequence 1–2 (hai mục genesis sổ khử trùng lặp phía space):
//! hiệu ứng `RecordAudit{SpaceCreated}` của cấu hình bị tiêu thụ
//! tại chỗ và không phát lại cho tầng gọi thực thi lần hai. Nghĩa
//! vụ ghi bảy bản ghi + fingerprint là hợp đồng giao dịch của tầng
//! gọi (dưới), không ngụy trang thành hiệu ứng rời rạc có thể thực
//! thi một phần. Phi-hiệu-ứng tường minh: không thông báo (chưa thành
//! viên), không phát hành lời mời, không xoay epoch, không đặt chỗ
//! quota byte, không tạo đối tượng provider, không cấp khóa.
//!
//! `Debug` của yêu cầu, thẩm quyền, bundle, phần tiêu hao,
//! fingerprint, hiệu ứng, phân loại thử lại và lỗi đều che; không
//! `Display` nào chứa định danh, cấu hình hay đích cloud. Cấm đưa
//! `Debug`/`Display` nội bộ ra API/log; ra ngoài chỉ
//! [`SpaceCreationError::public_code`]: generic duy nhất
//! `space.creation_not_available` cho mọi lý do, trừ vượt hạn mức sở
//! hữu được phân biệt `space.owned_limit_reached` (chủ tự tạo space
//! của mình, §13 đòi nêu giới hạn quota; tiền lệ `JoinLimitReached`
//! của lời mời). Rate-limit endpoint tạo space và lỗi generic ở API
//! thuộc tầng gọi.
//!
//! # Hợp đồng tầng gọi / DB
//!
//! Một giao dịch duy nhất: đọc lại mọi aggregate thẩm quyền trong
//! giao dịch đó (sổ thiết bị, đóng tài khoản, đổi email, kết nối
//! cloud, số space sở hữu), đếm `owned_spaces` + xét hạn mức + ghi
//! bảy bản ghi genesis + ghi fingerprint vào sổ khử trùng lặp
//! `(owner, operation_id)`; ràng buộc duy nhất `space_id` vĩnh viễn
//! và một bundle genesis cho mỗi space. Không xét trên ảnh chụp cũ
//! ngoài giao dịch, lỗi bất kỳ bước nào rollback toàn bộ, không để
//! space nửa vời (có vòng đời mà thiếu cấu hình/đích/sổ nhật ký). Hai
//! lần tạo đồng thời tranh hạn mức sở hữu: một thắng, một bị từ chối
//! rõ ràng theo CAS/ràng buộc của tầng gọi (đầu vào G4).
//!
//! Đích tiêu thụ khử trùng lặp: sổ
//! [`crate::operation_ledger::AccountOperationLedger`] của chủ,
//! họ `SpaceCreation` khóa `(owner, operation_id)` — tra trước kế
//! hoạch, ghi sau commit trong cùng giao dịch, không mục ở sổ
//! space; `storage_operation_id`/`config_operation_id` là hai mục
//! genesis sequence 2/1 của sổ
//! [`crate::space_operation_ledger::SpaceOperationLedger`] trong
//! chính bundle này, ràng buộc trong fingerprint ý định. Thử lại
//! tạo space sau commit không ghi lại genesis. Module này không đổi
//! hành vi xét quyền còn lại vì đích đó.
//!
//! # Điểm chờ Smith, đóng fail-closed / tham số hóa
//!
//! Chỉ máy chính tạo space (hiện đóng fail-closed); định nghĩa đếm
//! `owned_spaces` theo trạng thái space (đang xóa, khóa vô thời hạn,
//! chờ chuyển chủ có tính không) và hạn mức gói trả phí O12 (hiện
//! tầng gọi truyền số đếm + hạn mức trong giao dịch); tạo space trong
//! lúc chờ đổi email mất email cũ (hiện cho phép theo danh sách hẹp
//! FR-02b, căng thẳng AC-47 chưa thống nhất); đích cloud suy giảm
//! `UsableDegraded` làm đích ban đầu (hiện cho phép theo genesis
//! `SpaceCloudStorage`, ngưỡng suy giảm thuộc broker/S1–S2); giá trị
//! và chặn trên trần nhật ký `max_tracked_entries` (hiện tầng gọi cấp
//! policy tường minh), giá trị + chặn trên/dưới trần sổ khử trùng
//! lặp phía space và chuẩn hóa hai fingerprint genesis (hiện tầng
//! gọi cấp tường minh, fingerprint không gồm chính sách); preselect
//! mặc định cấu hình, hiển thị cảnh báo
//! trước xác nhận, tên space/metadata hiển thị nếu sản phẩm muốn thêm
//! (quyết định UX/sản phẩm, ngoài domain phần này).
//!
//! ```compile_fail
//! use duovault_domain::space_creation::SpaceCreationRequest;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<SpaceCreationRequest>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_creation::SpaceCreationRequest;
//! let _request = SpaceCreationRequest::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_creation::SpaceCreationRequest;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<SpaceCreationRequest>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_creation::SpaceCreationAuthority;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<SpaceCreationAuthority<'static>>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_creation::SpaceCreationBundle;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<SpaceCreationBundle>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_creation::SpaceCreationBundle;
//! let _bundle = SpaceCreationBundle::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_creation::SpaceCreationBundle;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<SpaceCreationBundle>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_creation::SpaceCreationParts;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<SpaceCreationParts>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_creation::SpaceCreationFingerprint;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<SpaceCreationFingerprint>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_creation::SpaceCreationFingerprint;
//! let _fingerprint = SpaceCreationFingerprint::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_creation::SpaceCreationFingerprint;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<SpaceCreationFingerprint>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_creation::SpaceCreationEffect;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<SpaceCreationEffect>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_creation::SpaceCreationEffect;
//! let _effect = SpaceCreationEffect::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::space_creation::SpaceCreationRetryClassification;
//! let _classification = SpaceCreationRetryClassification::default();
//! ```
//!
//! # Tripwire visibility `rehydrate`/`from_storage` đã thu hẹp
//!
//! `SpaceCreationFingerprint::from_storage` (arity 12)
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
//! use duovault_domain::space_creation::SpaceCreationFingerprint;
//! let _ = SpaceCreationFingerprint::from_storage(
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(), todo!(),
//! );
//! ```

use std::fmt;

use thiserror::Error;

use crate::account_closure::AccountClosure;
use crate::cloud_connection::AccountCloudConnection;
use crate::device_registry::AccountDeviceRegistry;
use crate::email_change::AccountEmailChange;
use crate::ids::{
    AccountId, CloudConnectionId, DeviceId, SpaceCloudMigrationOperationId, SpaceConfigOperationId,
    SpaceCreationOperationId, SpaceId, StorageConnectionId,
};
use crate::invite::{SpaceInviteSlot, UnixSeconds};
use crate::lease::{AccountState, PolicyVersion};
use crate::lifecycle::{DeleteMode, LifecyclePhase, SpaceLifecycle};
use crate::membership::SpaceMembership;
use crate::operation_ledger::OperationIntentFingerprint;
use crate::quota::{OwnershipAdmission, OwnershipSource, ownership_admission};
use crate::sensitive_action::DeviceTrustState;
use crate::space::Epoch;
use crate::space_audit_log::{
    SpaceAuditActor, SpaceAuditEffect, SpaceAuditKind, SpaceAuditLog, SpaceAuditLogError,
    SpaceAuditLogPhase, SpaceAuditLogPolicy, SpaceAuditOperationFingerprint, SpaceAuditOutcome,
    SpaceAuditSource, VerifiedSpaceAuditAppendAssertion,
};
use crate::space_cloud_migration::{
    SpaceCloudDestination, SpaceCloudMigrationError, SpaceCloudMigrationFingerprintKind,
    SpaceCloudMigrationOperationFingerprint, SpaceCloudMigrationPhase, SpaceCloudStorage,
};
use crate::space_config::{
    SpaceConfig, SpaceConfigAuditKind, SpaceConfigEffect, SpaceConfigError, SpaceConfiguration,
};
use crate::space_operation_ledger::{
    SpaceOperationFamily, SpaceOperationLedger, SpaceOperationLedgerEffect,
    SpaceOperationLedgerError, SpaceOperationLedgerPolicy, SpaceOperationLookupAssertion,
    SpaceOperationLookupOutcome, SpaceOperationTarget,
};

const PUBLIC_CODE: &str = "space.creation_not_available";
const OWNED_LIMIT_PUBLIC_CODE: &str = "space.owned_limit_reached";

macro_rules! redacted_debug {
    ($($name:ident),+ $(,)?) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    )+};
}

/// Yêu cầu tạo một space, tường minh mọi trục. Không `Default`,
/// không `Clone`/`Copy`/`Serialize`, không cache qua request: một yêu
/// cầu dùng cho đúng một lần xét kế hoạch, thử lại trình lại ý định
/// qua sổ khử trùng lặp của tầng gọi (doc module).
///
/// `owned_spaces`, `max_owned_spaces`, `audit_policy`,
/// `space_operation_ledger_policy` và hai fingerprint genesis là
/// giá trị thẩm quyền do tầng gọi suy từ CSDL/cấu hình trong cùng
/// giao dịch tạo, không bao giờ từ request của client (fingerprint
/// genesis không gồm chính sách sổ). `config`/`delete_mode`
/// là lựa chọn tường minh của chủ (tầng tạo/UI preselect mặc định
/// FR-04 rồi truyền vào); `space_id`/`operation_id`/
/// `storage_operation_id`/`config_operation_id` do server sinh bằng
/// CSPRNG, không nhận từ request, không tái dùng. `now` là giờ server
/// của lần xét này, không phải trục ý định trong fingerprint.
pub struct SpaceCreationRequest {
    pub operation_id: SpaceCreationOperationId,
    pub space_id: SpaceId,
    pub owner: AccountId,
    pub device_id: DeviceId,
    pub config: SpaceConfig,
    pub delete_mode: DeleteMode,
    pub owned_spaces: u32,
    pub max_owned_spaces: u32,
    pub audit_policy: SpaceAuditLogPolicy,
    pub storage_operation_id: SpaceCloudMigrationOperationId,
    pub config_operation_id: SpaceConfigOperationId,
    pub space_operation_ledger_policy: SpaceOperationLedgerPolicy,
    pub config_genesis_fingerprint: OperationIntentFingerprint,
    pub storage_genesis_fingerprint: OperationIntentFingerprint,
    pub now: UnixSeconds,
}

/// Thẩm quyền đầu vào của một lần tạo space: tham chiếu tới đúng các
/// aggregate hiện có, đọc lại trong cùng giao dịch tạo ở tầng gọi.
/// Không nhận trạng thái rời rạc tự khai (doc module). Không
/// `Clone`/`Copy`/`Default`/`Serialize`: dựng tươi trong giao dịch
/// của lần xét, không cache qua request.
pub struct SpaceCreationAuthority<'a> {
    pub device_registry: &'a AccountDeviceRegistry,
    pub account_closure: &'a AccountClosure,
    pub email_change: &'a AccountEmailChange,
    pub cloud_connection: &'a AccountCloudConnection,
}

/// Fingerprint mọi trục ý định của một lần tạo space, cho sổ khử
/// trùng lặp vĩnh viễn `(owner, operation_id)` của tầng gọi. Cố ý
/// không chứa ảnh chụp thẩm quyền nhất thời (`owned_spaces`,
/// `max_owned_spaces`, trạng thái phục vụ cloud, `now`) và không
/// chứa chính sách sổ audit và sổ khử trùng lặp phía space (giá trị
/// cấu hình server tại lần đầu); thử lại exact sau commit khớp dù
/// các policy đó đã đổi. Trần audit vẫn lưu và kiểm trong aggregate
/// audit genesis, không phải trục ý định trình lại.
/// Hai fingerprint genesis mờ của sổ space thuộc ý định, phải khớp
/// cả classifier lẫn hai mục genesis đã lưu. Không
/// `Clone`/`Copy`/`Default`/`Serialize`, `Debug` đã che; tầng gọi
/// ánh xạ từng trục qua getter khi ghi sổ và dựng lại bằng
/// `SpaceCreationFingerprint::from_storage` khi đọc sổ (hàng hỏng
/// bị từ chối, xem doc hàm đó).
#[derive(PartialEq, Eq)]
pub struct SpaceCreationFingerprint {
    operation_id: SpaceCreationOperationId,
    space_id: SpaceId,
    owner: AccountId,
    device_id: DeviceId,
    config: SpaceConfig,
    delete_mode: DeleteMode,
    cloud_connection_id: CloudConnectionId,
    storage_connection_id: StorageConnectionId,
    storage_operation_id: SpaceCloudMigrationOperationId,
    config_operation_id: SpaceConfigOperationId,
    config_genesis_fingerprint: OperationIntentFingerprint,
    storage_genesis_fingerprint: OperationIntentFingerprint,
}

impl SpaceCreationFingerprint {
    /// Dựng lại fingerprint từ một hàng sổ khử trùng lặp CSDL. Chỉ đến
    /// từ CSDL, không bao giờ nhận từ request: fingerprint trình lại
    /// của một lần thử lại phải suy từ chính yêu cầu + kết nối đích
    /// hiện hành qua [`plan_space_creation`] (hoặc cùng các trục ý
    /// định đó ở tầng gọi trước khi gọi kế hoạch), không chép từ hàng
    /// sổ đã lưu.
    ///
    /// `None` khi hàng cấu trúc bất khả thi — ba UUID
    /// thao tác (tạo/storage/config) va nhau từng cặp, fingerprint
    /// genesis toàn 0, hoặc cấu hình không nhất quán (`TimeLimited`
    /// không thời hạn, thời hạn không dương): các trục đó không bao giờ sinh ra từ
    /// [`plan_space_creation`], nên hàng như vậy là sổ hỏng và tầng
    /// gọi phải từ chối generic, không "sửa" thành fingerprint tin
    /// được. Không phân biệt lý do nào hỏng ra ngoài hàm này.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) fn from_storage(
        operation_id: SpaceCreationOperationId,
        space_id: SpaceId,
        owner: AccountId,
        device_id: DeviceId,
        config: SpaceConfig,
        delete_mode: DeleteMode,
        cloud_connection_id: CloudConnectionId,
        storage_connection_id: StorageConnectionId,
        storage_operation_id: SpaceCloudMigrationOperationId,
        config_operation_id: SpaceConfigOperationId,
        config_genesis_fingerprint: OperationIntentFingerprint,
        storage_genesis_fingerprint: OperationIntentFingerprint,
    ) -> Option<Self> {
        let fingerprint = Self {
            operation_id,
            space_id,
            owner,
            device_id,
            config,
            delete_mode,
            cloud_connection_id,
            storage_connection_id,
            storage_operation_id,
            config_operation_id,
            config_genesis_fingerprint,
            storage_genesis_fingerprint,
        };
        fingerprint.is_structurally_valid().then_some(fingerprint)
    }

    /// Cấu trúc ý định khả thi duy nhất mà [`plan_space_creation`] có
    /// thể sinh: ba UUID thao tác đôi một khác
    /// nhau ([`operation_ids_distinct`]), cấu hình nhất quán
    /// ([`config_is_consistent`]). Các định danh còn lại đã tự từ
    /// chối UUID nil ở kiểu của chúng. Hai fingerprint genesis mờ phải
    /// khác 0; không tự thay giá trị từ sổ cũ khi dựng lại.
    fn is_structurally_valid(&self) -> bool {
        !self.config_genesis_fingerprint.is_zero()
            && !self.storage_genesis_fingerprint.is_zero()
            && operation_ids_distinct(
                self.operation_id,
                self.storage_operation_id,
                self.config_operation_id,
            )
            && config_is_consistent(self.config)
    }

    /// Fingerprint ý định của yêu cầu đã qua kiểm + kết nối đích đã
    /// chọn: chỉ trục ý định, cố ý loại ảnh chụp nhất thời
    /// (`owned_spaces`, `max_owned_spaces`, `now`, trạng thái phục
    /// vụ cloud) theo doc của struct.
    fn from_intent(
        request: &SpaceCreationRequest,
        cloud_connection: &AccountCloudConnection,
    ) -> Self {
        Self {
            operation_id: request.operation_id,
            space_id: request.space_id,
            owner: request.owner,
            device_id: request.device_id,
            config: request.config,
            delete_mode: request.delete_mode,
            cloud_connection_id: cloud_connection.cloud_connection_id(),
            storage_connection_id: cloud_connection.storage_connection_id(),
            storage_operation_id: request.storage_operation_id,
            config_operation_id: request.config_operation_id,
            config_genesis_fingerprint: request.config_genesis_fingerprint,
            storage_genesis_fingerprint: request.storage_genesis_fingerprint,
        }
    }

    /// Phân loại một lần trình lại so với fingerprint đã lưu này:
    /// exact mọi trục ý định là
    /// [`SpaceCreationRetryClassification::ExactRetry`] (tầng gọi trả
    /// space đã tạo, không dựng/ghi bundle mới), lệch bất kỳ trục nào
    /// là [`SpaceCreationRetryClassification::Conflict`] (từ chối
    /// generic), không nới theo loại trục. Cả hai phía đều phải cấu
    /// trúc khả thi (cùng kiểm như
    /// `SpaceCreationFingerprint::from_storage`): fingerprint hỏng
    /// trình lại y hệt chính nó vẫn `Conflict`, không bao giờ exact
    /// trên hàng sổ không thể tin — lớp phòng thủ thứ hai nếu một
    /// fingerprint hỏng lọt vào bộ nhớ bằng đường khác.
    #[must_use]
    pub fn classify_retry(
        &self,
        presented: &SpaceCreationFingerprint,
    ) -> SpaceCreationRetryClassification {
        if self.is_structurally_valid() && presented.is_structurally_valid() && self == presented {
            SpaceCreationRetryClassification::ExactRetry
        } else {
            SpaceCreationRetryClassification::Conflict
        }
    }

    #[must_use]
    pub const fn operation_id(&self) -> SpaceCreationOperationId {
        self.operation_id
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
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    #[must_use]
    pub const fn config(&self) -> SpaceConfig {
        self.config
    }

    #[must_use]
    pub const fn delete_mode(&self) -> DeleteMode {
        self.delete_mode
    }

    #[must_use]
    pub const fn cloud_connection_id(&self) -> CloudConnectionId {
        self.cloud_connection_id
    }

    #[must_use]
    pub const fn storage_connection_id(&self) -> StorageConnectionId {
        self.storage_connection_id
    }

    #[must_use]
    pub const fn storage_operation_id(&self) -> SpaceCloudMigrationOperationId {
        self.storage_operation_id
    }

    #[must_use]
    pub const fn config_operation_id(&self) -> SpaceConfigOperationId {
        self.config_operation_id
    }

    #[must_use]
    pub const fn config_genesis_fingerprint(&self) -> OperationIntentFingerprint {
        self.config_genesis_fingerprint
    }

    #[must_use]
    pub const fn storage_genesis_fingerprint(&self) -> OperationIntentFingerprint {
        self.storage_genesis_fingerprint
    }
}

/// Kết quả phân loại thử lại tạo space trên fingerprint đã lưu (xem
/// [`SpaceCreationFingerprint::classify_retry`]). Không `Default`:
/// tầng gọi phải phân loại tường minh, không mặc định exact.
#[derive(PartialEq, Eq)]
pub enum SpaceCreationRetryClassification {
    /// Trình lại exact mọi trục ý định: trả space đã tạo, không
    /// dựng/ghi bundle genesis mới, không hiệu ứng mới.
    ExactRetry,
    /// Lệch ít nhất một trục ý định: từ chối generic, không tạo space
    /// thứ hai dưới cùng `operation_id`.
    Conflict,
}

/// Hiệu ứng đóng của kế hoạch tạo space. Entry/mục đã append/ghi
/// trong bundle; đây là biên nhận đã ghi, **không** phải nghĩa vụ
/// tầng gọi thực thi lần hai. Nghĩa vụ ghi bảy bản ghi + fingerprint
/// là hợp đồng giao dịch ở doc module. Không
/// `Clone`/`Copy`/`Default`/`Serialize`, `Debug` đã che.
#[derive(PartialEq, Eq)]
pub enum SpaceCreationEffect {
    /// Entry `SpaceCreated` đã ghi vào sổ nhật ký của bundle ở
    /// sequence này (luôn 1 ở genesis).
    AuditEntryRecorded { sequence: u64 },
    /// Mục genesis đã ghi vào sổ khử trùng lặp phía space của
    /// bundle ở sequence này (1 config, 2 storage), tiêu thụ tại
    /// chỗ không thực thi lần hai.
    SpaceOperationRecorded { sequence: u64 },
}

/// Bundle genesis của một space mới tạo: bảy aggregate nhất quán +
/// fingerprint ý định + hiệu ứng đóng, sở hữu theo giá trị. Không
/// `Clone`/`Copy`/`Default`/`Serialize`, không cache qua request:
/// tầng gọi ghi bản ghi từng aggregate + fingerprint trong một giao
/// dịch duy nhất (doc module), truy cập qua getter hoặc tiêu hao
/// bằng [`SpaceCreationBundle::into_parts`].
pub struct SpaceCreationBundle {
    lifecycle: SpaceLifecycle,
    configuration: SpaceConfiguration,
    membership: SpaceMembership,
    invite_slot: SpaceInviteSlot,
    cloud_storage: SpaceCloudStorage,
    audit_log: SpaceAuditLog,
    space_operation_ledger: SpaceOperationLedger,
    fingerprint: SpaceCreationFingerprint,
    effects: Vec<SpaceCreationEffect>,
}

impl SpaceCreationBundle {
    #[must_use]
    pub const fn lifecycle(&self) -> &SpaceLifecycle {
        &self.lifecycle
    }

    #[must_use]
    pub const fn configuration(&self) -> &SpaceConfiguration {
        &self.configuration
    }

    #[must_use]
    pub const fn membership(&self) -> &SpaceMembership {
        &self.membership
    }

    #[must_use]
    pub const fn invite_slot(&self) -> &SpaceInviteSlot {
        &self.invite_slot
    }

    #[must_use]
    pub const fn cloud_storage(&self) -> &SpaceCloudStorage {
        &self.cloud_storage
    }

    #[must_use]
    pub const fn audit_log(&self) -> &SpaceAuditLog {
        &self.audit_log
    }

    #[must_use]
    pub const fn space_operation_ledger(&self) -> &SpaceOperationLedger {
        &self.space_operation_ledger
    }

    #[must_use]
    pub const fn fingerprint(&self) -> &SpaceCreationFingerprint {
        &self.fingerprint
    }

    /// Hiệu ứng đóng của kế hoạch: đúng một
    /// [`SpaceCreationEffect::AuditEntryRecorded`] sequence 1 cộng
    /// hai [`SpaceCreationEffect::SpaceOperationRecorded`] sequence
    /// 1–2 đã tiêu thụ trong bundle, không thực thi lần hai.
    #[must_use]
    pub fn effects(&self) -> &[SpaceCreationEffect] {
        &self.effects
    }

    /// Tiêu hao bundle thành từng aggregate để tầng gọi ghi bản ghi
    /// của chúng trong giao dịch tạo. Sau khi tiêu hao không còn
    /// bundle song song nào trong bộ nhớ.
    #[must_use]
    pub fn into_parts(self) -> SpaceCreationParts {
        SpaceCreationParts {
            lifecycle: self.lifecycle,
            configuration: self.configuration,
            membership: self.membership,
            invite_slot: self.invite_slot,
            cloud_storage: self.cloud_storage,
            audit_log: self.audit_log,
            space_operation_ledger: self.space_operation_ledger,
            fingerprint: self.fingerprint,
            effects: self.effects,
        }
    }
}

/// Các phần của bundle genesis sau khi tiêu hao theo giá trị (xem
/// [`SpaceCreationBundle::into_parts`]). Không
/// `Clone`/`Copy`/`Default`/`Serialize`, `Debug` đã che.
pub struct SpaceCreationParts {
    pub lifecycle: SpaceLifecycle,
    pub configuration: SpaceConfiguration,
    pub membership: SpaceMembership,
    pub invite_slot: SpaceInviteSlot,
    pub cloud_storage: SpaceCloudStorage,
    pub audit_log: SpaceAuditLog,
    pub space_operation_ledger: SpaceOperationLedger,
    pub fingerprint: SpaceCreationFingerprint,
    pub effects: Vec<SpaceCreationEffect>,
}

/// Lỗi kế hoạch tạo space phía server. Phân biệt lý do cho nội bộ/
/// test; ra ngoài chỉ có [`SpaceCreationError::public_code`] (generic
/// duy nhất, trừ vượt hạn mức sở hữu) và `Display`/`Debug` đã che,
/// cấm đưa ra API hay log.
#[derive(Clone, Copy, PartialEq, Eq, Error)]
pub enum SpaceCreationError {
    #[error("space creation not available")]
    InvalidOwnedSpaceLimit,
    #[error("space creation not available")]
    InvalidAuditPolicy,
    #[error("space creation not available")]
    InvalidSpaceOperationLedgerPolicy,
    #[error("space creation not available")]
    InvalidSpaceOperationLedgerFingerprint,
    #[error("space creation not available")]
    OperationIdCollision,
    #[error("space creation not available")]
    DeviceRegistryAuthorityMismatch,
    #[error("space creation not available")]
    AccountClosureAuthorityMismatch,
    #[error("space creation not available")]
    EmailChangeAuthorityMismatch,
    #[error("space creation not available")]
    CloudConnectionAuthorityMismatch,
    #[error("space creation not available")]
    AccountNotActive,
    #[error("space creation not available")]
    DeviceNotTrustedPrimary,
    /// Vượt hạn mức số space sở hữu khi tự tạo: lỗi duy nhất được
    /// phân biệt công khai (xem `public_code`).
    #[error("space creation not available")]
    OwnedSpaceLimitReached,
    #[error("space creation not available")]
    InvalidConfiguration,
    #[error("space creation not available")]
    ConfigurationOverflow,
    #[error("space creation not available")]
    DestinationMismatch,
    #[error("space creation not available")]
    UnsupportedDestinationProvider,
    #[error("space creation not available")]
    DestinationNotUsable,
    #[error("space creation not available")]
    AuditAppendRejected,
    /// Constructor genesis/hiệu ứng genesis không cho đúng hình dạng
    /// genesis đã đóng: fail-closed, không trả bundle một phần.
    #[error("space creation not available")]
    GenesisRejected,
}

impl SpaceCreationError {
    /// Mã lỗi công khai được phép trả ra ngoài: generic duy nhất
    /// `space.creation_not_available` cho mọi lý do, trừ vượt hạn mức
    /// sở hữu `space.owned_limit_reached` (chủ tự tạo space của mình,
    /// §13 đòi nêu giới hạn quota). Không mã nào khác phân biệt lý do
    /// từ chối, để không lộ tài khoản/thiết bị/kết nối cloud của tài
    /// khoản khác tồn tại hay không.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        match self {
            Self::OwnedSpaceLimitReached => OWNED_LIMIT_PUBLIC_CODE,
            _ => PUBLIC_CODE,
        }
    }
}

redacted_debug!(
    SpaceCreationRequest,
    SpaceCreationFingerprint,
    SpaceCreationRetryClassification,
    SpaceCreationEffect,
    SpaceCreationBundle,
    SpaceCreationParts,
    SpaceCreationError,
);

impl fmt::Debug for SpaceCreationAuthority<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SpaceCreationAuthority(..)")
    }
}

/// Ba UUID thao tác (tạo/storage/config) đôi một khác nhau, để không
/// va khóa khử trùng lặp nguồn audit: một nguồn duy nhất cho kiểm
/// cấu trúc bước 1 của kế hoạch và cấu trúc fingerprint, hai phía
/// không lệch nhau.
fn operation_ids_distinct(
    operation_id: SpaceCreationOperationId,
    storage_operation_id: SpaceCloudMigrationOperationId,
    config_operation_id: SpaceConfigOperationId,
) -> bool {
    let operation_uuid = operation_id.as_uuid();
    let storage_uuid = storage_operation_id.as_uuid();
    let config_uuid = config_operation_id.as_uuid();
    operation_uuid != storage_uuid && operation_uuid != config_uuid && storage_uuid != config_uuid
}

/// Cấu hình nhất quán theo đúng kiểm của [`SpaceConfig::new`]: dựng
/// lại từ từng trục con thay vì sao chép luật, để luật cấu hình đổi
/// thì kiểm này đổi theo.
fn config_is_consistent(config: SpaceConfig) -> bool {
    SpaceConfig::new(
        config.member_permissions(),
        config.access_mode(),
        config.expiry(),
        config.watermark_enabled(),
        config.cache_enabled(),
        config.unknown_device_policy(),
    ) == Ok(config)
}

/// Ánh xạ lỗi constructor genesis cấu hình: chỉ hai lý do cấu hình
/// được phân biệt nội bộ, còn lại fail-closed generic genesis.
fn map_configuration_create_error(error: SpaceConfigError) -> SpaceCreationError {
    match error {
        SpaceConfigError::InvalidConfiguration => SpaceCreationError::InvalidConfiguration,
        SpaceConfigError::Overflow => SpaceCreationError::ConfigurationOverflow,
        _ => SpaceCreationError::GenesisRejected,
    }
}

/// Ánh xạ lỗi constructor genesis đích cloud: sai chủ/provider đóng/
/// không phục vụ phân biệt nội bộ, còn lại fail-closed generic genesis.
fn map_cloud_storage_create_error(error: SpaceCloudMigrationError) -> SpaceCreationError {
    match error {
        SpaceCloudMigrationError::DestinationMismatch => SpaceCreationError::DestinationMismatch,
        SpaceCloudMigrationError::UnsupportedProvider => {
            SpaceCreationError::UnsupportedDestinationProvider
        }
        SpaceCloudMigrationError::DestinationNotUsable => SpaceCreationError::DestinationNotUsable,
        _ => SpaceCreationError::GenesisRejected,
    }
}

/// Ánh xạ lỗi constructor genesis sổ nhật ký: policy hỏng phân biệt
/// nội bộ, còn lại coi như append genesis bị từ chối.
fn map_audit_log_create_error(error: SpaceAuditLogError) -> SpaceCreationError {
    match error {
        SpaceAuditLogError::InvalidPolicy => SpaceCreationError::InvalidAuditPolicy,
        _ => SpaceCreationError::AuditAppendRejected,
    }
}

/// Ánh xạ lỗi constructor genesis sổ khử trùng lặp phía space:
/// chính sách/fingerprint hỏng phân biệt nội bộ (đã kiểm ở bước cấu
/// trúc), còn lại fail-closed generic genesis.
fn map_space_operation_ledger_create_error(error: SpaceOperationLedgerError) -> SpaceCreationError {
    match error {
        SpaceOperationLedgerError::InvalidPolicy => {
            SpaceCreationError::InvalidSpaceOperationLedgerPolicy
        }
        SpaceOperationLedgerError::InvalidFingerprint => {
            SpaceCreationError::InvalidSpaceOperationLedgerFingerprint
        }
        _ => SpaceCreationError::GenesisRejected,
    }
}

/// Production genesis planner: require post-genesis audit and operation
/// ledger headroom before the atomic, authority-checked bundle escapes.
/// Call only for new creation after the exact-retry check, not to restore
/// existing rows or re-evaluate committed policies.
///
/// # Errors
/// Existing creation errors, including the generic invalid policy errors
/// when the resulting genesis has insufficient free capacity.
pub fn plan_production_space_creation(
    request: SpaceCreationRequest,
    authority: SpaceCreationAuthority<'_>,
) -> Result<SpaceCreationBundle, SpaceCreationError> {
    let bundle = plan_space_creation(request, authority)?;
    let audit = bundle.audit_log();
    if audit
        .policy()
        .max_tracked_entries
        .saturating_sub(audit.tracked_count())
        < crate::cto_policy::SPACE_GENESIS_MIN_AUDIT_FREE_ENTRIES
    {
        return Err(SpaceCreationError::InvalidAuditPolicy);
    }
    let ledger = bundle.space_operation_ledger();
    if !crate::cto_policy::production_ledger_has_headroom(
        ledger.policy().max_tracked_entries,
        ledger.tracked_count(),
    ) {
        return Err(SpaceCreationError::InvalidSpaceOperationLedgerPolicy);
    }
    Ok(bundle)
}

/// Lập kế hoạch tạo một space: xét quyền tạo trên aggregate thẩm
/// quyền thật rồi dựng bundle genesis nguyên tử, theo đúng thứ tự
/// kiểm cố định và hợp đồng tầng gọi ở doc module. Thuần và xác
/// định, không tự sinh định danh, không tự nhớ lần thử trước: thử lại
/// sau commit do tầng gọi tra sổ khử trùng lặp + phân loại fingerprint
/// trước khi gọi hàm này.
///
/// # Errors
///
/// [`SpaceCreationError`] phân biệt lý do cho phía server theo thứ tự
/// kiểm ở doc module; ra ngoài chỉ trả `public_code`. Mọi lỗi đều
/// không trả bundle một phần.
///
/// Structural planner for fixtures/in-memory dev. Real newly persisted
/// genesis must use [plan_production_space_creation] after exact-retry
/// lookup, not this lower-level planner directly.
pub fn plan_space_creation(
    request: SpaceCreationRequest,
    authority: SpaceCreationAuthority<'_>,
) -> Result<SpaceCreationBundle, SpaceCreationError> {
    // 1. Cấu trúc: hạn mức dương, audit policy hợp lệ, chính sách
    // sổ khử trùng lặp phía space trần >= 2 + hai fingerprint
    // genesis khác 0 (thắng gắn kết thẩm quyền), ba UUID thao tác
    // đôi một khác nhau.
    if request.max_owned_spaces == 0 {
        return Err(SpaceCreationError::InvalidOwnedSpaceLimit);
    }
    if request.audit_policy.max_tracked_entries == 0 {
        return Err(SpaceCreationError::InvalidAuditPolicy);
    }
    if request.space_operation_ledger_policy.max_tracked_entries < 2 {
        return Err(SpaceCreationError::InvalidSpaceOperationLedgerPolicy);
    }
    if request.config_genesis_fingerprint.is_zero() || request.storage_genesis_fingerprint.is_zero()
    {
        return Err(SpaceCreationError::InvalidSpaceOperationLedgerFingerprint);
    }
    if !operation_ids_distinct(
        request.operation_id,
        request.storage_operation_id,
        request.config_operation_id,
    ) {
        return Err(SpaceCreationError::OperationIdCollision);
    }

    // 2. Gắn kết thẩm quyền: mọi aggregate thuộc đúng chủ yêu cầu.
    if authority.device_registry.account_id() != request.owner {
        return Err(SpaceCreationError::DeviceRegistryAuthorityMismatch);
    }
    if authority.account_closure.account_id() != request.owner {
        return Err(SpaceCreationError::AccountClosureAuthorityMismatch);
    }
    if authority.email_change.account_id() != request.owner {
        return Err(SpaceCreationError::EmailChangeAuthorityMismatch);
    }
    if authority.cloud_connection.owner() != request.owner {
        return Err(SpaceCreationError::CloudConnectionAuthorityMismatch);
    }

    // 3. Tài khoản phải Active. Hạn chế chờ đổi email mất email cũ
    // không chặn tạo space (danh sách hẹp FR-02b, doc module): cố ý
    // không xét `authority.email_change.restriction()` ở đây.
    if authority.account_closure.account_state() != AccountState::Active {
        return Err(SpaceCreationError::AccountNotActive);
    }

    // 4. Chỉ máy chính tin cậy tạo space, suy duy nhất từ sổ thiết bị.
    if authority
        .device_registry
        .trust_state(Some(request.device_id))
        != DeviceTrustState::TrustedPrimary
    {
        return Err(SpaceCreationError::DeviceNotTrustedPrimary);
    }

    // 5. Hạn mức sở hữu theo đường tự tạo, không mượn đường chuyển chủ.
    match ownership_admission(
        request.owned_spaces,
        request.max_owned_spaces,
        OwnershipSource::Created,
    ) {
        OwnershipAdmission::Allowed => {}
        OwnershipAdmission::RejectedOverLimit => {
            return Err(SpaceCreationError::OwnedSpaceLimitReached);
        }
        // Không đạt được với `Created`; fail-closed generic thay vì
        // nới thành cho phép kèm khóa của đường chuyển chủ.
        OwnershipAdmission::AllowedButLockedOverLimit => {
            return Err(SpaceCreationError::GenesisRejected);
        }
    }

    // 6. Dựng bundle bằng constructor genesis hiện có, cùng
    // space/chủ/mốc. Lỗi bất kỳ bước nào hủy cả kế hoạch.
    let lifecycle = SpaceLifecycle::new(
        request.space_id,
        request.owner,
        None,
        request.delete_mode,
        Epoch::INITIAL,
        PolicyVersion::new(1),
        request.now,
    )
    .map_err(|_| SpaceCreationError::GenesisRejected)?;

    let created_configuration =
        SpaceConfiguration::create(request.space_id, request.owner, request.config, request.now)
            .map_err(map_configuration_create_error)?;
    // Hiệu ứng audit tạo space của cấu hình bị tiêu thụ tại chỗ ở
    // bước append dưới; hình dạng khác là genesis bất khả thi.
    if created_configuration.effects
        != [SpaceConfigEffect::RecordAudit {
            kind: SpaceConfigAuditKind::SpaceCreated,
        }]
    {
        return Err(SpaceCreationError::GenesisRejected);
    }
    let configuration = created_configuration.configuration;

    let membership = SpaceMembership::create(request.space_id, request.now);
    let invite_slot = SpaceInviteSlot::new(request.space_id, request.owner);

    let cloud_storage = SpaceCloudStorage::create(
        request.storage_operation_id,
        request.space_id,
        request.owner,
        authority.cloud_connection,
        request.now,
    )
    .map_err(map_cloud_storage_create_error)?;

    let mut audit_log = SpaceAuditLog::create(request.space_id, request.audit_policy, request.now)
        .map_err(map_audit_log_create_error)?;
    let assertion = VerifiedSpaceAuditAppendAssertion::from_server_verification(
        request.space_id,
        SpaceAuditSource::Config(request.config_operation_id),
        SpaceAuditKind::Config(SpaceConfigAuditKind::SpaceCreated),
        SpaceAuditActor::Account(request.owner),
        None,
        None,
        request.now,
        None,
        None,
    );
    let mut effects = match audit_log.append(assertion, request.now) {
        Ok(SpaceAuditOutcome::Applied { effects })
            if effects == [SpaceAuditEffect::AuditEntryRecorded { sequence: 1 }] =>
        {
            vec![SpaceCreationEffect::AuditEntryRecorded { sequence: 1 }]
        }
        Ok(_) | Err(_) => return Err(SpaceCreationError::AuditAppendRejected),
    };

    let (space_operation_ledger, ledger_effects) = SpaceOperationLedger::create_genesis(
        request.space_id,
        request.owner,
        request.space_operation_ledger_policy,
        request.config_operation_id.as_uuid(),
        request.config_genesis_fingerprint,
        request.storage_operation_id.as_uuid(),
        request.storage_genesis_fingerprint,
        authority.cloud_connection.cloud_connection_id(),
        authority.cloud_connection.storage_connection_id(),
        request.now,
    )
    .map_err(map_space_operation_ledger_create_error)?;
    match ledger_effects.as_slice() {
        [
            SpaceOperationLedgerEffect::OperationRecorded { sequence: 1 },
            SpaceOperationLedgerEffect::OperationRecorded { sequence: 2 },
        ] => {
            effects.push(SpaceCreationEffect::SpaceOperationRecorded { sequence: 1 });
            effects.push(SpaceCreationEffect::SpaceOperationRecorded { sequence: 2 });
        }
        _ => return Err(SpaceCreationError::GenesisRejected),
    }

    let fingerprint = SpaceCreationFingerprint::from_intent(&request, authority.cloud_connection);

    // Bất biến bundle genesis exact, kiểm lại trên chính aggregate đã
    // dựng trước khi trả, phủ mọi trục genesis công khai qua getter/
    // bản ghi: cùng space/chủ/mốc tạo, chưa thành viên/lời mời/nội
    // dung/khóa/chuyển đích, epoch/policy/generation genesis, đúng
    // một entry `SpaceCreated` sequence 1 đúng nguồn/actor/mốc,
    // fingerprint khớp mọi trục ý định + cấu trúc khả thi, hiệu ứng
    // đóng duy nhất. Constructor đổi hình dạng genesis thì kế hoạch
    // fail-closed thay vì trả bundle lệch brief.
    let genesis_exact = lifecycle_genesis_exact(&lifecycle, &request)
        && configuration_genesis_exact(&configuration, &request)
        && membership_genesis_exact(&membership, &request)
        && invite_slot_genesis_exact(&invite_slot, &request)
        && cloud_storage_genesis_exact(&cloud_storage, &request, authority.cloud_connection)
        && audit_log_genesis_exact(&audit_log, &request)
        && space_operation_ledger_genesis_exact(
            &space_operation_ledger,
            &request,
            authority.cloud_connection,
        )
        && fingerprint_matches_intent(&fingerprint, &request, authority.cloud_connection)
        && effects
            == [
                SpaceCreationEffect::AuditEntryRecorded { sequence: 1 },
                SpaceCreationEffect::SpaceOperationRecorded { sequence: 1 },
                SpaceCreationEffect::SpaceOperationRecorded { sequence: 2 },
            ];
    if !genesis_exact {
        return Err(SpaceCreationError::GenesisRejected);
    }

    Ok(SpaceCreationBundle {
        lifecycle,
        configuration,
        membership,
        invite_slot,
        cloud_storage,
        audit_log,
        space_operation_ledger,
        fingerprint,
        effects,
    })
}

/// Kiểm bất biến genesis exact từng aggregate trên chính aggregate đã
/// dựng, phủ mọi trục genesis công khai qua getter/bản ghi (xem
/// comment ở bước kiểm trong [`plan_space_creation`]). Thứ tự gọi các
/// helper và thứ tự kiểm trong từng helper giữ nguyên chuỗi `&&` cũ;
/// constructor đổi hình dạng genesis thì kế hoạch fail-closed thay vì
/// trả bundle lệch brief.
fn lifecycle_genesis_exact(lifecycle: &SpaceLifecycle, request: &SpaceCreationRequest) -> bool {
    let record = lifecycle.to_record();
    lifecycle.space_id() == request.space_id
        && lifecycle.owner() == request.owner
        && lifecycle.member().is_none()
        && lifecycle.delete_mode() == request.delete_mode
        && lifecycle.phase() == LifecyclePhase::Open
        && lifecycle.epoch() == Epoch::INITIAL
        && lifecycle.policy_version() == PolicyVersion::new(1)
        && lifecycle.generation() == 0
        && lifecycle.last_event_at() == request.now
        && !lifecycle.security_lock()
        && !lifecycle.cloud_quota_policy_lock()
        && lifecycle.over_limit().is_none()
        && !lifecycle.expired_awaiting_extension()
        && lifecycle.retained_tokens().is_empty()
        && lifecycle.pending_source_deletion().is_none()
        && record.last_operation().is_none()
        && record.last_source_deletion_confirmed().is_none()
        && record.provider_failure().is_none()
}

fn configuration_genesis_exact(
    configuration: &SpaceConfiguration,
    request: &SpaceCreationRequest,
) -> bool {
    configuration.space_id() == request.space_id
        && configuration.owner() == request.owner
        && configuration.config() == request.config
        && configuration.generation() == 1
        && configuration.created_at() == request.now
        && configuration.last_event_at() == request.now
        && configuration.last_operation().is_none()
}

fn membership_genesis_exact(membership: &SpaceMembership, request: &SpaceCreationRequest) -> bool {
    membership.space_id() == request.space_id
        && membership.current_member().is_none()
        && membership.last_departure().is_none()
        && membership.generation() == 1
        && membership.last_event_at() == request.now
        && membership.last_operation().is_none()
}

fn invite_slot_genesis_exact(
    invite_slot: &SpaceInviteSlot,
    request: &SpaceCreationRequest,
) -> bool {
    invite_slot.space_id() == request.space_id
        && invite_slot.owner_id() == request.owner
        && invite_slot.current().is_none()
}

fn cloud_storage_genesis_exact(
    cloud_storage: &SpaceCloudStorage,
    request: &SpaceCreationRequest,
    cloud_connection: &AccountCloudConnection,
) -> bool {
    let destination = cloud_storage.destination();
    let expected_destination = SpaceCloudDestination::of_connection(cloud_connection);
    let last_operation = cloud_storage.last_operation();
    cloud_storage.space_id() == request.space_id
        && cloud_storage.owner() == request.owner
        && destination.cloud_connection_id() == cloud_connection.cloud_connection_id()
        && destination.storage_connection_id() == cloud_connection.storage_connection_id()
        && cloud_storage.phase() == SpaceCloudMigrationPhase::Idle
        && !cloud_storage.write_freeze()
        && cloud_storage.active_migration_id().is_none()
        && cloud_storage.last_migration_id().is_none()
        && cloud_storage.migration_route().is_none()
        && cloud_storage.migration_totals().is_none()
        && cloud_storage.migration_copied().is_none()
        && cloud_storage.cleanup_obligation().is_none()
        && cloud_storage.referenced_connections() == [destination]
        && last_operation.id == request.storage_operation_id
        && last_operation.recorded_at == request.now
        && last_operation.fingerprint
            == SpaceCloudMigrationOperationFingerprint {
                kind: SpaceCloudMigrationFingerprintKind::Genesis {
                    owner: request.owner,
                    destination: expected_destination,
                    provider: cloud_connection.provider(),
                    provider_account_ref: cloud_connection.provider_account_ref(),
                    oauth_scope_binding: cloud_connection.oauth_scope_binding(),
                    serving: cloud_connection.serving_state(),
                },
                base_generation: 0,
                resulting_generation: 1,
                resulting_phase: SpaceCloudMigrationPhase::Idle,
                resulting_destination: expected_destination,
                resulting_copied_objects: 0,
                resulting_copied_bytes: 0,
            }
        && cloud_storage.generation() == 1
        && cloud_storage.created_at() == request.now
        && cloud_storage.last_event_at() == request.now
}

fn audit_log_genesis_exact(audit_log: &SpaceAuditLog, request: &SpaceCreationRequest) -> bool {
    let record = audit_log.to_record();
    let genesis_entry_exact = match record.entries() {
        [entry] => {
            entry.sequence == 1
                && entry.source == SpaceAuditSource::Config(request.config_operation_id)
                && entry.kind == SpaceAuditKind::Config(SpaceConfigAuditKind::SpaceCreated)
                && entry.actor == SpaceAuditActor::Account(request.owner)
                && entry.item_id.is_none()
                && entry.recovery_deadline.is_none()
                && entry.occurred_at == request.now
        }
        _ => false,
    };
    audit_log.space_id() == request.space_id
        && audit_log.policy() == request.audit_policy
        && audit_log.phase() == SpaceAuditLogPhase::Open
        && audit_log.generation() == 2
        && audit_log.first_sequence() == 1
        && audit_log.last_sequence() == 1
        && audit_log.tracked_count() == 1
        && audit_log.purged_count() == 0
        && record.created_at() == request.now
        && record.last_occurred_at() == Some(request.now)
        && record.last_operation()
            == Some(&SpaceAuditOperationFingerprint::Append {
                source: SpaceAuditSource::Config(request.config_operation_id),
                kind: SpaceAuditKind::Config(SpaceConfigAuditKind::SpaceCreated),
                actor: SpaceAuditActor::Account(request.owner),
                item_id: None,
                recovery_deadline: None,
                occurred_at: request.now,
                sequence: 1,
                resulting_generation: 2,
            })
        && genesis_entry_exact
}

/// Sổ khử trùng lặp phía space genesis exact: hai mục config→storage
/// sequence 1–2 đúng UUID/actor/đích/fingerprint/`resulting_generation`
/// 1/cùng mốc tạo, `generation` 3, chính sách khớp yêu cầu.
fn space_operation_ledger_genesis_exact(
    ledger: &SpaceOperationLedger,
    request: &SpaceCreationRequest,
    cloud_connection: &AccountCloudConnection,
) -> bool {
    use crate::space_operation_ledger::{
        SpaceCloudMigrationOperationKind, SpaceConfigurationOperationKind, SpaceOperationKind,
    };
    let config_lookup = SpaceOperationLookupAssertion::from_server_verification(
        request.space_id,
        request.config_operation_id.as_uuid(),
        SpaceOperationFamily::SpaceConfig,
        SpaceOperationKind::SpaceConfig(SpaceConfigurationOperationKind::Genesis),
        SpaceOperationTarget::Space(request.space_id),
        Some(request.owner),
        None,
        request.config_genesis_fingerprint,
    );
    let storage_lookup = SpaceOperationLookupAssertion::from_server_verification(
        request.space_id,
        request.storage_operation_id.as_uuid(),
        SpaceOperationFamily::SpaceCloudMigration,
        SpaceOperationKind::SpaceCloudMigration(SpaceCloudMigrationOperationKind::Genesis),
        SpaceOperationTarget::MigrationGenesis {
            cloud_connection_id: cloud_connection.cloud_connection_id(),
            storage_connection_id: cloud_connection.storage_connection_id(),
        },
        Some(request.owner),
        None,
        request.storage_genesis_fingerprint,
    );
    let config_exact = matches!(
        ledger.lookup(&config_lookup),
        SpaceOperationLookupOutcome::ExactRetry(summary)
            if summary.sequence() == 1
                && summary.resulting_generation() == 1
                && summary.recorded_at() == request.now
    );
    let storage_exact = matches!(
        ledger.lookup(&storage_lookup),
        SpaceOperationLookupOutcome::ExactRetry(summary)
            if summary.sequence() == 2
                && summary.resulting_generation() == 1
                && summary.recorded_at() == request.now
    );
    ledger.space_id() == request.space_id
        && ledger.policy() == request.space_operation_ledger_policy
        && ledger.generation() == 3
        && ledger.last_sequence() == 2
        && ledger.tracked_count() == 2
        && config_exact
        && storage_exact
}

/// Fingerprint khớp mọi trục ý định của yêu cầu + đích cloud đã chọn
/// và cấu trúc khả thi: kiểm tường minh từng trục thay vì so với
/// fingerprint dựng lại bằng cùng constructor, để trục bị gán nhầm
/// khi dựng vẫn bị bắt.
fn fingerprint_matches_intent(
    fingerprint: &SpaceCreationFingerprint,
    request: &SpaceCreationRequest,
    cloud_connection: &AccountCloudConnection,
) -> bool {
    fingerprint.is_structurally_valid()
        && fingerprint.operation_id() == request.operation_id
        && fingerprint.space_id() == request.space_id
        && fingerprint.owner() == request.owner
        && fingerprint.device_id() == request.device_id
        && fingerprint.config() == request.config
        && fingerprint.delete_mode() == request.delete_mode
        && fingerprint.cloud_connection_id() == cloud_connection.cloud_connection_id()
        && fingerprint.storage_connection_id() == cloud_connection.storage_connection_id()
        && fingerprint.storage_operation_id() == request.storage_operation_id
        && fingerprint.config_operation_id() == request.config_operation_id
        && fingerprint.config_genesis_fingerprint() == request.config_genesis_fingerprint
        && fingerprint.storage_genesis_fingerprint() == request.storage_genesis_fingerprint
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account_closure::{
        AccountClosurePolicy, AccountClosureSnapshot, ActiveVaultTransferState, BackupDisposition,
        ClosureConfirmationEvidence, PlanItem,
    };
    use crate::cloud_connection::{
        BrokerHealthConclusion, CloudConnectionError, CloudConnectionPolicy,
        CloudConnectionSnapshot, CloudProvider, CloudServingState, VerifiedBrokerHealthEvidence,
        VerifiedCloudConnectAssertion,
    };
    use crate::device_registry::{
        DeviceRegistryPolicy, DeviceRegistrySnapshot, EnrollmentEvidence,
        VerifiedPrimaryDeviceApprovalAssertion,
    };
    use crate::email_change::{
        EmailChangePolicy, EmailChangeSnapshot, EmailIdentityAvailability, EmailOtpPurpose,
        VerifiedEmailOtpAssertion,
    };
    use crate::ids::{
        AccountClosureId, AccountClosureOperationId, DeviceOperationId, EmailChangeId,
        EmailChangeOperationId, EmailIdentityId, InviteId, JoinAttemptId, LifecycleOperationId,
        MembershipOperationId, OAuthScopeBindingId, ProviderAccountRefId, SensitiveOperationId,
        WatermarkAliasId,
    };
    use crate::invite::{
        ConsumeOutcome, InviteState, JoinEligibility, JoinOutcome, JoinOutcomeRecorder,
        SpaceJoinContext,
    };
    use crate::lease::{AccessMode, CoOnlineRequirement, DeviceState, MembershipState};
    use crate::lifecycle::{ExpectedLifecycleBinding, ExpiryBehavior, LifecycleSnapshot};
    use crate::membership::{
        ExpectedMembershipBinding, MembershipOutcome, MembershipPolicy,
        VerifiedMemberKeyProvisionAssertion,
    };
    use crate::permission::{DeviceContext, MemberPermissions};
    use crate::sensitive_action::{
        AccountRestriction, EmailChangeVariant, ReauthenticationMethod, RestrictionInitiator,
        SensitiveAction, SensitiveActionContext, SensitiveActionGrant, SensitiveActionPolicy,
        SessionAuthentication, VerifiedReauthentication, authorize_sensitive_action,
    };
    use crate::space::Role;
    use crate::space_audit_log::ExpectedSpaceAuditLogBinding;
    use crate::space_cloud_migration::{
        ExpectedSpaceCloudStorageBinding, SpaceCloudDestination, SpaceCloudMigrationPolicy,
    };
    use crate::space_config::{
        ExpectedSpaceConfigurationBinding, ExpiryStart, SpaceExpiry, UnknownDevicePolicy,
    };
    use crate::status::SpaceStatus;
    use uuid::Uuid;

    const T0: i64 = 1_700_000_000;

    fn at(offset_secs: i64) -> UnixSeconds {
        UnixSeconds::new(T0 + offset_secs)
    }

    fn id<T>(raw: u128, from: fn(Uuid) -> Option<T>) -> T {
        from(Uuid::from_u128(raw)).unwrap()
    }

    fn owner() -> AccountId {
        id(1, AccountId::from_uuid)
    }
    fn other() -> AccountId {
        id(2, AccountId::from_uuid)
    }
    fn candidate() -> AccountId {
        id(3, AccountId::from_uuid)
    }
    fn primary() -> DeviceId {
        id(10, DeviceId::from_uuid)
    }
    fn secondary() -> DeviceId {
        id(11, DeviceId::from_uuid)
    }
    fn stranger_device() -> DeviceId {
        id(12, DeviceId::from_uuid)
    }
    fn space() -> SpaceId {
        id(100, SpaceId::from_uuid)
    }
    fn cloud_id() -> CloudConnectionId {
        id(200, CloudConnectionId::from_uuid)
    }
    fn storage_id() -> StorageConnectionId {
        id(201, StorageConnectionId::from_uuid)
    }
    fn provider_ref() -> ProviderAccountRefId {
        id(202, ProviderAccountRefId::from_uuid)
    }
    fn scope() -> OAuthScopeBindingId {
        id(203, OAuthScopeBindingId::from_uuid)
    }
    fn current_email() -> EmailIdentityId {
        id(300, EmailIdentityId::from_uuid)
    }
    fn new_email() -> EmailIdentityId {
        id(301, EmailIdentityId::from_uuid)
    }

    fn valid_config() -> SpaceConfig {
        SpaceConfig::new(
            MemberPermissions {
                can_view: true,
                can_add: true,
                can_delete_own_items: true,
                can_delete_space: false,
            },
            AccessMode::Free,
            None,
            true,
            false,
            UnknownDevicePolicy::Block,
        )
        .unwrap()
    }

    fn request() -> SpaceCreationRequest {
        SpaceCreationRequest {
            operation_id: id(1000, SpaceCreationOperationId::from_uuid),
            space_id: space(),
            owner: owner(),
            device_id: primary(),
            config: valid_config(),
            delete_mode: DeleteMode::Recovery24h,
            owned_spaces: 0,
            max_owned_spaces: 1,
            audit_policy: SpaceAuditLogPolicy {
                max_tracked_entries: 100,
            },
            storage_operation_id: id(1001, SpaceCloudMigrationOperationId::from_uuid),
            config_operation_id: id(1002, SpaceConfigOperationId::from_uuid),
            space_operation_ledger_policy: SpaceOperationLedgerPolicy {
                max_tracked_entries: 100,
            },
            config_genesis_fingerprint: OperationIntentFingerprint::from_bytes([41; 32]),
            storage_genesis_fingerprint: OperationIntentFingerprint::from_bytes([42; 32]),
            now: at(0),
        }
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

    #[allow(clippy::too_many_arguments)]
    fn mint_grant(
        account: AccountId,
        device: DeviceId,
        trust: DeviceTrustState,
        action: SensitiveAction,
        operation_uuid: u128,
        restriction: AccountRestriction,
        now: UnixSeconds,
    ) -> SensitiveActionGrant {
        mint_grant_in_session(
            account,
            device,
            trust,
            action,
            operation_uuid,
            restriction,
            now,
            None,
        )
    }

    /// Như [`mint_grant`] nhưng bind exact phiên presenter (grant
    /// trình cho sổ thiết bị); `None` chỉ còn cho fixture không
    /// qua aggregate sổ thiết bị.
    #[allow(clippy::too_many_arguments)]
    fn mint_grant_in_session(
        account: AccountId,
        device: DeviceId,
        trust: DeviceTrustState,
        action: SensitiveAction,
        operation_uuid: u128,
        restriction: AccountRestriction,
        now: UnixSeconds,
        session_binding: Option<crate::sensitive_action::GrantSessionBinding>,
    ) -> SensitiveActionGrant {
        let context = SensitiveActionContext {
            account_id: account,
            account_state: AccountState::Active,
            device_id: Some(device),
            device_trust: trust,
            session_authentication: SessionAuthentication::TrustedDevice,
            restriction,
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
                    account,
                    Some(device),
                    id(operation_uuid, SensitiveOperationId::from_uuid),
                    action,
                    ReauthenticationMethod::VaultPassword,
                    now,
                    UnixSeconds::new(now.get() + 300),
                    binding,
                    session_binding,
                )
            }
            None => VerifiedReauthentication::from_server_verification_with_binding(
                account,
                Some(device),
                id(operation_uuid, SensitiveOperationId::from_uuid),
                action,
                ReauthenticationMethod::VaultPassword,
                now,
                UnixSeconds::new(now.get() + 300),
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
            now,
        )
        .unwrap()
    }

    fn registry_snapshot(registry: &AccountDeviceRegistry) -> DeviceRegistrySnapshot {
        DeviceRegistrySnapshot {
            account_id: registry.account_id(),
            account_state: AccountState::Active,
            restriction: AccountRestriction::None,
            primary_device_id: registry.primary_device_id(),
        }
    }

    fn registry_with_secondary() -> AccountDeviceRegistry {
        let mut registry = AccountDeviceRegistry::create(owner(), primary(), at(-1000));
        let operation = id(2000, DeviceOperationId::from_uuid);
        let snapshot = registry_snapshot(&registry);
        let pending_id =
            crate::ids::PendingDeviceEnrollmentId::from_uuid(secondary().as_uuid()).unwrap();
        let pending_binding = crate::device_registry::PendingDeviceBinding {
            fingerprint_digest: [7; 32],
            platform_digest: [8; 32],
            digest_version: 1,
        };
        registry
            .begin_pending_device(
                &snapshot,
                crate::device_registry::VerifiedPendingDeviceRequestAssertion::from_server_verification_with_session(
                    owner(),
                    pending_id,
                    secondary(),
                    pending_binding,
                    at(-900),
                    at(-600),
                    presenter_session_binding(),
                ),
                presenter_session_binding(),
                DeviceRegistryPolicy {
                    max_assertion_window_secs: 300,
                },
                at(-900),
            )
            .unwrap();
        registry
            .enroll_device(
                operation,
                secondary(),
                &snapshot,
                EnrollmentEvidence::PrimaryDeviceApproval {
                    assertion: VerifiedPrimaryDeviceApprovalAssertion::from_server_verification_with_session(
                        owner(),
                        operation,
                        primary(),
                        secondary(),
                        pending_id,
                        pending_binding,
                        at(-900),
                        at(-600),
                        presenter_session_binding(),
                    ),
                    grant: mint_grant_in_session(
                        owner(),
                        primary(),
                        DeviceTrustState::TrustedPrimary,
                        SensitiveAction::AddDevice {
                            new_device: secondary(),
                        },
                        operation.as_uuid().as_u128(),
                        AccountRestriction::None,
                        at(-900),
                        Some(presenter_session_binding()),
                    ),
                },
                presenter_session_binding(),
                DeviceRegistryPolicy {
                    max_assertion_window_secs: 300,
                },
                at(-900),
            )
            .unwrap();
        registry
    }

    fn revoke_device(
        registry: &mut AccountDeviceRegistry,
        actor: DeviceId,
        target: DeviceId,
        operation_uuid: u128,
    ) {
        let operation = id(operation_uuid, DeviceOperationId::from_uuid);
        let trust = registry.trust_state(Some(actor));
        let snapshot = registry_snapshot(registry);
        registry
            .revoke_device(
                operation,
                target,
                &snapshot,
                mint_grant_in_session(
                    owner(),
                    actor,
                    trust,
                    SensitiveAction::RevokeDevice {
                        target_device: target,
                    },
                    operation_uuid,
                    AccountRestriction::None,
                    at(-800),
                    Some(presenter_session_binding()),
                ),
                presenter_session_binding(),
                DeviceRegistryPolicy {
                    max_assertion_window_secs: 300,
                },
                at(-800),
            )
            .unwrap();
    }

    fn closed_closure() -> AccountClosure {
        let mut closure = AccountClosure::create(owner(), at(-1000));
        let operation = id(2100, AccountClosureOperationId::from_uuid);
        closure
            .confirm_closure(
                &AccountClosureSnapshot::new(
                    owner(),
                    AccountState::Active,
                    AccountRestriction::None,
                    current_email(),
                    ActiveVaultTransferState::None,
                    Some(primary()),
                    DeviceTrustState::TrustedPrimary,
                ),
                operation,
                id(2101, AccountClosureId::from_uuid),
                vec![PlanItem::Backup {
                    disposition: BackupDisposition::NoBackup,
                }],
                vec![],
                ClosureConfirmationEvidence::FreshGrant(mint_grant(
                    owner(),
                    primary(),
                    DeviceTrustState::TrustedPrimary,
                    SensitiveAction::DeleteAccount,
                    2100,
                    AccountRestriction::None,
                    at(-900),
                )),
                AccountClosurePolicy {
                    max_grant_window_secs: 300,
                    max_evidence_window_secs: 300,
                    max_plan_items: 100,
                },
                at(-900),
            )
            .unwrap();
        closure
    }

    fn pending_email_change() -> AccountEmailChange {
        let mut aggregate = AccountEmailChange::create(owner(), current_email(), at(-1000));
        let operation = id(2200, EmailChangeOperationId::from_uuid);
        aggregate
            .initiate_without_old_email_access(
                operation,
                id(2201, EmailChangeId::from_uuid),
                new_email(),
                &EmailChangeSnapshot {
                    account_id: owner(),
                    account_state: AccountState::Active,
                    current_email: current_email(),
                    restriction: AccountRestriction::None,
                },
                EmailIdentityAvailability::Available,
                mint_grant(
                    owner(),
                    primary(),
                    DeviceTrustState::TrustedPrimary,
                    SensitiveAction::ChangeEmail {
                        variant: EmailChangeVariant::WithoutOldEmailAccess,
                        current_email: current_email(),
                        new_email: new_email(),
                    },
                    2200,
                    AccountRestriction::None,
                    at(-900),
                ),
                VerifiedEmailOtpAssertion::from_server_verification(
                    owner(),
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    new_email(),
                    at(-900),
                    at(-600),
                ),
                EmailChangePolicy {
                    safety_wait_secs: 259_200,
                    max_otp_assertion_window_secs: 600,
                },
                at(-900),
            )
            .unwrap();
        aggregate
    }

    fn cloud_connection_for(
        account: AccountId,
        device: DeviceId,
        provider: CloudProvider,
    ) -> Result<AccountCloudConnection, CloudConnectionError> {
        let operation = id(2300, crate::ids::CloudConnectionOperationId::from_uuid);
        AccountCloudConnection::create(
            operation,
            &CloudConnectionSnapshot::new(
                account,
                AccountState::Active,
                Some(device),
                DeviceTrustState::TrustedPrimary,
                AccountRestriction::None,
            ),
            VerifiedCloudConnectAssertion::from_server_verification(
                account,
                device,
                cloud_id(),
                storage_id(),
                provider,
                provider_ref(),
                scope(),
                operation,
                0,
                at(-1000),
                at(-700),
            ),
            CloudConnectionPolicy {
                max_assertion_window_secs: 300,
            },
            at(-1000),
        )
    }

    fn cloud_with_health(conclusion: BrokerHealthConclusion) -> AccountCloudConnection {
        let mut cloud =
            cloud_connection_for(owner(), primary(), CloudProvider::GoogleDrive).unwrap();
        let operation = id(2301, crate::ids::CloudConnectionOperationId::from_uuid);
        cloud
            .observe_broker_health(
                operation,
                &CloudConnectionSnapshot::new(
                    owner(),
                    AccountState::Active,
                    None,
                    DeviceTrustState::Untrusted,
                    AccountRestriction::None,
                ),
                VerifiedBrokerHealthEvidence::from_server_verification(
                    owner(),
                    cloud_id(),
                    storage_id(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    operation,
                    cloud.generation(),
                    conclusion,
                    at(-900),
                    at(-600),
                ),
                CloudConnectionPolicy {
                    max_assertion_window_secs: 300,
                },
                at(-900),
            )
            .unwrap();
        cloud
    }

    struct Fixture {
        registry: AccountDeviceRegistry,
        closure: AccountClosure,
        email_change: AccountEmailChange,
        cloud: AccountCloudConnection,
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                registry: AccountDeviceRegistry::create(owner(), primary(), at(-1000)),
                closure: AccountClosure::create(owner(), at(-1000)),
                email_change: AccountEmailChange::create(owner(), current_email(), at(-1000)),
                cloud: cloud_connection_for(owner(), primary(), CloudProvider::GoogleDrive)
                    .unwrap(),
            }
        }

        fn authority(&self) -> SpaceCreationAuthority<'_> {
            SpaceCreationAuthority {
                device_registry: &self.registry,
                account_closure: &self.closure,
                email_change: &self.email_change,
                cloud_connection: &self.cloud,
            }
        }

        fn plan(
            &self,
            request: SpaceCreationRequest,
        ) -> Result<SpaceCreationBundle, SpaceCreationError> {
            plan_space_creation(request, self.authority())
        }

        fn plan_default(&self) -> SpaceCreationBundle {
            self.plan(request()).unwrap()
        }
    }

    #[test]
    fn production_space_genesis_requires_post_genesis_headroom_only_for_new_creation() {
        let fixture = Fixture::new();
        let plan = |audit_cap, ledger_cap| {
            let mut req = request();
            req.audit_policy.max_tracked_entries = audit_cap;
            req.space_operation_ledger_policy.max_tracked_entries = ledger_cap;
            plan_production_space_creation(req, fixture.authority())
        };
        assert_eq!(
            plan(1, 20).err(),
            Some(SpaceCreationError::InvalidAuditPolicy)
        );
        assert_eq!(
            plan(2, 19).err(),
            Some(SpaceCreationError::InvalidSpaceOperationLedgerPolicy)
        );
        let accepted = plan(2, 20).unwrap();
        assert_eq!(accepted.audit_log().tracked_count(), 1);
        assert_eq!(accepted.audit_log().policy().max_tracked_entries, 2);
        assert_eq!(accepted.space_operation_ledger().tracked_count(), 2);
        assert_eq!(
            accepted
                .space_operation_ledger()
                .policy()
                .max_tracked_entries,
            20
        );
        plan(
            crate::cto_policy::SPACE_AUDIT_MAX_ENTRIES,
            crate::cto_policy::SPACE_OPERATION_LEDGER_MAX_ENTRIES,
        )
        .unwrap();

        let mut tiny = request();
        tiny.audit_policy.max_tracked_entries = 1;
        tiny.space_operation_ledger_policy.max_tracked_entries = 2;
        let existing = fixture.plan(tiny).unwrap();
        assert_eq!(existing.audit_log().tracked_count(), 1);
        assert_eq!(existing.space_operation_ledger().tracked_count(), 2);
        assert_eq!(
            accepted
                .fingerprint()
                .classify_retry(existing.fingerprint()),
            SpaceCreationRetryClassification::ExactRetry
        );
    }

    fn assert_genesis_exact(bundle: &SpaceCreationBundle) {
        let lifecycle = bundle.lifecycle();
        assert_eq!(lifecycle.space_id(), space());
        assert_eq!(lifecycle.owner(), owner());
        assert_eq!(lifecycle.member(), None);
        assert_eq!(lifecycle.delete_mode(), DeleteMode::Recovery24h);
        assert_eq!(lifecycle.phase(), LifecyclePhase::Open);
        assert_eq!(lifecycle.epoch(), Epoch::INITIAL);
        assert_eq!(lifecycle.policy_version(), PolicyVersion::new(1));
        assert_eq!(lifecycle.generation(), 0);
        assert_eq!(lifecycle.last_event_at(), at(0));
        assert!(!lifecycle.security_lock());
        assert!(!lifecycle.cloud_quota_policy_lock());
        assert_eq!(lifecycle.over_limit(), None);
        assert!(!lifecycle.expired_awaiting_extension());
        assert!(lifecycle.retained_tokens().is_empty());
        assert_eq!(lifecycle.pending_source_deletion(), None);

        let configuration = bundle.configuration();
        assert_eq!(configuration.space_id(), space());
        assert_eq!(configuration.owner(), owner());
        assert_eq!(configuration.config(), valid_config());
        assert_eq!(configuration.generation(), 1);
        assert_eq!(configuration.created_at(), at(0));
        assert_eq!(configuration.last_event_at(), at(0));
        assert_eq!(configuration.last_operation(), None);

        let membership = bundle.membership();
        assert_eq!(membership.space_id(), space());
        assert_eq!(membership.current_member(), None);
        assert_eq!(membership.last_departure(), None);
        assert_eq!(membership.generation(), 1);
        assert_eq!(membership.last_event_at(), at(0));
        assert_eq!(membership.last_operation(), None);

        let invite_slot = bundle.invite_slot();
        assert_eq!(invite_slot.space_id(), space());
        assert_eq!(invite_slot.owner_id(), owner());
        assert_eq!(invite_slot.current(), None);

        let cloud_storage = bundle.cloud_storage();
        assert_eq!(cloud_storage.space_id(), space());
        assert_eq!(cloud_storage.owner(), owner());
        assert_eq!(
            cloud_storage.destination(),
            SpaceCloudDestination::from_ids(cloud_id(), storage_id())
        );
        assert_eq!(cloud_storage.phase(), SpaceCloudMigrationPhase::Idle);
        assert!(!cloud_storage.write_freeze());
        assert_eq!(cloud_storage.active_migration_id(), None);
        assert_eq!(cloud_storage.last_migration_id(), None);
        assert_eq!(cloud_storage.generation(), 1);
        assert_eq!(cloud_storage.created_at(), at(0));
        assert_eq!(cloud_storage.last_event_at(), at(0));
        assert_eq!(
            cloud_storage.last_operation().id,
            id(1001, SpaceCloudMigrationOperationId::from_uuid)
        );

        let audit_log = bundle.audit_log();
        assert_eq!(audit_log.space_id(), space());
        assert_eq!(
            audit_log.policy(),
            SpaceAuditLogPolicy {
                max_tracked_entries: 100
            }
        );
        assert_eq!(audit_log.phase(), SpaceAuditLogPhase::Open);
        assert_eq!(audit_log.generation(), 2);
        assert_eq!(audit_log.first_sequence(), 1);
        assert_eq!(audit_log.last_sequence(), 1);
        assert_eq!(audit_log.tracked_count(), 1);
        assert_eq!(audit_log.purged_count(), 0);
        let record = audit_log.to_record();
        assert_eq!(record.created_at(), at(0));
        assert_eq!(record.last_occurred_at(), Some(at(0)));
        assert_eq!(record.entries().len(), 1);
        let entry = &record.entries()[0];
        assert_eq!(entry.sequence, 1);
        assert_eq!(
            entry.source,
            SpaceAuditSource::Config(id(1002, SpaceConfigOperationId::from_uuid))
        );
        assert_eq!(
            entry.kind,
            SpaceAuditKind::Config(SpaceConfigAuditKind::SpaceCreated)
        );
        assert_eq!(entry.actor, SpaceAuditActor::Account(owner()));
        assert_eq!(entry.item_id, None);
        assert_eq!(entry.recovery_deadline, None);
        assert_eq!(entry.occurred_at, at(0));

        // Aggregate thứ bảy: sổ khử trùng lặp phía space genesis
        // hai mục config→storage, generation 3.
        let ledger = bundle.space_operation_ledger();
        assert_eq!(ledger.space_id(), space());
        assert_eq!(ledger.policy().max_tracked_entries, 100);
        assert_eq!(ledger.generation(), 3);
        assert_eq!(ledger.last_sequence(), 2);
        assert_eq!(ledger.tracked_count(), 2);
        let ledger_record = ledger.to_record();
        assert_eq!(ledger_record.entries.len(), 2);
        assert_eq!(ledger_record.entries[0].sequence, 1);
        assert_eq!(
            ledger_record.entries[0].operation_uuid,
            id(1002, SpaceConfigOperationId::from_uuid).as_uuid()
        );
        assert_eq!(ledger_record.entries[0].actor, Some(owner()));
        assert_eq!(ledger_record.entries[0].resulting_generation, 1);
        assert_eq!(ledger_record.entries[0].recorded_at, at(0));
        assert_eq!(ledger_record.entries[1].sequence, 2);
        assert_eq!(
            ledger_record.entries[1].operation_uuid,
            id(1001, SpaceCloudMigrationOperationId::from_uuid).as_uuid()
        );
        assert_eq!(ledger_record.entries[1].actor, Some(owner()));
        assert_eq!(ledger_record.entries[1].resulting_generation, 1);
        assert_eq!(ledger_record.entries[1].recorded_at, at(0));

        let fingerprint = bundle.fingerprint();
        assert_eq!(
            fingerprint.operation_id(),
            id(1000, SpaceCreationOperationId::from_uuid)
        );
        assert_eq!(fingerprint.space_id(), space());
        assert_eq!(fingerprint.owner(), owner());
        assert_eq!(fingerprint.device_id(), primary());
        assert_eq!(fingerprint.config(), valid_config());
        assert_eq!(fingerprint.delete_mode(), DeleteMode::Recovery24h);
        assert_eq!(fingerprint.cloud_connection_id(), cloud_id());
        assert_eq!(fingerprint.storage_connection_id(), storage_id());
        assert_eq!(bundle.audit_log().policy().max_tracked_entries, 100);
        assert_eq!(
            fingerprint.storage_operation_id(),
            id(1001, SpaceCloudMigrationOperationId::from_uuid)
        );
        assert_eq!(
            fingerprint.config_operation_id(),
            id(1002, SpaceConfigOperationId::from_uuid)
        );

        assert_eq!(
            bundle.effects(),
            [
                SpaceCreationEffect::AuditEntryRecorded { sequence: 1 },
                SpaceCreationEffect::SpaceOperationRecorded { sequence: 1 },
                SpaceCreationEffect::SpaceOperationRecorded { sequence: 2 },
            ]
        );
    }

    #[test]
    fn success_bundle_genesis_exact() {
        let fixture = Fixture::new();
        let bundle = fixture.plan_default();
        assert_genesis_exact(&bundle);
    }

    #[test]
    fn success_into_parts_consumes_bundle() {
        let fixture = Fixture::new();
        let parts = fixture.plan_default().into_parts();
        assert_eq!(parts.lifecycle.space_id(), space());
        assert_eq!(parts.configuration.generation(), 1);
        assert_eq!(parts.membership.current_member(), None);
        assert_eq!(parts.invite_slot.current(), None);
        assert_eq!(parts.cloud_storage.generation(), 1);
        assert_eq!(parts.audit_log.last_sequence(), 1);
        assert_eq!(parts.space_operation_ledger.space_id(), space());
        assert_eq!(parts.space_operation_ledger.generation(), 3);
        assert_eq!(parts.space_operation_ledger.tracked_count(), 2);
        assert_eq!(parts.fingerprint.space_id(), space());
        assert_eq!(
            parts.effects,
            [
                SpaceCreationEffect::AuditEntryRecorded { sequence: 1 },
                SpaceCreationEffect::SpaceOperationRecorded { sequence: 1 },
                SpaceCreationEffect::SpaceOperationRecorded { sequence: 2 },
            ]
        );
    }

    #[test]
    fn space_operation_ledger_policy_and_fingerprints_structural_first() {
        // Chính sách/fingerprint hỏng ở bước cấu trúc thắng gắn kết
        // thẩm quyền lệch và va UUID; trần genesis đúng 2 vẫn tạo
        // được bundle bảy aggregate.
        let mut fixture = Fixture::new();
        fixture.registry = AccountDeviceRegistry::create(other(), primary(), at(-1000));
        for cap in [0, 1] {
            let mut req = request();
            req.space_operation_ledger_policy.max_tracked_entries = cap;
            req.config_operation_id = id(1000, SpaceConfigOperationId::from_uuid);
            assert_eq!(
                fixture.plan(req).unwrap_err(),
                SpaceCreationError::InvalidSpaceOperationLedgerPolicy
            );
        }
        for zero_config in [true, false] {
            let mut req = request();
            if zero_config {
                req.config_genesis_fingerprint = OperationIntentFingerprint::from_bytes([0; 32]);
            } else {
                req.storage_genesis_fingerprint = OperationIntentFingerprint::from_bytes([0; 32]);
            }
            req.config_operation_id = id(1000, SpaceConfigOperationId::from_uuid);
            assert_eq!(
                fixture.plan(req).unwrap_err(),
                SpaceCreationError::InvalidSpaceOperationLedgerFingerprint
            );
        }
        let fixture = Fixture::new();
        let mut req = request();
        req.space_operation_ledger_policy.max_tracked_entries = 2;
        let bundle = fixture.plan(req).unwrap();
        assert_eq!(bundle.space_operation_ledger().tracked_count(), 2);
        assert_eq!(bundle.space_operation_ledger().generation(), 3);
        assert_eq!(
            SpaceCreationError::InvalidSpaceOperationLedgerPolicy.public_code(),
            "space.creation_not_available"
        );
        assert_eq!(
            SpaceCreationError::InvalidSpaceOperationLedgerFingerprint.public_code(),
            "space.creation_not_available"
        );
    }

    #[test]
    fn plan_is_deterministic_same_request_same_authority() {
        let fixture = Fixture::new();
        let first = fixture.plan_default();
        let second = fixture.plan_default();
        assert_eq!(first.fingerprint(), second.fingerprint());
        assert_eq!(first.effects(), second.effects());
        assert_eq!(first.invite_slot(), second.invite_slot());

        let (a, b) = (
            first.lifecycle().to_record(),
            second.lifecycle().to_record(),
        );
        assert_eq!(
            (
                a.space_id(),
                a.owner(),
                a.member(),
                a.delete_mode(),
                a.phase(),
                a.epoch(),
                a.policy_version(),
                a.generation(),
                a.last_event_at(),
            ),
            (
                b.space_id(),
                b.owner(),
                b.member(),
                b.delete_mode(),
                b.phase(),
                b.epoch(),
                b.policy_version(),
                b.generation(),
                b.last_event_at(),
            )
        );
        assert!(a.last_operation() == b.last_operation());
        assert_eq!(a.retained_tokens(), b.retained_tokens());

        let (a, b) = (
            first.configuration().to_record(),
            second.configuration().to_record(),
        );
        assert_eq!(
            (
                a.space_id(),
                a.owner(),
                a.config(),
                a.generation(),
                a.created_at(),
                a.last_event_at(),
                a.last_operation(),
            ),
            (
                b.space_id(),
                b.owner(),
                b.config(),
                b.generation(),
                b.created_at(),
                b.last_event_at(),
                b.last_operation(),
            )
        );

        let (a, b) = (
            first.membership().to_record(),
            second.membership().to_record(),
        );
        assert_eq!(
            (
                a.space_id(),
                a.current(),
                a.last_departure(),
                a.generation(),
                a.last_event_at(),
            ),
            (
                b.space_id(),
                b.current(),
                b.last_departure(),
                b.generation(),
                b.last_event_at(),
            )
        );
        assert!(a.last_operation() == b.last_operation());

        let (a, b) = (
            first.cloud_storage().to_record(),
            second.cloud_storage().to_record(),
        );
        assert_eq!(
            (
                a.space_id(),
                a.owner(),
                a.destination(),
                a.phase(),
                a.migration_id(),
                a.generation(),
                a.created_at(),
                a.last_event_at(),
            ),
            (
                b.space_id(),
                b.owner(),
                b.destination(),
                b.phase(),
                b.migration_id(),
                b.generation(),
                b.created_at(),
                b.last_event_at(),
            )
        );
        assert!(a.last_operation() == b.last_operation());

        let (a, b) = (
            first.audit_log().to_record(),
            second.audit_log().to_record(),
        );
        assert_eq!(
            (
                a.space_id(),
                a.policy(),
                a.phase(),
                a.first_sequence(),
                a.last_sequence(),
                a.purged_count(),
                a.created_at(),
                a.last_occurred_at(),
                a.generation(),
            ),
            (
                b.space_id(),
                b.policy(),
                b.phase(),
                b.first_sequence(),
                b.last_sequence(),
                b.purged_count(),
                b.created_at(),
                b.last_occurred_at(),
                b.generation(),
            )
        );
        assert_eq!(a.entries(), b.entries());
        assert!(a.last_operation() == b.last_operation());
    }

    #[test]
    fn bundle_records_round_trip_through_rehydrate() {
        let fixture = Fixture::new();
        let parts = fixture.plan_default().into_parts();

        let lifecycle = SpaceLifecycle::rehydrate(
            parts.lifecycle.to_record(),
            &ExpectedLifecycleBinding {
                space_id: space(),
                owner: owner(),
                member: None,
                epoch: Epoch::INITIAL,
                policy_version: PolicyVersion::new(1),
            },
            at(0),
        )
        .unwrap();
        assert_eq!(lifecycle.phase(), LifecyclePhase::Open);
        assert_eq!(lifecycle.member(), None);
        assert_eq!(lifecycle.generation(), 0);

        let configuration = SpaceConfiguration::rehydrate(
            parts.configuration.to_record(),
            &ExpectedSpaceConfigurationBinding {
                space_id: space(),
                owner: owner(),
                generation: 1,
            },
            at(0),
        )
        .unwrap();
        assert_eq!(configuration.config(), valid_config());
        assert_eq!(configuration.generation(), 1);

        let membership = SpaceMembership::rehydrate(
            parts.membership.to_record(),
            &ExpectedMembershipBinding {
                space_id: space(),
                owner: owner(),
                current_member: None,
                epoch: Epoch::INITIAL,
                policy_version: PolicyVersion::new(1),
            },
        )
        .unwrap();
        assert_eq!(membership.current_member(), None);
        assert_eq!(membership.generation(), 1);

        let invite_slot = SpaceInviteSlot::from_record(space(), owner(), None).unwrap();
        assert_eq!(invite_slot, parts.invite_slot);

        let cloud_storage = SpaceCloudStorage::rehydrate(
            parts.cloud_storage.to_record(),
            &ExpectedSpaceCloudStorageBinding {
                space_id: space(),
                owner: owner(),
                destination: SpaceCloudDestination::from_ids(cloud_id(), storage_id()),
                generation: 1,
            },
            SpaceCloudMigrationPolicy {
                max_assertion_window_secs: 300,
            },
        )
        .unwrap();
        assert_eq!(cloud_storage.phase(), SpaceCloudMigrationPhase::Idle);
        assert_eq!(cloud_storage.generation(), 1);

        let audit_log = SpaceAuditLog::rehydrate(
            parts.audit_log.to_record(),
            ExpectedSpaceAuditLogBinding {
                space_id: space(),
                policy: SpaceAuditLogPolicy {
                    max_tracked_entries: 100,
                },
            },
            at(0),
        )
        .unwrap();
        assert_eq!(audit_log.phase(), SpaceAuditLogPhase::Open);
        assert_eq!(audit_log.last_sequence(), 1);
        assert_eq!(audit_log.generation(), 2);
    }

    fn fingerprint_axes(fingerprint: &SpaceCreationFingerprint) -> SpaceCreationFingerprint {
        SpaceCreationFingerprint::from_storage(
            fingerprint.operation_id(),
            fingerprint.space_id(),
            fingerprint.owner(),
            fingerprint.device_id(),
            fingerprint.config(),
            fingerprint.delete_mode(),
            fingerprint.cloud_connection_id(),
            fingerprint.storage_connection_id(),
            fingerprint.storage_operation_id(),
            fingerprint.config_operation_id(),
            fingerprint.config_genesis_fingerprint(),
            fingerprint.storage_genesis_fingerprint(),
        )
        .unwrap()
    }

    #[test]
    fn fingerprint_exact_retry_and_every_axis_conflict() {
        let fixture = Fixture::new();
        let bundle = fixture.plan_default();
        let stored = fingerprint_axes(bundle.fingerprint());
        assert_eq!(
            stored.classify_retry(&fingerprint_axes(bundle.fingerprint())),
            SpaceCreationRetryClassification::ExactRetry
        );

        let other_config = SpaceConfig::new(
            MemberPermissions {
                can_view: true,
                can_add: false,
                can_delete_own_items: true,
                can_delete_space: false,
            },
            AccessMode::Free,
            None,
            true,
            false,
            UnknownDevicePolicy::Block,
        )
        .unwrap();
        let variants: Vec<SpaceCreationFingerprint> = vec![
            SpaceCreationFingerprint::from_storage(
                id(1009, SpaceCreationOperationId::from_uuid),
                space(),
                owner(),
                primary(),
                valid_config(),
                DeleteMode::Recovery24h,
                cloud_id(),
                storage_id(),
                id(1001, SpaceCloudMigrationOperationId::from_uuid),
                id(1002, SpaceConfigOperationId::from_uuid),
                OperationIntentFingerprint::from_bytes([41; 32]),
                OperationIntentFingerprint::from_bytes([42; 32]),
            )
            .unwrap(),
            SpaceCreationFingerprint::from_storage(
                id(1000, SpaceCreationOperationId::from_uuid),
                id(101, SpaceId::from_uuid),
                owner(),
                primary(),
                valid_config(),
                DeleteMode::Recovery24h,
                cloud_id(),
                storage_id(),
                id(1001, SpaceCloudMigrationOperationId::from_uuid),
                id(1002, SpaceConfigOperationId::from_uuid),
                OperationIntentFingerprint::from_bytes([41; 32]),
                OperationIntentFingerprint::from_bytes([42; 32]),
            )
            .unwrap(),
            SpaceCreationFingerprint::from_storage(
                id(1000, SpaceCreationOperationId::from_uuid),
                space(),
                other(),
                primary(),
                valid_config(),
                DeleteMode::Recovery24h,
                cloud_id(),
                storage_id(),
                id(1001, SpaceCloudMigrationOperationId::from_uuid),
                id(1002, SpaceConfigOperationId::from_uuid),
                OperationIntentFingerprint::from_bytes([41; 32]),
                OperationIntentFingerprint::from_bytes([42; 32]),
            )
            .unwrap(),
            SpaceCreationFingerprint::from_storage(
                id(1000, SpaceCreationOperationId::from_uuid),
                space(),
                owner(),
                secondary(),
                valid_config(),
                DeleteMode::Recovery24h,
                cloud_id(),
                storage_id(),
                id(1001, SpaceCloudMigrationOperationId::from_uuid),
                id(1002, SpaceConfigOperationId::from_uuid),
                OperationIntentFingerprint::from_bytes([41; 32]),
                OperationIntentFingerprint::from_bytes([42; 32]),
            )
            .unwrap(),
            SpaceCreationFingerprint::from_storage(
                id(1000, SpaceCreationOperationId::from_uuid),
                space(),
                owner(),
                primary(),
                other_config,
                DeleteMode::Recovery24h,
                cloud_id(),
                storage_id(),
                id(1001, SpaceCloudMigrationOperationId::from_uuid),
                id(1002, SpaceConfigOperationId::from_uuid),
                OperationIntentFingerprint::from_bytes([41; 32]),
                OperationIntentFingerprint::from_bytes([42; 32]),
            )
            .unwrap(),
            SpaceCreationFingerprint::from_storage(
                id(1000, SpaceCreationOperationId::from_uuid),
                space(),
                owner(),
                primary(),
                valid_config(),
                DeleteMode::Immediate,
                cloud_id(),
                storage_id(),
                id(1001, SpaceCloudMigrationOperationId::from_uuid),
                id(1002, SpaceConfigOperationId::from_uuid),
                OperationIntentFingerprint::from_bytes([41; 32]),
                OperationIntentFingerprint::from_bytes([42; 32]),
            )
            .unwrap(),
            SpaceCreationFingerprint::from_storage(
                id(1000, SpaceCreationOperationId::from_uuid),
                space(),
                owner(),
                primary(),
                valid_config(),
                DeleteMode::Recovery24h,
                id(210, CloudConnectionId::from_uuid),
                storage_id(),
                id(1001, SpaceCloudMigrationOperationId::from_uuid),
                id(1002, SpaceConfigOperationId::from_uuid),
                OperationIntentFingerprint::from_bytes([41; 32]),
                OperationIntentFingerprint::from_bytes([42; 32]),
            )
            .unwrap(),
            SpaceCreationFingerprint::from_storage(
                id(1000, SpaceCreationOperationId::from_uuid),
                space(),
                owner(),
                primary(),
                valid_config(),
                DeleteMode::Recovery24h,
                cloud_id(),
                id(211, StorageConnectionId::from_uuid),
                id(1001, SpaceCloudMigrationOperationId::from_uuid),
                id(1002, SpaceConfigOperationId::from_uuid),
                OperationIntentFingerprint::from_bytes([41; 32]),
                OperationIntentFingerprint::from_bytes([42; 32]),
            )
            .unwrap(),
            SpaceCreationFingerprint::from_storage(
                id(1000, SpaceCreationOperationId::from_uuid),
                space(),
                owner(),
                primary(),
                valid_config(),
                DeleteMode::Recovery24h,
                cloud_id(),
                storage_id(),
                id(1001, SpaceCloudMigrationOperationId::from_uuid),
                id(1002, SpaceConfigOperationId::from_uuid),
                OperationIntentFingerprint::from_bytes([43; 32]),
                OperationIntentFingerprint::from_bytes([42; 32]),
            )
            .unwrap(),
            SpaceCreationFingerprint::from_storage(
                id(1000, SpaceCreationOperationId::from_uuid),
                space(),
                owner(),
                primary(),
                valid_config(),
                DeleteMode::Recovery24h,
                cloud_id(),
                storage_id(),
                id(1009, SpaceCloudMigrationOperationId::from_uuid),
                id(1002, SpaceConfigOperationId::from_uuid),
                OperationIntentFingerprint::from_bytes([41; 32]),
                OperationIntentFingerprint::from_bytes([42; 32]),
            )
            .unwrap(),
            SpaceCreationFingerprint::from_storage(
                id(1000, SpaceCreationOperationId::from_uuid),
                space(),
                owner(),
                primary(),
                valid_config(),
                DeleteMode::Recovery24h,
                cloud_id(),
                storage_id(),
                id(1001, SpaceCloudMigrationOperationId::from_uuid),
                id(1009, SpaceConfigOperationId::from_uuid),
                OperationIntentFingerprint::from_bytes([41; 32]),
                OperationIntentFingerprint::from_bytes([42; 32]),
            )
            .unwrap(),
        ];
        assert_eq!(variants.len(), 11);
        for presented in &variants {
            assert_eq!(
                stored.classify_retry(presented),
                SpaceCreationRetryClassification::Conflict
            );
        }
    }

    #[test]
    fn fingerprint_ignores_authority_snapshot_axes() {
        // Lần xét đầu: chưa sở hữu space nào, hạn mức 1, đích Usable,
        // now = T0. Thử lại exact sau commit: đã sở hữu 1 (chính space
        // này), hạn mức đổi, đích suy giảm, now muộn hơn — fingerprint
        // vẫn exact, không phán xung đột.
        let first_fixture = Fixture::new();
        let first = first_fixture.plan_default();
        assert_eq!(
            first_fixture.cloud.serving_state(),
            CloudServingState::Usable
        );

        let mut retry_fixture = Fixture::new();
        retry_fixture.cloud = cloud_with_health(BrokerHealthConclusion::RefreshFailing);
        assert_eq!(
            retry_fixture.cloud.serving_state(),
            CloudServingState::UsableDegraded
        );
        let mut retry_request = request();
        retry_request.owned_spaces = 1;
        retry_request.max_owned_spaces = 2;
        retry_request.now = at(3600);
        // Chính sách sổ space không phải trục ý định; fingerprint genesis
        // mờ giữ nguyên.
        retry_request
            .space_operation_ledger_policy
            .max_tracked_entries = 200;
        let retry = retry_fixture.plan(retry_request).unwrap();
        assert_eq!(first.fingerprint(), retry.fingerprint());
        assert_eq!(
            first.fingerprint().classify_retry(retry.fingerprint()),
            SpaceCreationRetryClassification::ExactRetry
        );
    }

    #[test]
    fn structural_checks_first_in_fixed_order() {
        // Mọi lỗi sau đều có mặt: hạn mức 0 thắng audit policy 0, va
        // UUID thao tác và lệch thẩm quyền.
        let mut fixture = Fixture::new();
        fixture.registry = AccountDeviceRegistry::create(other(), primary(), at(-1000));
        let mut req = request();
        req.max_owned_spaces = 0;
        req.audit_policy.max_tracked_entries = 0;
        req.storage_operation_id = id(1000, SpaceCloudMigrationOperationId::from_uuid);
        assert_eq!(
            fixture.plan(req).unwrap_err(),
            SpaceCreationError::InvalidOwnedSpaceLimit
        );

        // Audit policy thắng va UUID + lệch thẩm quyền.
        let mut req = request();
        req.audit_policy.max_tracked_entries = 0;
        req.config_operation_id = id(1000, SpaceConfigOperationId::from_uuid);
        assert_eq!(
            fixture.plan(req).unwrap_err(),
            SpaceCreationError::InvalidAuditPolicy
        );

        // Va UUID thắng lệch thẩm quyền/tài khoản đóng/thiết bị phụ/
        // vượt hạn mức.
        let mut fixture = Fixture::new();
        fixture.registry = registry_with_secondary();
        fixture.closure = closed_closure();
        let mut req = request();
        req.device_id = secondary();
        req.owned_spaces = 1;
        req.config_operation_id = id(1001, SpaceConfigOperationId::from_uuid);
        assert_eq!(
            fixture.plan(req).unwrap_err(),
            SpaceCreationError::OperationIdCollision
        );
    }

    #[test]
    fn operation_uuid_collisions_pairwise() {
        let fixture = Fixture::new();
        // operation == storage
        let mut req = request();
        req.storage_operation_id = id(1000, SpaceCloudMigrationOperationId::from_uuid);
        assert_eq!(
            fixture.plan(req).unwrap_err(),
            SpaceCreationError::OperationIdCollision
        );
        // operation == config
        let mut req = request();
        req.config_operation_id = id(1000, SpaceConfigOperationId::from_uuid);
        assert_eq!(
            fixture.plan(req).unwrap_err(),
            SpaceCreationError::OperationIdCollision
        );
        // storage == config
        let mut req = request();
        req.config_operation_id = id(1001, SpaceConfigOperationId::from_uuid);
        assert_eq!(
            fixture.plan(req).unwrap_err(),
            SpaceCreationError::OperationIdCollision
        );
    }

    #[test]
    fn authority_binding_each_aggregate_and_order() {
        // Từng aggregate lệch chủ đều bị chặn, đúng thứ tự sổ thiết bị
        // → đóng tài khoản → đổi email → kết nối cloud.
        let mut fixture = Fixture::new();
        fixture.registry = AccountDeviceRegistry::create(other(), primary(), at(-1000));
        fixture.closure = AccountClosure::create(other(), at(-1000));
        fixture.email_change = AccountEmailChange::create(other(), current_email(), at(-1000));
        fixture.cloud =
            cloud_connection_for(other(), primary(), CloudProvider::GoogleDrive).unwrap();
        assert_eq!(
            fixture.plan(request()).unwrap_err(),
            SpaceCreationError::DeviceRegistryAuthorityMismatch
        );

        fixture.registry = AccountDeviceRegistry::create(owner(), primary(), at(-1000));
        assert_eq!(
            fixture.plan(request()).unwrap_err(),
            SpaceCreationError::AccountClosureAuthorityMismatch
        );

        fixture.closure = AccountClosure::create(owner(), at(-1000));
        assert_eq!(
            fixture.plan(request()).unwrap_err(),
            SpaceCreationError::EmailChangeAuthorityMismatch
        );

        fixture.email_change = AccountEmailChange::create(owner(), current_email(), at(-1000));
        // Đích cloud của chủ khác: chặn ở gắn kết thẩm quyền, trước
        // thiết bị phụ/vượt hạn mức, lỗi generic không lộ tồn tại.
        let mut req = request();
        req.owned_spaces = 1;
        let error = fixture.plan(req).unwrap_err();
        assert_eq!(error, SpaceCreationError::CloudConnectionAuthorityMismatch);
        assert_eq!(error.public_code(), "space.creation_not_available");
    }

    #[test]
    fn closed_account_rejected_before_device_and_quota() {
        let mut fixture = Fixture::new();
        fixture.registry = registry_with_secondary();
        fixture.closure = closed_closure();
        assert_eq!(fixture.closure.account_state(), AccountState::Inactive);
        let mut req = request();
        req.device_id = secondary();
        req.owned_spaces = 1;
        assert_eq!(
            fixture.plan(req).unwrap_err(),
            SpaceCreationError::AccountNotActive
        );
    }

    #[test]
    fn pending_email_change_without_old_email_still_creates() {
        // Danh sách hẹp FR-02b không gồm tạo space (chờ Smith thống
        // nhất AC-47): đang chờ đổi email mất email cũ vẫn tạo được.
        let mut fixture = Fixture::new();
        fixture.email_change = pending_email_change();
        assert_eq!(
            fixture.email_change.restriction(),
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Known(Some(primary())),
            }
        );
        let bundle = fixture.plan_default();
        assert_genesis_exact(&bundle);
    }

    #[test]
    fn device_must_be_trusted_primary_all_states() {
        // Máy chính tin cậy: qua (đường thành công exact ở trên).
        let fixture = Fixture::new();
        assert_eq!(
            fixture.registry.trust_state(Some(primary())),
            DeviceTrustState::TrustedPrimary
        );
        // Phiên chỉ-OTP/máy lạ không có device_id là Untrusted trong
        // sổ; yêu cầu tạo luôn mang device_id tường minh nên nhánh
        // Untrusted không trình được qua `trust_state(Some(..))` —
        // thiết bị lạ trình vào là Unknown và bị chặn như dưới.
        assert_eq!(
            fixture.registry.trust_state(None),
            DeviceTrustState::Untrusted
        );
        let mut req = request();
        req.device_id = stranger_device();
        req.owned_spaces = 1;
        assert_eq!(
            fixture.registry.trust_state(Some(stranger_device())),
            DeviceTrustState::Unknown
        );
        assert_eq!(
            fixture.plan(req).unwrap_err(),
            SpaceCreationError::DeviceNotTrustedPrimary
        );

        // Thiết bị phụ tin cậy: chặn, trước vượt hạn mức.
        let mut fixture = Fixture::new();
        fixture.registry = registry_with_secondary();
        assert_eq!(
            fixture.registry.trust_state(Some(secondary())),
            DeviceTrustState::TrustedSecondary
        );
        let mut req = request();
        req.device_id = secondary();
        req.owned_spaces = 1;
        assert_eq!(
            fixture.plan(req).unwrap_err(),
            SpaceCreationError::DeviceNotTrustedPrimary
        );

        // Thiết bị phụ đã thu hồi: chặn.
        revoke_device(&mut fixture.registry, primary(), secondary(), 2001);
        assert_eq!(
            fixture.registry.trust_state(Some(secondary())),
            DeviceTrustState::Revoked
        );
        let mut req = request();
        req.device_id = secondary();
        assert_eq!(
            fixture.plan(req).unwrap_err(),
            SpaceCreationError::DeviceNotTrustedPrimary
        );

        // Máy chính đã thu hồi (con trỏ vẫn trỏ nó, không tự nâng phụ):
        // chặn cả khi trình đúng device_id máy chính cũ.
        let mut fixture = Fixture::new();
        fixture.registry = registry_with_secondary();
        revoke_device(&mut fixture.registry, secondary(), primary(), 2002);
        assert_eq!(
            fixture.registry.trust_state(Some(primary())),
            DeviceTrustState::Revoked
        );
        assert_eq!(
            fixture.plan(request()).unwrap_err(),
            SpaceCreationError::DeviceNotTrustedPrimary
        );
    }

    #[test]
    fn owned_space_limit_boundary_and_public_code() {
        let fixture = Fixture::new();
        // Vừa đúng dưới hạn mức: qua. Đúng hạn mức/vượt một: chặn với
        // mã công khai phân biệt duy nhất.
        let mut req = request();
        req.owned_spaces = 0;
        req.max_owned_spaces = 1;
        assert!(fixture.plan(req).is_ok());

        for (owned, max) in [(1, 1), (2, 1), (u32::MAX, u32::MAX)] {
            let mut req = request();
            req.owned_spaces = owned;
            req.max_owned_spaces = max;
            let error = fixture.plan(req).unwrap_err();
            assert_eq!(error, SpaceCreationError::OwnedSpaceLimitReached);
            assert_eq!(error.public_code(), "space.owned_limit_reached");
        }

        let mut req = request();
        req.owned_spaces = 1;
        req.max_owned_spaces = 2;
        assert!(fixture.plan(req).is_ok());

        let mut req = request();
        req.owned_spaces = u32::MAX - 1;
        req.max_owned_spaces = u32::MAX;
        assert!(fixture.plan(req).is_ok());

        // Vượt hạn mức thắng cấu hình hỏng + đích khóa (thứ tự cố định).
        let mut fixture = Fixture::new();
        fixture.cloud = cloud_with_health(BrokerHealthConclusion::AuthorizationRevoked);
        let mut req = request();
        req.owned_spaces = 1;
        req.config = SpaceConfig::from_storage(
            MemberPermissions {
                can_view: true,
                can_add: true,
                can_delete_own_items: true,
                can_delete_space: false,
            },
            AccessMode::TimeLimited,
            None,
            true,
            false,
            UnknownDevicePolicy::Block,
        );
        assert_eq!(
            fixture.plan(req).unwrap_err(),
            SpaceCreationError::OwnedSpaceLimitReached
        );
    }

    #[test]
    fn invalid_configuration_and_deadline_overflow_rejected() {
        let fixture = Fixture::new();
        let permissions = MemberPermissions {
            can_view: true,
            can_add: true,
            can_delete_own_items: true,
            can_delete_space: false,
        };
        // Giới hạn thời gian mà không có thời hạn.
        let mut req = request();
        req.config = SpaceConfig::from_storage(
            permissions,
            AccessMode::TimeLimited,
            None,
            true,
            false,
            UnknownDevicePolicy::Block,
        );
        assert_eq!(
            fixture.plan(req).unwrap_err(),
            SpaceCreationError::InvalidConfiguration
        );
        // Thời hạn không dương dựng từ lưu trữ chưa kiểm.
        for duration in [0, -1] {
            let mut req = request();
            req.config = SpaceConfig::from_storage(
                permissions,
                AccessMode::Free,
                Some(SpaceExpiry::from_storage(
                    duration,
                    ExpiryStart::FromJoin,
                    ExpiryBehavior::CeaseAccess,
                )),
                true,
                false,
                UnknownDevicePolicy::Block,
            );
            assert_eq!(
                fixture.plan(req).unwrap_err(),
                SpaceCreationError::InvalidConfiguration
            );
        }
        // Đếm từ lúc tạo mà deadline tràn: chặn tại genesis, không lọt
        // xuống lời mời/lease.
        let mut req = request();
        req.config = SpaceConfig::new(
            permissions,
            AccessMode::TimeLimited,
            Some(
                SpaceExpiry::new(
                    i64::MAX,
                    ExpiryStart::FromCreation,
                    ExpiryBehavior::DeleteSpace,
                )
                .unwrap(),
            ),
            true,
            false,
            UnknownDevicePolicy::Block,
        )
        .unwrap();
        assert_eq!(
            fixture.plan(req).unwrap_err(),
            SpaceCreationError::ConfigurationOverflow
        );
        // Đếm từ lúc tham gia chưa có deadline tại genesis: cùng độ
        // dài cực trị vẫn tạo được, deadline xét khi tham gia.
        let mut req = request();
        req.config = SpaceConfig::new(
            permissions,
            AccessMode::TimeLimited,
            Some(
                SpaceExpiry::new(i64::MAX, ExpiryStart::FromJoin, ExpiryBehavior::DeleteSpace)
                    .unwrap(),
            ),
            true,
            false,
            UnknownDevicePolicy::Block,
        )
        .unwrap();
        assert!(fixture.plan(req).is_ok());

        // Cấu hình hỏng thắng đích khóa (dựng bundle theo thứ tự).
        let mut fixture = Fixture::new();
        fixture.cloud = cloud_with_health(BrokerHealthConclusion::AuthorizationRevoked);
        let mut req = request();
        req.config = SpaceConfig::from_storage(
            permissions,
            AccessMode::TimeLimited,
            None,
            true,
            false,
            UnknownDevicePolicy::Block,
        );
        assert_eq!(
            fixture.plan(req).unwrap_err(),
            SpaceCreationError::InvalidConfiguration
        );
    }

    #[test]
    fn destination_locked_rejected_degraded_allowed() {
        // Mất ủy quyền: LockedCloud, không chọn làm đích ban đầu.
        let mut fixture = Fixture::new();
        fixture.cloud = cloud_with_health(BrokerHealthConclusion::AuthorizationRevoked);
        assert_eq!(
            fixture.cloud.serving_state(),
            CloudServingState::LockedCloud
        );
        let error = fixture.plan(request()).unwrap_err();
        assert_eq!(error, SpaceCreationError::DestinationNotUsable);
        assert_eq!(error.public_code(), "space.creation_not_available");

        // Suy giảm vẫn phục vụ: được chọn theo genesis hiện hành (chờ
        // Smith xác nhận giữ hay siết chỉ Usable).
        let mut fixture = Fixture::new();
        fixture.cloud = cloud_with_health(BrokerHealthConclusion::RefreshFailing);
        assert_eq!(
            fixture.cloud.serving_state(),
            CloudServingState::UsableDegraded
        );
        let bundle = fixture.plan_default();
        assert_eq!(
            bundle.cloud_storage().destination(),
            SpaceCloudDestination::from_ids(cloud_id(), storage_id())
        );
        assert_eq!(bundle.audit_log().last_sequence(), 1);
    }

    #[test]
    fn destination_unknown_provider_cannot_be_presented() {
        // Aggregate kết nối provider Unknown không dựng được qua API
        // công khai (create + rehydrate đều từ chối fail-closed), nên
        // nhánh UnsupportedProvider của genesis đích cloud là phòng
        // thủ không trình được qua kế hoạch; khóa hành vi ở biên dựng
        // aggregate thay vì bịa trạng thái tự khai.
        assert_eq!(
            cloud_connection_for(owner(), primary(), CloudProvider::Unknown).unwrap_err(),
            CloudConnectionError::UnsupportedProvider
        );
    }

    #[test]
    fn explicit_config_variants_and_delete_modes() {
        let fixture = Fixture::new();
        let permissions = MemberPermissions {
            can_view: true,
            can_add: false,
            can_delete_own_items: false,
            can_delete_space: true,
        };
        // Cùng online + xóa ngay + cảnh báo thiết bị lạ.
        let mut req = request();
        req.delete_mode = DeleteMode::Immediate;
        req.config = SpaceConfig::new(
            permissions,
            AccessMode::CoOnline(CoOnlineRequirement::BothInSpace),
            None,
            false,
            true,
            UnknownDevicePolicy::WarnAndAllow,
        )
        .unwrap();
        let bundle = fixture.plan(req).unwrap();
        assert_eq!(bundle.lifecycle().delete_mode(), DeleteMode::Immediate);
        assert_eq!(bundle.fingerprint().delete_mode(), DeleteMode::Immediate);
        assert_eq!(
            bundle.configuration().config().access_mode(),
            AccessMode::CoOnline(CoOnlineRequirement::BothInSpace)
        );

        // Giới hạn thời gian đếm từ lúc tạo, deadline tương lai tính
        // được ngay tại genesis.
        let mut req = request();
        req.config = SpaceConfig::new(
            permissions,
            AccessMode::TimeLimited,
            Some(
                SpaceExpiry::new(
                    7 * 24 * 60 * 60,
                    ExpiryStart::FromCreation,
                    ExpiryBehavior::CeaseAccess,
                )
                .unwrap(),
            ),
            true,
            false,
            UnknownDevicePolicy::Block,
        )
        .unwrap();
        let bundle = fixture.plan(req).unwrap();
        assert_eq!(
            bundle.configuration().expiry_deadline(None).unwrap(),
            Some(at(7 * 24 * 60 * 60))
        );

        // Trần nhật ký đúng 1 vẫn ghi được SpaceCreated sequence 1;
        // trần cực lớn là policy tường minh của tầng gọi.
        for cap in [1, 50_000] {
            let mut req = request();
            req.audit_policy.max_tracked_entries = cap;
            let bundle = fixture.plan(req).unwrap();
            assert_eq!(bundle.audit_log().tracked_count(), 1);
            assert_eq!(bundle.audit_log().policy().max_tracked_entries, cap);
        }
    }

    #[test]
    fn debug_and_public_code_no_oracle() {
        let fixture = Fixture::new();
        let req = request();
        assert_eq!(format!("{req:?}"), "SpaceCreationRequest(..)");
        assert_eq!(
            format!("{:?}", fixture.authority()),
            "SpaceCreationAuthority(..)"
        );
        let bundle = fixture.plan(req).unwrap();
        assert_eq!(format!("{bundle:?}"), "SpaceCreationBundle(..)");
        assert_eq!(
            format!("{:?}", bundle.fingerprint()),
            "SpaceCreationFingerprint(..)"
        );
        assert_eq!(
            format!("{:?}", bundle.effects()[0]),
            "SpaceCreationEffect(..)"
        );
        assert_eq!(
            format!("{:?}", SpaceCreationRetryClassification::ExactRetry),
            "SpaceCreationRetryClassification(..)"
        );
        let parts = bundle.into_parts();
        assert_eq!(format!("{parts:?}"), "SpaceCreationParts(..)");

        // Không định danh nào lọt qua Debug của các kiểu trên.
        for rendered in [
            format!("{:?}", request()),
            format!("{:?}", fixture.authority()),
        ] {
            for raw in [1_u128, 10, 100, 200, 201, 1000, 1001, 1002] {
                assert!(!rendered.contains(&Uuid::from_u128(raw).to_string()));
            }
        }

        let errors = [
            SpaceCreationError::InvalidOwnedSpaceLimit,
            SpaceCreationError::InvalidAuditPolicy,
            SpaceCreationError::OperationIdCollision,
            SpaceCreationError::DeviceRegistryAuthorityMismatch,
            SpaceCreationError::AccountClosureAuthorityMismatch,
            SpaceCreationError::EmailChangeAuthorityMismatch,
            SpaceCreationError::CloudConnectionAuthorityMismatch,
            SpaceCreationError::AccountNotActive,
            SpaceCreationError::DeviceNotTrustedPrimary,
            SpaceCreationError::OwnedSpaceLimitReached,
            SpaceCreationError::InvalidConfiguration,
            SpaceCreationError::ConfigurationOverflow,
            SpaceCreationError::DestinationMismatch,
            SpaceCreationError::UnsupportedDestinationProvider,
            SpaceCreationError::DestinationNotUsable,
            SpaceCreationError::AuditAppendRejected,
            SpaceCreationError::GenesisRejected,
        ];
        for error in errors {
            assert_eq!(format!("{error:?}"), "SpaceCreationError(..)");
            assert_eq!(error.to_string(), "space creation not available");
            let expected = if error == SpaceCreationError::OwnedSpaceLimitReached {
                "space.owned_limit_reached"
            } else {
                "space.creation_not_available"
            };
            assert_eq!(error.public_code(), expected);
        }
    }

    #[test]
    fn integration_invite_consume_and_join_after_genesis() {
        // Bundle genesis không có sẵn thành viên/lời mời: mời, tiêu
        // hao và hoàn tất tham gia đi qua đúng đường FR-05 thường trên
        // chính các aggregate của bundle.
        let fixture = Fixture::new();
        let mut parts = fixture.plan_default().into_parts();
        assert_eq!(parts.membership.current_member(), None);
        assert_eq!(parts.invite_slot.current(), None);

        let invite_id = id(3000, InviteId::from_uuid);
        let attempt = id(3001, JoinAttemptId::from_uuid);
        let context = SpaceJoinContext {
            status: SpaceStatus::DraftOrInvited,
            participant_count: 1,
        };
        let superseded = parts
            .invite_slot
            .issue_new(
                owner(),
                invite_id,
                at(10),
                parts.configuration.invite_deadline_mode().unwrap(),
                context,
                at(10),
            )
            .unwrap();
        assert_eq!(superseded, None);
        assert_eq!(
            parts
                .invite_slot
                .consume_current(
                    candidate(),
                    attempt,
                    JoinEligibility::Eligible,
                    context,
                    at(20)
                )
                .unwrap(),
            ConsumeOutcome::Consumed
        );

        let operation = id(3002, MembershipOperationId::from_uuid);
        let snapshot = LifecycleSnapshot {
            space_id: space(),
            actor: owner(),
            device_id: primary(),
            account: AccountState::Active,
            membership: MembershipState::Active(Role::Owner),
            member_permissions: parts.configuration.config().member_permissions(),
            device: DeviceState::Active(DeviceContext::Primary),
            expected_owner: owner(),
            expected_member: None,
            epoch: Epoch::INITIAL,
            policy_version: PolicyVersion::new(1),
            restriction: AccountRestriction::None,
        };
        let assertion = VerifiedMemberKeyProvisionAssertion::from_server_verification(
            space(),
            owner(),
            primary(),
            candidate(),
            invite_id,
            attempt,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            operation,
            at(20),
            at(320),
        );
        let outcome = parts
            .membership
            .complete_join(
                operation,
                &parts.lifecycle,
                &snapshot,
                candidate(),
                AccountState::Active,
                JoinEligibility::Eligible,
                parts.invite_slot.current().unwrap(),
                id(3003, WatermarkAliasId::from_uuid),
                assertion,
                MembershipPolicy {
                    max_evidence_window_secs: 300,
                },
                at(20),
            )
            .unwrap();
        assert!(matches!(outcome, MembershipOutcome::Joined { .. }));
        let current = parts.membership.current_member().unwrap();
        assert_eq!(current.account, candidate());
        assert_eq!(current.joined_at, at(20));
        assert_eq!(parts.membership.generation(), 2);

        // Hiệu ứng ghi kết cục Accepted + quan sát tham gia vòng đời
        // cùng giao dịch ở tầng gọi; ở đây thực thi đúng hai bước đó.
        parts
            .invite_slot
            .record_current_join_outcome(
                JoinOutcomeRecorder::Owner(owner()),
                JoinOutcome::Accepted,
                at(20),
            )
            .unwrap();
        assert_eq!(
            parts.invite_slot.current().unwrap().state_at(at(20)),
            InviteState::Consumed {
                by: candidate(),
                attempt,
                outcome: JoinOutcome::Accepted,
            }
        );
        parts
            .lifecycle
            .observe_member_joined(
                id(3004, LifecycleOperationId::from_uuid),
                candidate(),
                at(20),
            )
            .unwrap();
        assert_eq!(parts.lifecycle.member(), Some(candidate()));
        assert_eq!(parts.lifecycle.epoch(), Epoch::INITIAL);
        assert_eq!(parts.lifecycle.policy_version(), PolicyVersion::new(2));

        // Đã đủ hai người: phát hành lời mời mới bị chặn ở ngữ cảnh
        // Active/2 người, ô giữ nguyên lời mời đã Accepted.
        assert!(
            parts
                .invite_slot
                .issue_new(
                    owner(),
                    id(3005, InviteId::from_uuid),
                    at(30),
                    parts.configuration.invite_deadline_mode().unwrap(),
                    SpaceJoinContext {
                        status: SpaceStatus::Active,
                        participant_count: 2,
                    },
                    at(30),
                )
                .is_err()
        );
    }

    #[test]
    fn security_poc_corrupt_stored_fingerprint_never_exact_retry() {
        // Hàng sổ khử trùng lặp hỏng/cấu trúc bất khả thi (không bao
        // giờ sinh ra từ `plan_space_creation`): trần nhật ký 0, ba
        // UUID thao tác va nhau từng cặp, cấu hình không nhất quán,
        // thời hạn không dương. Cả hai lớp đều fail-closed như mọi
        // đường rehydrate/from_storage khác: `from_storage` từ chối
        // hàng hỏng ngay khi đọc sổ, và kể cả fingerprint hỏng lọt
        // vào bộ nhớ bằng đường khác (dựng trực tiếp dưới đây, bỏ qua
        // `from_storage`) thì trình lại y hệt các trục hỏng đó vẫn
        // không được phán ExactRetry (tầng gọi sẽ trả space đã tạo
        // trên một hàng sổ không thể tin): phải xung đột generic.
        fn corrupt() -> Vec<SpaceCreationFingerprint> {
            let permissions = MemberPermissions {
                can_view: true,
                can_add: true,
                can_delete_own_items: true,
                can_delete_space: false,
            };
            let invalid_config = SpaceConfig::from_storage(
                permissions,
                AccessMode::TimeLimited,
                None,
                true,
                false,
                UnknownDevicePolicy::Block,
            );
            let zero_duration_config = SpaceConfig::from_storage(
                permissions,
                AccessMode::Free,
                Some(SpaceExpiry::from_storage(
                    0,
                    ExpiryStart::FromJoin,
                    ExpiryBehavior::CeaseAccess,
                )),
                true,
                false,
                UnknownDevicePolicy::Block,
            );
            let negative_duration_config = SpaceConfig::from_storage(
                permissions,
                AccessMode::Free,
                Some(SpaceExpiry::from_storage(
                    -1,
                    ExpiryStart::FromCreation,
                    ExpiryBehavior::DeleteSpace,
                )),
                true,
                false,
                UnknownDevicePolicy::Block,
            );
            // Dựng trực tiếp, cố ý bỏ qua `from_storage`: lớp phân
            // loại phải tự chặn kể cả khi fingerprint hỏng đã ở trong
            // bộ nhớ.
            let make = |config: SpaceConfig,
                        intent_byte: u8,
                        storage_op: u128,
                        config_op: u128|
             -> SpaceCreationFingerprint {
                SpaceCreationFingerprint {
                    config_genesis_fingerprint: OperationIntentFingerprint::from_bytes(
                        [intent_byte; 32],
                    ),
                    storage_genesis_fingerprint: OperationIntentFingerprint::from_bytes([42; 32]),
                    operation_id: id(1000, SpaceCreationOperationId::from_uuid),
                    space_id: space(),
                    owner: owner(),
                    device_id: primary(),
                    config,
                    delete_mode: DeleteMode::Recovery24h,
                    cloud_connection_id: cloud_id(),
                    storage_connection_id: storage_id(),

                    storage_operation_id: id(storage_op, SpaceCloudMigrationOperationId::from_uuid),
                    config_operation_id: id(config_op, SpaceConfigOperationId::from_uuid),
                }
            };
            vec![
                make(valid_config(), 0, 1001, 1002),
                make(valid_config(), 100, 1000, 1002),
                make(valid_config(), 100, 1001, 1000),
                make(valid_config(), 100, 1001, 1001),
                make(invalid_config, 100, 1001, 1002),
                make(zero_duration_config, 100, 1001, 1002),
                make(negative_duration_config, 100, 1001, 1002),
            ]
        }
        let stored = corrupt();
        let presented = corrupt();
        assert_eq!(stored.len(), presented.len());
        for (stored, presented) in stored.iter().zip(presented.iter()) {
            // Lớp 1: đọc sổ từ chối hàng hỏng.
            assert!(
                SpaceCreationFingerprint::from_storage(
                    stored.operation_id(),
                    stored.space_id(),
                    stored.owner(),
                    stored.device_id(),
                    stored.config(),
                    stored.delete_mode(),
                    stored.cloud_connection_id(),
                    stored.storage_connection_id(),
                    stored.storage_operation_id(),
                    stored.config_operation_id(),
                    stored.config_genesis_fingerprint(),
                    stored.storage_genesis_fingerprint(),
                )
                .is_none(),
                "from_storage phải từ chối fingerprint cấu trúc hỏng"
            );
            // Lớp 2: trình lại y hệt trục hỏng vẫn xung đột, cả hai
            // chiều stored/presented.
            assert_eq!(
                stored.classify_retry(presented),
                SpaceCreationRetryClassification::Conflict,
                "fingerprint cấu trúc hỏng không được exact-retry"
            );
            assert_eq!(
                presented.classify_retry(stored),
                SpaceCreationRetryClassification::Conflict,
                "fingerprint cấu trúc hỏng không được exact-retry"
            );
        }
    }

    #[test]
    fn security_poc_owned_limit_oracle_only_after_authority_passes() {
        // Vượt hạn mức sở hữu là mã công khai phân biệt duy nhất, nên
        // nó chỉ được lộ sau khi gắn kết thẩm quyền + tài khoản +
        // thiết bị đã qua: kẻ trình aggregate transplant/tài khoản
        // đóng/thiết bị phụ/lạ kèm trạng thái vượt hạn mức vẫn chỉ
        // nhận mã generic, không dò được hạn mức của chủ.
        let over_limit = |fixture: &Fixture, device: DeviceId| {
            let mut req = request();
            req.device_id = device;
            req.owned_spaces = 1;
            req.max_owned_spaces = 1;
            let error = fixture.plan(req).unwrap_err();
            assert_ne!(error, SpaceCreationError::OwnedSpaceLimitReached);
            assert_eq!(error.public_code(), "space.creation_not_available");
        };

        // Transplant từng aggregate thẩm quyền của chủ khác.
        let mut fixture = Fixture::new();
        fixture.registry = AccountDeviceRegistry::create(other(), primary(), at(-1000));
        over_limit(&fixture, primary());
        let mut fixture = Fixture::new();
        fixture.closure = AccountClosure::create(other(), at(-1000));
        over_limit(&fixture, primary());
        let mut fixture = Fixture::new();
        fixture.email_change = AccountEmailChange::create(other(), current_email(), at(-1000));
        over_limit(&fixture, primary());
        let mut fixture = Fixture::new();
        fixture.cloud =
            cloud_connection_for(other(), primary(), CloudProvider::GoogleDrive).unwrap();
        over_limit(&fixture, primary());

        // Tài khoản đã đóng.
        let mut fixture = Fixture::new();
        fixture.closure = closed_closure();
        over_limit(&fixture, primary());

        // Thiết bị phụ tin cậy và thiết bị lạ.
        let mut fixture = Fixture::new();
        fixture.registry = registry_with_secondary();
        over_limit(&fixture, secondary());
        over_limit(&fixture, stranger_device());

        // Đối chứng: thẩm quyền qua hết thì vượt hạn mức mới lộ mã
        // phân biệt (hành vi đã khóa ở test hạn mức).
        let fixture = Fixture::new();
        let mut req = request();
        req.owned_spaces = 1;
        assert_eq!(
            fixture.plan(req).unwrap_err().public_code(),
            "space.owned_limit_reached"
        );
    }

    #[test]
    fn security_poc_retry_aba_and_config_subaxes_conflict() {
        // A-B-A: trình B xung đột không được ghi đè/xóa dấu A; trình
        // lại A sau đó vẫn exact, B vẫn xung đột (sổ vĩnh viễn của
        // tầng gọi giữ A, domain phân loại thuần theo fingerprint đã
        // lưu). Mọi trục con của cấu hình đều là trục ý định: lệch
        // một quyền/chế độ/thời hạn/cờ/chính sách thiết bị lạ đều
        // xung đột, không nới theo trục con.
        let fixture = Fixture::new();
        let bundle = fixture.plan_default();
        let stored = fingerprint_axes(bundle.fingerprint());
        let presented_a = fingerprint_axes(bundle.fingerprint());

        let permissions = MemberPermissions {
            can_view: true,
            can_add: true,
            can_delete_own_items: true,
            can_delete_space: false,
        };
        let expiry = |duration: i64, start: ExpiryStart, behavior: ExpiryBehavior| {
            SpaceConfig::new(
                permissions,
                AccessMode::TimeLimited,
                Some(SpaceExpiry::new(duration, start, behavior).unwrap()),
                true,
                false,
                UnknownDevicePolicy::Block,
            )
            .unwrap()
        };
        let config_variants = [
            // can_delete_space lật.
            SpaceConfig::new(
                MemberPermissions {
                    can_delete_space: true,
                    ..permissions
                },
                AccessMode::Free,
                None,
                true,
                false,
                UnknownDevicePolicy::Block,
            )
            .unwrap(),
            // Chế độ truy cập đổi.
            SpaceConfig::new(
                permissions,
                AccessMode::CoOnline(CoOnlineRequirement::BothInSpace),
                None,
                true,
                false,
                UnknownDevicePolicy::Block,
            )
            .unwrap(),
            // Thêm thời hạn, và từng trục con của thời hạn.
            expiry(60, ExpiryStart::FromJoin, ExpiryBehavior::CeaseAccess),
            // Watermark tắt / cache bật / thiết bị lạ cảnh báo-cho-qua.
            SpaceConfig::new(
                permissions,
                AccessMode::Free,
                None,
                false,
                false,
                UnknownDevicePolicy::Block,
            )
            .unwrap(),
            SpaceConfig::new(
                permissions,
                AccessMode::Free,
                None,
                true,
                true,
                UnknownDevicePolicy::Block,
            )
            .unwrap(),
            SpaceConfig::new(
                permissions,
                AccessMode::Free,
                None,
                true,
                false,
                UnknownDevicePolicy::WarnAndAllow,
            )
            .unwrap(),
        ];
        for config in config_variants {
            let presented_b = SpaceCreationFingerprint::from_storage(
                stored.operation_id(),
                stored.space_id(),
                stored.owner(),
                stored.device_id(),
                config,
                stored.delete_mode(),
                stored.cloud_connection_id(),
                stored.storage_connection_id(),
                stored.storage_operation_id(),
                stored.config_operation_id(),
                stored.config_genesis_fingerprint(),
                stored.storage_genesis_fingerprint(),
            )
            .unwrap();
            assert_eq!(
                stored.classify_retry(&presented_b),
                SpaceCreationRetryClassification::Conflict
            );
            // Sau xung đột B, A vẫn exact (không bị ghi đè).
            assert_eq!(
                stored.classify_retry(&presented_a),
                SpaceCreationRetryClassification::ExactRetry
            );
        }

        // Trục con thời hạn so với cấu hình đã lưu có thời hạn.
        let stored_expiry = SpaceCreationFingerprint::from_storage(
            stored.operation_id(),
            stored.space_id(),
            stored.owner(),
            stored.device_id(),
            expiry(60, ExpiryStart::FromJoin, ExpiryBehavior::CeaseAccess),
            stored.delete_mode(),
            stored.cloud_connection_id(),
            stored.storage_connection_id(),
            stored.storage_operation_id(),
            stored.config_operation_id(),
            stored.config_genesis_fingerprint(),
            stored.storage_genesis_fingerprint(),
        )
        .unwrap();
        for config in [
            expiry(61, ExpiryStart::FromJoin, ExpiryBehavior::CeaseAccess),
            expiry(60, ExpiryStart::FromCreation, ExpiryBehavior::CeaseAccess),
            expiry(60, ExpiryStart::FromJoin, ExpiryBehavior::DeleteSpace),
        ] {
            let presented = SpaceCreationFingerprint::from_storage(
                stored.operation_id(),
                stored.space_id(),
                stored.owner(),
                stored.device_id(),
                config,
                stored.delete_mode(),
                stored.cloud_connection_id(),
                stored.storage_connection_id(),
                stored.storage_operation_id(),
                stored.config_operation_id(),
                stored.config_genesis_fingerprint(),
                stored.storage_genesis_fingerprint(),
            )
            .unwrap();
            assert_eq!(
                stored_expiry.classify_retry(&presented),
                SpaceCreationRetryClassification::Conflict
            );
        }
    }

    #[test]
    fn security_poc_forged_genesis_records_rejected_on_rehydrate() {
        // Bundle genesis giả mạo ở tầng bản ghi (thành viên sẵn,
        // epoch/policy sai, thành viên trong membership, lời mời
        // transplant từ space khác, entry đầu không phải
        // SpaceCreated) đều bị rehydrate với hàng rào genesis độc
        // lập từ chối; không "sửa" thành bundle tạo xong.
        use crate::lifecycle::SpaceLifecycleRecord;
        use crate::membership::{CurrentMember, SpaceMembershipRecord};
        use crate::space_audit_log::{SpaceAuditEntry, SpaceAuditLogRecord};
        use crate::space_config::ChangedFields;

        let fixture = Fixture::new();
        let parts = fixture.plan_default().into_parts();
        let genesis_fence = ExpectedLifecycleBinding {
            space_id: space(),
            owner: owner(),
            member: None,
            epoch: Epoch::INITIAL,
            policy_version: PolicyVersion::new(1),
        };
        let lifecycle_record =
            |member: Option<AccountId>, epoch: Epoch, policy_version: PolicyVersion| {
                let record = parts.lifecycle.to_record();
                SpaceLifecycleRecord::from_storage(
                    record.space_id(),
                    record.owner(),
                    member,
                    record.delete_mode(),
                    record.phase(),
                    record.security_lock(),
                    record.cloud_quota_policy_lock(),
                    record.over_limit(),
                    record.expired_awaiting_extension(),
                    epoch,
                    policy_version,
                    record.generation(),
                    record.last_event_at(),
                    record.last_operation(),
                    record.pending_source_deletion(),
                    record.last_source_deletion_confirmed(),
                    Vec::new(),
                    record.provider_failure(),
                )
            };
        for forged in [
            lifecycle_record(Some(candidate()), Epoch::INITIAL, PolicyVersion::new(1)),
            lifecycle_record(None, Epoch::from_raw(2).unwrap(), PolicyVersion::new(1)),
            lifecycle_record(None, Epoch::INITIAL, PolicyVersion::new(2)),
        ] {
            assert!(SpaceLifecycle::rehydrate(forged, &genesis_fence, at(0)).is_err());
        }

        // Membership genesis mang sẵn thành viên chưa qua lời mời.
        let forged_membership = SpaceMembershipRecord::from_storage(
            space(),
            Some(CurrentMember {
                account: candidate(),
                joined_at: at(0),
                alias: id(4000, WatermarkAliasId::from_uuid),
                invite_id: id(4001, InviteId::from_uuid),
                join_attempt_id: id(4002, JoinAttemptId::from_uuid),
            }),
            None,
            1,
            at(0),
            None,
        );
        assert!(
            SpaceMembership::rehydrate(
                forged_membership,
                &ExpectedMembershipBinding {
                    space_id: space(),
                    owner: owner(),
                    current_member: None,
                    epoch: Epoch::INITIAL,
                    policy_version: PolicyVersion::new(1),
                },
            )
            .is_err()
        );

        // Lời mời đang hiệu lực transplant từ ô của space/chủ khác.
        let mut other_slot = SpaceInviteSlot::new(id(101, SpaceId::from_uuid), other());
        other_slot
            .issue_new(
                other(),
                id(4003, InviteId::from_uuid),
                at(0),
                parts.configuration.invite_deadline_mode().unwrap(),
                SpaceJoinContext {
                    status: SpaceStatus::DraftOrInvited,
                    participant_count: 1,
                },
                at(0),
            )
            .unwrap();
        let transplanted = other_slot.current().unwrap().to_record();
        assert!(SpaceInviteSlot::from_record(space(), owner(), Some(transplanted)).is_err());

        // Sổ nhật ký entry đầu không phải SpaceCreated.
        let audit_record = parts.audit_log.to_record();
        let first = &audit_record.entries()[0];
        let forged_audit = SpaceAuditLogRecord::from_storage(
            audit_record.space_id(),
            audit_record.policy(),
            audit_record.phase(),
            vec![SpaceAuditEntry {
                sequence: 1,
                source: first.source,
                kind: SpaceAuditKind::Config(SpaceConfigAuditKind::ConfigurationChanged {
                    changed_fields: ChangedFields::MEMBER_PERMISSIONS,
                }),
                actor: first.actor,
                item_id: None,
                recovery_deadline: None,
                occurred_at: first.occurred_at,
            }],
            audit_record.first_sequence(),
            audit_record.last_sequence(),
            audit_record.purged_count(),
            audit_record.created_at(),
            audit_record.last_occurred_at(),
            audit_record.generation(),
            None,
        );
        assert!(
            SpaceAuditLog::rehydrate(
                forged_audit,
                ExpectedSpaceAuditLogBinding {
                    space_id: space(),
                    policy: SpaceAuditLogPolicy {
                        max_tracked_entries: 100,
                    },
                },
                at(0),
            )
            .is_err()
        );
    }

    #[test]
    fn security_poc_recheck_corrupt_variants_asymmetric_and_valid_extremes() {
        // Recheck độc lập sau sửa BLOCK, biến thể ngoài PoC cũ:
        // hỏng kết hợp (opaque zero + va UUID + config hỏng cùng lúc),
        // duration cực trị âm, mọi cặp va UUID kể cả cả ba bằng
        // nhau, và bất đối xứng stored/presented (một phía hỏng, một
        // phía hợp lệ) — mọi đường đều `None`/`Conflict` duy nhất,
        // không phân biệt lý do. Đối chứng cực trị hợp lệ (cap
        // 1/`u64::MAX`, duration 1/`i64::MAX` đếm từ tham gia,
        // CoOnline) vẫn exact và plan thật vẫn dựng được.
        let permissions = MemberPermissions {
            can_view: true,
            can_add: true,
            can_delete_own_items: true,
            can_delete_space: false,
        };
        let corrupt_config = |mode: AccessMode, expiry: Option<SpaceExpiry>| {
            SpaceConfig::from_storage(
                permissions,
                mode,
                expiry,
                true,
                false,
                UnknownDevicePolicy::Block,
            )
        };
        let expiry = |duration: i64, start: ExpiryStart, behavior: ExpiryBehavior| {
            Some(SpaceExpiry::from_storage(duration, start, behavior))
        };
        // Dựng trực tiếp bỏ qua `from_storage` như PoC cũ.
        let make = |config: SpaceConfig,
                    intent_byte: u8,
                    operation: u128,
                    storage_op: u128,
                    config_op: u128|
         -> SpaceCreationFingerprint {
            SpaceCreationFingerprint {
                config_genesis_fingerprint: OperationIntentFingerprint::from_bytes(
                    [intent_byte; 32],
                ),
                storage_genesis_fingerprint: OperationIntentFingerprint::from_bytes([42; 32]),
                operation_id: id(operation, SpaceCreationOperationId::from_uuid),
                space_id: space(),
                owner: owner(),
                device_id: primary(),
                config,
                delete_mode: DeleteMode::Recovery24h,
                cloud_connection_id: cloud_id(),
                storage_connection_id: storage_id(),

                storage_operation_id: id(storage_op, SpaceCloudMigrationOperationId::from_uuid),
                config_operation_id: id(config_op, SpaceConfigOperationId::from_uuid),
            }
        };
        let corrupt = vec![
            // Cả ba UUID thao tác bằng nhau; opaque zero kèm va từng cặp.
            make(valid_config(), 100, 1000, 1000, 1000),
            make(valid_config(), 0, 1000, 1000, 1002),
            make(valid_config(), 0, 1000, 1001, 1000),
            make(valid_config(), 0, 1000, 1001, 1001),
            // Hỏng kết hợp mọi trục cấu trúc cùng lúc.
            make(
                corrupt_config(AccessMode::TimeLimited, None),
                0,
                1000,
                1000,
                1000,
            ),
            // Duration cực trị âm / 0 ở mọi mode + mốc + hành vi.
            make(
                corrupt_config(
                    AccessMode::TimeLimited,
                    expiry(
                        i64::MIN,
                        ExpiryStart::FromCreation,
                        ExpiryBehavior::DeleteSpace,
                    ),
                ),
                100,
                1000,
                1001,
                1002,
            ),
            make(
                corrupt_config(
                    AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession),
                    expiry(0, ExpiryStart::FromCreation, ExpiryBehavior::CeaseAccess),
                ),
                100,
                1000,
                1001,
                1002,
            ),
            make(
                corrupt_config(
                    AccessMode::Free,
                    expiry(
                        -i64::MAX,
                        ExpiryStart::FromJoin,
                        ExpiryBehavior::DeleteSpace,
                    ),
                ),
                100,
                1000,
                1001,
                1002,
            ),
        ];
        let valid = make(valid_config(), 100, 1000, 1001, 1002);
        for (index, bad) in corrupt.iter().enumerate() {
            assert!(
                SpaceCreationFingerprint::from_storage(
                    bad.operation_id(),
                    bad.space_id(),
                    bad.owner(),
                    bad.device_id(),
                    bad.config(),
                    bad.delete_mode(),
                    bad.cloud_connection_id(),
                    bad.storage_connection_id(),
                    bad.storage_operation_id(),
                    bad.config_operation_id(),
                    bad.config_genesis_fingerprint(),
                    bad.storage_genesis_fingerprint(),
                )
                .is_none(),
                "biến thể hỏng {index} phải bị from_storage từ chối"
            );
            // Tự trình lại chính nó, và bất đối xứng hai phía.
            assert_eq!(
                bad.classify_retry(bad),
                SpaceCreationRetryClassification::Conflict,
                "biến thể hỏng {index} tự trình lại"
            );
            assert_eq!(
                bad.classify_retry(&valid),
                SpaceCreationRetryClassification::Conflict,
                "stored hỏng {index}, presented hợp lệ"
            );
            assert_eq!(
                valid.classify_retry(bad),
                SpaceCreationRetryClassification::Conflict,
                "stored hợp lệ, presented hỏng {index}"
            );
            // Hỏng khác trục cũng Conflict y hệt: không oracle lý do.
            let other_bad = &corrupt[(index + 1) % corrupt.len()];
            assert_eq!(
                bad.classify_retry(other_bad),
                SpaceCreationRetryClassification::Conflict,
                "hai biến thể hỏng khác nhau {index}"
            );
        }

        // Cực trị hợp lệ: from_storage nhận, exact vẫn qua.
        let valid_config_variant = |mode: AccessMode, expiry: Option<SpaceExpiry>| {
            SpaceConfig::new(
                permissions,
                mode,
                expiry,
                true,
                false,
                UnknownDevicePolicy::Block,
            )
            .unwrap()
        };
        let valid_extremes = [
            make(valid_config(), 1, 1000, 1001, 1002),
            make(valid_config(), u8::MAX, 1000, 1001, 1002),
            make(valid_config(), u8::MAX - 1, 1000, 1001, 1002),
            make(
                valid_config_variant(
                    AccessMode::TimeLimited,
                    Some(
                        SpaceExpiry::new(1, ExpiryStart::FromCreation, ExpiryBehavior::DeleteSpace)
                            .unwrap(),
                    ),
                ),
                100,
                1000,
                1001,
                1002,
            ),
            make(
                valid_config_variant(
                    AccessMode::TimeLimited,
                    Some(
                        SpaceExpiry::new(
                            i64::MAX,
                            ExpiryStart::FromJoin,
                            ExpiryBehavior::CeaseAccess,
                        )
                        .unwrap(),
                    ),
                ),
                100,
                1000,
                1001,
                1002,
            ),
            make(
                valid_config_variant(
                    AccessMode::CoOnline(CoOnlineRequirement::BothAppsOnline),
                    None,
                ),
                100,
                1000,
                1001,
                1002,
            ),
        ];
        for (index, good) in valid_extremes.iter().enumerate() {
            let stored = SpaceCreationFingerprint::from_storage(
                good.operation_id(),
                good.space_id(),
                good.owner(),
                good.device_id(),
                good.config(),
                good.delete_mode(),
                good.cloud_connection_id(),
                good.storage_connection_id(),
                good.storage_operation_id(),
                good.config_operation_id(),
                good.config_genesis_fingerprint(),
                good.storage_genesis_fingerprint(),
            )
            .unwrap_or_else(|| panic!("cực trị hợp lệ {index} phải được nhận"));
            assert_eq!(
                stored.classify_retry(good),
                SpaceCreationRetryClassification::ExactRetry,
                "cực trị hợp lệ {index} exact"
            );
        }

        // Plan thật ở cap cực trị: bundle dựng được, fingerprint
        // round-trip qua from_storage vẫn exact.
        for cap in [1, 50_000] {
            let fixture = Fixture::new();
            let mut req = request();
            req.audit_policy.max_tracked_entries = cap;
            let bundle = fixture.plan(req).unwrap();
            assert_eq!(bundle.audit_log().tracked_count(), 1);
            assert_eq!(
                fingerprint_axes(bundle.fingerprint()).classify_retry(bundle.fingerprint()),
                SpaceCreationRetryClassification::ExactRetry
            );
        }

        // Các trục genesis này nay đã khóa trong genesis_exact của
        // plan (lifecycle last_source_deletion_confirmed/
        // provider_failure None, cloud last_operation fingerprint +
        // recorded_at exact, audit last_operation Append exact);
        // assert dưới là regression guard giá trị genesis kỳ vọng.
        let fixture = Fixture::new();
        let bundle = fixture.plan_default();
        let lifecycle_record = bundle.lifecycle().to_record();
        assert_eq!(lifecycle_record.last_source_deletion_confirmed(), None);
        assert_eq!(lifecycle_record.provider_failure(), None);
        assert_eq!(
            bundle.lifecycle().effective_status(),
            Some(SpaceStatus::DraftOrInvited)
        );
        let cloud_last = bundle.cloud_storage().last_operation();
        assert_eq!(cloud_last.recorded_at, at(0));
        assert_eq!(
            cloud_last.fingerprint,
            crate::space_cloud_migration::SpaceCloudMigrationOperationFingerprint {
                kind: crate::space_cloud_migration::SpaceCloudMigrationFingerprintKind::Genesis {
                    owner: owner(),
                    destination: SpaceCloudDestination::from_ids(cloud_id(), storage_id()),
                    provider: CloudProvider::GoogleDrive,
                    provider_account_ref: provider_ref(),
                    oauth_scope_binding: scope(),
                    serving: CloudServingState::Usable,
                },
                base_generation: 0,
                resulting_generation: 1,
                resulting_phase: SpaceCloudMigrationPhase::Idle,
                resulting_destination: SpaceCloudDestination::from_ids(cloud_id(), storage_id()),
                resulting_copied_objects: 0,
                resulting_copied_bytes: 0,
            }
        );
        assert_eq!(
            bundle.audit_log().to_record().last_operation(),
            Some(
                &crate::space_audit_log::SpaceAuditOperationFingerprint::Append {
                    source: SpaceAuditSource::Config(id(1002, SpaceConfigOperationId::from_uuid)),
                    kind: SpaceAuditKind::Config(SpaceConfigAuditKind::SpaceCreated),
                    actor: SpaceAuditActor::Account(owner()),
                    item_id: None,
                    recovery_deadline: None,
                    occurred_at: at(0),
                    sequence: 1,
                    resulting_generation: 2,
                }
            )
        );
    }

    #[test]
    fn qa_owned_limit_audit_cap_boundary_table() {
        // QA biên độc lập: owned = max-1 qua, owned = max/max+1 chặn,
        // max = 0 là lỗi cấu trúc (không phải lỗi hạn mức công khai)
        // kể cả owned cực trị; trần nhật ký 1/2/cực trị đều ghi được
        // đúng một entry genesis và khớp fingerprint.
        let fixture = Fixture::new();
        for (owned, max) in [
            (0, 1),
            (0, u32::MAX),
            (1, 2),
            (u32::MAX - 2, u32::MAX - 1),
            (u32::MAX - 1, u32::MAX),
        ] {
            let mut req = request();
            req.owned_spaces = owned;
            req.max_owned_spaces = max;
            assert!(
                fixture.plan(req).is_ok(),
                "owned={owned} max={max} phải qua"
            );
        }
        for (owned, max) in [
            (1, 1),
            (2, 1),
            (u32::MAX - 1, u32::MAX - 1),
            (u32::MAX, u32::MAX),
            (u32::MAX, 1),
        ] {
            let mut req = request();
            req.owned_spaces = owned;
            req.max_owned_spaces = max;
            let error = fixture.plan(req).unwrap_err();
            assert_eq!(
                error,
                SpaceCreationError::OwnedSpaceLimitReached,
                "owned={owned} max={max}"
            );
            assert_eq!(error.public_code(), "space.owned_limit_reached");
        }
        for owned in [0, 1, u32::MAX] {
            let mut req = request();
            req.owned_spaces = owned;
            req.max_owned_spaces = 0;
            let error = fixture.plan(req).unwrap_err();
            assert_eq!(error, SpaceCreationError::InvalidOwnedSpaceLimit);
            assert_eq!(error.public_code(), "space.creation_not_available");
        }
        for cap in [1, 2, 49_999, 50_000] {
            let mut req = request();
            req.audit_policy.max_tracked_entries = cap;
            let bundle = fixture.plan(req).unwrap();
            assert_eq!(bundle.audit_log().policy().max_tracked_entries, cap);
            assert_eq!(bundle.audit_log().tracked_count(), 1);
            assert_eq!(bundle.audit_log().last_sequence(), 1);
            assert_eq!(
                fingerprint_axes(bundle.fingerprint()).classify_retry(bundle.fingerprint()),
                SpaceCreationRetryClassification::ExactRetry
            );
        }
        // Trần 0 thắng cả vượt hạn mức (cấu trúc trước quota).
        let mut req = request();
        req.owned_spaces = 1;
        req.audit_policy.max_tracked_entries = 0;
        let error = fixture.plan(req).unwrap_err();
        assert_eq!(error, SpaceCreationError::InvalidAuditPolicy);
        assert_eq!(error.public_code(), "space.creation_not_available");
    }

    #[test]
    fn qa_now_extremes_genesis_timestamps_and_rehydrate() {
        // QA: now âm/0/cực trị i64 — mọi aggregate genesis cùng một
        // mốc, fingerprint không chứa now, và bản ghi round-trip qua
        // rehydrate tại đúng mốc tạo (trước mốc tạo thì fail-closed).
        let fixture = Fixture::new();
        let reference = fixture.plan_default();
        for raw_now in [i64::MIN, -1, 0, 1, i64::MAX] {
            let now = UnixSeconds::new(raw_now);
            let mut req = request();
            req.now = now;
            let bundle = fixture.plan(req).unwrap();
            assert_eq!(bundle.lifecycle().last_event_at(), now);
            assert_eq!(bundle.configuration().created_at(), now);
            assert_eq!(bundle.configuration().last_event_at(), now);
            assert_eq!(bundle.membership().last_event_at(), now);
            assert_eq!(bundle.cloud_storage().created_at(), now);
            assert_eq!(bundle.cloud_storage().last_event_at(), now);
            assert_eq!(bundle.cloud_storage().last_operation().recorded_at, now);
            let record = bundle.audit_log().to_record();
            assert_eq!(record.created_at(), now);
            assert_eq!(record.last_occurred_at(), Some(now));
            assert_eq!(record.entries()[0].occurred_at, now);
            assert_eq!(bundle.fingerprint(), reference.fingerprint());
            assert_eq!(
                bundle.effects(),
                [
                    SpaceCreationEffect::AuditEntryRecorded { sequence: 1 },
                    SpaceCreationEffect::SpaceOperationRecorded { sequence: 1 },
                    SpaceCreationEffect::SpaceOperationRecorded { sequence: 2 },
                ]
            );

            let parts = bundle.into_parts();
            let lifecycle = SpaceLifecycle::rehydrate(
                parts.lifecycle.to_record(),
                &ExpectedLifecycleBinding {
                    space_id: space(),
                    owner: owner(),
                    member: None,
                    epoch: Epoch::INITIAL,
                    policy_version: PolicyVersion::new(1),
                },
                now,
            )
            .unwrap();
            assert_eq!(lifecycle.phase(), LifecyclePhase::Open);
            let configuration = SpaceConfiguration::rehydrate(
                parts.configuration.to_record(),
                &ExpectedSpaceConfigurationBinding {
                    space_id: space(),
                    owner: owner(),
                    generation: 1,
                },
                now,
            )
            .unwrap();
            assert_eq!(configuration.created_at(), now);
            assert_eq!(
                SpaceMembership::rehydrate(
                    parts.membership.to_record(),
                    &ExpectedMembershipBinding {
                        space_id: space(),
                        owner: owner(),
                        current_member: None,
                        epoch: Epoch::INITIAL,
                        policy_version: PolicyVersion::new(1),
                    },
                )
                .unwrap()
                .generation(),
                1
            );
            assert_eq!(
                SpaceInviteSlot::from_record(space(), owner(), None).unwrap(),
                parts.invite_slot
            );
            assert_eq!(
                SpaceCloudStorage::rehydrate(
                    parts.cloud_storage.to_record(),
                    &ExpectedSpaceCloudStorageBinding {
                        space_id: space(),
                        owner: owner(),
                        destination: SpaceCloudDestination::from_ids(cloud_id(), storage_id()),
                        generation: 1,
                    },
                    SpaceCloudMigrationPolicy {
                        max_assertion_window_secs: 300,
                    },
                )
                .unwrap()
                .generation(),
                1
            );
            assert_eq!(
                SpaceAuditLog::rehydrate(
                    parts.audit_log.to_record(),
                    ExpectedSpaceAuditLogBinding {
                        space_id: space(),
                        policy: SpaceAuditLogPolicy {
                            max_tracked_entries: 100,
                        },
                    },
                    now,
                )
                .unwrap()
                .last_sequence(),
                1
            );
        }
        // Rehydrate với now trước mốc tạo: fail-closed ở các aggregate
        // mang mốc (không "sửa" thành genesis).
        let parts = fixture.plan_default().into_parts();
        assert!(
            SpaceLifecycle::rehydrate(
                parts.lifecycle.to_record(),
                &ExpectedLifecycleBinding {
                    space_id: space(),
                    owner: owner(),
                    member: None,
                    epoch: Epoch::INITIAL,
                    policy_version: PolicyVersion::new(1),
                },
                at(-1),
            )
            .is_err()
        );
        assert!(
            SpaceConfiguration::rehydrate(
                parts.configuration.to_record(),
                &ExpectedSpaceConfigurationBinding {
                    space_id: space(),
                    owner: owner(),
                    generation: 1,
                },
                at(-1),
            )
            .is_err()
        );
        assert!(
            SpaceAuditLog::rehydrate(
                parts.audit_log.to_record(),
                ExpectedSpaceAuditLogBinding {
                    space_id: space(),
                    policy: SpaceAuditLogPolicy {
                        max_tracked_entries: 100,
                    },
                },
                at(-1),
            )
            .is_err()
        );
    }

    #[test]
    fn qa_config_matrix_modes_expiry_delete_and_permissions() {
        // QA ma trận đầy đủ: mọi access mode × expiry (None/mốc/hành
        // vi) × delete_mode; chỉ TimeLimited thiếu thời hạn là hỏng.
        // Mọi tổ hợp quyền/cờ/chính sách thiết bị lạ đều giữ nguyên
        // exact trong configuration + fingerprint.
        let fixture = Fixture::new();
        let permissions = MemberPermissions {
            can_view: true,
            can_add: true,
            can_delete_own_items: true,
            can_delete_space: false,
        };
        let modes = [
            AccessMode::Free,
            AccessMode::CoOnline(CoOnlineRequirement::BothAppsOnline),
            AccessMode::CoOnline(CoOnlineRequirement::BothInSpace),
            AccessMode::CoOnline(CoOnlineRequirement::OwnerApprovedSession),
            AccessMode::TimeLimited,
        ];
        let expiries = [
            None,
            Some((ExpiryStart::FromJoin, ExpiryBehavior::CeaseAccess)),
            Some((ExpiryStart::FromJoin, ExpiryBehavior::DeleteSpace)),
            Some((ExpiryStart::FromCreation, ExpiryBehavior::CeaseAccess)),
            Some((ExpiryStart::FromCreation, ExpiryBehavior::DeleteSpace)),
        ];
        for mode in modes {
            for expiry in expiries {
                for delete_mode in [DeleteMode::Immediate, DeleteMode::Recovery24h] {
                    let config = SpaceConfig::from_storage(
                        permissions,
                        mode,
                        expiry.map(|(start, behavior)| {
                            SpaceExpiry::from_storage(3600, start, behavior)
                        }),
                        true,
                        false,
                        UnknownDevicePolicy::Block,
                    );
                    let mut req = request();
                    req.config = config;
                    req.delete_mode = delete_mode;
                    if mode == AccessMode::TimeLimited && expiry.is_none() {
                        assert_eq!(
                            fixture.plan(req).unwrap_err(),
                            SpaceCreationError::InvalidConfiguration
                        );
                        continue;
                    }
                    let bundle = fixture.plan(req).unwrap();
                    assert_eq!(bundle.configuration().config(), config);
                    assert_eq!(bundle.fingerprint().config(), config);
                    assert_eq!(bundle.lifecycle().delete_mode(), delete_mode);
                    assert_eq!(bundle.fingerprint().delete_mode(), delete_mode);
                    let expected_deadline = match expiry {
                        Some((ExpiryStart::FromCreation, _)) => Some(at(3600)),
                        _ => None,
                    };
                    assert_eq!(
                        bundle.configuration().expiry_deadline(None).unwrap(),
                        expected_deadline
                    );
                }
            }
        }
        // Thời hạn không dương hỏng ở mọi mode/mốc/hành vi, cả plan
        // lẫn fingerprint from_storage.
        for mode in modes {
            for start in [ExpiryStart::FromJoin, ExpiryStart::FromCreation] {
                for behavior in [ExpiryBehavior::CeaseAccess, ExpiryBehavior::DeleteSpace] {
                    for duration in [0, -1, i64::MIN] {
                        let config = SpaceConfig::from_storage(
                            permissions,
                            mode,
                            Some(SpaceExpiry::from_storage(duration, start, behavior)),
                            true,
                            false,
                            UnknownDevicePolicy::Block,
                        );
                        let mut req = request();
                        req.config = config;
                        assert_eq!(
                            fixture.plan(req).unwrap_err(),
                            SpaceCreationError::InvalidConfiguration
                        );
                        assert!(
                            SpaceCreationFingerprint::from_storage(
                                id(1000, SpaceCreationOperationId::from_uuid),
                                space(),
                                owner(),
                                primary(),
                                config,
                                DeleteMode::Recovery24h,
                                cloud_id(),
                                storage_id(),
                                id(1001, SpaceCloudMigrationOperationId::from_uuid),
                                id(1002, SpaceConfigOperationId::from_uuid),
                                OperationIntentFingerprint::from_bytes([41; 32]),
                                OperationIntentFingerprint::from_bytes([42; 32]),
                            )
                            .is_none()
                        );
                    }
                }
            }
        }
        // 16 tổ hợp quyền × watermark × cache × chính sách thiết bị lạ.
        for bits in 0_u8..16 {
            for watermark in [false, true] {
                for cache in [false, true] {
                    for policy in [
                        UnknownDevicePolicy::Block,
                        UnknownDevicePolicy::WarnAndAllow,
                    ] {
                        let config = SpaceConfig::new(
                            MemberPermissions {
                                can_view: bits & 1 != 0,
                                can_add: bits & 2 != 0,
                                can_delete_own_items: bits & 4 != 0,
                                can_delete_space: bits & 8 != 0,
                            },
                            AccessMode::Free,
                            None,
                            watermark,
                            cache,
                            policy,
                        )
                        .unwrap();
                        let mut req = request();
                        req.config = config;
                        let bundle = fixture.plan(req).unwrap();
                        assert_eq!(bundle.configuration().config(), config);
                        assert_eq!(bundle.fingerprint().config(), config);
                    }
                }
            }
        }
    }

    #[test]
    fn qa_deadline_overflow_exact_boundary_all_starts_behaviors() {
        // QA: deadline đếm từ lúc tạo đúng biên i64::MAX qua, +1 tràn;
        // đếm từ lúc tham gia chưa có deadline ở genesis nên cùng độ
        // dài cực trị vẫn qua ở mọi mode/hành vi.
        let fixture = Fixture::new();
        let permissions = MemberPermissions {
            can_view: true,
            can_add: true,
            can_delete_own_items: true,
            can_delete_space: false,
        };
        let modes = [
            AccessMode::Free,
            AccessMode::CoOnline(CoOnlineRequirement::BothInSpace),
            AccessMode::TimeLimited,
        ];
        for mode in modes {
            for behavior in [ExpiryBehavior::CeaseAccess, ExpiryBehavior::DeleteSpace] {
                for (raw_now, duration, expected) in [
                    (i64::MAX - 1, 1, Some(i64::MAX)),
                    (i64::MAX, 1, None),
                    (i64::MAX - 3600, 3600, Some(i64::MAX)),
                    (i64::MAX - 3600, 3601, None),
                    (i64::MIN, i64::MAX, Some(-1)),
                    (0, i64::MAX, Some(i64::MAX)),
                    (1, i64::MAX, None),
                    (-1, i64::MAX, Some(i64::MAX - 1)),
                ] {
                    let mut req = request();
                    req.now = UnixSeconds::new(raw_now);
                    req.config = SpaceConfig::new(
                        permissions,
                        mode,
                        Some(
                            SpaceExpiry::new(duration, ExpiryStart::FromCreation, behavior)
                                .unwrap(),
                        ),
                        true,
                        false,
                        UnknownDevicePolicy::Block,
                    )
                    .unwrap();
                    match expected {
                        Some(deadline) => {
                            let bundle = fixture.plan(req).unwrap();
                            assert_eq!(
                                bundle.configuration().expiry_deadline(None).unwrap(),
                                Some(UnixSeconds::new(deadline))
                            );
                        }
                        None => assert_eq!(
                            fixture.plan(req).unwrap_err(),
                            SpaceCreationError::ConfigurationOverflow
                        ),
                    }
                }
                // FromJoin: now cực trị + duration cực trị vẫn genesis
                // được, deadline chỉ xét khi tham gia.
                let mut req = request();
                req.now = UnixSeconds::new(i64::MAX);
                req.config = SpaceConfig::new(
                    permissions,
                    mode,
                    Some(SpaceExpiry::new(i64::MAX, ExpiryStart::FromJoin, behavior).unwrap()),
                    true,
                    false,
                    UnknownDevicePolicy::Block,
                )
                .unwrap();
                let bundle = fixture.plan(req).unwrap();
                assert_eq!(bundle.configuration().expiry_deadline(None).unwrap(), None);
            }
        }
    }

    #[test]
    fn qa_authority_matrix_provider_health_email_device() {
        // QA ma trận thẩm quyền: cả hai provider hợp lệ, mọi kết luận
        // sức khỏe cloud, chờ đổi email kết hợp các lỗi khác, thiết bị
        // phụ hiện diện không chặn máy chính.
        for provider in [CloudProvider::GoogleDrive, CloudProvider::OneDrive] {
            let mut fixture = Fixture::new();
            fixture.cloud = cloud_connection_for(owner(), primary(), provider).unwrap();
            let bundle = fixture.plan_default();
            assert_eq!(
                bundle.cloud_storage().destination(),
                SpaceCloudDestination::from_ids(cloud_id(), storage_id())
            );
            match bundle.cloud_storage().last_operation().fingerprint.kind {
                SpaceCloudMigrationFingerprintKind::Genesis {
                    provider: recorded,
                    serving,
                    ..
                } => {
                    assert_eq!(recorded, provider);
                    assert_eq!(serving, CloudServingState::Usable);
                }
                _ => panic!("genesis fingerprint phải là Genesis"),
            }
        }
        for (conclusion, serving, usable) in [
            (
                BrokerHealthConclusion::Healthy,
                CloudServingState::Usable,
                true,
            ),
            (
                BrokerHealthConclusion::RefreshFailing,
                CloudServingState::UsableDegraded,
                true,
            ),
            (
                BrokerHealthConclusion::AuthorizationRevoked,
                CloudServingState::LockedCloud,
                false,
            ),
            (
                BrokerHealthConclusion::RefreshTokenInvalid,
                CloudServingState::LockedCloud,
                false,
            ),
        ] {
            let mut fixture = Fixture::new();
            fixture.cloud = cloud_with_health(conclusion);
            assert_eq!(fixture.cloud.serving_state(), serving);
            if usable {
                assert!(fixture.plan(request()).is_ok());
            } else {
                let error = fixture.plan(request()).unwrap_err();
                assert_eq!(error, SpaceCreationError::DestinationNotUsable);
                assert_eq!(error.public_code(), "space.creation_not_available");
            }
        }
        // Kết luận Unknown bị aggregate cloud từ chối, trạng thái giữ
        // nguyên Usable và tạo space vẫn đi qua đường thường.
        let mut fixture = Fixture::new();
        let operation = id(2301, crate::ids::CloudConnectionOperationId::from_uuid);
        let generation = fixture.cloud.generation();
        assert!(matches!(
            fixture.cloud.observe_broker_health(
                operation,
                &CloudConnectionSnapshot::new(
                    owner(),
                    AccountState::Active,
                    None,
                    DeviceTrustState::Untrusted,
                    AccountRestriction::None,
                ),
                VerifiedBrokerHealthEvidence::from_server_verification(
                    owner(),
                    cloud_id(),
                    storage_id(),
                    CloudProvider::GoogleDrive,
                    provider_ref(),
                    scope(),
                    operation,
                    generation,
                    BrokerHealthConclusion::Unknown,
                    at(-900),
                    at(-600),
                ),
                CloudConnectionPolicy {
                    max_assertion_window_secs: 300,
                },
                at(-900),
            ),
            Err(CloudConnectionError::UnknownHealthConclusion)
        ));
        assert_eq!(fixture.cloud.serving_state(), CloudServingState::Usable);
        assert!(fixture.plan(request()).is_ok());

        // Chờ đổi email không chặn, nhưng cũng không che lỗi khác:
        // thứ tự tài khoản → thiết bị → hạn mức giữ nguyên.
        let mut fixture = Fixture::new();
        fixture.email_change = pending_email_change();
        fixture.closure = closed_closure();
        assert_eq!(
            fixture.plan(request()).unwrap_err(),
            SpaceCreationError::AccountNotActive
        );
        let mut fixture = Fixture::new();
        fixture.email_change = pending_email_change();
        fixture.registry = registry_with_secondary();
        let mut req = request();
        req.device_id = secondary();
        assert_eq!(
            fixture.plan(req).unwrap_err(),
            SpaceCreationError::DeviceNotTrustedPrimary
        );
        // Máy chính vẫn tạo được khi đã có thiết bị phụ, và sau khi
        // thu hồi thiết bị phụ.
        assert!(fixture.plan(request()).is_ok());
        revoke_device(&mut fixture.registry, primary(), secondary(), 2003);
        assert!(fixture.plan(request()).is_ok());
        let mut fixture = Fixture::new();
        fixture.email_change = pending_email_change();
        let mut req = request();
        req.owned_spaces = 1;
        assert_eq!(
            fixture.plan(req).unwrap_err(),
            SpaceCreationError::OwnedSpaceLimitReached
        );
    }

    #[test]
    fn qa_disconnected_cloud_destination_rejected() {
        // QA: đích cloud đã ngắt bởi chủ (DisconnectedByOwner ->
        // LockedCloud) không chọn làm đích genesis, lỗi generic.
        let mut fixture = Fixture::new();
        let operation = id(2400, crate::ids::CloudConnectionOperationId::from_uuid);
        fixture
            .cloud
            .disconnect(
                operation,
                &CloudConnectionSnapshot::new(
                    owner(),
                    AccountState::Active,
                    Some(primary()),
                    DeviceTrustState::TrustedPrimary,
                    AccountRestriction::None,
                ),
                mint_grant_in_session(
                    owner(),
                    primary(),
                    DeviceTrustState::TrustedPrimary,
                    SensitiveAction::DisconnectCloud {
                        connection: cloud_id(),
                    },
                    2400,
                    AccountRestriction::None,
                    at(-800),
                    Some(presenter_session_binding()),
                ),
                presenter_session_binding(),
                CloudConnectionPolicy {
                    max_assertion_window_secs: 300,
                },
                SensitiveActionPolicy {
                    max_reauthentication_window_secs: 300,
                },
                at(-800),
            )
            .unwrap();
        assert_eq!(
            fixture.cloud.serving_state(),
            CloudServingState::LockedCloud
        );
        let error = fixture.plan(request()).unwrap_err();
        assert_eq!(error, SpaceCreationError::DestinationNotUsable);
        assert_eq!(error.public_code(), "space.creation_not_available");
    }

    #[test]
    fn qa_error_order_full_precedence_chain() {
        // QA chuỗi thứ tự lỗi đầy đủ: mỗi tầng lỗi che mọi tầng sau,
        // mã công khai generic trừ đúng tầng hạn mức.
        let invalid_config = || {
            SpaceConfig::from_storage(
                MemberPermissions {
                    can_view: true,
                    can_add: true,
                    can_delete_own_items: true,
                    can_delete_space: false,
                },
                AccessMode::TimeLimited,
                None,
                true,
                false,
                UnknownDevicePolicy::Block,
            )
        };
        // Gắn kết cloud che đóng tài khoản/thiết bị/hạn mức/cấu hình.
        let mut fixture = Fixture::new();
        fixture.cloud =
            cloud_connection_for(other(), primary(), CloudProvider::GoogleDrive).unwrap();
        fixture.closure = closed_closure();
        fixture.registry = registry_with_secondary();
        let mut req = request();
        req.device_id = secondary();
        req.owned_spaces = 1;
        req.config = invalid_config();
        let error = fixture.plan(req).unwrap_err();
        assert_eq!(error, SpaceCreationError::CloudConnectionAuthorityMismatch);
        assert_eq!(error.public_code(), "space.creation_not_available");
        // Đóng tài khoản che thiết bị/hạn mức/cấu hình/đích khóa.
        let mut fixture = Fixture::new();
        fixture.closure = closed_closure();
        fixture.registry = registry_with_secondary();
        fixture.cloud = cloud_with_health(BrokerHealthConclusion::AuthorizationRevoked);
        let mut req = request();
        req.device_id = secondary();
        req.owned_spaces = 1;
        req.config = invalid_config();
        assert_eq!(
            fixture.plan(req).unwrap_err(),
            SpaceCreationError::AccountNotActive
        );
        // Thiết bị che hạn mức/cấu hình/đích khóa.
        let mut fixture = Fixture::new();
        fixture.registry = registry_with_secondary();
        fixture.cloud = cloud_with_health(BrokerHealthConclusion::AuthorizationRevoked);
        let mut req = request();
        req.device_id = secondary();
        req.owned_spaces = 1;
        req.config = invalid_config();
        assert_eq!(
            fixture.plan(req).unwrap_err(),
            SpaceCreationError::DeviceNotTrustedPrimary
        );
        // Tràn deadline che đích khóa (dựng bundle theo thứ tự).
        let mut req = request();
        req.config = SpaceConfig::new(
            MemberPermissions {
                can_view: true,
                can_add: true,
                can_delete_own_items: true,
                can_delete_space: false,
            },
            AccessMode::TimeLimited,
            Some(
                SpaceExpiry::new(
                    i64::MAX,
                    ExpiryStart::FromCreation,
                    ExpiryBehavior::CeaseAccess,
                )
                .unwrap(),
            ),
            true,
            false,
            UnknownDevicePolicy::Block,
        )
        .unwrap();
        assert_eq!(
            fixture.plan(req).unwrap_err(),
            SpaceCreationError::ConfigurationOverflow
        );
        // Cấu trúc che gắn kết: max 0 + mọi aggregate lệch chủ.
        let mut fixture = Fixture::new();
        fixture.registry = AccountDeviceRegistry::create(other(), primary(), at(-1000));
        fixture.closure = AccountClosure::create(other(), at(-1000));
        fixture.email_change = AccountEmailChange::create(other(), current_email(), at(-1000));
        fixture.cloud =
            cloud_connection_for(other(), primary(), CloudProvider::GoogleDrive).unwrap();
        let mut req = request();
        req.max_owned_spaces = 0;
        req.audit_policy.max_tracked_entries = 0;
        assert_eq!(
            fixture.plan(req).unwrap_err(),
            SpaceCreationError::InvalidOwnedSpaceLimit
        );
    }

    #[test]
    fn qa_fingerprint_getters_extreme_ids_and_permission_subaxes() {
        // QA: getter fingerprint exact từng trục ở UUID cực trị;
        // space_id trùng UUID thao tác (khác không gian định danh)
        // không va khóa; lệch từng bit quyền đều xung đột.
        let stored = SpaceCreationFingerprint::from_storage(
            id(u128::MAX, SpaceCreationOperationId::from_uuid),
            id(u128::MAX - 3, SpaceId::from_uuid),
            id(u128::MAX - 4, AccountId::from_uuid),
            id(u128::MAX - 5, DeviceId::from_uuid),
            valid_config(),
            DeleteMode::Immediate,
            id(u128::MAX - 6, CloudConnectionId::from_uuid),
            id(u128::MAX - 7, StorageConnectionId::from_uuid),
            id(u128::MAX - 1, SpaceCloudMigrationOperationId::from_uuid),
            id(u128::MAX - 2, SpaceConfigOperationId::from_uuid),
            OperationIntentFingerprint::from_bytes([41; 32]),
            OperationIntentFingerprint::from_bytes([42; 32]),
        )
        .unwrap();
        assert_eq!(
            stored.operation_id(),
            id(u128::MAX, SpaceCreationOperationId::from_uuid)
        );
        assert_eq!(stored.space_id(), id(u128::MAX - 3, SpaceId::from_uuid));
        assert_eq!(stored.owner(), id(u128::MAX - 4, AccountId::from_uuid));
        assert_eq!(stored.device_id(), id(u128::MAX - 5, DeviceId::from_uuid));
        assert_eq!(stored.config(), valid_config());
        assert_eq!(stored.delete_mode(), DeleteMode::Immediate);
        assert_eq!(
            stored.cloud_connection_id(),
            id(u128::MAX - 6, CloudConnectionId::from_uuid)
        );
        assert_eq!(
            stored.storage_connection_id(),
            id(u128::MAX - 7, StorageConnectionId::from_uuid)
        );
        assert_eq!(
            stored.config_genesis_fingerprint(),
            OperationIntentFingerprint::from_bytes([41; 32])
        );
        assert_eq!(
            stored.storage_genesis_fingerprint(),
            OperationIntentFingerprint::from_bytes([42; 32])
        );
        assert_eq!(
            stored.storage_operation_id(),
            id(u128::MAX - 1, SpaceCloudMigrationOperationId::from_uuid)
        );
        assert_eq!(
            stored.config_operation_id(),
            id(u128::MAX - 2, SpaceConfigOperationId::from_uuid)
        );
        assert_eq!(
            stored.classify_retry(&fingerprint_axes(&stored)),
            SpaceCreationRetryClassification::ExactRetry
        );

        let fixture = Fixture::new();
        for raw_space in [1000_u128, 1001, 1002] {
            let mut req = request();
            req.space_id = id(raw_space, SpaceId::from_uuid);
            let expected_space = req.space_id;
            let bundle = fixture.plan(req).unwrap();
            assert_eq!(bundle.lifecycle().space_id(), expected_space);
            assert_eq!(bundle.fingerprint().space_id(), expected_space);
            assert_eq!(bundle.audit_log().last_sequence(), 1);
        }

        let base = fixture.plan_default();
        let stored = fingerprint_axes(base.fingerprint());
        let permissions = MemberPermissions {
            can_view: true,
            can_add: true,
            can_delete_own_items: true,
            can_delete_space: false,
        };
        for flipped in [
            MemberPermissions {
                can_view: false,
                ..permissions
            },
            MemberPermissions {
                can_add: false,
                ..permissions
            },
            MemberPermissions {
                can_delete_own_items: false,
                ..permissions
            },
            MemberPermissions {
                can_delete_space: true,
                ..permissions
            },
        ] {
            let presented = SpaceCreationFingerprint::from_storage(
                stored.operation_id(),
                stored.space_id(),
                stored.owner(),
                stored.device_id(),
                SpaceConfig::new(
                    flipped,
                    AccessMode::Free,
                    None,
                    true,
                    false,
                    UnknownDevicePolicy::Block,
                )
                .unwrap(),
                stored.delete_mode(),
                stored.cloud_connection_id(),
                stored.storage_connection_id(),
                stored.storage_operation_id(),
                stored.config_operation_id(),
                stored.config_genesis_fingerprint(),
                stored.storage_genesis_fingerprint(),
            )
            .unwrap();
            assert_eq!(
                stored.classify_retry(&presented),
                SpaceCreationRetryClassification::Conflict
            );
        }
        // Từng biến thể CoOnline lệch nhau cũng xung đột.
        let co_online = |requirement: CoOnlineRequirement| {
            SpaceCreationFingerprint::from_storage(
                stored.operation_id(),
                stored.space_id(),
                stored.owner(),
                stored.device_id(),
                SpaceConfig::new(
                    permissions,
                    AccessMode::CoOnline(requirement),
                    None,
                    true,
                    false,
                    UnknownDevicePolicy::Block,
                )
                .unwrap(),
                stored.delete_mode(),
                stored.cloud_connection_id(),
                stored.storage_connection_id(),
                stored.storage_operation_id(),
                stored.config_operation_id(),
                stored.config_genesis_fingerprint(),
                stored.storage_genesis_fingerprint(),
            )
            .unwrap()
        };
        let variants = [
            co_online(CoOnlineRequirement::BothAppsOnline),
            co_online(CoOnlineRequirement::BothInSpace),
            co_online(CoOnlineRequirement::OwnerApprovedSession),
        ];
        for (index, presented) in variants.iter().enumerate() {
            assert_eq!(
                stored.classify_retry(presented),
                SpaceCreationRetryClassification::Conflict
            );
            assert_eq!(
                presented.classify_retry(&variants[(index + 1) % variants.len()]),
                SpaceCreationRetryClassification::Conflict
            );
            assert_eq!(
                presented.classify_retry(presented),
                SpaceCreationRetryClassification::ExactRetry
            );
        }
    }

    #[test]
    fn qa_into_parts_getters_and_rehydrate_wrong_fences() {
        // QA: getter trước into_parts khớp parts sau tiêu hao; hàng
        // rào rehydrate sai từng trục mang trong bản ghi đều bị chặn.
        let fixture = Fixture::new();
        let bundle = fixture.plan_default();
        let axes = (
            bundle.lifecycle().space_id(),
            bundle.lifecycle().generation(),
            bundle.configuration().generation(),
            bundle.membership().generation(),
            bundle.invite_slot().owner_id(),
            bundle.cloud_storage().generation(),
            bundle.audit_log().generation(),
            bundle.fingerprint().operation_id(),
            bundle.audit_log().policy().max_tracked_entries,
        );
        assert_eq!(
            bundle.effects(),
            [
                SpaceCreationEffect::AuditEntryRecorded { sequence: 1 },
                SpaceCreationEffect::SpaceOperationRecorded { sequence: 1 },
                SpaceCreationEffect::SpaceOperationRecorded { sequence: 2 },
            ]
        );
        let parts = bundle.into_parts();
        assert_eq!(
            (
                parts.lifecycle.space_id(),
                parts.lifecycle.generation(),
                parts.configuration.generation(),
                parts.membership.generation(),
                parts.invite_slot.owner_id(),
                parts.cloud_storage.generation(),
                parts.audit_log.generation(),
                parts.fingerprint.operation_id(),
                parts.audit_log.policy().max_tracked_entries,
            ),
            axes
        );
        assert_eq!(
            parts.effects,
            [
                SpaceCreationEffect::AuditEntryRecorded { sequence: 1 },
                SpaceCreationEffect::SpaceOperationRecorded { sequence: 1 },
                SpaceCreationEffect::SpaceOperationRecorded { sequence: 2 },
            ]
        );
        assert_eq!(parts.invite_slot.current(), None);
        assert_eq!(parts.membership.current_member(), None);

        for fence in [
            ExpectedLifecycleBinding {
                space_id: id(101, SpaceId::from_uuid),
                owner: owner(),
                member: None,
                epoch: Epoch::INITIAL,
                policy_version: PolicyVersion::new(1),
            },
            ExpectedLifecycleBinding {
                space_id: space(),
                owner: other(),
                member: None,
                epoch: Epoch::INITIAL,
                policy_version: PolicyVersion::new(1),
            },
            ExpectedLifecycleBinding {
                space_id: space(),
                owner: owner(),
                member: Some(candidate()),
                epoch: Epoch::INITIAL,
                policy_version: PolicyVersion::new(1),
            },
            ExpectedLifecycleBinding {
                space_id: space(),
                owner: owner(),
                member: None,
                epoch: Epoch::from_raw(2).unwrap(),
                policy_version: PolicyVersion::new(1),
            },
            ExpectedLifecycleBinding {
                space_id: space(),
                owner: owner(),
                member: None,
                epoch: Epoch::INITIAL,
                policy_version: PolicyVersion::new(2),
            },
        ] {
            assert!(SpaceLifecycle::rehydrate(parts.lifecycle.to_record(), &fence, at(0)).is_err());
        }
        for fence in [
            ExpectedSpaceConfigurationBinding {
                space_id: id(101, SpaceId::from_uuid),
                owner: owner(),
                generation: 1,
            },
            ExpectedSpaceConfigurationBinding {
                space_id: space(),
                owner: other(),
                generation: 1,
            },
            ExpectedSpaceConfigurationBinding {
                space_id: space(),
                owner: owner(),
                generation: 0,
            },
            ExpectedSpaceConfigurationBinding {
                space_id: space(),
                owner: owner(),
                generation: 2,
            },
            ExpectedSpaceConfigurationBinding {
                space_id: space(),
                owner: owner(),
                generation: u64::MAX,
            },
        ] {
            assert!(
                SpaceConfiguration::rehydrate(parts.configuration.to_record(), &fence, at(0))
                    .is_err()
            );
        }
        for fence in [
            ExpectedMembershipBinding {
                space_id: id(101, SpaceId::from_uuid),
                owner: owner(),
                current_member: None,
                epoch: Epoch::INITIAL,
                policy_version: PolicyVersion::new(1),
            },
            ExpectedMembershipBinding {
                space_id: space(),
                owner: owner(),
                current_member: Some(candidate()),
                epoch: Epoch::INITIAL,
                policy_version: PolicyVersion::new(1),
            },
            ExpectedMembershipBinding {
                space_id: space(),
                owner: owner(),
                current_member: None,
                epoch: Epoch::INITIAL,
                policy_version: PolicyVersion::new(0),
            },
        ] {
            assert!(SpaceMembership::rehydrate(parts.membership.to_record(), &fence).is_err());
        }
        for fence in [
            ExpectedSpaceCloudStorageBinding {
                space_id: id(101, SpaceId::from_uuid),
                owner: owner(),
                destination: SpaceCloudDestination::from_ids(cloud_id(), storage_id()),
                generation: 1,
            },
            ExpectedSpaceCloudStorageBinding {
                space_id: space(),
                owner: other(),
                destination: SpaceCloudDestination::from_ids(cloud_id(), storage_id()),
                generation: 1,
            },
            ExpectedSpaceCloudStorageBinding {
                space_id: space(),
                owner: owner(),
                destination: SpaceCloudDestination::from_ids(
                    id(210, CloudConnectionId::from_uuid),
                    storage_id(),
                ),
                generation: 1,
            },
            ExpectedSpaceCloudStorageBinding {
                space_id: space(),
                owner: owner(),
                destination: SpaceCloudDestination::from_ids(
                    cloud_id(),
                    id(211, StorageConnectionId::from_uuid),
                ),
                generation: 1,
            },
            ExpectedSpaceCloudStorageBinding {
                space_id: space(),
                owner: owner(),
                destination: SpaceCloudDestination::from_ids(cloud_id(), storage_id()),
                generation: 0,
            },
            ExpectedSpaceCloudStorageBinding {
                space_id: space(),
                owner: owner(),
                destination: SpaceCloudDestination::from_ids(cloud_id(), storage_id()),
                generation: 2,
            },
        ] {
            assert!(
                SpaceCloudStorage::rehydrate(
                    parts.cloud_storage.to_record(),
                    &fence,
                    SpaceCloudMigrationPolicy {
                        max_assertion_window_secs: 300,
                    },
                )
                .is_err()
            );
        }
        for fence in [
            ExpectedSpaceAuditLogBinding {
                space_id: id(101, SpaceId::from_uuid),
                policy: SpaceAuditLogPolicy {
                    max_tracked_entries: 100,
                },
            },
            ExpectedSpaceAuditLogBinding {
                space_id: space(),
                policy: SpaceAuditLogPolicy {
                    max_tracked_entries: 99,
                },
            },
            ExpectedSpaceAuditLogBinding {
                space_id: space(),
                policy: SpaceAuditLogPolicy {
                    max_tracked_entries: 101,
                },
            },
            ExpectedSpaceAuditLogBinding {
                space_id: space(),
                policy: SpaceAuditLogPolicy {
                    max_tracked_entries: 0,
                },
            },
        ] {
            assert!(SpaceAuditLog::rehydrate(parts.audit_log.to_record(), fence, at(0)).is_err());
        }
    }

    #[test]
    fn qa_determinism_fresh_authority_and_invite_after_timed_genesis() {
        // QA xác định trên aggregate thẩm quyền dựng tươi độc lập, và
        // tích hợp mời sau genesis có thời hạn đếm từ lúc tạo / từ
        // lúc tham gia (deadline lời mời bị chặn đúng biên).
        let first = Fixture::new().plan_default();
        let second = Fixture::new().plan_default();
        assert_eq!(first.fingerprint(), second.fingerprint());
        assert_eq!(first.effects(), second.effects());
        assert_eq!(first.invite_slot(), second.invite_slot());
        assert_eq!(
            first.audit_log().to_record().entries(),
            second.audit_log().to_record().entries()
        );
        assert_eq!(
            first.cloud_storage().last_operation().fingerprint,
            second.cloud_storage().last_operation().fingerprint
        );
        assert_eq!(
            first.lifecycle().to_record().generation(),
            second.lifecycle().to_record().generation()
        );

        let permissions = MemberPermissions {
            can_view: true,
            can_add: true,
            can_delete_own_items: true,
            can_delete_space: false,
        };
        let timed = |start: ExpiryStart| {
            let fixture = Fixture::new();
            let mut req = request();
            req.delete_mode = DeleteMode::Immediate;
            req.config = SpaceConfig::new(
                permissions,
                AccessMode::TimeLimited,
                Some(SpaceExpiry::new(3600, start, ExpiryBehavior::DeleteSpace).unwrap()),
                true,
                false,
                UnknownDevicePolicy::Block,
            )
            .unwrap();
            fixture.plan(req).unwrap().into_parts()
        };
        let context = SpaceJoinContext {
            status: SpaceStatus::DraftOrInvited,
            participant_count: 1,
        };
        // Đếm từ lúc tạo: lời mời hết hiệu lực đúng deadline space.
        let mut parts = timed(ExpiryStart::FromCreation);
        assert_eq!(parts.lifecycle.delete_mode(), DeleteMode::Immediate);
        assert_eq!(
            parts.configuration.invite_deadline_mode().unwrap(),
            crate::invite::InviteDeadlineMode::FromCreation {
                space_deadline: at(3600)
            }
        );
        parts
            .invite_slot
            .issue_new(
                owner(),
                id(3100, InviteId::from_uuid),
                at(10),
                parts.configuration.invite_deadline_mode().unwrap(),
                context,
                at(10),
            )
            .unwrap();
        let invite = parts.invite_slot.current().unwrap();
        assert_eq!(invite.expires_at(), at(3600));
        assert_eq!(invite.state_at(at(3599)), InviteState::Active);
        assert_eq!(invite.state_at(at(3600)), InviteState::Expired);
        assert_eq!(
            parts
                .invite_slot
                .consume_current(
                    candidate(),
                    id(3101, JoinAttemptId::from_uuid),
                    JoinEligibility::Eligible,
                    context,
                    at(3599),
                )
                .unwrap(),
            ConsumeOutcome::Consumed
        );
        // Bundle thứ hai y hệt: tiêu hao đúng mốc deadline bị chặn.
        let mut parts = timed(ExpiryStart::FromCreation);
        parts
            .invite_slot
            .issue_new(
                owner(),
                id(3100, InviteId::from_uuid),
                at(10),
                parts.configuration.invite_deadline_mode().unwrap(),
                context,
                at(10),
            )
            .unwrap();
        assert!(
            parts
                .invite_slot
                .consume_current(
                    candidate(),
                    id(3101, JoinAttemptId::from_uuid),
                    JoinEligibility::Eligible,
                    context,
                    at(3600),
                )
                .is_err()
        );
        // Đếm từ lúc tham gia: lời mời chỉ chịu TTL 72 giờ của nó.
        let mut parts = timed(ExpiryStart::FromJoin);
        assert_eq!(
            parts.configuration.invite_deadline_mode().unwrap(),
            crate::invite::InviteDeadlineMode::FromJoin
        );
        parts
            .invite_slot
            .issue_new(
                owner(),
                id(3102, InviteId::from_uuid),
                at(10),
                parts.configuration.invite_deadline_mode().unwrap(),
                context,
                at(10),
            )
            .unwrap();
        let invite = parts.invite_slot.current().unwrap();
        assert_eq!(invite.expires_at(), at(10 + 72 * 60 * 60));
        assert_eq!(invite.state_at(at(3600)), InviteState::Active);
    }

    #[test]
    fn qa_space_creation_structural_precedence_ledger_cap_and_retry_axes() {
        use crate::space_operation_ledger::{
            LifecycleSpaceOperationKind, LifecycleSpaceRecordedOutcome, SpaceOperationKind,
            SpaceOperationLedgerError, SpaceOperationRecordedOutcome,
            VerifiedSpaceOperationRecordAssertion,
        };
        // Thứ tự cấu trúc đầy đủ: hạn mức -> audit policy -> chính
        // sách sổ space -> fingerprint genesis -> va UUID ba phía.
        let fixture = Fixture::new();
        type QaCase = (fn(&mut SpaceCreationRequest), SpaceCreationError);
        let cases: Vec<QaCase> = vec![
            (
                |req| {
                    req.max_owned_spaces = 0;
                    req.audit_policy.max_tracked_entries = 0;
                    req.space_operation_ledger_policy.max_tracked_entries = 1;
                    req.config_genesis_fingerprint =
                        OperationIntentFingerprint::from_bytes([0; 32]);
                    req.config_operation_id = id(1000, SpaceConfigOperationId::from_uuid);
                },
                SpaceCreationError::InvalidOwnedSpaceLimit,
            ),
            (
                |req| {
                    req.audit_policy.max_tracked_entries = 0;
                    req.space_operation_ledger_policy.max_tracked_entries = 1;
                    req.storage_genesis_fingerprint =
                        OperationIntentFingerprint::from_bytes([0; 32]);
                },
                SpaceCreationError::InvalidAuditPolicy,
            ),
            (
                |req| {
                    req.space_operation_ledger_policy.max_tracked_entries = 1;
                    req.config_genesis_fingerprint =
                        OperationIntentFingerprint::from_bytes([0; 32]);
                },
                SpaceCreationError::InvalidSpaceOperationLedgerPolicy,
            ),
            (
                |req| {
                    req.space_operation_ledger_policy.max_tracked_entries = 0;
                    req.storage_genesis_fingerprint =
                        OperationIntentFingerprint::from_bytes([0; 32]);
                },
                SpaceCreationError::InvalidSpaceOperationLedgerPolicy,
            ),
            (
                |req| {
                    req.config_genesis_fingerprint =
                        OperationIntentFingerprint::from_bytes([0; 32]);
                    req.config_operation_id = id(1000, SpaceConfigOperationId::from_uuid);
                },
                SpaceCreationError::InvalidSpaceOperationLedgerFingerprint,
            ),
            (
                |req| {
                    req.storage_genesis_fingerprint =
                        OperationIntentFingerprint::from_bytes([0; 32]);
                    req.storage_operation_id = id(1002, SpaceCloudMigrationOperationId::from_uuid);
                },
                SpaceCreationError::InvalidSpaceOperationLedgerFingerprint,
            ),
            (
                |req| {
                    req.storage_operation_id = id(1000, SpaceCloudMigrationOperationId::from_uuid);
                },
                SpaceCreationError::OperationIdCollision,
            ),
            (
                |req| {
                    req.config_operation_id = id(1000, SpaceConfigOperationId::from_uuid);
                },
                SpaceCreationError::OperationIdCollision,
            ),
            (
                |req| {
                    req.storage_operation_id = id(1002, SpaceCloudMigrationOperationId::from_uuid);
                },
                SpaceCreationError::OperationIdCollision,
            ),
        ];
        for (mutate, expected) in cases {
            let mut req = request();
            mutate(&mut req);
            assert_eq!(fixture.plan(req).unwrap_err(), expected);
        }
        // Trần đúng 2: bundle genesis thành công, sổ đầy exact ngay
        // khi tách parts, ghi mới LedgerFull còn lookup Unseen.
        let mut req = request();
        req.space_operation_ledger_policy.max_tracked_entries = 2;
        let bundle = fixture.plan(req).unwrap();
        assert_eq!(bundle.effects().len(), 3);
        let mut parts = bundle.into_parts();
        assert_eq!(parts.space_operation_ledger.tracked_count(), 2);
        assert_eq!(parts.space_operation_ledger.generation(), 3);
        let assertion = VerifiedSpaceOperationRecordAssertion::from_server_verification(
            space(),
            Uuid::from_u128(70_001),
            SpaceOperationFamily::Lifecycle,
            SpaceOperationKind::Lifecycle(LifecycleSpaceOperationKind::Recover),
            SpaceOperationTarget::Space(space()),
            Some(owner()),
            None,
            OperationIntentFingerprint::from_bytes([51; 32]),
            SpaceOperationRecordedOutcome::Lifecycle(LifecycleSpaceRecordedOutcome::Applied),
            1,
        );
        assert_eq!(
            parts.space_operation_ledger.record(assertion, at(1)).err(),
            Some(SpaceOperationLedgerError::LedgerFull)
        );
        // Trần policy cực đại và hai fingerprint genesis bằng nhau/hoán đổi
        // đều là trục mờ hợp lệ, ghi nguyên vào hai mục genesis.
        let mut req = request();
        req.space_operation_ledger_policy.max_tracked_entries = 200_000;
        req.storage_genesis_fingerprint = req.config_genesis_fingerprint;
        let bundle = fixture.plan(req).unwrap();
        let record = bundle.space_operation_ledger().to_record();
        assert_eq!(record.entries[0].fingerprint, record.entries[1].fingerprint);
        assert_eq!(bundle.space_operation_ledger().tracked_count(), 2);
        let mut req = request();
        req.config_genesis_fingerprint = OperationIntentFingerprint::from_bytes([42; 32]);
        req.storage_genesis_fingerprint = OperationIntentFingerprint::from_bytes([41; 32]);
        let bundle = fixture.plan(req).unwrap();
        let record = bundle.space_operation_ledger().to_record();
        assert_eq!(
            record.entries[0].fingerprint,
            OperationIntentFingerprint::from_bytes([42; 32])
        );
        assert_eq!(
            record.entries[1].fingerprint,
            OperationIntentFingerprint::from_bytes([41; 32])
        );
        // Thử lại tạo space: chính sách sổ space, mốc giờ và ảnh
        // chụp sở hữu không phải trục ý định (ExactRetry, không ghi
        // lại genesis); đổi UUID hoặc fingerprint mờ là Conflict.
        let first = fixture.plan_default();
        let mut retry_req = request();
        retry_req.space_operation_ledger_policy.max_tracked_entries = 999;
        retry_req.now = at(3600);
        retry_req.owned_spaces = 1;
        retry_req.max_owned_spaces = 2;
        let retry = fixture.plan(retry_req).unwrap();
        assert_eq!(
            first.fingerprint().classify_retry(retry.fingerprint()),
            SpaceCreationRetryClassification::ExactRetry
        );
        let mut conflict_req = request();
        conflict_req.config_operation_id = id(1003, SpaceConfigOperationId::from_uuid);
        let conflict = fixture.plan(conflict_req).unwrap();
        assert_eq!(
            first.fingerprint().classify_retry(conflict.fingerprint()),
            SpaceCreationRetryClassification::Conflict
        );
        let mut conflict_req = request();
        conflict_req.storage_operation_id = id(1004, SpaceCloudMigrationOperationId::from_uuid);
        let conflict = fixture.plan(conflict_req).unwrap();
        assert_eq!(
            first.fingerprint().classify_retry(conflict.fingerprint()),
            SpaceCreationRetryClassification::Conflict
        );
    }

    #[test]
    fn genesis_opaque_intent_mismatch_conflicts_in_classifier_and_ledger() {
        let fixture = Fixture::new();
        let original = fixture.plan_default();
        for change_config in [true, false] {
            let mut changed = request();
            if change_config {
                changed.config_genesis_fingerprint =
                    OperationIntentFingerprint::from_bytes([0xa5; 32]);
            } else {
                changed.storage_genesis_fingerprint =
                    OperationIntentFingerprint::from_bytes([0xa5; 32]);
            }
            assert!(!space_operation_ledger_genesis_exact(
                original.space_operation_ledger(),
                &changed,
                &fixture.cloud
            ));
            let presented = fixture.plan(changed).unwrap();
            assert_eq!(
                original
                    .fingerprint()
                    .classify_retry(presented.fingerprint()),
                SpaceCreationRetryClassification::Conflict
            );
        }
    }
    #[test]
    fn genesis_opaque_intent_round_trip_and_zero_rejected() {
        let fixture = Fixture::new();
        let mut req = request();
        let config = OperationIntentFingerprint::from_bytes([0xa5; 32]);
        let storage = OperationIntentFingerprint::from_bytes([0xa6; 32]);
        req.config_genesis_fingerprint = config;
        req.storage_genesis_fingerprint = storage;
        let bundle = fixture.plan(req).unwrap();
        let stored = fingerprint_axes(bundle.fingerprint());
        assert_eq!(stored.config_genesis_fingerprint(), config);
        assert_eq!(stored.storage_genesis_fingerprint(), storage);
        assert_eq!(
            stored.classify_retry(bundle.fingerprint()),
            SpaceCreationRetryClassification::ExactRetry
        );
        let zero = OperationIntentFingerprint::from_bytes([0; 32]);
        for (config_arg, storage_arg) in [(zero, storage), (config, zero), (zero, zero)] {
            assert!(
                SpaceCreationFingerprint::from_storage(
                    stored.operation_id(),
                    stored.space_id(),
                    stored.owner(),
                    stored.device_id(),
                    stored.config(),
                    stored.delete_mode(),
                    stored.cloud_connection_id(),
                    stored.storage_connection_id(),
                    stored.storage_operation_id(),
                    stored.config_operation_id(),
                    config_arg,
                    storage_arg
                )
                .is_none()
            );
            let mut corrupt = fingerprint_axes(&stored);
            corrupt.config_genesis_fingerprint = config_arg;
            corrupt.storage_genesis_fingerprint = storage_arg;
            assert_eq!(
                corrupt.classify_retry(&corrupt),
                SpaceCreationRetryClassification::Conflict
            );
            assert_eq!(
                corrupt.classify_retry(&stored),
                SpaceCreationRetryClassification::Conflict
            );
            assert_eq!(
                stored.classify_retry(&corrupt),
                SpaceCreationRetryClassification::Conflict
            );
        }
    }

    #[test]
    fn audit_policy_changes_do_not_change_genesis_retry_intent() {
        let fixture = Fixture::new();
        let first = fixture.plan_default();
        let mut changed = request();
        changed.audit_policy.max_tracked_entries = 200;
        let presented = fixture.plan(changed).unwrap();
        assert_eq!(
            first.fingerprint().classify_retry(presented.fingerprint()),
            SpaceCreationRetryClassification::ExactRetry
        );
        assert_eq!(first.audit_log().policy().max_tracked_entries, 100);
        assert_eq!(presented.audit_log().policy().max_tracked_entries, 200);
        assert_eq!(first.audit_log().last_sequence(), 1);
        assert_eq!(presented.audit_log().last_sequence(), 1);
        let mut invalid = request();
        invalid.audit_policy.max_tracked_entries = 0;
        assert_eq!(
            fixture.plan(invalid).unwrap_err(),
            SpaceCreationError::InvalidAuditPolicy
        );
    }
}
