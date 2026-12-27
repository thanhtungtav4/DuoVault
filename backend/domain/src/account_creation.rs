//! Tạo tài khoản FR-01: kế hoạch genesis nguyên tử
//! [`plan_account_creation`] là nơi duy nhất sở hữu câu hỏi "danh tính
//! email này, trên thiết bị đầu tiên này, với bằng chứng này, có được
//! sinh tài khoản này không, và bundle genesis đúng gồm những gì". Kế
//! hoạch thuần nhận yêu cầu genesis tường minh cùng hai khẳng định
//! server đã xác minh (OTP email đúng danh tính đích; nghi thức tạo
//! két trên thiết bị đầu tiên đã hoàn tất), xét điều kiện theo thứ tự
//! kiểm cố định, rồi dựng một bundle genesis nhất quán gồm sổ thiết bị
//! (thiết bị đầu tiên là máy chính), vòng đời đổi email (`Idle`), đóng
//! tài khoản (`Active`), khóa tài khoản
//! ([`crate::account_lock::AccountAccountLock`] `Unlocked`,
//! `lock_epoch = 0`, aggregate thứ chín — nguồn trục Locked cho
//! restriction hai trục `lock.restriction(pending_initiator)` ở
//! wiring `change_configuration` phía app fake/in-memory đã nối
//! (endpoint/limiter/journal fake, derivation tại endpoint;
//! aggregate khóa/email vẫn caller giữ, chưa transaction CAS
//! thật, BLOCK HTTP nguyên, không bằng chứng G1/AC), sao lưu
//! két (`NotConfigured`), sổ nhật ký
//! bảo mật cấp tài khoản ([`crate::account_audit_log::AccountAuditLog`]
//! với entry `AccountCreated` sequence 1 đã append tại chỗ) và sổ
//! quota lưu trữ rỗng ([`crate::quota_ledger::AccountQuotaLedger`]
//! `generation = 1`; sổ rỗng không phải cấp hạn mức/gói, `limit` do
//! tầng gọi truyền mỗi lần xét sau genesis) và sổ khử trùng lặp
//! thao tác cấp tài khoản
//! ([`crate::operation_ledger::AccountOperationLedger`], aggregate
//! thứ bảy, mục sequence 1 chính thao tác tạo, `generation = 2`) và
//! sổ chỉ thị thiết bị bền vững rỗng
//! ([`crate::device_directive::DeviceDirectiveLedger`], aggregate
//! thứ tám, `generation = 1`, chưa mục), kèm fingerprint thao tác
//! tạo định nghĩa trục ý định tầng gọi ràng buộc vào fingerprint mờ
//! của mục genesis đó.
//!
//! Phạm vi thu hẹp có chủ đích: chỉ kế hoạch domain thuần của một lần
//! tạo tài khoản. Module này **không** tuyên bố AC nào đạt; gửi/xác
//! minh OTP thật, chuẩn hóa email, chỉ mục duy nhất email thật,
//! passkey (đăng ký là thao tác riêng sau genesis, không điều kiện
//! genesis), sinh trắc học, mật khẩu két/chính sách độ mạnh mật khẩu,
//! sinh khóa/vật liệu khôi phục/định dạng két (G2), giới thiệu/bật sao
//! lưu (genesis luôn `NotConfigured`; cấu hình đi đường FR-13 thường),
//! phiên đăng nhập/token, gói thuê bao/giá (O12), hạn mức quota/gói, space đầu
//! tiên, kết nối cloud, thông báo chào mừng, DB/schema/migration,
//! HTTP/OpenAPI, hàng đợi/job, giao dịch thật và mật mã sản phẩm
//! trước G2 đều ngoài phạm vi. Tạo tài khoản không nằm trong danh
//! sách thao tác nhạy cảm §4.4: module này không thêm
//! `SensitiveAction`, không đòi grant xác thực lại và không tiêu hao
//! `SensitiveOperationId`. Không tên hiển thị/avatar/metadata hồ sơ:
//! spec §16 không có, thêm là quyết định sản phẩm mới.
//!
//! Domain **cấm** nhận địa chỉ email, mật khẩu két, khóa/cụm khôi
//! phục, khóa thiết bị, passkey, sinh trắc học, mã OTP, token hay PII
//! vào yêu cầu, khẳng định, bundle, fingerprint, hiệu ứng, lỗi hay
//! log. Mọi định danh trong yêu cầu do server sinh bằng CSPRNG, không
//! nhận từ request của client; domain chỉ giữ định danh danh tính
//! email, không địa chỉ.
//!
//! # Khẳng định server đã xác minh, không boolean tự khai
//!
//! Hai khẳng định là biên nhận server đã xác minh theo đúng mẫu
//! `from_server_verification` của mọi aggregate hiện có, trình theo
//! giá trị và tiêu hao kể cả khi bị từ chối:
//! [`VerifiedAccountEmailOtpAssertion`] gắn exact tài khoản/thao
//! tác/danh tính email, chỉ mint sau khi server xác minh OTP đúng hộp
//! thư của danh tính đó cho mục đích tạo tài khoản (kiểu riêng, không
//! tái dùng khẳng định/mục đích OTP đổi email — khẳng định dùng lẫn
//! mục đích không trình được); [`VerifiedVaultGenesisAssertion`] gắn
//! exact tài khoản/thao tác/thiết bị đầu tiên + lựa chọn khôi phục
//! đóng [`RecoverySetup`] (`File`/`Phrase`, không vật liệu), chỉ mint
//! sau khi server xác minh nghi thức tạo két trên đúng thiết bị đó đã
//! hoàn tất gồm đặt mật khẩu két và thiết lập khôi phục theo lựa chọn.
//! Không nhận `otp_verified: bool`, `AccountState`,
//! `DeviceTrustState` hay ảnh chụp sao lưu dựng sẵn từ tầng gọi: ảnh
//! chụp thẩm quyền cho sao lưu genesis suy tại chỗ từ chính bundle
//! vừa dựng. Cơ chế xác minh thật (thẻ OTP B-S3, nghi thức két/thiết
//! bị G2, chính sách độ mạnh mật khẩu chuyên gia/G3) ngoài phạm vi;
//! rủi ro tồn dư: khẳng định tự thân không chứng minh OTP/két thật
//! tồn tại, nó là khẳng định của tầng gọi sau xác minh thật ở server.
//!
//! # Thứ tự kiểm cố định
//!
//! Kiểm theo đúng thứ tự, lỗi ở bước nào dừng ở đó, không dựng bundle
//! dở, không trả bundle một phần:
//!
//! 1. **Cấu trúc:** trần cửa sổ khẳng định
//!    ([`AccountCreationPolicy`]) dương; chính sách sổ nhật ký
//!    ([`crate::account_audit_log::AccountAuditLogPolicy`]) và chính
//!    sách sổ quota
//!    ([`crate::quota_ledger::AccountQuotaLedgerPolicy`]) dương cả
//!    trần lẫn retention; chính sách sổ khử trùng lặp
//!    ([`crate::operation_ledger::AccountOperationLedgerPolicy`])
//!    dương, chính sách sổ chỉ thị thiết bị
//!    ([`crate::device_directive::DeviceDirectivePolicy`]) dương cả
//!    ba trục và fingerprint ý định khác 0 (chính sách/fingerprint
//!    hỏng thắng gắn kết khẳng định); năm UUID (`operation_id`,
//!    `account_id`, `email_identity`, `device_id`,
//!    `backup_operation_id`) đôi một khác nhau để không va khóa khử
//!    trùng lặp/transplant giữa không gian định danh. Chính sách sao
//!    lưu kiểm ở bước 5 qua chính constructor genesis sao lưu.
//! 2. **Gắn kết khẳng định exact, trước cửa sổ:** OTP đúng
//!    tài khoản/thao tác/danh tính email; két đúng tài khoản/thao
//!    tác/thiết bị; lệch gắn kết báo lỗi gắn kết kể cả khi khẳng định
//!    cũng đã quá hạn.
//! 3. **Cửa sổ khẳng định:** độ dài checked `valid_until -
//!    observed_at` không vượt trần chính sách (đúng trần qua được),
//!    `observed_at <= now < valid_until` cho cả hai khẳng định,
//!    không dung sai đồng hồ.
//! 4. **Khả dụng danh tính email:** chỉ `Available` qua được;
//!    `Unavailable`/`Unknown` từ chối generic, không dựng gì, không
//!    lộ email có tồn tại hay không (§4.4).
//! 5. **Dựng bundle** bằng chính constructor genesis hiện có, cùng
//!    `account_id`/`now`: sổ thiết bị, đổi email, đóng tài khoản,
//!    khóa tài khoản (`Unlocked`/`lock_epoch = 0`/`generation = 1`,
//!    kiểm genesis-exact như đổi email/đóng tài khoản), rồi
//!    sao lưu với ảnh chụp suy tại chỗ từ bundle vừa dựng (trạng thái
//!    tài khoản từ đóng tài khoản, độ tin cậy qua sổ thiết bị genesis
//!    phải là máy chính tin cậy, hạn chế từ đổi email phải là không
//!    hạn chế), rồi sổ quota genesis rỗng, rồi sổ nhật ký genesis
//!    rỗng append `AccountCreated`
//!    sequence 1 tại chỗ (khẳng định mint nội bộ sau khi mọi điều
//!    kiện genesis đã qua, actor/chủ thể thiết bị đầu tiên,
//!    `occurred_at = now`), rồi sổ chỉ thị thiết bị genesis rỗng.
//!    Lỗi sao lưu (chính sách hỏng) hay append genesis làm cả kế
//!    hoạch thất bại, không trả bundle một phần.
//!
//! Bất biến bundle trả ra: chín aggregate cùng `account_id`,
//! `created_at = now`, bảy aggregate `generation = 1` (gồm sổ
//! quota rỗng pha `Open`, chưa mục/marker/thao tác cuối, và sổ chỉ
//! thị thiết bị rỗng chưa mục) và sổ nhật ký/sổ khử trùng lặp
//! `generation = 2`; sổ thiết
//! bị đúng một thiết bị
//! `Active` là máy chính `enrolled_at = now`, chưa thao tác cuối; đổi
//! email `Idle`, danh tính hiện tại đúng danh tính genesis, hạn chế
//! không, chưa thao tác cuối; đóng tài khoản `Active`, không nghĩa
//! vụ/kết nối, chưa thao tác cuối; khóa tài khoản `Unlocked`,
//! `lock_epoch = 0`, lịch sử khởi tạo mở rỗng, chưa thao tác cuối;
//! sao lưu `NotConfigured`, chưa cấu
//! hình/ảnh chụp/pin, sequence kế 1, watermark 0, thao tác cuối đúng
//! thao tác sao lưu genesis loại `Create { device_id }`; sổ nhật ký
//! `Open` đúng một entry `AccountCreated` sequence 1 (nguồn thao tác
//! tạo, actor/chủ thể thiết bị đầu tiên, mốc `now`), thao tác cuối
//! fingerprint append của entry đó; sổ khử trùng lặp đúng một mục
//! sequence 1 tạo tài khoản (`generation = 2`, chính sách +
//! fingerprint ý định của yêu cầu, fingerprint không gồm chính
//! sách); sổ chỉ thị thiết bị đúng chính sách yêu cầu, rỗng,
//! `generation = 1`; fingerprint khớp mọi trục ý định; đúng hai
//! hiệu ứng
//! genesis `AuditEntryRecorded { sequence: 1 }` +
//! `OperationRecorded { sequence: 1 }` đã tiêu thụ tại chỗ. Sau genesis, mọi
//! đường thường vẫn đi qua aggregate hiện có (đăng ký thiết bị phụ,
//! đổi email, cấu hình sao lưu, tạo space, đóng tài khoản, khóa/mở
//! khóa tài khoản) — kế hoạch
//! không mở đường tắt nào. Bundle không `Clone`; tầng gọi truy cập
//! qua getter hoặc tiêu hao theo giá trị
//! ([`AccountCreationBundle::into_parts`]), không cache bundle/yêu
//! cầu qua request.
//!
//! # Fingerprint ý định và idempotency
//!
//! [`AccountCreationFingerprint`] chỉ giữ trục **ý định**:
//! `operation_id`, `account_id`, `email_identity`, `device_id`,
//! `backup_operation_id`, `recovery_setup`, `operation_ledger_fingerprint`.
//! Fingerprint ý định mờ phải khớp cả sổ đã ghi lẫn classifier.
//! Cố ý không chứa khả dụng email, `now`, mốc/cửa sổ khẳng định, trần chính sách, chính sách
//! sao lưu, chính sách sổ nhật ký hay chính sách sổ quota: đó là ảnh
//! chụp tại lần xét
//! đầu, không phải ý định
//! (không aggregate nào lưu chúng ở genesis; thao tác cuối sao lưu đã
//! mang `backup_operation_id` + `device_id`), thử lại exact sau
//! commit phải khớp dù các giá trị đó đã đổi.
//! [`AccountCreationFingerprint::classify_retry`] phân loại
//! fingerprint đã lưu so với fingerprint trình lại: exact mọi trục là
//! `ExactRetry`, lệch bất kỳ trục nào là `Conflict`. Hàng sổ hỏng
//! (năm UUID không đôi một khác nhau — không bao giờ sinh ra từ kế
//! hoạch này) bị `AccountCreationFingerprint::from_storage` từ chối
//! ngay khi đọc sổ, và phân loại thử lại cũng kiểm cấu trúc cả hai
//! phía nên trình lại y hệt trục hỏng vẫn `Conflict`, không bao giờ
//! `ExactRetry` trên một hàng sổ không thể tin.
//!
//! Thử lại **sau** commit: tầng gọi tra sổ khử trùng lặp
//! ([`crate::operation_ledger::AccountOperationLedger::lookup`])
//! theo UUID `operation_id` **trước khi** gọi kế hoạch, với
//! fingerprint mờ tính lại từ ý định trình lại (phân loại trục ý
//! định qua [`AccountCreationFingerprint::classify_retry`] khi cần
//! đối chiếu từng trục); exact trả tài khoản đã tạo, không dựng
//! bundle genesis thứ hai, không đòi OTP/khẳng định két tươi (nghi
//! thức genesis không chạy lại); khác bất kỳ trục nào là xung đột
//! generic. `classify_retry` tự nó không cấp phiên và không chứng
//! minh người trình là chủ tài khoản: tầng gọi chỉ trả kết cục exact
//! trong cùng phiên nghi thức genesis đã xác thực phía server, ngoài
//! ngữ cảnh đó trả generic như email không khả dụng. Phần này không
//! thêm đường rehydrate mới: từng aggregate dựng lại bằng `rehydrate`
//! kèm hàng rào kỳ vọng độc lập hiện có; bundle genesis đã ghi mà một
//! aggregate lệch hàng rào là lỗi dữ liệu fail-closed ở tầng gọi,
//! không "sửa" thành genesis và không chạy lại kế hoạch để ghi đè.
//!
//! # Hiệu ứng đóng, phi-hiệu-ứng, lỗi
//!
//! Hai hiệu ứng của kế hoạch là
//! [`AccountCreationEffect::AuditEntryRecorded`] `sequence: 1` và
//! [`AccountCreationEffect::OperationRecorded`] `sequence: 1`:
//! entry `AccountCreated` đã append vào sổ nhật ký và mục tạo tài
//! khoản đã ghi vào sổ khử trùng lặp của bundle tại chỗ (qua kết
//! cục của chính hai sổ đó), nghĩa vụ audit/khử trùng lặp genesis
//! tiêu thụ tại chỗ và không phát lại cho tầng gọi thực thi lần
//! hai; nghĩa vụ ghi chín bản ghi là hợp đồng giao dịch của
//! tầng gọi, không ngụy trang thành hiệu ứng rời rạc có thể thực thi
//! một phần. Đích lưu/retention/người xem của nhật ký cấp tài khoản
//! là [`crate::account_audit_log`] (trần/retention tham số hóa,
//! giá trị chờ Smith).
//! Phi-hiệu-ứng tường minh: không phiên/token, không passkey/sinh
//! trắc học, không cấu hình/bật sao lưu, không gói thuê bao/cấp hạn
//! mức quota (sổ quota genesis rỗng không phải cấp hạn mức),
//! không space/cloud, không thông báo chào mừng, không cấp khóa cho
//! thiết bị nào khác.
//!
//! `Debug` của yêu cầu, chính sách, lựa chọn khôi phục, khẳng định,
//! bundle, phần tiêu hao, fingerprint, hiệu ứng, phân loại thử lại và
//! lỗi đều che; không `Display` nào chứa định danh. Cấm đưa
//! `Debug`/`Display` nội bộ ra API hay log; ra ngoài chỉ
//! [`AccountCreationError::public_code`]: generic duy nhất
//! `account.creation_not_available` cho mọi lý do, kể cả email không
//! khả dụng — không oracle tồn tại email, cả ở thông báo lỗi lẫn
//! (thuộc tầng gọi) thời gian phản hồi.
//!
//! # Hợp đồng tầng gọi / DB
//!
//! Một giao dịch duy nhất: kiểm khả dụng danh tính email trong chỉ
//! mục duy nhất (chuẩn hóa email một hàm canonical duy nhất dùng
//! chung đăng ký/đổi/đăng nhập/lời mời) + ghi chín bản ghi genesis
//! (gồm khóa tài khoản `Unlocked`/`lock_epoch = 0`/
//! `generation = 1`, sổ quota rỗng `generation = 1`, sổ nhật ký
//! `generation = 2` entry sequence 1, sổ khử trùng lặp
//! `generation = 2` mục sequence 1 khóa
//! `(account_id, operation UUID)` A-B-A và sổ chỉ
//! thị thiết bị rỗng `generation = 1`) + đặt chỗ
//! danh tính email cho đúng tài khoản; lỗi
//! bất kỳ bước nào rollback toàn bộ, không để tài khoản nửa vời (có
//! sổ thiết bị mà không có đổi email/đóng tài khoản/khóa tài khoản/
//! sao lưu/sổ nhật ký/sổ quota/sổ khử trùng lặp/sổ chỉ thị thiết bị,
//! hoặc danh tính
//! email bị giữ bởi tài khoản không tồn tại). Ràng buộc duy nhất
//! vĩnh viễn: `account_id`,
//! `email_identity` (mỗi địa chỉ chuẩn hóa đúng một danh tính toàn
//! cục), `device_id` toàn cục gắn danh tính khóa thiết bị trong CSDL,
//! một hàng cho mỗi aggregate theo tài khoản. Mọi giá trị thẩm quyền
//! (khả dụng, khẳng định, `now`) suy từ CSDL/server trong cùng giao
//! dịch, không từ request/đồng hồ máy khách; chỉ mint khẳng định sau
//! xác minh thật phía server; rate-limit endpoint tạo tài khoản/OTP
//! thuộc tầng gọi (§4.4). Nghi thức genesis bị bỏ dở trước commit
//! không giữ danh tính email: đặt chỗ chỉ sinh trong giao dịch commit
//! ở trên; OTP đã xác minh mà không commit thì khẳng định cháy theo
//! giá trị, lần thử sau xác minh tươi với thao tác mới. Giải phóng
//! danh tính của tài khoản đã đóng không thuộc phần này.
//!
//! # Điểm chờ Smith, đóng fail-closed / tham số hóa
//!
//! Thiết lập khôi phục FR-01 bước 3 hiện đóng fail-closed bắt buộc
//! `File` hoặc `Phrase` (bỏ qua được như giới thiệu sao lưu hay
//! không, và lựa chọn có cần lưu phía server ngoài fingerprint thao
//! tác không, chờ Smith); cơ chế thẻ OTP B-S3, cơ chế xác minh nghi
//! thức két/thiết bị
//! G2, chính sách độ mạnh mật khẩu két chuyên gia/G3; passkey tùy
//! chọn FR-01 bước 1 đăng ký trong nghi thức genesis hay sau, sinh
//! trắc học bước 4 là cài đặt cục bộ không điều kiện genesis (giả
//! định hiện tại, chờ xác nhận khi nối endpoint); giá trị + chặn
//! trên trần/retention sổ nhật ký cấp tài khoản (tham số hóa ở
//! [`crate::account_audit_log`]) và sổ quota (tham số hóa ở
//! [`crate::quota_ledger`]), nội dung thông báo chào mừng nếu
//! có; gói thuê bao mặc định khi tạo tài
//! khoản (O12 — bundle cố ý không chứa gói, tầng gọi gán theo quyết
//! định sau); kết cục thử lại exact được trả trong ngữ cảnh phiên
//! nghi thức nào, và danh tính email của tài khoản đã đóng có được
//! giải phóng cho đăng ký mới không.
//!
//! ```compile_fail
//! use duovault_domain::account_creation::AccountCreationRequest;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<AccountCreationRequest>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_creation::AccountCreationRequest;
//! let _request = AccountCreationRequest::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_creation::AccountCreationRequest;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<AccountCreationRequest>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_creation::AccountCreationPolicy;
//! let _policy = AccountCreationPolicy::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_creation::AccountCreationPolicy;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<AccountCreationPolicy>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_creation::RecoverySetup;
//! let _setup = RecoverySetup::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_creation::RecoverySetup;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<RecoverySetup>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_creation::VerifiedAccountEmailOtpAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VerifiedAccountEmailOtpAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_creation::VerifiedAccountEmailOtpAssertion;
//! let _assertion = VerifiedAccountEmailOtpAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_creation::VerifiedAccountEmailOtpAssertion;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<VerifiedAccountEmailOtpAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_creation::VerifiedVaultGenesisAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VerifiedVaultGenesisAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_creation::VerifiedVaultGenesisAssertion;
//! let _assertion = VerifiedVaultGenesisAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_creation::VerifiedVaultGenesisAssertion;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<VerifiedVaultGenesisAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_creation::AccountCreationBundle;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<AccountCreationBundle>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_creation::AccountCreationBundle;
//! let _bundle = AccountCreationBundle::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_creation::AccountCreationBundle;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<AccountCreationBundle>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_creation::AccountCreationParts;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<AccountCreationParts>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_creation::AccountCreationFingerprint;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<AccountCreationFingerprint>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_creation::AccountCreationFingerprint;
//! let _fingerprint = AccountCreationFingerprint::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_creation::AccountCreationFingerprint;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<AccountCreationFingerprint>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_creation::AccountCreationEffect;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<AccountCreationEffect>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_creation::AccountCreationEffect;
//! let _effect = AccountCreationEffect::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::account_creation::AccountCreationRetryClassification;
//! let _classification = AccountCreationRetryClassification::default();
//! ```
//!
//! # Tripwire visibility `rehydrate`/`from_storage` đã thu hẹp
//!
//! `AccountCreationFingerprint::from_storage` (arity 7)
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
//! use duovault_domain::account_creation::AccountCreationFingerprint;
//! let _ = AccountCreationFingerprint::from_storage(
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(),
//! );
//! ```

use std::fmt;

use thiserror::Error;

use crate::account_audit_log::{
    AccountAuditActor, AccountAuditEffect, AccountAuditKind, AccountAuditLog, AccountAuditLogError,
    AccountAuditLogPhase, AccountAuditLogPolicy, AccountAuditOperationFingerprint,
    AccountAuditOutcome, AccountAuditSource, AccountAuditSubject,
    VerifiedAccountAuditAppendAssertion,
};
use crate::account_closure::{AccountClosure, AccountClosureState};
use crate::account_lock::{AccountAccountLock, AccountLockState};
use crate::device_directive::{
    DeviceDirectiveLedger, DeviceDirectiveLedgerError, DeviceDirectivePolicy,
};
use crate::device_registry::{AccountDeviceRegistry, DeviceStatus};
use crate::email_change::{AccountEmailChange, EmailChangeState, EmailIdentityAvailability};
use crate::ids::{
    AccountCreationOperationId, AccountId, DeviceId, EmailIdentityId, VaultBackupOperationId,
};
use crate::invite::UnixSeconds;
use crate::lease::AccountState;
use crate::operation_ledger::{
    AccountOperationLedger, AccountOperationLedgerEffect, AccountOperationLedgerError,
    AccountOperationLedgerPolicy, OperationIntentFingerprint,
};
use crate::quota_ledger::{
    AccountQuotaLedger, AccountQuotaLedgerPolicy, QuotaLedgerError, QuotaLedgerPhase,
};
use crate::sensitive_action::{AccountRestriction, DeviceTrustState};
use crate::vault_backup::{
    AccountVaultBackup, VaultBackupError, VaultBackupFingerprintKind,
    VaultBackupOperationFingerprint, VaultBackupPolicy, VaultBackupRecordedOutcome,
    VaultBackupSnapshot, VaultBackupState,
};

const PUBLIC_CODE: &str = "account.creation_not_available";

macro_rules! redacted_debug {
    ($($name:ident),+ $(,)?) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    )+};
}

/// Getter của trường riêng tư, hai dạng: `copy` trả giá trị cho trục
/// định danh/lựa chọn `Copy`, `ref` trả tham chiếu cho aggregate/
/// fingerprint trong bundle. Định nghĩa trường vẫn tường minh ở từng
/// struct và danh sách trường ở từng lời gọi; chữ ký/`must_use`/
/// `const` giữ nguyên như getter viết tay, một nguồn duy nhất để các
/// phía không lệch nhau.
macro_rules! field_getters {
    (copy $name:ident; $($field:ident: $ty:ty),+ $(,)?) => {
        impl $name {
            $(
                #[must_use]
                pub const fn $field(&self) -> $ty {
                    self.$field
                }
            )+
        }
    };
    (ref $name:ident; $($field:ident: $ty:ty),+ $(,)?) => {
        impl $name {
            $(
                #[must_use]
                pub const fn $field(&self) -> &$ty {
                    &self.$field
                }
            )+
        }
    };
}

/// Chính sách tạo tài khoản do tầng gọi truyền tường minh: trần độ
/// dài cửa sổ (giây) của hai khẳng định genesis (OTP email và nghi
/// thức két) dùng chung một trường, đã chốt
/// [`crate::cto_policy::OTP_ASSERTION_WINDOW_SECS`] 600 giây
/// (CTO-AUTH-01; constructor `AccountCreationPolicy::cto()`), không
/// `Default`. Trần phải thuộc `1..=600`, kiểm ở bước cấu trúc của
/// kế hoạch (bước 1, trước gắn kết khẳng định, giữ nguyên vị trí/
/// lỗi `InvalidPolicy`), phủ struct-literal/gán lại trường `pub`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct AccountCreationPolicy {
    pub max_assertion_window_seconds: i64,
}

/// Lựa chọn thiết lập khôi phục đóng ở FR-01 bước 3: tệp khôi phục
/// hoặc cụm từ khôi phục. Chỉ lựa chọn, không vật liệu: domain không
/// nhận/lưu khóa, cụm từ hay tệp khôi phục nào. Hiện đóng fail-closed
/// bắt buộc một trong hai (bỏ qua được hay không chờ Smith, xem doc
/// module).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecoverySetup {
    /// Tệp khôi phục.
    File,
    /// Cụm từ khôi phục.
    Phrase,
}

/// Yêu cầu tạo một tài khoản, tường minh mọi trục. Không `Default`,
/// không `Clone`/`Copy`/`Serialize`, không cache qua request: một yêu
/// cầu dùng cho đúng một lần xét kế hoạch, thử lại trình lại ý định
/// qua sổ khử trùng lặp của tầng gọi (doc module).
///
/// Mọi định danh do server sinh bằng CSPRNG, không nhận từ request
/// của client. `availability` và `now` là giá trị thẩm quyền do tầng
/// gọi suy từ CSDL/server trong cùng giao dịch tạo, không bao giờ từ
/// request hay đồng hồ máy khách; ngữ nghĩa genesis của khả dụng:
/// chỉ `Available` (danh tính trống) qua được. `policy`/
/// `backup_policy`/`audit_policy`/`quota_policy`/`directive_policy`
/// truyền tường minh, không mặc định (chính sách sổ nhật ký/sổ
/// quota/sổ chỉ thị là ảnh chụp tại lần xét đầu, không trục
/// fingerprint ý định). Domain không chứa địa chỉ email: chỉ
/// `email_identity`.
pub struct AccountCreationRequest {
    pub operation_id: AccountCreationOperationId,
    pub account_id: AccountId,
    pub email_identity: EmailIdentityId,
    pub device_id: DeviceId,
    pub backup_operation_id: VaultBackupOperationId,
    pub availability: EmailIdentityAvailability,
    pub policy: AccountCreationPolicy,
    pub backup_policy: VaultBackupPolicy,
    pub audit_policy: AccountAuditLogPolicy,
    pub quota_policy: AccountQuotaLedgerPolicy,
    /// Chính sách sổ khử trùng lặp thao tác genesis, truyền tường
    /// minh; không trục fingerprint ý định.
    pub operation_ledger_policy: AccountOperationLedgerPolicy,
    /// Fingerprint ý định mờ tầng gọi tính ràng buộc mọi trục ý
    /// định genesis (gồm `recovery_setup`), không gồm chính sách;
    /// mục sequence 1 của sổ khử trùng lặp mang đúng giá trị này.
    pub operation_ledger_fingerprint: OperationIntentFingerprint,
    /// Chính sách sổ chỉ thị thiết bị genesis, truyền tường minh;
    /// không trục fingerprint ý định.
    pub directive_policy: DeviceDirectivePolicy,
    pub now: UnixSeconds,
}

/// Khẳng định OTP email tạo tài khoản đã được **server xác minh**,
/// gắn chặt tài khoản/thao tác/danh tính email trong cửa sổ
/// `observed_at <= now < valid_until`.
///
/// Trường riêng tư, không `Clone`/`Copy`/`Serialize`, `Debug` đã che,
/// đường dựng duy nhất
/// [`VerifiedAccountEmailOtpAssertion::from_server_verification`]:
/// chỉ gọi sau khi server xác minh mã OTP đúng hộp thư của danh tính
/// đó cho mục đích tạo tài khoản, `observed_at` là giờ server xác
/// minh. Kiểu riêng cho genesis: khẳng định OTP đổi email không trình
/// được cho tạo tài khoản và ngược lại. Bí mật OTP không chạm domain;
/// cơ chế/thẻ OTP thuộc B-S3/G2, rủi ro tồn dư ở doc module. Khẳng
/// định tiêu hao theo giá trị khi trình, kể cả khi bị từ chối; thử
/// lại phải xác minh OTP tươi với thao tác mới.
pub struct VerifiedAccountEmailOtpAssertion {
    account_id: AccountId,
    operation_id: AccountCreationOperationId,
    email_identity: EmailIdentityId,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedAccountEmailOtpAssertion {
    /// Dựng khẳng định từ kết quả **server đã xác minh** OTP tạo tài
    /// khoản. Đây là khẳng định của tầng gọi, không phải kiểm chứng
    /// của domain: cấm dựng từ cờ/bool máy khách hay OTP chưa xác
    /// minh. Kế hoạch vẫn kiểm gắn kết và cửa sổ.
    #[must_use]
    pub const fn from_server_verification(
        account_id: AccountId,
        operation_id: AccountCreationOperationId,
        email_identity: EmailIdentityId,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            account_id,
            operation_id,
            email_identity,
            observed_at,
            valid_until,
        }
    }
}

field_getters!(
    copy VerifiedAccountEmailOtpAssertion;
    account_id: AccountId,
    operation_id: AccountCreationOperationId,
    email_identity: EmailIdentityId,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds
);

/// Khẳng định nghi thức tạo két genesis đã được **server xác minh**
/// hoàn tất trên thiết bị đầu tiên, gắn chặt tài khoản/thao tác/thiết
/// bị + lựa chọn khôi phục trong cửa sổ `observed_at <= now <
/// valid_until`.
///
/// Trường riêng tư, không `Clone`/`Copy`/`Serialize`, `Debug` đã che,
/// đường dựng duy nhất
/// [`VerifiedVaultGenesisAssertion::from_server_verification`]: chỉ
/// gọi sau khi server xác minh nghi thức tạo két trên đúng thiết bị
/// đầu tiên đã hoàn tất gồm đặt mật khẩu két và thiết lập khôi phục
/// theo `recovery_setup`. Kiểu riêng cho genesis: khẳng định khôi
/// phục/chuyển két không trình được thay khẳng định này. Mật khẩu
/// két, khóa/cụm khôi phục và vật liệu bọc khóa không chạm domain;
/// cơ chế xác minh thuộc G2, chính sách độ mạnh mật khẩu chuyên
/// gia/G3, rủi ro tồn dư ở doc module — khẳng định tự thân không
/// chứng minh két thật tồn tại. Khẳng định tiêu hao theo giá trị khi
/// trình, kể cả khi bị từ chối.
pub struct VerifiedVaultGenesisAssertion {
    account_id: AccountId,
    operation_id: AccountCreationOperationId,
    device_id: DeviceId,
    recovery_setup: RecoverySetup,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedVaultGenesisAssertion {
    /// Dựng khẳng định từ kết quả **server đã xác minh** nghi thức tạo
    /// két genesis hoàn tất. Đây là khẳng định của tầng gọi, không
    /// phải kiểm chứng của domain: cấm dựng từ cờ/bool máy khách.
    /// Kế hoạch vẫn kiểm gắn kết và cửa sổ.
    #[must_use]
    pub const fn from_server_verification(
        account_id: AccountId,
        operation_id: AccountCreationOperationId,
        device_id: DeviceId,
        recovery_setup: RecoverySetup,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            account_id,
            operation_id,
            device_id,
            recovery_setup,
            observed_at,
            valid_until,
        }
    }
}

field_getters!(
    copy VerifiedVaultGenesisAssertion;
    account_id: AccountId,
    operation_id: AccountCreationOperationId,
    device_id: DeviceId,
    recovery_setup: RecoverySetup,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds
);

/// Fingerprint mọi trục ý định của một lần tạo tài khoản, cho sổ khử
/// trùng lặp vĩnh viễn khóa `operation_id` của tầng gọi. Cố ý không
/// chứa ảnh chụp nhất thời (khả dụng email, `now`, mốc/cửa sổ khẳng
/// định, trần chính sách, chính sách sao lưu, chính sách sổ nhật
/// ký, chính sách sổ quota): thử lại exact sau
/// commit khớp dù các giá trị đó đã đổi. Không
/// `Clone`/`Copy`/`Default`/`Serialize`, `Debug` đã che; tầng gọi
/// ánh xạ từng trục qua getter khi ghi sổ và dựng lại bằng
/// `AccountCreationFingerprint::from_storage` khi đọc sổ (hàng hỏng
/// bị từ chối, xem doc hàm đó).
#[derive(PartialEq, Eq)]
pub struct AccountCreationFingerprint {
    operation_id: AccountCreationOperationId,
    account_id: AccountId,
    email_identity: EmailIdentityId,
    device_id: DeviceId,
    backup_operation_id: VaultBackupOperationId,
    recovery_setup: RecoverySetup,
    operation_ledger_fingerprint: OperationIntentFingerprint,
}

impl AccountCreationFingerprint {
    /// Dựng lại fingerprint từ một hàng sổ khử trùng lặp CSDL. Chỉ đến
    /// từ CSDL, không bao giờ nhận từ request: fingerprint trình lại
    /// của một lần thử lại phải suy từ chính ý định genesis hiện hành
    /// ở tầng gọi, không chép từ hàng sổ đã lưu.
    ///
    /// `None` khi hàng cấu trúc bất khả thi — năm UUID không đôi một
    /// khác nhau hoặc fingerprint ý định mờ toàn 0: các trục đó không
    /// bao giờ sinh ra từ [`plan_account_creation`], nên hàng như vậy là sổ hỏng và tầng
    /// gọi phải từ chối generic, không "sửa" thành fingerprint tin
    /// được. UUID nil đã bị kiểu định danh chặn và `recovery_setup`
    /// ngoài enum đóng bị chặn khi ánh xạ lưu trữ. Không phân biệt lý
    /// do nào hỏng ra ngoài hàm này.
    #[must_use]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) fn from_storage(
        operation_id: AccountCreationOperationId,
        account_id: AccountId,
        email_identity: EmailIdentityId,
        device_id: DeviceId,
        backup_operation_id: VaultBackupOperationId,
        recovery_setup: RecoverySetup,
        operation_ledger_fingerprint: OperationIntentFingerprint,
    ) -> Option<Self> {
        let fingerprint = Self {
            operation_id,
            account_id,
            email_identity,
            device_id,
            backup_operation_id,
            recovery_setup,
            operation_ledger_fingerprint,
        };
        fingerprint.is_structurally_valid().then_some(fingerprint)
    }

    /// Cấu trúc ý định khả thi duy nhất mà [`plan_account_creation`]
    /// có thể sinh: năm UUID đôi một khác nhau
    /// ([`identity_uuids_distinct`]). Các định danh đã tự từ chối
    /// UUID nil ở kiểu của chúng và `recovery_setup` là enum đóng;
    /// fingerprint ý định mờ phải khác 0.
    fn is_structurally_valid(&self) -> bool {
        !self.operation_ledger_fingerprint.is_zero()
            && identity_uuids_distinct(
                self.operation_id,
                self.account_id,
                self.email_identity,
                self.device_id,
                self.backup_operation_id,
            )
    }

    /// Fingerprint ý định của yêu cầu đã qua kiểm + lựa chọn khôi
    /// phục của khẳng định két: chỉ trục ý định, cố ý loại ảnh chụp
    /// nhất thời (khả dụng, `now`, cửa sổ khẳng định, chính sách)
    /// theo doc của struct.
    fn from_intent(request: &AccountCreationRequest, recovery_setup: RecoverySetup) -> Self {
        Self {
            operation_id: request.operation_id,
            account_id: request.account_id,
            email_identity: request.email_identity,
            device_id: request.device_id,
            backup_operation_id: request.backup_operation_id,
            recovery_setup,
            operation_ledger_fingerprint: request.operation_ledger_fingerprint,
        }
    }

    /// Phân loại một lần trình lại so với fingerprint đã lưu này:
    /// exact mọi trục ý định là
    /// [`AccountCreationRetryClassification::ExactRetry`] (tầng gọi
    /// trả tài khoản đã tạo, không dựng/ghi bundle mới, không đòi
    /// khẳng định tươi), lệch bất kỳ trục nào là
    /// [`AccountCreationRetryClassification::Conflict`] (từ chối
    /// generic), không nới theo loại trục. Cả hai phía đều phải cấu
    /// trúc khả thi (cùng kiểm như
    /// `AccountCreationFingerprint::from_storage`): fingerprint
    /// hỏng trình lại y hệt chính nó vẫn `Conflict`, không bao giờ
    /// exact trên hàng sổ không thể tin — lớp phòng thủ thứ hai nếu
    /// một fingerprint hỏng lọt vào bộ nhớ bằng đường khác. Phân loại
    /// tự nó không cấp phiên và không chứng minh người trình là chủ
    /// tài khoản (hợp đồng tầng gọi ở doc module).
    #[must_use]
    pub fn classify_retry(
        &self,
        presented: &AccountCreationFingerprint,
    ) -> AccountCreationRetryClassification {
        if self.is_structurally_valid() && presented.is_structurally_valid() && self == presented {
            AccountCreationRetryClassification::ExactRetry
        } else {
            AccountCreationRetryClassification::Conflict
        }
    }
}

field_getters!(
    copy AccountCreationFingerprint;
    operation_id: AccountCreationOperationId,
    account_id: AccountId,
    email_identity: EmailIdentityId,
    device_id: DeviceId,
    backup_operation_id: VaultBackupOperationId,
    recovery_setup: RecoverySetup,
    operation_ledger_fingerprint: OperationIntentFingerprint
);

/// Kết quả phân loại thử lại tạo tài khoản trên fingerprint đã lưu
/// (xem [`AccountCreationFingerprint::classify_retry`]). Không
/// `Default`: tầng gọi phải phân loại tường minh, không mặc định
/// exact.
#[derive(PartialEq, Eq)]
pub enum AccountCreationRetryClassification {
    /// Trình lại exact mọi trục ý định: trả tài khoản đã tạo, không
    /// dựng/ghi bundle genesis mới, không hiệu ứng mới.
    ExactRetry,
    /// Lệch ít nhất một trục ý định: từ chối generic, không tạo tài
    /// khoản thứ hai dưới cùng `operation_id`.
    Conflict,
}

/// Hiệu ứng đóng duy nhất của kế hoạch tạo tài khoản: nghĩa vụ tầng
/// gọi thực thi đúng một lần trong cùng giao dịch ghi bundle (hợp
/// đồng ở doc module). Không `Clone`/`Copy`/`Default`/`Serialize`,
/// `Debug` đã che.
#[derive(PartialEq, Eq)]
pub enum AccountCreationEffect {
    /// Entry `AccountCreated` đã ghi vào sổ nhật ký của bundle ở
    /// sequence này (luôn 1 ở genesis), tiêu thụ tại chỗ không thực
    /// thi lần hai.
    AuditEntryRecorded { sequence: u64 },
    /// Mục tạo tài khoản đã ghi vào sổ khử trùng lặp thao tác của
    /// bundle ở sequence này (luôn 1 ở genesis), tiêu thụ tại chỗ
    /// không thực thi lần hai.
    OperationRecorded { sequence: u64 },
}

/// Bundle genesis của một tài khoản mới tạo: chín aggregate nhất quán
/// kèm fingerprint ý định và hiệu ứng đóng, sở hữu theo giá trị. Không
/// `Clone`/`Copy`/`Default`/`Serialize`, không cache qua request:
/// tầng gọi ghi bản ghi từng aggregate + fingerprint + hiệu ứng trong
/// một giao dịch duy nhất (doc module), truy cập qua getter hoặc
/// tiêu hao bằng [`AccountCreationBundle::into_parts`].
pub struct AccountCreationBundle {
    device_registry: AccountDeviceRegistry,
    email_change: AccountEmailChange,
    account_closure: AccountClosure,
    account_lock: AccountAccountLock,
    vault_backup: AccountVaultBackup,
    audit_log: AccountAuditLog,
    quota_ledger: AccountQuotaLedger,
    operation_ledger: AccountOperationLedger,
    device_directive_ledger: DeviceDirectiveLedger,
    fingerprint: AccountCreationFingerprint,
    effects: Vec<AccountCreationEffect>,
}

field_getters!(
    ref AccountCreationBundle;
    device_registry: AccountDeviceRegistry,
    email_change: AccountEmailChange,
    account_closure: AccountClosure,
    account_lock: AccountAccountLock,
    vault_backup: AccountVaultBackup,
    audit_log: AccountAuditLog,
    quota_ledger: AccountQuotaLedger,
    operation_ledger: AccountOperationLedger,
    device_directive_ledger: DeviceDirectiveLedger,
    fingerprint: AccountCreationFingerprint
);

impl AccountCreationBundle {
    /// Hiệu ứng đóng của kế hoạch: đúng hai hiệu ứng genesis
    /// `AuditEntryRecorded { sequence: 1 }` +
    /// `OperationRecorded { sequence: 1 }` đã tiêu thụ trong
    /// bundle, không thực thi lần hai.
    #[must_use]
    pub fn effects(&self) -> &[AccountCreationEffect] {
        &self.effects
    }

    /// Tiêu hao bundle thành từng aggregate để tầng gọi ghi bản ghi
    /// của chúng trong giao dịch tạo. Sau khi tiêu hao không còn
    /// bundle song song nào trong bộ nhớ.
    #[must_use]
    pub fn into_parts(self) -> AccountCreationParts {
        AccountCreationParts {
            device_registry: self.device_registry,
            email_change: self.email_change,
            account_closure: self.account_closure,
            account_lock: self.account_lock,
            vault_backup: self.vault_backup,
            audit_log: self.audit_log,
            quota_ledger: self.quota_ledger,
            operation_ledger: self.operation_ledger,
            device_directive_ledger: self.device_directive_ledger,
            fingerprint: self.fingerprint,
            effects: self.effects,
        }
    }
}

/// Các phần của bundle genesis sau khi tiêu hao theo giá trị (xem
/// [`AccountCreationBundle::into_parts`]). Không
/// `Clone`/`Copy`/`Default`/`Serialize`, `Debug` đã che.
pub struct AccountCreationParts {
    pub device_registry: AccountDeviceRegistry,
    pub email_change: AccountEmailChange,
    pub account_closure: AccountClosure,
    pub account_lock: AccountAccountLock,
    pub vault_backup: AccountVaultBackup,
    pub audit_log: AccountAuditLog,
    pub quota_ledger: AccountQuotaLedger,
    pub operation_ledger: AccountOperationLedger,
    pub device_directive_ledger: DeviceDirectiveLedger,
    pub fingerprint: AccountCreationFingerprint,
    pub effects: Vec<AccountCreationEffect>,
}

/// Lỗi kế hoạch tạo tài khoản phía server. Phân biệt lý do cho nội
/// bộ/test; ra ngoài chỉ có [`AccountCreationError::public_code`]
/// (generic duy nhất cho mọi lý do, kể cả email không khả dụng) và
/// `Display`/`Debug` đã che, cấm đưa ra API hay log.
#[derive(Clone, Copy, PartialEq, Eq, Error)]
pub enum AccountCreationError {
    #[error("account creation not available")]
    InvalidPolicy,
    #[error("account creation not available")]
    IdentityCollision,
    #[error("account creation not available")]
    EmailOtpAssertionMismatch,
    #[error("account creation not available")]
    VaultGenesisAssertionMismatch,
    #[error("account creation not available")]
    EmailOtpAssertionWindowTooLong,
    #[error("account creation not available")]
    EmailOtpAssertionOutsideWindow,
    #[error("account creation not available")]
    VaultGenesisAssertionWindowTooLong,
    #[error("account creation not available")]
    VaultGenesisAssertionOutsideWindow,
    #[error("account creation not available")]
    EmailIdentityUnavailable,
    #[error("account creation not available")]
    EmailIdentityAvailabilityUnknown,
    #[error("account creation not available")]
    InvalidBackupPolicy,
    #[error("account creation not available")]
    InvalidAuditPolicy,
    #[error("account creation not available")]
    InvalidQuotaPolicy,
    #[error("account creation not available")]
    InvalidOperationLedgerPolicy,
    #[error("account creation not available")]
    InvalidOperationLedgerFingerprint,
    #[error("account creation not available")]
    InvalidDirectivePolicy,
    /// Append `AccountCreated` genesis vào sổ nhật ký không cho đúng
    /// hình dạng đã đóng: fail-closed, không trả bundle một phần.
    #[error("account creation not available")]
    AuditAppendRejected,
    /// Constructor genesis/hiệu ứng genesis không cho đúng hình dạng
    /// genesis đã đóng: fail-closed, không trả bundle một phần.
    #[error("account creation not available")]
    GenesisRejected,
}

impl AccountCreationError {
    /// Mã lỗi công khai được phép trả ra ngoài: generic duy nhất
    /// `account.creation_not_available` cho mọi lý do, kể cả danh
    /// tính email không khả dụng/không rõ. Không mã nào phân biệt lý
    /// do từ chối, để không lộ email/tài khoản có tồn tại hay không
    /// (§4.4).
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        PUBLIC_CODE
    }
}

redacted_debug!(
    AccountCreationPolicy,
    RecoverySetup,
    AccountCreationRequest,
    VerifiedAccountEmailOtpAssertion,
    VerifiedVaultGenesisAssertion,
    AccountCreationFingerprint,
    AccountCreationRetryClassification,
    AccountCreationEffect,
    AccountCreationBundle,
    AccountCreationParts,
    AccountCreationError,
);

/// Năm UUID genesis đôi một khác nhau, để không va khóa khử trùng
/// lặp/transplant giữa không gian định danh: một nguồn duy nhất cho
/// kiểm cấu trúc bước 1 của kế hoạch và cấu trúc fingerprint, hai
/// phía không lệch nhau.
fn identity_uuids_distinct(
    operation_id: AccountCreationOperationId,
    account_id: AccountId,
    email_identity: EmailIdentityId,
    device_id: DeviceId,
    backup_operation_id: VaultBackupOperationId,
) -> bool {
    let uuids = [
        operation_id.as_uuid(),
        account_id.as_uuid(),
        email_identity.as_uuid(),
        device_id.as_uuid(),
        backup_operation_id.as_uuid(),
    ];
    uuids
        .iter()
        .enumerate()
        .all(|(index, uuid)| !uuids[index + 1..].contains(uuid))
}

/// Cửa sổ khẳng định genesis dùng chung: độ dài checked không vượt
/// trần (đúng trần được chấp nhận, tràn checked là quá dài), chứa
/// `now` theo `observed_at <= now < valid_until`, không dung sai
/// đồng hồ. Chỉ biến thể lỗi khác nhau theo loại khẳng định.
fn check_assertion_window(
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
    cap_seconds: i64,
    now: UnixSeconds,
    too_long: AccountCreationError,
    outside: AccountCreationError,
) -> Result<(), AccountCreationError> {
    match valid_until.get().checked_sub(observed_at.get()) {
        Some(window) if window <= cap_seconds => {}
        Some(_) | None => return Err(too_long),
    }
    if !(observed_at <= now && now < valid_until) {
        return Err(outside);
    }
    Ok(())
}

/// Pha gắn kết khẳng định exact (bước 2 của kế hoạch): OTP đúng
/// tài khoản/thao tác/danh tính email, két đúng tài khoản/thao
/// tác/thiết bị. Cả hai gắn kết xét trước mọi cửa sổ, nên lệch gắn
/// kết báo lỗi gắn kết kể cả khi khẳng định cũng đã quá hạn; OTP xét
/// trước két.
fn check_assertion_bindings(
    request: &AccountCreationRequest,
    email_otp_assertion: &VerifiedAccountEmailOtpAssertion,
    vault_assertion: &VerifiedVaultGenesisAssertion,
) -> Result<(), AccountCreationError> {
    if email_otp_assertion.account_id != request.account_id
        || email_otp_assertion.operation_id != request.operation_id
        || email_otp_assertion.email_identity != request.email_identity
    {
        return Err(AccountCreationError::EmailOtpAssertionMismatch);
    }
    if vault_assertion.account_id != request.account_id
        || vault_assertion.operation_id != request.operation_id
        || vault_assertion.device_id != request.device_id
    {
        return Err(AccountCreationError::VaultGenesisAssertionMismatch);
    }
    Ok(())
}

/// Pha cửa sổ khẳng định (bước 3 của kế hoạch): cả hai cửa sổ qua
/// [`check_assertion_window`] với cùng trần chính sách và `now`, OTP
/// xét trước két, chỉ biến thể lỗi khác nhau theo loại khẳng định.
fn check_assertion_windows(
    request: &AccountCreationRequest,
    email_otp_assertion: &VerifiedAccountEmailOtpAssertion,
    vault_assertion: &VerifiedVaultGenesisAssertion,
) -> Result<(), AccountCreationError> {
    check_assertion_window(
        email_otp_assertion.observed_at,
        email_otp_assertion.valid_until,
        request.policy.max_assertion_window_seconds,
        request.now,
        AccountCreationError::EmailOtpAssertionWindowTooLong,
        AccountCreationError::EmailOtpAssertionOutsideWindow,
    )?;
    check_assertion_window(
        vault_assertion.observed_at,
        vault_assertion.valid_until,
        request.policy.max_assertion_window_seconds,
        request.now,
        AccountCreationError::VaultGenesisAssertionWindowTooLong,
        AccountCreationError::VaultGenesisAssertionOutsideWindow,
    )
}

/// Ánh xạ lỗi constructor genesis sao lưu: chính sách hỏng phân biệt
/// nội bộ, còn lại fail-closed generic genesis.
fn map_vault_backup_create_error(error: VaultBackupError) -> AccountCreationError {
    match error {
        VaultBackupError::InvalidPolicy => AccountCreationError::InvalidBackupPolicy,
        _ => AccountCreationError::GenesisRejected,
    }
}

/// Production genesis planner: require actual post-genesis headroom before
/// yielding a bundle to a persistence adapter. The underlying pure planner
/// validates authority/intent and builds an atomic bundle; on insufficient
/// capacity the bundle never escapes. Existing exact retries are classified
/// before invoking this function, with no policy re-evaluation.
///
/// # Errors
/// Existing creation errors, including generic invalid audit or ledger policy
/// if the constructed genesis lacks the minimum free capacity.
pub fn plan_production_account_creation(
    request: AccountCreationRequest,
    email_otp_assertion: VerifiedAccountEmailOtpAssertion,
    vault_assertion: VerifiedVaultGenesisAssertion,
) -> Result<AccountCreationBundle, AccountCreationError> {
    let bundle = plan_account_creation(request, email_otp_assertion, vault_assertion)?;
    let audit = bundle.audit_log();
    if audit
        .policy()
        .max_tracked_entries
        .saturating_sub(audit.tracked_count())
        < crate::cto_policy::ACCOUNT_GENESIS_MIN_AUDIT_FREE_ENTRIES
    {
        return Err(AccountCreationError::InvalidAuditPolicy);
    }
    let ledger = bundle.operation_ledger();
    if !crate::cto_policy::production_ledger_has_headroom(
        ledger.policy().max_tracked_entries,
        ledger.entry_count(),
    ) {
        return Err(AccountCreationError::InvalidOperationLedgerPolicy);
    }
    Ok(bundle)
}

/// Lập kế hoạch tạo một tài khoản: xét hai khẳng định genesis đã xác
/// minh rồi dựng bundle genesis nguyên tử, theo đúng thứ tự kiểm cố
/// định và hợp đồng tầng gọi ở doc module. Thuần và xác định, không
/// tự sinh định danh, không tự nhớ lần thử trước: thử lại sau commit
/// do tầng gọi tra sổ khử trùng lặp + phân loại fingerprint trước khi
/// gọi hàm này. Hai khẳng định tiêu hao theo giá trị kể cả khi bị từ
/// chối.
///
/// # Errors
///
/// [`AccountCreationError`] phân biệt lý do cho phía server theo thứ
/// tự kiểm ở doc module; ra ngoài chỉ trả `public_code`. Mọi lỗi đều
/// không trả bundle một phần.
///
/// Structural planner for fixtures/in-memory dev and reusable domain validation.
/// Real newly persisted genesis must use [plan_production_account_creation]
/// after exact-retry lookup, not this lower-level planner directly.
pub fn plan_account_creation(
    request: AccountCreationRequest,
    email_otp_assertion: VerifiedAccountEmailOtpAssertion,
    vault_assertion: VerifiedVaultGenesisAssertion,
) -> Result<AccountCreationBundle, AccountCreationError> {
    // 1. Cấu trúc: trần cửa sổ dương, chính sách sổ nhật ký và sổ
    // quota dương cả hai trục, chính sách sổ khử trùng lặp dương,
    // fingerprint ý định khác 0, năm UUID đôi một khác nhau. Chính
    // sách/fingerprint hỏng thắng gắn kết khẳng định. Chính sách
    // sao lưu kiểm ở bước 5 qua chính constructor genesis sao lưu.
    if request.policy.max_assertion_window_seconds <= 0
        || request.policy.max_assertion_window_seconds
            > crate::cto_policy::OTP_ASSERTION_WINDOW_SECS
    {
        return Err(AccountCreationError::InvalidPolicy);
    }
    request
        .audit_policy
        .validate()
        .map_err(|_| AccountCreationError::InvalidAuditPolicy)?;
    request
        .quota_policy
        .validate()
        .map_err(|_| AccountCreationError::InvalidQuotaPolicy)?;
    request
        .operation_ledger_policy
        .validate()
        .map_err(|_| AccountCreationError::InvalidOperationLedgerPolicy)?;
    request
        .directive_policy
        .validate()
        .map_err(|_| AccountCreationError::InvalidDirectivePolicy)?;
    if request.operation_ledger_fingerprint.is_zero() {
        return Err(AccountCreationError::InvalidOperationLedgerFingerprint);
    }
    if !identity_uuids_distinct(
        request.operation_id,
        request.account_id,
        request.email_identity,
        request.device_id,
        request.backup_operation_id,
    ) {
        return Err(AccountCreationError::IdentityCollision);
    }

    // 2. Gắn kết khẳng định exact, trước cửa sổ.
    check_assertion_bindings(&request, &email_otp_assertion, &vault_assertion)?;

    // 3. Cửa sổ khẳng định: độ dài checked không vượt trần, chứa
    // `now`, không dung sai đồng hồ.
    check_assertion_windows(&request, &email_otp_assertion, &vault_assertion)?;

    // 4. Khả dụng danh tính email: chỉ `Available` qua được, lỗi
    // generic không lộ email tồn tại.
    match request.availability {
        EmailIdentityAvailability::Available => {}
        EmailIdentityAvailability::Unavailable => {
            return Err(AccountCreationError::EmailIdentityUnavailable);
        }
        EmailIdentityAvailability::Unknown => {
            return Err(AccountCreationError::EmailIdentityAvailabilityUnknown);
        }
    }

    // 5. Dựng bundle bằng constructor genesis hiện có, cùng
    // tài khoản/mốc. Ảnh chụp sao lưu suy tại chỗ từ bundle vừa
    // dựng, không nhận từ tầng gọi. Lỗi bất kỳ bước nào hủy cả kế
    // hoạch.
    let device_registry =
        AccountDeviceRegistry::create(request.account_id, request.device_id, request.now);
    let email_change =
        AccountEmailChange::create(request.account_id, request.email_identity, request.now);
    let account_closure = AccountClosure::create(request.account_id, request.now);
    // Genesis trục khóa: `Unlocked`/`lock_epoch = 0`/
    // `generation = 1` qua chính constructor `pub(crate)` của
    // aggregate khóa (không mở visibility); nguồn trục Locked
    // cho restriction hai trục ở wiring phía app fake đã nối
    // (endpoint cấu hình derivation, aggregate vẫn caller giữ).
    let account_lock = AccountAccountLock::create(request.account_id, request.now);
    let backup_snapshot = VaultBackupSnapshot::new(
        request.account_id,
        account_closure.account_state(),
        Some(request.device_id),
        device_registry.trust_state(Some(request.device_id)),
        // Genesis: thiết bị đầu tiên là máy chính (CTO D3).
        device_registry.trust_state(Some(device_registry.primary_device_id())),
        email_change.restriction(),
    );
    let vault_backup = AccountVaultBackup::create(
        request.backup_operation_id,
        &backup_snapshot,
        request.backup_policy,
        request.now,
    )
    .map_err(map_vault_backup_create_error)?;

    let quota_ledger =
        AccountQuotaLedger::create(request.account_id, request.quota_policy, request.now)
            .map_err(map_quota_ledger_create_error)?;
    let mut audit_log =
        AccountAuditLog::create(request.account_id, request.audit_policy, request.now)
            .map_err(map_audit_log_create_error)?;
    let audit_assertion = VerifiedAccountAuditAppendAssertion::from_server_verification(
        request.account_id,
        AccountAuditSource::Genesis(request.operation_id),
        AccountAuditKind::AccountCreated,
        AccountAuditActor::Account {
            device_id: Some(request.device_id),
        },
        AccountAuditSubject::Device(request.device_id),
        request.now,
    );
    let audit_effects = match audit_log.append(audit_assertion, request.now) {
        Ok(AccountAuditOutcome::Applied { effects })
            if effects == [AccountAuditEffect::AuditEntryRecorded { sequence: 1 }] =>
        {
            vec![AccountCreationEffect::AuditEntryRecorded { sequence: 1 }]
        }
        Ok(_) | Err(_) => return Err(AccountCreationError::AuditAppendRejected),
    };
    let (operation_ledger, operation_effect) = AccountOperationLedger::create_genesis(
        request.account_id,
        request.operation_ledger_policy,
        request.operation_id.as_uuid(),
        request.operation_ledger_fingerprint,
        request.now,
    )
    .map_err(map_operation_ledger_create_error)?;
    let mut effects = audit_effects;
    match operation_effect {
        AccountOperationLedgerEffect::OperationRecorded { sequence: 1 } => {
            effects.push(AccountCreationEffect::OperationRecorded { sequence: 1 });
        }
        _ => return Err(AccountCreationError::GenesisRejected),
    }

    let device_directive_ledger = DeviceDirectiveLedger::create_genesis(
        request.account_id,
        request.directive_policy,
        request.now,
    )
    .map_err(map_device_directive_create_error)?;

    let fingerprint =
        AccountCreationFingerprint::from_intent(&request, vault_assertion.recovery_setup);

    // Bất biến bundle genesis exact, kiểm lại trên chính aggregate đã
    // dựng trước khi trả, phủ mọi trục genesis công khai qua getter/
    // bản ghi: chín aggregate cùng tài khoản/mốc tạo, bảy aggregate
    // `generation` 1 (gồm sổ quota rỗng và sổ chỉ thị thiết bị
    // rỗng) và sổ nhật ký/sổ khử trùng lặp `generation` 2,
    // thiết bị đầu tiên là máy chính `Active` duy nhất, đổi email
    // `Idle` đúng danh tính không hạn chế, đóng tài khoản `Active`
    // không nghĩa vụ/kết nối, khóa tài khoản `Unlocked`
    // `lock_epoch` 0 chưa thao tác cuối, sao lưu `NotConfigured` chưa cấu
    // hình/ảnh chụp/pin với thao tác cuối genesis exact, sổ nhật ký
    // `Open` đúng entry `AccountCreated` sequence 1, sổ khử trùng
    // lặp đúng mục genesis sequence 1, fingerprint khớp mọi trục ý
    // định + cấu trúc khả thi, đúng hai hiệu ứng genesis. Constructor đổi hình dạng genesis thì kế hoạch
    // fail-closed thay vì trả bundle lệch brief.
    let genesis_exact = device_registry_genesis_exact(&device_registry, &request)
        && email_change_genesis_exact(&email_change, &request)
        && account_closure_genesis_exact(&account_closure, &request)
        && account_lock_genesis_exact(&account_lock, &request)
        && vault_backup_genesis_exact(&vault_backup, &request)
        && audit_log_genesis_exact(&audit_log, &request)
        && quota_ledger_genesis_exact(&quota_ledger, &request)
        && operation_ledger_genesis_exact(&operation_ledger, &request)
        && device_directive_ledger_genesis_exact(&device_directive_ledger, &request)
        && fingerprint_matches_intent(&fingerprint, &request, vault_assertion.recovery_setup)
        && effects
            == [
                AccountCreationEffect::AuditEntryRecorded { sequence: 1 },
                AccountCreationEffect::OperationRecorded { sequence: 1 },
            ];
    if !genesis_exact {
        return Err(AccountCreationError::GenesisRejected);
    }

    Ok(AccountCreationBundle {
        device_registry,
        email_change,
        account_closure,
        account_lock,
        vault_backup,
        audit_log,
        quota_ledger,
        operation_ledger,
        device_directive_ledger,
        fingerprint,
        effects,
    })
}

/// Ánh xạ lỗi constructor genesis sổ nhật ký: chính sách hỏng phân
/// biệt nội bộ, còn lại coi như append genesis bị từ chối.
fn map_audit_log_create_error(error: AccountAuditLogError) -> AccountCreationError {
    match error {
        AccountAuditLogError::InvalidPolicy => AccountCreationError::InvalidAuditPolicy,
        _ => AccountCreationError::AuditAppendRejected,
    }
}

/// Ánh xạ lỗi constructor genesis sổ quota: chính sách hỏng phân
/// biệt nội bộ, còn lại fail-closed generic genesis.
fn map_quota_ledger_create_error(error: QuotaLedgerError) -> AccountCreationError {
    match error {
        QuotaLedgerError::InvalidPolicy => AccountCreationError::InvalidQuotaPolicy,
        _ => AccountCreationError::GenesisRejected,
    }
}

/// Ánh xạ lỗi constructor genesis sổ khử trùng lặp: chính sách/
/// fingerprint hỏng phân biệt nội bộ (đã kiểm ở bước cấu trúc nên
/// chỉ là phòng thủ), còn lại fail-closed generic genesis.
fn map_operation_ledger_create_error(error: AccountOperationLedgerError) -> AccountCreationError {
    match error {
        AccountOperationLedgerError::InvalidPolicy => {
            AccountCreationError::InvalidOperationLedgerPolicy
        }
        AccountOperationLedgerError::InvalidFingerprint => {
            AccountCreationError::InvalidOperationLedgerFingerprint
        }
        _ => AccountCreationError::GenesisRejected,
    }
}

/// Kiểm bất biến genesis exact từng aggregate trên chính aggregate đã
/// dựng, phủ mọi trục genesis công khai qua getter/bản ghi (xem
/// comment ở bước kiểm trong [`plan_account_creation`]). Constructor
/// đổi hình dạng genesis thì kế hoạch fail-closed thay vì trả bundle
/// lệch brief.
fn device_registry_genesis_exact(
    device_registry: &AccountDeviceRegistry,
    request: &AccountCreationRequest,
) -> bool {
    let genesis_entry_exact = match device_registry.devices() {
        [entry] => {
            entry.device_id == request.device_id
                && entry.status == DeviceStatus::Active
                && entry.enrolled_at == request.now
                && entry.revoked_at.is_none()
        }
        _ => false,
    };
    device_registry.account_id() == request.account_id
        && device_registry.primary_device_id() == request.device_id
        && device_registry.active_primary_device_id() == Some(request.device_id)
        && device_registry.trust_state(Some(request.device_id)) == DeviceTrustState::TrustedPrimary
        && device_registry.generation() == 1
        && device_registry.created_at() == request.now
        && device_registry.last_event_at() == request.now
        && device_registry.last_operation().is_none()
        && genesis_entry_exact
}

fn email_change_genesis_exact(
    email_change: &AccountEmailChange,
    request: &AccountCreationRequest,
) -> bool {
    email_change.account_id() == request.account_id
        && email_change.current_email_identity() == request.email_identity
        && email_change.to_record().state() == EmailChangeState::Idle
        && email_change.pending_change().is_none()
        && email_change.restriction() == AccountRestriction::None
        && email_change.generation() == 1
        && email_change.created_at() == request.now
        && email_change.last_event_at() == request.now
        && email_change.last_operation().is_none()
}

fn account_closure_genesis_exact(
    account_closure: &AccountClosure,
    request: &AccountCreationRequest,
) -> bool {
    account_closure.account_id() == request.account_id
        && account_closure.state() == AccountClosureState::Active
        && account_closure.account_state() == AccountState::Active
        && account_closure.obligations().is_empty()
        && account_closure.connections().is_empty()
        && account_closure.retained_connections().is_empty()
        && account_closure.generation() == 1
        && account_closure.created_at() == request.now
        && account_closure.last_event_at() == request.now
        && account_closure.last_operation().is_none()
}

/// Khóa tài khoản genesis exact: đúng tài khoản yêu cầu,
/// `Unlocked`, `lock_epoch` 0, `generation` 1, lịch sử khởi tạo
/// mở rỗng, chưa thao tác cuối/deadline, mốc tạo/mốc sự kiện
/// cuối đúng `now` qua bản ghi. Aggregate lệch tài khoản/mốc
/// (vd dựng cho tài khoản khác) bị chối fail-closed như mọi
/// aggregate genesis còn lại.
fn account_lock_genesis_exact(
    account_lock: &AccountAccountLock,
    request: &AccountCreationRequest,
) -> bool {
    let record = account_lock.to_record();
    account_lock.account_id() == request.account_id
        && account_lock.state() == AccountLockState::Unlocked
        && account_lock.lock_epoch() == 0
        && account_lock.generation() == 1
        && account_lock.unlock_initiate_history().is_empty()
        && account_lock.last_operation().is_none()
        && account_lock.unlock_deadline().is_none()
        && record.account_id == request.account_id
        && record.state == AccountLockState::Unlocked
        && record.unlock_initiate_history.is_empty()
        && record.lock_epoch == 0
        && record.last_operation.is_none()
        && record.created_at == request.now
        && record.last_event_at == request.now
        && record.generation == 1
}

fn vault_backup_genesis_exact(
    vault_backup: &AccountVaultBackup,
    request: &AccountCreationRequest,
) -> bool {
    let last_operation = vault_backup.last_operation();
    vault_backup.account_id() == request.account_id
        && vault_backup.state() == VaultBackupState::NotConfigured
        && vault_backup.settings().is_none()
        && vault_backup.snapshots().is_empty()
        && vault_backup.restore_pin().is_none()
        && vault_backup.next_sequence() == 1
        && vault_backup.pruned_through_sequence() == 0
        && vault_backup.generation() == 1
        && vault_backup.created_at() == request.now
        && vault_backup.last_event_at() == request.now
        && last_operation.id == request.backup_operation_id
        && last_operation.recorded_at == request.now
        && last_operation.outcome == VaultBackupRecordedOutcome::Applied
        && last_operation.fingerprint
            == VaultBackupOperationFingerprint {
                kind: VaultBackupFingerprintKind::Create {
                    device_id: request.device_id,
                },
                base_generation: 0,
                resulting_generation: 1,
                resulting_state: VaultBackupState::NotConfigured,
                resulting_settings: None,
                resulting_next_sequence: 1,
                resulting_pruned_through_sequence: 0,
            }
}

fn audit_log_genesis_exact(audit_log: &AccountAuditLog, request: &AccountCreationRequest) -> bool {
    // Trục genesis suy lại độc lập từ yêu cầu (không nhận trục đã
    // dùng để mint khẳng định) để trục gán nhầm khi dựng vẫn bị bắt;
    // một bộ trục dùng cho cả entry lẫn fingerprint dưới đây.
    let source = AccountAuditSource::Genesis(request.operation_id);
    let actor = AccountAuditActor::Account {
        device_id: Some(request.device_id),
    };
    let subject = AccountAuditSubject::Device(request.device_id);
    let record = audit_log.to_record();
    let genesis_entry_exact = match record.entries() {
        [entry] => {
            entry.sequence == 1
                && entry.source == source
                && entry.kind == AccountAuditKind::AccountCreated
                && entry.actor == actor
                && entry.subject == subject
                && entry.occurred_at == request.now
        }
        _ => false,
    };
    audit_log.account_id() == request.account_id
        && audit_log.policy() == request.audit_policy
        && audit_log.phase() == AccountAuditLogPhase::Open
        && audit_log.generation() == 2
        && audit_log.first_sequence() == 1
        && audit_log.last_sequence() == 1
        && audit_log.tracked_count() == 1
        && audit_log.purged_count() == 0
        && record.created_at() == request.now
        && record.last_occurred_at() == Some(request.now)
        && record.last_operation()
            == Some(&AccountAuditOperationFingerprint::Append {
                source,
                kind: AccountAuditKind::AccountCreated,
                actor,
                subject,
                occurred_at: request.now,
                sequence: 1,
                resulting_generation: 2,
            })
        && genesis_entry_exact
}

fn quota_ledger_genesis_exact(
    quota_ledger: &AccountQuotaLedger,
    request: &AccountCreationRequest,
) -> bool {
    let record = quota_ledger.to_record();
    let totals = quota_ledger.totals();
    quota_ledger.account_id() == request.account_id
        && quota_ledger.policy() == request.quota_policy
        && quota_ledger.phase() == QuotaLedgerPhase::Open
        && quota_ledger.generation() == 1
        && quota_ledger.created_at() == request.now
        && quota_ledger.closed_at().is_none()
        && quota_ledger.last_occurred_at().is_none()
        && quota_ledger.tracked_count() == 0
        && totals.used_bytes == 0
        && totals.reserved_bytes == 0
        && totals.migration_held_bytes == 0
        && record.entries().is_empty()
        && record.markers().is_empty()
        && record.last_operation().is_none()
        && record.last_operation_at() == request.now
}

/// Sổ khử trùng lặp genesis exact: đúng tài khoản/chính sách yêu
/// cầu, một mục sequence 1 chính thao tác tạo (`generation` 2),
/// tra exact UUID thao tác tạo với fingerprint yêu cầu trả tóm tắt
/// genesis, lệch fingerprint là xung đột.
fn operation_ledger_genesis_exact(
    operation_ledger: &AccountOperationLedger,
    request: &AccountCreationRequest,
) -> bool {
    use crate::operation_ledger::{
        AccountCreationOperationKind, AccountCreationRecordedOutcome, OperationFamily,
        OperationKind, OperationLookupOutcome, OperationRecordedOutcome, OperationTarget,
    };

    operation_ledger.account_id() == request.account_id
        && operation_ledger.policy() == request.operation_ledger_policy
        && operation_ledger.generation() == 2
        && operation_ledger.last_sequence() == 1
        && operation_ledger.entry_count() == 1
        && operation_ledger.last_recorded_at() == Some(request.now)
        && matches!(
            operation_ledger.lookup(
                request.operation_id.as_uuid(),
                OperationFamily::AccountCreation,
                OperationKind::AccountCreation(AccountCreationOperationKind::Create),
                OperationTarget::Account(request.account_id),
                request.operation_ledger_fingerprint,
                None,
            ),
            OperationLookupOutcome::ExactRetry(summary)
                if summary.sequence() == 1
                    && summary.outcome()
                        == OperationRecordedOutcome::AccountCreation(
                            AccountCreationRecordedOutcome::Created
                        )
                    && summary.resulting_generation().is_none()
                    && summary.recorded_at() == request.now
        )
}

/// Ánh xạ lỗi constructor genesis sổ chỉ thị thiết bị: chính sách
/// hỏng phân biệt nội bộ (đã kiểm ở bước cấu trúc nên chỉ là phòng
/// thủ), còn lại fail-closed generic genesis.
fn map_device_directive_create_error(error: DeviceDirectiveLedgerError) -> AccountCreationError {
    match error {
        DeviceDirectiveLedgerError::InvalidPolicy => AccountCreationError::InvalidDirectivePolicy,
        _ => AccountCreationError::GenesisRejected,
    }
}

/// Sổ chỉ thị thiết bị genesis exact: đúng tài khoản/chính sách yêu
/// cầu, rỗng, `generation` 1, mốc tạo/mốc sự kiện cuối đúng `now`,
/// chưa sequence/mục purge nào.
fn device_directive_ledger_genesis_exact(
    ledger: &DeviceDirectiveLedger,
    request: &AccountCreationRequest,
) -> bool {
    let record = ledger.to_record();
    ledger.account_id() == request.account_id
        && ledger.policy() == request.directive_policy
        && ledger.generation() == 1
        && ledger.tracked_count() == 0
        && ledger.pending_count(request.device_id) == 0
        && record.created_at == request.now
        && record.last_event_at == request.now
        && record.last_sequence == 0
        && record.purged_count == 0
        && record.entries.is_empty()
}

/// Fingerprint khớp mọi trục ý định của yêu cầu + lựa chọn khôi phục
/// và cấu trúc khả thi: kiểm tường minh từng trục thay vì so với
/// fingerprint dựng lại bằng cùng constructor, để trục bị gán nhầm
/// khi dựng vẫn bị bắt.
fn fingerprint_matches_intent(
    fingerprint: &AccountCreationFingerprint,
    request: &AccountCreationRequest,
    recovery_setup: RecoverySetup,
) -> bool {
    fingerprint.is_structurally_valid()
        && fingerprint.operation_id() == request.operation_id
        && fingerprint.account_id() == request.account_id
        && fingerprint.email_identity() == request.email_identity
        && fingerprint.device_id() == request.device_id
        && fingerprint.backup_operation_id() == request.backup_operation_id
        && fingerprint.recovery_setup() == recovery_setup
        && fingerprint.operation_ledger_fingerprint() == request.operation_ledger_fingerprint
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account_closure::{
        AccountClosurePolicy, AccountClosureSnapshot, ActiveVaultTransferState, BackupDisposition,
        ClosureConfirmationEvidence, PlanItem,
    };
    use crate::cloud_connection::{
        AccountCloudConnection, CloudConnectionPolicy, CloudConnectionSnapshot, CloudProvider,
        VerifiedCloudConnectAssertion,
    };
    use crate::device_registry::{
        DeviceRegistryOutcome, DeviceRegistryPolicy, DeviceRegistrySnapshot, EnrollmentEvidence,
        VerifiedPrimaryDeviceApprovalAssertion,
    };
    use crate::email_change::{
        EmailChangeOutcome, EmailChangePolicy, EmailChangeSnapshot, EmailOtpPurpose,
        VerifiedEmailOtpAssertion,
    };
    use crate::ids::{
        AccountClosureId, AccountClosureOperationId, BackupDestinationId,
        CloudConnectionOperationId, DeviceOperationId, EmailChangeId, EmailChangeOperationId,
        OAuthScopeBindingId, ProviderAccountRefId, SensitiveOperationId,
        SpaceCloudMigrationOperationId, SpaceConfigOperationId, SpaceCreationOperationId, SpaceId,
        StorageConnectionId,
    };
    use crate::lease::AccessMode;
    use crate::lifecycle::DeleteMode;
    use crate::permission::MemberPermissions;
    use crate::sensitive_action::{
        EmailChangeVariant, ReauthenticationMethod, RestrictionInitiator, SensitiveAction,
        SensitiveActionContext, SensitiveActionGrant, SensitiveActionPolicy, SessionAuthentication,
        VerifiedReauthentication, authorize_sensitive_action,
    };
    use crate::space_audit_log::SpaceAuditLogPolicy;
    use crate::space_config::{SpaceConfig, UnknownDevicePolicy};
    use crate::space_creation::{
        SpaceCreationAuthority, SpaceCreationRequest, plan_space_creation,
    };
    use crate::vault_backup::{
        BackupDestinationKind, BackupMode, BackupNetworkPolicy, BackupSettings, VaultBackupOutcome,
    };
    use uuid::Uuid;

    const T0: i64 = 1_700_000_000;

    fn at(offset_secs: i64) -> UnixSeconds {
        UnixSeconds::new(T0 + offset_secs)
    }

    fn id<T>(raw: u128, from: fn(Uuid) -> Option<T>) -> T {
        from(Uuid::from_u128(raw)).unwrap()
    }

    fn operation() -> AccountCreationOperationId {
        id(1000, AccountCreationOperationId::from_uuid)
    }
    fn account() -> AccountId {
        id(1, AccountId::from_uuid)
    }
    fn other_account() -> AccountId {
        id(2, AccountId::from_uuid)
    }
    fn email() -> EmailIdentityId {
        id(300, EmailIdentityId::from_uuid)
    }
    fn other_email() -> EmailIdentityId {
        id(301, EmailIdentityId::from_uuid)
    }
    fn device() -> DeviceId {
        id(10, DeviceId::from_uuid)
    }
    fn other_device() -> DeviceId {
        id(11, DeviceId::from_uuid)
    }
    fn backup_operation() -> VaultBackupOperationId {
        id(1001, VaultBackupOperationId::from_uuid)
    }

    fn backup_policy() -> VaultBackupPolicy {
        VaultBackupPolicy {
            max_assertion_window_seconds: 300,
            min_retained_complete: 2,
            max_tracked_snapshots: 6,
            restore_pin_ttl_seconds: 3600,
        }
    }

    fn audit_policy() -> AccountAuditLogPolicy {
        AccountAuditLogPolicy {
            max_tracked_entries: 100,
            retention_seconds: 90 * 24 * 60 * 60,
        }
    }

    fn quota_policy() -> AccountQuotaLedgerPolicy {
        AccountQuotaLedgerPolicy {
            max_tracked_entries: 1000,
            terminal_retention_seconds: 90 * 24 * 60 * 60,
        }
    }

    fn operation_ledger_policy() -> AccountOperationLedgerPolicy {
        AccountOperationLedgerPolicy {
            max_tracked_entries: 10_000,
        }
    }

    fn directive_policy() -> DeviceDirectivePolicy {
        DeviceDirectivePolicy {
            max_tracked_entries: 100,
            terminal_retention_seconds: 90 * 24 * 60 * 60,
            max_assertion_window_seconds: 600,
        }
    }

    fn operation_ledger_fingerprint() -> OperationIntentFingerprint {
        OperationIntentFingerprint::from_bytes([0x5A; 32])
    }

    fn request() -> AccountCreationRequest {
        AccountCreationRequest {
            operation_id: operation(),
            account_id: account(),
            email_identity: email(),
            device_id: device(),
            backup_operation_id: backup_operation(),
            availability: EmailIdentityAvailability::Available,
            policy: AccountCreationPolicy {
                max_assertion_window_seconds: 600,
            },
            backup_policy: backup_policy(),
            audit_policy: audit_policy(),
            quota_policy: quota_policy(),
            operation_ledger_policy: operation_ledger_policy(),
            operation_ledger_fingerprint: operation_ledger_fingerprint(),
            directive_policy: directive_policy(),
            now: at(0),
        }
    }

    fn otp_assertion() -> VerifiedAccountEmailOtpAssertion {
        VerifiedAccountEmailOtpAssertion::from_server_verification(
            account(),
            operation(),
            email(),
            at(-60),
            at(240),
        )
    }

    fn vault_assertion(setup: RecoverySetup) -> VerifiedVaultGenesisAssertion {
        VerifiedVaultGenesisAssertion::from_server_verification(
            account(),
            operation(),
            device(),
            setup,
            at(-60),
            at(240),
        )
    }

    #[test]
    fn production_account_genesis_requires_post_genesis_headroom_only_for_new_creation() {
        let plan = |audit_cap, ledger_cap| {
            let mut req = request();
            req.audit_policy.max_tracked_entries = audit_cap;
            req.operation_ledger_policy.max_tracked_entries = ledger_cap;
            plan_production_account_creation(
                req,
                otp_assertion(),
                vault_assertion(RecoverySetup::File),
            )
        };
        assert_eq!(
            plan(2, 20).err(),
            Some(AccountCreationError::InvalidAuditPolicy)
        );
        assert_eq!(
            plan(3, 19).err(),
            Some(AccountCreationError::InvalidOperationLedgerPolicy)
        );
        let accepted = plan(3, 20).unwrap();
        assert_eq!(accepted.audit_log().tracked_count(), 1);
        assert_eq!(accepted.audit_log().policy().max_tracked_entries, 3);
        assert_eq!(accepted.operation_ledger().entry_count(), 1);
        assert_eq!(accepted.operation_ledger().policy().max_tracked_entries, 20);
        plan(
            crate::cto_policy::SECURITY_AUDIT_MAX_ENTRIES,
            crate::cto_policy::ACCOUNT_OPERATION_LEDGER_MAX_ENTRIES,
        )
        .unwrap();

        // The structural planner remains suitable for intentional tiny-cap fixtures.
        // A later server-policy change cannot invalidate an exact committed retry.
        let mut tiny = request();
        tiny.audit_policy.max_tracked_entries = 1;
        tiny.operation_ledger_policy.max_tracked_entries = 1;
        let existing =
            plan_account_creation(tiny, otp_assertion(), vault_assertion(RecoverySetup::File))
                .unwrap();
        assert_eq!(existing.audit_log().tracked_count(), 1);
        assert_eq!(existing.operation_ledger().entry_count(), 1);
        assert_eq!(
            accepted
                .fingerprint()
                .classify_retry(existing.fingerprint()),
            AccountCreationRetryClassification::ExactRetry
        );
    }

    fn plan_default(setup: RecoverySetup) -> AccountCreationBundle {
        plan_account_creation(request(), otp_assertion(), vault_assertion(setup)).unwrap()
    }

    fn assert_genesis_exact(bundle: &AccountCreationBundle, setup: RecoverySetup) {
        let registry = bundle.device_registry();
        assert_eq!(registry.account_id(), account());
        assert_eq!(registry.primary_device_id(), device());
        assert_eq!(registry.active_primary_device_id(), Some(device()));
        assert_eq!(
            registry.trust_state(Some(device())),
            DeviceTrustState::TrustedPrimary
        );
        assert_eq!(registry.generation(), 1);
        assert_eq!(registry.created_at(), at(0));
        assert_eq!(registry.last_event_at(), at(0));
        assert_eq!(registry.last_operation(), None);
        let entries = registry.devices();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].device_id, device());
        assert_eq!(entries[0].status, DeviceStatus::Active);
        assert_eq!(entries[0].enrolled_at, at(0));
        assert_eq!(entries[0].revoked_at, None);

        let email_change = bundle.email_change();
        assert_eq!(email_change.account_id(), account());
        assert_eq!(email_change.current_email_identity(), email());
        assert_eq!(email_change.to_record().state(), EmailChangeState::Idle);
        assert_eq!(email_change.pending_change(), None);
        assert_eq!(email_change.restriction(), AccountRestriction::None);
        assert_eq!(email_change.generation(), 1);
        assert_eq!(email_change.created_at(), at(0));
        assert_eq!(email_change.last_event_at(), at(0));
        assert_eq!(email_change.last_operation(), None);

        let closure = bundle.account_closure();
        assert_eq!(closure.account_id(), account());
        assert_eq!(closure.state(), AccountClosureState::Active);
        assert_eq!(closure.account_state(), AccountState::Active);
        assert!(closure.obligations().is_empty());
        assert!(closure.connections().is_empty());
        assert!(closure.retained_connections().is_empty());
        assert_eq!(closure.generation(), 1);
        assert_eq!(closure.created_at(), at(0));
        assert_eq!(closure.last_event_at(), at(0));
        assert_eq!(closure.last_operation(), None);

        let account_lock = bundle.account_lock();
        assert_eq!(account_lock.account_id(), account());
        assert_eq!(account_lock.state(), AccountLockState::Unlocked);
        assert_eq!(account_lock.lock_epoch(), 0);
        assert_eq!(account_lock.generation(), 1);
        assert!(account_lock.unlock_initiate_history().is_empty());
        assert_eq!(account_lock.last_operation(), None);
        assert_eq!(account_lock.unlock_deadline(), None);
        let lock_record = account_lock.to_record();
        assert_eq!(lock_record.account_id, account());
        assert_eq!(lock_record.state, AccountLockState::Unlocked);
        assert!(lock_record.unlock_initiate_history.is_empty());
        assert_eq!(lock_record.lock_epoch, 0);
        assert_eq!(lock_record.last_operation, None);
        assert_eq!(lock_record.created_at, at(0));
        assert_eq!(lock_record.last_event_at, at(0));
        assert_eq!(lock_record.generation, 1);

        let backup = bundle.vault_backup();
        assert_eq!(backup.account_id(), account());
        assert_eq!(backup.state(), VaultBackupState::NotConfigured);
        assert_eq!(backup.settings(), None);
        assert!(backup.snapshots().is_empty());
        assert!(backup.restore_pin().is_none());
        assert_eq!(backup.next_sequence(), 1);
        assert_eq!(backup.pruned_through_sequence(), 0);
        assert_eq!(backup.generation(), 1);
        assert_eq!(backup.created_at(), at(0));
        assert_eq!(backup.last_event_at(), at(0));
        let last = backup.last_operation();
        assert_eq!(last.id, backup_operation());
        assert_eq!(last.recorded_at, at(0));
        assert_eq!(last.outcome, VaultBackupRecordedOutcome::Applied);
        assert_eq!(
            last.fingerprint,
            VaultBackupOperationFingerprint {
                kind: VaultBackupFingerprintKind::Create {
                    device_id: device(),
                },
                base_generation: 0,
                resulting_generation: 1,
                resulting_state: VaultBackupState::NotConfigured,
                resulting_settings: None,
                resulting_next_sequence: 1,
                resulting_pruned_through_sequence: 0,
            }
        );

        let audit_log = bundle.audit_log();
        assert_eq!(audit_log.account_id(), account());
        assert_eq!(audit_log.policy(), audit_policy());
        assert_eq!(audit_log.phase(), AccountAuditLogPhase::Open);
        assert_eq!(audit_log.generation(), 2);
        assert_eq!(audit_log.first_sequence(), 1);
        assert_eq!(audit_log.last_sequence(), 1);
        assert_eq!(audit_log.tracked_count(), 1);
        assert_eq!(audit_log.purged_count(), 0);
        let audit_record = audit_log.to_record();
        assert_eq!(audit_record.created_at(), at(0));
        assert_eq!(audit_record.last_occurred_at(), Some(at(0)));
        assert_eq!(audit_record.entries().len(), 1);
        let genesis_entry = &audit_record.entries()[0];
        assert_eq!(genesis_entry.sequence, 1);
        assert_eq!(
            genesis_entry.source,
            AccountAuditSource::Genesis(operation())
        );
        assert_eq!(genesis_entry.kind, AccountAuditKind::AccountCreated);
        assert_eq!(
            genesis_entry.actor,
            AccountAuditActor::Account {
                device_id: Some(device())
            }
        );
        assert_eq!(genesis_entry.subject, AccountAuditSubject::Device(device()));
        assert_eq!(genesis_entry.occurred_at, at(0));

        let quota_ledger = bundle.quota_ledger();
        assert_eq!(quota_ledger.account_id(), account());
        assert_eq!(quota_ledger.policy(), quota_policy());
        assert_eq!(quota_ledger.phase(), QuotaLedgerPhase::Open);
        assert_eq!(quota_ledger.generation(), 1);
        assert_eq!(quota_ledger.created_at(), at(0));
        assert_eq!(quota_ledger.closed_at(), None);
        assert_eq!(quota_ledger.last_occurred_at(), None);
        assert_eq!(quota_ledger.tracked_count(), 0);
        assert_eq!(quota_ledger.totals().used_bytes, 0);
        assert_eq!(quota_ledger.totals().reserved_bytes, 0);
        assert_eq!(quota_ledger.totals().migration_held_bytes, 0);
        let quota_record = quota_ledger.to_record();
        assert!(quota_record.entries().is_empty());
        assert!(quota_record.markers().is_empty());
        assert_eq!(quota_record.last_operation(), None);
        assert_eq!(quota_record.last_operation_at(), at(0));

        let fingerprint = bundle.fingerprint();
        assert_eq!(fingerprint.operation_id(), operation());
        assert_eq!(fingerprint.account_id(), account());
        assert_eq!(fingerprint.email_identity(), email());
        assert_eq!(fingerprint.device_id(), device());
        assert_eq!(fingerprint.backup_operation_id(), backup_operation());
        assert_eq!(fingerprint.recovery_setup(), setup);

        let operation_ledger = bundle.operation_ledger();
        assert_eq!(operation_ledger.account_id(), account());
        assert_eq!(operation_ledger.policy(), operation_ledger_policy());
        assert_eq!(operation_ledger.generation(), 2);
        assert_eq!(operation_ledger.last_sequence(), 1);
        assert_eq!(operation_ledger.entry_count(), 1);
        assert_eq!(operation_ledger.last_recorded_at(), Some(at(0)));

        let directive_ledger = bundle.device_directive_ledger();
        assert_eq!(directive_ledger.account_id(), account());
        assert_eq!(directive_ledger.policy(), directive_policy());
        assert_eq!(directive_ledger.generation(), 1);
        assert_eq!(directive_ledger.tracked_count(), 0);
        assert_eq!(directive_ledger.pending_count(device()), 0);
        let directive_record = directive_ledger.to_record();
        assert_eq!(directive_record.created_at, at(0));
        assert_eq!(directive_record.last_event_at, at(0));
        assert_eq!(directive_record.last_sequence, 0);
        assert_eq!(directive_record.purged_count, 0);
        assert!(directive_record.entries.is_empty());

        assert_eq!(
            bundle.effects(),
            [
                AccountCreationEffect::AuditEntryRecorded { sequence: 1 },
                AccountCreationEffect::OperationRecorded { sequence: 1 },
            ]
        );
    }

    #[test]
    fn success_file_recovery_bundle_genesis_exact() {
        let bundle = plan_default(RecoverySetup::File);
        assert_genesis_exact(&bundle, RecoverySetup::File);
    }

    #[test]
    fn success_phrase_recovery_bundle_genesis_exact() {
        let bundle = plan_default(RecoverySetup::Phrase);
        assert_genesis_exact(&bundle, RecoverySetup::Phrase);
    }

    #[test]
    fn success_into_parts_consumes_bundle() {
        let parts = plan_default(RecoverySetup::File).into_parts();
        assert_eq!(parts.device_registry.account_id(), account());
        assert_eq!(parts.email_change.current_email_identity(), email());
        assert_eq!(parts.account_closure.state(), AccountClosureState::Active);
        assert_eq!(parts.account_lock.account_id(), account());
        assert_eq!(parts.account_lock.state(), AccountLockState::Unlocked);
        assert_eq!(parts.account_lock.lock_epoch(), 0);
        assert_eq!(parts.account_lock.generation(), 1);
        assert_eq!(parts.vault_backup.state(), VaultBackupState::NotConfigured);
        assert_eq!(parts.audit_log.generation(), 2);
        assert_eq!(parts.audit_log.last_sequence(), 1);
        assert_eq!(parts.quota_ledger.account_id(), account());
        assert_eq!(parts.quota_ledger.generation(), 1);
        assert_eq!(parts.quota_ledger.phase(), QuotaLedgerPhase::Open);
        assert_eq!(parts.quota_ledger.tracked_count(), 0);
        assert_eq!(parts.operation_ledger.account_id(), account());
        assert_eq!(parts.operation_ledger.generation(), 2);
        assert_eq!(parts.operation_ledger.last_sequence(), 1);
        assert_eq!(parts.device_directive_ledger.account_id(), account());
        assert_eq!(parts.device_directive_ledger.policy(), directive_policy());
        assert_eq!(parts.device_directive_ledger.generation(), 1);
        assert_eq!(parts.device_directive_ledger.tracked_count(), 0);
        assert_eq!(parts.fingerprint.account_id(), account());
        assert_eq!(
            parts.effects,
            [
                AccountCreationEffect::AuditEntryRecorded { sequence: 1 },
                AccountCreationEffect::OperationRecorded { sequence: 1 },
            ]
        );
    }

    #[test]
    fn genesis_account_lock_unlocked_epoch_zero_and_exact_check_rejects_mismatch() {
        // Genesis mang khóa tài khoản Unlocked/epoch 0/
        // generation 1 đúng tài khoản, qua cả getter bundle lẫn
        // parts sau tiêu hao; đây là nguồn trục Locked cho
        // restriction hai trục ở wiring phía app fake đã nối
        // (endpoint cấu hình derivation, aggregate caller giữ).
        let bundle = plan_default(RecoverySetup::File);
        let account_lock = bundle.account_lock();
        assert_eq!(account_lock.account_id(), account());
        assert_eq!(account_lock.state(), AccountLockState::Unlocked);
        assert_eq!(account_lock.lock_epoch(), 0);
        assert_eq!(account_lock.generation(), 1);
        assert!(account_lock_genesis_exact(account_lock, &request()));
        let parts = bundle.into_parts();
        assert_eq!(parts.account_lock.account_id(), account());
        assert_eq!(parts.account_lock.state(), AccountLockState::Unlocked);
        assert_eq!(parts.account_lock.lock_epoch(), 0);
        assert_eq!(parts.account_lock.generation(), 1);
        assert!(account_lock_genesis_exact(&parts.account_lock, &request()));

        // Genesis-exact chối aggregate lệch tài khoản và lệch
        // mốc tạo, theo khuôn email_change/closure: khóa dựng
        // cho tài khoản khác hoặc mốc khác không qua được kiểm
        // của yêu cầu này.
        let foreign = AccountAccountLock::create(other_account(), at(0));
        assert!(!account_lock_genesis_exact(&foreign, &request()));
        let shifted = AccountAccountLock::create(account(), at(60));
        assert!(!account_lock_genesis_exact(&shifted, &request()));
        let mut later_request = request();
        later_request.now = at(60);
        assert!(account_lock_genesis_exact(&shifted, &later_request));
        assert!(!account_lock_genesis_exact(
            &parts.account_lock,
            &later_request
        ));
    }

    #[test]
    fn plan_is_deterministic_same_intent_same_fingerprint_and_effects() {
        let first = plan_default(RecoverySetup::Phrase);
        let second = plan_default(RecoverySetup::Phrase);
        assert_eq!(first.fingerprint(), second.fingerprint());
        assert_eq!(first.effects(), second.effects());
    }

    #[test]
    fn fingerprint_ignores_now_window_cap_and_backup_policy() {
        // Khả dụng không phải trục fingerprint (chỉ `Available` qua
        // được nên không dựng được bundle với khả dụng khác); các
        // trục ảnh chụp còn lại đổi mà ý định giữ nguyên thì
        // fingerprint không đổi.
        let baseline = plan_default(RecoverySetup::File);
        let mut shifted = request();
        shifted.now = at(120);
        shifted.policy = AccountCreationPolicy {
            max_assertion_window_seconds: 60,
        };
        shifted.backup_policy = VaultBackupPolicy {
            max_assertion_window_seconds: 60,
            min_retained_complete: 3,
            max_tracked_snapshots: 6,
            restore_pin_ttl_seconds: 60,
        };
        let bundle = plan_account_creation(
            shifted,
            VerifiedAccountEmailOtpAssertion::from_server_verification(
                account(),
                operation(),
                email(),
                at(90),
                at(150),
            ),
            VerifiedVaultGenesisAssertion::from_server_verification(
                account(),
                operation(),
                device(),
                RecoverySetup::File,
                at(90),
                at(150),
            ),
        )
        .unwrap();
        assert_eq!(bundle.fingerprint(), baseline.fingerprint());
        assert_eq!(
            bundle.fingerprint().classify_retry(baseline.fingerprint()),
            AccountCreationRetryClassification::ExactRetry
        );
    }

    #[test]
    fn assertion_getters_expose_exact_binding() {
        let otp = otp_assertion();
        assert_eq!(otp.account_id(), account());
        assert_eq!(otp.operation_id(), operation());
        assert_eq!(otp.email_identity(), email());
        assert_eq!(otp.observed_at(), at(-60));
        assert_eq!(otp.valid_until(), at(240));

        let vault = vault_assertion(RecoverySetup::Phrase);
        assert_eq!(vault.account_id(), account());
        assert_eq!(vault.operation_id(), operation());
        assert_eq!(vault.device_id(), device());
        assert_eq!(vault.recovery_setup(), RecoverySetup::Phrase);
        assert_eq!(vault.observed_at(), at(-60));
        assert_eq!(vault.valid_until(), at(240));
    }

    #[test]
    fn cto_window_cap_matrix_entry_boundaries_and_binding_precedence() {
        // Ma trận trần CTO 600 qua entry thật plan_account_creation
        // (cửa sổ khẳng định dài 300): 599/600 qua, 601/0/-1/
        // i64::MAX InvalidPolicy ở bước cấu trúc; struct-literal
        // và gán lại trường pub đều bị chặn, 601 thắng gắn kết lệch.
        for cap in [599, 600] {
            let mut req = request();
            req.policy.max_assertion_window_seconds = cap;
            assert!(
                plan_account_creation(req, otp_assertion(), vault_assertion(RecoverySetup::File),)
                    .is_ok(),
                "cap={cap}"
            );
        }
        let mut pub_policy = AccountCreationPolicy::cto();
        pub_policy.max_assertion_window_seconds = 601;
        for policy_value in [
            AccountCreationPolicy {
                max_assertion_window_seconds: 601,
            },
            AccountCreationPolicy {
                max_assertion_window_seconds: 0,
            },
            AccountCreationPolicy {
                max_assertion_window_seconds: -1,
            },
            AccountCreationPolicy {
                max_assertion_window_seconds: i64::MAX,
            },
            pub_policy,
        ] {
            let mut req = request();
            req.policy = policy_value;
            assert_eq!(
                plan_account_creation(req, otp_assertion(), vault_assertion(RecoverySetup::File),)
                    .err(),
                Some(AccountCreationError::InvalidPolicy)
            );
        }
        // 601 thắng gắn kết OTP lệch (bước cấu trúc trước gắn kết).
        let mut req = request();
        req.policy.max_assertion_window_seconds = 601;
        assert_eq!(
            plan_account_creation(
                req,
                VerifiedAccountEmailOtpAssertion::from_server_verification(
                    other_account(),
                    operation(),
                    email(),
                    at(-60),
                    at(240),
                ),
                vault_assertion(RecoverySetup::File),
            )
            .err(),
            Some(AccountCreationError::InvalidPolicy)
        );
        // Biên độ dài đúng trần/quá 1, now = valid-1/valid,
        // observed > now, tràn MIN..MAX không panic.
        let plan_window = |now: i64, observed: i64, valid: i64| {
            let mut req = request();
            req.now = UnixSeconds::new(now);
            plan_account_creation(
                req,
                qa_otp(
                    account(),
                    operation(),
                    email(),
                    UnixSeconds::new(observed),
                    UnixSeconds::new(valid),
                ),
                qa_vault(
                    account(),
                    operation(),
                    device(),
                    UnixSeconds::new(observed),
                    UnixSeconds::new(valid),
                ),
            )
        };
        assert!(plan_window(0, 0, 600).is_ok());
        assert_eq!(
            plan_window(0, 0, 601).err(),
            Some(AccountCreationError::EmailOtpAssertionWindowTooLong)
        );
        assert!(plan_window(599, 0, 600).is_ok());
        assert_eq!(
            plan_window(600, 0, 600).err(),
            Some(AccountCreationError::EmailOtpAssertionOutsideWindow)
        );
        assert_eq!(
            plan_window(0, 1, 600).err(),
            Some(AccountCreationError::EmailOtpAssertionOutsideWindow)
        );
        assert_eq!(
            plan_window(0, i64::MIN, i64::MAX).err(),
            Some(AccountCreationError::EmailOtpAssertionWindowTooLong)
        );
    }

    /// QA bổ sung: trường trần dùng chung 600 áp cả khẳng định
    /// nghi thức két — OTP đúng trần nhưng vault dài 601 là
    /// `VaultGenesisAssertionWindowTooLong`; cả hai quá dài thì
    /// OTP xét trước; cửa sổ vault rỗng/đảo là Outside.
    #[test]
    fn qa_vault_assertion_shares_600_cap_and_otp_order() {
        let plan = |otp_valid: i64, vault_observed: i64, vault_valid: i64| {
            let mut req = request();
            req.now = at(0);
            req.policy.max_assertion_window_seconds = 600;
            plan_account_creation(
                req,
                qa_otp(account(), operation(), email(), at(0), at(otp_valid)),
                qa_vault(
                    account(),
                    operation(),
                    device(),
                    at(vault_observed),
                    at(vault_valid),
                ),
            )
        };
        assert!(plan(600, 0, 600).is_ok());
        assert_eq!(
            plan(600, 0, 601).err(),
            Some(AccountCreationError::VaultGenesisAssertionWindowTooLong)
        );
        assert_eq!(
            plan(601, 0, 601).err(),
            Some(AccountCreationError::EmailOtpAssertionWindowTooLong)
        );
        assert_eq!(
            plan(600, 0, 0).err(),
            Some(AccountCreationError::VaultGenesisAssertionOutsideWindow)
        );
        assert_eq!(
            plan(600, 10, 5).err(),
            Some(AccountCreationError::VaultGenesisAssertionOutsideWindow)
        );
    }

    /// QA bổ sung: policy con trong yêu cầu genesis cũng bị trần
    /// cửa sổ của aggregate đích — directive 901 là
    /// `InvalidDirectivePolicy` ở bước cấu trúc, backup 301 là
    /// `InvalidBackupPolicy` ở bước bundle.
    #[test]
    fn qa_sub_policy_window_caps_in_genesis_request() {
        let mut req = request();
        req.directive_policy.max_assertion_window_seconds = 901;
        assert_eq!(
            plan_account_creation(req, otp_assertion(), vault_assertion(RecoverySetup::File)).err(),
            Some(AccountCreationError::InvalidDirectivePolicy)
        );
        let mut req = request();
        req.backup_policy.max_assertion_window_seconds = 301;
        assert_eq!(
            plan_account_creation(req, otp_assertion(), vault_assertion(RecoverySetup::File)).err(),
            Some(AccountCreationError::InvalidBackupPolicy)
        );
    }

    #[test]
    fn structure_invalid_cap_wins_over_binding_mismatch() {
        for cap in [0, -1, i64::MIN] {
            let mut req = request();
            req.policy.max_assertion_window_seconds = cap;
            let result = plan_account_creation(
                req,
                VerifiedAccountEmailOtpAssertion::from_server_verification(
                    other_account(),
                    operation(),
                    email(),
                    at(-60),
                    at(240),
                ),
                vault_assertion(RecoverySetup::File),
            );
            assert_eq!(result.err(), Some(AccountCreationError::InvalidPolicy));
        }
    }

    #[test]
    fn structure_each_uuid_pair_collision_wins_over_binding() {
        // Mười cặp va nhau của năm UUID genesis; khẳng định gắn kết
        // lệch cố ý để chứng minh cấu trúc thắng gắn kết.
        let uuids = [1000_u128, 1, 300, 10, 1001];
        for first in 0..uuids.len() {
            for second in (first + 1)..uuids.len() {
                let mut values = uuids;
                values[second] = values[first];
                let req = AccountCreationRequest {
                    operation_id: id(values[0], AccountCreationOperationId::from_uuid),
                    account_id: id(values[1], AccountId::from_uuid),
                    email_identity: id(values[2], EmailIdentityId::from_uuid),
                    device_id: id(values[3], DeviceId::from_uuid),
                    backup_operation_id: id(values[4], VaultBackupOperationId::from_uuid),
                    availability: EmailIdentityAvailability::Available,
                    policy: AccountCreationPolicy {
                        max_assertion_window_seconds: 600,
                    },
                    backup_policy: backup_policy(),
                    audit_policy: audit_policy(),
                    quota_policy: quota_policy(),
                    operation_ledger_policy: operation_ledger_policy(),
                    operation_ledger_fingerprint: operation_ledger_fingerprint(),
                    directive_policy: directive_policy(),
                    now: at(0),
                };
                let result = plan_account_creation(
                    req,
                    VerifiedAccountEmailOtpAssertion::from_server_verification(
                        other_account(),
                        operation(),
                        email(),
                        at(-60),
                        at(240),
                    ),
                    vault_assertion(RecoverySetup::File),
                );
                assert_eq!(
                    result.err(),
                    Some(AccountCreationError::IdentityCollision),
                    "pair {first}/{second}"
                );
            }
        }
    }

    #[test]
    fn binding_mismatch_each_axis_wins_over_window() {
        // Cửa sổ khẳng định cũng hỏng (quá hạn + quá dài): lỗi gắn
        // kết vẫn thắng.
        let expired_otp = |account_id, operation_id, email_identity| {
            VerifiedAccountEmailOtpAssertion::from_server_verification(
                account_id,
                operation_id,
                email_identity,
                at(-10_000),
                at(-1),
            )
        };
        let other_operation = id(1002, AccountCreationOperationId::from_uuid);
        for otp in [
            expired_otp(other_account(), operation(), email()),
            expired_otp(account(), other_operation, email()),
            expired_otp(account(), operation(), other_email()),
        ] {
            let result =
                plan_account_creation(request(), otp, vault_assertion(RecoverySetup::File));
            assert_eq!(
                result.err(),
                Some(AccountCreationError::EmailOtpAssertionMismatch)
            );
        }

        let expired_vault = |account_id, operation_id, device_id| {
            VerifiedVaultGenesisAssertion::from_server_verification(
                account_id,
                operation_id,
                device_id,
                RecoverySetup::File,
                at(-10_000),
                at(-1),
            )
        };
        for vault in [
            expired_vault(other_account(), operation(), device()),
            expired_vault(account(), other_operation, device()),
            expired_vault(account(), operation(), other_device()),
        ] {
            let result = plan_account_creation(request(), otp_assertion(), vault);
            assert_eq!(
                result.err(),
                Some(AccountCreationError::VaultGenesisAssertionMismatch)
            );
        }
    }

    #[test]
    fn window_exact_cap_and_observed_at_now_pass() {
        let bundle = plan_account_creation(
            request(),
            VerifiedAccountEmailOtpAssertion::from_server_verification(
                account(),
                operation(),
                email(),
                at(-300),
                at(300),
            ),
            VerifiedVaultGenesisAssertion::from_server_verification(
                account(),
                operation(),
                device(),
                RecoverySetup::File,
                at(0),
                at(600),
            ),
        )
        .unwrap();
        assert_genesis_exact(&bundle, RecoverySetup::File);
    }

    #[test]
    fn window_boundaries_and_overflow_are_rejected_per_assertion() {
        let otp_window = |observed: UnixSeconds, valid: UnixSeconds| {
            plan_account_creation(
                request(),
                VerifiedAccountEmailOtpAssertion::from_server_verification(
                    account(),
                    operation(),
                    email(),
                    observed,
                    valid,
                ),
                vault_assertion(RecoverySetup::File),
            )
            .err()
        };
        let vault_window = |observed: UnixSeconds, valid: UnixSeconds| {
            plan_account_creation(
                request(),
                otp_assertion(),
                VerifiedVaultGenesisAssertion::from_server_verification(
                    account(),
                    operation(),
                    device(),
                    RecoverySetup::File,
                    observed,
                    valid,
                ),
            )
            .err()
        };

        // now = valid_until: ngoài cửa sổ. observed_at > now: ngoài
        // cửa sổ. Cửa sổ âm/rỗng: ngoài cửa sổ.
        for (observed, valid) in [
            (at(-60), at(0)),
            (at(1), at(300)),
            (at(0), at(0)),
            (at(60), at(-60)),
        ] {
            assert_eq!(
                otp_window(observed, valid),
                Some(AccountCreationError::EmailOtpAssertionOutsideWindow)
            );
            assert_eq!(
                vault_window(observed, valid),
                Some(AccountCreationError::VaultGenesisAssertionOutsideWindow)
            );
        }
        // Vượt trần một giây và tràn checked ở mốc cực trị: quá dài.
        for (observed, valid) in [
            (at(-301), at(300)),
            (UnixSeconds::new(i64::MIN), UnixSeconds::new(i64::MAX)),
            (UnixSeconds::new(i64::MAX), UnixSeconds::new(i64::MIN)),
        ] {
            assert_eq!(
                otp_window(observed, valid),
                Some(AccountCreationError::EmailOtpAssertionWindowTooLong)
            );
            assert_eq!(
                vault_window(observed, valid),
                Some(AccountCreationError::VaultGenesisAssertionWindowTooLong)
            );
        }
        // Cả hai cửa sổ hỏng: khẳng định OTP xét trước.
        let result = plan_account_creation(
            request(),
            VerifiedAccountEmailOtpAssertion::from_server_verification(
                account(),
                operation(),
                email(),
                at(-60),
                at(0),
            ),
            VerifiedVaultGenesisAssertion::from_server_verification(
                account(),
                operation(),
                device(),
                RecoverySetup::File,
                at(-60),
                at(0),
            ),
        );
        assert_eq!(
            result.err(),
            Some(AccountCreationError::EmailOtpAssertionOutsideWindow)
        );
    }

    #[test]
    fn availability_rejected_after_window_with_generic_public_code() {
        for (availability, expected) in [
            (
                EmailIdentityAvailability::Unavailable,
                AccountCreationError::EmailIdentityUnavailable,
            ),
            (
                EmailIdentityAvailability::Unknown,
                AccountCreationError::EmailIdentityAvailabilityUnknown,
            ),
        ] {
            let mut req = request();
            req.availability = availability;
            let result =
                plan_account_creation(req, otp_assertion(), vault_assertion(RecoverySetup::File));
            assert_eq!(result.err(), Some(expected));
            assert_eq!(expected.public_code(), "account.creation_not_available");

            // Cửa sổ hỏng thắng khả dụng.
            let mut req = request();
            req.availability = availability;
            let result = plan_account_creation(
                req,
                VerifiedAccountEmailOtpAssertion::from_server_verification(
                    account(),
                    operation(),
                    email(),
                    at(-60),
                    at(0),
                ),
                vault_assertion(RecoverySetup::File),
            );
            assert_eq!(
                result.err(),
                Some(AccountCreationError::EmailOtpAssertionOutsideWindow)
            );
        }
    }

    #[test]
    fn invalid_backup_policy_fails_at_bundle_step_after_availability() {
        for policy in [
            VaultBackupPolicy {
                max_assertion_window_seconds: 0,
                ..backup_policy()
            },
            VaultBackupPolicy {
                min_retained_complete: 1,
                ..backup_policy()
            },
            VaultBackupPolicy {
                max_tracked_snapshots: 2,
                ..backup_policy()
            },
            VaultBackupPolicy {
                restore_pin_ttl_seconds: 0,
                ..backup_policy()
            },
        ] {
            let mut req = request();
            req.backup_policy = policy;
            let result =
                plan_account_creation(req, otp_assertion(), vault_assertion(RecoverySetup::File));
            assert_eq!(
                result.err(),
                Some(AccountCreationError::InvalidBackupPolicy)
            );
        }

        // Khả dụng hỏng thắng chính sách sao lưu hỏng (bước 4 trước 5).
        let mut req = request();
        req.availability = EmailIdentityAvailability::Unavailable;
        req.backup_policy = VaultBackupPolicy {
            min_retained_complete: 1,
            ..backup_policy()
        };
        let result =
            plan_account_creation(req, otp_assertion(), vault_assertion(RecoverySetup::File));
        assert_eq!(
            result.err(),
            Some(AccountCreationError::EmailIdentityUnavailable)
        );
    }

    fn stored_fingerprint() -> AccountCreationFingerprint {
        AccountCreationFingerprint::from_storage(
            operation(),
            account(),
            email(),
            device(),
            backup_operation(),
            RecoverySetup::File,
            operation_ledger_fingerprint(),
        )
        .unwrap()
    }

    #[test]
    fn fingerprint_from_storage_getters_and_exact_retry() {
        let stored = stored_fingerprint();
        assert_eq!(stored.operation_id(), operation());
        assert_eq!(stored.account_id(), account());
        assert_eq!(stored.email_identity(), email());
        assert_eq!(stored.device_id(), device());
        assert_eq!(stored.backup_operation_id(), backup_operation());
        assert_eq!(stored.recovery_setup(), RecoverySetup::File);
        assert_eq!(
            stored.classify_retry(&stored_fingerprint()),
            AccountCreationRetryClassification::ExactRetry
        );
        // Fingerprint của bundle genesis khớp hàng sổ cùng ý định.
        let bundle = plan_default(RecoverySetup::File);
        assert_eq!(
            stored.classify_retry(bundle.fingerprint()),
            AccountCreationRetryClassification::ExactRetry
        );
    }

    #[test]
    fn fingerprint_each_intent_axis_change_is_conflict() {
        let stored = stored_fingerprint();
        let variants = [
            AccountCreationFingerprint::from_storage(
                id(1002, AccountCreationOperationId::from_uuid),
                account(),
                email(),
                device(),
                backup_operation(),
                RecoverySetup::File,
                operation_ledger_fingerprint(),
            ),
            AccountCreationFingerprint::from_storage(
                operation(),
                other_account(),
                email(),
                device(),
                backup_operation(),
                RecoverySetup::File,
                operation_ledger_fingerprint(),
            ),
            AccountCreationFingerprint::from_storage(
                operation(),
                account(),
                other_email(),
                device(),
                backup_operation(),
                RecoverySetup::File,
                operation_ledger_fingerprint(),
            ),
            AccountCreationFingerprint::from_storage(
                operation(),
                account(),
                email(),
                other_device(),
                backup_operation(),
                RecoverySetup::File,
                operation_ledger_fingerprint(),
            ),
            AccountCreationFingerprint::from_storage(
                operation(),
                account(),
                email(),
                device(),
                id(1003, VaultBackupOperationId::from_uuid),
                RecoverySetup::File,
                operation_ledger_fingerprint(),
            ),
            AccountCreationFingerprint::from_storage(
                operation(),
                account(),
                email(),
                device(),
                backup_operation(),
                RecoverySetup::Phrase,
                operation_ledger_fingerprint(),
            ),
        ];
        for presented in variants {
            let presented = presented.unwrap();
            assert_eq!(
                stored.classify_retry(&presented),
                AccountCreationRetryClassification::Conflict
            );
        }
    }

    #[test]
    fn fingerprint_corrupt_storage_row_rejected_and_never_exact_retry() {
        // Hàng sổ hỏng: năm UUID va nhau từng cặp bị from_storage từ
        // chối.
        let uuids = [1000_u128, 1, 300, 10, 1001];
        for first in 0..uuids.len() {
            for second in (first + 1)..uuids.len() {
                let mut values = uuids;
                values[second] = values[first];
                assert!(
                    AccountCreationFingerprint::from_storage(
                        id(values[0], AccountCreationOperationId::from_uuid),
                        id(values[1], AccountId::from_uuid),
                        id(values[2], EmailIdentityId::from_uuid),
                        id(values[3], DeviceId::from_uuid),
                        id(values[4], VaultBackupOperationId::from_uuid),
                        RecoverySetup::File,
                        operation_ledger_fingerprint(),
                    )
                    .is_none(),
                    "pair {first}/{second}"
                );
            }
        }

        // Fingerprint hỏng lọt vào bộ nhớ bằng đường khác (dựng trực
        // tiếp trong module): trình lại y hệt vẫn Conflict cả hai
        // phía.
        let corrupt = || AccountCreationFingerprint {
            operation_ledger_fingerprint: operation_ledger_fingerprint(),
            operation_id: operation(),
            account_id: id(1000, AccountId::from_uuid),
            email_identity: email(),
            device_id: device(),
            backup_operation_id: backup_operation(),
            recovery_setup: RecoverySetup::File,
        };
        assert_eq!(
            corrupt().classify_retry(&corrupt()),
            AccountCreationRetryClassification::Conflict
        );
        assert_eq!(
            corrupt().classify_retry(&stored_fingerprint()),
            AccountCreationRetryClassification::Conflict
        );
        assert_eq!(
            stored_fingerprint().classify_retry(&corrupt()),
            AccountCreationRetryClassification::Conflict
        );
    }

    #[test]
    fn debug_redacts_every_new_type_and_public_code_is_single_generic() {
        let bundle = plan_default(RecoverySetup::File);
        let rendered = [
            format!("{:?}", request().policy),
            format!("{:?}", RecoverySetup::File),
            format!("{:?}", request()),
            format!("{:?}", otp_assertion()),
            format!("{:?}", vault_assertion(RecoverySetup::File)),
            format!("{:?}", bundle.fingerprint()),
            format!("{:?}", bundle.effects()[0]),
            format!("{:?}", bundle),
            format!("{:?}", AccountCreationRetryClassification::ExactRetry),
        ];
        for text in &rendered {
            assert!(text.ends_with("(..)"), "{text}");
            assert!(!text.contains(&account().to_string()), "{text}");
            assert!(!text.contains(&device().to_string()), "{text}");
            assert!(!text.contains(&email().to_string()), "{text}");
        }
        let parts = bundle.into_parts();
        assert_eq!(format!("{parts:?}"), "AccountCreationParts(..)");

        for error in [
            AccountCreationError::InvalidPolicy,
            AccountCreationError::IdentityCollision,
            AccountCreationError::EmailOtpAssertionMismatch,
            AccountCreationError::VaultGenesisAssertionMismatch,
            AccountCreationError::EmailOtpAssertionWindowTooLong,
            AccountCreationError::EmailOtpAssertionOutsideWindow,
            AccountCreationError::VaultGenesisAssertionWindowTooLong,
            AccountCreationError::VaultGenesisAssertionOutsideWindow,
            AccountCreationError::EmailIdentityUnavailable,
            AccountCreationError::EmailIdentityAvailabilityUnknown,
            AccountCreationError::InvalidBackupPolicy,
            AccountCreationError::InvalidAuditPolicy,
            AccountCreationError::InvalidDirectivePolicy,
            AccountCreationError::AuditAppendRejected,
            AccountCreationError::GenesisRejected,
        ] {
            assert_eq!(error.public_code(), "account.creation_not_available");
            assert_eq!(format!("{error:?}"), "AccountCreationError(..)");
            assert_eq!(error.to_string(), "account creation not available");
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
        action: SensitiveAction,
        operation_uuid: u128,
        now: UnixSeconds,
    ) -> SensitiveActionGrant {
        mint_grant_in_session(action, operation_uuid, now, None)
    }

    /// Như [`mint_grant`] nhưng bind exact phiên presenter (grant
    /// trình cho sổ thiết bị); `None` chỉ còn cho fixture không
    /// qua aggregate sổ thiết bị.
    fn mint_grant_in_session(
        action: SensitiveAction,
        operation_uuid: u128,
        now: UnixSeconds,
        session_binding: Option<crate::sensitive_action::GrantSessionBinding>,
    ) -> SensitiveActionGrant {
        let context = SensitiveActionContext {
            account_id: account(),
            account_state: AccountState::Active,
            device_id: Some(device()),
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
                    account(),
                    Some(device()),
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
                account(),
                Some(device()),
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

    #[test]
    fn structure_invalid_audit_policy_wins_over_binding_mismatch() {
        for policy in [
            AccountAuditLogPolicy {
                max_tracked_entries: 0,
                retention_seconds: 60,
            },
            AccountAuditLogPolicy {
                max_tracked_entries: 1,
                retention_seconds: 0,
            },
            AccountAuditLogPolicy {
                max_tracked_entries: 1,
                retention_seconds: -1,
            },
        ] {
            let mut req = request();
            req.audit_policy = policy;
            let result = plan_account_creation(
                req,
                VerifiedAccountEmailOtpAssertion::from_server_verification(
                    other_account(),
                    operation(),
                    email(),
                    at(-60),
                    at(240),
                ),
                vault_assertion(RecoverySetup::File),
            );
            assert_eq!(result.err(), Some(AccountCreationError::InvalidAuditPolicy));
        }
    }

    #[test]
    fn fingerprint_ignores_audit_policy() {
        // Chính sách sổ nhật ký là ảnh chụp tại lần xét đầu như chính
        // sách sao lưu: chỉ đổi nó thì fingerprint ý định không đổi
        // và thử lại exact vẫn khớp, sổ trong bundle mang chính sách
        // đã trình.
        let baseline = plan_default(RecoverySetup::File);
        let mut shifted = request();
        shifted.audit_policy = AccountAuditLogPolicy {
            max_tracked_entries: 1,
            retention_seconds: 60,
        };
        let bundle = plan_account_creation(
            shifted,
            otp_assertion(),
            vault_assertion(RecoverySetup::File),
        )
        .unwrap();
        assert_eq!(bundle.fingerprint(), baseline.fingerprint());
        assert_eq!(
            bundle.fingerprint().classify_retry(baseline.fingerprint()),
            AccountCreationRetryClassification::ExactRetry
        );
        assert_eq!(bundle.audit_log().policy().max_tracked_entries, 1);
        assert_eq!(bundle.audit_log().generation(), 2);
    }

    #[test]
    fn structure_invalid_quota_policy_wins_over_binding_mismatch() {
        for policy in [
            AccountQuotaLedgerPolicy {
                max_tracked_entries: 0,
                terminal_retention_seconds: 60,
            },
            AccountQuotaLedgerPolicy {
                max_tracked_entries: 1,
                terminal_retention_seconds: 0,
            },
            AccountQuotaLedgerPolicy {
                max_tracked_entries: 1,
                terminal_retention_seconds: -1,
            },
        ] {
            let mut req = request();
            req.quota_policy = policy;
            let result = plan_account_creation(
                req,
                VerifiedAccountEmailOtpAssertion::from_server_verification(
                    other_account(),
                    operation(),
                    email(),
                    at(-60),
                    at(240),
                ),
                vault_assertion(RecoverySetup::File),
            );
            assert_eq!(result.err(), Some(AccountCreationError::InvalidQuotaPolicy));
        }
    }

    #[test]
    fn fingerprint_ignores_quota_policy() {
        // Chính sách sổ quota là ảnh chụp tại lần xét đầu: chỉ đổi nó
        // thì fingerprint ý định không đổi và thử lại exact vẫn khớp,
        // sổ rỗng trong bundle mang chính sách đã trình và không phải
        // cấp hạn mức.
        let baseline = plan_default(RecoverySetup::File);
        let mut shifted = request();
        shifted.quota_policy = AccountQuotaLedgerPolicy {
            max_tracked_entries: 1,
            terminal_retention_seconds: 60,
        };
        let bundle = plan_account_creation(
            shifted,
            otp_assertion(),
            vault_assertion(RecoverySetup::File),
        )
        .unwrap();
        assert_eq!(bundle.fingerprint(), baseline.fingerprint());
        assert_eq!(
            bundle.fingerprint().classify_retry(baseline.fingerprint()),
            AccountCreationRetryClassification::ExactRetry
        );
        assert_eq!(bundle.quota_ledger().policy().max_tracked_entries, 1);
        assert_eq!(bundle.quota_ledger().generation(), 1);
        assert_eq!(bundle.quota_ledger().tracked_count(), 0);
    }

    #[test]
    fn structure_invalid_directive_policy_wins_over_binding_mismatch() {
        for policy in [
            DeviceDirectivePolicy {
                max_tracked_entries: 0,
                terminal_retention_seconds: 60,
                max_assertion_window_seconds: 60,
            },
            DeviceDirectivePolicy {
                max_tracked_entries: 1,
                terminal_retention_seconds: 0,
                max_assertion_window_seconds: 60,
            },
            DeviceDirectivePolicy {
                max_tracked_entries: 1,
                terminal_retention_seconds: 60,
                max_assertion_window_seconds: -1,
            },
        ] {
            let mut req = request();
            req.directive_policy = policy;
            let result = plan_account_creation(
                req,
                VerifiedAccountEmailOtpAssertion::from_server_verification(
                    other_account(),
                    operation(),
                    email(),
                    at(-60),
                    at(240),
                ),
                vault_assertion(RecoverySetup::File),
            );
            assert_eq!(
                result.err(),
                Some(AccountCreationError::InvalidDirectivePolicy)
            );
        }
    }

    #[test]
    fn fingerprint_ignores_directive_policy() {
        // Chính sách sổ chỉ thị thiết bị là ảnh chụp tại lần xét
        // đầu: chỉ đổi nó thì fingerprint ý định không đổi và thử
        // lại exact vẫn khớp, sổ rỗng trong bundle mang chính sách
        // đã trình.
        let baseline = plan_default(RecoverySetup::File);
        let mut shifted = request();
        shifted.directive_policy = DeviceDirectivePolicy {
            max_tracked_entries: 1,
            terminal_retention_seconds: 60,
            max_assertion_window_seconds: 60,
        };
        let bundle = plan_account_creation(
            shifted,
            otp_assertion(),
            vault_assertion(RecoverySetup::File),
        )
        .unwrap();
        assert_eq!(bundle.fingerprint(), baseline.fingerprint());
        assert_eq!(
            bundle.fingerprint().classify_retry(baseline.fingerprint()),
            AccountCreationRetryClassification::ExactRetry
        );
        assert_eq!(
            bundle
                .device_directive_ledger()
                .policy()
                .max_tracked_entries,
            1
        );
        assert_eq!(bundle.device_directive_ledger().generation(), 1);
        assert_eq!(bundle.device_directive_ledger().tracked_count(), 0);
    }

    #[test]
    fn qa_genesis_directive_policy_extremes_and_invalid_each_field() {
        let baseline = plan_default(RecoverySetup::File);
        // Cực trị hợp lệ từng trường: sổ thứ tám rỗng mang đúng
        // chính sách đã trình, fingerprint/hiệu ứng genesis
        // không đổi theo chính sách.
        for policy in [
            DeviceDirectivePolicy {
                max_tracked_entries: 1,
                terminal_retention_seconds: 1,
                max_assertion_window_seconds: 1,
            },
            DeviceDirectivePolicy {
                max_tracked_entries: 50_000,
                terminal_retention_seconds: i64::MAX,
                max_assertion_window_seconds: 900,
            },
            DeviceDirectivePolicy {
                max_tracked_entries: 1,
                terminal_retention_seconds: i64::MAX,
                max_assertion_window_seconds: 1,
            },
            DeviceDirectivePolicy {
                max_tracked_entries: 50_000,
                terminal_retention_seconds: 1,
                max_assertion_window_seconds: 900,
            },
        ] {
            let mut req = request();
            req.directive_policy = policy;
            let bundle =
                plan_account_creation(req, otp_assertion(), vault_assertion(RecoverySetup::File))
                    .unwrap();
            assert_eq!(bundle.fingerprint(), baseline.fingerprint());
            assert_eq!(bundle.effects(), baseline.effects());
            let parts = bundle.into_parts();
            assert_eq!(parts.device_directive_ledger.account_id(), account());
            assert_eq!(parts.device_directive_ledger.policy(), policy);
            assert_eq!(parts.device_directive_ledger.generation(), 1);
            assert_eq!(parts.device_directive_ledger.tracked_count(), 0);
            assert_eq!(parts.device_directive_ledger.pending_count(device()), 0);
        }
        // Mỗi trường hỏng (0/âm/cực tiểu) đều
        // InvalidDirectivePolicy ở bước cấu trúc, thắng cả gắn
        // kết thẩm quyền lệch.
        for policy in [
            DeviceDirectivePolicy {
                max_tracked_entries: 0,
                terminal_retention_seconds: i64::MAX,
                max_assertion_window_seconds: i64::MAX,
            },
            DeviceDirectivePolicy {
                max_tracked_entries: u64::MAX,
                terminal_retention_seconds: 0,
                max_assertion_window_seconds: 60,
            },
            DeviceDirectivePolicy {
                max_tracked_entries: 1,
                terminal_retention_seconds: -1,
                max_assertion_window_seconds: 60,
            },
            DeviceDirectivePolicy {
                max_tracked_entries: 1,
                terminal_retention_seconds: i64::MIN,
                max_assertion_window_seconds: 60,
            },
            DeviceDirectivePolicy {
                max_tracked_entries: 1,
                terminal_retention_seconds: 60,
                max_assertion_window_seconds: 0,
            },
            DeviceDirectivePolicy {
                max_tracked_entries: 1,
                terminal_retention_seconds: 60,
                max_assertion_window_seconds: i64::MIN,
            },
            DeviceDirectivePolicy {
                max_tracked_entries: 0,
                terminal_retention_seconds: 0,
                max_assertion_window_seconds: 0,
            },
        ] {
            let mut req = request();
            req.directive_policy = policy;
            assert_eq!(
                plan_account_creation(
                    req,
                    VerifiedAccountEmailOtpAssertion::from_server_verification(
                        other_account(),
                        operation(),
                        email(),
                        at(-60),
                        at(240),
                    ),
                    vault_assertion(RecoverySetup::File),
                )
                .err(),
                Some(AccountCreationError::InvalidDirectivePolicy)
            );
        }
    }

    // --- QA biên độc lập genesis FR-01 (dữ liệu giả). ---

    #[test]
    fn qa_genesis_audit_policy_extremes_and_invalid() {
        let baseline = plan_default(RecoverySetup::File);
        for (cap, retention) in [
            (1_u64, 1_i64),
            (50_000, 31_536_000),
            (50_000, 1),
            (1, 31_536_000),
        ] {
            let mut req = request();
            req.audit_policy = AccountAuditLogPolicy {
                max_tracked_entries: cap,
                retention_seconds: retention,
            };
            let bundle =
                plan_account_creation(req, otp_assertion(), vault_assertion(RecoverySetup::File))
                    .unwrap();
            assert_eq!(bundle.audit_log().policy().max_tracked_entries, cap);
            assert_eq!(bundle.audit_log().policy().retention_seconds, retention);
            assert_eq!(bundle.audit_log().generation(), 2);
            assert_eq!(bundle.audit_log().last_sequence(), 1);
            assert_eq!(bundle.audit_log().tracked_count(), 1);
            // Fingerprint ý định không mang trục chính sách audit.
            assert_eq!(bundle.fingerprint(), baseline.fingerprint());
        }
        for (cap, retention) in [(0_u64, i64::MAX), (u64::MAX, 0), (1, i64::MIN), (0, 0)] {
            let mut req = request();
            req.audit_policy = AccountAuditLogPolicy {
                max_tracked_entries: cap,
                retention_seconds: retention,
            };
            assert_eq!(
                plan_account_creation(req, otp_assertion(), vault_assertion(RecoverySetup::File))
                    .err(),
                Some(AccountCreationError::InvalidAuditPolicy)
            );
        }
    }

    #[test]
    fn qa_genesis_then_long_operation_to_tombstone() {
        // Genesis trần 2/retention 60 rồi vận hành dài trên chính
        // sổ trong bundle: đầy trần, purge giải phóng, đóng/kết
        // thúc vượt trần, purge từng phần tới tombstone.
        let mut req = request();
        req.audit_policy = AccountAuditLogPolicy {
            max_tracked_entries: 2,
            retention_seconds: 60,
        };
        let mut parts =
            plan_account_creation(req, otp_assertion(), vault_assertion(RecoverySetup::Phrase))
                .unwrap()
                .into_parts();
        let log = &mut parts.audit_log;
        // Thử lại exact genesis trên sổ bundle: AlreadyApplied;
        // cùng UUID khác thiết bị actor/chủ thể: xung đột; UUID
        // genesis dùng cho purge: xung đột.
        let genesis_assertion = |actor_device: DeviceId| {
            VerifiedAccountAuditAppendAssertion::from_server_verification(
                account(),
                AccountAuditSource::Genesis(operation()),
                AccountAuditKind::AccountCreated,
                AccountAuditActor::Account {
                    device_id: Some(actor_device),
                },
                AccountAuditSubject::Device(actor_device),
                at(0),
            )
        };
        assert_eq!(
            log.append(genesis_assertion(device()), at(0)).unwrap(),
            AccountAuditOutcome::AlreadyApplied
        );
        assert_eq!(
            log.append(genesis_assertion(other_device()), at(0)).err(),
            Some(AccountAuditLogError::OperationConflict)
        );
        assert_eq!(
            log.purge_expired(
                id(1000, crate::ids::AccountAuditOperationId::from_uuid),
                &parts.account_closure,
                at(0),
            )
            .err(),
            Some(AccountAuditLogError::OperationConflict)
        );
        assert_eq!(log.generation(), 2);
        let normal = |raw: u128, offset: i64| {
            VerifiedAccountAuditAppendAssertion::from_server_verification(
                account(),
                AccountAuditSource::Device(id(raw, DeviceOperationId::from_uuid)),
                AccountAuditKind::Device(
                    crate::device_registry::DeviceRegistryAuditKind::DeviceEnrolled {
                        method: crate::device_registry::EnrollmentMethod::RecoveryKey,
                    },
                ),
                AccountAuditActor::Account {
                    device_id: Some(device()),
                },
                AccountAuditSubject::Device(other_device()),
                at(offset),
            )
        };
        // Đầy trần 2, purge đúng mốc retention giải phóng genesis.
        assert!(matches!(
            log.append(normal(2001, 10), at(10)).unwrap(),
            AccountAuditOutcome::Applied { .. }
        ));
        assert_eq!(
            log.append(normal(2002, 20), at(20)).err(),
            Some(AccountAuditLogError::LogFull)
        );
        assert_eq!(
            log.purge_expired(
                id(3000, crate::ids::AccountAuditOperationId::from_uuid),
                &parts.account_closure,
                at(59)
            )
            .unwrap(),
            AccountAuditOutcome::NoChange
        );
        assert!(matches!(
            log.purge_expired(
                id(3000, crate::ids::AccountAuditOperationId::from_uuid),
                &parts.account_closure,
                at(60)
            )
            .unwrap(),
            AccountAuditOutcome::Applied { .. }
        ));
        assert!(matches!(
            log.append(normal(2002, 60), at(60)).unwrap(),
            AccountAuditOutcome::Applied { .. }
        ));
        assert_eq!(log.last_sequence(), 3);
        // Đóng + kết thúc vượt trần 2 lên 4 entry theo dõi.
        let closing = |raw: u128, finished: bool, offset: i64| {
            let (kind, actor) = if finished {
                (
                    crate::account_closure::AccountClosureAuditKind::DeletionTaskFinished,
                    AccountAuditActor::System,
                )
            } else {
                (
                    crate::account_closure::AccountClosureAuditKind::AccountClosed,
                    AccountAuditActor::Account {
                        device_id: Some(device()),
                    },
                )
            };
            VerifiedAccountAuditAppendAssertion::from_server_verification(
                account(),
                AccountAuditSource::AccountClosure(id(raw, AccountClosureOperationId::from_uuid)),
                AccountAuditKind::AccountClosure(kind),
                actor,
                AccountAuditSubject::AccountClosure(id(230, AccountClosureId::from_uuid)),
                at(offset),
            )
        };
        assert!(matches!(
            log.append(closing(2033, false, 70), at(70)).unwrap(),
            AccountAuditOutcome::Applied { .. }
        ));
        assert!(matches!(
            log.append(closing(2034, true, 80), at(80)).unwrap(),
            AccountAuditOutcome::Applied { .. }
        ));
        assert_eq!(log.phase(), AccountAuditLogPhase::Finished);
        assert_eq!(log.tracked_count(), 4);
        // Purge từng phần: 130 xóa tới entry đóng, 139 chưa tới
        // mốc entry kết thúc, 140 đúng mốc thành tombstone.
        assert_eq!(
            log.purge_expired(
                id(3001, crate::ids::AccountAuditOperationId::from_uuid),
                &parts.account_closure,
                at(130)
            )
            .unwrap(),
            AccountAuditOutcome::Applied {
                effects: vec![AccountAuditEffect::AuditEntriesPurged {
                    count: 3,
                    through_sequence: 4,
                }],
            }
        );
        assert_eq!(
            log.purge_expired(
                id(3002, crate::ids::AccountAuditOperationId::from_uuid),
                &parts.account_closure,
                at(139)
            )
            .unwrap(),
            AccountAuditOutcome::NoChange
        );
        assert_eq!(
            log.purge_expired(
                id(3002, crate::ids::AccountAuditOperationId::from_uuid),
                &parts.account_closure,
                at(140)
            )
            .unwrap(),
            AccountAuditOutcome::Applied {
                effects: vec![
                    AccountAuditEffect::AuditEntriesPurged {
                        count: 1,
                        through_sequence: 5,
                    },
                    AccountAuditEffect::AuditLogDeleted { entry_count: 1 },
                ],
            }
        );
        assert_eq!(log.phase(), AccountAuditLogPhase::Deleted);
        assert_eq!(log.purged_count(), 5);
        assert_eq!(log.first_sequence(), 6);
        // generation: bundle 2 + 4 append + 3 purge.
        assert_eq!(log.generation(), 9);
    }

    #[test]
    fn after_genesis_normal_audit_appends_on_bundle_log() {
        // Sau genesis, audit của đăng ký thiết bị phụ, đổi email và
        // cấu hình sao lưu append thường trên chính sổ trong bundle,
        // sequence nối tiếp entry `AccountCreated`.
        let mut parts = plan_default(RecoverySetup::File).into_parts();
        let appends = [
            (
                AccountAuditSource::Device(id(2000, DeviceOperationId::from_uuid)),
                AccountAuditKind::Device(
                    crate::device_registry::DeviceRegistryAuditKind::DeviceEnrolled {
                        method: crate::device_registry::EnrollmentMethod::PrimaryDeviceApproval,
                    },
                ),
                AccountAuditSubject::Device(other_device()),
            ),
            (
                AccountAuditSource::EmailChange(id(2200, EmailChangeOperationId::from_uuid)),
                AccountAuditKind::EmailChange(
                    crate::email_change::EmailChangeAuditKind::PendingChangeInitiatedWithoutOldEmailAccess,
                ),
                AccountAuditSubject::None,
            ),
            (
                AccountAuditSource::VaultBackup(id(3000, VaultBackupOperationId::from_uuid)),
                AccountAuditKind::VaultBackup(
                    crate::vault_backup::VaultBackupAuditKind::Configured,
                ),
                AccountAuditSubject::None,
            ),
        ];
        for (index, (source, kind, subject)) in appends.into_iter().enumerate() {
            let outcome = parts
                .audit_log
                .append(
                    VerifiedAccountAuditAppendAssertion::from_server_verification(
                        account(),
                        source,
                        kind,
                        AccountAuditActor::Account {
                            device_id: Some(device()),
                        },
                        subject,
                        at(100 + i64::try_from(index).unwrap()),
                    ),
                    at(100 + i64::try_from(index).unwrap()),
                )
                .unwrap();
            assert_eq!(
                outcome,
                crate::account_audit_log::AccountAuditOutcome::Applied {
                    effects: vec![
                        crate::account_audit_log::AccountAuditEffect::AuditEntryRecorded {
                            sequence: 2 + u64::try_from(index).unwrap(),
                        },
                    ],
                }
            );
        }
        assert_eq!(parts.audit_log.generation(), 5);
        assert_eq!(parts.audit_log.last_sequence(), 4);
        // Máy chính tin cậy xem được toàn bộ, gồm entry genesis.
        let visible = parts
            .audit_log
            .entries_visible(
                &parts.account_closure,
                &parts.device_registry,
                device(),
                at(200),
                0,
                10,
            )
            .unwrap();
        assert_eq!(visible.len(), 4);
        assert_eq!(visible[0].kind, AccountAuditKind::AccountCreated);
    }

    #[test]
    fn after_genesis_enroll_secondary_device_by_approval() {
        let mut parts = plan_default(RecoverySetup::File).into_parts();
        let operation = id(2000, DeviceOperationId::from_uuid);
        let snapshot = DeviceRegistrySnapshot {
            account_id: account(),
            account_state: parts.account_closure.account_state(),
            restriction: parts.email_change.restriction(),
            primary_device_id: parts.device_registry.primary_device_id(),
        };
        let pending_id =
            crate::ids::PendingDeviceEnrollmentId::from_uuid(other_device().as_uuid()).unwrap();
        let pending_binding = crate::device_registry::PendingDeviceBinding {
            fingerprint_digest: [7; 32],
            platform_digest: [8; 32],
            digest_version: 1,
        };
        parts.device_registry
            .begin_pending_device(
                &snapshot,
                crate::device_registry::VerifiedPendingDeviceRequestAssertion::from_server_verification_with_session(
                    account(),
                    pending_id,
                    other_device(),
                    pending_binding,
                    at(100),
                    at(400),
                    presenter_session_binding(),
                ),
                presenter_session_binding(),
                DeviceRegistryPolicy {
                    max_assertion_window_secs: 300,
                },
                at(100),
            )
            .unwrap();
        let outcome = parts
            .device_registry
            .enroll_device(
                operation,
                other_device(),
                &snapshot,
                EnrollmentEvidence::PrimaryDeviceApproval {
                    assertion: VerifiedPrimaryDeviceApprovalAssertion::from_server_verification_with_session(
                        account(),
                        operation,
                        device(),
                        other_device(),
                        pending_id,
                        pending_binding,
                        at(100),
                        at(400),
                        presenter_session_binding(),
                    ),
                    grant: mint_grant_in_session(
                        SensitiveAction::AddDevice {
                            new_device: other_device(),
                        },
                        operation.as_uuid().as_u128(),
                        at(100),
                        Some(presenter_session_binding()),
                    ),
                },
                presenter_session_binding(),
                DeviceRegistryPolicy {
                    max_assertion_window_secs: 300,
                },
                at(100),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Enrolled { .. }));
        assert_eq!(
            parts.device_registry.trust_state(Some(other_device())),
            DeviceTrustState::TrustedSecondary
        );
        assert_eq!(parts.device_registry.primary_device_id(), device());
    }

    #[test]
    fn after_genesis_initiate_email_change_without_old_email() {
        let mut parts = plan_default(RecoverySetup::Phrase).into_parts();
        let operation = id(2200, EmailChangeOperationId::from_uuid);
        let outcome = parts
            .email_change
            .initiate_without_old_email_access(
                operation,
                id(2201, EmailChangeId::from_uuid),
                other_email(),
                &EmailChangeSnapshot {
                    account_id: account(),
                    account_state: parts.account_closure.account_state(),
                    current_email: parts.email_change.current_email_identity(),
                    restriction: parts.email_change.restriction(),
                },
                EmailIdentityAvailability::Available,
                mint_grant(
                    SensitiveAction::ChangeEmail {
                        variant: EmailChangeVariant::WithoutOldEmailAccess,
                        current_email: email(),
                        new_email: other_email(),
                    },
                    2200,
                    at(100),
                ),
                VerifiedEmailOtpAssertion::from_server_verification(
                    account(),
                    operation,
                    EmailOtpPurpose::NewEmailForChange,
                    other_email(),
                    at(100),
                    at(400),
                ),
                EmailChangePolicy {
                    safety_wait_secs: 259_200,
                    max_otp_assertion_window_secs: 600,
                },
                at(100),
            )
            .unwrap();
        assert!(matches!(
            outcome,
            EmailChangeOutcome::PendingInitiated { .. }
        ));
        assert_eq!(parts.email_change.current_email_identity(), email());
        assert_eq!(
            parts.email_change.restriction(),
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Known(Some(device())),
            }
        );
        // Chờ đổi email mất email cũ không chặn xem nhật ký bảo mật
        // (không thuộc danh sách hẹp FR-02b).
        let visible = parts
            .audit_log
            .entries_visible(
                &parts.account_closure,
                &parts.device_registry,
                device(),
                at(200),
                0,
                10,
            )
            .unwrap();
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].kind, AccountAuditKind::AccountCreated);
    }

    #[test]
    fn after_genesis_configure_vault_backup() {
        let mut parts = plan_default(RecoverySetup::File).into_parts();
        let snapshot = VaultBackupSnapshot::new(
            account(),
            parts.account_closure.account_state(),
            Some(device()),
            parts.device_registry.trust_state(Some(device())),
            parts
                .device_registry
                .trust_state(Some(parts.device_registry.primary_device_id())),
            parts.email_change.restriction(),
        );
        let settings = BackupSettings {
            mode: BackupMode::Manual,
            network: BackupNetworkPolicy::WifiOnly,
            destination: id(400, BackupDestinationId::from_uuid),
            destination_kind: BackupDestinationKind::GoogleDrive,
        };
        let outcome = parts
            .vault_backup
            .configure(
                id(3000, VaultBackupOperationId::from_uuid),
                &snapshot,
                settings,
                backup_policy(),
                at(100),
            )
            .unwrap();
        assert!(matches!(outcome, VaultBackupOutcome::Applied { .. }));
        assert_eq!(
            parts.vault_backup.state(),
            VaultBackupState::Enabled { since: at(100) }
        );
        assert_eq!(parts.vault_backup.settings(), Some(settings));
    }

    #[test]
    fn after_genesis_create_space_through_space_creation_plan() {
        let parts = plan_default(RecoverySetup::File).into_parts();
        let cloud_operation = id(2300, CloudConnectionOperationId::from_uuid);
        let cloud = AccountCloudConnection::create(
            cloud_operation,
            &CloudConnectionSnapshot::new(
                account(),
                parts.account_closure.account_state(),
                Some(device()),
                parts.device_registry.trust_state(Some(device())),
                parts.email_change.restriction(),
            ),
            VerifiedCloudConnectAssertion::from_server_verification(
                account(),
                device(),
                id(200, crate::ids::CloudConnectionId::from_uuid),
                id(201, StorageConnectionId::from_uuid),
                CloudProvider::GoogleDrive,
                id(202, ProviderAccountRefId::from_uuid),
                id(203, OAuthScopeBindingId::from_uuid),
                cloud_operation,
                0,
                at(100),
                at(400),
            ),
            CloudConnectionPolicy {
                max_assertion_window_secs: 300,
            },
            at(100),
        )
        .unwrap();

        let config = SpaceConfig::new(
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
        .unwrap();
        let bundle = plan_space_creation(
            SpaceCreationRequest {
                operation_id: id(4000, SpaceCreationOperationId::from_uuid),
                space_id: id(100, SpaceId::from_uuid),
                owner: account(),
                device_id: device(),
                config,
                delete_mode: DeleteMode::Recovery24h,
                owned_spaces: 0,
                max_owned_spaces: 1,
                audit_policy: SpaceAuditLogPolicy {
                    max_tracked_entries: 100,
                },
                storage_operation_id: id(4001, SpaceCloudMigrationOperationId::from_uuid),
                config_operation_id: id(4002, SpaceConfigOperationId::from_uuid),
                space_operation_ledger_policy:
                    crate::space_operation_ledger::SpaceOperationLedgerPolicy {
                        max_tracked_entries: 100,
                    },
                config_genesis_fingerprint:
                    crate::operation_ledger::OperationIntentFingerprint::from_bytes([41; 32]),
                storage_genesis_fingerprint:
                    crate::operation_ledger::OperationIntentFingerprint::from_bytes([42; 32]),
                now: at(200),
            },
            SpaceCreationAuthority {
                device_registry: &parts.device_registry,
                account_closure: &parts.account_closure,
                email_change: &parts.email_change,
                cloud_connection: &cloud,
            },
        )
        .unwrap();
        assert_eq!(bundle.lifecycle().owner(), account());
        assert_eq!(bundle.audit_log().last_sequence(), 1);
    }

    #[test]
    fn qa_account_creation_then_space_creation_ledger_genesis_cap_two() {
        // Hồi quy ghép aggregate nguồn: genesis tài khoản -> kết
        // nối cloud -> kế hoạch tạo space với trần sổ space đúng 2
        // (đầy exact ngay sau hai mục genesis), bundle chín
        // aggregate nhất quán, không đổi hành vi phía tài khoản.
        let parts = plan_default(RecoverySetup::File).into_parts();
        let cloud_operation = id(2300, CloudConnectionOperationId::from_uuid);
        let cloud = AccountCloudConnection::create(
            cloud_operation,
            &CloudConnectionSnapshot::new(
                account(),
                parts.account_closure.account_state(),
                Some(device()),
                parts.device_registry.trust_state(Some(device())),
                parts.email_change.restriction(),
            ),
            VerifiedCloudConnectAssertion::from_server_verification(
                account(),
                device(),
                id(200, crate::ids::CloudConnectionId::from_uuid),
                id(201, StorageConnectionId::from_uuid),
                CloudProvider::GoogleDrive,
                id(202, ProviderAccountRefId::from_uuid),
                id(203, OAuthScopeBindingId::from_uuid),
                cloud_operation,
                0,
                at(100),
                at(400),
            ),
            CloudConnectionPolicy {
                max_assertion_window_secs: 300,
            },
            at(100),
        )
        .unwrap();
        let config = SpaceConfig::new(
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
        .unwrap();
        let bundle = plan_space_creation(
            SpaceCreationRequest {
                operation_id: id(4000, SpaceCreationOperationId::from_uuid),
                space_id: id(100, SpaceId::from_uuid),
                owner: account(),
                device_id: device(),
                config,
                delete_mode: DeleteMode::Recovery24h,
                owned_spaces: 0,
                max_owned_spaces: 1,
                audit_policy: SpaceAuditLogPolicy {
                    max_tracked_entries: 100,
                },
                storage_operation_id: id(4001, SpaceCloudMigrationOperationId::from_uuid),
                config_operation_id: id(4002, SpaceConfigOperationId::from_uuid),
                space_operation_ledger_policy:
                    crate::space_operation_ledger::SpaceOperationLedgerPolicy {
                        max_tracked_entries: 2,
                    },
                config_genesis_fingerprint:
                    crate::operation_ledger::OperationIntentFingerprint::from_bytes([41; 32]),
                storage_genesis_fingerprint:
                    crate::operation_ledger::OperationIntentFingerprint::from_bytes([42; 32]),
                now: at(200),
            },
            SpaceCreationAuthority {
                device_registry: &parts.device_registry,
                account_closure: &parts.account_closure,
                email_change: &parts.email_change,
                cloud_connection: &cloud,
            },
        )
        .unwrap();
        assert_eq!(bundle.lifecycle().owner(), account());
        assert_eq!(bundle.configuration().generation(), 1);
        assert_eq!(bundle.membership().generation(), 1);
        assert_eq!(bundle.audit_log().last_sequence(), 1);
        assert_eq!(bundle.effects().len(), 3);
        let ledger = bundle.space_operation_ledger();
        assert_eq!(ledger.space_id(), id(100, SpaceId::from_uuid));
        assert_eq!(ledger.policy().max_tracked_entries, 2);
        assert_eq!(ledger.generation(), 3);
        assert_eq!(ledger.last_sequence(), 2);
        assert_eq!(ledger.tracked_count(), 2);
        let parts = bundle.into_parts();
        assert_eq!(
            parts.space_operation_ledger.tracked_count(),
            parts.space_operation_ledger.policy().max_tracked_entries
        );
    }

    #[test]
    fn after_genesis_close_account() {
        let mut parts = plan_default(RecoverySetup::File).into_parts();
        let outcome = parts
            .account_closure
            .confirm_closure(
                &AccountClosureSnapshot::new(
                    account(),
                    parts.account_closure.account_state(),
                    parts.email_change.restriction(),
                    parts.email_change.current_email_identity(),
                    ActiveVaultTransferState::None,
                    Some(device()),
                    parts.device_registry.trust_state(Some(device())),
                ),
                id(2100, AccountClosureOperationId::from_uuid),
                id(2101, AccountClosureId::from_uuid),
                vec![PlanItem::Backup {
                    disposition: BackupDisposition::NoBackup,
                }],
                vec![],
                ClosureConfirmationEvidence::FreshGrant(mint_grant(
                    SensitiveAction::DeleteAccount,
                    2100,
                    at(100),
                )),
                AccountClosurePolicy {
                    max_grant_window_secs: 300,
                    max_evidence_window_secs: 300,
                    max_plan_items: 100,
                },
                at(100),
            )
            .unwrap();
        assert!(matches!(
            outcome,
            crate::account_closure::AccountClosureOutcome::Applied { .. }
        ));
        assert_eq!(
            parts.account_closure.account_state(),
            AccountState::Inactive
        );
    }

    #[test]
    fn security_poc_cross_ceremony_assertion_transplant_is_rejected() {
        // Hai nghi thức genesis độc lập A/B: ghép khẳng định OTP của
        // nghi thức này với khẳng định két của nghi thức kia (và
        // ngược lại, trên cả yêu cầu A lẫn B) đều lệch gắn kết, vì
        // mỗi khẳng định gắn exact tài khoản/thao tác của nghi thức
        // đã mint nó. Bề mặt công khai của mọi lần từ chối giống hệt
        // nhau nên không phân biệt được trục nào lệch.
        let operation_b = id(5000, AccountCreationOperationId::from_uuid);
        let otp_b = || {
            VerifiedAccountEmailOtpAssertion::from_server_verification(
                other_account(),
                operation_b,
                other_email(),
                at(-60),
                at(240),
            )
        };
        let vault_b = || {
            VerifiedVaultGenesisAssertion::from_server_verification(
                other_account(),
                operation_b,
                other_device(),
                RecoverySetup::Phrase,
                at(-60),
                at(240),
            )
        };
        let request_b = || AccountCreationRequest {
            operation_id: operation_b,
            account_id: other_account(),
            email_identity: other_email(),
            device_id: other_device(),
            backup_operation_id: id(5001, VaultBackupOperationId::from_uuid),
            ..request()
        };

        let errors = [
            plan_account_creation(request(), otp_b(), vault_assertion(RecoverySetup::File))
                .err()
                .unwrap(),
            plan_account_creation(request(), otp_assertion(), vault_b())
                .err()
                .unwrap(),
            plan_account_creation(request_b(), otp_assertion(), vault_b())
                .err()
                .unwrap(),
            plan_account_creation(request_b(), otp_b(), vault_assertion(RecoverySetup::File))
                .err()
                .unwrap(),
        ];
        assert_eq!(
            errors,
            [
                AccountCreationError::EmailOtpAssertionMismatch,
                AccountCreationError::VaultGenesisAssertionMismatch,
                AccountCreationError::EmailOtpAssertionMismatch,
                AccountCreationError::VaultGenesisAssertionMismatch,
            ]
        );
        for error in errors {
            assert_eq!(error.public_code(), "account.creation_not_available");
            assert_eq!(error.to_string(), "account creation not available");
            assert_eq!(format!("{error:?}"), "AccountCreationError(..)");
        }
    }

    #[test]
    fn security_poc_combined_faults_mask_in_fixed_order_without_email_oracle() {
        // Mọi lỗi chồng nhau cùng lúc: bước sớm nhất thắng, và lỗi
        // khả dụng email không bao giờ lộ ra trước lỗi cấu trúc/gắn
        // kết/cửa sổ. Kẻ dò email tồn tại bằng khẳng định transplant
        // hay quá hạn chỉ nhận cùng một bề mặt công khai generic như
        // email không khả dụng thật.
        let invalid_backup = VaultBackupPolicy {
            min_retained_complete: 1,
            ..backup_policy()
        };
        let mismatched_otp = || {
            VerifiedAccountEmailOtpAssertion::from_server_verification(
                other_account(),
                operation(),
                other_email(),
                at(-10_000),
                at(-1),
            )
        };
        let expired_otp = || {
            VerifiedAccountEmailOtpAssertion::from_server_verification(
                account(),
                operation(),
                email(),
                at(-60),
                at(0),
            )
        };

        // Cấu trúc (trần hỏng) thắng gắn kết + cửa sổ + khả dụng.
        let mut req = request();
        req.policy.max_assertion_window_seconds = 0;
        req.availability = EmailIdentityAvailability::Unavailable;
        req.backup_policy = invalid_backup;
        let structure =
            plan_account_creation(req, mismatched_otp(), vault_assertion(RecoverySetup::File))
                .err()
                .unwrap();
        assert_eq!(structure, AccountCreationError::InvalidPolicy);

        // Va UUID thắng gắn kết + khả dụng.
        let mut req = request();
        req.device_id = id(1, DeviceId::from_uuid);
        req.availability = EmailIdentityAvailability::Unavailable;
        let collision =
            plan_account_creation(req, mismatched_otp(), vault_assertion(RecoverySetup::File))
                .err()
                .unwrap();
        assert_eq!(collision, AccountCreationError::IdentityCollision);

        // Gắn kết thắng cửa sổ + khả dụng + chính sách sao lưu.
        let mut req = request();
        req.availability = EmailIdentityAvailability::Unavailable;
        req.backup_policy = invalid_backup;
        let binding =
            plan_account_creation(req, mismatched_otp(), vault_assertion(RecoverySetup::File))
                .err()
                .unwrap();
        assert_eq!(binding, AccountCreationError::EmailOtpAssertionMismatch);

        // Cửa sổ thắng khả dụng + chính sách sao lưu.
        let mut req = request();
        req.availability = EmailIdentityAvailability::Unavailable;
        req.backup_policy = invalid_backup;
        let window =
            plan_account_creation(req, expired_otp(), vault_assertion(RecoverySetup::File))
                .err()
                .unwrap();
        assert_eq!(window, AccountCreationError::EmailOtpAssertionOutsideWindow);

        // Khả dụng thắng chính sách sao lưu, cả Unavailable lẫn
        // Unknown.
        let mut req = request();
        req.availability = EmailIdentityAvailability::Unavailable;
        req.backup_policy = invalid_backup;
        let unavailable =
            plan_account_creation(req, otp_assertion(), vault_assertion(RecoverySetup::File))
                .err()
                .unwrap();
        assert_eq!(unavailable, AccountCreationError::EmailIdentityUnavailable);
        let mut req = request();
        req.availability = EmailIdentityAvailability::Unknown;
        req.backup_policy = invalid_backup;
        let unknown =
            plan_account_creation(req, otp_assertion(), vault_assertion(RecoverySetup::File))
                .err()
                .unwrap();
        assert_eq!(
            unknown,
            AccountCreationError::EmailIdentityAvailabilityUnknown
        );

        for error in [structure, collision, binding, window, unavailable, unknown] {
            assert_eq!(error.public_code(), "account.creation_not_available");
            assert_eq!(error.to_string(), "account creation not available");
            assert_eq!(format!("{error:?}"), "AccountCreationError(..)");
        }
    }

    #[test]
    fn security_poc_fingerprint_a_b_a_and_second_genesis_classification() {
        // A-B-A trên sổ khử trùng lặp: trình B xung đột không ghi đè
        // dấu A, trình lại A vẫn exact. Một bundle genesis thứ hai
        // dựng lại cùng ý định (kế hoạch thuần, tầng gọi phải tra sổ
        // trước) phân loại exact so với hàng đã lưu để tầng gọi trả
        // tài khoản đã tạo thay vì ghi bundle mới; đổi thiết bị hay
        // lựa chọn khôi phục dưới cùng thao tác là xung đột.
        let stored = stored_fingerprint();
        let presented_b = AccountCreationFingerprint::from_storage(
            operation(),
            other_account(),
            other_email(),
            other_device(),
            id(5003, VaultBackupOperationId::from_uuid),
            RecoverySetup::Phrase,
            operation_ledger_fingerprint(),
        )
        .unwrap();
        assert_eq!(
            stored.classify_retry(&presented_b),
            AccountCreationRetryClassification::Conflict
        );
        assert_eq!(
            stored.classify_retry(&stored_fingerprint()),
            AccountCreationRetryClassification::ExactRetry
        );

        let second_same_intent = plan_default(RecoverySetup::File);
        assert_eq!(
            stored.classify_retry(second_same_intent.fingerprint()),
            AccountCreationRetryClassification::ExactRetry
        );

        let changed_recovery = plan_default(RecoverySetup::Phrase);
        assert_eq!(
            stored.classify_retry(changed_recovery.fingerprint()),
            AccountCreationRetryClassification::Conflict
        );

        let mut changed_device_request = request();
        changed_device_request.device_id = other_device();
        let changed_device = plan_account_creation(
            changed_device_request,
            otp_assertion(),
            VerifiedVaultGenesisAssertion::from_server_verification(
                account(),
                operation(),
                other_device(),
                RecoverySetup::File,
                at(-60),
                at(240),
            ),
        )
        .unwrap();
        assert_eq!(
            stored.classify_retry(changed_device.fingerprint()),
            AccountCreationRetryClassification::Conflict
        );
    }

    #[test]
    fn security_poc_debug_of_bundle_aggregates_leaks_no_identifier() {
        // Debug của bundle, từng aggregate genesis, fingerprint,
        // hiệu ứng và phần tiêu hao không chứa UUID của bất kỳ trục
        // nào (thao tác/tài khoản/email/thiết bị/sao lưu).
        let bundle = plan_default(RecoverySetup::File);
        let mut rendered = vec![
            format!("{bundle:?}"),
            format!("{:?}", bundle.device_registry()),
            format!("{:?}", bundle.email_change()),
            format!("{:?}", bundle.account_closure()),
            format!("{:?}", bundle.vault_backup()),
            format!("{:?}", bundle.fingerprint()),
            format!("{:?}", bundle.effects()[0]),
        ];
        let parts = bundle.into_parts();
        rendered.push(format!("{parts:?}"));
        rendered.push(format!("{:?}", parts.device_registry));
        rendered.push(format!("{:?}", parts.email_change));
        rendered.push(format!("{:?}", parts.account_closure));
        rendered.push(format!("{:?}", parts.vault_backup));
        rendered.push(format!("{:?}", parts.fingerprint));
        rendered.push(format!("{:?}", parts.effects[0]));

        let identifiers = [
            operation().to_string(),
            account().to_string(),
            email().to_string(),
            device().to_string(),
            backup_operation().to_string(),
        ];
        for text in &rendered {
            for identifier in &identifiers {
                assert!(!text.contains(identifier), "{text}");
            }
        }
    }

    #[test]
    fn security_poc_window_age_bounded_and_expiry_instant_rejected() {
        // Cả hai khẳng định phải chứa `now` với độ dài không vượt
        // trần, nên tuổi khẳng định tại lúc xét bị chặn bởi trần:
        // OTP quan sát cách đây trần-1 giây còn qua, nhưng đúng mốc
        // hết hạn `now == valid_until` bị từ chối kể cả khi độ dài
        // cửa sổ đúng trần; khẳng định từ tương lai và `now` ở cực
        // trị i64::MAX (không cửa sổ nào chứa được) đều bị từ chối.
        let bundle = plan_account_creation(
            request(),
            VerifiedAccountEmailOtpAssertion::from_server_verification(
                account(),
                operation(),
                email(),
                at(-599),
                at(1),
            ),
            VerifiedVaultGenesisAssertion::from_server_verification(
                account(),
                operation(),
                device(),
                RecoverySetup::File,
                at(0),
                at(600),
            ),
        )
        .unwrap();
        assert_genesis_exact(&bundle, RecoverySetup::File);

        let expiry_instant = plan_account_creation(
            request(),
            VerifiedAccountEmailOtpAssertion::from_server_verification(
                account(),
                operation(),
                email(),
                at(-600),
                at(0),
            ),
            vault_assertion(RecoverySetup::File),
        )
        .err()
        .unwrap();
        assert_eq!(
            expiry_instant,
            AccountCreationError::EmailOtpAssertionOutsideWindow
        );

        let future_vault = plan_account_creation(
            request(),
            otp_assertion(),
            VerifiedVaultGenesisAssertion::from_server_verification(
                account(),
                operation(),
                device(),
                RecoverySetup::File,
                at(1),
                at(601),
            ),
        )
        .err()
        .unwrap();
        assert_eq!(
            future_vault,
            AccountCreationError::VaultGenesisAssertionOutsideWindow
        );

        let mut req = request();
        req.now = UnixSeconds::new(i64::MAX);
        let extreme_now = plan_account_creation(
            req,
            VerifiedAccountEmailOtpAssertion::from_server_verification(
                account(),
                operation(),
                email(),
                UnixSeconds::new(i64::MAX - 600),
                UnixSeconds::new(i64::MAX),
            ),
            VerifiedVaultGenesisAssertion::from_server_verification(
                account(),
                operation(),
                device(),
                RecoverySetup::File,
                UnixSeconds::new(i64::MAX - 600),
                UnixSeconds::new(i64::MAX),
            ),
        )
        .err()
        .unwrap();
        assert_eq!(
            extreme_now,
            AccountCreationError::EmailOtpAssertionOutsideWindow
        );
    }

    // ---- QA biên độc lập (Tester/QA): ma trận thứ tự chéo hai khẳng
    // định, cực trị thời gian/trần/UUID/chính sách sao lưu,
    // fingerprint từng trục hai chiều + hoán vị trục + mọi cặp hỏng,
    // genesis hai RecoverySetup, đường thường chuỗi trên cùng bundle,
    // Debug alternate/public_code, tính xác định. Chỉ dữ liệu giả.

    fn qa_otp(
        account_id: AccountId,
        operation_id: AccountCreationOperationId,
        email_identity: EmailIdentityId,
        observed: UnixSeconds,
        valid: UnixSeconds,
    ) -> VerifiedAccountEmailOtpAssertion {
        VerifiedAccountEmailOtpAssertion::from_server_verification(
            account_id,
            operation_id,
            email_identity,
            observed,
            valid,
        )
    }

    fn qa_vault(
        account_id: AccountId,
        operation_id: AccountCreationOperationId,
        device_id: DeviceId,
        observed: UnixSeconds,
        valid: UnixSeconds,
    ) -> VerifiedVaultGenesisAssertion {
        VerifiedVaultGenesisAssertion::from_server_verification(
            account_id,
            operation_id,
            device_id,
            RecoverySetup::File,
            observed,
            valid,
        )
    }

    fn qa_assert_same_genesis_aggregates(a: &AccountCreationBundle, b: &AccountCreationBundle) {
        assert_eq!(a.device_registry().devices(), b.device_registry().devices());
        assert_eq!(
            a.device_registry().primary_device_id(),
            b.device_registry().primary_device_id()
        );
        assert_eq!(
            a.device_registry().generation(),
            b.device_registry().generation()
        );
        assert_eq!(
            a.device_registry().created_at(),
            b.device_registry().created_at()
        );
        assert_eq!(
            a.device_registry().last_operation(),
            b.device_registry().last_operation()
        );
        assert_eq!(
            a.email_change().current_email_identity(),
            b.email_change().current_email_identity()
        );
        assert_eq!(
            a.email_change().to_record().state(),
            b.email_change().to_record().state()
        );
        assert_eq!(
            a.email_change().restriction(),
            b.email_change().restriction()
        );
        assert_eq!(a.email_change().generation(), b.email_change().generation());
        assert_eq!(a.email_change().created_at(), b.email_change().created_at());
        assert_eq!(a.account_closure().state(), b.account_closure().state());
        assert_eq!(
            a.account_closure().account_state(),
            b.account_closure().account_state()
        );
        assert_eq!(
            a.account_closure().obligations(),
            b.account_closure().obligations()
        );
        assert_eq!(
            a.account_closure().connections(),
            b.account_closure().connections()
        );
        assert_eq!(
            a.account_closure().generation(),
            b.account_closure().generation()
        );
        assert_eq!(
            a.account_closure().created_at(),
            b.account_closure().created_at()
        );
        assert_eq!(a.account_lock().account_id(), b.account_lock().account_id());
        assert_eq!(a.account_lock().state(), b.account_lock().state());
        assert_eq!(a.account_lock().lock_epoch(), b.account_lock().lock_epoch());
        assert_eq!(a.account_lock().generation(), b.account_lock().generation());
        assert_eq!(
            a.account_lock().unlock_initiate_history(),
            b.account_lock().unlock_initiate_history()
        );
        assert_eq!(
            a.account_lock().last_operation(),
            b.account_lock().last_operation()
        );
        assert_eq!(a.vault_backup().state(), b.vault_backup().state());
        assert_eq!(a.vault_backup().settings(), b.vault_backup().settings());
        assert!(a.vault_backup().snapshots().is_empty());
        assert!(b.vault_backup().snapshots().is_empty());
        assert_eq!(
            a.vault_backup().next_sequence(),
            b.vault_backup().next_sequence()
        );
        assert_eq!(
            a.vault_backup().pruned_through_sequence(),
            b.vault_backup().pruned_through_sequence()
        );
        assert_eq!(a.vault_backup().generation(), b.vault_backup().generation());
        assert_eq!(a.vault_backup().created_at(), b.vault_backup().created_at());
        assert_eq!(
            a.vault_backup().last_operation().id,
            b.vault_backup().last_operation().id
        );
        assert_eq!(
            a.vault_backup().last_operation().recorded_at,
            b.vault_backup().last_operation().recorded_at
        );
        assert_eq!(
            a.vault_backup().last_operation().outcome,
            b.vault_backup().last_operation().outcome
        );
        assert_eq!(
            a.vault_backup().last_operation().fingerprint,
            b.vault_backup().last_operation().fingerprint
        );
        assert_eq!(a.audit_log().policy(), b.audit_log().policy());
        assert_eq!(a.audit_log().phase(), b.audit_log().phase());
        assert_eq!(a.audit_log().generation(), b.audit_log().generation());
        assert_eq!(a.audit_log().tracked_count(), b.audit_log().tracked_count());
        assert_eq!(a.quota_ledger().policy(), b.quota_ledger().policy());
        assert_eq!(a.quota_ledger().phase(), b.quota_ledger().phase());
        assert_eq!(a.quota_ledger().generation(), b.quota_ledger().generation());
        assert_eq!(
            a.quota_ledger().tracked_count(),
            b.quota_ledger().tracked_count()
        );
        assert_eq!(a.quota_ledger().totals(), b.quota_ledger().totals());
        assert_eq!(
            a.operation_ledger().account_id(),
            b.operation_ledger().account_id()
        );
        assert_eq!(a.operation_ledger().policy(), b.operation_ledger().policy());
        assert_eq!(
            a.operation_ledger().generation(),
            b.operation_ledger().generation()
        );
        assert_eq!(
            a.operation_ledger().entry_count(),
            b.operation_ledger().entry_count()
        );
        assert_eq!(
            a.operation_ledger().last_sequence(),
            b.operation_ledger().last_sequence()
        );
        assert_eq!(
            a.operation_ledger().last_recorded_at(),
            b.operation_ledger().last_recorded_at()
        );
        assert_eq!(
            a.device_directive_ledger().account_id(),
            b.device_directive_ledger().account_id()
        );
        assert_eq!(
            a.device_directive_ledger().policy(),
            b.device_directive_ledger().policy()
        );
        assert_eq!(
            a.device_directive_ledger().generation(),
            b.device_directive_ledger().generation()
        );
        assert_eq!(
            a.device_directive_ledger().tracked_count(),
            b.device_directive_ledger().tracked_count()
        );
        assert_eq!(a.effects(), b.effects());
    }

    #[test]
    fn qa_order_precedence_cross_assertion_matrix() {
        let invalid_backup = VaultBackupPolicy {
            min_retained_complete: 1,
            ..backup_policy()
        };
        let other_operation = id(1002, AccountCreationOperationId::from_uuid);

        // Trần hỏng thắng va UUID + gắn kết + khả dụng + sao lưu.
        let mut req = request();
        req.policy.max_assertion_window_seconds = 0;
        req.device_id = id(1, DeviceId::from_uuid);
        req.availability = EmailIdentityAvailability::Unavailable;
        req.backup_policy = invalid_backup;
        assert_eq!(
            plan_account_creation(
                req,
                qa_otp(
                    other_account(),
                    other_operation,
                    other_email(),
                    at(-60),
                    at(240)
                ),
                qa_vault(
                    other_account(),
                    other_operation,
                    other_device(),
                    at(-60),
                    at(240)
                ),
            )
            .err(),
            Some(AccountCreationError::InvalidPolicy)
        );

        // Va UUID thắng gắn kết cả hai khẳng định + khả dụng.
        let mut req = request();
        req.backup_operation_id = id(1000, VaultBackupOperationId::from_uuid);
        req.availability = EmailIdentityAvailability::Unknown;
        assert_eq!(
            plan_account_creation(
                req,
                qa_otp(other_account(), operation(), email(), at(-60), at(240)),
                qa_vault(account(), operation(), other_device(), at(-60), at(240)),
            )
            .err(),
            Some(AccountCreationError::IdentityCollision)
        );

        // Cả hai gắn kết lệch: OTP xét trước két.
        assert_eq!(
            plan_account_creation(
                request(),
                qa_otp(account(), operation(), other_email(), at(-10_000), at(-1)),
                qa_vault(account(), operation(), other_device(), at(-10_000), at(-1)),
            )
            .err(),
            Some(AccountCreationError::EmailOtpAssertionMismatch)
        );

        // Gắn kết két lệch thắng cửa sổ OTP quá dài + khả dụng:
        // bước gắn kết (2) xét cả hai khẳng định trước cửa sổ (3).
        let mut req = request();
        req.availability = EmailIdentityAvailability::Unavailable;
        assert_eq!(
            plan_account_creation(
                req,
                qa_otp(account(), operation(), email(), at(-10_000), at(10_000)),
                qa_vault(other_account(), operation(), device(), at(-60), at(240)),
            )
            .err(),
            Some(AccountCreationError::VaultGenesisAssertionMismatch)
        );

        // Trong một khẳng định: độ dài quá trần thắng ngoài cửa sổ.
        assert_eq!(
            plan_account_creation(
                request(),
                qa_otp(account(), operation(), email(), at(-1000), at(-1)),
                qa_vault(account(), operation(), device(), at(-60), at(0)),
            )
            .err(),
            Some(AccountCreationError::EmailOtpAssertionWindowTooLong)
        );
        // Cửa sổ OTP ngoài thắng cửa sổ két quá dài (OTP xét trước).
        assert_eq!(
            plan_account_creation(
                request(),
                qa_otp(account(), operation(), email(), at(-60), at(0)),
                qa_vault(account(), operation(), device(), at(-1000), at(1000)),
            )
            .err(),
            Some(AccountCreationError::EmailOtpAssertionOutsideWindow)
        );
        // Cửa sổ két quá dài + ngoài thắng khả dụng + sao lưu hỏng.
        let mut req = request();
        req.availability = EmailIdentityAvailability::Unavailable;
        req.backup_policy = invalid_backup;
        assert_eq!(
            plan_account_creation(
                req,
                otp_assertion(),
                qa_vault(account(), operation(), device(), at(-1000), at(-1)),
            )
            .err(),
            Some(AccountCreationError::VaultGenesisAssertionWindowTooLong)
        );
        // Cửa sổ két ngoài (từ tương lai) thắng khả dụng + sao lưu.
        let mut req = request();
        req.availability = EmailIdentityAvailability::Unknown;
        req.backup_policy = invalid_backup;
        assert_eq!(
            plan_account_creation(
                req,
                otp_assertion(),
                qa_vault(account(), operation(), device(), at(1), at(300)),
            )
            .err(),
            Some(AccountCreationError::VaultGenesisAssertionOutsideWindow)
        );
        // Cuối chuỗi: khả dụng thắng sao lưu, sao lưu hỏng một mình
        // là lỗi bước dựng bundle.
        let mut req = request();
        req.availability = EmailIdentityAvailability::Unknown;
        req.backup_policy = invalid_backup;
        assert_eq!(
            plan_account_creation(req, otp_assertion(), vault_assertion(RecoverySetup::File)).err(),
            Some(AccountCreationError::EmailIdentityAvailabilityUnknown)
        );
        let mut req = request();
        req.backup_policy = invalid_backup;
        assert_eq!(
            plan_account_creation(req, otp_assertion(), vault_assertion(RecoverySetup::File)).err(),
            Some(AccountCreationError::InvalidBackupPolicy)
        );
    }

    #[test]
    fn qa_time_window_and_cap_extremes() {
        let plan_window = |now: i64, cap: i64, observed: i64, valid: i64| {
            let mut req = request();
            req.now = UnixSeconds::new(now);
            req.policy.max_assertion_window_seconds = cap;
            plan_account_creation(
                req,
                qa_otp(
                    account(),
                    operation(),
                    email(),
                    UnixSeconds::new(observed),
                    UnixSeconds::new(valid),
                ),
                qa_vault(
                    account(),
                    operation(),
                    device(),
                    UnixSeconds::new(observed),
                    UnixSeconds::new(valid),
                ),
            )
        };

        // Trần tối thiểu 1: cửa sổ đúng 1 giây, now = observed_at.
        let bundle = plan_window(T0, 1, T0, T0 + 1).unwrap();
        assert_eq!(bundle.device_registry().created_at(), at(0));
        assert_eq!(bundle.vault_backup().created_at(), at(0));
        // Trần 1: dài 2 giây quá trần; hết hạn đúng now là ngoài.
        assert_eq!(
            plan_window(T0, 1, T0, T0 + 2).err(),
            Some(AccountCreationError::EmailOtpAssertionWindowTooLong)
        );
        assert_eq!(
            plan_window(T0, 1, T0 - 1, T0).err(),
            Some(AccountCreationError::EmailOtpAssertionOutsideWindow)
        );

        // Trần vượt CTO 600 (kể cả i64::MAX) bị InvalidPolicy ở
        // bước cấu trúc, trước cửa sổ/gắn kết.
        for cap in [601, i64::MAX] {
            assert_eq!(
                plan_window(0, cap, 0, cap.min(600)).err(),
                Some(AccountCreationError::InvalidPolicy)
            );
        }
        // Cửa sổ tràn checked MIN..MAX vẫn quá dài kể cả trần CTO
        // 600 (fail-closed, không wrap thành âm/nhỏ).
        assert_eq!(
            plan_window(0, 600, i64::MIN, i64::MAX).err(),
            Some(AccountCreationError::EmailOtpAssertionWindowTooLong)
        );
        // Cực trị két một mình tràn cũng bị bắt đúng biến thể két.
        let mut req = request();
        req.policy.max_assertion_window_seconds = 600;
        assert_eq!(
            plan_account_creation(
                req,
                otp_assertion(),
                qa_vault(
                    account(),
                    operation(),
                    device(),
                    UnixSeconds::new(i64::MIN),
                    UnixSeconds::new(i64::MAX),
                ),
            )
            .err(),
            Some(AccountCreationError::VaultGenesisAssertionWindowTooLong)
        );

        // Genesis ở hai đầu dải thời gian chứa được now.
        let bundle = plan_window(i64::MIN, 600, i64::MIN, i64::MIN + 600).unwrap();
        assert_eq!(
            bundle.device_registry().created_at(),
            UnixSeconds::new(i64::MIN)
        );
        assert_eq!(
            bundle.device_registry().devices()[0].enrolled_at,
            UnixSeconds::new(i64::MIN)
        );
        assert_eq!(
            bundle.vault_backup().last_operation().recorded_at,
            UnixSeconds::new(i64::MIN)
        );
        let bundle = plan_window(i64::MAX - 1, 600, i64::MAX - 600, i64::MAX).unwrap();
        assert_eq!(
            bundle.account_closure().created_at(),
            UnixSeconds::new(i64::MAX - 1)
        );
        // Vượt trần một giây sát hai đầu dải vẫn quá dài.
        assert_eq!(
            plan_window(i64::MIN, 600, i64::MIN, i64::MIN + 601).err(),
            Some(AccountCreationError::EmailOtpAssertionWindowTooLong)
        );
        assert_eq!(
            plan_window(i64::MAX - 1, 600, i64::MAX - 601, i64::MAX).err(),
            Some(AccountCreationError::EmailOtpAssertionWindowTooLong)
        );
        // now âm thường và now = i64::MAX (không cửa sổ nào chứa
        // được; lỗi OTP che lỗi két theo thứ tự).
        let bundle = plan_window(-100, 600, -160, 140).unwrap();
        assert_eq!(bundle.email_change().created_at(), UnixSeconds::new(-100));
        assert_eq!(
            plan_window(i64::MAX, 600, i64::MAX - 600, i64::MAX).err(),
            Some(AccountCreationError::EmailOtpAssertionOutsideWindow)
        );
    }

    #[test]
    fn qa_uuid_and_backup_policy_extremes() {
        // UUID nil bị chặn ở kiểu cho cả hai không gian thao tác mới.
        assert!(AccountCreationOperationId::from_uuid(Uuid::nil()).is_none());
        assert!(VaultBackupOperationId::from_uuid(Uuid::nil()).is_none());

        // Năm UUID sát u128::MAX, đôi một khác nhau: genesis qua,
        // fingerprint/hiệu ứng mang đúng từng trục cực trị.
        let max_id = |offset: u128| Uuid::from_u128(u128::MAX - offset);
        let req = AccountCreationRequest {
            operation_id: AccountCreationOperationId::from_uuid(max_id(0)).unwrap(),
            account_id: AccountId::from_uuid(max_id(1)).unwrap(),
            email_identity: EmailIdentityId::from_uuid(max_id(2)).unwrap(),
            device_id: DeviceId::from_uuid(max_id(3)).unwrap(),
            backup_operation_id: VaultBackupOperationId::from_uuid(max_id(4)).unwrap(),
            ..request()
        };
        let bundle = plan_account_creation(
            req,
            qa_otp(
                AccountId::from_uuid(max_id(1)).unwrap(),
                AccountCreationOperationId::from_uuid(max_id(0)).unwrap(),
                EmailIdentityId::from_uuid(max_id(2)).unwrap(),
                at(-60),
                at(240),
            ),
            qa_vault(
                AccountId::from_uuid(max_id(1)).unwrap(),
                AccountCreationOperationId::from_uuid(max_id(0)).unwrap(),
                DeviceId::from_uuid(max_id(3)).unwrap(),
                at(-60),
                at(240),
            ),
        )
        .unwrap();
        assert_eq!(bundle.fingerprint().operation_id().as_uuid(), max_id(0));
        assert_eq!(bundle.fingerprint().account_id().as_uuid(), max_id(1));
        assert_eq!(bundle.fingerprint().email_identity().as_uuid(), max_id(2));
        assert_eq!(bundle.fingerprint().device_id().as_uuid(), max_id(3));
        assert_eq!(
            bundle.fingerprint().backup_operation_id().as_uuid(),
            max_id(4)
        );
        assert_eq!(
            bundle.effects(),
            [
                AccountCreationEffect::AuditEntryRecorded { sequence: 1 },
                AccountCreationEffect::OperationRecorded { sequence: 1 },
            ]
        );

        // Chính sách sao lưu đúng trần CTO qua
        // được và không đổi fingerprint ý định.
        let mut req = request();
        req.backup_policy = VaultBackupPolicy {
            max_assertion_window_seconds: 300,
            min_retained_complete: 5,
            max_tracked_snapshots: 6,
            restore_pin_ttl_seconds: 2_592_000,
        };
        let bundle =
            plan_account_creation(req, otp_assertion(), vault_assertion(RecoverySetup::File))
                .unwrap();
        assert_eq!(
            bundle.fingerprint().classify_retry(&stored_fingerprint()),
            AccountCreationRetryClassification::ExactRetry
        );

        // Từng trục chính sách sao lưu ở cực trị hỏng đều bị từ chối
        // ở bước dựng bundle, không tràn/panic: gồm sàn u32::MAX
        // (sàn+1 không biểu diễn được nên không trần theo dõi nào đủ).
        for policy in [
            VaultBackupPolicy {
                max_assertion_window_seconds: i64::MIN,
                ..backup_policy()
            },
            VaultBackupPolicy {
                max_assertion_window_seconds: -1,
                ..backup_policy()
            },
            VaultBackupPolicy {
                min_retained_complete: 0,
                max_tracked_snapshots: u32::MAX,
                ..backup_policy()
            },
            VaultBackupPolicy {
                min_retained_complete: u32::MAX,
                max_tracked_snapshots: u32::MAX,
                ..backup_policy()
            },
            VaultBackupPolicy {
                min_retained_complete: u32::MAX - 1,
                max_tracked_snapshots: u32::MAX - 1,
                ..backup_policy()
            },
            VaultBackupPolicy {
                restore_pin_ttl_seconds: i64::MIN,
                ..backup_policy()
            },
            VaultBackupPolicy {
                restore_pin_ttl_seconds: -1,
                ..backup_policy()
            },
        ] {
            let mut req = request();
            req.backup_policy = policy;
            assert_eq!(
                plan_account_creation(req, otp_assertion(), vault_assertion(RecoverySetup::File))
                    .err(),
                Some(AccountCreationError::InvalidBackupPolicy)
            );
        }
    }

    #[test]
    fn qa_fingerprint_axis_symmetry_swaps_and_all_corrupt_pairs() {
        let stored = stored_fingerprint();
        // Exact tự phân loại và hai chiều.
        assert_eq!(
            stored.classify_retry(&stored),
            AccountCreationRetryClassification::ExactRetry
        );
        assert_eq!(
            stored_fingerprint().classify_retry(&stored),
            AccountCreationRetryClassification::ExactRetry
        );

        // Đổi từng trục ý định: Conflict cả hai chiều phân loại.
        let variants = [
            AccountCreationFingerprint::from_storage(
                id(1002, AccountCreationOperationId::from_uuid),
                account(),
                email(),
                device(),
                backup_operation(),
                RecoverySetup::File,
                operation_ledger_fingerprint(),
            )
            .unwrap(),
            AccountCreationFingerprint::from_storage(
                operation(),
                other_account(),
                email(),
                device(),
                backup_operation(),
                RecoverySetup::File,
                operation_ledger_fingerprint(),
            )
            .unwrap(),
            AccountCreationFingerprint::from_storage(
                operation(),
                account(),
                other_email(),
                device(),
                backup_operation(),
                RecoverySetup::File,
                operation_ledger_fingerprint(),
            )
            .unwrap(),
            AccountCreationFingerprint::from_storage(
                operation(),
                account(),
                email(),
                other_device(),
                backup_operation(),
                RecoverySetup::File,
                operation_ledger_fingerprint(),
            )
            .unwrap(),
            AccountCreationFingerprint::from_storage(
                operation(),
                account(),
                email(),
                device(),
                id(1003, VaultBackupOperationId::from_uuid),
                RecoverySetup::File,
                operation_ledger_fingerprint(),
            )
            .unwrap(),
            AccountCreationFingerprint::from_storage(
                operation(),
                account(),
                email(),
                device(),
                backup_operation(),
                RecoverySetup::Phrase,
                operation_ledger_fingerprint(),
            )
            .unwrap(),
        ];
        for presented in &variants {
            assert_eq!(
                stored.classify_retry(presented),
                AccountCreationRetryClassification::Conflict
            );
            assert_eq!(
                presented.classify_retry(&stored),
                AccountCreationRetryClassification::Conflict
            );
        }

        // Hoán vị giá trị giữa hai trục (cấu trúc vẫn khả thi, cùng
        // tập UUID) không giả được exact-retry.
        let swaps = [
            // operation <-> account
            AccountCreationFingerprint::from_storage(
                id(1, AccountCreationOperationId::from_uuid),
                id(1000, AccountId::from_uuid),
                email(),
                device(),
                backup_operation(),
                RecoverySetup::File,
                operation_ledger_fingerprint(),
            )
            .unwrap(),
            // email <-> device
            AccountCreationFingerprint::from_storage(
                operation(),
                account(),
                id(10, EmailIdentityId::from_uuid),
                id(300, DeviceId::from_uuid),
                backup_operation(),
                RecoverySetup::File,
                operation_ledger_fingerprint(),
            )
            .unwrap(),
            // device <-> backup_operation
            AccountCreationFingerprint::from_storage(
                operation(),
                account(),
                email(),
                id(1001, DeviceId::from_uuid),
                id(10, VaultBackupOperationId::from_uuid),
                RecoverySetup::File,
                operation_ledger_fingerprint(),
            )
            .unwrap(),
            // operation <-> backup_operation
            AccountCreationFingerprint::from_storage(
                id(1001, AccountCreationOperationId::from_uuid),
                account(),
                email(),
                device(),
                id(1000, VaultBackupOperationId::from_uuid),
                RecoverySetup::File,
                operation_ledger_fingerprint(),
            )
            .unwrap(),
        ];
        for presented in &swaps {
            assert_eq!(
                stored.classify_retry(presented),
                AccountCreationRetryClassification::Conflict
            );
            assert_eq!(
                presented.classify_retry(&stored),
                AccountCreationRetryClassification::Conflict
            );
        }

        // Mọi cặp UUID va nhau (10 cặp) dựng trực tiếp trong module:
        // tự trình lại, trình cho hàng đúng, và hàng đúng trình cho
        // nó đều Conflict — hàng hỏng không bao giờ exact.
        let uuids = [1000_u128, 1, 300, 10, 1001];
        for first in 0..uuids.len() {
            for second in (first + 1)..uuids.len() {
                let mut values = uuids;
                values[second] = values[first];
                let corrupt = || AccountCreationFingerprint {
                    operation_ledger_fingerprint: operation_ledger_fingerprint(),
                    operation_id: id(values[0], AccountCreationOperationId::from_uuid),
                    account_id: id(values[1], AccountId::from_uuid),
                    email_identity: id(values[2], EmailIdentityId::from_uuid),
                    device_id: id(values[3], DeviceId::from_uuid),
                    backup_operation_id: id(values[4], VaultBackupOperationId::from_uuid),
                    recovery_setup: RecoverySetup::File,
                };
                assert_eq!(
                    corrupt().classify_retry(&corrupt()),
                    AccountCreationRetryClassification::Conflict,
                    "pair {first}/{second}"
                );
                assert_eq!(
                    corrupt().classify_retry(&stored),
                    AccountCreationRetryClassification::Conflict,
                    "pair {first}/{second}"
                );
                assert_eq!(
                    stored.classify_retry(&corrupt()),
                    AccountCreationRetryClassification::Conflict,
                    "pair {first}/{second}"
                );
            }
        }

        // Hàng Phrase: exact với Phrase, Conflict với File hai chiều.
        let phrase = AccountCreationFingerprint::from_storage(
            operation(),
            account(),
            email(),
            device(),
            backup_operation(),
            RecoverySetup::Phrase,
            operation_ledger_fingerprint(),
        )
        .unwrap();
        let phrase_bundle = plan_default(RecoverySetup::Phrase);
        assert_eq!(
            phrase.classify_retry(phrase_bundle.fingerprint()),
            AccountCreationRetryClassification::ExactRetry
        );
        assert_eq!(
            phrase.classify_retry(&stored),
            AccountCreationRetryClassification::Conflict
        );
        assert_eq!(
            stored.classify_retry(&phrase),
            AccountCreationRetryClassification::Conflict
        );
    }

    #[test]
    fn qa_recovery_setup_and_determinism_only_fingerprint_differs() {
        // Hai RecoverySetup: chín aggregate + hiệu ứng giống hệt,
        // fingerprint chỉ khác trục recovery_setup.
        let file = plan_default(RecoverySetup::File);
        let phrase = plan_default(RecoverySetup::Phrase);
        qa_assert_same_genesis_aggregates(&file, &phrase);
        assert_eq!(
            file.fingerprint().operation_id(),
            phrase.fingerprint().operation_id()
        );
        assert_eq!(
            file.fingerprint().account_id(),
            phrase.fingerprint().account_id()
        );
        assert_eq!(
            file.fingerprint().email_identity(),
            phrase.fingerprint().email_identity()
        );
        assert_eq!(
            file.fingerprint().device_id(),
            phrase.fingerprint().device_id()
        );
        assert_eq!(
            file.fingerprint().backup_operation_id(),
            phrase.fingerprint().backup_operation_id()
        );
        assert_ne!(
            file.fingerprint().recovery_setup(),
            phrase.fingerprint().recovery_setup()
        );
        assert_eq!(
            file.fingerprint().classify_retry(phrase.fingerprint()),
            AccountCreationRetryClassification::Conflict
        );
        assert_eq!(
            phrase.fingerprint().classify_retry(file.fingerprint()),
            AccountCreationRetryClassification::Conflict
        );

        // Xác định sâu: cùng ý định/now nhưng cửa sổ khẳng định, trần
        // và chính sách sao lưu khác (kể cả đúng trần CTO) cho
        // aggregate + fingerprint + hiệu ứng giống hệt.
        let mut req = request();
        req.policy.max_assertion_window_seconds = 600;
        req.backup_policy = VaultBackupPolicy {
            max_assertion_window_seconds: 300,
            min_retained_complete: 5,
            max_tracked_snapshots: 6,
            restore_pin_ttl_seconds: 2_592_000,
        };
        let shifted_windows = plan_account_creation(
            req,
            qa_otp(account(), operation(), email(), at(-1), at(1)),
            qa_vault(account(), operation(), device(), at(0), at(1)),
        )
        .unwrap();
        qa_assert_same_genesis_aggregates(&file, &shifted_windows);
        assert_eq!(file.fingerprint(), shifted_windows.fingerprint());

        // now khác: fingerprint vẫn exact (now không phải trục ý
        // định) nhưng mốc genesis của aggregate đi theo now mới.
        let mut req = request();
        req.now = at(120);
        let later = plan_account_creation(
            req,
            qa_otp(account(), operation(), email(), at(90), at(150)),
            qa_vault(account(), operation(), device(), at(90), at(150)),
        )
        .unwrap();
        assert_eq!(
            file.fingerprint().classify_retry(later.fingerprint()),
            AccountCreationRetryClassification::ExactRetry
        );
        assert_eq!(later.device_registry().created_at(), at(120));
        assert_ne!(
            file.device_registry().created_at(),
            later.device_registry().created_at()
        );
    }

    #[test]
    fn qa_debug_alternate_and_public_code_no_leak() {
        let bundle = plan_default(RecoverySetup::Phrase);
        let rendered = [
            (
                format!(
                    "{:#?}",
                    AccountCreationPolicy {
                        max_assertion_window_seconds: i64::MAX
                    }
                ),
                "AccountCreationPolicy(..)",
            ),
            (format!("{:#?}", RecoverySetup::File), "RecoverySetup(..)"),
            (format!("{:#?}", RecoverySetup::Phrase), "RecoverySetup(..)"),
            (format!("{:#?}", request()), "AccountCreationRequest(..)"),
            (
                format!("{:#?}", otp_assertion()),
                "VerifiedAccountEmailOtpAssertion(..)",
            ),
            (
                format!("{:#?}", vault_assertion(RecoverySetup::Phrase)),
                "VerifiedVaultGenesisAssertion(..)",
            ),
            (
                format!("{:#?}", bundle.fingerprint()),
                "AccountCreationFingerprint(..)",
            ),
            (
                format!("{:#?}", AccountCreationRetryClassification::ExactRetry),
                "AccountCreationRetryClassification(..)",
            ),
            (
                format!("{:#?}", AccountCreationRetryClassification::Conflict),
                "AccountCreationRetryClassification(..)",
            ),
            (
                format!("{:#?}", bundle.effects()[0]),
                "AccountCreationEffect(..)",
            ),
            (format!("{bundle:#?}"), "AccountCreationBundle(..)"),
        ];
        let secrets = [
            operation().to_string(),
            account().to_string(),
            email().to_string(),
            device().to_string(),
            backup_operation().to_string(),
            i64::MAX.to_string(),
            "File".to_string(),
            "Phrase".to_string(),
            "ExactRetry".to_string(),
            "Conflict".to_string(),
        ];
        for (text, expected) in &rendered {
            assert_eq!(text, expected);
            for secret in &secrets {
                assert!(!text.contains(secret.as_str()), "{text}");
            }
        }
        let parts = bundle.into_parts();
        assert_eq!(format!("{parts:#?}"), "AccountCreationParts(..)");

        // Mọi biến thể lỗi: alternate Debug, Display và public_code
        // đều generic duy nhất, không tên biến thể nào lộ ra.
        for error in [
            AccountCreationError::InvalidPolicy,
            AccountCreationError::IdentityCollision,
            AccountCreationError::EmailOtpAssertionMismatch,
            AccountCreationError::VaultGenesisAssertionMismatch,
            AccountCreationError::EmailOtpAssertionWindowTooLong,
            AccountCreationError::EmailOtpAssertionOutsideWindow,
            AccountCreationError::VaultGenesisAssertionWindowTooLong,
            AccountCreationError::VaultGenesisAssertionOutsideWindow,
            AccountCreationError::EmailIdentityUnavailable,
            AccountCreationError::EmailIdentityAvailabilityUnknown,
            AccountCreationError::InvalidBackupPolicy,
            AccountCreationError::InvalidAuditPolicy,
            AccountCreationError::AuditAppendRejected,
            AccountCreationError::GenesisRejected,
        ] {
            assert_eq!(format!("{error:#?}"), "AccountCreationError(..)");
            assert_eq!(error.to_string(), "account creation not available");
            assert_eq!(error.public_code(), "account.creation_not_available");
        }
    }

    #[test]
    fn qa_after_genesis_chained_normal_paths_same_bundle() {
        // Chuỗi đường thường trên CÙNG một bundle genesis (không
        // bundle tươi từng đường): đăng ký thiết bị phụ -> cấu hình
        // sao lưu -> kết nối cloud + tạo space -> khởi tạo đổi email.
        // Mọi UUID thao tác sau genesis khác UUID thao tác genesis
        // (grant §4.4 của đổi email gắn cùng UUID với thao tác đổi
        // email theo hợp đồng của aggregate đó).
        let mut parts = plan_default(RecoverySetup::File).into_parts();

        let enroll_operation = id(2000, DeviceOperationId::from_uuid);
        let registry_snapshot = DeviceRegistrySnapshot {
            account_id: account(),
            account_state: parts.account_closure.account_state(),
            restriction: parts.email_change.restriction(),
            primary_device_id: parts.device_registry.primary_device_id(),
        };
        let pending_id =
            crate::ids::PendingDeviceEnrollmentId::from_uuid(other_device().as_uuid()).unwrap();
        let pending_binding = crate::device_registry::PendingDeviceBinding {
            fingerprint_digest: [7; 32],
            platform_digest: [8; 32],
            digest_version: 1,
        };
        parts.device_registry
            .begin_pending_device(
                &registry_snapshot,
                crate::device_registry::VerifiedPendingDeviceRequestAssertion::from_server_verification_with_session(
                    account(),
                    pending_id,
                    other_device(),
                    pending_binding,
                    at(100),
                    at(400),
                    presenter_session_binding(),
                ),
                presenter_session_binding(),
                DeviceRegistryPolicy {
                    max_assertion_window_secs: 300,
                },
                at(100),
            )
            .unwrap();
        let outcome = parts
            .device_registry
            .enroll_device(
                enroll_operation,
                other_device(),
                &registry_snapshot,
                EnrollmentEvidence::PrimaryDeviceApproval {
                    assertion: VerifiedPrimaryDeviceApprovalAssertion::from_server_verification_with_session(
                        account(),
                        enroll_operation,
                        device(),
                        other_device(),
                        pending_id,
                        pending_binding,
                        at(100),
                        at(400),
                        presenter_session_binding(),
                    ),
                    grant: mint_grant_in_session(
                        SensitiveAction::AddDevice {
                            new_device: other_device(),
                        },
                        enroll_operation.as_uuid().as_u128(),
                        at(100),
                        Some(presenter_session_binding()),
                    ),
                },
                presenter_session_binding(),
                DeviceRegistryPolicy {
                    max_assertion_window_secs: 300,
                },
                at(100),
            )
            .unwrap();
        assert!(matches!(outcome, DeviceRegistryOutcome::Enrolled { .. }));

        let backup_snapshot = VaultBackupSnapshot::new(
            account(),
            parts.account_closure.account_state(),
            Some(device()),
            parts.device_registry.trust_state(Some(device())),
            parts
                .device_registry
                .trust_state(Some(parts.device_registry.primary_device_id())),
            parts.email_change.restriction(),
        );
        let settings = BackupSettings {
            mode: BackupMode::Manual,
            network: BackupNetworkPolicy::WifiOnly,
            destination: id(400, BackupDestinationId::from_uuid),
            destination_kind: BackupDestinationKind::GoogleDrive,
        };
        let outcome = parts
            .vault_backup
            .configure(
                id(3000, VaultBackupOperationId::from_uuid),
                &backup_snapshot,
                settings,
                backup_policy(),
                at(110),
            )
            .unwrap();
        assert!(matches!(outcome, VaultBackupOutcome::Applied { .. }));

        let cloud_operation = id(2300, CloudConnectionOperationId::from_uuid);
        let cloud = AccountCloudConnection::create(
            cloud_operation,
            &CloudConnectionSnapshot::new(
                account(),
                parts.account_closure.account_state(),
                Some(device()),
                parts.device_registry.trust_state(Some(device())),
                parts.email_change.restriction(),
            ),
            VerifiedCloudConnectAssertion::from_server_verification(
                account(),
                device(),
                id(200, crate::ids::CloudConnectionId::from_uuid),
                id(201, StorageConnectionId::from_uuid),
                CloudProvider::GoogleDrive,
                id(202, ProviderAccountRefId::from_uuid),
                id(203, OAuthScopeBindingId::from_uuid),
                cloud_operation,
                0,
                at(120),
                at(420),
            ),
            CloudConnectionPolicy {
                max_assertion_window_secs: 300,
            },
            at(120),
        )
        .unwrap();
        let config = SpaceConfig::new(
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
        .unwrap();
        let space_bundle = plan_space_creation(
            SpaceCreationRequest {
                operation_id: id(4000, SpaceCreationOperationId::from_uuid),
                space_id: id(100, SpaceId::from_uuid),
                owner: account(),
                device_id: device(),
                config,
                delete_mode: DeleteMode::Recovery24h,
                owned_spaces: 0,
                max_owned_spaces: 1,
                audit_policy: SpaceAuditLogPolicy {
                    max_tracked_entries: 100,
                },
                storage_operation_id: id(4001, SpaceCloudMigrationOperationId::from_uuid),
                config_operation_id: id(4002, SpaceConfigOperationId::from_uuid),
                space_operation_ledger_policy:
                    crate::space_operation_ledger::SpaceOperationLedgerPolicy {
                        max_tracked_entries: 100,
                    },
                config_genesis_fingerprint:
                    crate::operation_ledger::OperationIntentFingerprint::from_bytes([41; 32]),
                storage_genesis_fingerprint:
                    crate::operation_ledger::OperationIntentFingerprint::from_bytes([42; 32]),
                now: at(130),
            },
            SpaceCreationAuthority {
                device_registry: &parts.device_registry,
                account_closure: &parts.account_closure,
                email_change: &parts.email_change,
                cloud_connection: &cloud,
            },
        )
        .unwrap();
        assert_eq!(space_bundle.lifecycle().owner(), account());
        assert_eq!(space_bundle.audit_log().last_sequence(), 1);

        let email_operation = id(2200, EmailChangeOperationId::from_uuid);
        let outcome = parts
            .email_change
            .initiate_without_old_email_access(
                email_operation,
                id(2201, EmailChangeId::from_uuid),
                other_email(),
                &EmailChangeSnapshot {
                    account_id: account(),
                    account_state: parts.account_closure.account_state(),
                    current_email: parts.email_change.current_email_identity(),
                    restriction: parts.email_change.restriction(),
                },
                EmailIdentityAvailability::Available,
                mint_grant(
                    SensitiveAction::ChangeEmail {
                        variant: EmailChangeVariant::WithoutOldEmailAccess,
                        current_email: email(),
                        new_email: other_email(),
                    },
                    2200,
                    at(140),
                ),
                VerifiedEmailOtpAssertion::from_server_verification(
                    account(),
                    email_operation,
                    EmailOtpPurpose::NewEmailForChange,
                    other_email(),
                    at(140),
                    at(440),
                ),
                EmailChangePolicy {
                    safety_wait_secs: 259_200,
                    max_otp_assertion_window_secs: 600,
                },
                at(140),
            )
            .unwrap();
        assert!(matches!(
            outcome,
            EmailChangeOutcome::PendingInitiated { .. }
        ));

        // Trạng thái cuối chuỗi: máy chính genesis không đổi, thiết
        // bị phụ tin cậy, sao lưu đã bật, email hiện tại chưa đổi
        // nhưng đang hạn chế chờ, tài khoản vẫn Active, fingerprint
        // genesis vẫn exact với hàng sổ.
        assert_eq!(parts.device_registry.primary_device_id(), device());
        assert_eq!(
            parts.device_registry.trust_state(Some(device())),
            DeviceTrustState::TrustedPrimary
        );
        assert_eq!(
            parts.device_registry.trust_state(Some(other_device())),
            DeviceTrustState::TrustedSecondary
        );
        assert_eq!(
            parts.vault_backup.state(),
            VaultBackupState::Enabled { since: at(110) }
        );
        assert_eq!(parts.vault_backup.settings(), Some(settings));
        assert_eq!(parts.email_change.current_email_identity(), email());
        assert_eq!(
            parts.email_change.restriction(),
            AccountRestriction::PendingEmailChangeWithoutOldEmail {
                initiator: RestrictionInitiator::Known(Some(device())),
            }
        );
        assert_eq!(parts.account_closure.account_state(), AccountState::Active);
        assert_eq!(
            parts.fingerprint.classify_retry(&stored_fingerprint()),
            AccountCreationRetryClassification::ExactRetry
        );
        assert_eq!(parts.effects.len(), 2);
    }

    #[test]
    fn operation_ledger_genesis_policy_and_fingerprint_structure_wins_binding() {
        // Chính sách sổ hỏng ở bước cấu trúc thắng gắn kết khẳng định lệch.
        let mut req = request();
        req.operation_ledger_policy.max_tracked_entries = 0;
        let result = plan_account_creation(
            req,
            VerifiedAccountEmailOtpAssertion::from_server_verification(
                other_account(),
                operation(),
                email(),
                at(-60),
                at(240),
            ),
            vault_assertion(RecoverySetup::File),
        );
        assert_eq!(
            result.err(),
            Some(AccountCreationError::InvalidOperationLedgerPolicy)
        );
        // Fingerprint toàn 0 cũng cấu trúc, thắng gắn kết.
        let mut req = request();
        req.operation_ledger_fingerprint = OperationIntentFingerprint::from_bytes([0; 32]);
        let result = plan_account_creation(
            req,
            VerifiedAccountEmailOtpAssertion::from_server_verification(
                other_account(),
                operation(),
                email(),
                at(-60),
                at(240),
            ),
            vault_assertion(RecoverySetup::File),
        );
        assert_eq!(
            result.err(),
            Some(AccountCreationError::InvalidOperationLedgerFingerprint)
        );
    }

    #[test]
    fn operation_ledger_genesis_retry_lookup_before_plan_and_policy_not_in_fingerprint() {
        use crate::operation_ledger::{
            AccountCreationOperationKind, OperationFamily, OperationKind, OperationLookupOutcome,
            OperationTarget,
        };

        // Sau commit, tầng gọi tra sổ trước kế hoạch: exact trả tài
        // khoản đã tạo (chỉ trong phiên nghi thức genesis đã xác
        // thực, doc module), lệch fingerprint là xung đột.
        let bundle = plan_default(RecoverySetup::File);
        let ledger = bundle.operation_ledger();
        assert!(matches!(
            ledger.lookup(
                operation().as_uuid(),
                OperationFamily::AccountCreation,
                OperationKind::AccountCreation(AccountCreationOperationKind::Create),
                OperationTarget::Account(account()),
                operation_ledger_fingerprint(),
                None,
            ),
            OperationLookupOutcome::ExactRetry(summary) if summary.sequence() == 1
        ));
        assert_eq!(
            ledger.lookup(
                operation().as_uuid(),
                OperationFamily::AccountCreation,
                OperationKind::AccountCreation(AccountCreationOperationKind::Create),
                OperationTarget::Account(account()),
                OperationIntentFingerprint::from_bytes([0xA5; 32]),
                None,
            ),
            OperationLookupOutcome::Conflict
        );
        // Fingerprint không gồm chính sách: trần khác, fingerprint
        // ý định giữ nguyên, mục genesis vẫn exact cùng fingerprint.
        let mut req = request();
        req.operation_ledger_policy.max_tracked_entries = 5;
        let other_bundle =
            plan_account_creation(req, otp_assertion(), vault_assertion(RecoverySetup::File))
                .unwrap();
        assert_eq!(
            other_bundle.operation_ledger().policy().max_tracked_entries,
            5
        );
        assert_eq!(
            bundle
                .fingerprint()
                .classify_retry(other_bundle.fingerprint()),
            AccountCreationRetryClassification::ExactRetry
        );
        assert!(matches!(
            other_bundle.operation_ledger().lookup(
                operation().as_uuid(),
                OperationFamily::AccountCreation,
                OperationKind::AccountCreation(AccountCreationOperationKind::Create),
                OperationTarget::Account(account()),
                operation_ledger_fingerprint(),
                None,
            ),
            OperationLookupOutcome::ExactRetry(_)
        ));
    }

    #[test]
    fn genesis_opaque_intent_mismatch_conflicts_in_classifier_and_ledger() {
        use crate::operation_ledger::{
            AccountCreationOperationKind, OperationFamily, OperationKind, OperationLookupOutcome,
            OperationTarget,
        };
        let original = plan_default(RecoverySetup::File);
        let mut changed = request();
        let changed_opaque = OperationIntentFingerprint::from_bytes([0xa5; 32]);
        changed.operation_ledger_fingerprint = changed_opaque;
        let presented = plan_account_creation(
            changed,
            otp_assertion(),
            vault_assertion(RecoverySetup::File),
        )
        .unwrap();
        assert_eq!(
            original
                .fingerprint()
                .classify_retry(presented.fingerprint()),
            AccountCreationRetryClassification::Conflict
        );
        assert_eq!(
            original.operation_ledger().lookup(
                operation().as_uuid(),
                OperationFamily::AccountCreation,
                OperationKind::AccountCreation(AccountCreationOperationKind::Create),
                OperationTarget::Account(account()),
                changed_opaque,
                None
            ),
            OperationLookupOutcome::Conflict
        );
    }
    #[test]
    fn genesis_opaque_intent_round_trip_and_zero_rejected() {
        let opaque = OperationIntentFingerprint::from_bytes([0xa5; 32]);
        let stored = AccountCreationFingerprint::from_storage(
            operation(),
            account(),
            email(),
            device(),
            backup_operation(),
            RecoverySetup::File,
            opaque,
        )
        .unwrap();
        assert_eq!(stored.operation_ledger_fingerprint(), opaque);
        let mut req = request();
        req.operation_ledger_fingerprint = opaque;
        let planned =
            plan_account_creation(req, otp_assertion(), vault_assertion(RecoverySetup::File))
                .unwrap();
        assert_eq!(
            stored.classify_retry(planned.fingerprint()),
            AccountCreationRetryClassification::ExactRetry
        );
        let zero = OperationIntentFingerprint::from_bytes([0; 32]);
        assert!(
            AccountCreationFingerprint::from_storage(
                operation(),
                account(),
                email(),
                device(),
                backup_operation(),
                RecoverySetup::File,
                zero
            )
            .is_none()
        );
        let mut corrupt = stored_fingerprint();
        corrupt.operation_ledger_fingerprint = zero;
        assert_eq!(
            corrupt.classify_retry(&corrupt),
            AccountCreationRetryClassification::Conflict
        );
        assert_eq!(
            corrupt.classify_retry(&stored),
            AccountCreationRetryClassification::Conflict
        );
        assert_eq!(
            stored.classify_retry(&corrupt),
            AccountCreationRetryClassification::Conflict
        );
    }
}
