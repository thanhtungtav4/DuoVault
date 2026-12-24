//! Phòng thủ OTP + passkey ở domain (CTO-AUTH-01, CTO bổ sung
//! 22/12/2026; spec §4.4, FR-01/FR-02b, AC-02; spike S11 logic
//! thuần là tiền lệ, không phải bằng chứng framework).
//!
//! # OTP: challenge gắn mục đích + danh tính, đoán bị chặn hai lớp
//!
//! [`AccountOtpDefence`] là aggregate cấp tài khoản (genesis
//! lười, duy nhất mỗi tài khoản ở CSDL). Mỗi challenge gắn bất
//! biến `(account_id, purpose, email_identity)` với
//! [`OtpPurpose`] đóng: khẳng định sinh ra từ challenge mục
//! đích này không trình được cho mục đích/danh tính khác. Mã
//! OTP và thẻ HMAC của mã **không chạm domain**: tầng gọi sinh
//! mã bằng CSPRNG, lưu thẻ HMAC pepper ngoài CSDL (B-S3, chốt
//! G2), gửi email và kiểm mã; domain chỉ giữ vòng đời
//! challenge và đếm lần thử.
//!
//! Số đã chốt ở [`crate::cto_policy`]: TTL 600 giây nửa mở,
//! tối đa 5 lần sai/challenge (lần sai thứ 5 đốt challenge),
//! cooldown gửi lại 60 giây cùng mục đích bất kể danh tính,
//! trần **5 challenge/giờ/tài khoản** dùng chung mọi mục
//! đích/danh tính (xin mã mới không reset ngân sách đoán: bền
//! vững tối đa 25 lần đoán/giờ/tài khoản qua mọi mục đích,
//! burst biên cửa sổ trượt tối đa 50 lần trong một khoảng
//! `(t, t + 3_600]`). Challenge
//! mới cùng mục đích hủy challenge cũ của mục đích đó ngay
//! (kể cả khác danh tính đích): không song song hai mã cùng
//! mục đích. Trần theo email đích/thiết bị/IP là chiều độc
//! lập ở tầng gọi, chưa có ở domain (residual G1).
//!
//! # Một lần kiểm mã = một admission
//!
//! Tối đa một lần kiểm đang bay trên một challenge, TTL
//! admission 30 giây nửa mở. Tầng gọi chỉ được kiểm **đúng
//! một** mã trình bày dưới một admission, trên đúng
//! challenge/mục đích/danh tính của admission, rồi ghi kết cục
//! ngay trong giao dịch ghi bản ghi. Hết TTL admission chưa
//! ghi kết cục tính đúng một lần sai fail-closed tại mốc hết
//! TTL (kết cục trình muộn khai đúng cũng không cứu), quan sát
//! lặp không đếm đôi. Mã đúng tiêu thụ challenge đúng một
//! lần và sinh [`VerifiedOtpAssertion`] tiêu hao theo giá
//! trị; trình lại challenge đã tiêu thụ/đốt/hết hạn/bị thay
//! thế đều nhận cùng lỗi generic.
//!
//! # Audit + thông báo nhân chứng (CTO-AUTH-01/CTO-NOTIFY-01
//! bổ sung 22/12/2026)
//!
//! Chỉ hai sự kiện OTP vào sổ nhật ký tài khoản
//! ([`crate::account_audit_log::AccountAuditLog`], nguồn
//! `OtpAttempt`, kind `Otp` bọc [`OtpAuditKind`], tổng 40
//! kind) và một sự kiện vào sổ giao thông báo
//! ([`crate::notification_delivery::NotificationDelivery`],
//! nguồn `OtpAttempt`, kind `OtpChallengeBurned`, ưu tiên
//! `Security`, ngữ cảnh `Account`, lớp
//! `RecipientStillEligible`):
//!
//! - **Challenge bị đốt ở lần sai thứ 5** (kể cả admission hết
//!   TTL tính sai thứ 5): tối đa một cặp audit + thông báo
//!   nhân chứng mỗi tài khoản trong cửa sổ nửa mở
//!   [`OTP_BURN_WITNESS_WINDOW_SECS`] (24 giờ) kể từ lần
//!   witness trước. Trong cửa sổ, lần đốt chỉ tăng
//!   `suppressed_burns` bão hòa của aggregate, không audit/
//!   thông báo; payload lần witness kế tiếp báo
//!   `suppressed_burns_since_last_witness` tích lũy từ lần
//!   witness trước rồi reset bộ đếm. Thành công không reset
//!   cửa sổ hay bộ đếm. Thứ tự hiệu ứng audit rồi thông báo,
//!   `occurred_at` là mốc quan sát của lần gọi phát hiệu ứng
//!   (`now`, riêng đường đồng hồ lùi là mốc sự kiện cuối đã
//!   biết — xem bất biến tầng gọi; không phải mốc hết TTL).
//! - **Mã đúng sau ít nhất một lần sai** trên chính challenge
//!   đó: audit `VerifiedAfterFailures` với
//!   `previous_failed_attempts` 1..=4, không thông báo.
//! - **Không audit/thông báo** cho phát hành, sai 1–4, hết
//!   hạn/thay thế challenge, cooldown/trần phát hành, mã đúng
//!   khi chưa sai lần nào, và passkey (cố ý không kind riêng:
//!   khẳng định passkey là bằng chứng tươi, không phải sự
//!   kiện nhân chứng; thất bại WebAuthn không qua aggregate
//!   này).
//!
//! Payload đóng tối thiểu: mục đích + số đếm + cờ hết TTL.
//! Cấm challenge/email/passkey ID, mã OTP, thẻ HMAC, địa chỉ
//! email, IP, thiết bị trong kind/hiệu ứng; `attempt_id` chỉ
//! là trục nguồn khử trùng lặp của đúng lần thử gây sự kiện.
//! Actor audit: đốt không hết TTL và đúng sau sai là
//! `Account { device_id: None }` duy nhất (trình mã không
//! gắn phiên thiết bị tin cậy), đốt do admission hết TTL là
//! `System` duy nhất, chủ thể luôn `None` (ma trận exact ở
//! sổ nhật ký, append + rehydrate).
//!
//! **Người nhận thông báo nhân chứng** (đốt OTP ở đây và
//! khóa tạm khóa khôi phục
//! [`crate::recovery_key_attempts`]): ảnh chụp tại sự kiện
//! trong cùng giao dịch với lần ghi phát hiệu ứng — push mọi
//! thiết bị tin cậy `Active` của đúng tài khoản (trần
//! [`crate::cto_policy::MAX_TRUSTED_DEVICES`] = 10) cộng
//! đúng một danh tính email hiện tại của tài khoản; không
//! thiết bị `Active` nào thì chỉ email. Cấm gửi tới email
//! đích `NewEmailForChange` chưa chứng minh, `FormerOwnerEmail`,
//! `RetainedClosureContact`, thành viên/cựu thành viên
//! space, ops và tài khoản khác. Sổ giao ép phần kiểm được
//! từ bản ghi (dạng người nhận push/email, cùng tài khoản
//! ngữ cảnh, lớp đủ điều kiện, ưu tiên) ở enqueue +
//! rehydrate; email là danh tính **hiện tại** và tập push
//! **đầy đủ** mọi máy `Active` là nghĩa vụ tầng gọi tại ảnh
//! chụp sự kiện (residual: domain không tự chứng minh được
//! hai trục đó từ bản ghi giao).
//!
//! # Passkey: tươi + user-verified, không thay máy chính
//!
//! [`VerifiedPasskeyAssertion`] là khẳng định server đã xác
//! minh WebAuthn (parse CBOR/chữ ký/UV thật ở tầng gọi, thư
//! viện chốt G2): gắn `(account_id, passkey_id, purpose)`,
//! cửa sổ ≤ 300 giây, `user_verified` bắt buộc đúng, tiêu hao
//! theo giá trị. [`authentication_decision`] là ma trận chống
//! downgrade đóng: OTP đơn thuần chỉ đủ đăng nhập mức thấp;
//! passkey đơn thuần không đủ cho thao tác nhạy cảm, thêm/gỡ
//! passkey hay thay máy chính; OTP thay passkey ở mục tiêu
//! phòng thủ bị từ chối — phòng thủ hủy đổi email/khóa tài
//! khoản cần OTP email cũ **cộng** passkey tươi
//! ([`verify_defensive_otp_passkey_pair`]) hoặc thiết bị tin
//! cậy + reauth. **Nhánh phòng thủ OTP+passkey trong
//! [`crate::sensitive_action`] vẫn đóng** theo siết khối B
//! (CTO mục 4): primitive ở đây không tự mở lại nhánh đó, chỉ
//! mở khi ma trận G1/quyết định riêng cho phép.
//!
//! # Bất biến phía tầng gọi
//!
//! - **Nguyên tử một giao dịch/CAS `generation`:** dựng lại
//!   bằng `AccountOtpDefence::rehydrate` đối chiếu
//!   `account_id` kỳ vọng, gọi đúng một đường
//!   `issue`/`begin_verification`/`record_outcome`, ghi
//!   [`AccountOtpDefence::to_record`] với CAS trên
//!   `generation` trong cùng giao dịch với hiệu ứng (gửi
//!   email, cấp phiên, audit/outbox). Cả ba đường trả kết cục
//!   đóng mang `Vec<OtpDefenceEffect>` ở **mọi** nhánh kể cả
//!   `Rejected`/thử lại exact, vì quan sát thời gian có thể
//!   đốt challenge khác trong chính lần gọi đó: tầng gọi
//!   luôn ghi CAS + thực thi hiệu ứng đúng một lần theo thứ
//!   tự, kể cả khi kết cục là lỗi/thử lại — rollback mất
//!   mutation fail-closed (admission/challenge hết hạn, đốt
//!   challenge, bộ đếm nén) là mở đường đoán thêm và mất
//!   nhân chứng. Thử lại exact không phát lại hiệu ứng của
//!   chính nó, không đếm đôi, không gia hạn; hiệu ứng quan
//!   sát của challenge khác trong lần thử lại đó vẫn phát
//!   đúng một lần. `generation` tăng đúng một khi lần gọi
//!   mutate bất kỳ trục nào, không tăng khi không mutate.
//!   Hợp đồng này gồm cả từ chối tràn thời gian (hạn
//!   challenge/khẳng định vượt `i64::MAX`) và đồng hồ lùi:
//!   quan sát + xét witness chạy **trước** khi từ chối, hiệu
//!   ứng đi kèm kết cục `Rejected`, thao tác chính không thực
//!   thi (không phát hành, không cấp admission, mã đúng không
//!   sinh khẳng định) nên không mở đường đoán. Đồng hồ lùi
//!   quan sát tại mốc sự kiện cuối đã biết
//!   (`last_event_at`), không tại `now` đã lùi: mốc sự kiện
//!   cuối và mốc witness không bao giờ đi ngược, trạng thái
//!   thật tới được không mutate ở đường này (admission/
//!   challenge còn sống đều chưa hết hạn tại mốc đó), chỉ
//!   admission đã hết TTL tại mốc đó trong bản ghi dựng lại
//!   mới bị tính sai/đốt fail-closed. **Ngoại lệ duy nhất:**
//!   `generation == u64::MAX` không còn headroom cho `+1`
//!   nên cả ba đường từ chối (`Overflow`, hoặc
//!   `ClockRollback` khi đồng hồ cũng lùi) **không** quan
//!   sát/mutate/hiệu ứng — mutate mà không tăng được
//!   `generation` sẽ phá CAS và mở nguy cơ phát nhân chứng
//!   trùng; bản ghi `generation` cực đại cũng không dựng lại
//!   được (`InvalidRecord`), tầng gọi phải cách ly tài khoản
//!   thay vì ghi đè cùng `generation`.
//! - **Sàn `generation` khả thi khi dựng lại:** bản ghi chế
//!   witness/nén ở `generation` thấp để ức chế nhân chứng bị
//!   từ chối fail-closed. Mỗi lần đốt thật cần tối thiểu 6
//!   lần gọi mutate riêng (1 phát hành + 5 mở admission; lần
//!   sai thứ 5 ghi trực tiếp hoặc quan sát hết TTL kèm lần
//!   gọi kế tiếp), mỗi challenge đang hoạt động cần
//!   `1 + failed_attempts + (đang bay ? 1 : 0)` lần gọi
//!   riêng, cộng genesis và một lần gọi chốt khi không
//!   challenge hiện tại nào hấp thụ được lần đốt/sai cuối
//!   (mọi challenge hiện tại đều đã sai và không đang bay,
//!   hoặc không còn challenge nào): witness đơn độc sàn 8,
//!   nén `s` kèm witness sàn `6s + 8` (kể cả `s` bão hòa
//!   `u32::MAX`), challenge sai 4 đang bay sàn 7. Sàn là cận
//!   dưới chặt của các đường tới được nhanh nhất (quan sát
//!   hết TTL kèm phát hành/mở admission kế tiếp, đốt trực
//!   tiếp, đa đốt một lần quan sát), không từ chối trạng
//!   thái thật nào.
//! - **Không kiểm mã ngoài admission:** cấm kiểm nhiều ứng
//!   viên dưới một admission, cấm dùng admission trả lại
//!   (retry exact) để kiểm mã khác, không rõ kết cục lần
//!   kiểm duy nhất thì để admission hết TTL tính sai.
//! - **Khử trùng lặp vĩnh viễn ở CSDL** `(account_id,
//!   challenge UUID)` và `(account_id, attempt UUID)` (A-B-A);
//!   domain chỉ giữ challenge đang hoạt động + challenge
//!   terminal cuối. Cả ba đường nhận diện slot định danh
//!   (challenge đang hoạt động mọi mục đích, terminal,
//!   attempt **và challenge** của lần thử cuối, attempt
//!   đang bay) **trước** quan sát thời gian như nhau, và
//!   kiểm đối xứng lại sau quan sát: quan sát trong cùng lần
//!   gọi ghi đè slot không mở đường tái dùng
//!   attempt/challenge A sau khi B ghi đè, slot vừa sinh
//!   trong quan sát cũng không tái dùng được ngay, hiệu ứng
//!   quan sát vẫn phát đúng một lần và `generation` tăng
//!   đúng một khi mutate. Riêng thử lại exact challenge
//!   đang hoạt động cùng mục đích/danh tính (chưa thử hay
//!   đã sai, dù lần thử cuối thuộc challenge khác) vẫn trả
//!   `AlreadyIssued` trước xét slot; khác mục đích/danh
//!   tính vẫn xung đột. ID do server sinh bằng CSPRNG,
//!   không nhận từ client.
//! - **Generic hóa lỗi ra ngoài:** chỉ trả
//!   [`OtpDefenceError::public_code`]; không lộ challenge tồn
//!   tại/hết hạn/đã đốt/sai mục đích qua mã lỗi, nội dung hay
//!   thời gian phản hồi (§13). `retry_after` chỉ hiển thị cho
//!   phiên đã xác thực của chính tài khoản.
//! - Aggregate/bản ghi/khẳng định/kết cục không
//!   `Clone`/`Copy`/`Default`/`Serialize`, không cache qua
//!   request, `Debug` che. Không tick gate, không nâng AC,
//!   không khóa crypto: pepper/HMAC/WebAuthn thật là G1/G2.
//!
//! ```compile_fail
//! use duovault_domain::otp_passkey_defence::AccountOtpDefence;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<AccountOtpDefence>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::otp_passkey_defence::OtpDefenceEffect;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<OtpDefenceEffect>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::otp_passkey_defence::OtpIssueOutcome;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<OtpIssueOutcome>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::otp_passkey_defence::OtpBeginOutcome;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<OtpBeginOutcome>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::otp_passkey_defence::OtpRecordOutcome;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<OtpRecordOutcome>();
//! ```
//!
//! Kết cục mang hiệu ứng là `#[must_use]`: bỏ kết cục (mất
//! hiệu ứng nhân chứng/mutate fail-closed) là lỗi biên dịch
//! dưới `deny(unused_must_use)` của workspace.
//!
//! ```compile_fail
//! #![deny(unused_must_use)]
//! use duovault_domain::otp_passkey_defence::{
//!     OtpBeginOutcome, OtpIssueOutcome, OtpRecordOutcome,
//! };
//! fn drop_issue(outcome: OtpIssueOutcome) {
//!     outcome;
//! }
//! fn drop_begin(outcome: OtpBeginOutcome) {
//!     outcome;
//! }
//! fn drop_record(outcome: OtpRecordOutcome) {
//!     outcome;
//! }
//! ```
//!
//! ```compile_fail
//! use duovault_domain::otp_passkey_defence::AccountOtpDefence;
//! fn assert_serialize<T: serde::Serialize>() {}
//! assert_serialize::<AccountOtpDefence>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::otp_passkey_defence::OtpDefenceEffect;
//! fn assert_serialize<T: serde::Serialize>() {}
//! assert_serialize::<OtpDefenceEffect>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::otp_passkey_defence::AccountOtpDefence;
//! let _aggregate = AccountOtpDefence::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::otp_passkey_defence::OtpDefenceEffect;
//! let _effect = OtpDefenceEffect::default();
//! ```
//!
//! # Tripwire visibility `rehydrate`/`from_storage` đã thu hẹp
//!
//! `AccountOtpDefence::rehydrate` (arity 2)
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
//! use duovault_domain::otp_passkey_defence::AccountOtpDefence;
//! let _ = AccountOtpDefence::rehydrate(todo!(), todo!());
//! ```
//!
//! # Tripwire visibility mint đã thu hẹp (đợt narrow 48 hàm, Tier B)
//!
//! `VerifiedPasskeyAssertion::from_server_verification` đã thu xuống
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
//! ```compile_fail
//! let _ = duovault_domain::otp_passkey_defence::VerifiedPasskeyAssertion::from_server_verification;
//! ```

use std::fmt;

use thiserror::Error;

use crate::cto_policy::{
    OTP_ASSERTION_WINDOW_SECS, OTP_BURN_WITNESS_WINDOW_SECS, OTP_CHALLENGE_TTL_SECS,
    OTP_ISSUE_WINDOW_SECS, OTP_MAX_CHALLENGES_PER_ACCOUNT_PER_HOUR,
    OTP_MAX_FAILED_ATTEMPTS_PER_CHALLENGE, OTP_RESEND_COOLDOWN_SECS,
    OTP_VERIFICATION_ADMISSION_TTL_SECS, PASSKEY_ASSERTION_WINDOW_SECS,
};
use crate::ids::{
    AccountId, EmailChangeId, EmailIdentityId, OtpChallengeId, OtpVerificationAttemptId, PasskeyId,
};
use crate::invite::UnixSeconds;

macro_rules! redacted_debug {
    ($($name:ident),+ $(,)?) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    )+};
}

/// Mục đích duy nhất của một challenge OTP email. Challenge và
/// khẳng định sinh ra chỉ dùng được cho đúng mục đích này.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OtpPurpose {
    /// Đăng nhập mức thấp bằng OTP email (FR-01, AC-02: không
    /// cấp khóa, không thao tác nhạy cảm).
    SignIn,
    /// Xác nhận email khi tạo tài khoản (FR-01).
    AccountCreation,
    /// OTP email cũ cho đổi email còn truy cập email cũ
    /// (FR-02b/AC-46).
    OldEmailForChange,
    /// OTP email mới cho đổi email cả hai biến thể
    /// (FR-02b/AC-46/AC-47).
    NewEmailForChange,
    /// OTP email cũ cho phòng thủ hủy đổi email/khóa tài khoản,
    /// chỉ đủ khi cộng passkey tươi (CTO mục 4; nhánh trong
    /// `sensitive_action` vẫn đóng tới ma trận G1).
    DefensiveOldEmail,
}

impl OtpPurpose {
    /// Mọi mục đích, để kiểm exhaustive và trần một challenge
    /// hoạt động/mục đích.
    pub const ALL: [Self; 5] = [
        Self::SignIn,
        Self::AccountCreation,
        Self::OldEmailForChange,
        Self::NewEmailForChange,
        Self::DefensiveOldEmail,
    ];
}

/// Mục đích duy nhất của một khẳng định passkey đã xác minh.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PasskeyProofPurpose {
    /// Đăng nhập mức thấp bằng passkey.
    SignIn,
    /// Phòng thủ hủy đổi email/khóa tài khoản, chỉ đủ khi cộng
    /// OTP email cũ đúng danh tính hiện tại.
    DefensiveAccountAction,
    /// Step-up khi đăng ký thêm credential: bằng chứng này
    /// một mình **không** đủ thêm/gỡ passkey (chỉ máy chính +
    /// reauth, F6).
    CredentialEnrollment,
}

/// Mục tiêu xác thực xét chống downgrade.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthenticationGoal {
    /// Đăng nhập/dùng tài khoản mức thấp, không cấp khóa.
    LowAssuranceSignIn,
    /// Hủy đổi email đang chờ hoặc khóa tài khoản phòng thủ.
    DefensiveCancelOrLock,
    /// Thêm passkey mới.
    EnrollPasskey,
    /// Gỡ passkey hiện có.
    RemovePasskey,
    /// Thao tác nhạy cảm §4.4 (ma trận exact ở
    /// [`crate::sensitive_action`]).
    SensitiveAction,
    /// Thay máy chính (chuyển két/promote máy đích): passkey/
    /// OTP/thiết bị phụ không thay được máy chính; đường khôi
    /// phục khóa riêng không xét ở ma trận này.
    ReplacePrimaryDevice,
}

/// Phương thức xác thực trình ra, do server suy từ phiên/bằng
/// chứng đã xác minh, không lấy từ request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PresentedAuthentication {
    /// Chỉ OTP email.
    OtpOnly,
    /// Chỉ passkey.
    PasskeyOnly,
    /// OTP email cũ cộng passkey tươi user-verified.
    OtpAndFreshPasskey,
    /// Thiết bị phụ tin cậy + reauth tươi.
    TrustedSecondaryDeviceReauth,
    /// Máy chính + reauth tươi.
    PrimaryDeviceReauth,
    /// Máy chính + mật khẩu két tươi.
    PrimaryDeviceVaultPassword,
    /// Không khẳng định được. Fail-closed.
    Unknown,
}

/// Kết luận chống downgrade.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthenticationDecision {
    /// Phương thức đủ cho mục tiêu ở mức sàn này (điều kiện
    /// exact của aggregate đích vẫn phải qua).
    Allowed,
    /// Downgrade bị từ chối.
    Denied,
    /// Sàn chống downgrade không kết luận: ma trận exact của
    /// [`crate::sensitive_action`] quyết (ví dụ thiết bị phụ
    /// cho `RevokeDevice`).
    DeferToSensitiveMatrix,
}

/// Ma trận chống downgrade đóng (CTO-AUTH-01 bổ sung
/// 22/12/2026). `account_has_active_passkey` do server suy từ
/// sổ passkey trong cùng giao dịch: trình OTP+passkey khi tài
/// khoản không có passkey hoạt động là bất nhất, fail-closed.
#[must_use]
pub fn authentication_decision(
    goal: AuthenticationGoal,
    presented: PresentedAuthentication,
    account_has_active_passkey: bool,
) -> AuthenticationDecision {
    use AuthenticationDecision::{Allowed, DeferToSensitiveMatrix, Denied};
    use AuthenticationGoal::{
        DefensiveCancelOrLock, EnrollPasskey, LowAssuranceSignIn, RemovePasskey,
        ReplacePrimaryDevice, SensitiveAction,
    };
    use PresentedAuthentication::{
        OtpAndFreshPasskey, OtpOnly, PasskeyOnly, PrimaryDeviceReauth, PrimaryDeviceVaultPassword,
        TrustedSecondaryDeviceReauth, Unknown,
    };
    match (goal, presented) {
        (_, Unknown) => Denied,
        (LowAssuranceSignIn, OtpOnly) => Allowed,
        (LowAssuranceSignIn, PasskeyOnly | OtpAndFreshPasskey)
        | (DefensiveCancelOrLock, OtpAndFreshPasskey) => {
            if account_has_active_passkey {
                Allowed
            } else {
                Denied
            }
        }
        (
            LowAssuranceSignIn | DefensiveCancelOrLock,
            TrustedSecondaryDeviceReauth | PrimaryDeviceReauth | PrimaryDeviceVaultPassword,
        ) => Allowed,
        (DefensiveCancelOrLock, OtpOnly | PasskeyOnly) => Denied,
        (EnrollPasskey | RemovePasskey, PrimaryDeviceReauth | PrimaryDeviceVaultPassword) => {
            Allowed
        }
        (EnrollPasskey | RemovePasskey, _) => Denied,
        (SensitiveAction, OtpOnly | PasskeyOnly | OtpAndFreshPasskey) => Denied,
        (
            SensitiveAction,
            TrustedSecondaryDeviceReauth | PrimaryDeviceReauth | PrimaryDeviceVaultPassword,
        ) => DeferToSensitiveMatrix,
        (ReplacePrimaryDevice, PrimaryDeviceReauth | PrimaryDeviceVaultPassword) => Allowed,
        (ReplacePrimaryDevice, _) => Denied,
    }
}

/// Khẳng định OTP đã xác minh, sinh duy nhất từ
/// [`AccountOtpDefence::record_outcome`] khi mã đúng: gắn
/// tài khoản/mục đích/danh tính/challenge, cửa sổ
/// `observed_at <= now < valid_until` dài đúng
/// [`OTP_ASSERTION_WINDOW_SECS`]. Không `Clone`/`Copy`, tiêu
/// hao theo giá trị khi trình, kể cả khi bị từ chối.
pub struct VerifiedOtpAssertion {
    account_id: AccountId,
    purpose: OtpPurpose,
    email_identity: EmailIdentityId,
    challenge_id: OtpChallengeId,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedOtpAssertion {
    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn purpose(&self) -> OtpPurpose {
        self.purpose
    }

    #[must_use]
    pub const fn email_identity(&self) -> EmailIdentityId {
        self.email_identity
    }

    #[must_use]
    pub const fn challenge_id(&self) -> OtpChallengeId {
        self.challenge_id
    }

    #[must_use]
    pub const fn observed_at(&self) -> UnixSeconds {
        self.observed_at
    }

    #[must_use]
    pub const fn valid_until(&self) -> UnixSeconds {
        self.valid_until
    }

    fn is_fresh_at(&self, now: UnixSeconds) -> bool {
        self.observed_at <= now
            && now < self.valid_until
            && self
                .valid_until
                .get()
                .checked_sub(self.observed_at.get())
                .is_some_and(|window| (0..=OTP_ASSERTION_WINDOW_SECS).contains(&window))
    }
}

/// Khẳng định passkey server đã xác minh WebAuthn thật (parse
/// CBOR/attestation/chữ ký/flags ở tầng gọi, thư viện chốt
/// G2). Trường riêng tư, không `Clone`/`Copy`, đường dựng duy
/// nhất `VerifiedPasskeyAssertion::from_server_verification`:
/// cấm dựng từ cờ máy khách hay ceremony chưa xác minh.
pub struct VerifiedPasskeyAssertion {
    account_id: AccountId,
    passkey_id: PasskeyId,
    purpose: PasskeyProofPurpose,
    user_verified: bool,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedPasskeyAssertion {
    /// Dựng từ kết quả server đã xác minh assertion WebAuthn
    /// đúng ceremony/mục đích. Aggregate đích vẫn kiểm gắn kết
    /// và cửa sổ; `user_verified = false` không bao giờ đủ cho
    /// phòng thủ.
    #[must_use]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        account_id: AccountId,
        passkey_id: PasskeyId,
        purpose: PasskeyProofPurpose,
        user_verified: bool,
        observed_at: UnixSeconds,
        valid_until: UnixSeconds,
    ) -> Self {
        Self {
            account_id,
            passkey_id,
            purpose,
            user_verified,
            observed_at,
            valid_until,
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn passkey_id(&self) -> PasskeyId {
        self.passkey_id
    }

    #[must_use]
    pub const fn purpose(&self) -> PasskeyProofPurpose {
        self.purpose
    }

    #[must_use]
    pub const fn user_verified(&self) -> bool {
        self.user_verified
    }

    #[must_use]
    pub const fn observed_at(&self) -> UnixSeconds {
        self.observed_at
    }

    #[must_use]
    pub const fn valid_until(&self) -> UnixSeconds {
        self.valid_until
    }

    fn is_fresh_at(&self, now: UnixSeconds) -> bool {
        self.observed_at <= now
            && now < self.valid_until
            && self
                .valid_until
                .get()
                .checked_sub(self.observed_at.get())
                .is_some_and(|window| (0..=PASSKEY_ASSERTION_WINDOW_SECS).contains(&window))
    }
}

/// Đích phòng thủ của cặp OTP+passkey: hủy đúng lần đổi email
/// đang chờ, hoặc khóa tài khoản. Cặp gắn một đích duy nhất,
/// không transplant qua đích kia.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DefensiveGoal {
    /// Hủy lần đổi email đang chờ `change_id`.
    CancelEmailChange { change_id: EmailChangeId },
    /// Khóa tài khoản phòng thủ.
    LockAccount,
}

/// Bằng chứng cặp phòng thủ đã qua kiểm: OTP email cũ đúng
/// danh tính hiện tại cộng passkey tươi user-verified, cùng
/// tài khoản. Tiêu hao theo giá trị; aggregate đích
/// (`sensitive_action`/email-change) vẫn quyết điều kiện exact
/// và nhánh OTP+passkey ở đó vẫn đóng tới ma trận G1.
pub struct VerifiedDefensivePair {
    account_id: AccountId,
    email_identity: EmailIdentityId,
    passkey_id: PasskeyId,
    goal: DefensiveGoal,
    verified_at: UnixSeconds,
    valid_until: UnixSeconds,
}

impl VerifiedDefensivePair {
    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn email_identity(&self) -> EmailIdentityId {
        self.email_identity
    }

    #[must_use]
    pub const fn passkey_id(&self) -> PasskeyId {
        self.passkey_id
    }

    #[must_use]
    pub const fn goal(&self) -> DefensiveGoal {
        self.goal
    }

    /// Mốc cặp được xác minh (mint). Aggregate đích dùng để từ
    /// chối bằng chứng mint trước sự kiện cuối của nó
    /// (`AuthorityStale`), như grant/khẳng định khóa khôi phục;
    /// trường vẫn đóng, `Debug` vẫn che.
    #[must_use]
    pub const fn verified_at(&self) -> UnixSeconds {
        self.verified_at
    }

    /// Mốc hết tươi của cặp: nhỏ hơn trong hai hạn khẳng định.
    /// Aggregate đích phải kiểm
    /// [`VerifiedDefensivePair::is_fresh_at`] tại commit, không
    /// giữ cặp qua mốc này.
    #[must_use]
    pub const fn valid_until(&self) -> UnixSeconds {
        self.valid_until
    }

    #[must_use]
    pub fn is_fresh_at(&self, now: UnixSeconds) -> bool {
        self.verified_at <= now && now < self.valid_until
    }
}

/// Kiểm cặp phòng thủ OTP+passkey, tiêu hao cả hai khẳng định
/// kể cả khi bị từ chối (thử lại phải xác minh tươi cả hai).
/// `expected_account_id`/`current_email_identity` do server
/// suy từ CSDL trong cùng giao dịch.
///
/// # Errors
///
/// [`OtpDefenceError::NotAvailable`] generic cho mọi lệch:
/// sai tài khoản/mục đích/danh tính, thiếu user-verified, cửa
/// sổ hết hạn/quá dài/tương lai.
pub fn verify_defensive_otp_passkey_pair(
    otp: VerifiedOtpAssertion,
    passkey: VerifiedPasskeyAssertion,
    expected_account_id: AccountId,
    current_email_identity: EmailIdentityId,
    goal: DefensiveGoal,
    now: UnixSeconds,
) -> Result<VerifiedDefensivePair, OtpDefenceError> {
    let valid = otp.account_id == expected_account_id
        && otp.purpose == OtpPurpose::DefensiveOldEmail
        && otp.email_identity == current_email_identity
        && otp.is_fresh_at(now)
        && passkey.account_id == expected_account_id
        && passkey.purpose == PasskeyProofPurpose::DefensiveAccountAction
        && passkey.user_verified
        && passkey.is_fresh_at(now);
    if !valid {
        return Err(OtpDefenceError::NotAvailable);
    }
    Ok(VerifiedDefensivePair {
        account_id: expected_account_id,
        email_identity: current_email_identity,
        passkey_id: passkey.passkey_id,
        goal,
        verified_at: now,
        valid_until: otp.valid_until.min(passkey.valid_until),
    })
}

/// Lỗi domain phòng thủ OTP/passkey. Ra ngoài chỉ
/// [`OtpDefenceError::public_code`] generic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum OtpDefenceError {
    /// Challenge/khẳng định không dùng được: không tồn tại, đã
    /// tiêu thụ/đốt/hết hạn/bị thay thế, sai mục đích/danh
    /// tính, admission không khớp. Không phân biệt được từ
    /// ngoài.
    #[error("otp challenge not available")]
    NotAvailable,
    /// Cooldown gửi lại cùng mục đích chưa qua.
    #[error("otp resend cooldown")]
    ResendCooldown,
    /// Trần 5 challenge/giờ/tài khoản đã chạm.
    #[error("otp issue limit reached")]
    IssueLimitReached,
    /// Đang có lần kiểm khác đang bay trên challenge này.
    #[error("otp verification in flight")]
    VerificationInFlight,
    /// Định danh tái dùng khác fingerprint, hoặc xung đột
    /// trạng thái nội bộ.
    #[error("otp defence conflict")]
    Conflict,
    /// Đồng hồ server lùi so với sự kiện cuối đã ghi.
    #[error("otp defence clock rollback")]
    ClockRollback,
    /// Bản ghi dựng lại vi phạm bất biến.
    #[error("invalid otp defence record")]
    InvalidRecord,
    /// Bản ghi không thuộc tài khoản kỳ vọng.
    #[error("otp defence snapshot mismatch")]
    SnapshotMismatch,
    /// Tràn số học/generation.
    #[error("otp defence overflow")]
    Overflow,
}

impl OtpDefenceError {
    /// Mã công khai generic duy nhất cho mọi lỗi (§13: không
    /// lộ tồn tại/trạng thái challenge hay tài khoản).
    #[must_use]
    pub const fn public_code(&self) -> &'static str {
        "otp.not_available"
    }
}

/// Một challenge đang hoạt động trong bản ghi.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OtpChallengeRecord {
    pub challenge_id: OtpChallengeId,
    pub purpose: OtpPurpose,
    pub email_identity: EmailIdentityId,
    pub issued_at: UnixSeconds,
    pub expires_at: UnixSeconds,
    pub failed_attempts: u32,
    pub in_flight_attempt_id: Option<OtpVerificationAttemptId>,
    pub in_flight_begun_at: Option<UnixSeconds>,
}

/// Một lần phát hành trong cửa sổ trượt trần/giờ + cooldown.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OtpIssueRecord {
    pub purpose: OtpPurpose,
    pub email_identity: EmailIdentityId,
    pub issued_at: UnixSeconds,
}

/// Kết cục lần kiểm mã cuối đã ghi, cho retry exact
/// `record_outcome` nhận `AlreadyRecorded` không đếm đôi.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OtpRecordedOutcome {
    /// Mã đúng, challenge đã tiêu thụ.
    Verified,
    /// Mã sai (kể cả admission hết TTL), đã đếm một lần sai.
    Failed,
}

/// Bản ghi aggregate để tầng gọi lưu/CAS. Không chứa mã OTP,
/// thẻ HMAC, địa chỉ email hay bí mật nào.
#[derive(Clone, PartialEq, Eq)]
pub struct AccountOtpDefenceRecord {
    pub account_id: AccountId,
    pub challenges: Vec<OtpChallengeRecord>,
    pub issues: Vec<OtpIssueRecord>,
    pub last_terminal_challenge_id: Option<OtpChallengeId>,
    pub last_attempt_id: Option<OtpVerificationAttemptId>,
    pub last_attempt_challenge_id: Option<OtpChallengeId>,
    pub last_attempt_outcome: Option<OtpRecordedOutcome>,
    /// Mốc lần witness đốt OTP gần nhất đã phát cặp audit +
    /// thông báo; `None` khi chưa từng witness.
    pub last_burn_witness_at: Option<UnixSeconds>,
    /// Số lần đốt bị nén trong cửa sổ witness hiện hành, chưa
    /// báo ở payload witness kế tiếp (bão hòa `u32::MAX`).
    pub suppressed_burns: u32,
    pub last_event_at: UnixSeconds,
    pub generation: u64,
}

/// Kind audit của aggregate này, bọc nguyên vào
/// [`crate::account_audit_log::AccountAuditKind::Otp`].
/// Payload tối thiểu đóng: mục đích + số đếm + cờ hết TTL,
/// không challenge/email/passkey ID, mã OTP, thẻ HMAC, địa
/// chỉ email, IP hay thiết bị. Passkey cố ý không kind
/// riêng.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum OtpAuditKind {
    /// Challenge bị đốt ở lần sai thứ 5 và lần gọi này là lần
    /// witness của cửa sổ 24 giờ: payload báo số lần đốt đã
    /// nén từ lần witness trước (bộ đếm vừa reset).
    /// `attempt_expired = true` khi lần sai thứ 5 là admission
    /// hết TTL được quan sát (actor `System`), `false` khi mã
    /// sai trình trực tiếp (actor tài khoản không thiết bị).
    ChallengeBurned {
        purpose: OtpPurpose,
        suppressed_burns_since_last_witness: u32,
        attempt_expired: bool,
    },
    /// Mã đúng sau `previous_failed_attempts` lần sai trên
    /// chính challenge đó (1..=4; 0 không audit, từ 5
    /// challenge đã đốt nên không thể đúng). Không thông báo.
    VerifiedAfterFailures {
        purpose: OtpPurpose,
        previous_failed_attempts: u32,
    },
}

/// Hiệu ứng tầng gọi phải thực thi đúng một lần, cùng giao
/// dịch/CAS `generation`, theo đúng thứ tự phát ra (audit
/// rồi thông báo). Enum đóng; `attempt_id` là đúng lần thử
/// gây sự kiện, chỉ làm trục nguồn khử trùng lặp của sổ
/// nhật ký/sổ giao, không mang challenge/email/passkey ID,
/// mã OTP, thẻ HMAC, địa chỉ email, IP hay thiết bị. Người
/// nhận thông báo chốt ở tầng gọi lúc sự kiện theo bảng
/// nhân chứng ở doc module.
#[derive(PartialEq, Eq)]
pub enum OtpDefenceEffect {
    /// Append vào sổ nhật ký tài khoản: nguồn
    /// `OtpAttempt(attempt_id)`, kind `Otp(kind)`, chủ thể
    /// `None`, actor theo ma trận sổ (đốt hết TTL `System`,
    /// còn lại tài khoản không thiết bị), `occurred_at` là
    /// `now` của lần gọi phát hiệu ứng.
    RecordAudit {
        attempt_id: OtpVerificationAttemptId,
        kind: OtpAuditKind,
    },
    /// Enqueue thông báo nhân chứng đốt OTP: nguồn
    /// `OtpAttempt(attempt_id)`, kind `OtpChallengeBurned`
    /// cùng mục đích/số nén với audit đi kèm, ưu tiên
    /// `Security`, ngữ cảnh tài khoản, lớp còn đủ điều kiện.
    NotifyOtpChallengeBurned {
        attempt_id: OtpVerificationAttemptId,
        purpose: OtpPurpose,
        suppressed_burns_since_last_witness: u32,
    },
}

/// Kết cục phát hành challenge. Mọi nhánh mang hiệu ứng
/// quan sát thời gian của chính lần gọi (đốt challenge khác
/// do admission hết TTL): tầng gọi luôn ghi CAS + thực thi
/// hiệu ứng kể cả `AlreadyIssued`/`Rejected`.
#[must_use]
pub enum OtpIssueOutcome {
    /// Challenge mới đã phát hành; challenge cũ cùng mục đích
    /// (nếu có) đã bị hủy. Tầng gọi gửi mã của đúng challenge
    /// này trong cùng giao dịch/outbox.
    Issued {
        challenge_id: OtpChallengeId,
        expires_at: UnixSeconds,
        superseded_challenge_id: Option<OtpChallengeId>,
        effects: Vec<OtpDefenceEffect>,
    },
    /// Thử lại exact cùng định danh/mục đích/danh tính khi
    /// challenge còn hoạt động: không phát hành mới, không gia
    /// hạn, không gửi lại mã, không phát lại hiệu ứng của
    /// chính lần phát hành gốc.
    AlreadyIssued {
        challenge_id: OtpChallengeId,
        expires_at: UnixSeconds,
        effects: Vec<OtpDefenceEffect>,
    },
    /// Phát hành bị từ chối (cooldown/trần/xung đột/đồng hồ
    /// lùi/tràn): hiệu ứng quan sát vẫn phải thực thi, bản
    /// ghi vẫn phải ghi CAS khi có mutate.
    Rejected {
        error: OtpDefenceError,
        effects: Vec<OtpDefenceEffect>,
    },
}

impl OtpIssueOutcome {
    /// Hiệu ứng của lần gọi, theo thứ tự thực thi.
    #[must_use]
    pub fn effects(&self) -> &[OtpDefenceEffect] {
        match self {
            Self::Issued { effects, .. }
            | Self::AlreadyIssued { effects, .. }
            | Self::Rejected { effects, .. } => effects,
        }
    }
}

/// Kết cục bắt đầu kiểm mã. Mọi nhánh mang hiệu ứng quan sát
/// thời gian của chính lần gọi như [`OtpIssueOutcome`].
#[must_use]
pub enum OtpBeginOutcome {
    /// Admission một lần kiểm đã cấp (hoặc trả lại exact khi
    /// thử lại cùng `attempt_id`, không gia hạn, không phát
    /// lại hiệu ứng của chính lần bắt đầu gốc).
    Admitted {
        admission: OtpVerificationAdmission,
        effects: Vec<OtpDefenceEffect>,
    },
    /// Bắt đầu bị từ chối: hiệu ứng quan sát vẫn phải thực
    /// thi, bản ghi vẫn phải ghi CAS khi có mutate.
    Rejected {
        error: OtpDefenceError,
        effects: Vec<OtpDefenceEffect>,
    },
}

impl OtpBeginOutcome {
    /// Hiệu ứng của lần gọi, theo thứ tự thực thi.
    #[must_use]
    pub fn effects(&self) -> &[OtpDefenceEffect] {
        match self {
            Self::Admitted { effects, .. } | Self::Rejected { effects, .. } => effects,
        }
    }
}

/// Admission một lần kiểm mã: gắn đúng challenge/mục
/// đích/danh tính, hết hạn nửa mở tại `admission_expires_at`.
/// Không `Clone`/`Copy`.
pub struct OtpVerificationAdmission {
    challenge_id: OtpChallengeId,
    attempt_id: OtpVerificationAttemptId,
    purpose: OtpPurpose,
    email_identity: EmailIdentityId,
    admission_expires_at: UnixSeconds,
}

impl OtpVerificationAdmission {
    #[must_use]
    pub const fn challenge_id(&self) -> OtpChallengeId {
        self.challenge_id
    }

    #[must_use]
    pub const fn attempt_id(&self) -> OtpVerificationAttemptId {
        self.attempt_id
    }

    #[must_use]
    pub const fn purpose(&self) -> OtpPurpose {
        self.purpose
    }

    #[must_use]
    pub const fn email_identity(&self) -> EmailIdentityId {
        self.email_identity
    }

    #[must_use]
    pub const fn admission_expires_at(&self) -> UnixSeconds {
        self.admission_expires_at
    }
}

/// Kết cục kiểm mã do tầng gọi báo sau đúng một lần kiểm dưới
/// admission (so thẻ HMAC hằng thời gian ở tầng gọi/G2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OtpVerificationOutcome {
    /// Mã trình bày đúng challenge/mục đích/danh tính.
    CodeMatched,
    /// Mã sai hoặc không kiểm được: tính một lần sai.
    CodeRejected,
}

/// Kết cục ghi kết quả kiểm mã. Mọi nhánh mang hiệu ứng của
/// chính lần gọi (quan sát đốt challenge khác, đốt/đúng sau
/// sai của chính lần ghi này): tầng gọi luôn ghi CAS + thực
/// thi hiệu ứng kể cả `AlreadyRecorded`/`Rejected`.
#[must_use]
pub enum OtpRecordOutcome {
    /// Mã đúng: challenge đã tiêu thụ đúng một lần, khẳng định
    /// gắn mục đích/danh tính. Đúng sau ít nhất một lần sai
    /// kèm audit `VerifiedAfterFailures` trong `effects`,
    /// không thông báo; đúng khi chưa sai lần nào không hiệu
    /// ứng của chính nó.
    Verified {
        assertion: VerifiedOtpAssertion,
        effects: Vec<OtpDefenceEffect>,
    },
    /// Thử lại exact lần ghi kết cục cuối: kết cục đã ghi
    /// trước đó, không đếm/tiêu thụ lại, không khẳng định mới,
    /// không phát lại hiệu ứng của chính lần ghi gốc.
    AlreadyRecorded {
        outcome: OtpRecordedOutcome,
        effects: Vec<OtpDefenceEffect>,
    },
    /// Mã sai: đã đếm một lần sai; `burned` khi chạm trần 5
    /// và challenge đã bị đốt (cặp audit + thông báo nhân
    /// chứng trong `effects` khi lần gọi là witness của cửa
    /// sổ 24 giờ, nén im lặng khi trong cửa sổ).
    Failed {
        failed_attempts: u32,
        attempts_remaining: u32,
        burned: bool,
        effects: Vec<OtpDefenceEffect>,
    },
    /// Ghi kết cục bị từ chối (admission/challenge không
    /// khớp, admission hết TTL đã tính sai fail-closed, xung
    /// đột kết cục, đồng hồ lùi/tràn): hiệu ứng quan sát vẫn
    /// phải thực thi, bản ghi vẫn phải ghi CAS khi có mutate.
    Rejected {
        error: OtpDefenceError,
        effects: Vec<OtpDefenceEffect>,
    },
}

impl OtpRecordOutcome {
    /// Hiệu ứng của lần gọi, theo thứ tự thực thi.
    #[must_use]
    pub fn effects(&self) -> &[OtpDefenceEffect] {
        match self {
            Self::Verified { effects, .. }
            | Self::AlreadyRecorded { effects, .. }
            | Self::Failed { effects, .. }
            | Self::Rejected { effects, .. } => effects,
        }
    }
}

struct Challenge {
    challenge_id: OtpChallengeId,
    purpose: OtpPurpose,
    email_identity: EmailIdentityId,
    issued_at: UnixSeconds,
    expires_at: UnixSeconds,
    failed_attempts: u32,
    in_flight: Option<(OtpVerificationAttemptId, UnixSeconds)>,
}

struct State {
    account_id: AccountId,
    challenges: Vec<Challenge>,
    issues: Vec<OtpIssueRecord>,
    last_terminal_challenge_id: Option<OtpChallengeId>,
    last_attempt: Option<(OtpVerificationAttemptId, OtpChallengeId, OtpRecordedOutcome)>,
    last_burn_witness_at: Option<UnixSeconds>,
    suppressed_burns: u32,
    last_event_at: UnixSeconds,
    generation: u64,
}

/// Kết cục nội bộ của `issue_inner`, chưa gắn hiệu ứng quan
/// sát của lần gọi.
enum IssueInner {
    Issued {
        superseded_challenge_id: Option<OtpChallengeId>,
    },
    AlreadyIssued {
        expires_at: UnixSeconds,
    },
}

/// Kết cục nội bộ của `record_inner`, chưa gắn hiệu ứng
/// quan sát/witness của lần gọi.
enum RecordInner {
    Verified {
        assertion: VerifiedOtpAssertion,
        previous_failed_attempts: u32,
    },
    AlreadyRecorded(OtpRecordedOutcome),
    Failed {
        failed_attempts: u32,
        attempts_remaining: u32,
        burned: bool,
        burn: Option<BurnEvent>,
    },
    Rejected(OtpDefenceError),
}

/// Một lần đốt challenge trong một lần gọi, chờ xét cửa sổ
/// witness theo thứ tự [`OtpPurpose::ALL`].
struct BurnEvent {
    attempt_id: OtpVerificationAttemptId,
    purpose: OtpPurpose,
    attempt_expired: bool,
}

/// Aggregate phòng thủ OTP cấp tài khoản. Không
/// `Clone`/`Copy`/`Default`/`Serialize`, không cache qua
/// request.
pub struct AccountOtpDefence {
    state: State,
}

redacted_debug!(
    VerifiedOtpAssertion,
    VerifiedPasskeyAssertion,
    VerifiedDefensivePair,
    OtpChallengeRecord,
    OtpIssueRecord,
    AccountOtpDefenceRecord,
    OtpAuditKind,
    OtpDefenceEffect,
    OtpIssueOutcome,
    OtpBeginOutcome,
    OtpVerificationAdmission,
    OtpRecordOutcome,
    AccountOtpDefence
);

/// Sàn `generation` khả thi của một bản ghi, `None` khi tràn
/// số học kiểm tra (fail-closed ở rehydrate).
///
/// Chứng minh cận dưới: `generation = 1 +` số lần gọi mutate
/// từ genesis. Lần phát hành thành công và lần mở admission
/// thành công là các lần gọi mutate phân biệt theo loại thao
/// tác chính, nên số lần gọi mutate ít nhất bằng tổng hai
/// loại đó. Mỗi lần đốt thật (ít nhất `1 + suppressed_burns`
/// khi có witness — lần witness cộng các lần nén sau nó,
/// bão hòa `u32::MAX` vẫn là cận dưới; chưa witness thì chưa
/// từng đốt vì lần đốt đầu luôn là witness) gồm một phát
/// hành và năm mở admission cho năm lần sai. Mỗi challenge
/// đang hoạt động gồm một phát hành, `failed_attempts` mở
/// admission đã sai, và một mở nữa nếu đang bay. Cộng
/// genesis được số hạng chính;
/// các đường nhanh nhất đạt đúng số hạng này bằng quan sát
/// hết TTL kèm phát hành/mở admission kế tiếp, đốt trực
/// tiếp ở lần ghi thứ 5, hoặc đa đốt trong một lần quan sát.
///
/// Số hạng chốt `+1`: khi đã có lần đốt hoặc challenge hiện
/// tại đã sai, mà mọi challenge hiện tại đều đã sai và
/// không đang bay (hoặc không còn challenge nào), lần
/// đốt/sai cuối cùng phải chốt ở một lần gọi ngoài các lần
/// phát hành/mở admission đã đếm — lần ghi trực tiếp, lần
/// quan sát bị từ chối, hoặc phát hành/mở admission của một
/// challenge không còn hiện tại (tự nó đã là một lần phát
/// hành ngoài số đếm). Ngược lại một challenge hiện tại
/// chưa sai hoặc đang bay hấp thụ được lần chốt đó vào lần
/// phát hành/mở admission đã đếm của chính nó, nên không
/// cộng. Hệ quả: witness đơn độc sàn 8, nén `s` kèm witness
/// sàn `6s + 8`, sai 4 đang bay sàn 7, và các trục cộng dồn
/// (witness + challenge sai 4 đang bay sàn 13).
fn generation_floor(record: &AccountOtpDefenceRecord) -> Option<u64> {
    let burns = if record.last_burn_witness_at.is_some() {
        u64::from(record.suppressed_burns).checked_add(1)?
    } else {
        0
    };
    let mut floor = 1_u64.checked_add(burns.checked_mul(6)?)?;
    for challenge in &record.challenges {
        let calls = 1_u64
            .checked_add(u64::from(challenge.failed_attempts))?
            .checked_add(u64::from(challenge.in_flight_attempt_id.is_some()))?;
        floor = floor.checked_add(calls)?;
    }
    let closing_call = (burns > 0
        || record
            .challenges
            .iter()
            .any(|challenge| challenge.failed_attempts > 0))
        && record.challenges.iter().all(|challenge| {
            challenge.failed_attempts > 0 && challenge.in_flight_attempt_id.is_none()
        });
    floor.checked_add(u64::from(closing_call))
}

impl AccountOtpDefence {
    /// Genesis lười: tầng gọi tạo khi tài khoản lần đầu xin
    /// OTP, duy nhất mỗi tài khoản ở CSDL.
    #[must_use]
    pub fn genesis(account_id: AccountId, now: UnixSeconds) -> Self {
        Self {
            state: State {
                account_id,
                challenges: Vec::new(),
                issues: Vec::new(),
                last_terminal_challenge_id: None,
                last_attempt: None,
                last_burn_witness_at: None,
                suppressed_burns: 0,
                last_event_at: now,
                generation: 1,
            },
        }
    }

    /// Dựng lại từ bản ghi, đối chiếu tài khoản kỳ vọng và mọi
    /// bất biến, fail-closed.
    ///
    /// # Errors
    ///
    /// [`OtpDefenceError::SnapshotMismatch`] khi sai tài
    /// khoản, [`OtpDefenceError::InvalidRecord`] khi bất biến
    /// nào lệch.
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) fn rehydrate(
        record: AccountOtpDefenceRecord,
        expected_account_id: AccountId,
    ) -> Result<Self, OtpDefenceError> {
        if record.account_id != expected_account_id {
            return Err(OtpDefenceError::SnapshotMismatch);
        }
        let invalid = OtpDefenceError::InvalidRecord;
        if record.generation == 0
            || record.generation == u64::MAX
            || record.challenges.len() > OtpPurpose::ALL.len()
            || record.issues.len() > OTP_MAX_CHALLENGES_PER_ACCOUNT_PER_HOUR as usize
            || (record.generation == 1
                && (!record.challenges.is_empty()
                    || !record.issues.is_empty()
                    || record.last_terminal_challenge_id.is_some()
                    || record.last_attempt_id.is_some()
                    || record.last_burn_witness_at.is_some()
                    || record.suppressed_burns > 0))
            // Nhân chứng đốt: mốc witness không sau sự kiện
            // cuối, bộ đếm nén chỉ tồn tại sau một witness.
            // Witness/nén chỉ sinh ra từ một lần đốt thật: lần
            // đốt đó đặt challenge terminal cuối + lần thử cuối
            // (kèm challenge/kết cục, kiểm đủ bộ ba ở dưới) và
            // hai trục này không bao giờ bị xóa về `None`, nên
            // witness/nén mà thiếu một trục là trạng thái
            // không tới được.
            || record
                .last_burn_witness_at
                .is_some_and(|witness_at| witness_at > record.last_event_at)
            || (record.suppressed_burns > 0 && record.last_burn_witness_at.is_none())
            || ((record.last_burn_witness_at.is_some() || record.suppressed_burns > 0)
                && (record.last_terminal_challenge_id.is_none()
                    || record.last_attempt_id.is_none()))
            // Sàn generation khả thi: witness/nén/challenge
            // đã sai chế ở generation thấp hơn số lần gọi
            // mutate tối thiểu để tới trạng thái đó là không
            // tới được (chứng minh ở `generation_floor`).
            || generation_floor(&record)
                .is_none_or(|floor| record.generation < floor)
        {
            return Err(invalid);
        }
        let last_attempt = match (
            record.last_attempt_id,
            record.last_attempt_challenge_id,
            record.last_attempt_outcome,
        ) {
            (None, None, None) => None,
            (Some(attempt_id), Some(challenge_id), Some(outcome)) => {
                if attempt_id.as_uuid() == challenge_id.as_uuid()
                    || record
                        .last_terminal_challenge_id
                        .is_some_and(|terminal| terminal.as_uuid() == attempt_id.as_uuid())
                {
                    return Err(invalid);
                }
                Some((attempt_id, challenge_id, outcome))
            }
            _ => return Err(invalid),
        };
        for (index, challenge) in record.challenges.iter().enumerate() {
            if challenge
                .expires_at
                .get()
                .checked_sub(challenge.issued_at.get())
                != Some(OTP_CHALLENGE_TTL_SECS)
                || challenge.issued_at > record.last_event_at
                || challenge.expires_at <= record.last_event_at
                || challenge.failed_attempts >= OTP_MAX_FAILED_ATTEMPTS_PER_CHALLENGE
                || record.last_terminal_challenge_id == Some(challenge.challenge_id)
                // Challenge đang hoạt động trùng UUID attempt
                // lần thử cuối không tới được: issue/begin đều
                // chặn trục chéo namespace này.
                || record
                    .last_attempt_id
                    .is_some_and(|attempt_id| attempt_id.as_uuid() == challenge.challenge_id.as_uuid())
            {
                return Err(invalid);
            }
            if let Some((_, last_challenge, last_outcome)) = last_attempt
                && last_challenge == challenge.challenge_id
                && (last_outcome == OtpRecordedOutcome::Verified || challenge.failed_attempts == 0)
            {
                return Err(invalid);
            }
            // Challenge còn sống tại sự kiện cuối phải có bản
            // ghi phát hành exact: thiếu là cooldown/trần giờ
            // bị bypass âm thầm.
            if challenge.expires_at > record.last_event_at
                && !record.issues.iter().any(|issue| {
                    issue.purpose == challenge.purpose
                        && issue.email_identity == challenge.email_identity
                        && issue.issued_at == challenge.issued_at
                })
            {
                return Err(invalid);
            }
            match (challenge.in_flight_attempt_id, challenge.in_flight_begun_at) {
                (None, None) => {}
                (Some(attempt_id), Some(begun_at)) => {
                    if attempt_id.as_uuid() == challenge.challenge_id.as_uuid()
                        || begun_at < challenge.issued_at
                        || begun_at >= challenge.expires_at
                        || begun_at > record.last_event_at
                        || last_attempt.is_some_and(|(last, _, _)| last == attempt_id)
                        || record
                            .last_terminal_challenge_id
                            .is_some_and(|terminal| terminal.as_uuid() == attempt_id.as_uuid())
                        || record
                            .last_attempt_challenge_id
                            .is_some_and(|last| last.as_uuid() == attempt_id.as_uuid())
                    {
                        return Err(invalid);
                    }
                }
                _ => return Err(invalid),
            }
            for other in &record.challenges[index + 1..] {
                if other.purpose == challenge.purpose
                    || other.challenge_id == challenge.challenge_id
                    || (challenge.in_flight_attempt_id.is_some()
                        && other.in_flight_attempt_id == challenge.in_flight_attempt_id)
                    || challenge.in_flight_attempt_id.is_some_and(|attempt_id| {
                        attempt_id.as_uuid() == other.challenge_id.as_uuid()
                    })
                    || other.in_flight_attempt_id.is_some_and(|attempt_id| {
                        attempt_id.as_uuid() == challenge.challenge_id.as_uuid()
                    })
                {
                    return Err(invalid);
                }
            }
        }
        if record
            .issues
            .iter()
            .any(|issue| issue.issued_at > record.last_event_at)
            || record
                .issues
                .windows(2)
                .any(|pair| pair[0].issued_at > pair[1].issued_at)
        {
            return Err(invalid);
        }
        // Cooldown cùng mục đích + trần/giờ trong lịch sử phát
        // hành còn giữ (tối đa 5 mục, vòng lặp hữu hạn).
        for (index, issue) in record.issues.iter().enumerate() {
            let mut in_window = 0_usize;
            for earlier in &record.issues[..=index] {
                let gap = issue.issued_at.get().checked_sub(earlier.issued_at.get());
                if gap.is_some_and(|gap| gap < OTP_ISSUE_WINDOW_SECS) {
                    in_window += 1;
                }
                if earlier.purpose == issue.purpose
                    && earlier.issued_at != issue.issued_at
                    && gap.is_some_and(|gap| gap < OTP_RESEND_COOLDOWN_SECS)
                {
                    return Err(invalid);
                }
            }
            if in_window > OTP_MAX_CHALLENGES_PER_ACCOUNT_PER_HOUR as usize {
                return Err(invalid);
            }
        }
        Ok(Self {
            state: State {
                account_id: record.account_id,
                challenges: record
                    .challenges
                    .into_iter()
                    .map(|challenge| Challenge {
                        challenge_id: challenge.challenge_id,
                        purpose: challenge.purpose,
                        email_identity: challenge.email_identity,
                        issued_at: challenge.issued_at,
                        expires_at: challenge.expires_at,
                        failed_attempts: challenge.failed_attempts,
                        in_flight: match (
                            challenge.in_flight_attempt_id,
                            challenge.in_flight_begun_at,
                        ) {
                            (Some(attempt_id), Some(begun_at)) => Some((attempt_id, begun_at)),
                            _ => None,
                        },
                    })
                    .collect(),
                issues: record.issues,
                last_terminal_challenge_id: record.last_terminal_challenge_id,
                last_attempt,
                last_burn_witness_at: record.last_burn_witness_at,
                suppressed_burns: record.suppressed_burns,
                last_event_at: record.last_event_at,
                generation: record.generation,
            },
        })
    }

    /// Bản ghi hiện tại để tầng gọi ghi CAS `generation`.
    #[must_use]
    pub fn to_record(&self) -> AccountOtpDefenceRecord {
        AccountOtpDefenceRecord {
            account_id: self.state.account_id,
            challenges: self
                .state
                .challenges
                .iter()
                .map(|challenge| OtpChallengeRecord {
                    challenge_id: challenge.challenge_id,
                    purpose: challenge.purpose,
                    email_identity: challenge.email_identity,
                    issued_at: challenge.issued_at,
                    expires_at: challenge.expires_at,
                    failed_attempts: challenge.failed_attempts,
                    in_flight_attempt_id: challenge.in_flight.map(|(attempt_id, _)| attempt_id),
                    in_flight_begun_at: challenge.in_flight.map(|(_, begun_at)| begun_at),
                })
                .collect(),
            issues: self.state.issues.clone(),
            last_terminal_challenge_id: self.state.last_terminal_challenge_id,
            last_attempt_id: self.state.last_attempt.map(|(attempt_id, _, _)| attempt_id),
            last_attempt_challenge_id: self
                .state
                .last_attempt
                .map(|(_, challenge_id, _)| challenge_id),
            last_attempt_outcome: self.state.last_attempt.map(|(_, _, outcome)| outcome),
            last_burn_witness_at: self.state.last_burn_witness_at,
            suppressed_burns: self.state.suppressed_burns,
            last_event_at: self.state.last_event_at,
            generation: self.state.generation,
        }
    }

    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.state.account_id
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.state.generation
    }

    /// Tăng generation đúng một lần cho một lần gọi có mutate.
    /// Mọi đường mutate kiểm headroom trước khi sửa trạng
    /// thái ([`AccountOtpDefence::entry_rejection`]) nên bump
    /// ở đây không lỗi sau mutate. Mốc sự kiện cuối đơn điệu:
    /// không bao giờ đi ngược kể cả đường đồng hồ lùi quan
    /// sát tại mốc đã biết.
    fn bump(&mut self, now: UnixSeconds) {
        self.state.generation += 1;
        self.state.last_event_at = self.state.last_event_at.max(now);
    }

    /// Cổng vào chung của ba đường: trả `Some((lỗi, hiệu
    /// ứng))` khi lần gọi phải từ chối trước thao tác chính,
    /// `None` khi được đi tiếp (caller tự quan sát tại `now`
    /// như thường). Thứ tự lỗi giữ nguyên lịch sử: đồng hồ
    /// lùi trước tràn.
    ///
    /// - `generation == u64::MAX`: ngoại lệ duy nhất không
    ///   quan sát/mutate/hiệu ứng (không headroom cho `+1`,
    ///   mutate không tăng generation phá CAS/mở nhân chứng
    ///   trùng; doc module).
    /// - Đồng hồ lùi: quan sát + xét witness tại mốc sự kiện
    ///   cuối đã biết, không tại `now` đã lùi; mutate thì
    ///   generation tăng đúng một, mốc sự kiện cuối giữ
    ///   nguyên.
    /// - Tràn thời gian của thao tác chính (`time_overflow`:
    ///   hạn challenge/khẳng định vượt `i64::MAX`): quan sát
    ///   và xét witness tại `now` trước khi từ chối; thao tác
    ///   chính không thực thi nên không mở đường đoán.
    fn entry_rejection(
        &mut self,
        now: UnixSeconds,
        time_overflow: bool,
    ) -> Option<(OtpDefenceError, Vec<OtpDefenceEffect>)> {
        let rollback = now < self.state.last_event_at;
        if self.state.generation == u64::MAX {
            let error = if rollback {
                OtpDefenceError::ClockRollback
            } else {
                OtpDefenceError::Overflow
            };
            return Some((error, Vec::new()));
        }
        if rollback {
            let observe_at = self.state.last_event_at;
            let (mutated, burns) = self.observe_time(observe_at);
            let mut effects = Vec::new();
            self.register_burns(burns, observe_at, &mut effects);
            if mutated {
                self.bump(observe_at);
            }
            return Some((OtpDefenceError::ClockRollback, effects));
        }
        if time_overflow {
            let (mutated, burns) = self.observe_time(now);
            let mut effects = Vec::new();
            self.register_burns(burns, now, &mut effects);
            if mutated {
                self.bump(now);
            }
            return Some((OtpDefenceError::Overflow, effects));
        }
        None
    }

    /// Trục slot giữ `challenge_id` ngoài chính challenge
    /// đang hoạt động: terminal, attempt đang bay (chéo
    /// namespace), attempt/challenge của lần thử cuối. Một
    /// định nghĩa cho cả ảnh chụp trước quan sát của `issue`
    /// lẫn kiểm đối xứng sau quan sát ở `issue_inner` (nơi
    /// challenge đang hoạt động đã xét riêng: thử lại exact
    /// qua, khác gắn kết xung đột), nên hai phía không lệch
    /// trục.
    fn challenge_id_axis_conflict(&self, challenge_id: OtpChallengeId) -> bool {
        self.state.last_terminal_challenge_id == Some(challenge_id)
            || self.state.challenges.iter().any(|challenge| {
                challenge
                    .in_flight
                    .is_some_and(|(attempt_id, _)| attempt_id.as_uuid() == challenge_id.as_uuid())
            })
            || self
                .state
                .last_attempt
                .is_some_and(|(attempt_id, _, _)| attempt_id.as_uuid() == challenge_id.as_uuid())
            || self
                .state
                .last_attempt
                .is_some_and(|(_, last_challenge, _)| last_challenge == challenge_id)
    }

    /// Trục slot giữ `attempt_id`: challenge đang hoạt động
    /// (chéo namespace), attempt/challenge của lần thử cuối,
    /// terminal (chéo namespace), attempt đang bay. Một định
    /// nghĩa cho cả ảnh chụp trước quan sát của
    /// `begin_verification` lẫn kiểm đối xứng sau quan sát ở
    /// `begin_inner`, nên hai phía không lệch trục.
    fn attempt_id_axis_conflict(&self, attempt_id: OtpVerificationAttemptId) -> bool {
        self.state
            .challenges
            .iter()
            .any(|challenge| challenge.challenge_id.as_uuid() == attempt_id.as_uuid())
            || self
                .state
                .last_attempt
                .is_some_and(|(last, _, _)| last == attempt_id)
            || self
                .state
                .last_terminal_challenge_id
                .is_some_and(|terminal| terminal.as_uuid() == attempt_id.as_uuid())
            || self
                .state
                .last_attempt
                .is_some_and(|(_, last_challenge, _)| {
                    last_challenge.as_uuid() == attempt_id.as_uuid()
                })
            || self.state.challenges.iter().any(|challenge| {
                challenge
                    .in_flight
                    .is_some_and(|(in_flight, _)| in_flight == attempt_id)
            })
    }

    /// Quan sát thời gian tại `now`: admission hết TTL tính
    /// đúng một sai fail-closed (đốt challenge khi chạm trần),
    /// challenge hết hạn bị gỡ. Xét theo thứ tự
    /// [`OtpPurpose::ALL`] để nhiều lần đốt trong một lần gọi
    /// có thứ tự đóng. Trả về có mutate hay không cùng các
    /// lần đốt quan sát được; caller xét cửa sổ witness +
    /// bump đúng một lần cho cả lần gọi.
    fn observe_time(&mut self, now: UnixSeconds) -> (bool, Vec<BurnEvent>) {
        let mut mutated = false;
        let mut burns = Vec::new();
        for purpose in OtpPurpose::ALL {
            let Some(index) = self
                .state
                .challenges
                .iter()
                .position(|challenge| challenge.purpose == purpose)
            else {
                continue;
            };
            let stale_attempt = match self.state.challenges[index].in_flight {
                Some((attempt_id, begun_at))
                    if admission_stale(now, begun_at, self.state.challenges[index].expires_at) =>
                {
                    Some(attempt_id)
                }
                _ => None,
            };
            if let Some(attempt_id) = stale_attempt {
                mutated = true;
                let challenge = &mut self.state.challenges[index];
                challenge.in_flight = None;
                challenge.failed_attempts += 1;
                self.state.last_attempt = Some((
                    attempt_id,
                    challenge.challenge_id,
                    OtpRecordedOutcome::Failed,
                ));
                if challenge.failed_attempts >= OTP_MAX_FAILED_ATTEMPTS_PER_CHALLENGE {
                    let burned = self.state.challenges.remove(index);
                    self.state.last_terminal_challenge_id = Some(burned.challenge_id);
                    burns.push(BurnEvent {
                        attempt_id,
                        purpose: burned.purpose,
                        attempt_expired: true,
                    });
                    continue;
                }
            }
            if now >= self.state.challenges[index].expires_at {
                mutated = true;
                let expired = self.state.challenges.remove(index);
                self.state.last_terminal_challenge_id = Some(expired.challenge_id);
            }
        }
        (mutated, burns)
    }

    /// Xét cửa sổ witness cho các lần đốt của một lần gọi,
    /// đúng thứ tự [`OtpPurpose::ALL`] (caller sắp xếp lần
    /// đốt của chính nó vào cùng thứ tự): lần đốt đầu tiên đủ
    /// điều kiện cửa sổ nửa mở
    /// [`OTP_BURN_WITNESS_WINDOW_SECS`] kể từ witness trước
    /// (hoặc chưa từng witness) phát cặp audit + thông báo
    /// báo số nén tích lũy rồi reset bộ đếm; mọi lần đốt còn
    /// lại trong cửa sổ chỉ tăng bộ đếm nén bão hòa. Thành
    /// công không reset cửa sổ/bộ đếm.
    fn register_burns(
        &mut self,
        mut burns: Vec<BurnEvent>,
        now: UnixSeconds,
        effects: &mut Vec<OtpDefenceEffect>,
    ) {
        burns.sort_by_key(|burn| {
            OtpPurpose::ALL
                .iter()
                .position(|purpose| *purpose == burn.purpose)
                .unwrap_or(usize::MAX)
        });
        for burn in burns {
            // Đủ cửa sổ chỉ khi mốc quan sát không trước
            // witness trước và khoảng cách đạt cửa sổ; khoảng
            // cách tràn `i64` là đủ cửa sổ thật.
            let witness_due = self.state.last_burn_witness_at.is_none_or(|witness_at| {
                now >= witness_at
                    && now
                        .get()
                        .checked_sub(witness_at.get())
                        .is_none_or(|gap| gap >= OTP_BURN_WITNESS_WINDOW_SECS)
            });
            if witness_due {
                let suppressed = self.state.suppressed_burns;
                self.state.suppressed_burns = 0;
                self.state.last_burn_witness_at = Some(now);
                effects.push(OtpDefenceEffect::RecordAudit {
                    attempt_id: burn.attempt_id,
                    kind: OtpAuditKind::ChallengeBurned {
                        purpose: burn.purpose,
                        suppressed_burns_since_last_witness: suppressed,
                        attempt_expired: burn.attempt_expired,
                    },
                });
                effects.push(OtpDefenceEffect::NotifyOtpChallengeBurned {
                    attempt_id: burn.attempt_id,
                    purpose: burn.purpose,
                    suppressed_burns_since_last_witness: suppressed,
                });
            } else {
                self.state.suppressed_burns = self.state.suppressed_burns.saturating_add(1);
            }
        }
    }

    /// Phát hành challenge mới: hủy challenge cũ cùng mục
    /// đích, xét cooldown 60 giây cùng mục đích và trần 5
    /// challenge/giờ/tài khoản; `challenge_id` trùng slot
    /// challenge đang hoạt động (mọi mục đích), terminal,
    /// attempt hoặc challenge của lần thử cuối, hay attempt
    /// đang bay, nhận diện trước quan sát đều xung đột và
    /// kiểm đối xứng sau quan sát, nên quan sát ghi đè/sinh
    /// slot trong cùng lần gọi không mở đường phát hành lại
    /// A-B-A (kể cả challenge đang hoạt động hết hạn trong
    /// quan sát rồi terminal bị challenge khác ghi đè).
    /// Thử lại exact cùng định danh/mục đích/danh tính khi
    /// còn hoạt động (chưa thử hay đã sai) trả
    /// `AlreadyIssued` trước xét slot, không mutate của
    /// chính nó; khác mục đích/danh tính vẫn xung đột. Phát
    /// hành tự thân không audit/thông báo; hiệu ứng trong
    /// kết cục chỉ từ quan sát đốt challenge khác. Kể cả khi
    /// `Rejected`, bản ghi có thể đã mutate fail-closed
    /// (admission/challenge hết hạn) và tầng gọi vẫn phải ghi
    /// CAS + thực thi hiệu ứng; `generation` tăng đúng một
    /// khi có mutate. Gồm từ chối tràn hạn challenge/đồng hồ
    /// lùi: quan sát + witness trước khi từ chối, không phát
    /// hành (ngoại lệ `generation` cực đại ở doc module).
    pub fn issue(
        &mut self,
        challenge_id: OtpChallengeId,
        purpose: OtpPurpose,
        email_identity: EmailIdentityId,
        now: UnixSeconds,
    ) -> OtpIssueOutcome {
        let expires_at = now
            .get()
            .checked_add(OTP_CHALLENGE_TTL_SECS)
            .map(UnixSeconds::new);
        if let Some((error, effects)) = self.entry_rejection(now, expires_at.is_none()) {
            return OtpIssueOutcome::Rejected { error, effects };
        }
        let expires_at = expires_at.expect("overflow rejected at entry");
        // Nhận diện slot định danh trước quan sát như
        // `record_outcome`: quan sát đốt/hết hạn challenge
        // khác ghi đè slot terminal/lần thử cuối trong cùng
        // lần gọi không mở đường phát hành lại challenge A
        // (A-B-A); hiệu ứng quan sát vẫn phát đúng một lần.
        // Trục challenge của lần thử cuối bắt buộc: challenge
        // đã sai rồi bị thay thế/hết hạn (terminal đã là
        // challenge khác) phát hành lại sẽ thành challenge
        // sai 0 trùng challenge lần thử cuối, bản ghi tự sinh
        // bị rehydrate từ chối. Trục challenge đang hoạt
        // động (mọi mục đích) cũng bắt buộc: challenge chưa
        // thử, hoặc đã sai nhưng lần thử cuối thuộc challenge
        // khác, hết hạn trong quan sát rồi terminal bị
        // challenge khác ghi đè thì sau quan sát không trục
        // nào còn giữ ID, phát hành lại sẽ reset số lần sai.
        // Thử lại exact challenge đang hoạt động vẫn qua ở
        // `issue_inner` trước xét slot, khác gắn kết vẫn
        // xung đột ở đó.
        let slot_conflict = self
            .state
            .challenges
            .iter()
            .any(|challenge| challenge.challenge_id == challenge_id)
            || self.challenge_id_axis_conflict(challenge_id);
        let (mut mutated, burns) = self.observe_time(now);
        let mut effects = Vec::new();
        self.register_burns(burns, now, &mut effects);
        let outcome = match self.issue_inner(
            challenge_id,
            purpose,
            email_identity,
            now,
            expires_at,
            slot_conflict,
        ) {
            Ok(IssueInner::Issued {
                superseded_challenge_id,
            }) => {
                mutated = true;
                OtpIssueOutcome::Issued {
                    challenge_id,
                    expires_at,
                    superseded_challenge_id,
                    effects,
                }
            }
            Ok(IssueInner::AlreadyIssued { expires_at }) => OtpIssueOutcome::AlreadyIssued {
                challenge_id,
                expires_at,
                effects,
            },
            Err(error) => OtpIssueOutcome::Rejected { error, effects },
        };
        if mutated {
            self.bump(now);
        }
        outcome
    }

    fn issue_inner(
        &mut self,
        challenge_id: OtpChallengeId,
        purpose: OtpPurpose,
        email_identity: EmailIdentityId,
        now: UnixSeconds,
        expires_at: UnixSeconds,
        slot_conflict_before_observe: bool,
    ) -> Result<IssueInner, OtpDefenceError> {
        if let Some(existing) = self
            .state
            .challenges
            .iter()
            .find(|challenge| challenge.challenge_id == challenge_id)
        {
            if existing.purpose == purpose && existing.email_identity == email_identity {
                return Ok(IssueInner::AlreadyIssued {
                    expires_at: existing.expires_at,
                });
            }
            return Err(OtpDefenceError::Conflict);
        }
        // Slot nhận diện cả trước quan sát (ảnh chụp của
        // caller, gồm challenge đang hoạt động mọi mục đích)
        // lẫn sau quan sát (slot vừa sinh trong lần gọi này,
        // vd challenge cùng ID vừa hết hạn/đốt đặt challenge
        // lần thử cuối rồi terminal bị challenge khác ghi
        // đè). Nhánh challenge đang hoạt động ở trên chạy
        // trước xét slot nên thử lại exact vẫn
        // `AlreadyIssued` và khác gắn kết vẫn xung đột, kể cả
        // khi ảnh chụp trước quan sát đã ghi nhận ID.
        if slot_conflict_before_observe || self.challenge_id_axis_conflict(challenge_id) {
            return Err(OtpDefenceError::Conflict);
        }
        // Cooldown cùng mục đích bất kể danh tính đích.
        if self.state.issues.iter().any(|issue| {
            issue.purpose == purpose
                && now
                    .get()
                    .checked_sub(issue.issued_at.get())
                    .is_some_and(|gap| gap < OTP_RESEND_COOLDOWN_SECS)
        }) {
            return Err(OtpDefenceError::ResendCooldown);
        }
        // Trần tài khoản/giờ dùng chung mọi mục đích/danh tính.
        let in_window = self
            .state
            .issues
            .iter()
            .filter(|issue| {
                now.get()
                    .checked_sub(issue.issued_at.get())
                    .is_some_and(|gap| gap < OTP_ISSUE_WINDOW_SECS)
            })
            .count();
        if in_window >= OTP_MAX_CHALLENGES_PER_ACCOUNT_PER_HOUR as usize {
            return Err(OtpDefenceError::IssueLimitReached);
        }
        let superseded = self
            .state
            .challenges
            .iter()
            .position(|challenge| challenge.purpose == purpose)
            .map(|position| self.state.challenges.remove(position).challenge_id);
        if let Some(superseded_id) = superseded {
            self.state.last_terminal_challenge_id = Some(superseded_id);
        }
        self.state.challenges.push(Challenge {
            challenge_id,
            purpose,
            email_identity,
            issued_at: now,
            expires_at,
            failed_attempts: 0,
            in_flight: None,
        });
        self.state.issues.retain(|issue| {
            now.get()
                .checked_sub(issue.issued_at.get())
                .is_some_and(|gap| gap < OTP_ISSUE_WINDOW_SECS)
        });
        self.state.issues.push(OtpIssueRecord {
            purpose,
            email_identity,
            issued_at: now,
        });
        Ok(IssueInner::Issued {
            superseded_challenge_id: superseded,
        })
    }

    /// Bắt đầu đúng một lần kiểm mã trên challenge: gắn exact
    /// mục đích/danh tính, một admission đang bay/challenge,
    /// `attempt_id` không tái dùng (trùng challenge đang
    /// hoạt động mọi mục đích, terminal, attempt/challenge
    /// của lần thử cuối, hay attempt đang bay đều xung đột;
    /// slot nhận diện trước quan sát và kiểm đối xứng sau
    /// quan sát nên quan sát ghi đè/sinh slot trong cùng lần
    /// gọi không mở đường tái dùng A-B-A). Thử lại
    /// exact cùng `attempt_id` khi admission còn hạn trả lại
    /// admission cũ, không gia hạn và **không** được dùng để
    /// kiểm mã khác. Bắt đầu kiểm tự thân không
    /// audit/thông báo; hiệu ứng trong kết cục chỉ từ quan
    /// sát đốt challenge khác. `Rejected` generic
    /// `NotAvailable` cho challenge không dùng được/sai gắn
    /// kết/hết hạn, `VerificationInFlight` khi lần kiểm khác
    /// đang bay, `Conflict` khi tái dùng attempt; kể cả khi
    /// `Rejected`, bản ghi có thể đã mutate fail-closed và
    /// tầng gọi vẫn phải ghi CAS + thực thi hiệu ứng. Đồng hồ
    /// lùi quan sát tại mốc sự kiện cuối đã biết trước khi
    /// từ chối, không cấp admission (ngoại lệ `generation`
    /// cực đại ở doc module).
    pub fn begin_verification(
        &mut self,
        challenge_id: OtpChallengeId,
        attempt_id: OtpVerificationAttemptId,
        purpose: OtpPurpose,
        email_identity: EmailIdentityId,
        now: UnixSeconds,
    ) -> OtpBeginOutcome {
        if let Some((error, effects)) = self.entry_rejection(now, false) {
            return OtpBeginOutcome::Rejected { error, effects };
        }
        // Nhận diện slot định danh trước quan sát như
        // `record_outcome`: quan sát tính sai/đốt challenge
        // khác ghi đè slot lần thử cuối/terminal trong cùng
        // lần gọi không mở đường cấp lại admission cho attempt
        // A đã ghi (A-B-A); hiệu ứng quan sát vẫn phát đúng
        // một lần. Thứ tự ưu tiên lỗi giữ nguyên ở
        // `begin_inner` (thử lại exact admission còn hạn vẫn
        // trả admission cũ trước xét xung đột slot).
        let slot_conflict = self.attempt_id_axis_conflict(attempt_id);
        let (mut mutated, burns) = self.observe_time(now);
        let mut effects = Vec::new();
        self.register_burns(burns, now, &mut effects);
        let (result, begin_mutated) = self.begin_inner(
            challenge_id,
            attempt_id,
            purpose,
            email_identity,
            now,
            slot_conflict,
        );
        mutated |= begin_mutated;
        let outcome = match result {
            Ok(admission) => OtpBeginOutcome::Admitted { admission, effects },
            Err(error) => OtpBeginOutcome::Rejected { error, effects },
        };
        if mutated {
            self.bump(now);
        }
        outcome
    }

    fn begin_inner(
        &mut self,
        challenge_id: OtpChallengeId,
        attempt_id: OtpVerificationAttemptId,
        purpose: OtpPurpose,
        email_identity: EmailIdentityId,
        now: UnixSeconds,
        slot_conflict_before_observe: bool,
    ) -> (Result<OtpVerificationAdmission, OtpDefenceError>, bool) {
        let Some(position) = self
            .state
            .challenges
            .iter()
            .position(|challenge| challenge.challenge_id == challenge_id)
        else {
            return (Err(OtpDefenceError::NotAvailable), false);
        };
        let challenge = &self.state.challenges[position];
        if challenge.purpose != purpose || challenge.email_identity != email_identity {
            return (Err(OtpDefenceError::NotAvailable), false);
        }
        if let Some((in_flight_attempt, begun_at)) = challenge.in_flight {
            if in_flight_attempt == attempt_id {
                return (
                    Ok(OtpVerificationAdmission {
                        challenge_id,
                        attempt_id,
                        purpose,
                        email_identity,
                        admission_expires_at: admission_expiry(begun_at, challenge.expires_at),
                    }),
                    false,
                );
            }
            return (Err(OtpDefenceError::VerificationInFlight), false);
        }
        // Slot nhận diện cả trước quan sát (ảnh chụp của
        // caller) lẫn sau quan sát (slot vừa sinh trong lần
        // gọi này, vd admission cùng attempt vừa hết TTL).
        if slot_conflict_before_observe || self.attempt_id_axis_conflict(attempt_id) {
            return (Err(OtpDefenceError::Conflict), false);
        }
        let expires_at = challenge.expires_at;
        self.state.challenges[position].in_flight = Some((attempt_id, now));
        (
            Ok(OtpVerificationAdmission {
                challenge_id,
                attempt_id,
                purpose,
                email_identity,
                admission_expires_at: admission_expiry(now, expires_at),
            }),
            true,
        )
    }

    /// Ghi kết cục của đúng một lần kiểm dưới admission còn
    /// hạn. Mã đúng tiêu thụ challenge một lần (đúng sau ít
    /// nhất một lần sai kèm audit, không thông báo); mã sai
    /// đếm một lần sai, sai 1–4 không audit/thông báo, đốt
    /// challenge ở lần sai thứ 5 xét cửa sổ witness. Thử lại
    /// exact lần ghi cuối (cặp attempt/challenge nhận diện
    /// trước quan sát) nhận `AlreadyRecorded` không phát
    /// lại hiệu ứng của chính nó, khác kết cục là xung đột;
    /// admission của chính lần gọi đã hết TTL tại `now`
    /// (cặp đang bay cũng nhận diện trước quan sát) đã tính
    /// sai fail-closed nên khai sai nhận `AlreadyRecorded`,
    /// khai đúng xung đột, kể cả khi quan sát đốt challenge
    /// khác ghi đè slot lần thử cuối trong cùng lần gọi.
    /// `Rejected` generic `NotAvailable` cho
    /// admission/challenge không khớp hay challenge hết hạn
    /// mà admission chưa hết TTL; kể cả khi `Rejected`,
    /// bản ghi có thể đã mutate và tầng gọi vẫn phải ghi CAS
    /// và thực thi hiệu ứng; `generation` tăng đúng một khi
    /// có mutate. Mã đúng mà hạn khẳng định tràn/đồng hồ lùi
    /// cũng quan sát + witness trước khi từ chối, không sinh
    /// khẳng định (ngoại lệ `generation` cực đại ở doc
    /// module). Nhiều lần đốt trong một lần gọi (quan sát
    /// cộng chính lần ghi này) xét witness theo thứ tự
    /// [`OtpPurpose::ALL`], chỉ lần đầu đủ cửa sổ phát cặp.
    pub fn record_outcome(
        &mut self,
        challenge_id: OtpChallengeId,
        attempt_id: OtpVerificationAttemptId,
        outcome: OtpVerificationOutcome,
        now: UnixSeconds,
    ) -> OtpRecordOutcome {
        let assertion_valid_until = match outcome {
            OtpVerificationOutcome::CodeMatched => now
                .get()
                .checked_add(OTP_ASSERTION_WINDOW_SECS)
                .map(UnixSeconds::new),
            OtpVerificationOutcome::CodeRejected => None,
        };
        // Mã đúng mà hạn khẳng định tràn: quan sát + witness
        // trước khi từ chối tràn, không sinh khẳng định, không
        // tiêu thụ challenge của chính lần gọi ngoài quan sát
        // fail-closed.
        let time_overflow =
            outcome == OtpVerificationOutcome::CodeMatched && assertion_valid_until.is_none();
        if let Some((error, effects)) = self.entry_rejection(now, time_overflow) {
            return OtpRecordOutcome::Rejected { error, effects };
        }
        // Nhận diện thử lại exact/xung đột kết cục trước quan
        // sát: quan sát đốt challenge khác ghi đè lần thử cuối
        // trong aggregate, nhưng kết cục thử lại của chính lần
        // gọi này vẫn là đã ghi/xung đột kèm hiệu ứng quan sát
        // phát đúng một lần, không đếm đôi.
        let retry = match self.state.last_attempt {
            Some((last_attempt, last_challenge, last_outcome))
                if last_attempt == attempt_id && last_challenge == challenge_id =>
            {
                let recorded = match outcome {
                    OtpVerificationOutcome::CodeMatched => OtpRecordedOutcome::Verified,
                    OtpVerificationOutcome::CodeRejected => OtpRecordedOutcome::Failed,
                };
                Some(if recorded == last_outcome {
                    RecordInner::AlreadyRecorded(last_outcome)
                } else {
                    RecordInner::Rejected(OtpDefenceError::Conflict)
                })
            }
            _ => None,
        };
        // Nhận diện cặp đang bay của chính lần gọi trước
        // quan sát: admission đã hết TTL tại `now` sẽ bị
        // quan sát tính sai fail-closed, nhưng quan sát đốt
        // challenge khác theo thứ tự mục đích sau đó có thể
        // ghi đè slot lần thử cuối; kết cục đã ghi/xung đột
        // không được lệ thuộc thứ tự đó. Điều kiện hết TTL
        // dùng chung `admission_stale` với `observe_time`.
        let stale_in_flight = retry.is_none()
            && self.state.challenges.iter().any(|challenge| {
                challenge.challenge_id == challenge_id
                    && challenge.in_flight.is_some_and(|(in_flight, begun_at)| {
                        in_flight == attempt_id
                            && admission_stale(now, begun_at, challenge.expires_at)
                    })
            });
        let (mut mutated, mut burns) = self.observe_time(now);
        let inner = match retry {
            Some(inner) => inner,
            None if stale_in_flight => match outcome {
                OtpVerificationOutcome::CodeMatched => {
                    RecordInner::Rejected(OtpDefenceError::Conflict)
                }
                OtpVerificationOutcome::CodeRejected => {
                    RecordInner::AlreadyRecorded(OtpRecordedOutcome::Failed)
                }
            },
            None => self.record_inner(
                challenge_id,
                attempt_id,
                outcome,
                now,
                assertion_valid_until,
            ),
        };
        let mut effects = Vec::new();
        let outcome = match inner {
            RecordInner::Verified {
                assertion,
                previous_failed_attempts,
            } => {
                mutated = true;
                self.register_burns(burns, now, &mut effects);
                if previous_failed_attempts >= 1 {
                    effects.push(OtpDefenceEffect::RecordAudit {
                        attempt_id,
                        kind: OtpAuditKind::VerifiedAfterFailures {
                            purpose: assertion.purpose(),
                            previous_failed_attempts,
                        },
                    });
                }
                OtpRecordOutcome::Verified { assertion, effects }
            }
            RecordInner::AlreadyRecorded(recorded) => {
                self.register_burns(burns, now, &mut effects);
                OtpRecordOutcome::AlreadyRecorded {
                    outcome: recorded,
                    effects,
                }
            }
            RecordInner::Failed {
                failed_attempts,
                attempts_remaining,
                burned,
                burn,
            } => {
                mutated = true;
                if let Some(burn) = burn {
                    burns.push(burn);
                }
                self.register_burns(burns, now, &mut effects);
                OtpRecordOutcome::Failed {
                    failed_attempts,
                    attempts_remaining,
                    burned,
                    effects,
                }
            }
            RecordInner::Rejected(error) => {
                self.register_burns(burns, now, &mut effects);
                OtpRecordOutcome::Rejected { error, effects }
            }
        };
        if mutated {
            self.bump(now);
        }
        outcome
    }

    fn record_inner(
        &mut self,
        challenge_id: OtpChallengeId,
        attempt_id: OtpVerificationAttemptId,
        outcome: OtpVerificationOutcome,
        now: UnixSeconds,
        assertion_valid_until: Option<UnixSeconds>,
    ) -> RecordInner {
        // Admission của chính lần gọi này vừa hết TTL trong
        // quan sát: lần thử đã ghi sai fail-closed, khai đúng
        // là xung đột, khai sai là đã ghi.
        if let Some((last_attempt, last_challenge, last_outcome)) = self.state.last_attempt
            && last_attempt == attempt_id
            && last_challenge == challenge_id
        {
            let recorded = match outcome {
                OtpVerificationOutcome::CodeMatched => OtpRecordedOutcome::Verified,
                OtpVerificationOutcome::CodeRejected => OtpRecordedOutcome::Failed,
            };
            if recorded == last_outcome {
                return RecordInner::AlreadyRecorded(last_outcome);
            }
            return RecordInner::Rejected(OtpDefenceError::Conflict);
        }
        let Some(position) = self
            .state
            .challenges
            .iter()
            .position(|challenge| challenge.challenge_id == challenge_id)
        else {
            return RecordInner::Rejected(OtpDefenceError::NotAvailable);
        };
        if self.state.challenges[position]
            .in_flight
            .map(|(attempt, _)| attempt)
            != Some(attempt_id)
        {
            return RecordInner::Rejected(OtpDefenceError::NotAvailable);
        }
        match outcome {
            OtpVerificationOutcome::CodeMatched => {
                let consumed = self.state.challenges.remove(position);
                self.state.last_terminal_challenge_id = Some(consumed.challenge_id);
                self.state.last_attempt = Some((
                    attempt_id,
                    consumed.challenge_id,
                    OtpRecordedOutcome::Verified,
                ));
                RecordInner::Verified {
                    previous_failed_attempts: consumed.failed_attempts,
                    assertion: VerifiedOtpAssertion {
                        account_id: self.state.account_id,
                        purpose: consumed.purpose,
                        email_identity: consumed.email_identity,
                        challenge_id: consumed.challenge_id,
                        observed_at: now,
                        valid_until: assertion_valid_until.expect("checked in record_outcome"),
                    },
                }
            }
            OtpVerificationOutcome::CodeRejected => {
                let challenge = &mut self.state.challenges[position];
                challenge.in_flight = None;
                challenge.failed_attempts += 1;
                let failed_attempts = challenge.failed_attempts;
                self.state.last_attempt =
                    Some((attempt_id, challenge_id, OtpRecordedOutcome::Failed));
                let burned = failed_attempts >= OTP_MAX_FAILED_ATTEMPTS_PER_CHALLENGE;
                let burn = if burned {
                    let burned_challenge = self.state.challenges.remove(position);
                    self.state.last_terminal_challenge_id = Some(burned_challenge.challenge_id);
                    Some(BurnEvent {
                        attempt_id,
                        purpose: burned_challenge.purpose,
                        attempt_expired: false,
                    })
                } else {
                    None
                };
                RecordInner::Failed {
                    failed_attempts,
                    attempts_remaining: OTP_MAX_FAILED_ATTEMPTS_PER_CHALLENGE
                        .saturating_sub(failed_attempts),
                    burned,
                    burn,
                }
            }
        }
    }
}

/// Admission bắt đầu `begun_at` đã hết TTL tại `now` chưa:
/// chỉ khi `now` không trước mốc bắt đầu và khoảng cách đạt
/// TTL hoặc chạm hạn challenge (hạn admission bị cap tại hạn
/// challenge nên admission bắt đầu sát hạn challenge hết hạn
/// cùng challenge, không để challenge hết hạn im lặng né lần
/// sai/đốt); khoảng cách tràn `i64` (mốc bắt đầu cực âm,
/// `now` cực dương) là hết hạn thật, còn `now` trước mốc bắt
/// đầu không bao giờ tính sai. Một định nghĩa cho cả quan
/// sát fail-closed lẫn nhận diện cặp đang bay trước quan sát
/// ở `record_outcome`, nên hai phía không lệch điều kiện.
fn admission_stale(
    now: UnixSeconds,
    begun_at: UnixSeconds,
    challenge_expires_at: UnixSeconds,
) -> bool {
    now >= begun_at
        && (now >= challenge_expires_at
            || now
                .get()
                .checked_sub(begun_at.get())
                .is_none_or(|gap| gap >= OTP_VERIFICATION_ADMISSION_TTL_SECS))
}

/// Hạn admission: `begun_at + 30` nhưng không vượt hạn
/// challenge, kiểm tràn fail-closed về hạn challenge.
fn admission_expiry(begun_at: UnixSeconds, challenge_expires_at: UnixSeconds) -> UnixSeconds {
    begun_at
        .get()
        .checked_add(OTP_VERIFICATION_ADMISSION_TTL_SECS)
        .map_or(challenge_expires_at, |expiry| {
            UnixSeconds::new(expiry).min(challenge_expires_at)
        })
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    fn account() -> AccountId {
        AccountId::from_uuid(Uuid::from_u128(1)).unwrap()
    }

    fn identity(raw: u128) -> EmailIdentityId {
        EmailIdentityId::from_uuid(Uuid::from_u128(raw)).unwrap()
    }

    fn challenge_id(raw: u128) -> OtpChallengeId {
        OtpChallengeId::from_uuid(Uuid::from_u128(raw)).unwrap()
    }

    fn attempt_id(raw: u128) -> OtpVerificationAttemptId {
        OtpVerificationAttemptId::from_uuid(Uuid::from_u128(raw)).unwrap()
    }

    fn at(secs: i64) -> UnixSeconds {
        UnixSeconds::new(secs)
    }

    /// Bóc kết cục đóng trong test cũ: `unwrap` khẳng định
    /// không `Rejected`, `unwrap_err` khẳng định `Rejected`
    /// đúng lỗi và không hiệu ứng quan sát kèm theo (đường có
    /// hiệu ứng kiểm tường minh ở test nhân chứng).
    trait OutcomeExt: Sized {
        type Ok;
        fn unwrap(self) -> Self::Ok;
        fn unwrap_err(self) -> OtpDefenceError;
    }

    impl OutcomeExt for OtpIssueOutcome {
        type Ok = Self;
        fn unwrap(self) -> Self {
            assert!(
                !matches!(self, OtpIssueOutcome::Rejected { .. }),
                "expected issue success"
            );
            self
        }
        fn unwrap_err(self) -> OtpDefenceError {
            match self {
                OtpIssueOutcome::Rejected { error, effects } => {
                    assert!(effects.is_empty(), "unexpected observed effects");
                    error
                }
                _ => panic!("expected issue rejection"),
            }
        }
    }

    impl OutcomeExt for OtpBeginOutcome {
        type Ok = OtpVerificationAdmission;
        fn unwrap(self) -> OtpVerificationAdmission {
            match self {
                OtpBeginOutcome::Admitted { admission, .. } => admission,
                OtpBeginOutcome::Rejected { error, .. } => {
                    panic!("expected admission, got {error:?}")
                }
            }
        }
        fn unwrap_err(self) -> OtpDefenceError {
            match self {
                OtpBeginOutcome::Rejected { error, effects } => {
                    assert!(effects.is_empty(), "unexpected observed effects");
                    error
                }
                OtpBeginOutcome::Admitted { .. } => panic!("expected begin rejection"),
            }
        }
    }

    impl OutcomeExt for OtpRecordOutcome {
        type Ok = Self;
        fn unwrap(self) -> Self {
            assert!(
                !matches!(self, OtpRecordOutcome::Rejected { .. }),
                "expected record success"
            );
            self
        }
        fn unwrap_err(self) -> OtpDefenceError {
            match self {
                OtpRecordOutcome::Rejected { error, effects } => {
                    assert!(effects.is_empty(), "unexpected observed effects");
                    error
                }
                _ => panic!("expected record rejection"),
            }
        }
    }

    fn issued(defence: &mut AccountOtpDefence, raw: u128, purpose: OtpPurpose, now: i64) {
        let outcome = defence
            .issue(challenge_id(raw), purpose, identity(10), at(now))
            .unwrap();
        assert!(matches!(outcome, OtpIssueOutcome::Issued { .. }));
    }

    fn fail_once(
        defence: &mut AccountOtpDefence,
        challenge: u128,
        attempt: u128,
        purpose: OtpPurpose,
        now: i64,
    ) -> OtpRecordOutcome {
        defence
            .begin_verification(
                challenge_id(challenge),
                attempt_id(attempt),
                purpose,
                identity(10),
                at(now),
            )
            .unwrap();
        defence
            .record_outcome(
                challenge_id(challenge),
                attempt_id(attempt),
                OtpVerificationOutcome::CodeRejected,
                at(now),
            )
            .unwrap()
    }

    #[test]
    fn correct_code_consumes_challenge_once_and_binds_assertion() {
        let mut defence = AccountOtpDefence::genesis(account(), at(1_000));
        issued(&mut defence, 100, OtpPurpose::SignIn, 1_000);
        defence
            .begin_verification(
                challenge_id(100),
                attempt_id(200),
                OtpPurpose::SignIn,
                identity(10),
                at(1_010),
            )
            .unwrap();
        let outcome = defence
            .record_outcome(
                challenge_id(100),
                attempt_id(200),
                OtpVerificationOutcome::CodeMatched,
                at(1_011),
            )
            .unwrap();
        let OtpRecordOutcome::Verified { assertion, .. } = outcome else {
            panic!("expected verified");
        };
        assert_eq!(assertion.account_id(), account());
        assert_eq!(assertion.purpose(), OtpPurpose::SignIn);
        assert_eq!(assertion.email_identity(), identity(10));
        assert_eq!(assertion.valid_until(), at(1_011 + 600));
        // Replay challenge đã tiêu thụ: generic, không cấp lại.
        assert_eq!(
            defence
                .begin_verification(
                    challenge_id(100),
                    attempt_id(201),
                    OtpPurpose::SignIn,
                    identity(10),
                    at(1_012),
                )
                .unwrap_err(),
            OtpDefenceError::NotAvailable
        );
    }

    #[test]
    fn fifth_failure_burns_and_reissue_does_not_reset_account_budget() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        for attempt in 0..5_u128 {
            let outcome = fail_once(
                &mut defence,
                100,
                200 + attempt,
                OtpPurpose::SignIn,
                10 + attempt as i64,
            );
            let OtpRecordOutcome::Failed { burned, .. } = outcome else {
                panic!("expected failed");
            };
            assert_eq!(burned, attempt == 4);
        }
        assert_eq!(
            defence
                .begin_verification(
                    challenge_id(100),
                    attempt_id(300),
                    OtpPurpose::SignIn,
                    identity(10),
                    at(20),
                )
                .unwrap_err(),
            OtpDefenceError::NotAvailable
        );
        // Cooldown 60s cùng mục đích chặn xin mã mới ngay.
        assert_eq!(
            defence
                .issue(challenge_id(101), OtpPurpose::SignIn, identity(10), at(59))
                .unwrap_err(),
            OtpDefenceError::ResendCooldown
        );
        issued(&mut defence, 101, OtpPurpose::SignIn, 60);
    }

    #[test]
    fn account_hourly_cap_shared_across_purposes_and_identities() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        // 5 challenge trong một giờ qua các mục đích khác nhau.
        for (index, purpose) in OtpPurpose::ALL.into_iter().enumerate() {
            let outcome = defence
                .issue(
                    challenge_id(100 + index as u128),
                    purpose,
                    identity(10 + index as u128),
                    at(index as i64),
                )
                .unwrap();
            assert!(outcome.effects().is_empty());
        }
        // Challenge thứ 6 trong giờ bị chặn dù mục đích/danh
        // tính khác và đã qua cooldown của mục đích đó.
        assert_eq!(
            defence
                .issue(challenge_id(200), OtpPurpose::SignIn, identity(99), at(61))
                .unwrap_err(),
            OtpDefenceError::IssueLimitReached
        );
        // Đúng mốc cửa sổ trượt nửa mở: lần phát hành đầu rời
        // cửa sổ tại 3600.
        let outcome = defence
            .issue(
                challenge_id(200),
                OtpPurpose::SignIn,
                identity(99),
                at(3_600),
            )
            .unwrap();
        assert!(outcome.effects().is_empty());
    }

    #[test]
    fn new_challenge_supersedes_old_same_purpose_other_identity() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::NewEmailForChange, 0);
        let outcome = defence
            .issue(
                challenge_id(101),
                OtpPurpose::NewEmailForChange,
                identity(11),
                at(60),
            )
            .unwrap();
        let OtpIssueOutcome::Issued {
            superseded_challenge_id,
            ..
        } = outcome
        else {
            panic!("expected issued");
        };
        assert_eq!(superseded_challenge_id, Some(challenge_id(100)));
        // Mã cũ chết ngay, kể cả trình đúng danh tính cũ.
        assert_eq!(
            defence
                .begin_verification(
                    challenge_id(100),
                    attempt_id(200),
                    OtpPurpose::NewEmailForChange,
                    identity(10),
                    at(61),
                )
                .unwrap_err(),
            OtpDefenceError::NotAvailable
        );
    }

    #[test]
    fn purpose_and_identity_transplant_rejected_without_burning_attempt() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::OldEmailForChange, 0);
        for (purpose, identity_raw) in [
            (OtpPurpose::NewEmailForChange, 10),
            (OtpPurpose::OldEmailForChange, 11),
            (OtpPurpose::DefensiveOldEmail, 10),
        ] {
            assert_eq!(
                defence
                    .begin_verification(
                        challenge_id(100),
                        attempt_id(200),
                        purpose,
                        identity(identity_raw),
                        at(10),
                    )
                    .unwrap_err(),
                OtpDefenceError::NotAvailable
            );
        }
        // Không lần thử nào bị đốt bởi trình sai gắn kết.
        let outcome = fail_once(&mut defence, 100, 201, OtpPurpose::OldEmailForChange, 11);
        let OtpRecordOutcome::Failed {
            failed_attempts, ..
        } = outcome
        else {
            panic!("expected failed");
        };
        assert_eq!(failed_attempts, 1);
    }

    #[test]
    fn one_in_flight_admission_and_stale_admission_counts_one_failure() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        defence
            .begin_verification(
                challenge_id(100),
                attempt_id(200),
                OtpPurpose::SignIn,
                identity(10),
                at(10),
            )
            .unwrap();
        // Lần kiểm song song khác bị chặn; retry exact trả lại
        // admission cũ không gia hạn.
        assert_eq!(
            defence
                .begin_verification(
                    challenge_id(100),
                    attempt_id(201),
                    OtpPurpose::SignIn,
                    identity(10),
                    at(11),
                )
                .unwrap_err(),
            OtpDefenceError::VerificationInFlight
        );
        let retry = defence
            .begin_verification(
                challenge_id(100),
                attempt_id(200),
                OtpPurpose::SignIn,
                identity(10),
                at(39),
            )
            .unwrap();
        assert_eq!(retry.admission_expires_at(), at(40));
        // Kết cục muộn khai đúng tại mốc hết TTL không cứu:
        // tính một sai fail-closed, khai khác kết cục đã ghi là
        // xung đột.
        assert_eq!(
            defence
                .record_outcome(
                    challenge_id(100),
                    attempt_id(200),
                    OtpVerificationOutcome::CodeMatched,
                    at(40),
                )
                .unwrap_err(),
            OtpDefenceError::Conflict
        );
        let outcome = fail_once(&mut defence, 100, 202, OtpPurpose::SignIn, 41);
        let OtpRecordOutcome::Failed {
            failed_attempts, ..
        } = outcome
        else {
            panic!("expected failed");
        };
        assert_eq!(failed_attempts, 2);
    }

    #[test]
    fn expired_challenge_rejected_at_exact_expiry() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        assert_eq!(
            defence
                .begin_verification(
                    challenge_id(100),
                    attempt_id(200),
                    OtpPurpose::SignIn,
                    identity(10),
                    at(600),
                )
                .unwrap_err(),
            OtpDefenceError::NotAvailable
        );
    }

    #[test]
    fn exact_issue_retry_idempotent_conflicting_reuse_rejected() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        let generation = defence.generation();
        let outcome = defence
            .issue(challenge_id(100), OtpPurpose::SignIn, identity(10), at(10))
            .unwrap();
        assert!(matches!(outcome, OtpIssueOutcome::AlreadyIssued { .. }));
        assert_eq!(defence.generation(), generation);
        assert_eq!(
            defence
                .issue(
                    challenge_id(100),
                    OtpPurpose::AccountCreation,
                    identity(10),
                    at(11),
                )
                .unwrap_err(),
            OtpDefenceError::Conflict
        );
    }

    #[test]
    fn clock_rollback_rejected() {
        let mut defence = AccountOtpDefence::genesis(account(), at(100));
        assert_eq!(
            defence
                .issue(challenge_id(100), OtpPurpose::SignIn, identity(10), at(99))
                .unwrap_err(),
            OtpDefenceError::ClockRollback
        );
    }

    #[test]
    fn rehydrate_round_trip_and_invariants_fail_closed() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        let record = defence.to_record();
        let rebuilt = AccountOtpDefence::rehydrate(record.clone(), account()).unwrap();
        assert_eq!(rebuilt.to_record(), record);
        let other = AccountId::from_uuid(Uuid::from_u128(2)).unwrap();
        assert_eq!(
            AccountOtpDefence::rehydrate(record.clone(), other).unwrap_err(),
            OtpDefenceError::SnapshotMismatch
        );
        let mut broken = record.clone();
        broken.challenges[0].failed_attempts = OTP_MAX_FAILED_ATTEMPTS_PER_CHALLENGE;
        assert_eq!(
            AccountOtpDefence::rehydrate(broken, account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
        let mut broken = record.clone();
        broken.challenges[0].expires_at = at(601);
        assert_eq!(
            AccountOtpDefence::rehydrate(broken, account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
        let mut broken = record;
        broken.generation = 0;
        assert_eq!(
            AccountOtpDefence::rehydrate(broken, account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
    }

    #[test]
    fn downgrade_matrix_otp_and_passkey_never_replace_primary() {
        use AuthenticationDecision::{Allowed, DeferToSensitiveMatrix, Denied};
        use AuthenticationGoal::*;
        use PresentedAuthentication::*;
        // OTP chỉ đủ mức thấp.
        assert_eq!(
            authentication_decision(LowAssuranceSignIn, OtpOnly, true),
            Allowed
        );
        for goal in [
            DefensiveCancelOrLock,
            EnrollPasskey,
            RemovePasskey,
            SensitiveAction,
        ] {
            assert_eq!(authentication_decision(goal, OtpOnly, true), Denied);
        }
        // Passkey không thay máy chính.
        assert_eq!(
            authentication_decision(LowAssuranceSignIn, PasskeyOnly, true),
            Allowed
        );
        for goal in [
            DefensiveCancelOrLock,
            EnrollPasskey,
            RemovePasskey,
            SensitiveAction,
        ] {
            assert_eq!(authentication_decision(goal, PasskeyOnly, true), Denied);
        }
        // OTP thay passkey ở phòng thủ bị từ chối; cặp đủ khi
        // tài khoản thật có passkey hoạt động.
        assert_eq!(
            authentication_decision(DefensiveCancelOrLock, OtpAndFreshPasskey, true),
            Allowed
        );
        assert_eq!(
            authentication_decision(DefensiveCancelOrLock, OtpAndFreshPasskey, false),
            Denied
        );
        assert_eq!(
            authentication_decision(SensitiveAction, OtpAndFreshPasskey, true),
            Denied
        );
        assert_eq!(
            authentication_decision(EnrollPasskey, PrimaryDeviceReauth, false),
            Allowed
        );
        assert_eq!(
            authentication_decision(SensitiveAction, TrustedSecondaryDeviceReauth, true),
            DeferToSensitiveMatrix
        );
        for goal in [
            LowAssuranceSignIn,
            DefensiveCancelOrLock,
            EnrollPasskey,
            RemovePasskey,
            SensitiveAction,
        ] {
            assert_eq!(authentication_decision(goal, Unknown, true), Denied);
        }
    }

    fn defensive_otp_assertion(defence: &mut AccountOtpDefence, now: i64) -> VerifiedOtpAssertion {
        issued(defence, 100, OtpPurpose::DefensiveOldEmail, now);
        defence
            .begin_verification(
                challenge_id(100),
                attempt_id(200),
                OtpPurpose::DefensiveOldEmail,
                identity(10),
                at(now + 1),
            )
            .unwrap();
        let outcome = defence
            .record_outcome(
                challenge_id(100),
                attempt_id(200),
                OtpVerificationOutcome::CodeMatched,
                at(now + 2),
            )
            .unwrap();
        let OtpRecordOutcome::Verified { assertion, .. } = outcome else {
            panic!("expected verified");
        };
        assertion
    }

    fn passkey_assertion(
        purpose: PasskeyProofPurpose,
        user_verified: bool,
        observed_at: i64,
        valid_until: i64,
    ) -> VerifiedPasskeyAssertion {
        VerifiedPasskeyAssertion::from_server_verification(
            account(),
            PasskeyId::from_uuid(Uuid::from_u128(50)).unwrap(),
            purpose,
            user_verified,
            at(observed_at),
            at(valid_until),
        )
    }

    #[test]
    fn defensive_pair_requires_both_fresh_uv_and_exact_binding() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        let otp = defensive_otp_assertion(&mut defence, 0);
        let pair = verify_defensive_otp_passkey_pair(
            otp,
            passkey_assertion(PasskeyProofPurpose::DefensiveAccountAction, true, 2, 302),
            account(),
            identity(10),
            DefensiveGoal::LockAccount,
            at(10),
        )
        .unwrap();
        assert_eq!(pair.account_id(), account());
        assert_eq!(pair.email_identity(), identity(10));

        // Thiếu user-verified: từ chối generic.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        let otp = defensive_otp_assertion(&mut defence, 0);
        assert_eq!(
            verify_defensive_otp_passkey_pair(
                otp,
                passkey_assertion(PasskeyProofPurpose::DefensiveAccountAction, false, 2, 302),
                account(),
                identity(10),
                DefensiveGoal::LockAccount,
                at(10),
            )
            .unwrap_err(),
            OtpDefenceError::NotAvailable
        );
        // Passkey mục đích đăng nhập không thay phòng thủ.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        let otp = defensive_otp_assertion(&mut defence, 0);
        assert_eq!(
            verify_defensive_otp_passkey_pair(
                otp,
                passkey_assertion(PasskeyProofPurpose::SignIn, true, 2, 302),
                account(),
                identity(10),
                DefensiveGoal::LockAccount,
                at(10),
            )
            .unwrap_err(),
            OtpDefenceError::NotAvailable
        );
        // Cửa sổ passkey quá 300 giây: từ chối dù chưa hết hạn.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        let otp = defensive_otp_assertion(&mut defence, 0);
        assert_eq!(
            verify_defensive_otp_passkey_pair(
                otp,
                passkey_assertion(PasskeyProofPurpose::DefensiveAccountAction, true, 2, 303),
                account(),
                identity(10),
                DefensiveGoal::LockAccount,
                at(10),
            )
            .unwrap_err(),
            OtpDefenceError::NotAvailable
        );
        // Sai danh tính email hiện tại: từ chối.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        let otp = defensive_otp_assertion(&mut defence, 0);
        assert_eq!(
            verify_defensive_otp_passkey_pair(
                otp,
                passkey_assertion(PasskeyProofPurpose::DefensiveAccountAction, true, 2, 302),
                account(),
                identity(11),
                DefensiveGoal::LockAccount,
                at(10),
            )
            .unwrap_err(),
            OtpDefenceError::NotAvailable
        );
    }

    fn burn_pair(
        attempt: u128,
        purpose: OtpPurpose,
        suppressed: u32,
        attempt_expired: bool,
    ) -> Vec<OtpDefenceEffect> {
        vec![
            OtpDefenceEffect::RecordAudit {
                attempt_id: attempt_id(attempt),
                kind: OtpAuditKind::ChallengeBurned {
                    purpose,
                    suppressed_burns_since_last_witness: suppressed,
                    attempt_expired,
                },
            },
            OtpDefenceEffect::NotifyOtpChallengeBurned {
                attempt_id: attempt_id(attempt),
                purpose,
                suppressed_burns_since_last_witness: suppressed,
            },
        ]
    }

    /// Phát hành + sai đủ 5 lần tại `now`, trả hiệu ứng lần
    /// ghi thứ 5. Attempt dùng `attempt_base..attempt_base+5`.
    fn burn_now(
        defence: &mut AccountOtpDefence,
        challenge: u128,
        attempt_base: u128,
        purpose: OtpPurpose,
        now: i64,
    ) -> Vec<OtpDefenceEffect> {
        let outcome = defence.issue(challenge_id(challenge), purpose, identity(10), at(now));
        assert!(matches!(outcome, OtpIssueOutcome::Issued { .. }));
        assert!(outcome.effects().is_empty());
        let mut effects = Vec::new();
        for offset in 0..5_u128 {
            let begin = defence.begin_verification(
                challenge_id(challenge),
                attempt_id(attempt_base + offset),
                purpose,
                identity(10),
                at(now),
            );
            assert!(begin.effects().is_empty());
            begin.unwrap();
            let outcome = defence.record_outcome(
                challenge_id(challenge),
                attempt_id(attempt_base + offset),
                OtpVerificationOutcome::CodeRejected,
                at(now),
            );
            if offset < 4 {
                assert!(outcome.effects().is_empty(), "fail 1-4 must be silent");
                assert!(matches!(outcome, OtpRecordOutcome::Failed { .. }));
            } else {
                let OtpRecordOutcome::Failed {
                    effects: burn_effects,
                    ..
                } = outcome
                else {
                    panic!("expected failed");
                };
                effects = burn_effects;
            }
        }
        effects
    }

    #[test]
    fn witness_first_burn_pair_exact_and_silent_paths() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        // Phát hành, sai 1-4: không hiệu ứng (kiểm trong
        // burn_now). Đốt lần 5: cặp audit -> thông báo exact.
        let effects = burn_now(&mut defence, 100, 200, OtpPurpose::SignIn, 10);
        assert_eq!(effects, burn_pair(204, OtpPurpose::SignIn, 0, false));
        let record = defence.to_record();
        assert_eq!(record.last_burn_witness_at, Some(at(10)));
        assert_eq!(record.suppressed_burns, 0);
        // Thử lại exact lần ghi đốt: không phát lại cặp.
        let generation = defence.generation();
        let retry = defence.record_outcome(
            challenge_id(100),
            attempt_id(204),
            OtpVerificationOutcome::CodeRejected,
            at(11),
        );
        assert!(matches!(
            retry,
            OtpRecordOutcome::AlreadyRecorded {
                outcome: OtpRecordedOutcome::Failed,
                ..
            }
        ));
        assert!(retry.effects().is_empty());
        assert_eq!(defence.generation(), generation);
    }

    #[test]
    fn witness_silent_expiry_replace_cooldown_cap_and_zero_fail_success() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        // Cooldown + thay thế: không hiệu ứng.
        let rejected = defence.issue(challenge_id(101), OtpPurpose::SignIn, identity(10), at(59));
        assert!(matches!(
            rejected,
            OtpIssueOutcome::Rejected {
                error: OtpDefenceError::ResendCooldown,
                ..
            }
        ));
        assert!(rejected.effects().is_empty());
        let replaced = defence.issue(challenge_id(101), OtpPurpose::SignIn, identity(11), at(60));
        assert!(matches!(replaced, OtpIssueOutcome::Issued { .. }));
        assert!(replaced.effects().is_empty());
        // Đúng khi chưa sai lần nào: không audit.
        defence
            .begin_verification(
                challenge_id(101),
                attempt_id(200),
                OtpPurpose::SignIn,
                identity(11),
                at(61),
            )
            .unwrap();
        let verified = defence.record_outcome(
            challenge_id(101),
            attempt_id(200),
            OtpVerificationOutcome::CodeMatched,
            at(62),
        );
        assert!(matches!(verified, OtpRecordOutcome::Verified { .. }));
        assert!(verified.effects().is_empty());
        // Hết hạn challenge quan sát qua phát hành khác: im lặng.
        issued(&mut defence, 102, OtpPurpose::AccountCreation, 100);
        let observed = defence.issue(
            challenge_id(103),
            OtpPurpose::OldEmailForChange,
            identity(10),
            at(700),
        );
        assert!(matches!(observed, OtpIssueOutcome::Issued { .. }));
        assert!(observed.effects().is_empty());
        assert_eq!(defence.to_record().last_burn_witness_at, None);
        // Trần 5 challenge/giờ: từ chối im lặng.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        for (index, purpose) in OtpPurpose::ALL.into_iter().enumerate() {
            issued(&mut defence, 100 + index as u128, purpose, index as i64);
        }
        let capped = defence.issue(challenge_id(200), OtpPurpose::SignIn, identity(10), at(61));
        assert!(matches!(
            capped,
            OtpIssueOutcome::Rejected {
                error: OtpDefenceError::IssueLimitReached,
                ..
            }
        ));
        assert!(capped.effects().is_empty());
    }

    #[test]
    fn witness_verified_after_one_and_four_failures_audit_no_notify() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        for (challenge, attempt_base, purpose, failures, base) in [
            (100_u128, 200_u128, OtpPurpose::SignIn, 1_u32, 0_i64),
            (101, 210, OtpPurpose::AccountCreation, 4, 10),
        ] {
            issued(&mut defence, challenge, purpose, base);
            for offset in 0..u128::from(failures) {
                assert!(
                    fail_once(
                        &mut defence,
                        challenge,
                        attempt_base + offset,
                        purpose,
                        base + 1,
                    )
                    .effects()
                    .is_empty()
                );
            }
            defence
                .begin_verification(
                    challenge_id(challenge),
                    attempt_id(attempt_base + 9),
                    purpose,
                    identity(10),
                    at(base + 2),
                )
                .unwrap();
            let outcome = defence.record_outcome(
                challenge_id(challenge),
                attempt_id(attempt_base + 9),
                OtpVerificationOutcome::CodeMatched,
                at(base + 3),
            );
            assert_eq!(
                outcome.effects(),
                [OtpDefenceEffect::RecordAudit {
                    attempt_id: attempt_id(attempt_base + 9),
                    kind: OtpAuditKind::VerifiedAfterFailures {
                        purpose,
                        previous_failed_attempts: failures,
                    },
                }]
                .as_slice()
            );
            assert!(matches!(outcome, OtpRecordOutcome::Verified { .. }));
        }
        assert_eq!(defence.to_record().last_burn_witness_at, None);
    }

    #[test]
    fn witness_window_half_open_suppressed_payload_reset_success_no_reset() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        // Witness tại 100.
        assert_eq!(
            burn_now(&mut defence, 100, 200, OtpPurpose::SignIn, 100),
            burn_pair(204, OtpPurpose::SignIn, 0, false)
        );
        // Trong cửa sổ: đốt nén, không hiệu ứng.
        assert!(burn_now(&mut defence, 101, 210, OtpPurpose::AccountCreation, 200).is_empty());
        assert_eq!(defence.to_record().suppressed_burns, 1);
        // Thành công sau sai không reset cửa sổ/bộ đếm.
        issued(&mut defence, 102, OtpPurpose::OldEmailForChange, 300);
        assert!(
            fail_once(&mut defence, 102, 220, OtpPurpose::OldEmailForChange, 300)
                .effects()
                .is_empty()
        );
        defence
            .begin_verification(
                challenge_id(102),
                attempt_id(221),
                OtpPurpose::OldEmailForChange,
                identity(10),
                at(300),
            )
            .unwrap();
        let outcome = defence
            .record_outcome(
                challenge_id(102),
                attempt_id(221),
                OtpVerificationOutcome::CodeMatched,
                at(300),
            )
            .unwrap();
        assert_eq!(
            outcome.effects(),
            [OtpDefenceEffect::RecordAudit {
                attempt_id: attempt_id(221),
                kind: OtpAuditKind::VerifiedAfterFailures {
                    purpose: OtpPurpose::OldEmailForChange,
                    previous_failed_attempts: 1,
                },
            }]
            .as_slice()
        );
        assert_eq!(defence.to_record().suppressed_burns, 1);
        assert_eq!(defence.to_record().last_burn_witness_at, Some(at(100)));
        // Đúng witness + 86_399: vẫn nén.
        assert!(
            burn_now(
                &mut defence,
                103,
                230,
                OtpPurpose::NewEmailForChange,
                100 + 86_399,
            )
            .is_empty()
        );
        assert_eq!(defence.to_record().suppressed_burns, 2);
        // Đúng witness + 86_400: witness mới, payload báo 2
        // lần nén rồi reset.
        assert_eq!(
            burn_now(
                &mut defence,
                104,
                240,
                OtpPurpose::DefensiveOldEmail,
                100 + 86_400,
            ),
            burn_pair(244, OtpPurpose::DefensiveOldEmail, 2, false)
        );
        let record = defence.to_record();
        assert_eq!(record.suppressed_burns, 0);
        assert_eq!(record.last_burn_witness_at, Some(at(100 + 86_400)));
    }

    /// Challenge 100 (SignIn) sai 4 lần, admission lần 5 bắt
    /// đầu tại 10 hết TTL tại 40 chưa quan sát; challenge 101
    /// (AccountCreation) còn sống để quan sát qua đường khác.
    fn pending_expired_burn() -> AccountOtpDefence {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        issued(&mut defence, 101, OtpPurpose::AccountCreation, 1);
        for offset in 0..4_u128 {
            assert!(
                fail_once(&mut defence, 100, 200 + offset, OtpPurpose::SignIn, 2)
                    .effects()
                    .is_empty()
            );
        }
        defence
            .begin_verification(
                challenge_id(100),
                attempt_id(204),
                OtpPurpose::SignIn,
                identity(10),
                at(10),
            )
            .unwrap();
        defence
    }

    #[test]
    fn witness_expired_admission_burn_observed_via_issue_begin_record_and_errors() {
        let pair = burn_pair(204, OtpPurpose::SignIn, 0, true);
        // Qua issue challenge khác; quan sát lần hai im lặng.
        let mut defence = pending_expired_burn();
        let generation = defence.generation();
        let outcome = defence.issue(
            challenge_id(102),
            OtpPurpose::OldEmailForChange,
            identity(10),
            at(40),
        );
        assert!(matches!(outcome, OtpIssueOutcome::Issued { .. }));
        assert_eq!(outcome.effects(), pair.as_slice());
        assert_eq!(defence.generation(), generation + 1);
        let again = defence.issue(
            challenge_id(103),
            OtpPurpose::NewEmailForChange,
            identity(10),
            at(41),
        );
        assert!(again.effects().is_empty());
        // Qua begin challenge khác.
        let mut defence = pending_expired_burn();
        let outcome = defence.begin_verification(
            challenge_id(101),
            attempt_id(300),
            OtpPurpose::AccountCreation,
            identity(10),
            at(40),
        );
        assert!(matches!(outcome, OtpBeginOutcome::Admitted { .. }));
        assert_eq!(outcome.effects(), pair.as_slice());
        // Qua record đúng challenge khác (0 sai: chỉ cặp đốt).
        let mut defence = pending_expired_burn();
        defence
            .begin_verification(
                challenge_id(101),
                attempt_id(300),
                OtpPurpose::AccountCreation,
                identity(10),
                at(20),
            )
            .unwrap();
        let outcome = defence.record_outcome(
            challenge_id(101),
            attempt_id(300),
            OtpVerificationOutcome::CodeMatched,
            at(40),
        );
        assert!(matches!(outcome, OtpRecordOutcome::Verified { .. }));
        assert_eq!(outcome.effects(), pair.as_slice());
        // Qua đường lỗi cooldown: cặp vẫn phát đúng một lần,
        // generation tăng một, thử lại lỗi im lặng không tăng.
        let mut defence = pending_expired_burn();
        let generation = defence.generation();
        let outcome = defence.issue(challenge_id(102), OtpPurpose::SignIn, identity(10), at(40));
        assert!(matches!(
            outcome,
            OtpIssueOutcome::Rejected {
                error: OtpDefenceError::ResendCooldown,
                ..
            }
        ));
        assert_eq!(outcome.effects(), pair.as_slice());
        assert_eq!(defence.generation(), generation + 1);
        let retry = defence.issue(challenge_id(102), OtpPurpose::SignIn, identity(10), at(41));
        assert!(matches!(retry, OtpIssueOutcome::Rejected { .. }));
        assert!(retry.effects().is_empty());
        assert_eq!(defence.generation(), generation + 1);
        // Qua đường lỗi begin sai mục đích.
        let mut defence = pending_expired_burn();
        let outcome = defence.begin_verification(
            challenge_id(101),
            attempt_id(300),
            OtpPurpose::SignIn,
            identity(10),
            at(40),
        );
        assert!(matches!(
            outcome,
            OtpBeginOutcome::Rejected {
                error: OtpDefenceError::NotAvailable,
                ..
            }
        ));
        assert_eq!(outcome.effects(), pair.as_slice());
        // Ghi muộn khai đúng cho chính admission hết TTL: xung
        // đột + cặp đốt hết TTL; khai sai: đã ghi + cặp.
        let mut defence = pending_expired_burn();
        let outcome = defence.record_outcome(
            challenge_id(100),
            attempt_id(204),
            OtpVerificationOutcome::CodeMatched,
            at(40),
        );
        assert!(matches!(
            outcome,
            OtpRecordOutcome::Rejected {
                error: OtpDefenceError::Conflict,
                ..
            }
        ));
        assert_eq!(outcome.effects(), pair.as_slice());
        let mut defence = pending_expired_burn();
        let outcome = defence.record_outcome(
            challenge_id(100),
            attempt_id(204),
            OtpVerificationOutcome::CodeRejected,
            at(40),
        );
        assert!(matches!(
            outcome,
            OtpRecordOutcome::AlreadyRecorded {
                outcome: OtpRecordedOutcome::Failed,
                ..
            }
        ));
        assert_eq!(outcome.effects(), pair.as_slice());
    }

    #[test]
    fn witness_multi_burn_all_order_one_pair_rest_suppressed_generation_once() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        // Phát hành ngược thứ tự ALL, mỗi challenge sai 4 +
        // admission lần 5 hết TTL trước mốc quan sát.
        for (index, purpose) in OtpPurpose::ALL.into_iter().rev().enumerate() {
            issued(&mut defence, 100 + index as u128, purpose, index as i64);
        }
        for (index, purpose) in OtpPurpose::ALL.into_iter().rev().enumerate() {
            for offset in 0..4_u128 {
                assert!(
                    fail_once(
                        &mut defence,
                        100 + index as u128,
                        200 + index as u128 * 10 + offset,
                        purpose,
                        10,
                    )
                    .effects()
                    .is_empty()
                );
            }
        }
        for (index, purpose) in OtpPurpose::ALL.into_iter().rev().enumerate() {
            defence
                .begin_verification(
                    challenge_id(100 + index as u128),
                    attempt_id(204 + index as u128 * 10),
                    purpose,
                    identity(10),
                    at(20),
                )
                .unwrap();
        }
        let generation = defence.generation();
        // Quan sát tại 100 qua issue chạm trần giờ: cả 5 đốt,
        // chỉ SignIn (đầu ALL, attempt 244) phát cặp, 4 còn
        // lại nén, generation tăng đúng một kể cả đường lỗi.
        let outcome = defence.issue(challenge_id(200), OtpPurpose::SignIn, identity(10), at(100));
        assert!(matches!(
            outcome,
            OtpIssueOutcome::Rejected {
                error: OtpDefenceError::IssueLimitReached,
                ..
            }
        ));
        assert_eq!(
            outcome.effects(),
            burn_pair(244, OtpPurpose::SignIn, 0, true).as_slice()
        );
        assert_eq!(defence.generation(), generation + 1);
        let record = defence.to_record();
        assert_eq!(record.suppressed_burns, 4);
        assert_eq!(record.last_burn_witness_at, Some(at(100)));
        assert!(record.challenges.is_empty());
    }

    #[test]
    fn witness_own_burn_sorted_with_observed_burn_by_all_order() {
        // Đốt quan sát AccountCreation + đốt chính SignIn
        // trong một lần record: SignIn đầu ALL phát cặp
        // (attempt_expired false), lần kia nén.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        issued(&mut defence, 101, OtpPurpose::AccountCreation, 1);
        for offset in 0..4_u128 {
            assert!(
                fail_once(&mut defence, 100, 200 + offset, OtpPurpose::SignIn, 2)
                    .effects()
                    .is_empty()
            );
            assert!(
                fail_once(
                    &mut defence,
                    101,
                    210 + offset,
                    OtpPurpose::AccountCreation,
                    2,
                )
                .effects()
                .is_empty()
            );
        }
        defence
            .begin_verification(
                challenge_id(101),
                attempt_id(214),
                OtpPurpose::AccountCreation,
                identity(10),
                at(10),
            )
            .unwrap();
        defence
            .begin_verification(
                challenge_id(100),
                attempt_id(204),
                OtpPurpose::SignIn,
                identity(10),
                at(20),
            )
            .unwrap();
        let generation = defence.generation();
        let outcome = defence.record_outcome(
            challenge_id(100),
            attempt_id(204),
            OtpVerificationOutcome::CodeRejected,
            at(40),
        );
        assert!(matches!(
            outcome,
            OtpRecordOutcome::Failed { burned: true, .. }
        ));
        assert_eq!(
            outcome.effects(),
            burn_pair(204, OtpPurpose::SignIn, 0, false).as_slice()
        );
        assert_eq!(defence.generation(), generation + 1);
        assert_eq!(defence.to_record().suppressed_burns, 1);
    }

    #[test]
    fn witness_exact_retry_three_paths_carry_observed_effects_once() {
        let pair = burn_pair(204, OtpPurpose::SignIn, 0, true);
        // Issue exact-retry: AlreadyIssued + cặp quan sát, lần
        // hai im lặng, không gia hạn, generation không tăng.
        let mut defence = pending_expired_burn();
        let outcome = defence.issue(
            challenge_id(101),
            OtpPurpose::AccountCreation,
            identity(10),
            at(40),
        );
        let OtpIssueOutcome::AlreadyIssued {
            expires_at,
            effects,
            ..
        } = outcome
        else {
            panic!("expected AlreadyIssued");
        };
        assert_eq!(expires_at, at(601));
        assert_eq!(effects, pair);
        let generation = defence.generation();
        let retry = defence.issue(
            challenge_id(101),
            OtpPurpose::AccountCreation,
            identity(10),
            at(41),
        );
        assert!(retry.effects().is_empty());
        assert_eq!(defence.generation(), generation);
        // Begin exact-retry: admission cũ + cặp quan sát.
        let mut defence = pending_expired_burn();
        defence
            .begin_verification(
                challenge_id(101),
                attempt_id(300),
                OtpPurpose::AccountCreation,
                identity(10),
                at(20),
            )
            .unwrap();
        let outcome = defence.begin_verification(
            challenge_id(101),
            attempt_id(300),
            OtpPurpose::AccountCreation,
            identity(10),
            at(40),
        );
        let OtpBeginOutcome::Admitted { admission, effects } = outcome else {
            panic!("expected Admitted");
        };
        assert_eq!(admission.admission_expires_at(), at(50));
        assert_eq!(effects, pair);
        let generation = defence.generation();
        let retry = defence.begin_verification(
            challenge_id(101),
            attempt_id(300),
            OtpPurpose::AccountCreation,
            identity(10),
            at(41),
        );
        assert!(retry.effects().is_empty());
        assert_eq!(defence.generation(), generation);
        // Record exact-retry: AlreadyRecorded + cặp quan sát,
        // không đếm đôi sai của challenge 101.
        let mut defence = pending_expired_burn();
        assert!(
            fail_once(&mut defence, 101, 300, OtpPurpose::AccountCreation, 20)
                .effects()
                .is_empty()
        );
        let outcome = defence.record_outcome(
            challenge_id(101),
            attempt_id(300),
            OtpVerificationOutcome::CodeRejected,
            at(40),
        );
        assert!(matches!(
            outcome,
            OtpRecordOutcome::AlreadyRecorded {
                outcome: OtpRecordedOutcome::Failed,
                ..
            }
        ));
        assert_eq!(outcome.effects(), pair.as_slice());
        let generation = defence.generation();
        // Lần thử lại thứ hai là A-B-A ngoài slot lần thử cuối
        // (quan sát đã ghi đè slot): domain trả generic không
        // hiệu ứng/không đếm đôi, kết cục đã ghi do sổ khử
        // trùng lặp vĩnh viễn tầng gọi trả.
        let retry = defence.record_outcome(
            challenge_id(101),
            attempt_id(300),
            OtpVerificationOutcome::CodeRejected,
            at(41),
        );
        assert!(matches!(
            retry,
            OtpRecordOutcome::Rejected {
                error: OtpDefenceError::NotAvailable,
                ..
            }
        ));
        assert!(retry.effects().is_empty());
        assert_eq!(defence.generation(), generation);
        assert_eq!(defence.to_record().challenges[0].failed_attempts, 1);
        // Record exact-retry khác kết cục: xung đột + cặp.
        let mut defence = pending_expired_burn();
        assert!(
            fail_once(&mut defence, 101, 300, OtpPurpose::AccountCreation, 20)
                .effects()
                .is_empty()
        );
        let outcome = defence.record_outcome(
            challenge_id(101),
            attempt_id(300),
            OtpVerificationOutcome::CodeMatched,
            at(40),
        );
        assert!(matches!(
            outcome,
            OtpRecordOutcome::Rejected {
                error: OtpDefenceError::Conflict,
                ..
            }
        ));
        assert_eq!(outcome.effects(), pair.as_slice());
    }

    #[test]
    fn witness_verified_audit_after_observed_burn_pair_order() {
        let mut defence = pending_expired_burn();
        assert!(
            fail_once(&mut defence, 101, 300, OtpPurpose::AccountCreation, 20)
                .effects()
                .is_empty()
        );
        defence
            .begin_verification(
                challenge_id(101),
                attempt_id(301),
                OtpPurpose::AccountCreation,
                identity(10),
                at(21),
            )
            .unwrap();
        let outcome = defence.record_outcome(
            challenge_id(101),
            attempt_id(301),
            OtpVerificationOutcome::CodeMatched,
            at(40),
        );
        let mut expected = burn_pair(204, OtpPurpose::SignIn, 0, true);
        expected.push(OtpDefenceEffect::RecordAudit {
            attempt_id: attempt_id(301),
            kind: OtpAuditKind::VerifiedAfterFailures {
                purpose: OtpPurpose::AccountCreation,
                previous_failed_attempts: 1,
            },
        });
        assert_eq!(outcome.effects(), expected.as_slice());
    }

    #[test]
    fn witness_rehydrate_invariants_roundtrip_and_saturating_suppressed() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        burn_now(&mut defence, 100, 200, OtpPurpose::SignIn, 10);
        burn_now(&mut defence, 101, 210, OtpPurpose::AccountCreation, 20);
        let record = defence.to_record();
        assert_eq!(record.suppressed_burns, 1);
        let rebuilt = AccountOtpDefence::rehydrate(record.clone(), account()).unwrap();
        assert_eq!(rebuilt.to_record(), record);
        // Mốc witness sau sự kiện cuối.
        let mut broken = record.clone();
        broken.last_burn_witness_at = Some(at(21));
        assert_eq!(
            AccountOtpDefence::rehydrate(broken, account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
        // Bộ đếm nén không witness.
        let mut broken = record.clone();
        broken.last_burn_witness_at = None;
        assert_eq!(
            AccountOtpDefence::rehydrate(broken, account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
        // Genesis generation 1 mang trường witness/nén.
        let genesis = AccountOtpDefence::genesis(account(), at(5)).to_record();
        let mut broken = genesis.clone();
        broken.last_burn_witness_at = Some(at(5));
        assert_eq!(
            AccountOtpDefence::rehydrate(broken, account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
        let mut broken = genesis;
        broken.last_burn_witness_at = Some(at(5));
        broken.suppressed_burns = 1;
        assert_eq!(
            AccountOtpDefence::rehydrate(broken, account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
        // Witness/nén chế không lần đốt thật: generation 2,
        // witness + nén 999_999 nhưng terminal/attempt đều
        // `None` là không tới được.
        let mut crafted = AccountOtpDefence::genesis(account(), at(999_999)).to_record();
        crafted.generation = 2;
        crafted.last_burn_witness_at = Some(at(999_999));
        crafted.suppressed_burns = 999_999;
        assert_eq!(crafted.last_terminal_challenge_id, None);
        assert_eq!(crafted.last_attempt_id, None);
        assert_eq!(
            AccountOtpDefence::rehydrate(crafted, account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
        // Thiếu từng trục trên bản ghi thật có witness + nén:
        // terminal, rồi bộ ba attempt (từng trường và cả bộ).
        assert!(record.last_terminal_challenge_id.is_some());
        assert!(record.last_attempt_id.is_some());
        assert!(record.last_attempt_challenge_id.is_some());
        assert!(record.last_attempt_outcome.is_some());
        let mut broken = record.clone();
        broken.last_terminal_challenge_id = None;
        assert_eq!(
            AccountOtpDefence::rehydrate(broken, account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
        let mut broken = record.clone();
        broken.last_attempt_id = None;
        broken.last_attempt_challenge_id = None;
        broken.last_attempt_outcome = None;
        assert_eq!(
            AccountOtpDefence::rehydrate(broken, account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
        for clear in 0..3 {
            let mut broken = record.clone();
            match clear {
                0 => broken.last_attempt_id = None,
                1 => broken.last_attempt_challenge_id = None,
                _ => broken.last_attempt_outcome = None,
            }
            assert_eq!(
                AccountOtpDefence::rehydrate(broken, account()).unwrap_err(),
                OtpDefenceError::InvalidRecord
            );
        }
        // Witness không nén và nén kèm witness đều đòi đủ trục.
        let mut broken = record.clone();
        broken.suppressed_burns = 0;
        broken.last_terminal_challenge_id = None;
        assert_eq!(
            AccountOtpDefence::rehydrate(broken, account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
        let mut broken = record.clone();
        broken.last_attempt_id = None;
        broken.last_attempt_challenge_id = None;
        broken.last_attempt_outcome = None;
        broken.suppressed_burns = 999_999;
        assert_eq!(
            AccountOtpDefence::rehydrate(broken, account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
        // Nén bão hòa tại u32::MAX ở generation thật của bản
        // ghi này (23) là chế: sàn khả thi là
        // `6 * u32::MAX + 8`, thấp hơn bị từ chối. Đúng sàn
        // thì dựng lại được, payload witness kế tiếp báo đúng
        // MAX rồi reset.
        assert_eq!(record.generation, 23);
        let mut saturated = record;
        saturated.suppressed_burns = u32::MAX;
        assert_eq!(
            AccountOtpDefence::rehydrate(saturated.clone(), account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
        saturated.generation = 6 * u64::from(u32::MAX) + 8;
        let mut defence = AccountOtpDefence::rehydrate(saturated, account()).unwrap();
        assert!(burn_now(&mut defence, 102, 220, OtpPurpose::OldEmailForChange, 30).is_empty());
        assert_eq!(defence.to_record().suppressed_burns, u32::MAX);
        assert_eq!(
            burn_now(
                &mut defence,
                103,
                230,
                OtpPurpose::NewEmailForChange,
                10 + 86_400,
            ),
            burn_pair(234, OtpPurpose::NewEmailForChange, u32::MAX, false)
        );
        assert_eq!(defence.to_record().suppressed_burns, 0);
    }

    /// Mở 5 admission nối tiếp cách nhau đúng TTL admission:
    /// mỗi lần mở kèm quan sát admission trước hết TTL tính
    /// một sai, kết thúc ở sai 4 + admission thứ 5 đang bay
    /// bằng đúng 5 lần gọi mutate.
    fn piggyback_to_failed4(
        defence: &mut AccountOtpDefence,
        challenge: u128,
        attempt_base: u128,
        purpose: OtpPurpose,
        start: i64,
    ) {
        for offset in 0..5_i64 {
            let outcome = defence.begin_verification(
                challenge_id(challenge),
                attempt_id(attempt_base + offset as u128),
                purpose,
                identity(10),
                at(start + offset * OTP_VERIFICATION_ADMISSION_TTL_SECS),
            );
            assert!(outcome.effects().is_empty());
            outcome.unwrap();
        }
    }

    /// Bản ghi thật ở đúng sàn generation dựng lại roundtrip,
    /// hạ một generation là chế không tới được.
    fn assert_generation_floor(record: &AccountOtpDefenceRecord, floor: u64) {
        assert_eq!(record.generation, floor);
        let rebuilt = AccountOtpDefence::rehydrate(record.clone(), account()).unwrap();
        assert_eq!(rebuilt.to_record(), record.clone());
        let mut broken = record.clone();
        broken.generation = floor - 1;
        assert_eq!(
            AccountOtpDefence::rehydrate(broken, account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
    }

    /// Bản ghi tự sinh ở mọi đường phải dựng lại roundtrip
    /// exact (không tự reject chính mình).
    fn assert_own_record_roundtrip(defence: &AccountOtpDefence) {
        let record = defence.to_record();
        let rebuilt = AccountOtpDefence::rehydrate(record.clone(), account()).unwrap();
        assert_eq!(rebuilt.to_record(), record);
    }

    #[test]
    fn witness_rehydrate_generation_floor_minimal_paths() {
        // Sai 4 + đang bay: phát hành + 5 mở admission kèm
        // quan sát = generation 7 đúng sàn; chế xuống 2 (hay
        // 6) đều không tới được.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        piggyback_to_failed4(&mut defence, 100, 200, OtpPurpose::SignIn, 0);
        let record = defence.to_record();
        assert_eq!(record.challenges[0].failed_attempts, 4);
        assert!(record.challenges[0].in_flight_attempt_id.is_some());
        assert_generation_floor(&record, 7);
        let mut broken = record;
        broken.generation = 2;
        assert_eq!(
            AccountOtpDefence::rehydrate(broken, account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
        // Sai 4 không đang bay cũng sàn 7: lần sai thứ 4 chốt
        // ở một lần gọi ngoài phát hành + 4 mở admission.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        for offset in 0..4_i64 {
            defence
                .begin_verification(
                    challenge_id(100),
                    attempt_id(200 + offset as u128),
                    OtpPurpose::SignIn,
                    identity(10),
                    at(offset * OTP_VERIFICATION_ADMISSION_TTL_SECS),
                )
                .unwrap();
        }
        let outcome = defence.begin_verification(
            challenge_id(100),
            attempt_id(202),
            OtpPurpose::SignIn,
            identity(10),
            at(120),
        );
        assert!(matches!(
            outcome,
            OtpBeginOutcome::Rejected {
                error: OtpDefenceError::Conflict,
                ..
            }
        ));
        assert!(outcome.effects().is_empty());
        let record = defence.to_record();
        assert_eq!(record.challenges[0].failed_attempts, 4);
        assert!(record.challenges[0].in_flight_attempt_id.is_none());
        assert_generation_floor(&record, 7);

        // Đốt do admission hết TTL kèm phát hành kế tiếp trong
        // cùng lần gọi: witness ở generation 8 đúng sàn
        // (chế 2/7 đều bị từ chối), challenge tươi hấp thụ
        // lần gọi chốt. Nén một lần nữa cộng đúng 6: sai 4
        // đang bay kèm witness sàn 13, nén 1 kèm challenge
        // tươi sàn 14 (chế 13 bị từ chối).
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        piggyback_to_failed4(&mut defence, 100, 200, OtpPurpose::SignIn, 0);
        let outcome = defence.issue(
            challenge_id(101),
            OtpPurpose::AccountCreation,
            identity(10),
            at(150),
        );
        assert!(matches!(outcome, OtpIssueOutcome::Issued { .. }));
        assert_eq!(
            outcome.effects(),
            burn_pair(204, OtpPurpose::SignIn, 0, true).as_slice()
        );
        let record = defence.to_record();
        assert_eq!(record.last_burn_witness_at, Some(at(150)));
        assert_eq!(record.suppressed_burns, 0);
        assert_generation_floor(&record, 8);
        let mut broken = record;
        broken.generation = 2;
        assert_eq!(
            AccountOtpDefence::rehydrate(broken, account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
        piggyback_to_failed4(&mut defence, 101, 300, OtpPurpose::AccountCreation, 150);
        assert_generation_floor(&defence.to_record(), 13);
        let outcome = defence.issue(
            challenge_id(102),
            OtpPurpose::OldEmailForChange,
            identity(10),
            at(300),
        );
        assert!(matches!(outcome, OtpIssueOutcome::Issued { .. }));
        assert!(outcome.effects().is_empty(), "suppressed burn is silent");
        let record = defence.to_record();
        assert_eq!(record.suppressed_burns, 1);
        assert_generation_floor(&record, 14);
        // Mã đúng sau 4 sai trên challenge tươi sau witness +
        // nén: đường verified thật không bị sàn từ chối.
        piggyback_to_failed4(&mut defence, 102, 400, OtpPurpose::OldEmailForChange, 300);
        let outcome = defence.record_outcome(
            challenge_id(102),
            attempt_id(404),
            OtpVerificationOutcome::CodeMatched,
            at(420),
        );
        assert!(matches!(outcome, OtpRecordOutcome::Verified { .. }));
        assert_eq!(defence.generation(), 20);
        let record = defence.to_record();
        let rebuilt = AccountOtpDefence::rehydrate(record.clone(), account()).unwrap();
        assert_eq!(rebuilt.to_record(), record);

        // Đốt trực tiếp ở lần ghi thứ 5, không challenge hiện
        // tại hấp thụ: witness vẫn đúng sàn 8.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        piggyback_to_failed4(&mut defence, 100, 200, OtpPurpose::SignIn, 0);
        let outcome = defence.record_outcome(
            challenge_id(100),
            attempt_id(204),
            OtpVerificationOutcome::CodeRejected,
            at(120),
        );
        assert!(matches!(
            outcome,
            OtpRecordOutcome::Failed { burned: true, .. }
        ));
        assert_eq!(
            outcome.effects(),
            burn_pair(204, OtpPurpose::SignIn, 0, false).as_slice()
        );
        assert_generation_floor(&defence.to_record(), 8);
        // Mã đúng sau 4 sai khi chưa witness: roundtrip thật.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        piggyback_to_failed4(&mut defence, 100, 200, OtpPurpose::SignIn, 0);
        let outcome = defence.record_outcome(
            challenge_id(100),
            attempt_id(204),
            OtpVerificationOutcome::CodeMatched,
            at(120),
        );
        assert!(matches!(outcome, OtpRecordOutcome::Verified { .. }));
        assert_eq!(defence.generation(), 8);
        let record = defence.to_record();
        let rebuilt = AccountOtpDefence::rehydrate(record.clone(), account()).unwrap();
        assert_eq!(rebuilt.to_record(), record);

        // Nén 1 không còn challenge hiện tại: lần đốt nén chốt
        // ở lần gọi quan sát bị từ chối, vẫn đúng sàn 14.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        piggyback_to_failed4(&mut defence, 100, 200, OtpPurpose::SignIn, 0);
        let outcome = defence.issue(
            challenge_id(101),
            OtpPurpose::AccountCreation,
            identity(10),
            at(150),
        );
        assert!(matches!(outcome, OtpIssueOutcome::Issued { .. }));
        assert_eq!(
            outcome.effects(),
            burn_pair(204, OtpPurpose::SignIn, 0, true).as_slice()
        );
        piggyback_to_failed4(&mut defence, 101, 300, OtpPurpose::AccountCreation, 150);
        let outcome = defence.begin_verification(
            challenge_id(101),
            attempt_id(999),
            OtpPurpose::AccountCreation,
            identity(10),
            at(300),
        );
        assert!(matches!(
            outcome,
            OtpBeginOutcome::Rejected {
                error: OtpDefenceError::NotAvailable,
                ..
            }
        ));
        assert!(outcome.effects().is_empty(), "suppressed burn is silent");
        let record = defence.to_record();
        assert_eq!(record.suppressed_burns, 1);
        assert!(record.challenges.is_empty());
        assert_generation_floor(&record, 14);

        // Năm challenge tươi song song: 5 lần phát hành, sàn
        // cộng dồn theo từng challenge đang hoạt động.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        for (index, purpose) in OtpPurpose::ALL.into_iter().enumerate() {
            issued(&mut defence, 100 + index as u128, purpose, 0);
        }
        assert_generation_floor(&defence.to_record(), 6);
    }

    #[test]
    fn witness_rehydrate_generation_floor_multi_burn_exact() {
        // Năm challenge song song cùng tới sai 4 đang bay
        // bằng vòng mở admission kèm quan sát: 5 phát hành +
        // 25 mở admission, generation 31 đúng sàn cộng dồn.
        // Một lần quan sát đốt cả năm: witness + nén 4 chốt ở
        // lần gọi quan sát đó, generation 32 đúng sàn
        // `6 * 4 + 8`, không false-reject đa đốt.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        for (index, purpose) in OtpPurpose::ALL.into_iter().enumerate() {
            issued(&mut defence, 100 + index as u128, purpose, 0);
        }
        for round in 0..5_i64 {
            for (index, purpose) in OtpPurpose::ALL.into_iter().enumerate() {
                let outcome = defence.begin_verification(
                    challenge_id(100 + index as u128),
                    attempt_id(1_000 + (round as u128) * 10 + index as u128),
                    purpose,
                    identity(10),
                    at(round * OTP_VERIFICATION_ADMISSION_TTL_SECS),
                );
                assert!(outcome.effects().is_empty());
                outcome.unwrap();
            }
        }
        let record = defence.to_record();
        assert!(
            record
                .challenges
                .iter()
                .all(|challenge| challenge.failed_attempts == 4
                    && challenge.in_flight_attempt_id.is_some())
        );
        assert_generation_floor(&record, 31);
        let outcome = defence.begin_verification(
            challenge_id(100),
            attempt_id(9_999),
            OtpPurpose::SignIn,
            identity(10),
            at(150),
        );
        assert!(matches!(
            outcome,
            OtpBeginOutcome::Rejected {
                error: OtpDefenceError::NotAvailable,
                ..
            }
        ));
        assert_eq!(
            outcome.effects(),
            burn_pair(1_040, OtpPurpose::SignIn, 0, true).as_slice()
        );
        let record = defence.to_record();
        assert_eq!(record.suppressed_burns, 4);
        assert!(record.challenges.is_empty());
        assert_generation_floor(&record, 32);
    }

    /// Challenge 101 sai 4 + admission 204 đang bay hết TTL
    /// tại 40 (đốt witness khi quan sát), challenge 100 đã
    /// verified là terminal cuối, attempt 301 trên challenge
    /// 102 là lần thử cuối đã ghi. Generation 17.
    fn pending_burn_with_terminal_and_last_attempt() -> AccountOtpDefence {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        issued(&mut defence, 101, OtpPurpose::AccountCreation, 0);
        issued(&mut defence, 102, OtpPurpose::OldEmailForChange, 0);
        for offset in 0..4_u128 {
            let outcome = fail_once(
                &mut defence,
                101,
                200 + offset,
                OtpPurpose::AccountCreation,
                1,
            );
            assert!(outcome.effects().is_empty());
        }
        defence
            .begin_verification(
                challenge_id(101),
                attempt_id(204),
                OtpPurpose::AccountCreation,
                identity(10),
                at(10),
            )
            .unwrap();
        defence
            .begin_verification(
                challenge_id(100),
                attempt_id(300),
                OtpPurpose::SignIn,
                identity(10),
                at(11),
            )
            .unwrap();
        let outcome = defence.record_outcome(
            challenge_id(100),
            attempt_id(300),
            OtpVerificationOutcome::CodeMatched,
            at(11),
        );
        assert!(matches!(outcome, OtpRecordOutcome::Verified { .. }));
        assert!(outcome.effects().is_empty());
        let outcome = fail_once(&mut defence, 102, 301, OtpPurpose::OldEmailForChange, 12);
        assert!(outcome.effects().is_empty());
        assert_eq!(defence.generation(), 17);
        defence
    }

    #[test]
    fn begin_issue_snapshot_slots_before_observe_aba() {
        let pair = burn_pair(204, OtpPurpose::AccountCreation, 0, true);
        // Begin tái dùng attempt cuối đã ghi A: quan sát đốt
        // B ghi đè slot lần thử cuối trong cùng lần gọi vẫn
        // xung đột, cặp witness phát đúng một lần, generation
        // tăng đúng một; attempt tươi sau đó cấp bình thường
        // không hiệu ứng lặp.
        let mut defence = pending_burn_with_terminal_and_last_attempt();
        let outcome = defence.begin_verification(
            challenge_id(102),
            attempt_id(301),
            OtpPurpose::OldEmailForChange,
            identity(10),
            at(40),
        );
        assert!(matches!(
            outcome,
            OtpBeginOutcome::Rejected {
                error: OtpDefenceError::Conflict,
                ..
            }
        ));
        assert_eq!(outcome.effects(), pair.as_slice());
        assert_eq!(defence.generation(), 18);
        let record = defence.to_record();
        assert_eq!(record.challenges.len(), 1);
        assert_eq!(record.challenges[0].challenge_id, challenge_id(102));
        assert_eq!(record.challenges[0].failed_attempts, 1);
        assert!(record.challenges[0].in_flight_attempt_id.is_none());
        let outcome = defence.begin_verification(
            challenge_id(102),
            attempt_id(302),
            OtpPurpose::OldEmailForChange,
            identity(10),
            at(41),
        );
        assert!(matches!(outcome, OtpBeginOutcome::Admitted { .. }));
        assert!(outcome.effects().is_empty());
        assert_eq!(defence.generation(), 19);
        // Begin với attempt trùng terminal cuối A: quan sát
        // ghi đè terminal bằng B vẫn xung đột.
        let mut defence = pending_burn_with_terminal_and_last_attempt();
        let outcome = defence.begin_verification(
            challenge_id(102),
            attempt_id(100),
            OtpPurpose::OldEmailForChange,
            identity(10),
            at(40),
        );
        assert!(matches!(
            outcome,
            OtpBeginOutcome::Rejected {
                error: OtpDefenceError::Conflict,
                ..
            }
        ));
        assert_eq!(outcome.effects(), pair.as_slice());
        assert_eq!(defence.generation(), 18);
        // Issue lại challenge terminal cuối A: quan sát ghi
        // đè terminal bằng B vẫn xung đột, không phát hành;
        // challenge tươi sau đó phát hành bình thường không
        // hiệu ứng lặp.
        let mut defence = pending_burn_with_terminal_and_last_attempt();
        let outcome = defence.issue(
            challenge_id(100),
            OtpPurpose::NewEmailForChange,
            identity(10),
            at(40),
        );
        assert!(matches!(
            outcome,
            OtpIssueOutcome::Rejected {
                error: OtpDefenceError::Conflict,
                ..
            }
        ));
        assert_eq!(outcome.effects(), pair.as_slice());
        assert_eq!(defence.generation(), 18);
        assert_eq!(defence.to_record().challenges.len(), 1);
        let outcome = defence.issue(
            challenge_id(103),
            OtpPurpose::NewEmailForChange,
            identity(10),
            at(41),
        );
        assert!(matches!(outcome, OtpIssueOutcome::Issued { .. }));
        assert!(outcome.effects().is_empty());
        assert_eq!(defence.generation(), 19);
        // Issue challenge trùng attempt cuối đã ghi A: quan
        // sát ghi đè slot lần thử cuối bằng B vẫn xung đột.
        let mut defence = pending_burn_with_terminal_and_last_attempt();
        let outcome = defence.issue(
            challenge_id(301),
            OtpPurpose::NewEmailForChange,
            identity(10),
            at(40),
        );
        assert!(matches!(
            outcome,
            OtpIssueOutcome::Rejected {
                error: OtpDefenceError::Conflict,
                ..
            }
        ));
        assert_eq!(outcome.effects(), pair.as_slice());
        assert_eq!(defence.generation(), 18);
        // Thử lại exact begin admission còn hạn không bị ảnh
        // chụp slot biến thành xung đột: admission cũ + cặp
        // quan sát, generation tăng đúng một do quan sát.
        let mut defence = pending_burn_with_terminal_and_last_attempt();
        defence
            .begin_verification(
                challenge_id(102),
                attempt_id(302),
                OtpPurpose::OldEmailForChange,
                identity(10),
                at(20),
            )
            .unwrap();
        let outcome = defence.begin_verification(
            challenge_id(102),
            attempt_id(302),
            OtpPurpose::OldEmailForChange,
            identity(10),
            at(40),
        );
        let OtpBeginOutcome::Admitted { admission, effects } = outcome else {
            panic!("expected exact-retry admission");
        };
        assert_eq!(admission.admission_expires_at(), at(50));
        assert_eq!(effects, pair);
        assert_eq!(defence.generation(), 19);
    }

    #[test]
    fn issue_last_attempt_challenge_axis_snapshot_and_post_observe() {
        // Biến thể terminal khác: challenge 100 sai 1 lần là
        // challenge của lần thử cuối, nhưng đã bị thay thế hai
        // lần nên terminal cuối là 102. Phát hành lại 100
        // (mục đích tươi, không cooldown/trần) vẫn xung đột
        // theo trục challenge của lần thử cuối, không hiệu
        // ứng, không mutate; thiếu trục này sẽ `Issued`
        // challenge sai 0 trùng challenge lần thử cuối và bản
        // ghi tự sinh bị rehydrate từ chối. Cùng trạng thái:
        // trục đối xứng ở begin (attempt trùng challenge lần
        // thử cuối) xung đột, record không có admission đang
        // bay exact thì `NotAvailable`, cả hai không mutate.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        issued(&mut defence, 101, OtpPurpose::AccountCreation, 0);
        assert!(
            fail_once(&mut defence, 100, 200, OtpPurpose::SignIn, 1)
                .effects()
                .is_empty()
        );
        issued(&mut defence, 102, OtpPurpose::SignIn, 61);
        issued(&mut defence, 103, OtpPurpose::SignIn, 122);
        assert_eq!(defence.generation(), 7);
        let record = defence.to_record();
        assert_eq!(record.last_terminal_challenge_id, Some(challenge_id(102)));
        assert_eq!(record.last_attempt_challenge_id, Some(challenge_id(100)));
        assert_own_record_roundtrip(&defence);
        let outcome = defence.issue(
            challenge_id(100),
            OtpPurpose::NewEmailForChange,
            identity(10),
            at(123),
        );
        assert!(matches!(
            outcome,
            OtpIssueOutcome::Rejected {
                error: OtpDefenceError::Conflict,
                ..
            }
        ));
        assert!(outcome.effects().is_empty());
        assert_eq!(defence.generation(), 7);
        assert_own_record_roundtrip(&defence);
        let outcome = defence.begin_verification(
            challenge_id(103),
            attempt_id(100),
            OtpPurpose::SignIn,
            identity(10),
            at(123),
        );
        assert!(matches!(
            outcome,
            OtpBeginOutcome::Rejected {
                error: OtpDefenceError::Conflict,
                ..
            }
        ));
        assert!(outcome.effects().is_empty());
        assert_eq!(defence.generation(), 7);
        assert_own_record_roundtrip(&defence);
        let outcome = defence.record_outcome(
            challenge_id(103),
            attempt_id(100),
            OtpVerificationOutcome::CodeRejected,
            at(123),
        );
        assert!(matches!(
            outcome,
            OtpRecordOutcome::Rejected {
                error: OtpDefenceError::NotAvailable,
                ..
            }
        ));
        assert!(outcome.effects().is_empty());
        assert_eq!(defence.generation(), 7);
        assert_own_record_roundtrip(&defence);

        // Biến thể sai > 0 + quan sát ghi đè cùng lần gọi:
        // challenge 100 sai 1 lần là challenge của lần thử
        // cuối và còn đang hoạt động trước quan sát; tại 600
        // quan sát hết hạn 100 rồi 101 ghi đè terminal thành
        // 101 trong chính lần phát hành lại 100. Ảnh chụp
        // trước quan sát vẫn xung đột, hết hạn không hiệu
        // ứng, generation tăng đúng một do quan sát.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        issued(&mut defence, 101, OtpPurpose::AccountCreation, 0);
        assert!(
            fail_once(&mut defence, 100, 200, OtpPurpose::SignIn, 1)
                .effects()
                .is_empty()
        );
        assert_eq!(defence.generation(), 5);
        assert_own_record_roundtrip(&defence);
        let outcome = defence.issue(
            challenge_id(100),
            OtpPurpose::NewEmailForChange,
            identity(10),
            at(600),
        );
        assert!(matches!(
            outcome,
            OtpIssueOutcome::Rejected {
                error: OtpDefenceError::Conflict,
                ..
            }
        ));
        assert!(outcome.effects().is_empty());
        assert_eq!(defence.generation(), 6);
        let record = defence.to_record();
        assert!(record.challenges.is_empty());
        assert_eq!(record.last_terminal_challenge_id, Some(challenge_id(101)));
        assert_eq!(record.last_attempt_challenge_id, Some(challenge_id(100)));
        assert_own_record_roundtrip(&defence);

        // Ảnh chụp trước quan sát khi quan sát đốt challenge
        // khác ghi đè cả terminal lẫn lần thử cuối: cặp
        // witness phát đúng một lần, generation tăng đúng
        // một, vẫn không phát hành lại challenge A-B-A.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        issued(&mut defence, 101, OtpPurpose::AccountCreation, 0);
        for offset in 0..4_u128 {
            assert!(
                fail_once(
                    &mut defence,
                    101,
                    210 + offset,
                    OtpPurpose::AccountCreation,
                    1,
                )
                .effects()
                .is_empty()
            );
        }
        assert!(
            fail_once(&mut defence, 100, 200, OtpPurpose::SignIn, 2)
                .effects()
                .is_empty()
        );
        defence
            .begin_verification(
                challenge_id(101),
                attempt_id(214),
                OtpPurpose::AccountCreation,
                identity(10),
                at(570),
            )
            .unwrap();
        assert_eq!(defence.generation(), 14);
        assert_own_record_roundtrip(&defence);
        let outcome = defence.issue(
            challenge_id(100),
            OtpPurpose::NewEmailForChange,
            identity(10),
            at(600),
        );
        assert!(matches!(
            outcome,
            OtpIssueOutcome::Rejected {
                error: OtpDefenceError::Conflict,
                ..
            }
        ));
        assert_eq!(
            outcome.effects(),
            burn_pair(214, OtpPurpose::AccountCreation, 0, true).as_slice()
        );
        assert_eq!(defence.generation(), 15);
        let record = defence.to_record();
        assert!(record.challenges.is_empty());
        assert_eq!(record.last_terminal_challenge_id, Some(challenge_id(101)));
        assert_eq!(record.last_attempt_id, Some(attempt_id(214)));
        assert_eq!(record.last_attempt_challenge_id, Some(challenge_id(101)));
        assert_own_record_roundtrip(&defence);

        // Trục chỉ sinh sau quan sát: trước quan sát terminal
        // trống và challenge của lần thử cuối là 101 nên ảnh
        // chụp không xung đột; quan sát đốt 100 (admission
        // hết TTL lần sai thứ 5) đặt challenge lần thử cuối
        // thành 100 rồi hết hạn 101 ghi đè terminal. Kiểm
        // đối xứng sau quan sát trong `issue_inner` vẫn xung
        // đột, cặp witness đúng một lần, generation +1.
        let mut defence = AccountOtpDefence::genesis(account(), at(-560));
        issued(&mut defence, 101, OtpPurpose::AccountCreation, -560);
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        for offset in 0..4_u128 {
            assert!(
                fail_once(&mut defence, 100, 200 + offset, OtpPurpose::SignIn, 1)
                    .effects()
                    .is_empty()
            );
        }
        assert!(
            fail_once(&mut defence, 101, 300, OtpPurpose::AccountCreation, 2)
                .effects()
                .is_empty()
        );
        defence
            .begin_verification(
                challenge_id(100),
                attempt_id(204),
                OtpPurpose::SignIn,
                identity(10),
                at(10),
            )
            .unwrap();
        assert_eq!(defence.generation(), 14);
        let record = defence.to_record();
        assert_eq!(record.last_terminal_challenge_id, None);
        assert_eq!(record.last_attempt_challenge_id, Some(challenge_id(101)));
        assert_own_record_roundtrip(&defence);
        let outcome = defence.issue(
            challenge_id(100),
            OtpPurpose::NewEmailForChange,
            identity(10),
            at(40),
        );
        assert!(matches!(
            outcome,
            OtpIssueOutcome::Rejected {
                error: OtpDefenceError::Conflict,
                ..
            }
        ));
        assert_eq!(
            outcome.effects(),
            burn_pair(204, OtpPurpose::SignIn, 0, true).as_slice()
        );
        assert_eq!(defence.generation(), 15);
        let record = defence.to_record();
        assert!(record.challenges.is_empty());
        assert_eq!(record.last_terminal_challenge_id, Some(challenge_id(101)));
        assert_eq!(record.last_attempt_id, Some(attempt_id(204)));
        assert_eq!(record.last_attempt_challenge_id, Some(challenge_id(100)));
        assert_own_record_roundtrip(&defence);

        // Thử lại exact challenge đang hoạt động đã sai > 0
        // (chính là challenge của lần thử cuối) vẫn qua trước
        // xét slot: `AlreadyIssued` hạn cũ, không hiệu ứng,
        // không mutate; khác danh tính/mục đích vẫn xung đột.
        // Kèm quan sát đốt challenge khác trong cùng lần gọi:
        // vẫn `AlreadyIssued`, cặp witness đúng một lần,
        // generation tăng đúng một do quan sát.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        issued(&mut defence, 101, OtpPurpose::AccountCreation, 0);
        for offset in 0..4_u128 {
            assert!(
                fail_once(
                    &mut defence,
                    101,
                    210 + offset,
                    OtpPurpose::AccountCreation,
                    1,
                )
                .effects()
                .is_empty()
            );
        }
        assert!(
            fail_once(&mut defence, 100, 200, OtpPurpose::SignIn, 2)
                .effects()
                .is_empty()
        );
        defence
            .begin_verification(
                challenge_id(101),
                attempt_id(214),
                OtpPurpose::AccountCreation,
                identity(10),
                at(10),
            )
            .unwrap();
        assert_eq!(defence.generation(), 14);
        assert_own_record_roundtrip(&defence);
        let outcome = defence.issue(challenge_id(100), OtpPurpose::SignIn, identity(10), at(20));
        let OtpIssueOutcome::AlreadyIssued {
            expires_at,
            effects,
            ..
        } = outcome
        else {
            panic!("expected exact-retry AlreadyIssued");
        };
        assert_eq!(expires_at, at(600));
        assert!(effects.is_empty());
        assert_eq!(defence.generation(), 14);
        assert_own_record_roundtrip(&defence);
        for (purpose, raw_identity) in [
            (OtpPurpose::SignIn, 11_u128),
            (OtpPurpose::AccountCreation, 10_u128),
        ] {
            let outcome = defence.issue(challenge_id(100), purpose, identity(raw_identity), at(20));
            assert!(matches!(
                outcome,
                OtpIssueOutcome::Rejected {
                    error: OtpDefenceError::Conflict,
                    ..
                }
            ));
            assert!(outcome.effects().is_empty());
            assert_eq!(defence.generation(), 14);
            assert_own_record_roundtrip(&defence);
        }
        let outcome = defence.issue(challenge_id(100), OtpPurpose::SignIn, identity(10), at(40));
        let OtpIssueOutcome::AlreadyIssued {
            expires_at,
            effects,
            ..
        } = outcome
        else {
            panic!("expected exact-retry AlreadyIssued with observe burn");
        };
        assert_eq!(expires_at, at(600));
        assert_eq!(
            effects,
            burn_pair(214, OtpPurpose::AccountCreation, 0, true)
        );
        assert_eq!(defence.generation(), 15);
        let record = defence.to_record();
        assert_eq!(record.challenges.len(), 1);
        assert_eq!(record.challenges[0].challenge_id, challenge_id(100));
        assert_eq!(record.challenges[0].failed_attempts, 1);
        assert_own_record_roundtrip(&defence);
    }

    #[test]
    fn issue_active_challenge_axis_snapshot_expiry_terminal_overwritten() {
        // Trục challenge đang hoạt động trong ảnh chụp issue:
        // challenge 100 (SignIn) hết hạn trong quan sát tại
        // 600, rồi challenge 101 (AccountCreation, sai 4 +
        // admission 214 hết TTL) đốt và ghi đè cả terminal
        // lẫn lần thử cuối thành 101. Thiếu trục này, phát
        // hành lại 100 sẽ `Issued` sai 0 (reset lần sai).
        // Biến thể chưa thử: 100 sai 0, lần thử cuối thuộc
        // 101. Thử lại exact khi 100 còn hoạt động vẫn
        // `AlreadyIssued` trước xét slot (ảnh chụp đã ghi
        // nhận ID), khác danh tính/mục đích vẫn xung đột,
        // cả hai không mutate/hiệu ứng.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        issued(&mut defence, 101, OtpPurpose::AccountCreation, 0);
        for offset in 0..4_u128 {
            assert!(
                fail_once(
                    &mut defence,
                    101,
                    210 + offset,
                    OtpPurpose::AccountCreation,
                    1,
                )
                .effects()
                .is_empty()
            );
        }
        assert_eq!(defence.generation(), 11);
        let record = defence.to_record();
        assert_eq!(record.challenges.len(), 2);
        assert_eq!(record.challenges[0].challenge_id, challenge_id(100));
        assert_eq!(record.challenges[0].failed_attempts, 0);
        assert_eq!(record.last_attempt_challenge_id, Some(challenge_id(101)));
        assert_own_record_roundtrip(&defence);
        let outcome = defence.issue(challenge_id(100), OtpPurpose::SignIn, identity(10), at(20));
        let OtpIssueOutcome::AlreadyIssued {
            expires_at,
            effects,
            ..
        } = outcome
        else {
            panic!("expected exact-retry AlreadyIssued for untried active challenge");
        };
        assert_eq!(expires_at, at(600));
        assert!(effects.is_empty());
        assert_eq!(defence.generation(), 11);
        for (purpose, raw_identity) in [
            (OtpPurpose::SignIn, 11_u128),
            (OtpPurpose::AccountCreation, 10_u128),
        ] {
            let outcome = defence.issue(challenge_id(100), purpose, identity(raw_identity), at(20));
            assert!(matches!(
                outcome,
                OtpIssueOutcome::Rejected {
                    error: OtpDefenceError::Conflict,
                    ..
                }
            ));
            assert!(outcome.effects().is_empty());
            assert_eq!(defence.generation(), 11);
            assert_own_record_roundtrip(&defence);
        }
        defence
            .begin_verification(
                challenge_id(101),
                attempt_id(214),
                OtpPurpose::AccountCreation,
                identity(10),
                at(570),
            )
            .unwrap();
        assert_eq!(defence.generation(), 12);
        assert_own_record_roundtrip(&defence);
        let outcome = defence.issue(
            challenge_id(100),
            OtpPurpose::NewEmailForChange,
            identity(10),
            at(600),
        );
        assert!(matches!(
            outcome,
            OtpIssueOutcome::Rejected {
                error: OtpDefenceError::Conflict,
                ..
            }
        ));
        assert_eq!(
            outcome.effects(),
            burn_pair(214, OtpPurpose::AccountCreation, 0, true).as_slice()
        );
        assert_eq!(defence.generation(), 13);
        let record = defence.to_record();
        assert!(record.challenges.is_empty());
        assert_eq!(record.last_terminal_challenge_id, Some(challenge_id(101)));
        assert_eq!(record.last_attempt_id, Some(attempt_id(214)));
        assert_eq!(record.last_attempt_challenge_id, Some(challenge_id(101)));
        assert_own_record_roundtrip(&defence);

        // Biến thể đã sai nhưng lần thử cuối khác: 100 sai 1
        // lần (attempt 200), sau đó 101 sai 4 lần nên lần
        // thử cuối thuộc 101. Thử lại exact 100 còn hoạt
        // động vẫn `AlreadyIssued`; tại 600 quan sát hết hạn
        // 100 rồi đốt 101 ghi đè terminal/lần thử cuối, phát
        // hành lại 100 vẫn xung đột kèm cặp witness đúng một
        // lần, generation +1, không reset sai 1 thành sai 0.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        issued(&mut defence, 101, OtpPurpose::AccountCreation, 0);
        assert!(
            fail_once(&mut defence, 100, 200, OtpPurpose::SignIn, 1)
                .effects()
                .is_empty()
        );
        for offset in 0..4_u128 {
            assert!(
                fail_once(
                    &mut defence,
                    101,
                    210 + offset,
                    OtpPurpose::AccountCreation,
                    2,
                )
                .effects()
                .is_empty()
            );
        }
        assert_eq!(defence.generation(), 13);
        let record = defence.to_record();
        assert_eq!(record.challenges[0].challenge_id, challenge_id(100));
        assert_eq!(record.challenges[0].failed_attempts, 1);
        assert_eq!(record.last_attempt_id, Some(attempt_id(213)));
        assert_eq!(record.last_attempt_challenge_id, Some(challenge_id(101)));
        assert_own_record_roundtrip(&defence);
        let outcome = defence.issue(challenge_id(100), OtpPurpose::SignIn, identity(10), at(20));
        let OtpIssueOutcome::AlreadyIssued {
            expires_at,
            effects,
            ..
        } = outcome
        else {
            panic!("expected exact-retry AlreadyIssued for failed active challenge");
        };
        assert_eq!(expires_at, at(600));
        assert!(effects.is_empty());
        assert_eq!(defence.generation(), 13);
        assert_own_record_roundtrip(&defence);
        defence
            .begin_verification(
                challenge_id(101),
                attempt_id(214),
                OtpPurpose::AccountCreation,
                identity(10),
                at(570),
            )
            .unwrap();
        assert_eq!(defence.generation(), 14);
        assert_own_record_roundtrip(&defence);
        let outcome = defence.issue(
            challenge_id(100),
            OtpPurpose::NewEmailForChange,
            identity(10),
            at(600),
        );
        assert!(matches!(
            outcome,
            OtpIssueOutcome::Rejected {
                error: OtpDefenceError::Conflict,
                ..
            }
        ));
        assert_eq!(
            outcome.effects(),
            burn_pair(214, OtpPurpose::AccountCreation, 0, true).as_slice()
        );
        assert_eq!(defence.generation(), 15);
        let record = defence.to_record();
        assert!(record.challenges.is_empty());
        assert_eq!(record.last_terminal_challenge_id, Some(challenge_id(101)));
        assert_eq!(record.last_attempt_id, Some(attempt_id(214)));
        assert_eq!(record.last_attempt_challenge_id, Some(challenge_id(101)));
        assert_own_record_roundtrip(&defence);
    }

    #[test]
    fn record_stale_in_flight_snapshot_not_overwritten_by_later_burn() {
        // Đối xứng snapshot record: admission 200 trên 100
        // (SignIn) hết TTL tại 40 bị quan sát tính sai, rồi
        // 101 (AccountCreation, sai 4 + admission 214 hết
        // TTL) đốt ghi đè lần thử cuối/terminal. Khai sai
        // vẫn `AlreadyRecorded`, khai đúng vẫn xung đột, cặp
        // witness đúng một lần, generation +1, sai của 100
        // đếm đúng một lần; thiếu ảnh chụp cặp đang bay cả
        // hai đều thành `NotAvailable` theo thứ tự mục đích.
        for (outcome_kind, expect_conflict) in [
            (OtpVerificationOutcome::CodeRejected, false),
            (OtpVerificationOutcome::CodeMatched, true),
        ] {
            let mut defence = AccountOtpDefence::genesis(account(), at(0));
            issued(&mut defence, 100, OtpPurpose::SignIn, 0);
            issued(&mut defence, 101, OtpPurpose::AccountCreation, 0);
            for offset in 0..4_u128 {
                assert!(
                    fail_once(
                        &mut defence,
                        101,
                        210 + offset,
                        OtpPurpose::AccountCreation,
                        1,
                    )
                    .effects()
                    .is_empty()
                );
            }
            defence
                .begin_verification(
                    challenge_id(100),
                    attempt_id(200),
                    OtpPurpose::SignIn,
                    identity(10),
                    at(10),
                )
                .unwrap();
            defence
                .begin_verification(
                    challenge_id(101),
                    attempt_id(214),
                    OtpPurpose::AccountCreation,
                    identity(10),
                    at(10),
                )
                .unwrap();
            assert_eq!(defence.generation(), 13);
            assert_own_record_roundtrip(&defence);
            let outcome =
                defence.record_outcome(challenge_id(100), attempt_id(200), outcome_kind, at(40));
            if expect_conflict {
                assert!(matches!(
                    outcome,
                    OtpRecordOutcome::Rejected {
                        error: OtpDefenceError::Conflict,
                        ..
                    }
                ));
            } else {
                assert!(matches!(
                    outcome,
                    OtpRecordOutcome::AlreadyRecorded {
                        outcome: OtpRecordedOutcome::Failed,
                        ..
                    }
                ));
            }
            assert_eq!(
                outcome.effects(),
                burn_pair(214, OtpPurpose::AccountCreation, 0, true).as_slice()
            );
            assert_eq!(defence.generation(), 14);
            let record = defence.to_record();
            assert_eq!(record.challenges.len(), 1);
            assert_eq!(record.challenges[0].challenge_id, challenge_id(100));
            assert_eq!(record.challenges[0].failed_attempts, 1);
            assert!(record.challenges[0].in_flight_attempt_id.is_none());
            assert_eq!(record.last_terminal_challenge_id, Some(challenge_id(101)));
            assert_eq!(record.last_attempt_id, Some(attempt_id(214)));
            assert_eq!(record.last_attempt_challenge_id, Some(challenge_id(101)));
            assert_own_record_roundtrip(&defence);
        }
    }

    #[test]
    fn qa_rehydrate_roundtrip_deterministic_mixed_paths() {
        // Chuỗi xác định trộn phát hành/mở admission/ghi kết
        // cục đúng-sai, nhảy thời gian qua TTL admission,
        // TTL challenge, trần giờ và cửa sổ witness: sau mỗi
        // lần gọi, bản ghi thật tới được phải dựng lại
        // roundtrip và generation không dưới sàn khả thi
        // (sàn không false-reject đường reachable nào).
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut now = 0_i64;
        let mut challenge = 1_000_u128;
        let mut attempt = 100_000_u128;
        let mut issued_ids: Vec<(u128, OtpPurpose)> = Vec::new();
        let mut begun: Vec<(u128, u128)> = Vec::new();
        for _ in 0..2_000 {
            now += match next() % 16 {
                0 => 86_400,
                1 => 3_600,
                2 => 600,
                _ => (next() % 40) as i64,
            };
            match next() % 3 {
                0 => {
                    challenge += 1;
                    let purpose = OtpPurpose::ALL[(next() % 5) as usize];
                    let outcome =
                        defence.issue(challenge_id(challenge), purpose, identity(10), at(now));
                    if matches!(outcome, OtpIssueOutcome::Issued { .. }) {
                        issued_ids.push((challenge, purpose));
                    }
                    assert!(outcome.effects().len() <= 2);
                }
                1 if !issued_ids.is_empty() => {
                    attempt += 1;
                    let (id, purpose) = issued_ids[(next() as usize) % issued_ids.len()];
                    let outcome = defence.begin_verification(
                        challenge_id(id),
                        attempt_id(attempt),
                        purpose,
                        identity(10),
                        at(now),
                    );
                    if matches!(outcome, OtpBeginOutcome::Admitted { .. }) {
                        begun.push((id, attempt));
                    }
                    assert!(outcome.effects().len() <= 2);
                }
                _ if !begun.is_empty() => {
                    let (id, attempt_id_raw) = begun[(next() as usize) % begun.len()];
                    let outcome = defence.record_outcome(
                        challenge_id(id),
                        attempt_id(attempt_id_raw),
                        if next() % 4 == 0 {
                            OtpVerificationOutcome::CodeMatched
                        } else {
                            OtpVerificationOutcome::CodeRejected
                        },
                        at(now),
                    );
                    assert!(outcome.effects().len() <= 3);
                }
                _ => {}
            }
            let record = defence.to_record();
            assert!(record.generation >= generation_floor(&record).unwrap());
            let rebuilt = AccountOtpDefence::rehydrate(record.clone(), account()).unwrap();
            assert_eq!(rebuilt.to_record(), record);
        }
    }

    /// Challenge 100 sai 4 lần, admission lần 5 bắt đầu tại
    /// `begin_at` chưa quan sát hết TTL.
    fn pending_burn_at(issued_at: i64, begin_at: i64) -> AccountOtpDefence {
        let mut defence = AccountOtpDefence::genesis(account(), at(issued_at));
        issued(&mut defence, 100, OtpPurpose::SignIn, issued_at);
        for offset in 0..4_u128 {
            assert!(
                fail_once(
                    &mut defence,
                    100,
                    200 + offset,
                    OtpPurpose::SignIn,
                    issued_at + 1,
                )
                .effects()
                .is_empty()
            );
        }
        defence
            .begin_verification(
                challenge_id(100),
                attempt_id(204),
                OtpPurpose::SignIn,
                identity(10),
                at(begin_at),
            )
            .unwrap();
        defence
    }

    #[test]
    fn witness_overflow_and_rollback_observe_before_reject() {
        let pair = burn_pair(204, OtpPurpose::SignIn, 0, true);
        // Issue tại i64::MAX-599 tràn hạn challenge: đốt hết
        // TTL đang chờ vẫn quan sát + witness trước khi từ
        // chối tràn, generation tăng đúng một, không phát
        // hành challenge mới, thử lại không phát trùng.
        let mut defence = pending_burn_at(i64::MAX - 1_300, i64::MAX - 730);
        let generation = defence.generation();
        let outcome = defence.issue(
            challenge_id(101),
            OtpPurpose::AccountCreation,
            identity(10),
            at(i64::MAX - 599),
        );
        assert!(matches!(
            outcome,
            OtpIssueOutcome::Rejected {
                error: OtpDefenceError::Overflow,
                ..
            }
        ));
        assert_eq!(outcome.effects(), pair.as_slice());
        assert_eq!(defence.generation(), generation + 1);
        let record = defence.to_record();
        assert!(record.challenges.is_empty());
        assert_eq!(record.issues.len(), 1);
        assert_eq!(record.last_burn_witness_at, Some(at(i64::MAX - 599)));
        assert_eq!(record.last_terminal_challenge_id, Some(challenge_id(100)));
        assert_eq!(record.last_attempt_id, Some(attempt_id(204)));
        assert_eq!(
            record.last_attempt_outcome,
            Some(OtpRecordedOutcome::Failed)
        );
        // Bản ghi sau đốt tràn dựng lại được nguyên vẹn.
        let rebuilt = AccountOtpDefence::rehydrate(record.clone(), account()).unwrap();
        assert_eq!(rebuilt.to_record(), record);
        let retry = defence.issue(
            challenge_id(101),
            OtpPurpose::AccountCreation,
            identity(10),
            at(i64::MAX - 599),
        );
        assert!(matches!(
            retry,
            OtpIssueOutcome::Rejected {
                error: OtpDefenceError::Overflow,
                ..
            }
        ));
        assert!(retry.effects().is_empty());
        assert_eq!(defence.generation(), generation + 1);
        // Record mã đúng tại i64::MAX-599 tràn hạn khẳng
        // định: admission hết TTL tính sai thứ 5 + witness
        // trước khi từ chối, không khẳng định, không tiêu thụ
        // ngoài quan sát fail-closed, thử lại im lặng.
        let mut defence = pending_burn_at(i64::MAX - 1_239, i64::MAX - 640);
        let generation = defence.generation();
        let outcome = defence.record_outcome(
            challenge_id(100),
            attempt_id(204),
            OtpVerificationOutcome::CodeMatched,
            at(i64::MAX - 599),
        );
        assert!(matches!(
            outcome,
            OtpRecordOutcome::Rejected {
                error: OtpDefenceError::Overflow,
                ..
            }
        ));
        assert_eq!(outcome.effects(), pair.as_slice());
        assert_eq!(defence.generation(), generation + 1);
        let record = defence.to_record();
        assert!(record.challenges.is_empty());
        assert_eq!(record.last_burn_witness_at, Some(at(i64::MAX - 599)));
        assert_eq!(
            record.last_attempt_outcome,
            Some(OtpRecordedOutcome::Failed)
        );
        let retry = defence.record_outcome(
            challenge_id(100),
            attempt_id(204),
            OtpVerificationOutcome::CodeMatched,
            at(i64::MAX - 599),
        );
        assert!(matches!(
            retry,
            OtpRecordOutcome::Rejected {
                error: OtpDefenceError::Overflow,
                ..
            }
        ));
        assert!(retry.effects().is_empty());
        assert_eq!(defence.generation(), generation + 1);
        // Đồng hồ lùi trên trạng thái thật tới được: không
        // mutate/hiệu ứng, mốc không lùi, đốt đang chờ không
        // mất — quan sát sau đó tại mốc hết TTL vẫn phát cặp.
        let mut defence = pending_expired_burn();
        let before = defence.to_record();
        let outcome = defence.issue(
            challenge_id(102),
            OtpPurpose::OldEmailForChange,
            identity(10),
            at(9),
        );
        assert!(matches!(
            outcome,
            OtpIssueOutcome::Rejected {
                error: OtpDefenceError::ClockRollback,
                ..
            }
        ));
        assert!(outcome.effects().is_empty());
        assert_eq!(defence.to_record(), before);
        let outcome = defence.issue(
            challenge_id(102),
            OtpPurpose::OldEmailForChange,
            identity(10),
            at(40),
        );
        assert!(matches!(outcome, OtpIssueOutcome::Issued { .. }));
        assert_eq!(outcome.effects(), pair.as_slice());
        // Đồng hồ lùi với admission đã hết TTL tại mốc sự
        // kiện cuối trong bản ghi dựng lại: cả ba đường quan
        // sát tại mốc đó + witness trước khi từ chối, thao
        // tác chính không thực thi, generation tăng đúng
        // một, mốc sự kiện cuối/witness không đi ngược, lần
        // lùi thứ hai không phát trùng.
        for path in 0..3 {
            let mut record = pending_expired_burn().to_record();
            record.last_event_at = at(100);
            let mut defence = AccountOtpDefence::rehydrate(record, account()).unwrap();
            let generation = defence.generation();
            let effects = match path {
                0 => {
                    let OtpIssueOutcome::Rejected {
                        error: OtpDefenceError::ClockRollback,
                        effects,
                    } = defence.issue(
                        challenge_id(102),
                        OtpPurpose::OldEmailForChange,
                        identity(10),
                        at(99),
                    )
                    else {
                        panic!("expected issue clock rollback");
                    };
                    effects
                }
                1 => {
                    let OtpBeginOutcome::Rejected {
                        error: OtpDefenceError::ClockRollback,
                        effects,
                    } = defence.begin_verification(
                        challenge_id(101),
                        attempt_id(300),
                        OtpPurpose::AccountCreation,
                        identity(10),
                        at(99),
                    )
                    else {
                        panic!("expected begin clock rollback");
                    };
                    effects
                }
                _ => {
                    let OtpRecordOutcome::Rejected {
                        error: OtpDefenceError::ClockRollback,
                        effects,
                    } = defence.record_outcome(
                        challenge_id(101),
                        attempt_id(300),
                        OtpVerificationOutcome::CodeMatched,
                        at(99),
                    )
                    else {
                        panic!("expected record clock rollback");
                    };
                    effects
                }
            };
            assert_eq!(effects, pair);
            assert_eq!(defence.generation(), generation + 1);
            let record = defence.to_record();
            assert_eq!(record.last_event_at, at(100));
            assert_eq!(record.last_burn_witness_at, Some(at(100)));
            assert_eq!(record.challenges.len(), 1);
            assert_eq!(record.challenges[0].challenge_id, challenge_id(101));
            assert_eq!(record.challenges[0].in_flight_attempt_id, None);
            let retry = defence.issue(
                challenge_id(102),
                OtpPurpose::OldEmailForChange,
                identity(10),
                at(98),
            );
            assert!(matches!(
                retry,
                OtpIssueOutcome::Rejected {
                    error: OtpDefenceError::ClockRollback,
                    ..
                }
            ));
            assert!(retry.effects().is_empty());
            assert_eq!(defence.generation(), generation + 1);
            assert_eq!(defence.to_record().last_event_at, at(100));
        }
        // Ngoại lệ generation cực đại: không headroom +1 nên
        // từ chối không quan sát/mutate/hiệu ứng ở cả đường
        // tràn lẫn đồng hồ lùi (lỗi lùi giữ ưu tiên).
        let mut defence = pending_expired_burn();
        defence.state.generation = u64::MAX;
        let before = defence.to_record();
        let outcome = defence.issue(
            challenge_id(102),
            OtpPurpose::OldEmailForChange,
            identity(10),
            at(40),
        );
        assert!(matches!(
            outcome,
            OtpIssueOutcome::Rejected {
                error: OtpDefenceError::Overflow,
                ..
            }
        ));
        assert!(outcome.effects().is_empty());
        assert_eq!(defence.to_record(), before);
        let outcome = defence.begin_verification(
            challenge_id(101),
            attempt_id(300),
            OtpPurpose::AccountCreation,
            identity(10),
            at(9),
        );
        assert!(matches!(
            outcome,
            OtpBeginOutcome::Rejected {
                error: OtpDefenceError::ClockRollback,
                ..
            }
        ));
        assert!(outcome.effects().is_empty());
        assert_eq!(defence.to_record(), before);
    }

    #[test]
    fn witness_spam_simulation_48h_exactly_two_pairs() {
        // Đốt tối đa bền vững: 5 challenge/giờ × 5 sai, mỗi
        // giờ một đợt trong 48 giờ [0, 48h). Chỉ hai witness:
        // t=0 và t=24h; payload lần hai báo 119 lần nén, cuối
        // kỳ còn 119 lần nén chưa báo. Tổng đốt 240 = 2
        // witness + 119 + 119.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        let mut audit_burns = 0_u32;
        let mut notifies = 0_u32;
        let mut payloads = Vec::new();
        let mut challenge = 1_000_u128;
        let mut attempt = 100_000_u128;
        for hour in 0..48_i64 {
            for purpose in OtpPurpose::ALL {
                let effects = burn_now(&mut defence, challenge, attempt, purpose, hour * 3_600);
                challenge += 1;
                attempt += 10;
                for effect in effects {
                    match effect {
                        OtpDefenceEffect::RecordAudit {
                            kind:
                                OtpAuditKind::ChallengeBurned {
                                    suppressed_burns_since_last_witness,
                                    ..
                                },
                            ..
                        } => {
                            audit_burns += 1;
                            payloads.push(suppressed_burns_since_last_witness);
                        }
                        OtpDefenceEffect::NotifyOtpChallengeBurned { .. } => notifies += 1,
                        OtpDefenceEffect::RecordAudit { .. } => {
                            panic!("unexpected audit kind in spam sim")
                        }
                    }
                }
            }
        }
        assert_eq!(audit_burns, 2);
        assert_eq!(notifies, 2);
        assert_eq!(payloads, vec![0, 119]);
        let record = defence.to_record();
        assert_eq!(record.last_burn_witness_at, Some(at(86_400)));
        assert_eq!(record.suppressed_burns, 119);
    }

    #[test]
    fn witness_kinds_effects_exhaustive_and_debug_redacted() {
        // Kind/hiệu ứng đóng exhaustive: đúng hai kind audit
        // (passkey không kind riêng) và hai hiệu ứng, payload
        // không trường ID/bí mật nào ngoài attempt nguồn.
        for kind in [
            OtpAuditKind::ChallengeBurned {
                purpose: OtpPurpose::SignIn,
                suppressed_burns_since_last_witness: 0,
                attempt_expired: false,
            },
            OtpAuditKind::VerifiedAfterFailures {
                purpose: OtpPurpose::SignIn,
                previous_failed_attempts: 1,
            },
        ] {
            match kind {
                OtpAuditKind::ChallengeBurned { .. }
                | OtpAuditKind::VerifiedAfterFailures { .. } => {}
            }
            assert_eq!(format!("{kind:?}"), "OtpAuditKind(..)");
        }
        for effect in burn_pair(200, OtpPurpose::SignIn, 0, false) {
            match effect {
                OtpDefenceEffect::RecordAudit { .. }
                | OtpDefenceEffect::NotifyOtpChallengeBurned { .. } => {}
            }
            assert_eq!(format!("{effect:?}"), "OtpDefenceEffect(..)");
        }
        let defence = AccountOtpDefence::genesis(account(), at(0));
        assert_eq!(format!("{defence:?}"), "AccountOtpDefence(..)");
        assert_eq!(
            format!("{:?}", defence.to_record()),
            "AccountOtpDefenceRecord(..)"
        );
        let rejected = OtpIssueOutcome::Rejected {
            error: OtpDefenceError::Conflict,
            effects: Vec::new(),
        };
        assert_eq!(format!("{rejected:?}"), "OtpIssueOutcome(..)");
        let rejected = OtpBeginOutcome::Rejected {
            error: OtpDefenceError::Conflict,
            effects: Vec::new(),
        };
        assert_eq!(format!("{rejected:?}"), "OtpBeginOutcome(..)");
        let rejected = OtpRecordOutcome::Rejected {
            error: OtpDefenceError::Conflict,
            effects: Vec::new(),
        };
        assert_eq!(format!("{rejected:?}"), "OtpRecordOutcome(..)");
    }

    #[test]
    fn public_code_is_generic_for_every_error() {
        for error in [
            OtpDefenceError::NotAvailable,
            OtpDefenceError::ResendCooldown,
            OtpDefenceError::IssueLimitReached,
            OtpDefenceError::VerificationInFlight,
            OtpDefenceError::Conflict,
            OtpDefenceError::ClockRollback,
            OtpDefenceError::InvalidRecord,
            OtpDefenceError::SnapshotMismatch,
            OtpDefenceError::Overflow,
        ] {
            assert_eq!(error.public_code(), "otp.not_available");
        }
    }
    #[test]
    fn qa_attempt_reuse_and_record_retry_exact() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        issued(&mut defence, 101, OtpPurpose::AccountCreation, 1);
        defence
            .begin_verification(
                challenge_id(100),
                attempt_id(200),
                OtpPurpose::SignIn,
                identity(10),
                at(2),
            )
            .unwrap();
        // Cùng attempt đang bay ở challenge khác: xung đột.
        assert_eq!(
            defence
                .begin_verification(
                    challenge_id(101),
                    attempt_id(200),
                    OtpPurpose::AccountCreation,
                    identity(10),
                    at(3),
                )
                .unwrap_err(),
            OtpDefenceError::Conflict
        );
        let outcome = defence
            .record_outcome(
                challenge_id(100),
                attempt_id(200),
                OtpVerificationOutcome::CodeRejected,
                at(4),
            )
            .unwrap();
        assert!(outcome.effects().is_empty());
        // Retry exact ghi kết cục: AlreadyRecorded, không đếm đôi.
        let generation = defence.generation();
        let outcome = defence
            .record_outcome(
                challenge_id(100),
                attempt_id(200),
                OtpVerificationOutcome::CodeRejected,
                at(5),
            )
            .unwrap();
        assert!(matches!(
            outcome,
            OtpRecordOutcome::AlreadyRecorded {
                outcome: OtpRecordedOutcome::Failed,
                ..
            }
        ));
        assert_eq!(defence.generation(), generation);
        // Attempt đã ghi không mở lần kiểm thứ hai.
        assert_eq!(
            defence
                .begin_verification(
                    challenge_id(100),
                    attempt_id(200),
                    OtpPurpose::SignIn,
                    identity(10),
                    at(6),
                )
                .unwrap_err(),
            OtpDefenceError::Conflict
        );
    }

    #[test]
    fn qa_generation_increments_exactly_once_with_stale_observation() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        issued(&mut defence, 101, OtpPurpose::AccountCreation, 1);
        defence
            .begin_verification(
                challenge_id(100),
                attempt_id(200),
                OtpPurpose::SignIn,
                identity(10),
                at(2),
            )
            .unwrap();
        defence
            .begin_verification(
                challenge_id(101),
                attempt_id(201),
                OtpPurpose::AccountCreation,
                identity(10),
                at(3),
            )
            .unwrap();
        let generation = defence.generation();
        // Admission thứ nhất hết TTL tại 32; ghi đúng challenge
        // thứ hai tại 32: stale + verified trong một lần gọi,
        // generation tăng đúng một.
        let outcome = defence
            .record_outcome(
                challenge_id(101),
                attempt_id(201),
                OtpVerificationOutcome::CodeMatched,
                at(32),
            )
            .unwrap();
        assert!(outcome.effects().is_empty());
        assert_eq!(defence.generation(), generation + 1);
    }

    #[test]
    fn qa_extreme_time_and_generation_fail_closed_without_mutation() {
        // Khẳng định cửa sổ cực trị không qua kiểm tươi.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        let otp = defensive_otp_assertion(&mut defence, 0);
        let extreme = VerifiedPasskeyAssertion::from_server_verification(
            account(),
            PasskeyId::from_uuid(Uuid::from_u128(50)).unwrap(),
            PasskeyProofPurpose::DefensiveAccountAction,
            true,
            at(i64::MIN),
            at(i64::MAX),
        );
        assert_eq!(
            verify_defensive_otp_passkey_pair(
                otp,
                extreme,
                account(),
                identity(10),
                DefensiveGoal::LockAccount,
                at(10),
            )
            .unwrap_err(),
            OtpDefenceError::NotAvailable
        );
        // Issue gần i64::MAX: tràn hạn, không mutate.
        let mut defence = AccountOtpDefence::genesis(account(), at(i64::MAX - 599));
        let before = defence.to_record();
        assert_eq!(
            defence
                .issue(
                    challenge_id(100),
                    OtpPurpose::SignIn,
                    identity(10),
                    at(i64::MAX - 599),
                )
                .unwrap_err(),
            OtpDefenceError::Overflow
        );
        assert_eq!(defence.to_record(), before);
        // Generation MAX trong bản ghi: rehydrate từ chối.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        let mut record = defence.to_record();
        record.generation = u64::MAX;
        assert_eq!(
            AccountOtpDefence::rehydrate(record, account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
    }

    #[test]
    fn qa_rehydrate_rejects_unreachable_states() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        let record = defence.to_record();
        // Challenge sống thiếu bản ghi phát hành.
        let mut broken = record.clone();
        broken.issues.clear();
        assert_eq!(
            AccountOtpDefence::rehydrate(broken, account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
        // Issues vượt trần trạng thái thật.
        let mut broken = record.clone();
        broken.issues = (0..6)
            .map(|index| OtpIssueRecord {
                purpose: OtpPurpose::SignIn,
                email_identity: identity(10),
                issued_at: at(index * 3_600),
            })
            .collect();
        broken.last_event_at = at(5 * 3_600);
        assert_eq!(
            AccountOtpDefence::rehydrate(broken, account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
        // Hai issue cùng mục đích trong cooldown.
        let mut broken = record;
        broken.issues.push(OtpIssueRecord {
            purpose: OtpPurpose::SignIn,
            email_identity: identity(11),
            issued_at: at(30),
        });
        broken.last_event_at = at(30);
        assert_eq!(
            AccountOtpDefence::rehydrate(broken, account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
    }

    #[test]
    fn qa_admission_expiry_capped_at_challenge_expiry() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        let admission = defence
            .begin_verification(
                challenge_id(100),
                attempt_id(200),
                OtpPurpose::SignIn,
                identity(10),
                at(590),
            )
            .unwrap();
        assert_eq!(admission.admission_expires_at(), at(600));
    }

    #[test]
    fn qa_defensive_pair_carries_goal_and_expiry() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        let otp = defensive_otp_assertion(&mut defence, 0);
        let change_id = EmailChangeId::from_uuid(Uuid::from_u128(60)).unwrap();
        let pair = verify_defensive_otp_passkey_pair(
            otp,
            passkey_assertion(PasskeyProofPurpose::DefensiveAccountAction, true, 2, 302),
            account(),
            identity(10),
            DefensiveGoal::CancelEmailChange { change_id },
            at(10),
        )
        .unwrap();
        assert_eq!(pair.goal(), DefensiveGoal::CancelEmailChange { change_id });
        assert_eq!(pair.valid_until(), at(302));
        assert!(pair.is_fresh_at(at(301)));
        assert!(!pair.is_fresh_at(at(302)));
    }

    #[test]
    fn qa_matrix_without_active_passkey_and_replace_primary() {
        use AuthenticationDecision::{Allowed, Denied};
        use AuthenticationGoal::*;
        use PresentedAuthentication::*;
        assert_eq!(
            authentication_decision(LowAssuranceSignIn, PasskeyOnly, false),
            Denied
        );
        for presented in [
            OtpOnly,
            PasskeyOnly,
            OtpAndFreshPasskey,
            TrustedSecondaryDeviceReauth,
        ] {
            assert_eq!(
                authentication_decision(ReplacePrimaryDevice, presented, true),
                Denied
            );
        }
        assert_eq!(
            authentication_decision(ReplacePrimaryDevice, PrimaryDeviceReauth, true),
            Allowed
        );
    }
    #[test]
    fn qa_rehydrate_rejects_replayed_verified_and_reset_failures() {
        // Challenge đã tiêu thụ bị chèn lại vào bản ghi.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        defence
            .begin_verification(
                challenge_id(100),
                attempt_id(200),
                OtpPurpose::SignIn,
                identity(10),
                at(1),
            )
            .unwrap();
        let outcome = defence
            .record_outcome(
                challenge_id(100),
                attempt_id(200),
                OtpVerificationOutcome::CodeMatched,
                at(2),
            )
            .unwrap();
        assert!(outcome.effects().is_empty());
        let mut record = defence.to_record();
        record.last_terminal_challenge_id = None;
        record.challenges.push(OtpChallengeRecord {
            challenge_id: challenge_id(100),
            purpose: OtpPurpose::SignIn,
            email_identity: identity(10),
            issued_at: at(0),
            expires_at: at(600),
            failed_attempts: 0,
            in_flight_attempt_id: None,
            in_flight_begun_at: None,
        });
        assert_eq!(
            AccountOtpDefence::rehydrate(record, account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
        // failed_attempts bị reset về 0 sau lần sai đã ghi.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        assert!(
            fail_once(&mut defence, 100, 200, OtpPurpose::SignIn, 1)
                .effects()
                .is_empty()
        );
        let mut record = defence.to_record();
        record.challenges[0].failed_attempts = 0;
        assert_eq!(
            AccountOtpDefence::rehydrate(record, account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
    }

    #[test]
    fn qa_cross_namespace_uuid_rejected_and_record_round_trips() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        issued(&mut defence, 101, OtpPurpose::AccountCreation, 1);
        // Attempt UUID trùng challenge đang hoạt động khác.
        assert_eq!(
            defence
                .begin_verification(
                    challenge_id(100),
                    attempt_id(101),
                    OtpPurpose::SignIn,
                    identity(10),
                    at(2),
                )
                .unwrap_err(),
            OtpDefenceError::Conflict
        );
        defence
            .begin_verification(
                challenge_id(100),
                attempt_id(200),
                OtpPurpose::SignIn,
                identity(10),
                at(2),
            )
            .unwrap();
        // Challenge UUID trùng attempt đang bay.
        assert_eq!(
            defence
                .issue(
                    challenge_id(200),
                    OtpPurpose::DefensiveOldEmail,
                    identity(10),
                    at(3),
                )
                .unwrap_err(),
            OtpDefenceError::Conflict
        );
        let record = defence.to_record();
        let rebuilt = AccountOtpDefence::rehydrate(record.clone(), account()).unwrap();
        assert_eq!(rebuilt.to_record(), record);
    }

    #[test]
    fn qa_defensive_pair_not_fresh_before_verified_at() {
        let mut defence = AccountOtpDefence::genesis(account(), at(1_000));
        let otp = defensive_otp_assertion(&mut defence, 1_000);
        let pair = verify_defensive_otp_passkey_pair(
            otp,
            passkey_assertion(
                PasskeyProofPurpose::DefensiveAccountAction,
                true,
                1_002,
                1_302,
            ),
            account(),
            identity(10),
            DefensiveGoal::LockAccount,
            at(1_010),
        )
        .unwrap();
        assert!(!pair.is_fresh_at(at(0)));
        assert!(!pair.is_fresh_at(at(1_009)));
        assert!(pair.is_fresh_at(at(1_010)));
    }
    #[test]
    fn qa_rehydrate_rejects_expired_challenge_without_issues() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        let mut record = defence.to_record();
        record.issues.clear();
        record.last_event_at = at(600);
        record.generation = 10;
        assert_eq!(
            AccountOtpDefence::rehydrate(record, account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
    }

    #[test]
    fn qa_attempt_uuid_against_terminal_tombstone_conflicts() {
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        issued(&mut defence, 101, OtpPurpose::AccountCreation, 1);
        // Phát hành tại 600 gỡ challenge 100 hết hạn: tombstone.
        issued(&mut defence, 102, OtpPurpose::DefensiveOldEmail, 600);
        assert_eq!(
            defence
                .begin_verification(
                    challenge_id(102),
                    attempt_id(100),
                    OtpPurpose::DefensiveOldEmail,
                    identity(10),
                    at(600),
                )
                .unwrap_err(),
            OtpDefenceError::Conflict
        );
    }

    #[test]
    fn qa_capped_admission_expiry_at_challenge_expiry_counts_failure_and_burns() {
        // QA độc lập: admission bắt đầu tại 590 bị cap hạn tại
        // hạn challenge 600 (không phải 620). Tại đúng 600
        // admission đã hết hạn nửa mở nên phải tính sai thứ 5
        // fail-closed + witness hết TTL, không được để
        // challenge hết hạn im lặng né nhân chứng.
        let setup = || {
            let mut defence = AccountOtpDefence::genesis(account(), at(0));
            issued(&mut defence, 100, OtpPurpose::SignIn, 0);
            for offset in 0..4_u128 {
                assert!(
                    fail_once(&mut defence, 100, 200 + offset, OtpPurpose::SignIn, 1)
                        .effects()
                        .is_empty()
                );
            }
            let admission = defence
                .begin_verification(
                    challenge_id(100),
                    attempt_id(204),
                    OtpPurpose::SignIn,
                    identity(10),
                    at(590),
                )
                .unwrap();
            assert_eq!(admission.admission_expires_at(), at(600));
            defence
        };
        let pair = burn_pair(204, OtpPurpose::SignIn, 0, true);
        // Ghi muộn khai đúng tại 600: xung đột + cặp đốt hết
        // TTL, generation tăng đúng một, thử lại khai sai là
        // đã ghi không phát trùng.
        let mut defence = setup();
        let generation = defence.generation();
        let outcome = defence.record_outcome(
            challenge_id(100),
            attempt_id(204),
            OtpVerificationOutcome::CodeMatched,
            at(600),
        );
        assert!(matches!(
            outcome,
            OtpRecordOutcome::Rejected {
                error: OtpDefenceError::Conflict,
                ..
            }
        ));
        assert_eq!(outcome.effects(), pair.as_slice());
        assert_eq!(defence.generation(), generation + 1);
        let record = defence.to_record();
        assert!(record.challenges.is_empty());
        assert_eq!(record.last_burn_witness_at, Some(at(600)));
        assert_eq!(record.last_terminal_challenge_id, Some(challenge_id(100)));
        assert_eq!(record.last_attempt_id, Some(attempt_id(204)));
        assert_eq!(
            record.last_attempt_outcome,
            Some(OtpRecordedOutcome::Failed)
        );
        assert_own_record_roundtrip(&defence);
        let retry = defence.record_outcome(
            challenge_id(100),
            attempt_id(204),
            OtpVerificationOutcome::CodeRejected,
            at(601),
        );
        assert!(matches!(
            retry,
            OtpRecordOutcome::AlreadyRecorded {
                outcome: OtpRecordedOutcome::Failed,
                ..
            }
        ));
        assert!(retry.effects().is_empty());
        assert_eq!(defence.generation(), generation + 1);
        // Ghi muộn khai sai tại 600: đã ghi + cặp.
        let mut defence = setup();
        let outcome = defence.record_outcome(
            challenge_id(100),
            attempt_id(204),
            OtpVerificationOutcome::CodeRejected,
            at(600),
        );
        assert!(matches!(
            outcome,
            OtpRecordOutcome::AlreadyRecorded {
                outcome: OtpRecordedOutcome::Failed,
                ..
            }
        ));
        assert_eq!(outcome.effects(), pair.as_slice());
        // Quan sát qua issue khác tại 600: cặp đúng một lần.
        let mut defence = setup();
        let outcome = defence.issue(
            challenge_id(101),
            OtpPurpose::AccountCreation,
            identity(10),
            at(600),
        );
        assert!(matches!(outcome, OtpIssueOutcome::Issued { .. }));
        assert_eq!(outcome.effects(), pair.as_slice());
        // Trước hạn cap một giây admission còn sống: ghi sai
        // trực tiếp là đốt không hết TTL.
        let mut defence = setup();
        let outcome = defence.record_outcome(
            challenge_id(100),
            attempt_id(204),
            OtpVerificationOutcome::CodeRejected,
            at(599),
        );
        assert!(matches!(
            outcome,
            OtpRecordOutcome::Failed { burned: true, .. }
        ));
        assert_eq!(
            outcome.effects(),
            burn_pair(204, OtpPurpose::SignIn, 0, false).as_slice()
        );
        // Sai chưa chạm trần + admission cap hết hạn cùng
        // challenge: tính sai im lặng, challenge terminal,
        // phát hành lại cùng ID xung đột A-B-A không mutate.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        assert!(
            fail_once(&mut defence, 100, 200, OtpPurpose::SignIn, 1)
                .effects()
                .is_empty()
        );
        defence
            .begin_verification(
                challenge_id(100),
                attempt_id(201),
                OtpPurpose::SignIn,
                identity(10),
                at(599),
            )
            .unwrap();
        let generation = defence.generation();
        let outcome = defence.issue(
            challenge_id(101),
            OtpPurpose::AccountCreation,
            identity(10),
            at(600),
        );
        assert!(matches!(outcome, OtpIssueOutcome::Issued { .. }));
        assert!(outcome.effects().is_empty());
        assert_eq!(defence.generation(), generation + 1);
        let record = defence.to_record();
        assert_eq!(record.last_terminal_challenge_id, Some(challenge_id(100)));
        assert_eq!(record.last_attempt_id, Some(attempt_id(201)));
        assert_eq!(record.last_attempt_challenge_id, Some(challenge_id(100)));
        assert_eq!(record.last_burn_witness_at, None);
        assert_own_record_roundtrip(&defence);
        let outcome = defence.issue(
            challenge_id(100),
            OtpPurpose::OldEmailForChange,
            identity(10),
            at(601),
        );
        assert!(matches!(
            outcome,
            OtpIssueOutcome::Rejected {
                error: OtpDefenceError::Conflict,
                ..
            }
        ));
        assert!(outcome.effects().is_empty());
        assert_eq!(defence.generation(), generation + 1);
    }

    #[test]
    fn qa_rehydrate_rejects_cross_namespace_active_challenge_vs_attempt_axes() {
        // QA độc lập: challenge đang hoạt động trùng UUID với
        // attempt của lần thử cuối là không tới được (issue/
        // begin đều chặn trục này), bản ghi chế phải bị từ
        // chối như các trục chéo namespace khác.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        issued(&mut defence, 101, OtpPurpose::AccountCreation, 1);
        assert!(
            fail_once(&mut defence, 101, 200, OtpPurpose::AccountCreation, 2)
                .effects()
                .is_empty()
        );
        let record = defence.to_record();
        assert_own_record_roundtrip(&defence);
        let mut broken = record;
        broken.challenges[0].challenge_id = challenge_id(200);
        assert_eq!(
            AccountOtpDefence::rehydrate(broken, account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
        // Đối xứng: attempt đang bay của challenge sau trùng
        // UUID challenge đang hoạt động đứng trước trong bản
        // ghi cũng không tới được.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        issued(&mut defence, 100, OtpPurpose::SignIn, 0);
        issued(&mut defence, 101, OtpPurpose::AccountCreation, 1);
        let mut broken = defence.to_record();
        broken.challenges[1].in_flight_attempt_id = Some(attempt_id(100));
        broken.challenges[1].in_flight_begun_at = Some(at(2));
        broken.last_event_at = at(2);
        broken.generation = 10;
        assert_eq!(
            AccountOtpDefence::rehydrate(broken, account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
    }

    #[test]
    fn qa_verified_after_failures_all_counts_and_suppressed_burn_order() {
        // Đủ 1..=4 sai trước: chỉ audit, không thông báo,
        // không mở cửa sổ witness.
        for failures in 1..=4_u32 {
            let mut defence = AccountOtpDefence::genesis(account(), at(0));
            issued(&mut defence, 100, OtpPurpose::SignIn, 0);
            for offset in 0..u128::from(failures) {
                assert!(
                    fail_once(&mut defence, 100, 200 + offset, OtpPurpose::SignIn, 1)
                        .effects()
                        .is_empty()
                );
            }
            defence
                .begin_verification(
                    challenge_id(100),
                    attempt_id(210),
                    OtpPurpose::SignIn,
                    identity(10),
                    at(2),
                )
                .unwrap();
            let outcome = defence.record_outcome(
                challenge_id(100),
                attempt_id(210),
                OtpVerificationOutcome::CodeMatched,
                at(3),
            );
            assert!(matches!(outcome, OtpRecordOutcome::Verified { .. }));
            assert_eq!(
                outcome.effects(),
                [OtpDefenceEffect::RecordAudit {
                    attempt_id: attempt_id(210),
                    kind: OtpAuditKind::VerifiedAfterFailures {
                        purpose: OtpPurpose::SignIn,
                        previous_failed_attempts: failures,
                    },
                }]
                .as_slice()
            );
            assert_eq!(defence.to_record().last_burn_witness_at, None);
            assert_own_record_roundtrip(&defence);
        }
        // Đốt quan sát bị nén trong cửa sổ + đúng sau sai cùng
        // lần gọi: chỉ audit verified, bộ đếm nén tăng, mốc
        // witness không đổi, generation tăng đúng một.
        let mut defence = AccountOtpDefence::genesis(account(), at(0));
        assert_eq!(
            burn_now(&mut defence, 100, 200, OtpPurpose::SignIn, 0),
            burn_pair(204, OtpPurpose::SignIn, 0, false)
        );
        issued(&mut defence, 101, OtpPurpose::AccountCreation, 61);
        issued(&mut defence, 102, OtpPurpose::OldEmailForChange, 62);
        for offset in 0..4_u128 {
            assert!(
                fail_once(
                    &mut defence,
                    101,
                    300 + offset,
                    OtpPurpose::AccountCreation,
                    63
                )
                .effects()
                .is_empty()
            );
        }
        assert!(
            fail_once(&mut defence, 102, 400, OtpPurpose::OldEmailForChange, 63)
                .effects()
                .is_empty()
        );
        defence
            .begin_verification(
                challenge_id(101),
                attempt_id(304),
                OtpPurpose::AccountCreation,
                identity(10),
                at(70),
            )
            .unwrap();
        defence
            .begin_verification(
                challenge_id(102),
                attempt_id(401),
                OtpPurpose::OldEmailForChange,
                identity(10),
                at(80),
            )
            .unwrap();
        let generation = defence.generation();
        let outcome = defence.record_outcome(
            challenge_id(102),
            attempt_id(401),
            OtpVerificationOutcome::CodeMatched,
            at(100),
        );
        assert!(matches!(outcome, OtpRecordOutcome::Verified { .. }));
        assert_eq!(
            outcome.effects(),
            [OtpDefenceEffect::RecordAudit {
                attempt_id: attempt_id(401),
                kind: OtpAuditKind::VerifiedAfterFailures {
                    purpose: OtpPurpose::OldEmailForChange,
                    previous_failed_attempts: 1,
                },
            }]
            .as_slice()
        );
        assert_eq!(defence.generation(), generation + 1);
        let record = defence.to_record();
        assert_eq!(record.suppressed_burns, 1);
        assert_eq!(record.last_burn_witness_at, Some(at(0)));
        assert_own_record_roundtrip(&defence);
    }

    #[test]
    fn qa_effects_on_remaining_error_branches_and_saturating_multi_burn() {
        let pair = burn_pair(204, OtpPurpose::SignIn, 0, true);
        // Begin bị VerificationInFlight vẫn mang cặp quan sát
        // đúng một lần; thử lại không phát trùng.
        let mut defence = pending_expired_burn();
        defence
            .begin_verification(
                challenge_id(101),
                attempt_id(300),
                OtpPurpose::AccountCreation,
                identity(10),
                at(20),
            )
            .unwrap();
        let generation = defence.generation();
        let outcome = defence.begin_verification(
            challenge_id(101),
            attempt_id(301),
            OtpPurpose::AccountCreation,
            identity(10),
            at(40),
        );
        assert!(matches!(
            outcome,
            OtpBeginOutcome::Rejected {
                error: OtpDefenceError::VerificationInFlight,
                ..
            }
        ));
        assert_eq!(outcome.effects(), pair.as_slice());
        assert_eq!(defence.generation(), generation + 1);
        let retry = defence.begin_verification(
            challenge_id(101),
            attempt_id(301),
            OtpPurpose::AccountCreation,
            identity(10),
            at(41),
        );
        assert!(matches!(retry, OtpBeginOutcome::Rejected { .. }));
        assert!(retry.effects().is_empty());
        assert_eq!(defence.generation(), generation + 1);
        // Record NotAvailable vẫn mang cặp quan sát đúng một
        // lần, không đếm sai cho attempt lạ.
        let mut defence = pending_expired_burn();
        let generation = defence.generation();
        let outcome = defence.record_outcome(
            challenge_id(101),
            attempt_id(999),
            OtpVerificationOutcome::CodeRejected,
            at(40),
        );
        assert!(matches!(
            outcome,
            OtpRecordOutcome::Rejected {
                error: OtpDefenceError::NotAvailable,
                ..
            }
        ));
        assert_eq!(outcome.effects(), pair.as_slice());
        assert_eq!(defence.generation(), generation + 1);
        assert_eq!(defence.to_record().challenges[0].failed_attempts, 0);
        // Đa đốt khi bộ đếm nén bão hòa: trong cửa sổ giữ
        // nguyên MAX im lặng; qua cửa sổ lần đầu báo MAX rồi
        // reset, lần đốt còn lại đếm nén từ đầu.
        let setup = || {
            let mut defence = AccountOtpDefence::genesis(account(), at(0));
            assert_eq!(
                burn_now(&mut defence, 100, 200, OtpPurpose::SignIn, 0),
                burn_pair(204, OtpPurpose::SignIn, 0, false)
            );
            issued(&mut defence, 101, OtpPurpose::AccountCreation, 61);
            issued(&mut defence, 102, OtpPurpose::OldEmailForChange, 62);
            for offset in 0..4_u128 {
                assert!(
                    fail_once(
                        &mut defence,
                        101,
                        300 + offset,
                        OtpPurpose::AccountCreation,
                        63
                    )
                    .effects()
                    .is_empty()
                );
                assert!(
                    fail_once(
                        &mut defence,
                        102,
                        400 + offset,
                        OtpPurpose::OldEmailForChange,
                        63
                    )
                    .effects()
                    .is_empty()
                );
            }
            defence
                .begin_verification(
                    challenge_id(101),
                    attempt_id(304),
                    OtpPurpose::AccountCreation,
                    identity(10),
                    at(70),
                )
                .unwrap();
            defence
                .begin_verification(
                    challenge_id(102),
                    attempt_id(404),
                    OtpPurpose::OldEmailForChange,
                    identity(10),
                    at(70),
                )
                .unwrap();
            defence.state.suppressed_burns = u32::MAX;
            defence
        };
        let mut defence = setup();
        let generation = defence.generation();
        let outcome = defence.issue(
            challenge_id(103),
            OtpPurpose::NewEmailForChange,
            identity(10),
            at(100),
        );
        assert!(matches!(outcome, OtpIssueOutcome::Issued { .. }));
        assert!(outcome.effects().is_empty());
        assert_eq!(defence.generation(), generation + 1);
        assert_eq!(defence.to_record().suppressed_burns, u32::MAX);
        assert_eq!(defence.to_record().last_burn_witness_at, Some(at(0)));
        let mut defence = setup();
        let generation = defence.generation();
        let outcome = defence.issue(
            challenge_id(103),
            OtpPurpose::NewEmailForChange,
            identity(10),
            at(86_400),
        );
        assert!(matches!(outcome, OtpIssueOutcome::Issued { .. }));
        assert_eq!(
            outcome.effects(),
            burn_pair(304, OtpPurpose::AccountCreation, u32::MAX, true).as_slice()
        );
        assert_eq!(defence.generation(), generation + 1);
        let record = defence.to_record();
        assert_eq!(record.suppressed_burns, 1);
        assert_eq!(record.last_burn_witness_at, Some(at(86_400)));
    }

    #[test]
    fn qa_generation_max_minus_one_mutates_once_then_quarantined() {
        // Generation MAX-1 còn headroom đúng một mutate phát
        // witness; chạm MAX thì mọi đường từ chối không quan
        // sát/mutate/hiệu ứng và bản ghi không dựng lại được.
        let mut record = pending_expired_burn().to_record();
        record.generation = u64::MAX - 1;
        let mut defence = AccountOtpDefence::rehydrate(record, account()).unwrap();
        let outcome = defence.issue(
            challenge_id(102),
            OtpPurpose::OldEmailForChange,
            identity(10),
            at(40),
        );
        assert!(matches!(outcome, OtpIssueOutcome::Issued { .. }));
        assert_eq!(
            outcome.effects(),
            burn_pair(204, OtpPurpose::SignIn, 0, true).as_slice()
        );
        assert_eq!(defence.generation(), u64::MAX);
        let before = defence.to_record();
        let outcome = defence.begin_verification(
            challenge_id(102),
            attempt_id(300),
            OtpPurpose::OldEmailForChange,
            identity(10),
            at(41),
        );
        assert!(matches!(
            outcome,
            OtpBeginOutcome::Rejected {
                error: OtpDefenceError::Overflow,
                ..
            }
        ));
        assert!(outcome.effects().is_empty());
        assert_eq!(defence.to_record(), before);
        assert_eq!(
            AccountOtpDefence::rehydrate(before, account()).unwrap_err(),
            OtpDefenceError::InvalidRecord
        );
    }
}
