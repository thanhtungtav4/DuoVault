//! Một nguồn hằng số chính sách CTO ban hành 20/12/2026
//! (`docs/process/cto-decisions-2026-12-20.md`).
//!
//! Mỗi nhóm hằng ghi mã nguồn CTO của nó (CTO-QUOTA-01, CTO-AUTH-01,
//! CTO-EMAIL-01, CTO-DEVICE-01, CTO-BACKUP-01, CTO-TRANSFER-01,
//! CTO-CLOSE-01, CTO-LEDGER-01, CTO-NOTIFY-01, CTO-SLOT-01,
//! CTO-LOG-01, CTO-BS2-01). Module này chỉ tập trung các con số đã
//! chốt, constructor điền sẵn phần đã chốt của các `*Policy` và
//! hai helper `pub(crate)` dùng chung cho hai operation ledger
//! (kiểm trần, giới hạn làn khẩn cấp) và một helper `pub(crate)`
//! kiểm độ dài cửa sổ bằng chứng cho bốn aggregate không trường
//! policy cửa sổ (lease/lifecycle/item-deletion/space-config);
//! nó **không** phải bằng chứng cổng (gate) nào đã đạt, **không**
//! khóa lựa chọn crypto G2, và **không** chứa giá/hạn mức gói trả
//! phí O11/O12 (vẫn thuộc Smith).
//!
//! Kiểu khớp trường đích thật trong code: giây là `i64` hậu tố
//! `_SECS`, byte là `u64` hậu tố `_BYTES`, đếm theo đúng kiểu trường
//! đích, phần trăm là `u32`; không dùng `Duration`.
//!
//! # Cảnh báo bắt buộc — phần đã thực thi và residual
//!
//! - **Đã thực thi trong domain:** `validate()` của từng policy
//!   chặn trần/sàn CTO đã chốt (reauth/OTP/email-wait, trần hai
//!   operation ledger + làn khẩn cấp 5% theo kind đóng, audit,
//!   lease TTL + phiên tối đa [`MAX_SESSION_SECS`], upload TTL,
//!   notification 7 trục (gồm jitter
//!   ±[`NOTIFICATION_JITTER_PERCENT`]% backoff từng lần thử),
//!   transfer pairing/relay/retention, backup min/max/pin,
//!   closure grant, directive entries) — điểm chặn phủ
//!   struct-literal, gán lại trường `pub` sau khi dựng và record
//!   sửa policy lúc rehydrate. Trần [`MAX_TRUSTED_DEVICES`] thiết
//!   bị `Active` và tần suất đăng ký thiết bị
//!   [`DEVICE_ENROLLMENT_MAX_PER_WINDOW`] lần/
//!   [`DEVICE_ENROLLMENT_WINDOW_SECS`] giây (cảnh báo ở lần thứ
//!   [`DEVICE_ENROLLMENT_WARN_AT`]) thực thi ở `enroll_device` +
//!   rehydrate của sổ thiết bị. TTL miễn tính trùng bản sao di
//!   chuyển [`MIGRATION_COPY_EXEMPTION_TTL_SECS`] + tần suất bắt đầu
//!   [`MIGRATION_MAX_STARTS_PER_WINDOW`]/
//!   [`MIGRATION_START_WINDOW_SECS`] thực thi ở sổ quota
//!   (admission/hold/rehydrate, sàn purge mục di chuyển
//!   `held_at + 30 ngày`); residual xóa bản sao provider thuộc
//!   tầng gọi.
//! - **Đã thực thi — trần cửa sổ assertion/evidence 14 aggregate**
//!   (ánh xạ CTO mục 4, trường dùng chung lấy trần nhỏ hơn, không
//!   dung sai đồng hồ): membership/device-registry/vault-backup/
//!   space-cloud-migration [`AUTH_ASSERTION_WINDOW_SECS`] 300 giây
//!   (CTO bổ sung cho khẳng định xác thực/cấp khóa), account-
//!   creation [`OTP_ASSERTION_WINDOW_SECS`] 600, cloud-connection
//!   [`PROVIDER_ASSERTION_WINDOW_SECS`] 900, device-directive/
//!   upload/account-closure/vault-transfer
//!   [`SYSTEM_EVIDENCE_WINDOW_SECS`] 900 (CTO bổ sung cho bằng
//!   chứng hệ thống/broker/relay/thiết bị); grant chuyển két lấy
//!   `min(max_evidence_window_secs, SENSITIVE_GRANT_WINDOW_SECS)`
//!   nên ghép cặp 900 nhưng grant không quá 300, ảnh chụp quota
//!   upload cũng bị trần độ dài `max_evidence_window_secs`. Reauth
//!   300/grant 300/email OTP 600 đã đúng từ trước, không đổi.
//!   Bốn aggregate không trường policy cửa sổ (lease/lifecycle/
//!   item-deletion/space-config) kiểm hằng đóng tại điểm tiêu thụ,
//!   không thêm trường/tham số policy: lease đồng hiện diện
//!   [`CO_PRESENCE_EVIDENCE_MAX_WINDOW_SECS`] 60 + phê duyệt chủ
//!   [`OWNER_APPROVAL_EVIDENCE_MAX_WINDOW_SECS`] 300 (F9, domain bổ
//!   sung cho `caller_guard` chứ không thay) + xác thực vào phiên
//!   [`AUTH_ASSERTION_WINDOW_SECS`] 300 khi cấp; lifecycle nhạy cảm
//!   [`SENSITIVE_GRANT_WINDOW_SECS`] 300, provider/cloud
//!   [`PROVIDER_ASSERTION_WINDOW_SECS`] 900, hệ thống
//!   [`SYSTEM_EVIDENCE_WINDOW_SECS`] 900; item nhạy cảm 300/provider
//!   900; space-config xác thực [`AUTH_ASSERTION_WINDOW_SECS`] 300 +
//!   reauth [`REAUTHENTICATION_WINDOW_SECS`] 300. Trần chỉ áp độ dài
//!   cửa sổ quan sát, không áp deadline nghiệp vụ.
//! - Operation ledger bất biến, không purge/TTL/eviction: ghi
//!   thường dừng ở `cap - reserve`, kind khẩn cấp đóng ghi tới
//!   `cap` (reserve = 5% cap floor; cap < 20 reserve = 0). Làn
//!   khẩn cấp chỉ áp hai operation ledger, không áp
//!   directive/audit/notification/quota.
//! - **Đã thực thi — vé/proof-of-possession domain**
//!   ([`crate::access_ticket::AccountAccessTickets`], hằng
//!   `TICKET_*` qua [`crate::access_ticket::AccessTicketPolicy::cto`]):
//!   TTL/trần khoảng/outstanding/tần suất cấp/đặt chỗ byte
//!   hậu-thu-hồi H1, PoP/destructive là khẳng định mờ server đã
//!   xác minh; định dạng/ký vé + thuật toán PoP/khóa thiết bị
//!   (Ed25519/PASETO/P-256 ứng viên) chờ ADR G1/G2, proxy/kho
//!   mạnh/DB là residual tầng gọi.
//! - **Đã thực thi ở logic thuần tầng gọi** (`caller_guard`
//!   của `backend/app`, residual spike S10 F1/F3/F4/F6–F10,
//!   chưa nối router/proxy/broker/DB): dung sai đồng hồ
//!   [`CLOCK_SKEW_TOLERANCE_SECS`] (chỉ hiển thị/cảnh báo),
//!   trần cửa sổ bằng chứng hiện diện
//!   [`CO_PRESENCE_EVIDENCE_MAX_WINDOW_SECS`] /
//!   [`OWNER_APPROVAL_EVIDENCE_MAX_WINDOW_SECS`] (domain lease nay
//!   bổ sung cùng trần F9 tại cấp/làm mới/request/rehydrate, guard
//!   tầng gọi giữ nguyên không nới), trần permit
//!   chunk [`TRANSFER_CHUNK_PERMIT_MAX_BYTES`]. Độ trễ lan
//!   truyền thu hồi thật (F5) và byte giao qua socket thật
//!   (F10) vẫn là số đo staging còn thiếu.
//! - **Chưa có cơ chế:** checkpoint, compaction, archival, hạn
//!   mức phụ theo actor/loại sự kiện, trần byte mỗi bản ghi,
//!   tombstone HMAC.
//! - **Trục chưa chốt trần CTO** (tầng cấu hình chịu trách nhiệm,
//!   constructor giữ nguyên giá trị truyền):
//!   `AccountQuotaLedgerPolicy`, quota/suất gói trả phí O11/O12,
//!   `max_plan_items`, retention terminal của directive/quota.
//! - Hằng mồ côi (đã chốt số nhưng chưa có trường/cơ chế đích nào
//!   trong domain tiêu thụ; chỉ là chính sách cho tầng sau, không
//!   phải hành vi đang chạy): [`FREE_STORAGE_BYTES`] (chưa code nào
//!   đổi thành `limit` của gói hiện hành),
//!   [`DEVICE_CACHE_BUFFER_BYTES`],
//!   [`CLOSED_ACCOUNT_EMAIL_QUARANTINE_SECS`],
//!   [`TOMBSTONE_RETENTION_SECS`],
//!   [`EPOCH_CHECKPOINT_MIN_RETENTION_SECS`],
//!   [`OPERATION_RECORD_MAX_BYTES`],
//!   [`SECURITY_AUDIT_RECORD_MAX_BYTES`],
//!   [`SPACE_AUDIT_RECORD_MAX_BYTES`],
//!   [`DEVICE_DIRECTIVE_RECORD_MAX_BYTES`],
//!   [`LEDGER_ACTOR_SUBCAP_TARGET_PERCENT`],
//!   [`LEDGER_EVENT_TYPE_SUBCAP_TARGET_PERCENT`],
//!   [`LEDGER_CHECKPOINT_WARN_TARGET_PERCENT`], [`PUSH_TTL_SECS`],
//!   [`OTP_MAX_CHALLENGES_PER_EMAIL_PER_HOUR`],
//!   [`OTP_MAX_CHALLENGES_PER_DEVICE_PER_HOUR`],
//!   [`OTP_MAX_CHALLENGES_PER_IP_PER_HOUR`] (ba trục
//!   tiền-xác-thực tầng gọi; domain chỉ sở hữu trục tài
//!   khoản/cooldown/attempt),
//!   [`ACCOUNT_CREATION_MAX_PER_DEVICE_PER_HOUR`],
//!   [`ACCOUNT_CREATION_MAX_PER_IP_PER_HOUR`],
//!   [`ACCOUNT_CREATION_WINDOW_SECS`] (CTO-AUTH-01 bổ sung
//!   24/12/2026: hai trục thiết bị/IP gác thử genesis, tiêu
//!   thụ ở limiter tầng app đứng trước facade genesis; domain
//!   không sở hữu cơ chế, không trục email/toàn cục),
//!   [`LOGIN_ATTEMPT_MAX_PER_DEVICE_PER_HOUR`],
//!   [`LOGIN_ATTEMPT_MAX_PER_IP_PER_HOUR`],
//!   [`LOGIN_ATTEMPT_WINDOW_SECS`] (CTO-AUTH-01 bổ sung
//!   24/12/2026: hai trục thiết bị/IP gác thử đăng nhập
//!   tiền-xác-thực, tiêu thụ ở limiter tầng app đã nối
//!   composite login attempt fake, chưa router/HTTP/xác thực
//!   thật; domain không sở hữu cơ chế, không trục
//!   email/tài khoản),
//!   [`INVITE_ISSUE_MAX_PER_ACCOUNT_PER_HOUR`],
//!   [`INVITE_ISSUE_WINDOW_SECS`] (CTO-AUTH-01 bổ sung
//!   24/12/2026: một trục account-chủ gác phát hành lời mời,
//!   tiêu thụ ở limiter tầng app nối vào `issue_invite`;
//!   domain không sở hữu cơ chế, không trục
//!   space/invite/recipient/email/device/IP/session/toàn
//!   cục),
//!   [`INVITE_GENERATION_MAX_PER_ACCOUNT_PER_HOUR`],
//!   [`INVITE_GENERATION_WINDOW_SECS`] (CTO-AUTH-01 bổ sung
//!   25/12/2026: một trục account-chủ riêng gác đọc fence
//!   `generation`, tiêu thụ ở limiter tầng app riêng nối vào
//!   `generation`, không chung bucket/hằng phát hành; domain
//!   không sở hữu cơ chế, không trục
//!   space/invite/recipient/email/device/IP/session/toàn
//!   cục, cấm gác `cancel_invite` mọi hình thức quota),
//!   [`INVITE_CONSUME_MAX_PER_DEVICE_PER_HOUR`],
//!   [`INVITE_CONSUME_MAX_PER_IP_PER_HOUR`],
//!   [`INVITE_CONSUME_WINDOW_SECS`] (CTO-AUTH-01 bổ sung
//!   24/12/2026: hai trục thiết bị/IP gác trình mã/link mời
//!   tại resolver tương lai trước lookup/hash-compare/mint
//!   assertion, tiêu thụ ở limiter tầng app đã nối
//!   composite trình mã/link fake, chưa resolver thật/
//!   router/HTTP;
//!   domain không sở hữu cơ chế, không trục
//!   recipient/space/invite/code-hash/owner/email/session/
//!   toàn cục, không gác `consume_invite` ở endpoint),
//!   [`SPACE_CREATION_MAX_PER_ACCOUNT_PER_HOUR`],
//!   [`SPACE_CREATION_WINDOW_SECS`] (CTO-AUTH-01 bổ sung
//!   24/12/2026: một trục account-chủ gác thử tạo space,
//!   tiêu thụ ở limiter tầng app nối vào facade genesis
//!   space sau probe exact-retry; domain không sở hữu cơ
//!   chế, không trục
//!   space/operation/device/IP/session/email/toàn cục),
//!   [`SPACE_CONFIGURATION_CHANGE_MAX_PER_ACCOUNT_PER_HOUR`],
//!   [`SPACE_CONFIGURATION_CHANGE_WINDOW_SECS`] (CTO-AUTH-01 bổ
//!   sung 25/12/2026: một trục account-chủ gác thử đổi cấu hình
//!   space; limiter/endpoint fake phía app đã tiêu thụ hằng —
//!   bucket riêng, admission một lần, exact-retry đốt quota
//!   không bypass, lỗi generic; qualifier kề claim:
//!   fake/in-memory một tiến trình/Mutex, mất khi restart,
//!   không bằng chứng G1/production/AC; domain không sở hữu cơ
//!   chế, không trục
//!   space/operation/device/IP/session/email/toàn cục).
//!   Hằng `TICKET_*` không còn mồ côi: tiêu thụ bởi
//!   [`crate::access_ticket::AccessTicketPolicy::cto`] +
//!   `validate` của chính sách vé.
//! - **Đã thực thi — giới hạn lần thử khóa khôi phục domain**
//!   ([`crate::recovery_key_attempts::AccountRecoveryKeyAttempts`],
//!   hằng `RECOVERY_KEY_*` CTO-AUTH-01 bổ sung 22/12/2026): sai
//!   liên tiếp 1–4 không chờ, 5→15 phút, 6→1 giờ, 7→4 giờ,
//!   8→12 giờ, từ 9→24 giờ trần (mỗi sai tiếp nạp lại 24 giờ),
//!   không khóa vĩnh viễn; reset khi thành công, xoay khóa
//!   `version + 1` hoặc 30 ngày không sai; tối đa một lần thử
//!   đang bay/tài khoản, TTL 120 giây, hết TTL chưa kết cục tính
//!   một sai fail-closed. Chỉ chặn đường trình khóa khôi phục;
//!   nối endpoint/DB, mint khẳng định đã xác minh khóa và hiển
//!   thị `retry_after` cho phiên đã xác thực là residual tầng
//!   gọi (G1/G2), không chọn crypto/KDF/entropy ở đây.
//! - **Đã thực thi — trần khai báo relay + digest manifest**
//!   (CTO-TRANSFER-01 mục 8 bổ sung 22/12/2026, residual #17
//!   chưa đóng): khai báo relay tối đa
//!   [`RELAY_DECLARED_VAULT_MAX_BYTES`] 5 GiB, hằng độc lập
//!   không alias [`FREE_STORAGE_BYTES`] và không phải hạn mức
//!   gói/quota; công thức trần gói declared + floor(5%) +
//!   16 MiB giữ nguyên (trần gói tối đa 5_653_921_792), chỉ
//!   kênh relay, `Local` không trần khai báo. `manifest_digest`
//!   mờ khác 0 ở mọi kênh ràng nhất quán assertion/aggregate/
//!   record/fingerprint Create/hàng rào kỳ vọng và admission/
//!   sổ/meter relay; digest chỉ chứng minh cùng một manifest
//!   được trình nhất quán, **không** chứng minh khai báo đúng
//!   dung lượng két thật — thuật toán manifest + xác minh tính
//!   thật của khai báo chờ G2.
//! - **Đã thực thi — trần bắt đầu pending thiết bị theo tài khoản
//!   domain** (CTO-DEVICE-01 bổ sung 22/12/2026): begin thành công
//!   tối đa [`PENDING_DEVICE_BEGIN_MAX_PER_HOUR`] lần/
//!   [`PENDING_DEVICE_BEGIN_HOUR_WINDOW_SECS`] giây và
//!   [`PENDING_DEVICE_BEGIN_MAX_PER_DAY`] lần/
//!   [`PENDING_DEVICE_BEGIN_DAY_WINDOW_SECS`] giây, cửa sổ trượt
//!   nửa mở `(now - window, now]` giờ server, đếm mọi ứng viên/
//!   pending/digest của tài khoản, chỉ `PendingCreated` tính, hủy
//!   không hạn mức/cooldown và đăng ký/thu hồi/chuyển máy chính
//!   không bị chặn bởi trần này. Trần này không hứa 10/20 sự kiện
//!   thông báo: một slot mang qua biên cửa sổ có thể hủy/đăng ký
//!   trong cửa sổ nên sự kiện thông báo ba kind tối đa 11/giờ +
//!   21/ngày, lượt gửi tới người nhận (tối đa 11 người nhận/sự
//!   kiện) tối đa 121/giờ + 231/ngày, chưa tính retry giao thông
//!   báo của tầng gọi. Rate-limit endpoint theo IP/
//!   session và mint khẳng định yêu cầu pending là residual tầng
//!   gọi (G1/G4), không phải hành vi domain đang chạy.
//! - **Đã thực thi — cooldown + trần khởi tạo đổi email domain**
//!   (CTO-EMAIL-01 mục 5): sau hủy lần chờ, cả hai đường còn/mất
//!   email cũ bị chặn [`EMAIL_CHANGE_REINITIATION_COOLDOWN_SECS`]
//!   24 giờ (đúng +24 giờ qua); khởi tạo thành công tối đa
//!   [`EMAIL_CHANGE_MAX_INITIATIONS_PER_WINDOW`] lần/
//!   [`EMAIL_CHANGE_INITIATION_WINDOW_SECS`] 30 ngày cửa sổ trượt
//!   nửa mở `(now - window, now]`, tính chung hai đường gồm lần
//!   bị hủy/hoàn tất, thử lại exact/từ chối/hủy/hoàn tất không
//!   tính thêm, prune chỉ khi khởi tạo thành công, lỗi generic
//!   không `retry-after`. Residual G1: persistence lịch sử khởi
//!   tạo + mốc hủy cuối (migration 0012 chưa có cột), endpoint/
//!   rate-limit IP/session là tầng gọi.
use crate::access_ticket::AccessTicketPolicy;
use crate::account_audit_log::AccountAuditLogPolicy;
use crate::account_closure::AccountClosurePolicy;
use crate::account_creation::AccountCreationPolicy;
use crate::cloud_connection::CloudConnectionPolicy;
use crate::device_directive::DeviceDirectivePolicy;
use crate::device_registry::DeviceRegistryPolicy;
use crate::email_change::EmailChangePolicy;
use crate::invite::UnixSeconds;
use crate::lease::{LeasePolicy, LeasePolicyError};
use crate::membership::MembershipPolicy;
use crate::notification_delivery::NotificationDeliveryPolicy;
use crate::operation_ledger::AccountOperationLedgerPolicy;
use crate::sensitive_action::SensitiveActionPolicy;
use crate::space_audit_log::SpaceAuditLogPolicy;
use crate::space_cloud_migration::SpaceCloudMigrationPolicy;
use crate::space_operation_ledger::SpaceOperationLedgerPolicy;
use crate::upload::UploadPolicy;
use crate::vault_backup::{VaultBackupError, VaultBackupPolicy};
use crate::vault_transfer::VaultTransferPolicy;

const SECS_PER_HOUR: i64 = 60 * 60;
const SECS_PER_DAY: i64 = 24 * SECS_PER_HOUR;
const BYTES_PER_GIB: u64 = 1024 * 1024 * 1024;
const BYTES_PER_MIB: u64 = 1024 * 1024;

// --- CTO-QUOTA-01: quota dung lượng ---

/// Hạn mức lưu trữ gói free: 5 GiB byte ciphertext canonical
/// (CTO-QUOTA-01).
pub const FREE_STORAGE_BYTES: u64 = 5 * BYTES_PER_GIB;
/// Buffer bộ đệm nội dung đã xem mặc định mỗi thiết bị: 2 GiB
/// (CTO-QUOTA-01; chỉnh/tắt được theo FR-09a, không phải hạn mức
/// cộng thêm).
pub const DEVICE_CACHE_BUFFER_BYTES: u64 = 2 * BYTES_PER_GIB;
/// Trần phụ đóng góp của mỗi thành viên không phải chủ: 25% hạn
/// mức free (CTO-QUOTA-01).
pub const MEMBER_CONTRIBUTION_SUBCAP_BYTES: u64 = member_contribution_subcap(FREE_STORAGE_BYTES);

/// CTO-QUOTA-01: làm tròn xuống, không nhân trước nên an toàn cả ở u64::MAX.
pub(crate) const fn member_contribution_subcap(space_limit: u64) -> u64 {
    space_limit / 4
}
/// TTL đặt chỗ upload: 24 giờ (CTO-QUOTA-01).
pub const UPLOAD_RESERVATION_TTL_SECS: i64 = 24 * SECS_PER_HOUR;
/// TTL miễn tính trùng bản sao di chuyển: 7 ngày kể từ `held_at`
/// (CTO-QUOTA-01, ratify bổ sung 20/12/2026). Hết TTL, bản sao còn
/// `Held` tính lại vào quota trong admission đặt chỗ/giữ mới của sổ
/// quota; domain không tự xóa bản sao phía provider (nghĩa vụ tầng
/// gọi, residual ghi ở docs CTO mục 16 #13).
pub const MIGRATION_COPY_EXEMPTION_TTL_SECS: i64 = 7 * SECS_PER_DAY;
/// Tần suất bắt đầu di chuyển tối đa mỗi tài khoản trong một cửa sổ
/// trượt (CTO-QUOTA-01, ratify bổ sung 20/12/2026): 3 lần, đếm theo
/// `held_at` của mọi mục bản sao còn theo dõi kể cả đã `Released`,
/// thực thi ở `hold_migration_copy` của sổ quota; mục di chuyển
/// chỉ purge khi qua cả retention lẫn sàn `held_at + 30 ngày` nên
/// purge không xóa được lịch sử đếm trong cửa sổ (docs CTO #13).
pub const MIGRATION_MAX_STARTS_PER_WINDOW: u32 = 3;
/// Độ dài cửa sổ trượt tần suất bắt đầu di chuyển: 30 ngày
/// (CTO-QUOTA-01, ratify bổ sung 20/12/2026), nửa mở
/// `(held_at_mới - 2_592_000, held_at_mới]` theo giờ server.
pub const MIGRATION_START_WINDOW_SECS: i64 = 30 * SECS_PER_DAY;

// --- CTO-AUTH-01: reauth, OTP, grant nhạy cảm ---

/// Cửa sổ xác thực lại tối đa: 300 giây (CTO-AUTH-01).
pub const REAUTHENTICATION_WINDOW_SECS: i64 = 300;
/// Cửa sổ grant nhạy cảm tối đa: 300 giây (CTO-AUTH-01). Hằng
/// riêng, không alias [`REAUTHENTICATION_WINDOW_SECS`]: hai cửa sổ
/// trùng số hôm nay nhưng là hai quyết định độc lập.
pub const SENSITIVE_GRANT_WINDOW_SECS: i64 = 300;
/// Cửa sổ khẳng định OTP tối đa: 600 giây (CTO-AUTH-01).
pub const OTP_ASSERTION_WINDOW_SECS: i64 = 600;
/// Tuổi thọ mã/challenge OTP: 600 giây nửa mở
/// `[issued_at, issued_at + 600)` (CTO-AUTH-01). Hằng riêng,
/// không alias [`OTP_ASSERTION_WINDOW_SECS`]: trùng số hôm nay
/// nhưng là hai quyết định độc lập.
pub const OTP_CHALLENGE_TTL_SECS: i64 = 600;
/// Số lần thử sai tối đa trên một challenge OTP; lần sai thứ 5
/// đốt challenge (CTO-AUTH-01).
pub const OTP_MAX_FAILED_ATTEMPTS_PER_CHALLENGE: u32 = 5;
/// Cooldown gửi lại OTP cùng mục đích: 60 giây kể từ lần phát
/// hành trước của mục đích đó, bất kể danh tính email đích
/// (CTO-AUTH-01).
pub const OTP_RESEND_COOLDOWN_SECS: i64 = 60;
/// Trần challenge OTP phát hành cho một tài khoản trong cửa sổ
/// trượt một giờ, dùng chung mọi mục đích/danh tính
/// (CTO-AUTH-01, trần toàn cục theo tài khoản). Trần theo email
/// đích/thiết bị/IP là chiều tiền-xác-thực độc lập ở tầng gọi
/// ([`OTP_MAX_CHALLENGES_PER_EMAIL_PER_HOUR`],
/// [`OTP_MAX_CHALLENGES_PER_DEVICE_PER_HOUR`],
/// [`OTP_MAX_CHALLENGES_PER_IP_PER_HOUR`]); domain không sở hữu
/// ba trục đó, nối endpoint/persistence là residual G1.
pub const OTP_MAX_CHALLENGES_PER_ACCOUNT_PER_HOUR: u32 = 5;
/// Trần challenge OTP phát hành tới một email đích trong cửa sổ
/// trượt một giờ, tiền-xác-thực ở tầng gọi (CTO-AUTH-01). Hằng
/// riêng, không alias trần tài khoản/thiết bị: trùng số hôm nay
/// nhưng là quyết định độc lập; chạm trần không phải lockout
/// tài khoản.
pub const OTP_MAX_CHALLENGES_PER_EMAIL_PER_HOUR: u32 = 5;
/// Trần challenge OTP phát hành cho một thiết bị trình diện
/// trong cửa sổ trượt một giờ, tiền-xác-thực ở tầng gọi
/// (CTO-AUTH-01). Hằng riêng, không alias trần tài khoản/email.
pub const OTP_MAX_CHALLENGES_PER_DEVICE_PER_HOUR: u32 = 5;
/// Trần challenge OTP phát hành từ một IP nguồn trong cửa sổ
/// trượt một giờ, tiền-xác-thực ở tầng gọi (CTO-AUTH-01).
pub const OTP_MAX_CHALLENGES_PER_IP_PER_HOUR: u32 = 20;
/// Độ dài cửa sổ trượt trần phát hành OTP: 3.600 giây nửa mở
/// `(now - 3_600, now]` (CTO-AUTH-01).
pub const OTP_ISSUE_WINDOW_SECS: i64 = SECS_PER_HOUR;
/// Trần thử genesis (tạo tài khoản) cho một thiết bị trình
/// diện trong cửa sổ trượt một giờ, ở tầng gọi đứng trước
/// facade genesis (CTO-AUTH-01, CTO bổ sung 24/12/2026). Hằng
/// riêng, không alias trần thiết bị OTP: trùng số hôm nay để
/// luồng thật không bị genesis chặn chặt hơn cổng OTP thượng
/// nguồn, nhưng là quyết định độc lập; chạm trần không phải
/// lockout tài khoản. Không trục email: genesis nằm sau OTP,
/// trục email đếm trước plan chỉ tạo khóa-nạn-nhân mới.
pub const ACCOUNT_CREATION_MAX_PER_DEVICE_PER_HOUR: u32 = 5;
/// Trần thử genesis từ một IP nguồn trong cửa sổ trượt một
/// giờ, ở tầng gọi đứng trước facade genesis (CTO-AUTH-01,
/// CTO bổ sung 24/12/2026). Hằng riêng, không alias trần IP
/// OTP; chạm trần không phải lockout tài khoản.
pub const ACCOUNT_CREATION_MAX_PER_IP_PER_HOUR: u32 = 20;
/// Độ dài cửa sổ trượt trần thử genesis: 3.600 giây nửa mở
/// `(now - 3_600, now]` (CTO-AUTH-01, CTO bổ sung
/// 24/12/2026). Hằng riêng, không alias
/// [`OTP_ISSUE_WINDOW_SECS`].
pub const ACCOUNT_CREATION_WINDOW_SECS: i64 = SECS_PER_HOUR;
/// Trần thử đăng nhập (trình credential tiền-xác-thực) cho
/// một thiết bị trình diện trong cửa sổ trượt một giờ, ở tầng
/// gọi trước lookup/kiểm credential (CTO-AUTH-01, CTO bổ
/// sung 24/12/2026). Hằng riêng, không alias trần thiết bị
/// OTP/genesis: login thường xuyên hơn genesis/phát hành OTP
/// nên trần cao hơn; đây là chống lạm dụng theo nguồn, không
/// phải ngân sách đoán theo đích (OTP/khóa khôi phục có ngân
/// sách domain riêng, passkey mật mã). Không trục
/// email/tài khoản: khóa-nạn-nhân + oracle liệt kê. Chạm
/// trần không phải lockout tài khoản.
pub const LOGIN_ATTEMPT_MAX_PER_DEVICE_PER_HOUR: u32 = 20;
/// Trần thử đăng nhập từ một IP nguồn trong cửa sổ trượt một
/// giờ, tiền-xác-thực ở tầng gọi (CTO-AUTH-01, CTO bổ sung
/// 24/12/2026). Hằng riêng, không alias trần IP OTP/genesis;
/// chạm trần không phải lockout tài khoản.
pub const LOGIN_ATTEMPT_MAX_PER_IP_PER_HOUR: u32 = 60;
/// Độ dài cửa sổ trượt trần thử đăng nhập: 3.600 giây nửa mở
/// `(now - 3_600, now]` (CTO-AUTH-01, CTO bổ sung
/// 24/12/2026). Hằng riêng, không alias
/// [`OTP_ISSUE_WINDOW_SECS`]/[`ACCOUNT_CREATION_WINDOW_SECS`].
pub const LOGIN_ATTEMPT_WINDOW_SECS: i64 = SECS_PER_HOUR;
/// Trần phát hành lời mời cho một tài khoản-chủ trong cửa sổ
/// trượt một giờ, ở tầng gọi nối vào `issue_invite` sau cổng
/// scope tươi + chủ bundle bằng scope (CTO-AUTH-01, CTO bổ
/// sung 24/12/2026). Hằng riêng, không alias trần tài khoản
/// OTP: phát hành là thao tác sau xác thực, một trục
/// account-chủ duy nhất — không trục
/// space/invite/recipient/email/device/IP/session/toàn cục
/// (xoay space/phiên/thiết bị/IP không lách; mọi space của
/// cùng một chủ dùng chung quota). Chỉ gác phát hành:
/// `generation` đọc fence có trần riêng
/// ([`INVITE_GENERATION_MAX_PER_ACCOUNT_PER_HOUR`], bucket
/// riêng không chung hằng này), `cancel_invite` thu hồi
/// fail-safe cấm gác mọi hình thức quota và `consume_invite`
/// bind exact ở endpoint cố ý không gác (lý do ở limiter
/// tầng app; đoán mã/link là rate-limit resolver tương
/// lai). Chạm trần không phải lockout tài khoản.
pub const INVITE_ISSUE_MAX_PER_ACCOUNT_PER_HOUR: u32 = 10;
/// Độ dài cửa sổ trượt trần phát hành lời mời: 3.600 giây nửa
/// mở `(now - 3_600, now]` (CTO-AUTH-01, CTO bổ sung
/// 24/12/2026). Hằng riêng, không alias
/// [`OTP_ISSUE_WINDOW_SECS`]/[`ACCOUNT_CREATION_WINDOW_SECS`]/
/// [`LOGIN_ATTEMPT_WINDOW_SECS`]. Burst biên cửa sổ trượt tối
/// đa 20 lần phát hành trong một khoảng một giờ; không trần
/// ngày trong slice này.
pub const INVITE_ISSUE_WINDOW_SECS: i64 = SECS_PER_HOUR;
/// Trần đọc fence lời mời (`generation`) cho một tài
/// khoản-chủ trong cửa sổ trượt một giờ, ở tầng gọi nối vào
/// `generation` sau cổng scope tươi + chủ bundle bằng scope
/// (CTO-AUTH-01, CTO bổ sung 25/12/2026). Hằng riêng, không
/// alias trần phát hành lời mời
/// [`INVITE_ISSUE_MAX_PER_ACCOUNT_PER_HOUR`]: đọc fence
/// không tạo mã/link/notification hay hiệu ứng nào (mint ở
/// phát hành đã gác riêng 10/giờ), chi phí spam là probe
/// derivation + contention guard bundles mỗi lần gọi nên
/// trần đọc cao hơn trần phát hành nhưng vẫn chặn polling
/// fence không giới hạn — cấm polling fence quá trần này.
/// Một trục account-chủ duy nhất, bucket riêng không chung
/// phát hành: không trục
/// space/invite/recipient/email/device/IP/session/toàn cục
/// (xoay space/phiên/thiết bị/IP không lách; mọi space của
/// cùng một chủ dùng chung quota đọc). Chỉ gác `generation`:
/// cấm gác `cancel_invite` mọi hình thức quota (thu hồi
/// fail-safe), `consume_invite`/`reject_join`/
/// `complete_join` cố ý không gác ở endpoint (lý do ở
/// limiter tầng app). Chạm trần không phải lockout tài
/// khoản và không chặn phát hành/hủy bằng quota riêng của
/// chúng.
pub const INVITE_GENERATION_MAX_PER_ACCOUNT_PER_HOUR: u32 = 60;
/// Độ dài cửa sổ trượt trần đọc fence lời mời: 3.600 giây
/// nửa mở `(now - 3_600, now]` (CTO-AUTH-01, CTO bổ sung
/// 25/12/2026). Hằng riêng, không alias
/// [`INVITE_ISSUE_WINDOW_SECS`]/
/// [`OTP_ISSUE_WINDOW_SECS`]/[`ACCOUNT_CREATION_WINDOW_SECS`]/
/// [`LOGIN_ATTEMPT_WINDOW_SECS`]. Burst biên cửa sổ trượt
/// tối đa 120 lần đọc trong một khoảng một giờ; không trần
/// ngày trong slice này.
pub const INVITE_GENERATION_WINDOW_SECS: i64 = SECS_PER_HOUR;
/// Trần trình mã/link mời cho một thiết bị trình diện
/// trong cửa sổ trượt một giờ, ở tầng gọi tại resolver
/// tương lai trước lookup/hash-compare/mint assertion
/// (CTO-AUTH-01, CTO bổ sung 24/12/2026). Hằng riêng, không
/// alias trần thiết bị OTP/genesis/login: đây là trần nguồn
/// chống lạm dụng/CPU, không phải ngân sách đoán theo lời
/// mời — mã ngắn entropy thấp phải chốt lại entropy/ngân
/// sách theo đích trước khi nối dây. Không trục
/// recipient/space/invite/code-hash/owner/email/session/
/// toàn cục (khóa-nạn-nhân + oracle tồn tại lời mời); không
/// gác `consume_invite` ở endpoint. Chạm trần không phải
/// lockout tài khoản/space/lời mời.
pub const INVITE_CONSUME_MAX_PER_DEVICE_PER_HOUR: u32 = 10;
/// Trần trình mã/link mời từ một IP nguồn trong cửa sổ
/// trượt một giờ, tại resolver tương lai trước lookup
/// (CTO-AUTH-01, CTO bổ sung 24/12/2026). Hằng riêng, không
/// alias trần IP OTP/genesis/login; chạm trần không phải
/// lockout tài khoản/space/lời mời.
pub const INVITE_CONSUME_MAX_PER_IP_PER_HOUR: u32 = 30;
/// Độ dài cửa sổ trượt trần trình mã/link mời: 3.600 giây
/// nửa mở `(now - 3_600, now]` (CTO-AUTH-01, CTO bổ sung
/// 24/12/2026). Hằng riêng, không alias
/// [`OTP_ISSUE_WINDOW_SECS`]/[`ACCOUNT_CREATION_WINDOW_SECS`]/
/// [`LOGIN_ATTEMPT_WINDOW_SECS`]/[`INVITE_ISSUE_WINDOW_SECS`]/
/// [`INVITE_GENERATION_WINDOW_SECS`].
/// Burst biên cửa sổ trượt tối đa 20 lần trình/thiết bị và
/// 60 lần trình/IP trong một khoảng một giờ; không trần
/// ngày trong slice này.
pub const INVITE_CONSUME_WINDOW_SECS: i64 = SECS_PER_HOUR;
/// Trần thử tạo space cho một tài khoản-chủ trong cửa sổ
/// trượt một giờ, ở tầng gọi nối vào facade genesis space
/// sau cổng scope tươi + probe exact-retry read-only
/// (CTO-AUTH-01, CTO bổ sung 24/12/2026). Hằng riêng, không
/// alias trần account-chủ phát hành lời mời: trùng số hôm
/// nay nhưng là quyết định độc lập — tạo space là thao tác
/// sau xác thực, một trục account-chủ duy nhất, không trục
/// space/operation/device/IP/session/email/toàn cục (xoay
/// phiên/thiết bị/IP không lách; mọi space của cùng một chủ
/// dùng chung quota). Exact-retry đã commit ack qua probe
/// không qua limiter; mọi đường còn lại (unseen/conflict/
/// phiên chết/poison) admission đúng một lần, tiêu hao
/// không hoàn kể cả plan/store từ chối. Chạm trần không
/// phải lockout tài khoản.
pub const SPACE_CREATION_MAX_PER_ACCOUNT_PER_HOUR: u32 = 10;
/// Độ dài cửa sổ trượt trần thử tạo space: 3.600 giây nửa
/// mở `(now - 3_600, now]` (CTO-AUTH-01, CTO bổ sung
/// 24/12/2026). Hằng riêng, không alias
/// [`OTP_ISSUE_WINDOW_SECS`]/[`ACCOUNT_CREATION_WINDOW_SECS`]/
/// [`LOGIN_ATTEMPT_WINDOW_SECS`]/[`INVITE_ISSUE_WINDOW_SECS`]/
/// [`INVITE_GENERATION_WINDOW_SECS`]/
/// [`INVITE_CONSUME_WINDOW_SECS`]. Burst biên cửa sổ trượt
/// tối đa 20 lần thử trong một khoảng một giờ; không trần
/// ngày trong slice này.
pub const SPACE_CREATION_WINDOW_SECS: i64 = SECS_PER_HOUR;
/// Trần thử đổi cấu hình space cho một tài khoản-chủ trong cửa
/// sổ trượt một giờ, ở tầng gọi gác
/// `change_configuration` (CTO-AUTH-01, CTO bổ sung
/// 25/12/2026). Hằng riêng, không alias trần account-chủ tạo
/// space/phát hành lời mời: trùng số hôm nay nhưng là quyết
/// định độc lập — đổi cấu hình là thao tác sau xác thực của
/// chủ, **một trục account-chủ duy nhất**, không trục
/// space/operation/device/IP/session/email/toàn cục (xoay
/// phiên/thiết bị/IP/space đích không lách; mọi space của cùng
/// một chủ dùng chung quota). Limiter/endpoint fake phía app
/// đã tiêu thụ hằng: bucket riêng, thứ tự `require_fresh` →
/// cổng khớp chủ/khóa/email không đốt quota → admission đúng
/// một lần → probe `TrustedPrimary` guard giữ qua bound → một
/// lần bound, exact-retry đốt quota không bypass, admission
/// không hoàn/reset, mọi lỗi generic
/// `space.configuration_not_available` — qualifier kề claim:
/// fake/in-memory một tiến trình/Mutex, mất khi restart,
/// không bằng chứng G1/production/AC, HTTP thật vẫn BLOCK.
/// Chạm trần không phải lockout tài khoản.
pub const SPACE_CONFIGURATION_CHANGE_MAX_PER_ACCOUNT_PER_HOUR: u32 = 10;
/// Độ dài cửa sổ trượt trần thử đổi cấu hình space: 3.600 giây
/// nửa mở `(now - 3_600, now]` (CTO-AUTH-01, CTO bổ sung
/// 25/12/2026). Hằng riêng, không alias
/// [`SPACE_CREATION_WINDOW_SECS`]/[`INVITE_ISSUE_WINDOW_SECS`]/
/// [`OTP_ISSUE_WINDOW_SECS`]. Burst biên cửa sổ trượt tối đa 20
/// lần thử trong một khoảng một giờ; không trần ngày trong
/// slice này. Limiter fake phía app đã tiêu thụ (doc hằng trần
/// trên, cùng qualifier fake/in-memory).
pub const SPACE_CONFIGURATION_CHANGE_WINDOW_SECS: i64 = SECS_PER_HOUR;
/// TTL admission một lần kiểm mã OTP đang bay: 30 giây nửa mở
/// (CTO-AUTH-01, CTO bổ sung 22/12/2026). Hết TTL chưa ghi kết
/// cục tính đúng một lần sai fail-closed.
pub const OTP_VERIFICATION_ADMISSION_TTL_SECS: i64 = 30;
/// Cửa sổ nhân chứng đốt challenge OTP: 24 giờ nửa mở kể từ
/// lần witness trước (CTO-AUTH-01/CTO-NOTIFY-01 bổ sung
/// 22/12/2026). Trong cửa sổ, challenge bị đốt ở lần sai thứ
/// 5 chỉ tăng bộ đếm nén của tài khoản, không audit/thông báo
/// mới: tối đa một cặp audit + thông báo đốt OTP mỗi tài
/// khoản trong 24 giờ, payload lần witness kế tiếp báo số
/// lần đốt đã nén từ lần witness trước rồi reset bộ đếm.
/// Thành công không reset cửa sổ/bộ đếm. Hằng riêng, không
/// alias [`SECS_PER_DAY`]: trùng số hôm nay nhưng là quyết
/// định độc lập.
pub const OTP_BURN_WITNESS_WINDOW_SECS: i64 = 24 * SECS_PER_HOUR;
/// Cửa sổ khẳng định passkey đã xác minh tối đa: 300 giây
/// (CTO-AUTH-01, CTO bổ sung 22/12/2026). Hằng riêng, không
/// alias [`AUTH_ASSERTION_WINDOW_SECS`]/[`REAUTHENTICATION_WINDOW_SECS`]:
/// trùng số hôm nay nhưng là quyết định độc lập. Passkey tươi
/// cho phòng thủ còn bắt buộc user-verified.
pub const PASSKEY_ASSERTION_WINDOW_SECS: i64 = 300;
/// Cửa sổ khẳng định xác thực/cấp khóa tối đa: 300 giây
/// (CTO-AUTH-01, CTO bổ sung 20/12/2026 khi ánh xạ trần cửa sổ
/// từng aggregate). Hằng riêng, không alias
/// [`REAUTHENTICATION_WINDOW_SECS`]/[`SENSITIVE_GRANT_WINDOW_SECS`]:
/// trùng số hôm nay nhưng là quyết định độc lập. Áp trường dùng
/// chung của membership/device-registry/vault-backup/
/// space-cloud-migration (trường gộp nhiều loại khẳng định lấy
/// trần nhỏ hơn).
pub const AUTH_ASSERTION_WINDOW_SECS: i64 = 300;
/// Cửa sổ khẳng định provider/cloud tối đa: 900 giây
/// (CTO-AUTH-01, 15 phút). Hằng riêng, không alias
/// [`SYSTEM_EVIDENCE_WINDOW_SECS`].
pub const PROVIDER_ASSERTION_WINDOW_SECS: i64 = 900;
/// Cửa sổ bằng chứng hệ thống/broker/relay/thiết bị tối đa: 900
/// giây (CTO-AUTH-01, CTO bổ sung 20/12/2026). Hằng riêng, không
/// alias [`PROVIDER_ASSERTION_WINDOW_SECS`]. Áp device-directive/
/// upload/account-closure/vault-transfer; grant chuyển két vẫn
/// bị trần nhỏ hơn [`SENSITIVE_GRANT_WINDOW_SECS`].
pub const SYSTEM_EVIDENCE_WINDOW_SECS: i64 = 900;

/// Số lần sai liên tiếp đầu tiên bắt đầu cooldown trình khóa khôi
/// phục: lần sai thứ 5 (CTO-AUTH-01, CTO bổ sung 22/12/2026).
/// Sai liên tiếp 1–4 không chờ; khóa 256-bit nên giới hạn này
/// chống oracle/lạm dụng/audit, không khóa vĩnh viễn.
pub const RECOVERY_KEY_COOLDOWN_START_FAILURES: u32 = 5;
/// Cooldown sau lần sai liên tiếp thứ 5: 15 phút
/// (CTO-AUTH-01, CTO bổ sung 22/12/2026).
pub const RECOVERY_KEY_COOLDOWN_5_FAILURES_SECS: i64 = 15 * 60;
/// Cooldown sau lần sai liên tiếp thứ 6: 1 giờ
/// (CTO-AUTH-01, CTO bổ sung 22/12/2026).
pub const RECOVERY_KEY_COOLDOWN_6_FAILURES_SECS: i64 = SECS_PER_HOUR;
/// Cooldown sau lần sai liên tiếp thứ 7: 4 giờ
/// (CTO-AUTH-01, CTO bổ sung 22/12/2026).
pub const RECOVERY_KEY_COOLDOWN_7_FAILURES_SECS: i64 = 4 * SECS_PER_HOUR;
/// Cooldown sau lần sai liên tiếp thứ 8: 12 giờ
/// (CTO-AUTH-01, CTO bổ sung 22/12/2026).
pub const RECOVERY_KEY_COOLDOWN_8_FAILURES_SECS: i64 = 12 * SECS_PER_HOUR;
/// Cooldown trần từ lần sai liên tiếp thứ 9 trở đi: 24 giờ, mỗi
/// lần sai tiếp nạp lại đúng trần này, không tăng thêm và không
/// khóa vĩnh viễn (CTO-AUTH-01, CTO bổ sung 22/12/2026).
pub const RECOVERY_KEY_COOLDOWN_MAX_SECS: i64 = 24 * SECS_PER_HOUR;
/// Số lần sai liên tiếp đầu tiên chạm trần cooldown 24 giờ: lần
/// sai thứ 9 (CTO-AUTH-01, CTO bổ sung 22/12/2026).
pub const RECOVERY_KEY_COOLDOWN_MAX_FAILURES: u32 = 9;
/// Thời gian không sai để bộ đếm sai liên tiếp tự decay về 0: 30
/// ngày kể từ lần sai cuối (CTO-AUTH-01, CTO bổ sung
/// 22/12/2026). Thành công và xoay khóa `version + 1` cũng reset
/// ngay, không chờ decay.
pub const RECOVERY_KEY_FAILURE_DECAY_SECS: i64 = 30 * SECS_PER_DAY;
/// TTL một lần thử trình khóa khôi phục đang bay: 120 giây nửa
/// mở `[begun_at, begun_at + 120)`; hết TTL chưa ghi kết cục tính
/// đúng một sai fail-closed (CTO-AUTH-01, CTO bổ sung
/// 22/12/2026).
pub const RECOVERY_KEY_ATTEMPT_TTL_SECS: i64 = 120;
/// Trần lần thử trình khóa khôi phục đang bay mỗi tài khoản: 1,
/// dùng chung mọi mục đích trình khóa, không tách theo
/// IP/thiết bị/mục đích (CTO-AUTH-01, CTO bổ sung 22/12/2026).
pub const RECOVERY_KEY_MAX_IN_FLIGHT_ATTEMPTS: u32 = 1;
/// Lần sai liên tiếp phát thông báo khóa tạm đầu tiên trong một
/// chuỗi sai: lần thứ 5 (CTO-AUTH-01, CTO bổ sung 22/12/2026).
pub const RECOVERY_KEY_NOTIFY_FIRST_FAILURES: u32 = 5;
/// Lần sai liên tiếp phát thông báo khóa tạm thứ hai (cuối) trong
/// một chuỗi sai: lần thứ 9; các lần 6–8 và từ 10 trở đi không
/// thông báo lại, tối đa hai thông báo mỗi chuỗi
/// (CTO-AUTH-01, CTO bổ sung 22/12/2026).
pub const RECOVERY_KEY_NOTIFY_SECOND_FAILURES: u32 = 9;

/// Độ dài cửa sổ bằng chứng có vượt trần đóng `max_window_secs`
/// không: cửa sổ không dương hoặc tràn miền (`valid_until -
/// observed_at` không biểu diễn được) đều tính là quá dài,
/// fail-closed; đúng trần được chấp nhận. Dùng chung cho bốn
/// aggregate không trường policy cửa sổ (lease/lifecycle/
/// item-deletion/space-config), mỗi aggregate tự ánh xạ `true`
/// sang lỗi cửa sổ quá dài của mình và tự chốt thứ tự kiểm
/// (gắn kết/độ dài/độ tươi) tại điểm tiêu thụ.
pub(crate) fn evidence_window_too_long(
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
    max_window_secs: i64,
) -> bool {
    match valid_until.get().checked_sub(observed_at.get()) {
        Some(window) => !(1..=max_window_secs).contains(&window),
        None => true,
    }
}

// --- CTO-AUTH-01 bổ sung: khóa tài khoản phòng thủ ---

/// Thời gian chờ hủy trước khi mở khóa tài khoản có hiệu lực:
/// 24 giờ (CTO-AUTH-01 bổ sung 22/12/2026). Khởi tạo mở chỉ đặt
/// deadline `initiated_at + ACCOUNT_UNLOCK_WAIT_SECS`; tài khoản
/// vẫn khóa trong suốt thời gian chờ và chỉ mở khi một mutation
/// effectuate/quan sát tại hoặc sau deadline, không tự mở theo
/// đồng hồ. Không phải trường policy: hằng đóng thực thi ở
/// [`crate::account_lock`] + rehydrate.
pub const ACCOUNT_UNLOCK_WAIT_SECS: i64 = 24 * SECS_PER_HOUR;
/// Trần khởi tạo mở khóa tối đa mỗi tài khoản trong một cửa sổ
/// trượt (CTO-AUTH-01 bổ sung 22/12/2026): 3 lần, đếm xuyên
/// episode khóa, hủy mở không hoàn hạn mức. Không phải trường
/// policy: hằng đóng thực thi ở [`crate::account_lock`] +
/// rehydrate.
pub const ACCOUNT_UNLOCK_INITIATE_MAX_PER_WINDOW: u32 = 3;
/// Độ dài cửa sổ trượt trần khởi tạo mở khóa: 24 giờ
/// (CTO-AUTH-01 bổ sung 22/12/2026), nửa mở
/// `(now - 86_400, now]` theo giờ server, không theo ngày lịch.
pub const ACCOUNT_UNLOCK_INITIATE_WINDOW_SECS: i64 = 24 * SECS_PER_HOUR;

// --- CTO-EMAIL-01: đổi email ---

/// Thời gian chờ an toàn khi đổi email mất email cũ: 72 giờ
/// (CTO-EMAIL-01).
pub const EMAIL_CHANGE_SAFETY_WAIT_SECS: i64 = 72 * SECS_PER_HOUR;
/// Cooldown khởi tạo lại đổi email sau khi một lần chờ bị hủy:
/// 24 giờ kể từ mốc hủy (CTO-EMAIL-01 mục 5), chặn cả đường còn
/// email cũ lẫn mất email cũ khi `now < last_cancelled_at + 86_400`
/// (đúng mốc +24 giờ qua được). Không phải trường policy: hằng
/// đóng thực thi ở [`crate::email_change::AccountEmailChange`] +
/// rehydrate; lỗi ra ngoài generic, không lộ `retry-after`.
/// Residual G1: persistence hai trường trạng thái (lịch sử khởi
/// tạo + mốc hủy cuối) chưa có cột ở migration 0012.
pub const EMAIL_CHANGE_REINITIATION_COOLDOWN_SECS: i64 = 24 * SECS_PER_HOUR;
/// Trần khởi tạo đổi email thành công mỗi tài khoản trong một cửa
/// sổ trượt (CTO-EMAIL-01 mục 5): 3 lần, tính chung cả hai đường
/// còn/mất email cũ và cả lần sau đó bị hủy/hết chờ/hoàn tất;
/// thử lại exact, từ chối, hủy và hoàn tất không tính thêm.
/// Không phải trường policy: hằng đóng thực thi ở
/// [`crate::email_change::AccountEmailChange`] + rehydrate.
pub const EMAIL_CHANGE_MAX_INITIATIONS_PER_WINDOW: u32 = 3;
/// Độ dài cửa sổ trượt trần khởi tạo đổi email: 30 ngày
/// (CTO-EMAIL-01 mục 5), nửa mở `(now - 2_592_000, now]` theo giờ
/// server — mốc đúng 30 ngày tuổi hết tính. Lịch sử giữ tối đa
/// [`EMAIL_CHANGE_MAX_INITIATIONS_PER_WINDOW`] mốc gần nhất,
/// prune mốc hết cửa sổ chỉ khi khởi tạo thành công.
pub const EMAIL_CHANGE_INITIATION_WINDOW_SECS: i64 = 30 * SECS_PER_DAY;

// --- CTO-DEVICE-01 / CTO-BACKUP-01 ---

/// Trần thiết bị tin cậy mỗi tài khoản: 10 (CTO-DEVICE-01).
pub const MAX_TRUSTED_DEVICES: u32 = 10;
/// Tần suất đăng ký thiết bị thành công tối đa mỗi tài khoản
/// trong một cửa sổ trượt (CTO-DEVICE-01): 3 lần, tính cả đường
/// phê duyệt thiết bị tin cậy lẫn khóa khôi phục, thiết bị đã
/// thu hồi vẫn tính, thiết bị genesis không tính. Không phải
/// trường policy: hằng đóng thực thi ở `enroll_device` +
/// rehydrate của sổ thiết bị.
pub const DEVICE_ENROLLMENT_MAX_PER_WINDOW: u32 = 3;
/// Độ dài cửa sổ trượt tần suất đăng ký thiết bị: 24 giờ
/// (CTO-DEVICE-01), nửa mở `(now - 86_400, now]` theo giờ
/// server, không theo ngày lịch.
pub const DEVICE_ENROLLMENT_WINDOW_SECS: i64 = 24 * SECS_PER_HOUR;
/// Ngưỡng cảnh báo gần trần tần suất đăng ký thiết bị
/// (CTO-DEVICE-01): đăng ký thành công làm số đếm trong cửa sổ
/// sau khi đăng ký bằng đúng 2 thì phát cảnh báo email + push
/// máy chính; lần thứ 3 không cảnh báo lại.
pub const DEVICE_ENROLLMENT_WARN_AT: u32 = 2;
/// TTL đăng ký thiết bị đang chờ (pending, CTO-DEVICE-01): 15
/// phút nửa mở `[created_at, created_at + 900)` theo giờ server,
/// dùng một lần, gắn đúng ứng viên + digest fingerprint/nền tảng.
/// Không phải trường policy: hằng đóng thực thi ở
/// `begin_pending_device`/`enroll_device` + rehydrate của sổ
/// thiết bị. Hằng riêng, không alias
/// [`VAULT_TRANSFER_PAIRING_TTL_SECS`]: trùng số hôm nay nhưng là
/// hai quyết định độc lập.
pub const PENDING_DEVICE_TTL_SECS: i64 = 15 * 60;
/// Trần bắt đầu pending thiết bị thành công mỗi tài khoản trong
/// cửa sổ giờ trượt (CTO-DEVICE-01, CTO bổ sung 22/12/2026): 5
/// lần `PendingCreated`, đếm chung mọi ứng viên/pending/digest,
/// từ chối và thử lại exact không tính. Không phải trường policy:
/// hằng đóng thực thi ở `begin_pending_device` + rehydrate của sổ
/// thiết bị. Hủy pending không hạn mức/cooldown; đăng ký/thu hồi/
/// chuyển máy chính không bị trần này chặn. Hệ quả thông báo thật
/// (slot mang qua biên cửa sổ hủy/đăng ký trong cửa sổ): sự kiện
/// thông báo ba kind tối đa 11/giờ + 21/ngày, không phải 10/20;
/// lượt gửi tới người nhận tối đa 121/giờ + 231/ngày.
pub const PENDING_DEVICE_BEGIN_MAX_PER_HOUR: u32 = 5;
/// Độ dài cửa sổ trượt giờ của trần bắt đầu pending: 3.600 giây
/// (CTO-DEVICE-01, CTO bổ sung 22/12/2026), nửa mở
/// `(now - 3_600, now]` theo giờ server.
pub const PENDING_DEVICE_BEGIN_HOUR_WINDOW_SECS: i64 = SECS_PER_HOUR;
/// Trần bắt đầu pending thiết bị thành công mỗi tài khoản trong
/// cửa sổ ngày trượt (CTO-DEVICE-01, CTO bổ sung 22/12/2026): 10
/// lần `PendingCreated`, cùng ngữ nghĩa đếm với trần giờ; lịch sử
/// mốc begin giữ tối đa đúng số mốc này gần nhất.
pub const PENDING_DEVICE_BEGIN_MAX_PER_DAY: u32 = 10;
/// Độ dài cửa sổ trượt ngày của trần bắt đầu pending: 86.400 giây
/// (CTO-DEVICE-01, CTO bổ sung 22/12/2026), nửa mở
/// `(now - 86_400, now]` theo giờ server. Hằng riêng, không alias
/// [`DEVICE_ENROLLMENT_WINDOW_SECS`]: trùng số hôm nay nhưng là
/// hai quyết định độc lập (begin pending so với đăng ký thành
/// công).
pub const PENDING_DEVICE_BEGIN_DAY_WINDOW_SECS: i64 = 24 * SECS_PER_HOUR;
/// Sàn bản sao lưu két hoàn chỉnh giữ lại: 2 (CTO-BACKUP-01; khớp
/// `VaultBackupPolicy::min_retained_complete: u32`).
pub const BACKUP_MIN_COMPLETE_COPIES: u32 = 2;
/// Trần bản sao lưu két hoàn chỉnh được cấu hình: 5
/// (CTO-BACKUP-01). Không có trường đích riêng: nó chặn trên
/// `max_tracked_snapshots` trong `VaultBackupPolicy::cto_with` ở
/// mức trần này cộng 1 bản đang ghi.
pub const BACKUP_MAX_CONFIGURED_COPIES: u32 = 5;
/// Pin một bản sao lưu tối đa 30 ngày tuyệt đối (CTO-BACKUP-01;
/// khớp `VaultBackupPolicy::restore_pin_ttl_seconds: i64`, chặn
/// trên trong `VaultBackupPolicy::cto_with`).
pub const BACKUP_PIN_MAX_SECS: i64 = 30 * SECS_PER_DAY;

// --- CTO-TRANSFER-01 / CTO-CLOSE-01 ---

/// TTL ghép cặp chuyển két: 15 phút (CTO-TRANSFER-01; khớp
/// `VaultTransferPolicy::pairing_ttl_secs: i64`, trần trên của
/// trường đó trong `validate` + rehydrate).
pub const VAULT_TRANSFER_PAIRING_TTL_SECS: i64 = 15 * 60;
/// Phiên relay realtime chuyển két tối đa: 24 giờ
/// (CTO-TRANSFER-01; khớp
/// `VaultTransferPolicy::relay_session_ttl_secs: i64`, trần trên
/// của trường đó trong `validate` + rehydrate; chỉ kênh
/// `RealtimeRelay` hưởng hạn này, neo tại `created_at`).
pub const VAULT_TRANSFER_RELAY_SESSION_MAX_SECS: i64 = 24 * SECS_PER_HOUR;
/// Retention relay lưu tạm khi chuyển két: 7 ngày
/// (CTO-TRANSFER-01).
pub const VAULT_TRANSFER_STORE_FORWARD_TTL_SECS: i64 = 7 * SECS_PER_DAY;
/// TTL trạng thái `ReceivedVerified` chuyển két: 7 ngày kể từ xác
/// minh nhận đủ (CTO-TRANSFER-01 mục 8, residual #17; khớp
/// `VaultTransferPolicy::received_verified_ttl_secs: i64`, trần trên
/// của trường đó trong `validate` + rehydrate). Hằng riêng, không
/// alias [`VAULT_TRANSFER_STORE_FORWARD_TTL_SECS`]: trùng số hôm nay
/// nhưng là hai quyết định độc lập (retention lưu tạm so với hạn
/// khởi tạo promote sau khi nhận). Hết hạn thì xóa bản đích.
pub const VAULT_TRANSFER_RECEIVED_VERIFIED_TTL_SECS: i64 = 7 * SECS_PER_DAY;
/// Cửa sổ hủy promote chuyển két: 24 giờ (CTO-TRANSFER-01 mục 8,
/// residual #17; khớp
/// `VaultTransferPolicy::promote_cancellation_window_secs: i64`,
/// trần trên của trường đó trong `validate` + rehydrate). Khởi tạo
/// promote chậm nhất một cửa sổ này trước mốc hết hạn
/// `ReceivedVerified`; promote chỉ có hiệu lực khi cửa sổ kết thúc
/// không bị hủy. Hằng riêng, không alias
/// [`VAULT_TRANSFER_RELAY_SESSION_MAX_SECS`].
pub const VAULT_TRANSFER_PROMOTE_CANCEL_WINDOW_SECS: i64 = 24 * SECS_PER_HOUR;
/// Trần phiên relay realtime được nhận mỗi tài khoản trong một
/// cửa sổ trượt (CTO-TRANSFER-01 mục 8, residual mục 16 #17):
/// 3 phiên, đếm tách riêng khỏi trần lưu tạm, phiên đã nhận
/// tính vào trần bất kể kết cục. Thực thi ở lõi quyết định
/// thuần của crate relay, không phải trường policy domain.
pub const RELAY_REALTIME_MAX_SESSIONS_PER_WINDOW: u32 = 3;
/// Độ dài cửa sổ trượt trần phiên relay realtime: 24 giờ
/// (CTO-TRANSFER-01 mục 8), nửa mở `(now - 86_400, now]` theo
/// giờ server. Hằng riêng, không alias
/// [`VAULT_TRANSFER_RELAY_SESSION_MAX_SECS`]: trùng số hôm nay
/// nhưng là hai quyết định độc lập (cửa sổ admission so với
/// TTL một phiên).
pub const RELAY_REALTIME_WINDOW_SECS: i64 = 24 * SECS_PER_HOUR;
/// Trần phiên relay lưu tạm được nhận mỗi tài khoản trong một
/// cửa sổ trượt (CTO-TRANSFER-01 mục 8, residual mục 16 #17):
/// 3 phiên, đếm tách riêng khỏi trần relay realtime, phiên đã
/// nhận tính vào trần bất kể kết cục. Thực thi ở lõi quyết
/// định thuần của crate relay.
pub const RELAY_STORE_FORWARD_MAX_SESSIONS_PER_WINDOW: u32 = 3;
/// Độ dài cửa sổ trượt trần phiên relay lưu tạm: 30 ngày
/// (CTO-TRANSFER-01 mục 8), nửa mở `(now - 2_592_000, now]`
/// theo giờ server.
pub const RELAY_STORE_FORWARD_WINDOW_SECS: i64 = 30 * SECS_PER_DAY;
/// Trần phiên relay lưu tạm đang active mỗi tài khoản
/// (CTO-TRANSFER-01 mục 8): 1 phiên; slot chỉ giải phóng bởi
/// đúng phiên đang giữ.
pub const RELAY_STORE_FORWARD_MAX_ACTIVE_SESSIONS: u32 = 1;
/// Trần dung lượng két ciphertext **khai báo** cho kênh relay:
/// 5 GiB (CTO-TRANSFER-01 mục 8, CTO bổ sung 22/12/2026).
/// Hằng riêng, **không alias** [`FREE_STORAGE_BYTES`]: trùng số
/// hôm nay nhưng là quyết định độc lập — đây là trần chống lạm
/// dụng relay theo khai báo lúc ghép cặp, **không** phải hạn mức
/// gói/quota (két/relay không tính quota, mục 8 cấm biến trần
/// này thành hạn mức gói trả phí O11/O12). Chỉ kênh relay bị
/// trần này; kênh `Local` không trần khai báo. Khai báo relay
/// vượt trần bị từ chối trước khi tính trần gói/phiên/slot;
/// digest manifest chỉ ràng nhất quán khai báo, tính thật của
/// khai báo chờ cơ chế G2 (residual #17 chưa đóng).
pub const RELAY_DECLARED_VAULT_MAX_BYTES: u64 = 5 * BYTES_PER_GIB;
/// Phần trăm cộng thêm trên dung lượng két ciphertext khai báo
/// để ra trần gói relay (CTO-TRANSFER-01 mục 8): +5%, làm
/// tròn xuống khi tính (cách tính chờ CTO ratify, xem crate
/// relay).
pub const RELAY_PACKAGE_CAP_PERCENT: u32 = 5;
/// Byte cố định cộng thêm vào trần gói relay ngoài phần trăm
/// (CTO-TRANSFER-01 mục 8): 16 MiB.
pub const RELAY_PACKAGE_CAP_FIXED_BYTES: u64 = 16 * BYTES_PER_MIB;
/// Phần trăm ngân sách byte cộng thêm trên trần gói cho retry
/// phần đã xác minh, chỉ phiên relay realtime
/// (CTO-TRANSFER-01 mục 8): +10%, làm tròn xuống khi tính;
/// lưu tạm không hưởng phần này.
pub const RELAY_REALTIME_RETRY_PERCENT: u32 = 10;

/// CTO-RELAY-02: upload deadline from creation, not from begin or resume.
pub const RELAY_STORE_FORWARD_UPLOAD_SECS: i64 = 24 * SECS_PER_HOUR;
/// CTO-RELAY-02: separate wire retry percentage for store-and-forward.
pub const RELAY_STORE_FORWARD_RETRY_PERCENT: u32 = 10;
/// Minimum retry allowance (wire bytes, not physical allocation).
pub const RELAY_STORE_FORWARD_RETRY_MIN_BYTES: u64 = 16 * BYTES_PER_MIB;
/// Maximum data-plane chunk length.
pub const RELAY_STORE_FORWARD_CHUNK_BYTES: u64 = BYTES_PER_MIB;
/// Fixed extra download bytes beyond two complete transfers.
pub const RELAY_STORE_FORWARD_EGRESS_EXTRA_BYTES: u64 = 16 * BYTES_PER_MIB;
/// Extra requests/attempts beyond two times the immutable package part count.
pub const RELAY_STORE_FORWARD_EXTRA_ATTEMPTS: u64 = 16;
/// Maximum lease of a single chunk reader.
pub const RELAY_STORE_FORWARD_READER_LEASE_SECS: i64 = 60;

/// Mốc xóa nền sau đóng tài khoản: 30 ngày (CTO-CLOSE-01).
pub const ACCOUNT_CLOSURE_DELETION_SECS: i64 = 30 * SECS_PER_DAY;
/// Cách ly email của tài khoản đã đóng trước khi tái dùng: 30 ngày
/// (CTO-CLOSE-01). Hằng riêng, không alias
/// [`ACCOUNT_CLOSURE_DELETION_SECS`].
pub const CLOSED_ACCOUNT_EMAIL_QUARANTINE_SECS: i64 = 30 * SECS_PER_DAY;

// --- CTO-LEDGER-01 / CTO-LOG-01: trần sổ, retention, bản ghi ---

/// Trần mục sổ thao tác tài khoản (CTO-LEDGER-01; khớp
/// `AccountOperationLedgerPolicy::max_tracked_entries: u64`).
pub const ACCOUNT_OPERATION_LEDGER_MAX_ENTRIES: u64 = 200_000;
/// Trần mục sổ thao tác space (CTO-LEDGER-01; khớp
/// `SpaceOperationLedgerPolicy::max_tracked_entries: u64`).
pub const SPACE_OPERATION_LEDGER_MAX_ENTRIES: u64 = 200_000;
/// Trần mục sổ chỉ thị thiết bị (CTO-LEDGER-01; khớp
/// `DeviceDirectivePolicy::max_tracked_entries: u64`).
pub const DEVICE_DIRECTIVE_MAX_ENTRIES: u64 = 50_000;
/// Trần mục nhật ký kiểm toán space (CTO-LEDGER-01/CTO-LOG-01;
/// khớp `SpaceAuditLogPolicy::max_tracked_entries: u64`).
pub const SPACE_AUDIT_MAX_ENTRIES: u64 = 50_000;
/// Trần mục nhật ký kiểm toán bảo mật/tài khoản
/// (CTO-LEDGER-01/CTO-LOG-01; khớp
/// `AccountAuditLogPolicy::max_tracked_entries: u64`).
pub const SECURITY_AUDIT_MAX_ENTRIES: u64 = 50_000;
/// Retention nhật ký kiểm toán space: 90 ngày (CTO-LOG-01).
pub const SPACE_AUDIT_RETENTION_SECS: i64 = 90 * SECS_PER_DAY;
/// Retention nhật ký kiểm toán bảo mật: 365 ngày (CTO-LOG-01;
/// khớp `AccountAuditLogPolicy::retention_seconds: i64`).
pub const SECURITY_AUDIT_RETENTION_SECS: i64 = 365 * SECS_PER_DAY;
/// Retention bản ghi thông báo đã terminal: 90 ngày
/// (CTO-NOTIFY-01; khớp
/// `NotificationDeliveryPolicy::terminal_retention_seconds: i64`).
pub const NOTIFICATION_TERMINAL_RETENTION_SECS: i64 = 90 * SECS_PER_DAY;
/// Retention tombstone: 180 ngày (CTO-LEDGER-01). Mục tiêu chính
/// sách; code chưa có tombstone HMAC (xem cảnh báo đầu module).
pub const TOMBSTONE_RETENTION_SECS: i64 = 180 * SECS_PER_DAY;
/// Retention tối thiểu checkpoint epoch: 365 ngày
/// (CTO-LEDGER-01/CTO-BS2-01). Mục tiêu chính sách; code chưa có
/// checkpoint/compaction (xem cảnh báo đầu module).
pub const EPOCH_CHECKPOINT_MIN_RETENTION_SECS: i64 = 365 * SECS_PER_DAY;
/// Trần byte mỗi bản ghi operation ledger: 4096 (CTO-LEDGER-01).
/// Mục tiêu; code chưa thực thi trần byte-bản-ghi.
pub const OPERATION_RECORD_MAX_BYTES: u64 = 4096;
/// Trần byte mỗi bản ghi nhật ký bảo mật: 4096 (CTO-LEDGER-01).
/// Mục tiêu; code chưa thực thi trần byte-bản-ghi.
pub const SECURITY_AUDIT_RECORD_MAX_BYTES: u64 = 4096;
/// Trần byte mỗi bản ghi nhật ký space: 2048 (CTO-LEDGER-01).
/// Mục tiêu; code chưa thực thi trần byte-bản-ghi.
pub const SPACE_AUDIT_RECORD_MAX_BYTES: u64 = 2048;
/// Trần byte mỗi bản ghi chỉ thị thiết bị: 2048 (CTO-LEDGER-01).
/// Mục tiêu; code chưa thực thi trần byte-bản-ghi.
pub const DEVICE_DIRECTIVE_RECORD_MAX_BYTES: u64 = 2048;
/// Làn khẩn cấp của hai operation ledger: 5% trần
/// (CTO-LEDGER-01), thực thi trong `record` của hai sổ đó.
pub const LEDGER_EMERGENCY_LANE_TARGET_PERCENT: u32 = 5;
/// Mục tiêu hạn mức phụ theo actor: 10% trần (CTO-LEDGER-01).
/// Code chưa hỗ trợ hạn mức phụ.
pub const LEDGER_ACTOR_SUBCAP_TARGET_PERCENT: u32 = 10;
/// Mục tiêu hạn mức phụ theo loại sự kiện: 25% trần
/// (CTO-LEDGER-01). Code chưa hỗ trợ hạn mức phụ.
pub const LEDGER_EVENT_TYPE_SUBCAP_TARGET_PERCENT: u32 = 25;
/// Mục tiêu ngưỡng cảnh báo checkpoint: 80% trần
/// (CTO-LEDGER-01). Code chưa hỗ trợ checkpoint.
pub const LEDGER_CHECKPOINT_WARN_TARGET_PERCENT: u32 = 80;

/// Trần sổ dùng chung hai operation ledger có hợp lệ không: phải
/// dương và không vượt trần CTO của sổ đó. Mỗi sổ tự ánh xạ
/// `false` sang lỗi `InvalidPolicy` của mình.
pub(crate) const fn ledger_cap_within_cto(cap: u64, cto_max: u64) -> bool {
    cap != 0 && cap <= cto_max
}

/// Giới hạn ghi mới theo làn dùng chung hai operation ledger:
/// khẩn cấp tới `cap`, thường tới `cap - reserve` với
/// `reserve = cap * 5 / 100` floor (phần trăm từ
/// [`LEDGER_EMERGENCY_LANE_TARGET_PERCENT`]; cap < 20 cho reserve
/// 0). Tính theo `cap / 100 * 5 + (cap % 100) * 5 / 100` để không
/// tràn `u64` ở cap cực trị, không dựa vào validate chạy trước ở
/// caller.
pub(crate) const fn ledger_record_limit(cap: u64, emergency: bool) -> u64 {
    if emergency {
        cap
    } else {
        let percent = LEDGER_EMERGENCY_LANE_TARGET_PERCENT as u64;
        cap - (cap / 100 * percent + cap % 100 * percent / 100)
    }
}

// Production-only minimum free capacity after genesis. The existing upper
// bounds, reserve calculation and structural validation remain unchanged.
/// At least two account audit slots remain after creation (OTP Tx1 headroom).
pub const ACCOUNT_GENESIS_MIN_AUDIT_FREE_ENTRIES: u64 = 2;
/// At least one space audit slot remains after creation.
pub const SPACE_GENESIS_MIN_AUDIT_FREE_ENTRIES: u64 = 1;
/// At least one normal operation ledger slot after genesis.
pub const GENESIS_MIN_LEDGER_NORMAL_FREE_ENTRIES: u64 = 1;
/// An actual emergency lane must exist; do not round a zero reserve up.
pub const GENESIS_MIN_LEDGER_EMERGENCY_FREE_ENTRIES: u64 = 1;

pub(crate) const fn production_ledger_has_headroom(cap: u64, used: u64) -> bool {
    let normal_limit = ledger_record_limit(cap, false);
    normal_limit.saturating_sub(used) >= GENESIS_MIN_LEDGER_NORMAL_FREE_ENTRIES
        && cap.saturating_sub(normal_limit) >= GENESIS_MIN_LEDGER_EMERGENCY_FREE_ENTRIES
}

// --- CTO-NOTIFY-01: thông báo ---

/// Số lần thử giao thông báo tối đa (CTO-NOTIFY-01; khớp
/// `NotificationDeliveryPolicy::max_attempts: u32`).
pub const NOTIFICATION_MAX_ATTEMPTS: u32 = 8;
/// Backoff ban đầu giữa các lần thử: 60 giây (CTO-NOTIFY-01).
pub const NOTIFICATION_INITIAL_BACKOFF_SECS: i64 = 60;
/// Backoff tối đa: 6 giờ (CTO-NOTIFY-01).
pub const NOTIFICATION_MAX_BACKOFF_SECS: i64 = 6 * SECS_PER_HOUR;
/// TTL claim giao thông báo: 60 giây (CTO-NOTIFY-01).
pub const NOTIFICATION_CLAIM_TTL_SECS: i64 = 60;
/// Tuổi giao tối đa: 72 giờ (CTO-NOTIFY-01).
pub const NOTIFICATION_MAX_DELIVERY_AGE_SECS: i64 = 72 * SECS_PER_HOUR;
/// TTL push: 24 giờ (CTO-NOTIFY-01).
pub const PUSH_TTL_SECS: i64 = 24 * SECS_PER_HOUR;
/// Jitter backoff: ±20% backoff của từng lần thử (CTO-NOTIFY-01;
/// phần trăm là `u32`, khớp
/// `NotificationDeliveryPolicy::jitter_percent: u32`, trần trên
/// của trường đó trong `validate` + rehydrate). Biên jitter của
/// một lần thử là `floor(backoff * jitter_percent / 100)` giây
/// (ở backoff trần 6 giờ biên là 4_320 giây); tầng gọi sinh
/// ngẫu nhiên đều trong `[-bound, bound]`, domain kiểm biên.
pub const NOTIFICATION_JITTER_PERCENT: u32 = 20;

// --- CTO-SLOT-01: suất space free ---

/// Số space gói free được sở hữu (CTO-SLOT-01).
pub const FREE_OWNED_SPACES: u32 = 1;
/// Số space của người khác gói free được tham gia (CTO-SLOT-01).
pub const FREE_JOINED_SPACES: u32 = 3;

// --- CTO-BS2-01: lease và vé ---

/// TTL lease phiên xem: 300 giây (CTO-BS2-01; khớp
/// `LeasePolicy` `ttl_secs: i64`).
pub const LEASE_TTL_SECS: i64 = 300;
/// Mốc làm mới lease trước hạn: 150 giây (CTO-BS2-01; khớp
/// `LeasePolicy` `renew_before_expiry_secs: i64`).
pub const LEASE_RENEW_BEFORE_EXPIRY_SECS: i64 = 150;
/// Dung sai lệch đồng hồ máy: ±120 giây (CTO-BS2-01 bổ sung
/// 20/12/2026, residual F2 của spike S10). Chỉ để hiển thị/cảnh
/// báo phía client: hạn lease/vé luôn theo giờ server, lệch
/// trong dung sai không khóa nhầm và không kéo dài hạn, lệch
/// ngoài dung sai gắn cờ cảnh báo chứ không tự đổi hạn.
pub const CLOCK_SKEW_TOLERANCE_SECS: i64 = 120;
/// Thời lượng phiên xem tối đa: 3.600 giây (CTO-BS2-01 bổ sung
/// 20/12/2026, residual F2 của spike S10; khớp `LeasePolicy`
/// `max_session_secs: i64`). Trần cứng trong
/// [`crate::lease::LeasePolicy::new`]: chính sách nới hơn bị từ
/// chối, [`LeasePolicy::cto_with`] chỉ chọn giá trị ngắn hơn
/// hoặc bằng trần này.
pub const MAX_SESSION_SECS: i64 = 3_600;
/// Trần cửa sổ bằng chứng đồng hiện diện Cùng online
/// (`valid_until - observed_at`): 60 giây (CTO-BS2-01 bổ sung
/// 20/12/2026, residual F9 của spike S10). Bằng chứng phải là
/// heartbeat tươi; cửa sổ dài hơn bị tầng gọi từ chối trước khi
/// xét lease. Hệ quả có chủ đích: hạn lease Cùng online bị cắt
/// bởi `valid_until` nên thực tế không quá cửa sổ này kể từ
/// quan sát, làm mới đòi bằng chứng mới.
pub const CO_PRESENCE_EVIDENCE_MAX_WINDOW_SECS: i64 = 60;
/// Trần cửa sổ bằng chứng phê duyệt của chủ
/// (`valid_until - observed_at`): 300 giây (CTO-BS2-01 bổ sung
/// 20/12/2026, residual F9 của spike S10). Hằng riêng, không
/// alias [`LEASE_TTL_SECS`]: trùng số hôm nay nhưng là quyết
/// định độc lập. Phê duyệt hết cửa sổ thì phiên Cùng online
/// cần phê duyệt mới, không kéo dài phê duyệt cũ.
pub const OWNER_APPROVAL_EVIDENCE_MAX_WINDOW_SECS: i64 = 300;
/// Trần byte mỗi permit chunk truyền qua proxy: 1 MiB
/// (CTO-BS2-01 bổ sung 20/12/2026, residual F10 của spike
/// S10). Permit là thời điểm cấp phép, không phải giao byte:
/// tầng gọi phải xét lại deadline vé trước mỗi chunk và cắt
/// socket tại deadline; byte giao thật qua socket sau deadline
/// là residual đo ở staging.
pub const TRANSFER_CHUNK_PERMIT_MAX_BYTES: u64 = BYTES_PER_MIB;
/// TTL vé: 90 giây (CTO-BS2-01; khớp
/// `AccessTicketPolicy` `ttl_secs: i64`, trần trên trong
/// `validate` + rehydrate của [`crate::access_ticket`]). Thuật
/// toán ký/PoP chờ ADR G1/G2.
pub const TICKET_TTL_SECS: i64 = 90;
/// Trần byte mỗi range của một vé: 64 MiB (CTO-BS2-01).
pub const TICKET_MAX_RANGE_BYTES: u64 = 64 * BYTES_PER_MIB;
/// Trần vé đang outstanding mỗi thiết bị/space: 4 (CTO-BS2-01).
pub const TICKET_MAX_OUTSTANDING_PER_DEVICE_SPACE: u32 = 4;
/// Trần vé đang outstanding mỗi tài khoản: 20 (CTO-BS2-01).
pub const TICKET_MAX_OUTSTANDING_PER_ACCOUNT: u32 = 20;
/// Trần vé cấp mỗi phút mỗi tài khoản: 60 (CTO-BS2-01).
pub const TICKET_MAX_ISSUED_PER_MINUTE_PER_ACCOUNT: u32 = 60;
/// Trần byte cầm được sau thu hồi mỗi thiết bị/space: 256 MiB
/// (CTO-BS2-01).
pub const TICKET_POST_REVOCATION_MAX_BYTES_PER_DEVICE_SPACE: u64 = 256 * BYTES_PER_MIB;
/// Trần byte cầm được sau thu hồi mỗi tài khoản: 20 range vé tối
/// đa (CTO-BS2-01).
pub const TICKET_POST_REVOCATION_MAX_BYTES_PER_ACCOUNT: u64 = 20 * TICKET_MAX_RANGE_BYTES;

// --- Constructor tầng A: mọi trường đã chốt ---

impl SensitiveActionPolicy {
    /// Chính sách CTO-AUTH-01: cửa sổ xác thực lại
    /// [`REAUTHENTICATION_WINDOW_SECS`]; `validate` thực thi trần
    /// này ở cổng §4.4.
    #[must_use]
    pub const fn cto() -> Self {
        Self {
            max_reauthentication_window_secs: REAUTHENTICATION_WINDOW_SECS,
        }
    }
}

impl EmailChangePolicy {
    /// Chính sách CTO-EMAIL-01/CTO-AUTH-01: chờ an toàn
    /// [`EMAIL_CHANGE_SAFETY_WAIT_SECS`], trần khẳng định OTP
    /// [`OTP_ASSERTION_WINDOW_SECS`]; `validate` thực thi sàn/trần.
    #[must_use]
    pub const fn cto() -> Self {
        Self {
            safety_wait_secs: EMAIL_CHANGE_SAFETY_WAIT_SECS,
            max_otp_assertion_window_secs: OTP_ASSERTION_WINDOW_SECS,
        }
    }
}

impl AccountOperationLedgerPolicy {
    /// Chính sách CTO-LEDGER-01: trần
    /// [`ACCOUNT_OPERATION_LEDGER_MAX_ENTRIES`], kèm làn khẩn cấp
    /// 5% theo kind đóng trong `record`.
    #[must_use]
    pub const fn cto() -> Self {
        Self {
            max_tracked_entries: ACCOUNT_OPERATION_LEDGER_MAX_ENTRIES,
        }
    }
}

impl SpaceOperationLedgerPolicy {
    /// Chính sách CTO-LEDGER-01: trần
    /// [`SPACE_OPERATION_LEDGER_MAX_ENTRIES`], kèm làn khẩn cấp
    /// 5% theo kind đóng trong `record`.
    #[must_use]
    pub const fn cto() -> Self {
        Self {
            max_tracked_entries: SPACE_OPERATION_LEDGER_MAX_ENTRIES,
        }
    }
}

impl SpaceAuditLogPolicy {
    /// Chính sách CTO-LEDGER-01/CTO-LOG-01: trần
    /// [`SPACE_AUDIT_MAX_ENTRIES`] (retention
    /// [`SPACE_AUDIT_RETENTION_SECS`] nằm ở hằng, policy này không
    /// có trường retention).
    #[must_use]
    pub const fn cto() -> Self {
        Self {
            max_tracked_entries: SPACE_AUDIT_MAX_ENTRIES,
        }
    }
}

impl AccountAuditLogPolicy {
    /// Chính sách CTO-LEDGER-01/CTO-LOG-01: trần
    /// [`SECURITY_AUDIT_MAX_ENTRIES`], retention
    /// [`SECURITY_AUDIT_RETENTION_SECS`].
    #[must_use]
    pub const fn cto() -> Self {
        Self {
            max_tracked_entries: SECURITY_AUDIT_MAX_ENTRIES,
            retention_seconds: SECURITY_AUDIT_RETENTION_SECS,
        }
    }
}

impl MembershipPolicy {
    /// Chính sách CTO-AUTH-01: trần cửa sổ bằng chứng
    /// [`AUTH_ASSERTION_WINDOW_SECS`] (trường dùng chung cấp khóa
    /// tham gia + grant thu hồi, lấy trần nhỏ hơn 300);
    /// `validate` thực thi trần này ở mọi mutation.
    #[must_use]
    pub const fn cto() -> Self {
        Self {
            max_evidence_window_secs: AUTH_ASSERTION_WINDOW_SECS,
        }
    }
}

impl DeviceRegistryPolicy {
    /// Chính sách CTO-AUTH-01: trần cửa sổ khẳng định
    /// [`AUTH_ASSERTION_WINDOW_SECS`] (phê duyệt/khóa khôi phục/
    /// biên nhận/grant thu hồi dùng chung một trường, lấy trần
    /// nhỏ hơn 300); `validate` thực thi ở mọi mutation.
    #[must_use]
    pub const fn cto() -> Self {
        Self {
            max_assertion_window_secs: AUTH_ASSERTION_WINDOW_SECS,
        }
    }
}

impl SpaceCloudMigrationPolicy {
    /// Chính sách CTO-AUTH-01: trần cửa sổ khẳng định
    /// [`AUTH_ASSERTION_WINDOW_SECS`] (trường dùng chung khẳng
    /// định xác thực lại/đồng ý/kiểm kê/dung lượng/tiến trình/
    /// kiểm chứng/dọn/chuyển chủ, lấy trần nhỏ hơn 300);
    /// `validate` thực thi ở mọi mutation và rehydrate.
    #[must_use]
    pub const fn cto() -> Self {
        Self {
            max_assertion_window_secs: AUTH_ASSERTION_WINDOW_SECS,
        }
    }
}

impl AccountCreationPolicy {
    /// Chính sách CTO-AUTH-01: trần cửa sổ khẳng định genesis
    /// [`OTP_ASSERTION_WINDOW_SECS`] (OTP email + nghi thức két
    /// dùng chung một trường); bước cấu trúc của kế hoạch thực
    /// thi trần này trước gắn kết khẳng định.
    #[must_use]
    pub const fn cto() -> Self {
        Self {
            max_assertion_window_seconds: OTP_ASSERTION_WINDOW_SECS,
        }
    }
}

impl CloudConnectionPolicy {
    /// Chính sách CTO-AUTH-01: trần cửa sổ khẳng định
    /// [`PROVIDER_ASSERTION_WINDOW_SECS`] (khẳng định provider/
    /// sức khỏe/grant dùng chung một trường; riêng grant ngắt
    /// còn lấy trần nhỏ hơn với reauth lúc mint/`validate` của
    /// [`crate::sensitive_action::SensitiveActionPolicy`]);
    /// `validate` thực thi ở mọi mutation.
    #[must_use]
    pub const fn cto() -> Self {
        Self {
            max_assertion_window_secs: PROVIDER_ASSERTION_WINDOW_SECS,
        }
    }
}

impl UploadPolicy {
    /// Chính sách CTO-QUOTA-01/CTO-AUTH-01: TTL đặt chỗ và trần
    /// của nó đều [`UPLOAD_RESERVATION_TTL_SECS`], trần cửa sổ
    /// bằng chứng [`SYSTEM_EVIDENCE_WINDOW_SECS`]; `validate`
    /// thực thi cả ba trần, trần bằng chứng lưu cùng bản ghi và
    /// rehydrate từ chối giá trị lưu vượt trần.
    #[must_use]
    pub const fn cto() -> Self {
        Self {
            reservation_ttl_secs: UPLOAD_RESERVATION_TTL_SECS,
            max_reservation_ttl_secs: UPLOAD_RESERVATION_TTL_SECS,
            max_evidence_window_secs: SYSTEM_EVIDENCE_WINDOW_SECS,
        }
    }
}

impl NotificationDeliveryPolicy {
    /// Chính sách CTO-NOTIFY-01 tầng A, mọi trường đã chốt:
    /// attempts [`NOTIFICATION_MAX_ATTEMPTS`], backoff đầu
    /// [`NOTIFICATION_INITIAL_BACKOFF_SECS`]/trần
    /// [`NOTIFICATION_MAX_BACKOFF_SECS`], jitter
    /// ±[`NOTIFICATION_JITTER_PERCENT`]% backoff từng lần thử,
    /// claim [`NOTIFICATION_CLAIM_TTL_SECS`], tuổi giao
    /// [`NOTIFICATION_MAX_DELIVERY_AGE_SECS`], retention terminal
    /// [`NOTIFICATION_TERMINAL_RETENTION_SECS`]; `validate` thực
    /// thi mọi trần này ở enqueue + rehydrate.
    #[must_use]
    pub const fn cto() -> Self {
        Self {
            max_attempts: NOTIFICATION_MAX_ATTEMPTS,
            initial_backoff_seconds: NOTIFICATION_INITIAL_BACKOFF_SECS,
            max_backoff_seconds: NOTIFICATION_MAX_BACKOFF_SECS,
            jitter_percent: NOTIFICATION_JITTER_PERCENT,
            claim_ttl_seconds: NOTIFICATION_CLAIM_TTL_SECS,
            max_delivery_age_seconds: NOTIFICATION_MAX_DELIVERY_AGE_SECS,
            terminal_retention_seconds: NOTIFICATION_TERMINAL_RETENTION_SECS,
        }
    }
}

impl VaultTransferPolicy {
    /// Chính sách CTO-TRANSFER-01/CTO-AUTH-01 tầng A, mọi trường
    /// đã chốt: trần cửa sổ bằng chứng
    /// [`SYSTEM_EVIDENCE_WINDOW_SECS`], TTL ghép cặp
    /// [`VAULT_TRANSFER_PAIRING_TTL_SECS`], TTL phiên relay
    /// realtime [`VAULT_TRANSFER_RELAY_SESSION_MAX_SECS`] (chỉ
    /// kênh `RealtimeRelay`, neo tại `created_at`), retention
    /// lưu tạm [`VAULT_TRANSFER_STORE_FORWARD_TTL_SECS`], TTL
    /// `ReceivedVerified`
    /// [`VAULT_TRANSFER_RECEIVED_VERIFIED_TTL_SECS`] và cửa sổ hủy
    /// promote [`VAULT_TRANSFER_PROMOTE_CANCEL_WINDOW_SECS`];
    /// `validate` thực thi mọi trần này. Khẳng định ghép cặp
    /// theo trần bằng chứng 900, grant khởi tạo/thử lại/promote
    /// theo trần nhỏ hơn với [`SENSITIVE_GRANT_WINDOW_SECS`]
    /// (không quá 300).
    #[must_use]
    pub const fn cto() -> Self {
        Self {
            max_evidence_window_secs: SYSTEM_EVIDENCE_WINDOW_SECS,
            pairing_ttl_secs: VAULT_TRANSFER_PAIRING_TTL_SECS,
            relay_session_ttl_secs: VAULT_TRANSFER_RELAY_SESSION_MAX_SECS,
            store_forward_retention_secs: VAULT_TRANSFER_STORE_FORWARD_TTL_SECS,
            received_verified_ttl_secs: VAULT_TRANSFER_RECEIVED_VERIFIED_TTL_SECS,
            promote_cancellation_window_secs: VAULT_TRANSFER_PROMOTE_CANCEL_WINDOW_SECS,
        }
    }
}

impl AccessTicketPolicy {
    /// Chính sách CTO-BS2-01 tầng A, mọi trường đã chốt: TTL
    /// [`TICKET_TTL_SECS`], khoảng [`TICKET_MAX_RANGE_BYTES`],
    /// outstanding [`TICKET_MAX_OUTSTANDING_PER_DEVICE_SPACE`]/
    /// thiết bị-space + [`TICKET_MAX_OUTSTANDING_PER_ACCOUNT`]/
    /// tài khoản, cấp [`TICKET_MAX_ISSUED_PER_MINUTE_PER_ACCOUNT`]/
    /// phút, đặt chỗ hậu-thu-hồi
    /// [`TICKET_POST_REVOCATION_MAX_BYTES_PER_DEVICE_SPACE`]/
    /// khóa + [`TICKET_POST_REVOCATION_MAX_BYTES_PER_ACCOUNT`]/
    /// dấu; `validate` thực thi mọi trần + quan hệ trần ở
    /// genesis/mọi mutation/rehydrate của
    /// [`crate::access_ticket`].
    #[must_use]
    pub const fn cto() -> Self {
        Self {
            ttl_secs: TICKET_TTL_SECS,
            max_range_bytes: TICKET_MAX_RANGE_BYTES,
            max_outstanding_per_device_space: TICKET_MAX_OUTSTANDING_PER_DEVICE_SPACE,
            max_outstanding_per_account: TICKET_MAX_OUTSTANDING_PER_ACCOUNT,
            max_issued_per_minute: TICKET_MAX_ISSUED_PER_MINUTE_PER_ACCOUNT,
            post_revocation_max_bytes_per_device_space:
                TICKET_POST_REVOCATION_MAX_BYTES_PER_DEVICE_SPACE,
            post_revocation_max_bytes_per_account: TICKET_POST_REVOCATION_MAX_BYTES_PER_ACCOUNT,
        }
    }
}

// --- Constructor tầng B: phần đã chốt + tham số chưa chốt ---
// Lease nay tầng A (`cto()` đủ trường đã chốt) nhưng giữ
// `cto_with` cho phiên ngắn hơn trần, nên nằm ở đầu mục này.

impl LeasePolicy {
    /// Chính sách CTO-BS2-01 tầng A, mọi trường đã chốt: TTL
    /// [`LEASE_TTL_SECS`], làm mới trước hạn
    /// [`LEASE_RENEW_BEFORE_EXPIRY_SECS`], phiên tối đa
    /// [`MAX_SESSION_SECS`].
    ///
    /// # Errors
    ///
    /// [`LeasePolicyError`] từ [`LeasePolicy::new`] — không
    /// phát sinh với các hằng CTO hiện hành, nhưng giữ `Result`
    /// để constructor không panic và tự fail-closed nếu một
    /// hằng bị sửa lệch quan hệ trần.
    pub fn cto() -> Result<Self, LeasePolicyError> {
        Self::cto_with(MAX_SESSION_SECS)
    }

    /// Chính sách CTO-BS2-01 với phiên tối đa ngắn hơn trần:
    /// TTL [`LEASE_TTL_SECS`], làm mới trước hạn
    /// [`LEASE_RENEW_BEFORE_EXPIRY_SECS`], tầng gọi truyền
    /// `max_session_secs` không vượt [`MAX_SESSION_SECS`].
    ///
    /// # Errors
    ///
    /// [`LeasePolicyError`] từ [`LeasePolicy::new`] khi
    /// `max_session_secs` không dương, nhỏ hơn TTL lease hoặc
    /// vượt trần phiên CTO [`MAX_SESSION_SECS`].
    pub fn cto_with(max_session_secs: i64) -> Result<Self, LeasePolicyError> {
        Self::new(
            LEASE_TTL_SECS,
            LEASE_RENEW_BEFORE_EXPIRY_SECS,
            max_session_secs,
        )
    }
}

impl VaultBackupPolicy {
    /// Chính sách CTO-BACKUP-01/CTO-AUTH-01: sàn bản hoàn chỉnh
    /// [`BACKUP_MIN_COMPLETE_COPIES`], trần cửa sổ khẳng định
    /// [`AUTH_ASSERTION_WINDOW_SECS`]; trần snapshot theo dõi và
    /// TTL pin khôi phục cũng đã chốt nên bị chặn trên lần lượt ở
    /// [`BACKUP_MAX_CONFIGURED_COPIES`] + 1 bản đang ghi (= 6) và
    /// [`BACKUP_PIN_MAX_SECS`].
    ///
    /// # Errors
    ///
    /// [`VaultBackupError::InvalidPolicy`] khi
    /// `max_tracked_snapshots` vượt
    /// [`BACKUP_MAX_CONFIGURED_COPIES`] + 1 hoặc
    /// `restore_pin_ttl_seconds` vượt [`BACKUP_PIN_MAX_SECS`]
    /// (fail-closed).
    pub fn cto_with(
        max_tracked_snapshots: u32,
        restore_pin_ttl_seconds: i64,
    ) -> Result<Self, VaultBackupError> {
        if max_tracked_snapshots > BACKUP_MAX_CONFIGURED_COPIES + 1
            || restore_pin_ttl_seconds > BACKUP_PIN_MAX_SECS
        {
            return Err(VaultBackupError::InvalidPolicy);
        }
        Ok(Self {
            max_assertion_window_seconds: AUTH_ASSERTION_WINDOW_SECS,
            min_retained_complete: BACKUP_MIN_COMPLETE_COPIES,
            max_tracked_snapshots,
            restore_pin_ttl_seconds,
        })
    }
}

impl AccountClosurePolicy {
    /// Chính sách CTO-CLOSE-01/CTO-AUTH-01: trần cửa sổ grant
    /// [`SENSITIVE_GRANT_WINDOW_SECS`], trần cửa sổ bằng chứng
    /// [`SYSTEM_EVIDENCE_WINDOW_SECS`]; chỉ trần hạng mục kế
    /// hoạch chưa chốt nên tầng gọi truyền `max_plan_items`.
    #[must_use]
    pub const fn cto_with(max_plan_items: u64) -> Self {
        Self {
            max_grant_window_secs: SENSITIVE_GRANT_WINDOW_SECS,
            max_evidence_window_secs: SYSTEM_EVIDENCE_WINDOW_SECS,
            max_plan_items,
        }
    }
}

impl DeviceDirectivePolicy {
    /// Chính sách CTO-LEDGER-01/CTO-AUTH-01: trần
    /// [`DEVICE_DIRECTIVE_MAX_ENTRIES`] và trần cửa sổ khẳng định
    /// [`SYSTEM_EVIDENCE_WINDOW_SECS`] đã chốt; chỉ retention
    /// terminal chưa chốt nên tầng gọi truyền
    /// `terminal_retention_seconds`.
    #[must_use]
    pub const fn cto_with(terminal_retention_seconds: i64) -> Self {
        Self {
            max_tracked_entries: DEVICE_DIRECTIVE_MAX_ENTRIES,
            terminal_retention_seconds,
            max_assertion_window_seconds: SYSTEM_EVIDENCE_WINDOW_SECS,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_constants_absolute_values() {
        assert_eq!(FREE_STORAGE_BYTES, 5_368_709_120);
        assert_eq!(DEVICE_CACHE_BUFFER_BYTES, 2_147_483_648);
        assert_eq!(MEMBER_CONTRIBUTION_SUBCAP_BYTES, 1_342_177_280);
        assert_eq!(UPLOAD_RESERVATION_TTL_SECS, 86_400);
        assert_eq!(MEMBER_CONTRIBUTION_SUBCAP_BYTES * 4, FREE_STORAGE_BYTES);
    }

    #[test]
    fn auth_email_constants_absolute_values() {
        assert_eq!(REAUTHENTICATION_WINDOW_SECS, 300);
        assert_eq!(SENSITIVE_GRANT_WINDOW_SECS, 300);
        assert_eq!(OTP_ASSERTION_WINDOW_SECS, 600);
        // CTO-AUTH-01: ba trục tiền-xác-thực tầng gọi, cửa sổ
        // trượt một giờ dùng chung OTP_ISSUE_WINDOW_SECS.
        assert_eq!(OTP_MAX_CHALLENGES_PER_EMAIL_PER_HOUR, 5);
        assert_eq!(OTP_MAX_CHALLENGES_PER_DEVICE_PER_HOUR, 5);
        assert_eq!(OTP_MAX_CHALLENGES_PER_IP_PER_HOUR, 20);
        assert_eq!(OTP_ISSUE_WINDOW_SECS, 3_600);
        // CTO bổ sung 22/12/2026: cửa sổ nhân chứng đốt OTP
        // 24 giờ nửa mở, tối đa một cặp audit + thông báo đốt
        // mỗi tài khoản trong cửa sổ.
        assert_eq!(OTP_BURN_WITNESS_WINDOW_SECS, 86_400);
        // CTO bổ sung ánh xạ cửa sổ: auth/cấp khóa 300, provider
        // 900, bằng chứng hệ thống/broker/relay/thiết bị 900.
        assert_eq!(AUTH_ASSERTION_WINDOW_SECS, 300);
        assert_eq!(PROVIDER_ASSERTION_WINDOW_SECS, 900);
        assert_eq!(SYSTEM_EVIDENCE_WINDOW_SECS, 900);
        assert_eq!(EMAIL_CHANGE_SAFETY_WAIT_SECS, 259_200);
        // CTO-EMAIL-01 mục 5: cooldown khởi tạo lại sau hủy
        // 24 giờ, trần 3 lần khởi tạo thành công/30 ngày.
        assert_eq!(EMAIL_CHANGE_REINITIATION_COOLDOWN_SECS, 86_400);
        assert_eq!(EMAIL_CHANGE_MAX_INITIATIONS_PER_WINDOW, 3);
        assert_eq!(EMAIL_CHANGE_INITIATION_WINDOW_SECS, 2_592_000);
        // CTO bổ sung 22/12/2026: giới hạn lần thử khóa khôi
        // phục — sai 1–4 không chờ, 5→900, 6→3.600, 7→14.400,
        // 8→43.200, từ 9→86.400 trần; decay 30 ngày; TTL lần
        // thử 120 giây; tối đa 1 đang bay; thông báo ở sai 5 và
        // 9.
        assert_eq!(RECOVERY_KEY_COOLDOWN_START_FAILURES, 5);
        assert_eq!(RECOVERY_KEY_COOLDOWN_5_FAILURES_SECS, 900);
        assert_eq!(RECOVERY_KEY_COOLDOWN_6_FAILURES_SECS, 3_600);
        assert_eq!(RECOVERY_KEY_COOLDOWN_7_FAILURES_SECS, 14_400);
        assert_eq!(RECOVERY_KEY_COOLDOWN_8_FAILURES_SECS, 43_200);
        assert_eq!(RECOVERY_KEY_COOLDOWN_MAX_SECS, 86_400);
        assert_eq!(RECOVERY_KEY_COOLDOWN_MAX_FAILURES, 9);
        assert_eq!(RECOVERY_KEY_FAILURE_DECAY_SECS, 2_592_000);
        assert_eq!(RECOVERY_KEY_ATTEMPT_TTL_SECS, 120);
        assert_eq!(RECOVERY_KEY_MAX_IN_FLIGHT_ATTEMPTS, 1);
        assert_eq!(RECOVERY_KEY_NOTIFY_FIRST_FAILURES, 5);
        assert_eq!(RECOVERY_KEY_NOTIFY_SECOND_FAILURES, 9);
    }

    #[test]
    fn device_backup_transfer_close_constants_absolute_values() {
        assert_eq!(MAX_TRUSTED_DEVICES, 10);
        assert_eq!(DEVICE_ENROLLMENT_MAX_PER_WINDOW, 3);
        assert_eq!(DEVICE_ENROLLMENT_WINDOW_SECS, 86_400);
        assert_eq!(DEVICE_ENROLLMENT_WARN_AT, 2);
        assert_eq!(PENDING_DEVICE_TTL_SECS, 900);
        // CTO bổ sung 22/12/2026: begin pending thành công tối đa
        // 5/giờ và 10/ngày mỗi tài khoản, cửa sổ trượt nửa mở.
        assert_eq!(PENDING_DEVICE_BEGIN_MAX_PER_HOUR, 5);
        assert_eq!(PENDING_DEVICE_BEGIN_HOUR_WINDOW_SECS, 3_600);
        assert_eq!(PENDING_DEVICE_BEGIN_MAX_PER_DAY, 10);
        assert_eq!(PENDING_DEVICE_BEGIN_DAY_WINDOW_SECS, 86_400);
        assert_eq!(BACKUP_MIN_COMPLETE_COPIES, 2);
        assert_eq!(BACKUP_MAX_CONFIGURED_COPIES, 5);
        assert_eq!(BACKUP_PIN_MAX_SECS, 2_592_000);
        assert_eq!(VAULT_TRANSFER_PAIRING_TTL_SECS, 900);
        assert_eq!(VAULT_TRANSFER_RELAY_SESSION_MAX_SECS, 86_400);
        assert_eq!(VAULT_TRANSFER_STORE_FORWARD_TTL_SECS, 604_800);
        // Trần phiên/gói relay (CTO-TRANSFER-01 mục 8, residual
        // #17): relay realtime 3/24h, lưu tạm 3/30d + 1 active,
        // trần gói +5% +16 MiB, retry relay realtime +10%.
        assert_eq!(RELAY_REALTIME_MAX_SESSIONS_PER_WINDOW, 3);
        assert_eq!(RELAY_REALTIME_WINDOW_SECS, 86_400);
        assert_eq!(RELAY_STORE_FORWARD_MAX_SESSIONS_PER_WINDOW, 3);
        assert_eq!(RELAY_STORE_FORWARD_WINDOW_SECS, 2_592_000);
        assert_eq!(RELAY_STORE_FORWARD_MAX_ACTIVE_SESSIONS, 1);
        assert_eq!(RELAY_DECLARED_VAULT_MAX_BYTES, 5_368_709_120);
        assert_eq!(RELAY_PACKAGE_CAP_PERCENT, 5);
        assert_eq!(RELAY_PACKAGE_CAP_FIXED_BYTES, 16_777_216);
        assert_eq!(RELAY_REALTIME_RETRY_PERCENT, 10);
        assert_eq!(ACCOUNT_CLOSURE_DELETION_SECS, 2_592_000);
        assert_eq!(CLOSED_ACCOUNT_EMAIL_QUARANTINE_SECS, 2_592_000);
    }

    #[test]
    fn production_genesis_headroom_boundaries_preserve_existing_emergency_fraction() {
        assert_eq!(ACCOUNT_GENESIS_MIN_AUDIT_FREE_ENTRIES, 2);
        assert_eq!(SPACE_GENESIS_MIN_AUDIT_FREE_ENTRIES, 1);
        assert_eq!(GENESIS_MIN_LEDGER_NORMAL_FREE_ENTRIES, 1);
        assert_eq!(GENESIS_MIN_LEDGER_EMERGENCY_FREE_ENTRIES, 1);
        assert!(!production_ledger_has_headroom(0, 0));
        assert!(!production_ledger_has_headroom(19, 1)); // no emergency reserve
        assert!(production_ledger_has_headroom(20, 1));
        assert!(production_ledger_has_headroom(20, 2));
        assert!(production_ledger_has_headroom(20, 18)); // exactly one normal slot
        assert!(!production_ledger_has_headroom(20, 19)); // no normal headroom
        assert!(!production_ledger_has_headroom(20, u64::MAX));
    }

    #[test]
    fn ledger_log_constants_absolute_values() {
        assert_eq!(ACCOUNT_OPERATION_LEDGER_MAX_ENTRIES, 200_000);
        assert_eq!(SPACE_OPERATION_LEDGER_MAX_ENTRIES, 200_000);
        assert_eq!(DEVICE_DIRECTIVE_MAX_ENTRIES, 50_000);
        assert_eq!(SPACE_AUDIT_MAX_ENTRIES, 50_000);
        assert_eq!(SECURITY_AUDIT_MAX_ENTRIES, 50_000);
        assert_eq!(SPACE_AUDIT_RETENTION_SECS, 7_776_000);
        assert_eq!(SECURITY_AUDIT_RETENTION_SECS, 31_536_000);
        assert_eq!(NOTIFICATION_TERMINAL_RETENTION_SECS, 7_776_000);
        assert_eq!(TOMBSTONE_RETENTION_SECS, 15_552_000);
        assert_eq!(EPOCH_CHECKPOINT_MIN_RETENTION_SECS, 31_536_000);
        assert_eq!(OPERATION_RECORD_MAX_BYTES, 4096);
        assert_eq!(SECURITY_AUDIT_RECORD_MAX_BYTES, 4096);
        assert_eq!(SPACE_AUDIT_RECORD_MAX_BYTES, 2048);
        assert_eq!(DEVICE_DIRECTIVE_RECORD_MAX_BYTES, 2048);
        assert_eq!(LEDGER_EMERGENCY_LANE_TARGET_PERCENT, 5);
        assert_eq!(LEDGER_ACTOR_SUBCAP_TARGET_PERCENT, 10);
        assert_eq!(LEDGER_EVENT_TYPE_SUBCAP_TARGET_PERCENT, 25);
        assert_eq!(LEDGER_CHECKPOINT_WARN_TARGET_PERCENT, 80);
        // Làn khẩn cấp 5% phải nguyên trên cả hai trần sổ.
        assert_eq!(
            ACCOUNT_OPERATION_LEDGER_MAX_ENTRIES * u64::from(LEDGER_EMERGENCY_LANE_TARGET_PERCENT)
                % 100,
            0
        );
        assert_eq!(
            DEVICE_DIRECTIVE_MAX_ENTRIES * u64::from(LEDGER_EMERGENCY_LANE_TARGET_PERCENT) % 100,
            0
        );
        assert_eq!(
            ACCOUNT_OPERATION_LEDGER_MAX_ENTRIES * u64::from(LEDGER_EMERGENCY_LANE_TARGET_PERCENT)
                / 100,
            10_000
        );
        assert_eq!(
            DEVICE_DIRECTIVE_MAX_ENTRIES * u64::from(LEDGER_EMERGENCY_LANE_TARGET_PERCENT) / 100,
            2_500
        );
    }

    #[test]
    fn notification_slot_constants_absolute_values() {
        assert_eq!(NOTIFICATION_MAX_ATTEMPTS, 8);
        assert_eq!(NOTIFICATION_INITIAL_BACKOFF_SECS, 60);
        assert_eq!(NOTIFICATION_MAX_BACKOFF_SECS, 21_600);
        assert_eq!(NOTIFICATION_CLAIM_TTL_SECS, 60);
        assert_eq!(NOTIFICATION_MAX_DELIVERY_AGE_SECS, 259_200);
        assert_eq!(PUSH_TTL_SECS, 86_400);
        assert_eq!(NOTIFICATION_JITTER_PERCENT, 20);
        // Biên jitter ở backoff trần: floor(21_600 * 20 / 100).
        assert_eq!(
            NOTIFICATION_MAX_BACKOFF_SECS * i64::from(NOTIFICATION_JITTER_PERCENT) / 100,
            4_320
        );
        assert_eq!(FREE_OWNED_SPACES, 1);
        assert_eq!(FREE_JOINED_SPACES, 3);
    }

    #[test]
    fn lease_ticket_constants_absolute_values_and_relations() {
        assert_eq!(LEASE_TTL_SECS, 300);
        assert_eq!(LEASE_RENEW_BEFORE_EXPIRY_SECS, 150);
        // CTO bổ sung đóng F2/F9/F10 của spike S10: dung sai đồng
        // hồ ±120 giây, phiên tối đa 3.600 giây, cửa sổ bằng
        // chứng đồng hiện diện 60 giây, phê duyệt chủ 300 giây,
        // permit chunk tối đa 1 MiB.
        assert_eq!(CLOCK_SKEW_TOLERANCE_SECS, 120);
        assert_eq!(MAX_SESSION_SECS, 3_600);
        assert_eq!(CO_PRESENCE_EVIDENCE_MAX_WINDOW_SECS, 60);
        assert_eq!(OWNER_APPROVAL_EVIDENCE_MAX_WINDOW_SECS, 300);
        assert_eq!(TRANSFER_CHUNK_PERMIT_MAX_BYTES, 1_048_576);
        assert_eq!(LEASE_RENEW_BEFORE_EXPIRY_SECS * 2, LEASE_TTL_SECS);
        assert_eq!(TICKET_TTL_SECS, 90);
        assert_eq!(TICKET_MAX_RANGE_BYTES, 67_108_864);
        assert_eq!(TICKET_MAX_OUTSTANDING_PER_DEVICE_SPACE, 4);
        assert_eq!(TICKET_MAX_OUTSTANDING_PER_ACCOUNT, 20);
        assert_eq!(TICKET_MAX_ISSUED_PER_MINUTE_PER_ACCOUNT, 60);
        assert_eq!(
            TICKET_POST_REVOCATION_MAX_BYTES_PER_DEVICE_SPACE,
            268_435_456
        );
        assert_eq!(TICKET_POST_REVOCATION_MAX_BYTES_PER_ACCOUNT, 1_342_177_280);
        assert_eq!(
            4 * TICKET_MAX_RANGE_BYTES,
            TICKET_POST_REVOCATION_MAX_BYTES_PER_DEVICE_SPACE
        );
        assert_eq!(
            20 * TICKET_MAX_RANGE_BYTES,
            TICKET_POST_REVOCATION_MAX_BYTES_PER_ACCOUNT
        );
        let ticket = AccessTicketPolicy::cto();
        assert_eq!(ticket.ttl_secs, 90);
        assert_eq!(ticket.max_range_bytes, 67_108_864);
        assert_eq!(ticket.max_outstanding_per_device_space, 4);
        assert_eq!(ticket.max_outstanding_per_account, 20);
        assert_eq!(ticket.max_issued_per_minute, 60);
        assert_eq!(
            ticket.post_revocation_max_bytes_per_device_space,
            268_435_456
        );
        assert_eq!(ticket.post_revocation_max_bytes_per_account, 1_342_177_280);
    }

    #[test]
    fn tier_a_constructors_fill_cto_fields() {
        assert_eq!(
            SensitiveActionPolicy::cto().max_reauthentication_window_secs,
            300
        );
        let email = EmailChangePolicy::cto();
        assert_eq!(email.safety_wait_secs, 259_200);
        assert_eq!(email.max_otp_assertion_window_secs, 600);
        assert_eq!(
            AccountOperationLedgerPolicy::cto().max_tracked_entries,
            200_000
        );
        assert_eq!(
            SpaceOperationLedgerPolicy::cto().max_tracked_entries,
            200_000
        );
        assert_eq!(SpaceAuditLogPolicy::cto().max_tracked_entries, 50_000);
        let audit = AccountAuditLogPolicy::cto();
        assert_eq!(audit.max_tracked_entries, 50_000);
        assert_eq!(audit.retention_seconds, 31_536_000);
        // Ánh xạ cửa sổ assertion/evidence 10 aggregate (giá trị
        // tuyệt đối): 300/300/300/600/900 + upload 900.
        assert_eq!(MembershipPolicy::cto().max_evidence_window_secs, 300);
        assert_eq!(DeviceRegistryPolicy::cto().max_assertion_window_secs, 300);
        assert_eq!(
            SpaceCloudMigrationPolicy::cto().max_assertion_window_secs,
            300
        );
        assert_eq!(
            AccountCreationPolicy::cto().max_assertion_window_seconds,
            600
        );
        assert_eq!(CloudConnectionPolicy::cto().max_assertion_window_secs, 900);
        let upload = UploadPolicy::cto();
        assert_eq!(upload.reservation_ttl_secs, 86_400);
        assert_eq!(upload.max_reservation_ttl_secs, 86_400);
        assert_eq!(upload.max_evidence_window_secs, 900);
        // Notification + transfer nay tầng A: mọi trường đã chốt.
        let notification = NotificationDeliveryPolicy::cto();
        assert_eq!(notification.max_attempts, 8);
        assert_eq!(notification.initial_backoff_seconds, 60);
        assert_eq!(notification.max_backoff_seconds, 21_600);
        assert_eq!(notification.jitter_percent, 20);
        assert_eq!(notification.claim_ttl_seconds, 60);
        assert_eq!(notification.max_delivery_age_seconds, 259_200);
        assert_eq!(notification.terminal_retention_seconds, 7_776_000);
        let transfer = VaultTransferPolicy::cto();
        assert_eq!(transfer.max_evidence_window_secs, 900);
        assert_eq!(transfer.pairing_ttl_secs, 900);
        assert_eq!(transfer.relay_session_ttl_secs, 86_400);
        assert_eq!(transfer.store_forward_retention_secs, 604_800);
        assert_eq!(transfer.received_verified_ttl_secs, 604_800);
        assert_eq!(transfer.promote_cancellation_window_secs, 86_400);
    }

    #[test]
    fn tier_b_constructors_fill_cto_fields_and_keep_params() {
        let lease = LeasePolicy::cto().expect("cto lease policy");
        assert_eq!(lease.ttl_secs(), 300);
        assert_eq!(lease.renew_before_expiry_secs(), 150);
        assert_eq!(lease.max_session_secs(), 3_600);
        assert_eq!(LeasePolicy::cto_with(3_600).expect("at cap"), lease);
        assert!(LeasePolicy::cto_with(299).is_err());
        assert!(LeasePolicy::cto_with(300).is_ok());
        assert_eq!(
            LeasePolicy::cto_with(3_601),
            Err(LeasePolicyError::MaxSessionExceedsCtoCap)
        );

        let backup = VaultBackupPolicy::cto_with(6, 444).expect("snapshots within cap");
        assert_eq!(backup.max_assertion_window_seconds, 300);
        assert_eq!(backup.min_retained_complete, 2);
        assert_eq!(backup.max_tracked_snapshots, 6);
        assert_eq!(backup.restore_pin_ttl_seconds, 444);

        let closure = AccountClosurePolicy::cto_with(77);
        assert_eq!(closure.max_grant_window_secs, 300);
        assert_eq!(closure.max_evidence_window_secs, 900);
        assert_eq!(closure.max_plan_items, 77);

        let directive = DeviceDirectivePolicy::cto_with(666);
        assert_eq!(directive.max_tracked_entries, 50_000);
        assert_eq!(directive.terminal_retention_seconds, 666);
        assert_eq!(directive.max_assertion_window_seconds, 900);
    }

    /// BLOCK Security đã sửa: các tham số `cto_with` dưới đây từng
    /// được doc gọi là "chưa chốt/tầng gọi truyền" nhưng CTO đã
    /// chốt trần; constructor nay từ chối fail-closed giá trị vượt
    /// trần và nhận đúng biên trần.
    #[test]
    fn cto_with_params_exceeding_cto_caps_are_rejected() {
        // CTO-BACKUP-01: cấu hình 2–5 bản hoàn chỉnh + 1 đang ghi
        // nên `max_tracked_snapshots` không vượt 5 + 1 = 6; pin một
        // bản tối đa 30 ngày tuyệt đối.
        assert_eq!(
            VaultBackupPolicy::cto_with(9, 444),
            Err(VaultBackupError::InvalidPolicy)
        );
        assert_eq!(
            VaultBackupPolicy::cto_with(7, 444),
            Err(VaultBackupError::InvalidPolicy)
        );
        assert!(VaultBackupPolicy::cto_with(6, 444).is_ok());
        assert_eq!(
            VaultBackupPolicy::cto_with(6, 31 * 86_400),
            Err(VaultBackupError::InvalidPolicy)
        );
        assert_eq!(
            VaultBackupPolicy::cto_with(6, BACKUP_PIN_MAX_SECS + 1),
            Err(VaultBackupError::InvalidPolicy)
        );
        assert!(VaultBackupPolicy::cto_with(6, BACKUP_PIN_MAX_SECS).is_ok());

        // Notification/transfer nay tầng A `cto()`: trần jitter
        // percent/TTL ghép cặp/relay thực thi ở `validate` của
        // từng module (test biên ở đó), không còn `cto_with`.
    }

    /// Trường `pub` gán lại vượt trần CTO sau khi dựng bị entry
    /// point thật từ chối `InvalidPolicy` (validate là điểm chặn,
    /// không phải constructor).
    #[test]
    fn pub_fields_exceeding_cto_caps_rejected_at_entry_points() {
        use crate::account_audit_log::{AccountAuditLog, AccountAuditLogError};
        use crate::device_directive::{DeviceDirectiveLedger, DeviceDirectiveLedgerError};
        use crate::ids::{AccountId, DeviceId, SpaceId, VaultBackupOperationId};
        use crate::invite::UnixSeconds;
        use crate::lease::AccountState;
        use crate::operation_ledger::{
            AccountOperationLedger, AccountOperationLedgerError, OperationIntentFingerprint,
        };
        use crate::sensitive_action::{AccountRestriction, DeviceTrustState};
        use crate::space_audit_log::{SpaceAuditLog, SpaceAuditLogError};
        use crate::vault_backup::{AccountVaultBackup, VaultBackupError, VaultBackupSnapshot};

        let account = AccountId::new();
        let mut ledger_policy = AccountOperationLedgerPolicy::cto();
        ledger_policy.max_tracked_entries = ACCOUNT_OPERATION_LEDGER_MAX_ENTRIES + 1;
        assert_eq!(
            AccountOperationLedger::create_genesis(
                account,
                ledger_policy,
                uuid::Uuid::from_u128(1),
                OperationIntentFingerprint::from_bytes([1; 32]),
                UnixSeconds::new(0),
            )
            .map(|_| ()),
            Err(AccountOperationLedgerError::InvalidPolicy)
        );

        let mut audit_policy = AccountAuditLogPolicy::cto();
        audit_policy.retention_seconds = SECURITY_AUDIT_RETENTION_SECS + 1;
        assert_eq!(
            AccountAuditLog::create(account, audit_policy, UnixSeconds::new(0)).map(|_| ()),
            Err(AccountAuditLogError::InvalidPolicy)
        );

        let mut space_audit_policy = SpaceAuditLogPolicy::cto();
        space_audit_policy.max_tracked_entries = SPACE_AUDIT_MAX_ENTRIES + 1;
        assert_eq!(
            SpaceAuditLog::create(SpaceId::new(), space_audit_policy, UnixSeconds::new(0))
                .map(|_| ()),
            Err(SpaceAuditLogError::InvalidPolicy)
        );

        let mut directive_policy = DeviceDirectivePolicy::cto_with(100);
        directive_policy.max_tracked_entries = DEVICE_DIRECTIVE_MAX_ENTRIES + 1;
        assert_eq!(
            DeviceDirectiveLedger::create_genesis(account, directive_policy, UnixSeconds::new(0))
                .map(|_| ()),
            Err(DeviceDirectiveLedgerError::InvalidPolicy)
        );

        let snapshot = VaultBackupSnapshot::new(
            account,
            AccountState::Active,
            Some(DeviceId::new()),
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedPrimary,
            AccountRestriction::None,
        );
        let mut backup_policy = VaultBackupPolicy::cto_with(6, 100).unwrap();
        backup_policy.max_tracked_snapshots = BACKUP_MAX_CONFIGURED_COPIES + 2;
        assert_eq!(
            AccountVaultBackup::create(
                VaultBackupOperationId::new(),
                &snapshot,
                backup_policy,
                UnixSeconds::new(0),
            )
            .map(|_| ()),
            Err(VaultBackupError::InvalidPolicy)
        );
        let mut backup_policy = VaultBackupPolicy::cto_with(6, 100).unwrap();
        backup_policy.restore_pin_ttl_seconds = BACKUP_PIN_MAX_SECS + 1;
        assert_eq!(
            AccountVaultBackup::create(
                VaultBackupOperationId::new(),
                &snapshot,
                backup_policy,
                UnixSeconds::new(0),
            )
            .map(|_| ()),
            Err(VaultBackupError::InvalidPolicy)
        );
    }

    /// Biên ±1 quanh mọi trần CTO của constructor `cto_with` trả
    /// `Result`, cộng cực trị `i64::MAX`/`u32::MAX` phía vượt trần.
    #[test]
    fn cto_with_cap_boundaries_plus_minus_one_and_extremes() {
        // Lease: trần dưới là TTL 300 (max_session >= ttl), trần
        // trên là phiên tối đa CTO 3.600 giây.
        assert_eq!(
            LeasePolicy::cto_with(299),
            Err(LeasePolicyError::MaxSessionLessThanTtl)
        );
        assert!(LeasePolicy::cto_with(300).is_ok());
        assert!(LeasePolicy::cto_with(301).is_ok());
        assert!(LeasePolicy::cto_with(3_599).is_ok());
        assert!(LeasePolicy::cto_with(3_600).is_ok());
        assert_eq!(
            LeasePolicy::cto_with(3_601),
            Err(LeasePolicyError::MaxSessionExceedsCtoCap)
        );
        assert_eq!(
            LeasePolicy::cto_with(i64::MAX),
            Err(LeasePolicyError::MaxSessionExceedsCtoCap)
        );
        for non_positive in [0, -1, i64::MIN] {
            assert_eq!(
                LeasePolicy::cto_with(non_positive),
                Err(LeasePolicyError::NonPositiveMaxSession)
            );
        }

        // Sao lưu: snapshot trần 5 + 1 đang ghi = 6; pin trần 30 ngày.
        assert!(VaultBackupPolicy::cto_with(BACKUP_MAX_CONFIGURED_COPIES, 444).is_ok());
        assert!(VaultBackupPolicy::cto_with(BACKUP_MAX_CONFIGURED_COPIES + 1, 444).is_ok());
        assert_eq!(
            VaultBackupPolicy::cto_with(BACKUP_MAX_CONFIGURED_COPIES + 2, 444),
            Err(VaultBackupError::InvalidPolicy)
        );
        assert_eq!(
            VaultBackupPolicy::cto_with(u32::MAX, 444),
            Err(VaultBackupError::InvalidPolicy)
        );
        assert!(VaultBackupPolicy::cto_with(6, BACKUP_PIN_MAX_SECS - 1).is_ok());
        assert!(VaultBackupPolicy::cto_with(6, BACKUP_PIN_MAX_SECS).is_ok());
        assert_eq!(
            VaultBackupPolicy::cto_with(6, BACKUP_PIN_MAX_SECS + 1),
            Err(VaultBackupError::InvalidPolicy)
        );
        assert_eq!(
            VaultBackupPolicy::cto_with(6, i64::MAX),
            Err(VaultBackupError::InvalidPolicy)
        );
    }

    /// `cto_with` chỉ chặn trên tham số đã chốt; giá trị
    /// 0/âm của tham số đó đi qua constructor nhưng bị entry point
    /// thật từ chối. Tham số chưa chốt trần CTO còn lại
    /// (`max_plan_items`, retention terminal của directive) vẫn
    /// đi qua nguyên vẹn — residual thật, tầng cấu hình chịu
    /// trách nhiệm các trục đó. Trần cửa sổ assertion/evidence
    /// đã chốt nên constructor điền hằng, không còn tham số.
    #[test]
    fn cto_with_nonpositive_params_rejected_at_entry_points_unset_axes_pass_through() {
        use crate::ids::{AccountId, DeviceId, VaultBackupOperationId};
        use crate::invite::UnixSeconds;
        use crate::lease::AccountState;
        use crate::notification_delivery::{
            NotificationContext, NotificationDelivery, NotificationDeliveryError, NotificationKind,
            NotificationRecipient, NotificationSource, VerifiedNotificationEnqueueAssertion,
        };
        use crate::sensitive_action::{AccountRestriction, DeviceTrustState};
        use crate::vault_backup::{AccountVaultBackup, VaultBackupError, VaultBackupSnapshot};

        // `jitter_percent` gán lại vượt trần CTO qua trường `pub`,
        // entry point từ chối.
        let mut policy = NotificationDeliveryPolicy::cto();
        policy.jitter_percent = NOTIFICATION_JITTER_PERCENT + 1;
        let account = AccountId::new();
        let assertion = VerifiedNotificationEnqueueAssertion::from_server_verification(
            crate::ids::NotificationDeliveryId::new(),
            NotificationSource::Lifecycle(crate::ids::LifecycleOperationId::new()),
            NotificationKind::Lifecycle {
                target: crate::lifecycle::NotifyTarget::Owner,
                kind: crate::lifecycle::LifecycleEventKind::DeleteRequested,
            },
            NotificationRecipient::PushDevice {
                account_id: account,
                device_id: DeviceId::new(),
            },
            NotificationContext::Account(account),
            UnixSeconds::new(0),
            policy,
        );
        assert_eq!(
            NotificationDelivery::create(assertion, UnixSeconds::new(0)).map(|_| ()),
            Err(NotificationDeliveryError::InvalidPolicy)
        );

        // Pin/snapshot 0 qua constructor, entry point từ chối.
        let snapshot = VaultBackupSnapshot::new(
            account,
            AccountState::Active,
            Some(DeviceId::new()),
            DeviceTrustState::TrustedPrimary,
            DeviceTrustState::TrustedPrimary,
            AccountRestriction::None,
        );
        for policy in [
            VaultBackupPolicy::cto_with(0, 100).unwrap(),
            VaultBackupPolicy::cto_with(6, 0).unwrap(),
            VaultBackupPolicy::cto_with(6, -1).unwrap(),
        ] {
            assert_eq!(
                AccountVaultBackup::create(
                    VaultBackupOperationId::new(),
                    &snapshot,
                    policy,
                    UnixSeconds::new(0),
                )
                .map(|_| ()),
                Err(VaultBackupError::InvalidPolicy)
            );
        }

        // Trục chưa chốt trần CTO còn lại: constructor giữ
        // nguyên cực trị (`max_plan_items`, retention terminal
        // directive). Trần cửa sổ assertion/evidence nay đã chốt
        // nên constructor điền hằng CTO, không nhận tham số.
        let closure = AccountClosurePolicy::cto_with(u64::MAX);
        assert_eq!(closure.max_grant_window_secs, SENSITIVE_GRANT_WINDOW_SECS);
        assert_eq!(
            closure.max_evidence_window_secs,
            SYSTEM_EVIDENCE_WINDOW_SECS
        );
        assert_eq!(closure.max_plan_items, u64::MAX);
        let directive = DeviceDirectivePolicy::cto_with(i64::MIN);
        assert_eq!(directive.max_tracked_entries, DEVICE_DIRECTIVE_MAX_ENTRIES);
        assert_eq!(directive.terminal_retention_seconds, i64::MIN);
        assert_eq!(
            directive.max_assertion_window_seconds,
            SYSTEM_EVIDENCE_WINDOW_SECS
        );
        let transfer = VaultTransferPolicy::cto();
        assert_eq!(
            transfer.max_evidence_window_secs,
            SYSTEM_EVIDENCE_WINDOW_SECS
        );
        assert_eq!(transfer.pairing_ttl_secs, VAULT_TRANSFER_PAIRING_TTL_SECS);
        assert_eq!(
            transfer.relay_session_ttl_secs,
            VAULT_TRANSFER_RELAY_SESSION_MAX_SECS
        );
        assert_eq!(
            transfer.received_verified_ttl_secs,
            VAULT_TRANSFER_RECEIVED_VERIFIED_TTL_SECS
        );
        assert_eq!(
            transfer.promote_cancellation_window_secs,
            VAULT_TRANSFER_PROMOTE_CANCEL_WINDOW_SECS
        );
    }

    #[test]
    fn deduplicated_aliases_point_at_cto_policy() {
        assert_eq!(crate::quota::FREE_MAX_OWNED_SPACES, FREE_OWNED_SPACES);
        assert_eq!(crate::quota::FREE_MAX_JOINED_SPACES, FREE_JOINED_SPACES);
        assert_eq!(
            crate::lifecycle::BACKGROUND_DELETION_RETENTION_SECS,
            ACCOUNT_CLOSURE_DELETION_SECS
        );
        assert_eq!(
            crate::space_audit_log::RETENTION_SECS,
            SPACE_AUDIT_RETENTION_SECS
        );
    }
}
