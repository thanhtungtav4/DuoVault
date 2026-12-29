# Work 8 — kiểm thử thu hồi khi nhật ký Space đã purge

Ứng viên fixture PG17, chưa nâng AC/cổng. Theo phán quyết Claude về review
Ember 28/12/2026, hủy quyền thiết bị không được phụ thuộc vào khả năng dựng
lại đầy đủ một Space. Đây là kế hoạch test còn thiếu, không phải kết quả đạt.

## Trạng thái đã chứng minh và phần thiếu

- Suite native transfer riêng PG17.12, schema 54: **12/12**, zero failed/ignored
  (5,96 giây phần test), gồm chuyển chủ thực với over-limit, sau đó thu hồi
  thiết bị phụ của chủ mới; kiểm session/device revoked, policy fence tăng,
  khóa quota với mốc 7 ngày/epoch/owner giữ nguyên, không cấp vé ghi/đọc mới.
  Không chứng minh audit purge bằng kiểm thử này.
- Existing fixture có RecoveryHold/DeletePending/Deleted, journal unknown/full.
  Dispatcher thu hồi nhận biết head phase/journal không được adapter hỗ trợ,
  including audit đã purge hoặc log đầy, trước khi gọi `load()` đầy đủ; fence
  tối thiểu dùng cập nhật policy + dấu vết security độc lập, không giả tạo
  audit event hoặc key rotation. SQL/driver errors thực vẫn là lỗi, không nuốt.
- `space_audit` có hai đường khác nhau: purge prefix giữ log Open (retention
  90 ngày = 7.776.000 giây) và close terminal khi Space Deleted. Đường sau
  không thay thế test active Space có `purged_count>0`. Không đánh dấu điểm
  audit-purged đạt cho tới khi test active, hợp lệ, chạy qua PG17 thật.

## Khảo sát cục bộ (chỉ đọc, 28/12/2026)

- Mac không có `faketime`, `libfaketime` hoặc `unshare` trong các vị trí
  Homebrew/PATH đã kiểm. Không thấy seam đồng hồ PG/test hiện có trong repo.
- Binary PG17.12 native dùng cho runner là Mach-O universal EDB, signed với
  hardened runtime (`flags=0x10000(runtime)`); có import realtime functions,
  nhưng không xác nhận entitlement cho phép DYLD injection. Không sửa chữ ký,
  không sửa binary hoặc chèn shim vào binary đó. Homebrew postgres hiện có
  là **18.7**, không dùng thay PG17 để tuyên bố test đạt.
- Image local `postgres:17` và `postgres:17.12` cùng ID, Linux/arm64; khoảng
  697 MB đã cache. Chỉ kiểm inventory, chưa chạy thêm container để dò thư
  viện. Chưa xác nhận libfaketime có trong image. `clang` host có sẵn nhưng
  không đồng nghĩa có Linux/arm64 sysroot. Disk lúc kiểm khoảng 12 GiB trống;
  không dự trù/tải toolchain mới trong checkpoint này.
- 0005 clock guard của PG giới hạn genesis/append/purge/close so với đồng hồ
  DB: quá 300 giây cũ hoặc 60 giây tương lai bị từ chối. Không có lịch sử
  audit hợp lệ hơn 90 ngày sẵn có trong fixture/migration runner đã kiểm.
  Không trồng `purged_count`, sửa ngày của hàng đang sống, vô hiệu trigger,
  đổi đồng hồ Mac/VM, thay `clock_timestamp()` hoặc bỏ guard. Không chạy cloud.

## Phương án đề nghị chốt (Claude/Smith)

**A — đề nghị:** lane riêng, PostgreSQL 17 disposable với realtime ảo **chỉ
trong process/container test**. Kiểm read-only contents của image cached trước
(không pull/network). Nếu chưa cache sẵn, chỉ sau khi Claude/Smith duyệt mới xét gói **libfaketime**
Linux/arm64 từ nguồn chính thức, pin phiên bản/checksum, dùng trong container
test riêng. Đề xuất trần thêm **256 MiB** disk tạm và một lane PG17 nhỏ; nếu
cần toolchain lớn/tải thêm thì báo trước, không tự vượt trần. Không publish
image. Dùng virtual realtime chỉ trong process PostgreSQL của lane; giữ monotonic
clock thật để không đổi timeout. Không cài vào Mac, không sửa host/VM clock,
không đổi binary chính thức, không đưa seam vào app/proxy/DB migration/Release.
Linux time namespace chỉ dịch monotonic/boottime, không dịch CLOCK_REALTIME;
không coi `unshare --time` tự nó là lời giải. Không dùng toolchain khác/chi
phí/dung lượng lớn khi chưa chốt. Runner có thể fail-closed nếu thiếu binary
hoặc không đo được realtime ảo.

Test tối thiểu:

1. Mở PG17 disposable, private loopback, role giống suite, migration/pin
   thật, dữ liệu giả. Tại T0 (lịch sử) tạo tài khoản/device/Space/nhật ký via
   đường domain + SQL hiện có; mọi test DTO lấy cùng thời điểm DB của lane.
   Xác nhận genesis/head/entry, lifecycle và phiên lắng nghe là một snapshot
   thật. Không tắt bất kỳ trigger nào.
2. Advance riêng realtime lane tới T0+90 ngày (đo DB clock), không tác động
   process khác. Kiểm boundary T-1 còn giữ entry, tại T được purge. Tạo/refresh
   session giả hợp lệ tại DB time mới và bind thiết bị độc lập (OTP không tự
   cấp trust). Dựng lại audit từ CSDL, chạy `SpaceAuditLog::purge_expired` thật
   trên lifecycle hợp lệ; persist head/fingerprint/count/through sequence và
   xóa đúng expired prefix bằng role app, trigger thường và deferred guards.
   Không tự khẳng định purge bằng một UPDATE. Verify snapshot hậu purge
   rehydrate bằng domain expected fence, phase Open, `purged_count>0`, exact
   seq/generation/fingerprint/recorded time; không sửa các row nghiệp vụ khác.
3. Thu hồi thiết bị với reauth theo fixture hợp lệ, vẫn dùng DB realtime.
   Chứng minh txn device/session revoke commit, effective security fence +
   policy advance, audit purged/owner/epoch/lifecycle và quota giữ nguyên,
   challenge/lease/ticket/new writes bị cắt. Không ghi event giả vào audit
   thiếu lịch sử; không tuyên bố DEK rotation. Kiểm âm purge chưa hết 90 ngày
   không ghi và sai prefix/count SQL bị guard từ chối; teardown process/data
   của lane. Không giữ clock override sau test.

**B — thay thế nếu host clock shim không phù hợp:** restore một snapshot test
lịch sử có provenance được duyệt, **toàn bộ** aggregate axes/time/fences khớp
và domain/schema rehydrate xác nhận trước purge, dùng đúng quy trình
migration/restore được tài liệu hóa, không tắt guard để tạo mốc bất khả thi.
Không có snapshot đó hiện tại; việc sửa timestamp của một audit head/entry
đang sống sẽ làm lệch bundle genesis và không được chấp nhận. Nếu chưa có
hợp đồng restore hợp lệ thì B không khả dụng.

**C — giữ test hiện tại, ghi blocker:** terminal audit deleted vẫn được
kiểm, nhưng không đáp ứng yêu cầu audit-purged. CK này không thay A/B và không
được dùng để xin gộp Work8. Đề nghị chọn A; chưa cài/download, chưa build seam
hoặc chạy thêm Docker chỉ để dò package, chưa đổi migration/code production.
