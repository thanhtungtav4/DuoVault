# Danh sách thiết bị thử

- **Trạng thái:** bản làm lại ngày 19/12/2026 cho cổng G0 (bản gốc 13–14/12/2026 thất lạc, xem [g0-decisions-needed.md](g0-decisions-needed.md)). Danh sách dưới đây là thiết bị hiện có theo thông tin Smith cung cấp lại, đối chiếu với O9 tạm dùng trong spec §18.1.
- **Mức hệ điều hành tạm dùng từ G0 (O9):** iOS 16+, Android 10 (API 29)+. O9 chốt ở G3 cùng máy tầm trung đại diện cho benchmark.
- **Liên quan:** spec §12, §18.1 O9, §19 G1/G3; [spike-backlog.md](spike-backlog.md); [gates.md](gates.md).

## Thiết bị hiện có

| # | Thiết bị | Hệ điều hành | Loại | Dùng cho | Ghi chú |
|---|---|---|---|---|---|
| 1 | iPhone 13 | iOS mới nhất — **số phiên bản cụ thể chưa ghi, phải điền** trước spike đầu tiên và ghi lại vào báo cáo mỗi lần thử | Máy thật | Spike iOS, luồng két/space phía iOS, chống chụp/ghi (S5), chạy nền (S7), chuyển két (S6 phía iOS) | Chưa có máy iOS ở mức tối thiểu iOS 16 để kiểm chứng tương thích ngược |
| 2 | Android emulator | **Chưa ghi API level và image — phải điền** trước spike đầu tiên | Giả lập | Build, UI, logic lõi, kiểm thử tự động phía Android | Không thay được máy thật cho các spike cần phần cứng (mục dưới) |

## Yêu cầu tối thiểu đề xuất: 2 iOS thật + 2 Android thật (kỹ thuật chờ Ember CTO chốt; mua máy/đứng tên thuộc Smith)

O9 tạm dùng trong spec chỉ yêu cầu bổ sung ít nhất một máy Android thật tầm trung trước S4–S7. Yêu cầu dưới đây **nâng mức so với O9** để chạy được ma trận cặp máy thật của G1 (iOS→iOS, Android→Android, iOS↔Android) và kiểm chứng mức tối thiểu; đây là đề xuất kỹ thuật chờ Ember CTO chốt, chưa phải quyết định, và điểm nâng mức so với O9 cần CTO xác nhận khi duyệt timebox spike; ngân sách/mua máy thuộc Smith:

| Vị trí | Yêu cầu | Dùng để chứng minh |
|---|---|---|
| iOS thật #1 | iPhone 13 hiện có (điền số iOS cụ thể) | Luồng iOS hiện hành, S4–S7 phía iOS |
| iOS thật #2 | Máy iOS thứ hai, ưu tiên gần mức tối thiểu iOS 16 | Cặp iOS→iOS, chuyển két iOS↔iOS, tương thích ngược mức tối thiểu |
| Android thật #1 | Máy **tầm trung có StrongBox, ghi rõ model/SoC và bằng chứng StrongBox**; ưu tiên Android 14+ để thử phát hiện chụp màn hình | S4 phát/tua, S5 `FLAG_SECURE`/phát hiện chụp Android 14+, Keystore/StrongBox, S7 WorkManager/giới hạn pin hãng máy |
| Android thật #2 | Máy **gần mức tối thiểu API 29** (Android 10 hoặc gần nhất còn kiếm được, ghi rõ API level) | Cặp Android→Android, tương thích mức tối thiểu, hành vi chụp/ghi và Keystore trên API thấp |

- **Hoặc Ember CTO chấp nhận ma trận rút gọn bằng văn bản về kỹ thuật**, ghi rõ máy nào thiếu và **giới hạn kết luận** tương ứng (ví dụ: thiếu Android thật #2 thì không kết luận được cặp Android→Android và mức API 29; thiếu iOS #2 thì không kết luận iOS→iOS/mức iOS 16). Kết luận spike phải ghi giới hạn này, không suy ra toàn ma trận từ một cặp máy (spec §19 G1).
- **Ngân sách, người mua/người đứng tên và hạn có máy — chờ Smith quyết/chi**, với hạn cần thiết là **trước khi chạy S4–S7**; ma trận kỹ thuật do Ember CTO chốt, tài liệu này không tự đặt ngân sách hay ngày.
- Benchmark G3 còn cần máy tầm trung đại diện và một máy Android không có lệnh AES phần cứng để đo hai thuật toán nội dung ([ADR-0006](../adr/0006-crypto-primitives.md)); hai máy Android ở trên có đáp ứng được hay không phải ghi rõ khi chọn model.
- **Ma trận thiết bị thử mở rộng** (máy thật trong đội + dịch vụ ma trận như Firebase Test Lab) chốt ở G1 theo kế hoạch §3.6 nhóm B, dựa trên danh sách này.

## Thiếu hụt đã biết so với yêu cầu trên

- **Thiếu cả hai máy Android thật và máy iOS thứ hai.** Hiện chỉ có một máy thật (iPhone 13) nên chưa chạy được cặp hai máy thật nào. Emulator không kiểm chứng được đáng tin: phát video giải mã theo luồng và tua (S4), `FLAG_SECURE`/phát hiện chụp và Keystore/StrongBox (S5), mạng cục bộ Bonjour/NSD chéo iOS↔Android (S6), chạy nền WorkManager và giới hạn pin của hãng máy (S7), sinh trắc học và khóa phần cứng.
- **Chưa có máy ở mức tối thiểu** iOS 16 và Android 10 (API 29) để kiểm chứng mức hỗ trợ tạm dùng của O9.
- **Chưa điền thông tin máy hiện có:** số phiên bản iOS cụ thể của iPhone 13 và API level/image của Android emulator còn trống trong bảng trên; phải điền trước spike đầu tiên, nếu không báo cáo spike không đạt quy tắc ghi thiết bị ở mục dưới.

## Tài khoản thử và xóa máy sau spike (điều kiện trước khi chạy spike)

- **Tài khoản thử tách khỏi tài khoản cá nhân:** tài khoản thử Apple và Google (và Microsoft/provider khác nếu dùng) là tài khoản dự án riêng cho kiểm thử, không dùng tài khoản cá nhân của Smith hay thành viên đội cho spike, OAuth thử, push credential hay đăng ký ứng dụng thử. Ai đứng tên, ai giữ 2FA/khôi phục và chi phí chờ Smith quyết trước spike đầu tiên cần tài khoản đó; tài liệu này không tự tạo tài khoản thay Smith.
- **Xóa máy sau spike:** máy thử chuyên dụng được xóa sạch (factory reset, gỡ tài khoản thử) sau mỗi spike/đợt spike có dữ liệu thử, và việc xóa được ghi vào báo cáo spike. Nếu một máy đang là máy cá nhân/dùng chung (cần Smith xác nhận tình trạng iPhone 13 hiện có) thì không được chứa dữ liệu thử ngoài app thử, phải gỡ app thử + tài khoản thử + dữ liệu giả sau spike và ghi giới hạn này vào báo cáo; Ember CTO quyết yêu cầu kỹ thuật máy chuyên dụng xóa sạch được trước S4–S7, Smith quyết mua/đứng tên máy.
- Token/credential của tài khoản thử (OAuth, push, CI) không lưu trên máy cá nhân ngoài kho bí mật đã chốt; hết spike thì thu hồi/xoay credential thử đã lộ diện trong quá trình thử nếu có.

## Quy tắc dùng thiết bị thử

- Chỉ dùng **dữ liệu giả** trên mọi thiết bị thử; cấm ảnh, email, số điện thoại thật trong test và ảnh chụp màn hình PR ([security-rules.md](../standards/security-rules.md) §7).
- Mỗi báo cáo spike/test ghi rõ: thiết bị, phiên bản hệ điều hành, bản build, loại mạng (Wi-Fi/4G) và dữ liệu thử đã dùng, theo [mẫu báo cáo spike](../spikes/TEMPLATE.md). Không dùng kết quả một cặp thiết bị để suy ra tất cả phiên bản (spec §19 G1).
- Kết quả trên emulator phải ghi rõ là emulator; không ghi như kết quả máy thật, nhất là với S4–S7.
- Khi bổ sung hoặc thay thiết bị, cập nhật bảng trên kèm ngày, model, phiên bản hệ điều hành/API và StrongBox (nếu Android); ô “Có danh sách thiết bị thử” trong [gates.md](gates.md) chỉ khẳng định danh sách tồn tại, không khẳng định đã đủ máy cho G1–G3 hay đã đạt yêu cầu 2 iOS + 2 Android ở trên.
