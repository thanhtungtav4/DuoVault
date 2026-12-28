# Bốn điểm cần Smith quyết — việc 6/7 (từ ADR-0016)

- **Trạng thái:** Nháp của Ember, 28/12/2026. Chưa được Smith duyệt. Mỗi điểm một câu hỏi, đề xuất của Ember, và việc nào bị chặn nếu chưa trả lời. Không ghi hạn ngày bịa; hạn gắn theo việc/cổng.

## 1. Chi phí/băng thông proxy và ngưỡng đa vùng

**Câu hỏi:** Smith chấp nhận mọi byte đọc đi qua proxy trên một VPS ARM (ADR-0016) tới mức chi phí/băng thông nào, và ngưỡng nào thì chuyển đa vùng/nhiều VPS?

**Đề xuất:** Giữ một VPS + proxy cho mọi byte đọc ở giai đoạn đầu; đo chi phí băng thông thật trên staging (S10) rồi mới đặt trần chi phí/tháng và ngưỡng chuyển. Không cấp URL provider trực tiếp để né proxy, vì không chứng minh được vô hiệu hóa tại fetch khi Locked/Frozen (ca 7.15).

**Chặn việc nào:** Việc 7 (lease/vé/proxy) cần số đo S10 staging để chốt ngân sách độ trễ/throughput; quyết định đa vùng chỉ chặn khi số đo vượt ngưỡng, không chặn bắt đầu việc 7. Chi phí thật chặn trước khi mở người dùng thật (G6).

## 2. Wording độ trễ thu hồi ≤90 giây và bound byte hậu-thu-hồi

**Câu hỏi:** Có quảng bá trong tài liệu người dùng/marketing rằng tải mới bị chặn ≤90 giây sau thu hồi và byte hậu-thu-hồi trong trần 256 MiB/thiết bị/space, 1,25 GiB/tài khoản không, và wording pháp lý chính xác là gì?

**Đề xuất:** Không quảng bá con số như cam kết tuyệt đối; tài liệu người dùng chỉ nói người bị thu hồi không tải thêm nội dung mới được nữa và nội dung đã xem/tải không thu hồi lại được (câu chữ ở tài liệu luồng app hai người). Con số bound giữ trong tài liệu kỹ thuật/điều khoản do Smith/pháp lý duyệt trước G6.

**Chặn việc nào:** Không chặn code việc 6/7/10; chặn wording công khai và điều khoản trước G6/mở người dùng thật. Câu chữ trong app việc 10 dùng bản không hứa quá khả năng cho tới khi Smith chốt.

## 3. Retention sổ đăng ký đối tượng và audit dọn orphan

**Câu hỏi:** Sổ đăng ký đối tượng (ADR-0016 mục 4) và audit dọn orphan giữ bao lâu, nếu luật thị trường đích yêu cầu khác trần tối thiểu hóa hiện tại?

**Đề xuất:** Giữ sổ/audit tối thiểu không chứa tên tệp/bản rõ, retention theo trần tối thiểu hóa đã chốt trong CTO (audit/tombstone/checkpoint), chỉ kéo dài khi có căn cứ pháp lý ghi rõ. Smith/pháp lý chốt thị trường và luật áp dụng trước G6.

**Chặn việc nào:** Việc 6/7 cần retention mặc định để viết migration/worker dọn orphan; dùng đề xuất trên làm mặc định kỹ thuật, đổi sau bằng migration. Retention pháp lý cuối chặn trước G6.

## 4. Gói trả phí được cloud/proxy dung lượng lớn

**Câu hỏi:** Gói trả phí nào được cloud ứng dụng/proxy dung lượng lớn (ADR-0012), và trần dung lượng/băng thông theo gói là bao nhiêu?

**Đề xuất:** Chưa chốt giá/gói bây giờ; code việc 6/7 dùng trần quota/bound hiện tại (5 GiB space, trần vé/byte mục 14) làm hằng số cấu hình theo gói, không hard-code giả định gói. Smith chốt gói/giá trước G6 cùng pricing O8/O11/O12.

**Chặn việc nào:** Không chặn việc 6/7/10 nếu trần để cấu hình được; chặn bán gói/mở người dùng thật G6 và mọi hứa hẹn dung lượng trong app.
