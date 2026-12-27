# 0036 — rate-limit đọc phiên và đăng xuất dev

Ember duyệt theo ủy quyền CTO, 27/12/2026 08:31 ICT: hai trục riêng, 120 lượt/phút/IP
và 30 lượt/phút/token, dùng chung GET và DELETE /v1/session. Cả hai trục
ghi atomically hoặc không ghi gì; cửa sổ (now − 60s, now], giữ mốc tương
lai nếu DB clock lùi. Admission commit trước nghiệp vụ; lỗi hoặc hủy bước
sau không hoàn lượt. Capped/DB unavailable: 503 generic, không Retry-After,
không giả 204 đăng xuất. Phiên chưa bị thu hồi vẫn sống sau cap.

IPv4 dùng đủ 4 byte; IPv4-mapped IPv6 quy về IPv4, IPv6 khác lấy /64.
Rate key được HMAC riêng theo loại; token axis chỉ nhận HMAC tag của
bearer đã băm, không raw token. Không thêm mã lỗi, không sửa migration 0033
hay quyền app/worker. 0036 kiểm đúng constraint cũ (hash deparse PG17), giữ
nguyên cả năm nhánh OTP và chỉ thêm hai nhánh đóng. Test thật disposable,
fake data; không chốt crypto/gate/AC hoặc mở route.
