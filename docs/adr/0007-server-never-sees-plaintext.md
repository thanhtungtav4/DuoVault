# ADR-0007: Server không bao giờ thấy bản rõ; xử lý nội dung trên máy

- **Trạng thái:** Chấp nhận
- **Ngày:** 2026-12-13
- **Liên quan:** spec §4.1–4.3, FR-07; kế hoạch §3.6 nhóm B

## Bối cảnh

Cam kết cốt lõi của sản phẩm: ngoài thiết bị được cấp khóa, không ai đọc được nội dung — kể cả server và nhà cung cấp cloud.

## Quyết định

- Server, `proxy`, `relay` chỉ nhận và chuyển **ciphertext**.
- Tạo bản tối ưu, ảnh thu nhỏ, gỡ EXIF/GPS, đệm kích thước đều làm **trên máy** trước khi mã hóa.
- Không có tính năng nào cần server đọc nội dung (tìm kiếm theo nội dung, nhận diện, xem trên web).

## Phương án đã cân nhắc

- **Nén/tạo ảnh thu nhỏ trên server:** giảm tải máy, nhưng phá cam kết E2EE — loại.

## Hệ quả

- Máy yếu phải gánh việc nén; đo pin/nhiệt ở G3.
- Tính năng tương lai cần nội dung phải chạy trên máy hoặc bị loại.
- Hỗ trợ khách hàng không thể khôi phục dữ liệu khi người dùng mất cả ba đường mở khóa.
