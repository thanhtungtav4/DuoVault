# ADR-0004: PostgreSQL cho dữ liệu, hàng đợi và workflow; chưa dùng Redis

- **Trạng thái:** Đề xuất (xác nhận ở G1, đo tải ở G3)
- **Ngày:** 2026-12-13
- **Liên quan:** kế hoạch §1, §3.6 nhóm B, §3.7; spec §9.1

## Bối cảnh

Cần giao dịch, khóa lạc quan theo `policy_version`, job không được mất khi khởi động lại, và workflow chạy nhiều ngày (xóa nền 30 ngày, chuyển chủ 7 ngày). Giai đoạn đầu chạy trên một VPS 4 GB RAM.

## Quyết định

- **PostgreSQL** là CSDL duy nhất; app nghiệp vụ và `token-broker` dùng schema và tài khoản riêng.
- Queue của framework dùng **driver database**; job ghi cùng giao dịch với dữ liệu nghiệp vụ.
- Lease, rate limit, cache nhẹ cũng trên PostgreSQL. **Không dùng Redis** giai đoạn đầu.

## Phương án đã cân nhắc

- **Redis/Valkey cho queue và cache:** nhanh hơn, nhưng thêm một dịch vụ trên máy nhỏ và có thể mất job nếu cấu hình bền không đúng.
- **SQS / OCI Queue:** phụ thuộc nhà cung cấp, không giao dịch chung với dữ liệu.

## Hệ quả

- Tải queue lên CSDL; đo ở G3.
- Thêm Redis (hoặc Valkey) khi chạy từ hai máy chủ app trở lên hoặc G3 cho thấy cần.
