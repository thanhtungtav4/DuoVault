# ADR-0005: Oracle Cloud Singapore, một VPS ARM ở giai đoạn đầu

- **Trạng thái:** Chấp nhận (cho dev, staging, beta kín)
- **Ngày:** 2026-12-13
- **Liên quan:** kế hoạch §3.7

## Bối cảnh

Chủ dự án đã có VPS Oracle Cloud vùng Singapore, ARM Ampere A1, 2 CPU / 4 GB RAM. OCI miễn phí 10 TB băng thông ra mỗi tháng, hợp với proxy/relay chuyển dữ liệu lớn.

## Quyết định

- Toàn bộ backend (PostgreSQL, app, token-broker, proxy, relay, Caddy) chạy bằng **Docker Compose** trên một VPS.
- Dùng thêm **OCI Vault**, **Object Storage** (S3-compatible), **Email Delivery**.
- Image build trong CI cho **`linux/arm64`**; không biên dịch trên VPS.
- Sao lưu DB (WAL-G hoặc pgBackRest) sang Object Storage **ở vùng khác**.

## Phương án đã cân nhắc

- **AWS/GCP managed:** sẵn dịch vụ quản lý, nhưng chi phí băng thông ra cao cho proxy/relay.

## Hệ quả

- Một máy là điểm lỗi duy nhất: không dùng cho phát hành công khai.
- Mọi thành phần phải chạy được trên arm64.
- Lộ trình mở rộng 4 bước ở kế hoạch §3.7; production tách compartment và máy riêng trước beta công khai.
