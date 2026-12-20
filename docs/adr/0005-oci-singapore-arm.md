# ADR-0005: Oracle Cloud Singapore, một VPS ARM ở giai đoạn đầu

- **Trạng thái:** Chấp nhận (cho dev, staging, beta kín) — chú thích: "beta kín" ở đây là beta kín dữ liệu giả/tài khoản thử (staging); tách production trước beta thật theo [ADR-0009](0009-moi-truong-domain-cach-ly.md)/D12.
- **Thay thế một phần:** [ADR-0009](0009-moi-truong-domain-cach-ly.md) thay thế phần thời điểm dựng VPS (Docker cục bộ G0, VPS staging đầu G1), phạm vi một VPS, domain và cách ly môi trường D9–D12; phần hướng OCI Singapore/một VPS ARM cho staging dữ liệu giả còn hiệu lực trong phạm vi ADR-0009.
- **Ngày:** 2026-12-13
- **Liên quan:** kế hoạch §3.7

## Bối cảnh

Chủ dự án đã có VPS Oracle Cloud vùng Singapore, ARM Ampere A1, 2 CPU / 4 GB RAM. OCI miễn phí 10 TB băng thông ra mỗi tháng, hợp với proxy/relay chuyển dữ liệu lớn.

## Quyết định

- Toàn bộ backend (PostgreSQL, app, token-broker, proxy, relay, Caddy) chạy bằng **Docker Compose** trên một VPS **cho dev/staging/beta kín dữ liệu giả/tài khoản thử** (phạm vi đã bị [ADR-0009](0009-moi-truong-domain-cach-ly.md) thu hẹp; không phải bố trí production/dữ liệu thật).
- Dùng thêm **OCI Vault**, **Object Storage** (S3-compatible), **Email Delivery** — **phạm vi staging dữ liệu giả/tài khoản thử** theo ADR-0009/D12; dịch vụ production tách compartment chưa chốt tại đây.
- Image build trong CI cho **`linux/arm64`**; không biên dịch trên VPS.
- Sao lưu DB (WAL-G hoặc pgBackRest) sang Object Storage **ở vùng khác**.

## Phương án đã cân nhắc

- **AWS/GCP managed:** sẵn dịch vụ quản lý, nhưng chi phí băng thông ra cao cho proxy/relay.

## Hệ quả

- Một máy là điểm lỗi duy nhất: chỉ cho dev/staging/beta kín dữ liệu giả/tài khoản thử, không dùng cho beta thật (người dùng thật/dữ liệu thật bất kể kín/công khai) hay phát hành công khai; phần phạm vi này bị [ADR-0009](0009-moi-truong-domain-cach-ly.md) thay thế/thu hẹp.
- Mọi thành phần phải chạy được trên arm64.
- Lộ trình mở rộng 4 bước ở kế hoạch §3.7; production tách compartment và máy riêng trước beta thật (người dùng thật/dữ liệu thật bất kể kín/công khai) theo [ADR-0009](0009-moi-truong-domain-cach-ly.md).
