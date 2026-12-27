# Báo cáo spike

Mỗi spike (S1–S11 ở kế hoạch §5 và các spike phát sinh) có một tệp `sNN-ten-ngan.md` theo [mẫu](TEMPLATE.md). Quy tắc chạy spike ở [work-breakdown.md §5](../process/work-breakdown.md).

| Spike | Câu hỏi | Báo cáo | Kết luận |
|---|---|---|---|
| S1 | Google Drive: phạm vi quyền, refresh token, range request, hạn mức | — | — |
| S2 | OneDrive App Folder qua Graph | — | — |
| S3 | iCloud qua CloudKit Web Services cho hướng B | — | — |
| S4 | Phát video 1–5 GB giải mã theo luồng + tua qua proxy | — | — |
| S5 | Chống chụp/ghi màn hình và App Review | — | — |
| S6 | Chuyển két cục bộ iOS↔Android (Noise), relay | — | — |
| S7 | Chạy nền: upload/sao lưu lớn | — | — |
| S8 | Lõi Rust qua UniFFI: binary, build, debug | [s8-native-uniffi.md](s8-native-uniffi.md) | Đạt feasibility đóng gói/call native; S8 đầy đủ còn thiếu media, panic/fuzz, thiết bị thật; chưa chốt G1/G2 |
| S9 | Flutter + Rust so với native + Rust | — | — |
| S10 | Lease và sai lệch đồng hồ cho Cùng online | [s10-lease-clock.md](s10-lease-clock.md) | Chưa đạt — mới logic thuần/giả lập; chưa staging VPS, thiết bị, mạng thật; chưa kết luận O8/B-S2 |
| S11 | Laravel Rust (beta) cho OTP, passkey, workflow, queue, WebSocket | [s11-laravel-rust.md](s11-laravel-rust.md) | Chưa đạt — mới logic thuần; chưa thử Laravel Rust thật; chưa kết luận ADR-0003/ADR-0004 |
