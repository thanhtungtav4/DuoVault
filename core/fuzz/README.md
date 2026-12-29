# Fuzz bộ đọc ứng viên G2, dữ liệu giả

Fuzz có dẫn hướng độ phủ (libFuzzer) cho các định dạng ứng viên. Workspace riêng,
không vào app, backend hay `Cargo.lock` chính; phiên bản thư viện lấy từ `Cargo.lock`
chính mỗi lần chạy, lệch là dừng.

```bash
bash tools/core/fuzz.sh            # 60 giây mỗi target, chạy song song
bash tools/core/fuzz.sh 300 grant  # chọn thời lượng và target
bash tools/core/replay_fuzz_seeds.sh  # chỉ phát lại seed, không dựng engine
```

| Target | Định dạng |
|---|---|
| `parser` | DVAN, DVPK, DVTT, Recovery Kit, DVBK, DVPO (byte tùy ý) |
| `unseal` | DVFC, khe thiết bị/khôi phục/mật khẩu, danh tính, khóa tệp và siêu dữ liệu đã bọc |
| `manifest` | DVMF: byte tùy ý và danh mục có cấu trúc được ký lại |
| `rollback` | Mốc và chuỗi danh mục, so với oracle đồ thị độc lập |
| `grant` | DVGR |
| `transfer` | DVQR, DVP1–3, gói chuyển két, biên nhận DVRC, trạng thái máy nhận |
| `ring` | DVKR (tệp `keys` của kho két) |

`grant` và `transfer` tạo gói thật cho mỗi lần chạy rồi sửa theo chỉ dẫn của
fuzzer, và đòi đúng một điều: gói được nhận khi và chỉ khi còn nguyên vẹn.

Giới hạn: không chạy ASan (lõi cấm `unsafe`, thư viện phụ thuộc thì không được
kiểm ở đây); mật khẩu chỉ dẫn xuất khóa với chi phí của vector giả; phần bên trong
hộp kín chỉ tới được khi hộp mở được, nên bộ đọc trong đó dựa vào bài thử property
ở từng module. Siêu dữ liệu của két thử (`vault-dev`) không phải định dạng ứng viên.
Kết quả của một lần chạy có hạn không chứng minh hết lỗi và không tự tick G2.
