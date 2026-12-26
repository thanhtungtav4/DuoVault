# Bản tóm tắt để duyệt: timebox S1–S11 và kiểm thử âm B-S4

- **Trạng thái:** Ember (vai CTO) **đã duyệt Q2–Q6 kèm điều kiện** ngày 25/12/2026. Văn bản quyết định là `docs/process/cto-approval-2026-12-25.md`, hiện ở nhánh `ember/g0-approval`, sẽ vào `main` bằng PR riêng; chỗ nào khác bản này thì theo văn bản đó. **Q1 và Q7 vẫn chờ Smith.**
- **Chưa làm:** tệp này không tick ô cổng, không ký G0 và chưa sửa [spike-backlog.md](spike-backlog.md). Phần được duyệt sẽ vào backlog bằng PR riêng.
- **Người soạn:** Claude, rà trên `main` tại `2afd837`. Người soạn không tự duyệt.
- **Đã làm:** đối chiếu backlog với [quyết định CTO](cto-decisions-2026-12-20.md), [gates.md](gates.md), [test-devices.md](test-devices.md), báo cáo [S10](../spikes/s10-lease-clock.md), [S11](../spikes/s11-laravel-rust.md) và code hiện có. **Chưa** chạy spike nào; số ngày là ước lượng, không phải số đo.

## 1. Kết luận

**Nên duyệt có điều kiện.** Khung câu hỏi và tiêu chí đạt/loại dùng được, nhưng chưa nên duyệt nguyên trạng:

1. **S10 thiếu nhiều ca âm mà quyết định CTO mục 14 và cổng G1 bắt buộc.** Đề xuất thêm các ca này và tăng timebox từ 3 lên 5 ngày.
2. **S9 chưa có ngưỡng chặn bảo mật và chưa có thang điểm.** S8 đòi fuzz, nhưng lõi Rust chưa có hàm đọc tệp/manifest để fuzz.
3. **Chuyển két trực tiếp bị giới hạn 15 phút.** Két lớn hoặc Wi-Fi chậm có thể không kịp. S6 phải đo điểm này.

## 2. Các quyết định cần chốt

| # | Câu hỏi | Ai quyết | Đề xuất |
|---|---|---|---|
| Q1 | Ai duyệt kỹ thuật và ký G0? | Smith | Chỉ định bằng văn bản một người không soạn bản này. Nếu là Dot thì ghi rõ phần nào do Dot viết để người khác xem lại |
| Q2 | "Ngày" trong timebox là gì? | Người duyệt kỹ thuật | Một ngày làm việc của một luồng. Không tính thời gian chờ tài khoản, máy hoặc Apple/Google trả lời |
| Q3 | Duyệt timebox ở mục 3? | Người duyệt kỹ thuật | Duyệt, với S10 tăng lên 5 ngày |
| Q4 | Duyệt danh sách B-S4 ở mục 4? | Người duyệt kỹ thuật | Duyệt kèm các bổ sung ở mục 4 |
| Q5 | Rubric và ngưỡng thắng của S9? | Người duyệt kỹ thuật | Giữ trọng số 30/25/20/15/10, chấm mỗi tiêu chí 0–100. Flutter phải hơn ít nhất 15 điểm **và** không thua ở S4, S5 **và** không vướng ngưỡng chặn ở mục 4 |
| Q6 | Code spike S10, S11 đã nằm trên `main`, trái quy tắc "không merge" | Người duyệt kỹ thuật | Giữ, ghi thành ngoại lệ: code nằm riêng trong `spikes/`. Không viết lại lịch sử `main`. Spike mới theo đúng quy tắc nhánh |
| Q7 | Tài khoản, máy và VPS để chạy spike | Smith (chi tiền, đứng tên) | Xem mục 5. Chưa cần chốt để duyệt timebox, nhưng spike liên quan chưa bắt đầu được |

## 3. Timebox

| Spike | Hiện tại | Đề xuất | Luồng | Lý do hoặc điều kiện |
|---|---|---|---|---|
| S1 Google Drive | 5 | 5 | Backend | Giữ |
| S2 OneDrive | 4 | 4 | Backend | Giữ, dùng lại khung đo của S1 |
| S3 iCloud | 3 | 3 | Backend | Giữ. Dừng sớm nếu tài liệu chính thức của Apple đã đủ để loại |
| S4 Phát video lớn | 7 | 7 | Mobile | Giữ. Cần máy Android thật |
| S5 Chống chụp | 5 | 5 | Mobile | Giữ. App Review chỉ là đánh giá bằng văn bản, không chờ Apple duyệt |
| S6 Chuyển két | 7 | 7 | Mobile | Giữ, với điều kiện dùng đồng hồ giả lập cho các ca 24 giờ, 7 ngày và 30 ngày |
| S7 Chạy nền | 5 | 5 | Mobile | Giữ |
| S8 Lõi Rust qua UniFFI | 4 | 4 | Lõi Rust | Giữ |
| S9 Flutter so với native | 5 | 5 | Mobile | Giữ. Chỉ chạy sau S4, S5, S8 |
| S10 Lease và vé | 3 | **5** | Backend | Thêm các ca đồng thời, restart và mất kết nối ở mục 4 |
| S11 Laravel Rust | 7 | 7 | Backend | Giữ, thêm điểm dừng ở cuối ngày 2 |
| **Tổng** | **55** | **57** | | |

**Có vừa 6 tuần (30 ngày làm việc) không?** Theo cách chia trên: backend 24 ngày, mobile 29 ngày, lõi Rust 4 ngày.

- Vừa nếu ba luồng chạy song song, và người làm mobile làm được cả iOS lẫn Android.
- Luồng mobile chỉ còn 1 ngày dự phòng, chưa tính phần hỗ trợ S10. Một lần gia hạn là trễ; nên có hai luồng mobile hoặc chấp nhận kéo dài giai đoạn.
- Một người làm tuần tự cần khoảng 11–12 tuần.

**Điểm dừng của S11:** hết ngày 2 phải ghim được phiên bản, dựng được app và đọc xong phần auth/session. Gặp điều kiện đổi sang Axum trong [ADR-0003](../adr/0003-backend-laravel-rust.md) thì dừng và báo cáo, không dùng hết 7 ngày.

**Việc nằm ngoài timebox:** `token-broker`, `proxy` và `relay` hiện chỉ có health check và logic thuần, chưa có endpoint cấp hay dùng vé. Phải dựng khung vé tối thiểu trước khi chạy S10 và phần vé của S1, S2. Việc này cần issue và ước lượng riêng.

## 4. Kiểm thử âm B-S4

Quy tắc chung giữ nguyên: ca nào **truy cập hoặc thao tác được** là phát hiện chặn, không tính là đạt.

| Spike | Đánh giá | Cần bổ sung trước khi chạy |
|---|---|---|
| S1, S2 | Duyệt kèm bổ sung | (a) Refresh/access token không xuất hiện trong log hoặc thông báo lỗi. (b) Tách kết quả của **provider** và của **broker/proxy**; chưa có khung vé thì chỉ kết luận phần provider |
| S6 | Duyệt kèm bổ sung | (a) Khai báo két trên 5 GiB qua relay phải bị từ chối. (b) Chuyển trực tiếp quá 15 phút phải dừng an toàn, không để lại két dở dùng được; ghi cỡ két lớn nhất kịp chuyển. (c) Ca nào dùng đồng hồ giả lập phải ghi rõ |
| S8 | Duyệt kèm bổ sung | Viết bộ đọc khúc/manifest **vứt đi** để có thứ mà fuzz. Mỗi điểm vào fuzz ít nhất 1 giờ, không còn crash chưa giải thích. Không suy ra định dạng thật ở G2 đã an toàn |
| S9 | **Chưa đủ** | Cần ngưỡng chặn. Đề xuất loại hướng nào có một trong bốn lỗi: khóa hoặc mật khẩu két đi vào Dart/plugin bên thứ ba khi hướng kia tránh được; bí mật lọt vào log/crash; chống chụp kém hơn hướng kia; plugin chạm bí mật mà không ghim được phiên bản hoặc không còn được vá |
| S10 | **Chưa đủ** | Xem danh sách ngay dưới |
| S11 | Duyệt danh mục, **chưa duyệt để chạy** | Báo cáo S11 đã có bảng 12 nhóm kèm ca âm. Còn thiếu phiên bản framework được ghim và danh sách crate/tệp/hàm cụ thể. Làm hai việc này đầu tiên, rồi duyệt lại trước khi đọc mã |

**Ca cần thêm cho S10** (nguồn: quyết định CTO mục 7 và 14; ô "Kiểm thử âm H1/H2/H3/H7" của G1):

1. Hai instance cùng dùng một vé: chỉ một bên thắng, không byte nào được gửi trước khi giao dịch commit.
2. Dùng lại vé sau khi proxy khởi động lại: bị từ chối.
3. Thu hồi quyền chạy đua với cấp vé, ghi và xóa, theo cả hai thứ tự.
4. Kênh báo thu hồi bị đứt hoặc chậm: byte phục vụ sau thu hồi vẫn không quá 256 MiB/thiết bị/space và 1,25 GiB/tài khoản.
5. Client đọc thật chậm: proxy cắt khi vé hết hạn (tối đa 90 giây).
6. Kho trạng thái vé lỗi: từ chối mọi thao tác, kể cả đọc.
7. Space bị khóa vì nghi lộ khóa: không phục vụ thêm byte nào bằng vé cũ.
8. Đổi khóa ký vé: proxy và relay từ chối vé ký bằng khóa cũ ngay tại thời điểm chuyển.

Một phần các ca này đã có test logic thuần. Phần còn thiếu là chạy trên tiến trình, CSDL và mạng thật.

**S3, S4, S5, S7 không thuộc B-S4.** Đề xuất thêm hai điều:

- **S4:** sửa, tráo hoặc cắt cụt khúc video thì trình phát phải dừng, không phát phần chưa xác thực.
- **S3:** nếu iCloud bất ngờ đạt, phải chạy đủ bộ ca âm của S1 trước khi dùng cho space.

**Điểm cần CTO xem lại sau S6:** mức 15 phút là quyết định hiện hành ([mục 8](cto-decisions-2026-12-20.md)), bản này không đổi. Ví dụ tính tay: ở tốc độ 20 MB/s, 15 phút chuyển được khoảng 18 GB. Nếu số đo cho thấy két thường gặp không kịp thì cần quyết định mới.

## 5. Spike nào bắt đầu được

| Nhóm | Spike | Còn chờ |
|---|---|---|
| Chạy được ngay sau khi duyệt | S8; bước ghim phiên bản của S11 | Không |
| Chờ tài khoản thử | S1, S2, S3 | Smith: tài khoản Google, Microsoft, Apple Developer; ai đứng tên |
| Chờ máy thật | S4, S5, S6, S7, rồi S9 | Smith: ít nhất một máy Android tầm trung. Hiện chỉ có iPhone 13. S5 và S7 có thể làm trước phần iOS nhưng chưa kết luận |
| Chờ VPS staging | S10, S6 | Smith: mua VPS đầu G1. Có thể thử trước trên Docker nhưng chưa kết luận |

Nếu chỉ có một máy Android, người duyệt phải chấp nhận bằng văn bản ma trận thiết bị rút gọn. Khi đó không kết luận được cặp Android→Android và mức Android 10.

## 6. Mẫu ghi duyệt

Người duyệt điền, rồi cập nhật backlog, `gates.md` và plan trong cùng một PR.

| Mục | Kết quả (duyệt / sửa / bác) | Người duyệt | Ngày |
|---|---|---|---|
| Q1 Người ký kỹ thuật | | Smith | |
| Q2 Cách tính ngày | Duyệt, kèm điều kiện | Ember | 25/12/2026 |
| Q3 Timebox | Duyệt | Ember | 25/12/2026 |
| Q4 Danh sách B-S4 | Duyệt kèm bổ sung; S11 chưa được chạy | Ember | 25/12/2026 |
| Q5 Rubric S9 | Duyệt, kèm hai làm rõ | Ember | 25/12/2026 |
| Q6 Code spike trên `main` | Duyệt ngoại lệ, kèm điều kiện | Ember | 25/12/2026 |
| Q7 Tài khoản, máy, VPS | | Smith | |

Duyệt xong các mục này, G0 vẫn cần chữ ký kỹ thuật và xác nhận của Smith về chi tiền, pháp lý và phát hành. Đề xuất cross-review PR #20–#24, #26 và #31 trước khi ký; việc này chưa ai chốt.
