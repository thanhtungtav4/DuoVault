# Backlog spike S1–S11

- **Trạng thái:** bản làm lại ngày 19/12/2026 cho cổng G0 (bản gốc 13–14/12/2026 thất lạc, xem [g0-decisions-needed.md](g0-decisions-needed.md)). Câu hỏi lấy từ kế hoạch §5 (Giai đoạn 1) và [docs/spikes/README.md](../spikes/README.md), mở rộng bằng yêu cầu kiểm chứng ở spec §19 G1. Timebox, tiêu chí, rubric và kiểm thử âm B-S4 dưới đây là **đề xuất để Ember CTO/Tech Lead duyệt kỹ thuật trước khi chạy** (đợt đồng bộ này chưa duyệt timebox), không phải cam kết lịch; Smith chỉ quyết chi tiền, đứng tên tài khoản/máy/domain, pháp lý và phát hành.
- **Quy tắc chạy spike:** mỗi spike có câu hỏi, timebox cố định và tiêu chí đạt/loại viết trước khi bắt đầu; code spike ở nhánh `spike/…`, không merge; kết quả là báo cáo trong `docs/spikes/` theo [mẫu](../spikes/TEMPLATE.md); hết timebox mà chưa có câu trả lời thì dừng, báo cáo những gì đã biết, quyết định gia hạn một lần hoặc chọn phương án an toàn ([work-breakdown.md](work-breakdown.md) §5).
- **“Đạt/loại” ở đây là kết luận về phương án được thử**, không phải đạt/không đạt của người làm spike: một spike kết luận “loại” bằng bằng chứng vẫn trả lời xong câu hỏi. Ngưỡng số đo hiệu năng (P50/P95, SLO) chưa chốt ở G0 (O10) nên các spike chỉ **đo và ghi số**, không tự đặt ngưỡng cam kết; ngưỡng chốt ở G3.
- **Kiểm thử âm đăng ký trước tối thiểu (B-S4):** mỗi spike S1, S2, S6, S8, S9, S10, S11 có danh sách kiểm thử âm/tiêu chí bảo mật tối thiểu ghi trong mục của spike dưới đây; danh sách này phải được **Ember CTO/Tech Lead duyệt cùng timebox trước khi chạy** và ghi vào báo cáo spike kèm kết quả từng ca (bị từ chối đúng kỳ vọng hay không). Một ca âm cho kết quả “truy cập/thao tác được” là phát hiện chặn, không tính là đạt, và phải ghi hệ quả cho phương án đang thử. **Tick backlog spike trong [gates.md](gates.md) chỉ khẳng định backlog tồn tại; chưa khẳng định tiêu chí bảo mật của các spike đã đủ cho tới khi danh sách kiểm thử âm được duyệt cùng timebox.**
- **Dữ liệu và thiết bị:** chỉ dữ liệu giả, không dịch vụ thật ngoài tài khoản thử của provider; tài khoản thử Apple/Google tách khỏi tài khoản cá nhân và máy thử xóa sạch sau spike theo [test-devices.md](test-devices.md) — hiện thiếu máy Android thật, điều này chặn kết luận đầy đủ của S4–S7.
- **Owner:** cột Owner trong bảng tổng quan ghi **vai trò chịu trách nhiệm, chưa gán người**; Ember CTO/Tech Lead gán người cụ thể khi duyệt timebox. Không spike nào tự nhận là đã có người làm.
- **Mốc bắt đầu:** chỉ bắt đầu tính timebox **sau khi Ember CTO/Tech Lead duyệt timebox** (và các điều kiện tiên quyết như tài khoản thử, thiết bị; mua máy/đứng tên tài khoản thuộc Smith). Tài liệu này không ghi ngày bắt đầu/kết thúc.
- **Liên quan:** kế hoạch §5 Giai đoạn 1 (≈ 6 tuần cho cả giai đoạn, các spike chạy chồng lấn); spec §19 G1; [gates.md](gates.md).

## Lịch tổng thể: tổng timebox, song song và đường găng (đề xuất chờ Ember CTO/Tech Lead duyệt; chưa duyệt trong đợt đồng bộ này)

- **Tổng timebox đề xuất: 55 ngày** (5+4+3+7+5+7+5+4+5+3+7), trong khi Giai đoạn 1 của kế hoạch là ≈ 6 tuần. Nếu hiểu "ngày" là ngày làm việc của một người thì một người làm tuần tự không kịp 6 tuần; lịch chỉ khả thi với **giả định chạy song song nhiều luồng/người** hoặc giảm phạm vi/gia hạn giai đoạn. Số người và cách chia luồng là quyết định kỹ thuật chờ Ember CTO/Tech Lead khi duyệt timebox, không suy ra từ backlog này; ngân sách/đứng tên thuộc Smith.
- **Đường găng chính: S1/S2 → S4 → S9** (range request/proxy của provider vào phát video, kết quả S4 vào so sánh stack), đồng thời S5 và S8 cũng phải xong trước S9. S6, S7, S10, S11, S3 chạy song song ngoài đường găng nếu đủ người/thiết bị; S11 nên bắt đầu sớm vì chốt ADR-0003 và đầu vào xác nhận ADR-0004 ở G1.
- Giả định song song phải ghi rõ khi Ember CTO/Tech Lead duyệt: luồng nào chạy cùng lúc, owner từng luồng, thiết bị/tài khoản thử dùng chung có tranh chấp không (ví dụ S4–S7 cùng cần máy Android thật).

## Tổng quan

| Spike | Câu hỏi ngắn | Timebox đề xuất | Owner (vai trò, chưa gán người) | Chốt cho |
|---|---|---|---|---|
| S1 | Google Drive: phạm vi quyền, refresh token, range request, hạn mức | 5 ngày | Kỹ sư backend/provider | O13, FR-11 |
| S2 | OneDrive App Folder qua Graph | 4 ngày | Kỹ sư backend/provider | O13, FR-11 |
| S3 | iCloud qua CloudKit Web Services cho hướng B | 3 ngày | Kỹ sư backend/provider | O13, FR-11 |
| S4 | Phát video 1–5 GB giải mã theo luồng + tua qua proxy | 7 ngày | Kỹ sư mobile + lõi Rust | FR-09a, AC-39, đầu vào S9 |
| S5 | Chống chụp/ghi màn hình và App Review | 5 ngày | Kỹ sư mobile | FR-10, R3, đầu vào S9 |
| S6 | Chuyển két cục bộ iOS↔Android (Noise), relay | 7 ngày | Kỹ sư mobile + lõi Rust/backend relay | FR-02a, R14 |
| S7 | Chạy nền: upload/sao lưu lớn | 5 ngày | Kỹ sư mobile | FR-13, §12 |
| S8 | Lõi Rust qua UniFFI: binary, build, debug | 4 ngày | Kỹ sư lõi Rust | ADR-0002, đầu vào S9 |
| S9 | Flutter + Rust so với native + Rust | 5 ngày | Tech Lead + kỹ sư mobile | ADR-0002, điều kiện D8 của ADR-0008 |
| S10 | Lease và sai lệch đồng hồ cho Cùng online | 3 ngày | Kỹ sư backend + mobile | O8, FR-08 |
| S11 | Laravel Rust (beta) cho OTP, passkey, workflow, queue, WebSocket | 7 ngày | Kỹ sư backend Rust | ADR-0003; đầu vào xác nhận ADR-0004 ở G1 |

## Chi tiết từng spike

### S1 — Google Drive theo hướng B

- **Câu hỏi:** Phạm vi `drive.file` hay `drive.appdata` phù hợp hơn cho space và cho việc xóa khi gỡ ứng dụng/đóng tài khoản? Server giữ refresh token lâu dài và làm mới ổn định không? Range request qua proxy có tua được video lớn không? Hạn mức API tính theo dự án chịu được tải giả lập ở mức nào, lỗi 429/503 xử lý ra sao? Quy trình xét duyệt OAuth của Google yêu cầu gì?
- **Timebox đề xuất:** 5 ngày.
- **Tiêu chí đạt (đo được):** trên tài khoản thử, cả bốn thao tác tải lên, tải xuống, range request đúng đoạn byte yêu cầu, làm mới token phía server và xóa đối tượng đều thành công và có bằng chứng chạy (log/báo cáo spike, dữ liệu giả); ghi rõ phạm vi OAuth chọn, hạn mức đo được (số yêu cầu/phút quan sát được, hành vi khi 429/503), thông tin provider nhìn thấy và yêu cầu xét duyệt. Số hạn mức chỉ **ghi số** ở spike này; quyết provider đạt/loại cho O13 ở G1, ngưỡng tải/SLO chốt ở G3 (O10).
- **Tiêu chí loại:** Không giữ được quyền phía server lâu dài, không range request được, hoặc phạm vi quyền buộc lộ dữ liệu ngoài thư mục ứng dụng; khi đó Drive bị loại khỏi cloud của space và ghi hệ quả cho O13.
- **Kiểm thử âm đăng ký trước tối thiểu (B-S4):** (1) token (access/refresh) của tài khoản thử A dùng để liệt kê, tải xuống hoặc xóa đối tượng sao lưu két/space của tài khoản thử B — phải bị provider từ chối, ghi rõ phạm vi token thực tế cho phép tới đâu; (2) sau khi thu hồi quyền/ngắt kết nối (revoke ở provider hoặc gỡ thành viên), token/vé cũ không còn liệt kê/tải/xóa được đối tượng; (3) IDOR: đoán/thay ID đối tượng của chủ khác, tráo tham chiếu đối tượng giữa hai space, dùng vé của space này đọc đối tượng của space kia — đều phải bị từ chối ở tầng nào (provider, broker, proxy) ghi rõ từng ca.
- **Phụ thuộc/gate:** Tài khoản thử Google và dự án OAuth thử; kết luận vào O13 ở G1. S4 dùng kết quả range request/proxy của S1 hoặc S2. **Chờ Smith (chi tiền/đứng tên):** ai đứng tên tài khoản/dự án OAuth thử, chi phí nếu có, và việc dùng tài khoản cá nhân hay tài khoản dự án — chưa tự tạo tài khoản thay Smith.

### S2 — OneDrive App Folder qua Graph

- **Câu hỏi:** Phạm vi quyền Microsoft Graph/App Folder nào phù hợp cho space và cho việc xóa khi gỡ ứng dụng/đóng tài khoản? Server giữ refresh token lâu dài và làm mới ổn định không? Range request qua proxy có tua được video lớn không? Giới hạn tần suất/hạn mức của Graph chịu được tải giả lập ở mức nào, lỗi 429/503 và `Retry-After` xử lý ra sao? Quy trình xét duyệt/đồng ý (consent) của Microsoft yêu cầu gì?
- **Timebox đề xuất:** 4 ngày (tái dùng khung thử của S1, nhưng tiêu chí dưới đây viết đầy đủ độc lập).
- **Tiêu chí đạt (đo được):** trên tài khoản thử Microsoft, tải lên, tải xuống, range request đúng đoạn byte yêu cầu, làm mới token phía server và xóa đối tượng trong App Folder đều thành công và có bằng chứng chạy (log/báo cáo spike, dữ liệu giả); ghi rõ phạm vi quyền chọn, hạn mức/giới hạn tần suất đo được và hành vi khi bị giới hạn, thông tin provider nhìn thấy, yêu cầu xét duyệt/consent, và khác biệt năng lực so với Drive vào bảng năng lực provider. Số hạn mức chỉ **ghi số**; quyết provider đạt/loại cho O13 ở G1, ngưỡng tải/SLO chốt ở G3 (O10).
- **Tiêu chí loại:** Không giữ được quyền phía server lâu dài, không range request được, hoặc phạm vi quyền buộc lộ dữ liệu ngoài App Folder; khi đó OneDrive bị loại khỏi cloud của space và ghi hệ quả cho O13.
- **Kiểm thử âm đăng ký trước tối thiểu (B-S4):** như S1 nhưng trên Microsoft Graph/App Folder: (1) token của tài khoản thử A liệt kê/tải/xóa đối tượng sao lưu/space của tài khoản thử B — phải bị từ chối, ghi rõ phạm vi token thực tế; (2) sau thu hồi quyền/ngắt kết nối, token/vé cũ không còn liệt kê/tải/xóa được; (3) IDOR đối tượng chủ khác: thay ID đối tượng, tráo tham chiếu giữa hai space, vé space này đọc đối tượng space kia — ghi rõ tầng nào từ chối từng ca.
- **Phụ thuộc/gate:** Tài khoản thử Microsoft và đăng ký ứng dụng thử; kết luận vào O13 ở G1. Nên chạy sau hoặc song song S1 để dùng chung khung đo. **Chờ Smith (chi tiền/đứng tên):** ai đứng tên tài khoản/đăng ký ứng dụng thử và chi phí nếu có — chưa tự tạo tài khoản thay Smith.

### S3 — iCloud qua CloudKit Web Services cho hướng B

- **Câu hỏi:** CloudKit Web Services có cho server dùng lâu dài quyền truy cập dữ liệu của người dùng để làm cloud của space theo hướng B, đúng chính sách Apple, hay không?
- **Timebox đề xuất:** 3 ngày.
- **Tiêu chí đạt:** Chứng minh được cách server truy cập lâu dài, range request và xóa đối tượng tuân thủ chính sách Apple; khi đó cập nhật giả định O13 và FR-11.
- **Tiêu chí loại:** Không có cách tuân thủ chính sách, hoặc quyền phía server không bền; kết luận iCloud chỉ dùng cho sao lưu két trên iOS, UI không cho chọn iCloud cho space. Đây là kết quả dự kiến theo giả định làm việc từ G0, spike chỉ xác nhận bằng bằng chứng.
- **Phụ thuộc/gate:** Tài khoản Apple Developer; kết luận vào O13 ở G1. **Chờ Smith (chi tiền/đứng tên):** chi phí Apple Developer Program và người/tổ chức đứng tên tài khoản (ảnh hưởng App Review, TestFlight, push credential) — chưa tự đăng ký thay Smith.

### S4 — Phát video lớn giải mã theo luồng và tua qua proxy

- **Câu hỏi:** Phát và tua video 1–5 GB đã mã hóa theo khúc, qua proxy có range request, trên iOS và Android: khung hình đầu, độ trễ tua, bộ nhớ, pin/nhiệt ở mức quan sát được; lưới ảnh thu nhỏ qua proxy tải mất bao lâu?
- **Timebox đề xuất:** 7 ngày.
- **Tiêu chí đạt (đo được):** trên máy thật cả hai nền tảng, phát và tua tới các mốc đã định trước trong báo cáo spike (ví dụ đầu/giữa/cuối tệp 1–5 GB) mà không tải toàn bộ tệp, xác thực từng khúc trước khi phát, không ghi bản rõ ra đĩa; ghi số đo khung hình đầu, độ trễ tua, bộ nhớ đỉnh và thời gian tải lưới ảnh thu nhỏ theo từng máy/mạng. Các số này chỉ **ghi số** ở G1; ngưỡng P50/P95 và kích thước khúc mã hóa chốt ở G3 (O10), định dạng khúc chính thức chốt ở G2.
- **Tiêu chí loại:** Phải tải toàn bộ tệp mới phát được, phải ghi bản rõ ra tệp tạm, hoặc tua không khả thi qua proxy; khi đó phải đổi thiết kế phát/proxy trước M2 và ghi hệ quả cho S9.
- **Phụ thuộc/gate:** S1 hoặc S2 (range request qua proxy) hoặc proxy giả lập tương đương; **cần máy Android thật** theo [test-devices.md](test-devices.md) — kết quả emulator không đủ kết luận. Đầu vào cho S9 và benchmark G3. **Định dạng khúc dùng trong S4 là định dạng vứt đi của spike:** không được thành định dạng production, không ghi dữ liệu thật bằng định dạng này, và không khóa kích thước khúc/thuật toán trước đặc tả định dạng v1 ở G2.

### S5 — Chống chụp/ghi màn hình và App Review

- **Câu hỏi:** Trên từng nền tảng và dòng máy, những gì chặn được và những gì chỉ phát hiện được: chụp màn hình, ghi màn hình, phản chiếu, app switcher; cách che lớp hiển thị trên iOS có qua được App Review và tương thích các phiên bản iOS không?
- **Timebox đề xuất:** 5 ngày.
- **Tiêu chí đạt (đo được):** bảng kết quả theo từng nền tảng/máy/phiên bản hệ điều hành, mỗi ô một trong ba nhãn “bị chặn”, “phát hiện được sau khi xảy ra”, “không xác định”, kèm bằng chứng thử cho từng hành vi: chụp màn hình, ghi màn hình, phản chiếu, app switcher (gồm Android 14+ cho phát hiện chụp, xem [test-devices.md](test-devices.md)); chính sách unknown (chặn hoặc cảnh báo) áp dụng được và quan sát được trong bản thử; đánh giá App Review cho cách che lớp có kết luận bằng văn bản. Spike này phân loại khả năng, không đặt ngưỡng cam kết marketing; cam kết hiển thị cho người dùng chốt theo kết quả ở G1 và kiểm chứng lại ở G4.
- **Tiêu chí loại:** Cách che lớp dựa trên chi tiết nội bộ bị đánh giá không qua App Review hoặc vỡ tương thích; khi đó chỉ dùng API công khai, chấp nhận giới hạn iOS chụp màn hình đến sau khi ảnh đã lưu (FR-10) và ghi rõ trong UX/marketing.
- **Phụ thuộc/gate:** iPhone thật và **máy Android thật** (`FLAG_SECURE`, phát hiện chụp theo phiên bản Android); đầu vào cho S9; liên quan R1, R3.

### S6 — Chuyển két cục bộ iOS↔Android và relay

- **Câu hỏi:** Ghép cặp QR và kênh Noise giữa iOS↔Android (Bonjour/NSD, quyền mạng cục bộ), tốc độ chuyển két lớn, tiếp tục sau ngắt; tỷ lệ phải chuyển sang relay, tốc độ relay qua Wi-Fi/4G, lưu tạm và xóa sau khi nhận.
- **Timebox đề xuất:** 7 ngày.
- **Tiêu chí đạt (đo được):** chuyển được ciphertext giữa hai máy thật khác nền tảng với ghép cặp tại chỗ, kiểm tra toàn vẹn trước khi đổi máy chính, ngắt giữa chừng (tắt mạng/tắt app) tiếp tục được từ phần đã xác minh mà không chuyển lại từ đầu; ghi số đo tốc độ chuyển cục bộ và qua relay theo Wi-Fi/4G, tỷ lệ phiên phải chuyển sang relay trong các lần thử; relay chỉ nhận ciphertext kênh và lưu tạm xóa đúng vòng đời (nhận đủ/hủy/hết hạn). Số tốc độ chỉ **ghi số**; ngưỡng trải nghiệm và dự toán chi phí relay chốt ở G3.
- **Tiêu chí loại:** Kết nối cục bộ chéo nền tảng không tin cậy được trên máy thật; khi đó relay thành đường chính và phải dự toán lại chi phí/lưu tạm (R14), hoặc thu hẹp cam kết chuyển trực tiếp trong MVP.
- **Kiểm thử âm đăng ký trước tối thiểu (B-S4):** (1) chen ghép cặp: thiết bị thứ ba chen vào kênh ghép cặp/thay khóa công khai/mạo QR của máy đích — hai máy phải phát hiện hoặc từ chối, không chuyển két cho máy chen; (2) sai tài khoản: ghép cặp hai máy thuộc hai tài khoản khác nhau — phải bị từ chối; (3) replay relay: phát lại phiên relay, vé hoặc khúc ciphertext đã dùng — phải bị từ chối/không ghép được thành két hợp lệ; (4) máy khác tải lưu tạm: máy/tài khoản không phải máy đích đã ghép cặp tải bản lưu tạm trên relay — phải bị từ chối và dù tải được ciphertext cũng không giải mã được; (5) xóa thật khi hết hạn: sau hết hạn/hủy/nhận đủ, đối tượng lưu tạm không tải lại được, gồm mọi phiên bản đối tượng/delete marker/phần tải dở trên Object Storage (xóa vật lý, xem [data-map.md](data-map.md) mục 6). Kèm điểm mở chống Sybil relay (nhiều tài khoản lạm dụng băng thông/lưu trữ relay) ghi quan sát rate limit hiện có, chốt biện pháp trước beta thật. (6) trần gói/tần suất: gói vượt ciphertext két khai báo +5% +16 MiB, phiên relay thứ 4/24 giờ, phiên lưu tạm thứ 4/30 ngày, lưu tạm quá TTL 7 ngày/gia hạn — phải bị từ chối/dừng kèm lý do chống lạm dụng, không tính quota. (7) promote: khởi tạo sau 7 ngày ReceivedVerified hoặc muộn hơn 24 giờ trước mốc hết, thiếu xác thực tươi mật khẩu/sinh trắc, không thông báo nguồn, hiệu lực trước cửa sổ hủy 24 giờ, hủy trong cửa sổ mà vẫn promote, bản đích sống quá tổng 7+7 ngày — phải bị từ chối/xóa đúng chính sách. (8) nguồn/đích mất-thu hồi: nguồn mất/thu hồi sau tải xong thì đích vẫn nhận/promote trong TTL (AC-35); đích mất/thu hồi thì hủy/xóa, không promote. (9) đổi kênh/ghi đè phiên đang chạy và confirm/promote khi đang chờ đổi email — phải bị chặn, TTL vẫn chạy kèm cảnh báo.
- **Phụ thuộc/gate:** **Bắt buộc iPhone thật + máy Android thật**; hiện thiếu máy Android thật nên chưa kết luận được. Liên quan FR-02a, AC-31–AC-35; giao thức thẩm định cùng G2. **Relay chạy ở đâu khi thử:** Docker cục bộ dữ liệu giả ở G0 (D9) để thử logic, nhưng **kết luận S6 cần staging trên VPS + smoke đạt từ đầu G1** (D10; mua VPS Smith quyết/chi), domain `duetvault.nttung.dev` theo D11; Ember CTO/Tech Lead chốt môi trường chạy trước khi S6 bắt đầu. Kết quả relay cục bộ/giả lập không suy ra được tốc độ/chi phí relay production và vùng lưu trữ lưu tạm (xem [data-map.md](data-map.md) mục 6); beta thật là production tách compartment, không waiver một VPS.

### S7 — Chạy nền: upload và sao lưu lớn

- **Câu hỏi:** Upload space và sao lưu két dung lượng lớn khi chạy nền trên iOS (background `URLSession`, `BGTaskScheduler`) và Android (WorkManager): tiếp tục sau khi tắt ứng dụng, mất mạng, hết pin; giới hạn của từng nền tảng và hãng máy.
- **Timebox đề xuất:** 5 ngày.
- **Tiêu chí đạt (đo được):** với các kịch bản ghi trước trong báo cáo (tắt ứng dụng giữa chừng, mất mạng rồi có lại, khởi động lại máy nếu máy thử cho phép), tải lên/sao lưu lớn tiếp tục hoặc báo trạng thái chờ đúng sự thật, kiểm tra toàn vẹn trước khi báo thành công, không báo thành công giả; ghi thời gian hoàn thành và điểm bị hệ điều hành trì hoãn theo từng máy/phiên bản. Giới hạn nền tảng ghi thành danh sách không hứa được; ngưỡng trải nghiệm chốt ở G3, hành vi nghiệp vụ kiểm chứng ở G4 (AC-13, AC-53, AC-59).
- **Tiêu chí loại:** Nền tảng không cho tiếp tục đáng tin cậy ở quy mô két/space; khi đó UX phải yêu cầu giữ ứng dụng mở/cắm sạc cho các lần chuyển lớn và ghi giới hạn trong spec.
- **Phụ thuộc/gate:** **Cần máy Android thật** cho WorkManager/giới hạn pin hãng máy; liên quan FR-13, §12, AC-13, AC-53, AC-59.

### S8 — Lõi Rust qua UniFFI

- **Câu hỏi:** Kích thước binary, thời gian build và cache trong CI, debug qua FFI, gọi lõi từ trình phát (cấp khúc đã giải mã theo range) trên iOS và Android.
- **Timebox đề xuất:** 4 ngày.
- **Tiêu chí đạt (đo được):** Build được XCFramework và AAR từ CI/máy dev ghi rõ cấu hình, gọi được API lõi từ Swift/Kotlin gồm đường cấp dữ liệu cho trình phát, không panic qua FFI trong các lần gọi thử; ghi số đo kích thước binary tăng thêm trên từng nền tảng, thời gian build sạch và build tăng dần, và trải nghiệm debug qua FFI (điểm dừng/stack trace quan sát được hay không). Các số này chỉ **ghi số** để S9/G1 so sánh; ngân sách kích thước/thời gian build cam kết chốt ở G3 nếu cần.
- **Tiêu chí loại:** Build/debug không khả thi trong nhịp phát triển, hoặc đường trình phát qua FFI không đạt yêu cầu của S4; khi đó phải đổi ranh giới lõi/binding và ghi hệ quả cho ADR-0002.
- **Kiểm thử âm/tiêu chí bảo mật đăng ký trước tối thiểu (B-S4):** (1) bí mật qua FFI: khóa/token/bản rõ không xuất hiện trong log, thông điệp panic, báo lỗi/crash của cả hai phía FFI trong các ca thử; (2) panic: đầu vào lỗi/cố ý gây panic trong lõi không được lan qua FFI làm sập app — phải thành lỗi có kiểm soát phía Swift/Kotlin, thử bằng ca gây lỗi đăng ký trước; (3) fuzz: fuzz các điểm vào của lõi nhận dữ liệu không tin cậy qua FFI (định dạng tệp/manifest/khúc) trong timebox, ghi phạm vi đã fuzz và lỗi tìm được; kết luận S8 phải ghi giới hạn của ba mục này, không khẳng định lõi an toàn ngoài phạm vi đã thử.
- **Phụ thuộc/gate:** Chạy sớm, song song S1/S4; đầu vào cho S9 và chốt ADR-0002 ở G1.

### S9 — Flutter + Rust so với native + Rust

- **Câu hỏi:** So sánh nhanh trên chính hai việc khó nhất S4 (phát video giải mã) và S5 (chống chụp): phần nào vẫn phải viết native, chi phí cầu nối, kích thước và tốc độ phát triển UI.
- **Timebox đề xuất:** 5 ngày, chỉ sau khi có kết quả sơ bộ của S4, S5, S8.
- **Rubric chấm và ngưỡng thắng — đề xuất đăng ký trước, chờ Ember CTO/Tech Lead duyệt trước khi chạy S9** (không tự chốt tại đây; duyệt xong thì không đổi rubric/ngưỡng sau khi đã thấy kết quả, muốn đổi phải ghi lý do và Ember CTO/Tech Lead duyệt lại):

  | Tiêu chí đề xuất | Bằng chứng chấm | Trọng số đề xuất |
  |---|---|---|
  | S4 phát/tua video giải mã | Số đo và giới hạn ghi trong báo cáo S4 trên cùng máy/mạng | 30% |
  | S5 chống chụp/ghi | Bảng phân loại chặn/phát hiện/không xác định của S5 | 25% |
  | Phần vẫn phải viết native | Danh sách tính năng phải viết native trong mỗi hướng | 20% |
  | Tốc độ phát triển UI | Thời gian/công sức làm cùng một màn hình mẫu, ghi nhật ký | 15% |
  | Binary, build, debug | Số đo S8 và bản Flutter tương đương | 10% |

  **Ngưỡng thắng đề xuất (chờ Ember CTO/Tech Lead duyệt):** chỉ bỏ native khi Flutter + lõi Rust thắng tổng điểm rubric theo biên độ CTO/Tech Lead duyệt trước (đề xuất ghi một con số cụ thể, ví dụ hơn ≥ 15 điểm phần trăm) **và** không thua ở hai tiêu chí S4/S5; hòa hoặc thắng sát ngưỡng thì giữ native theo ADR-0008. Con số biên độ trên là ví dụ đề xuất, chưa phải quyết định.
- **Tiêu chí đạt (chọn native):** Flutter không vượt ngưỡng thắng đã đăng ký trước, hoặc phần native còn lại lớn tới mức lợi ích UI không bù được lớp cầu nối; giữ ADR-0002/ADR-0008 như hiện tại.
- **Tiêu chí loại (bỏ native):** Flutter + lõi Rust vượt ngưỡng thắng đã đăng ký trước trên rubric đã duyệt; khi đó viết ADR mới thay thế ADR-0008 theo điều kiện D8, chấp nhận bỏ UI tối thiểu đã viết trong G1.
- **Tiêu chí bảo mật riêng, đăng ký trước (B-S4):** ngoài rubric điểm ở trên, S9 có tiêu chí bảo mật đạt/loại riêng cho từng hướng (native và Flutter), duyệt cùng rubric trước khi chạy và **không bù trừ bằng điểm rubric** — thắng tổng điểm không xóa được một lỗi bảo mật chặn. Tối thiểu xét: nơi giữ bí mật/khóa trên từng hướng (Keychain/Keystore, plugin/thư viện cầu nối có chạm bí mật không), bề mặt FFI/cầu nối và rò rỉ qua log/crash, chống chụp/ghi (S5), chuỗi cung ứng plugin/package và khả năng cập nhật vá bảo mật. Ngưỡng chặn cụ thể chờ Ember CTO/Tech Lead duyệt cùng rubric, chưa tự chốt tại đây.
- **Phụ thuộc/gate:** S4, S5, S8; chốt stack ở G1. Tới khi G1 khóa stack chỉ viết UI tối thiểu cho spike (rủi ro đã chấp nhận ở D8).

### S10 — Lease và sai lệch đồng hồ cho Cùng online

- **Câu hỏi:** Chính sách O8/B-S2 đã chốt có kiểm chứng được không: lease 5 phút, làm mới khi còn 50%, tính theo giờ server, dung sai đồng hồ máy ±2 phút chỉ hiển thị/cảnh báo, vé ≤90 giây một lần dùng, độ trễ thu hồi/byte hậu-thu-hồi, PoP/fence; hành vi khi một bên thoát/mất mạng ở ba biến thể Cùng online.
- **Timebox đề xuất:** 3 ngày.
- **Tiêu chí đạt:** Lease hết hạn/thu hồi dừng xem đúng chính sách (chặn cấp mới ngay, vé đọc cũ ≤90 giây, byte hậu-thu-hồi ≤256 MiB/thiết bị/space, phiên khóa ≤5 phút), đồng hồ máy lệch trong dung sai không khóa nhầm và không kéo dài hạn, lệch ngoài dung sai bị xử lý rõ ràng; số đo để chốt kiểm chứng O8 và ADR B-S2 ở G1, thẩm định G2.
- **Tiêu chí loại:** Giả thuyết gây khóa nhầm hoặc để xem quá lâu sau khi mất điều kiện; khi đó đề xuất bộ tham số khác kèm số đo, không tự chốt vào spec.
- **Kiểm thử âm đăng ký trước tối thiểu (B-S4):** (1) độ trễ thu hồi gồm vé: thu hồi thành viên/thiết bị trong lúc đang xem và đã prefetch vé, đo thời gian từ lúc server ghi nhận thu hồi tới lúc vé/lease cuối cùng đã cấp không còn dùng được (trường hợp xấu nhất, gồm vé prefetch — đầu vào cho B-S2); (2) đồng hồ lùi: chỉnh đồng hồ máy lùi/tiến quá dung sai trong lúc lease đang chạy — không được kéo dài quyền xem quá hạn server và không khóa nhầm ngoài chính sách đã ghi; (3) replay lease/vé: dùng lại lease/vé đã hết hạn, vé dùng lần hai, hoặc sao chép sang thiết bị khác — phải bị từ chối. (4) trần vé/prefetch: vượt 4 vé outstanding/thiết bị/space ở bất kỳ thao tác nào, 20/tài khoản, cấp quá 60/phút/tài khoản, khoảng byte vượt 64 MiB/lệch khúc, prefetch ngoài đối tượng đang xem + đoạn kế tiếp. (5) PoP: sai/thiếu từng trường canonical payload (ticket ID/method/space/object/range/body hash/audience/thời điểm+challenge), replay request/challenge trong replay cache theo thiết bị. (6) vé phá hủy/fence/cách ly: vé xóa/ghi đè cấp trước thu hồi/đổi epoch/policy/membership/manifest vẫn thực thi, kiểm online không truy cập được mà không fail-closed, commit lệch từng thành phần fence, cách ly epoch cũ quá TTL 7 ngày/không tính quota/promote không mã hóa lại DEK mới + xác minh.
- **Phụ thuộc/gate:** Cần **khung lease tối thiểu** (cấp/làm mới/hết hạn lease, giờ server, sự kiện thu hồi) hoặc giả lập tương đương — khung này dựng ở đâu và dựa trên backend nào (kết quả S11 hay giả lập độc lập) phải chốt trước khi S10 bắt đầu; kết luận S10 cần staging VPS + smoke từ đầu G1 (D10), domain theo D11, kết quả trên giả lập phải ghi rõ là giả lập. Chốt kiểm chứng O8 và ADR B-S2 ở G1, thẩm định G2, liên quan FR-08, AC-21, AC-37; chính sách độ trễ thu hồi đã chốt, spike này đo/kiểm chứng số đó.

### S11 — Laravel Rust (beta) cho backend

- **Câu hỏi:** Dựng thử OTP không mật khẩu, passkey, chữ ký thiết bị P-256; một workflow xóa nền có ngủ dài và deploy/khởi động lại giữa chừng; queue driver database dưới tải; WebSocket; đọc mã phần auth/session/mã hóa; tần suất breaking change và độ phản hồi của dự án upstream.
- **Timebox đề xuất:** 7 ngày.
- **Tiêu chí đạt:** Các luồng trên chạy được, workflow/queue không mất hay lặp job khi deploy giữa chừng, và **không phát hiện lỗi bảo mật chặn (blocking) trong phạm vi mã/luồng đã đọc và đã thử** — tiêu chí này không khẳng định framework không có lỗi ngoài phạm vi đã đọc/thử; giữ Laravel Rust, ghim phiên bản chính xác, và tiếp tục theo dõi upstream (điều kiện còn mở dưới đây).
- **Trạng thái hiện tại (19/12/2026):** đã có bốn lát logic thuần (state logic, dữ liệu giả) ở commit local trên `main`: OTP `a02b6af`, S11a passkey/chữ ký thiết bị `29f67f2`, S11b queue/workflow `409b775`, S11c WebSocket invalidation hint `3ac4cab` (báo cáo: [s11-laravel-rust.md](../spikes/s11-laravel-rust.md)); **chưa thử Laravel Rust thật** (chưa dựng OTP/passkey/workflow/queue/WebSocket trên framework, chưa đọc mã auth/session/mã hóa của framework). Vì vậy S11 chưa đạt tiêu chí ở trên và chưa kết luận được cho ADR-0003/ADR-0004. **Xung đột quy trình:** quy tắc spike ở đầu tệp là code spike ở nhánh `spike/…`, không merge vào `main`, trong khi các commit lát đang nằm trên `main` và push đang bị chặn — **chờ Ember CTO/Tech Lead quyết kỹ thuật số phận các commit này, riêng `a02b6af`, và đường push** (giữ, chuyển nhánh, hay hoàn tác); tài liệu này không tự quyết và đợt đồng bộ docs không chạm code.
- **Điều kiện còn mở sau G1:** kể cả khi S11 đạt ở G1, vẫn theo dõi tiếp sau G1: breaking change và độ phản hồi upstream, lỗi bảo mật mới trong phần framework đã dùng, tải queue thật ở G3 (đầu vào ADR-0004), và các điều kiện đổi sang Axum trong ADR-0003 vẫn áp dụng nếu xuất hiện sau G1.
- **Tiêu chí loại:** Gặp bất kỳ điều kiện đổi sang Axum nào trong [ADR-0003](../adr/0003-backend-laravel-rust.md) (lỗi bảo mật auth/session/mã hóa chưa sửa kịp, workflow/queue mất/lặp job, nâng cấp buộc sửa quá ~2 ngày công, upstream ngừng phản hồi khoảng 1 tháng, lớp framework chiếm phần đáng kể độ trễ API); khi đó chuyển Axum + sqlx + `apalis`, giữ crate `domain` độc lập framework.
- **Phạm vi đọc mã đăng ký trước (B-S4):** trước khi chạy S11 phải đăng ký danh sách phạm vi đọc mã phần auth/session/mã hóa của framework (module/tệp/hàm sẽ đọc: OTP, passkey, session/refresh token, băm/HMAC, mã hóa, quản lý bí mật), duyệt cùng timebox; báo cáo S11 ghi phạm vi đã đọc thật so với đăng ký, và kết luận “không phát hiện lỗi bảo mật chặn” chỉ áp dụng trong phạm vi đã đọc/đã thử đó. Đọc thêm ngoài đăng ký thì ghi bổ sung vào báo cáo, không mở rộng kết luận ngược về phần chưa đọc.
- **Phụ thuộc/gate:** Chạy độc lập, nên bắt đầu sớm cùng S1/S4/S8; chốt ADR-0003 ở G1. Không phụ thuộc VPS hay domain để bắt đầu (D9 Docker cục bộ dữ liệu giả, D10 VPS staging đầu G1, D11 domain `duetvault.nttung.dev`); môi trường chạy cụ thể do Ember CTO/Tech Lead chốt kỹ thuật, mua VPS/domain/đứng tên thuộc Smith.
