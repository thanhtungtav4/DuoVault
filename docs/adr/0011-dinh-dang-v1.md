# ADR-0011: Đặc tả định dạng v1 là điều kiện chốt ở G2, không khóa thuật toán hay byte-layout trước thẩm định

- **Trạng thái:** Đề xuất (chốt ở G2)
- **Ngày:** 2026-12-20
- **Liên quan:** [gates G2](../process/gates.md); [kế hoạch Giai đoạn 2](../plan/ke-hoach-trien-khai-va-cong-nghe.md); [spec §4.3, §4.3a và FR-09a](../../spec/spec-ung-dung-ket-anh-video.md); [ADR-0006](0006-crypto-primitives.md); [ADR-0007](0007-server-never-sees-plaintext.md); B-S1, B-S3

## Bối cảnh

Mọi dữ liệu mã hóa của DuetVault phải đọc được nhất quán trên Rust, iOS và Android, chống được server/provider tráo, giấu hoặc quay lại dữ liệu, và đổi được thuật toán trong tương lai mà không phá dữ liệu cũ (spec §4.3, §4.3a). Gates G2 yêu cầu đặc tả định dạng v1 được duyệt, vector kiểm thử chạy trên ba nền tảng, mô hình Tamarin/ProVerif, fuzz trình đọc và thẩm định mật mã độc lập lần 1. ADR này ghi bề mặt định dạng và khung yêu cầu phải thỏa để chốt ở G2; nó không chọn thuật toán và không trình bày byte-layout nào như đã duyệt.

## Quyết định

Chỉ khung yêu cầu đã có nguồn dưới đây được ghi nhận; lựa chọn thuật toán và bố cục byte cụ thể thuộc đặc tả định dạng v1 chốt ở G2 sau thẩm định.

- **Bề mặt định dạng v1** gồm: tệp, manifest, sao lưu, gói chuyển két, bọc khóa, ghép cặp (gates G2), cộng khóa bộ đệm do server cấp và xác minh khóa khôi phục cho đổi email. Hai hạng mục cuối có trong kế hoạch Giai đoạn 2 nhưng không nằm trong dòng đặc tả định dạng v1 của gates G2 — bề mặt theo kế hoạch rộng hơn gates; khi chốt ở G2 phải ghi rõ hai hạng mục này thuộc đặc tả v1 hay tài liệu riêng, không để rơi khỏi phạm vi thẩm định.
- **Khung mọi định dạng:** có số phiên bản và mã thuật toán, kèm đường di trú để đổi thuật toán/phiên bản mà không phá dữ liệu cũ (tính linh hoạt mật mã, spec §4.3a). Trình đọc phải từ chối phiên bản/mã thuật toán không hỗ trợ thay vì đoán.
- **Dữ liệu liên kết (AAD):** mỗi khúc/tệp mã hóa ràng buộc ID két/space, ID tệp, phiên bản định dạng, mã thuật toán và epoch trong AAD (spec §4.3, §4.3a; ADR-0006), để không thể đem tệp của space này thả vào space khác, đổi chỗ hai tệp, hay lùi phiên bản mà không bị phát hiện.
- **Khóa bộ đệm do server cấp (FR-09a):** chỉ là lớp mã hóa thêm trên ciphertext bộ đệm đã mã hóa đầu cuối; không thay thế DEK/khóa space phía client và không phải khóa giải mã nội dung. Việc server cấp/giữ khóa bộ đệm không được đưa server tới bản rõ: server chỉ xóa/thu hồi khóa đó khi thu hồi để bộ đệm còn sót trên máy không mở được bằng ứng dụng chính thức. Cơ chế sinh/giữ khóa này chưa khóa và phải chứng minh ở G2 (mục Chưa khóa).
- **Chống tráo/cắt cụt/rollback là yêu cầu, không phải tính năng tùy chọn:** đặc tả v1 phải chứng minh phát hiện được tráo tệp/khúc, đảo thứ tự, cắt cụt (thiếu khúc cuối), thiếu tệp trong manifest và phát lại phiên bản cũ/manifest cũ hơn mốc đã neo. AEAD theo phần không tự giải quyết mọi rollback (spec §4.3); cơ chế neo sequence/manifest thuộc B-S1 chốt ở G2.
- **Điều kiện chốt ở G2** (gates G2, kế hoạch Giai đoạn 2): đặc tả định dạng v1 được duyệt; vector kiểm thử dùng chung trong `core/test-vectors/` chạy trên Rust, iOS và Android cho cùng một bộ vector; fuzz trình đọc mọi định dạng đã chạy và lỗi tìm được đã sửa; mô hình Tamarin/ProVerif cho ghép cặp, cấp khóa space và đổi epoch; thẩm định mật mã độc lập lần 1 xong và phát hiện nghiêm trọng/cao đã xử lý. Thiếu bất kỳ điều kiện nào thì định dạng v1 chưa chốt.
- **Không byte-layout như đã duyệt:** ADR này không ghi thứ tự trường, độ dài, offset hay mã hóa byte cụ thể nào như quyết định; mọi bố cục xuất hiện trong code/prototype trước G2 chỉ là tạm thời và phải đổi theo đặc tả được duyệt ở G2 nếu lệch.

## Chưa khóa

Các điểm sau **chưa khóa**; bằng chứng cần để chốt ghi kèm từng điểm:

- **Thuật toán mã hóa nội dung/AEAD:** ứng viên trong spec §4.3a và ADR-0006 (AES-256-GCM chính, XChaCha20-Poly1305 dự phòng theo ADR-0006 ở trạng thái Đề xuất) chưa khóa. Bằng chứng cần: thẩm định G2, benchmark G3 trên máy đại diện gồm máy không có lệnh AES phần cứng, vector dùng chung ba nền tảng.
- **Bọc khóa/HPKE:** cấu hình HPKE và KEM lai (ứng viên X25519 + ML-KEM-768 trong spec §4.3a) chưa khóa. Bằng chứng cần: thẩm định G2, kiểm chứng thư viện trên hai nền tảng, mô hình cấp khóa space.
- **Ký manifest/gói chuyển két:** Ed25519 là đề xuất G2, chữ ký lai là hướng chừa chỗ; chưa khóa. Bằng chứng cần: thẩm định G2 và chốt B-S1 (neo tin cậy manifest, ràng buộc chữ ký với quyền người ký + epoch + policy-version, fork/split-view, giới hạn rollback còn lại).
- **B-S1:** cơ chế ký/hash neo sequence, xử lý máy mới không neo và fork/split-view chưa khóa. Bằng chứng cần: đặc tả/mô hình B-S1 được duyệt ở G2 kèm ca kiểm thử máy mới và split-view (AC-52).
- **B-S3:** thẻ OTP/mã mời/session dùng HMAC pepper ngoài CSDL + so sánh hằng thời gian là yêu cầu; thuật toán thẻ, entropy tối thiểu mã mời và danh mục bí mật vận hành chưa khóa số/cơ chế. Bằng chứng cần: chốt ở G2 cùng đặc tả định dạng và data-map mục 8.
- **Băm manifest:** loại mã băm (trên ciphertext hay plaintext) và thuật toán chưa chốt; băm plaintext có thể lộ khả năng xác nhận nội dung nên không tự chọn. Bằng chứng cần: phân tích rò rỉ metadata + thẩm định G2.
- **Kích thước khúc và tham số Argon2id:** khúc cố định trong khoảng ứng viên của spec §4.3a/ADR-0006 và tham số Argon2id chưa khóa số. Bằng chứng cần: benchmark G3 trên máy thấp nhất hỗ trợ (mở két, tua video, pin/nhiệt/RAM).
- **Cơ chế khóa bộ đệm do server cấp:** cách sinh, giữ, dẫn xuất cùng khóa thiết bị, cấp kèm lease, xoay và xóa/thu hồi khi mất quyền chưa khóa. Bằng chứng cần ở G2: chứng minh server cấp/giữ khóa bộ đệm không tới được bản rõ — chỉ lớp mã hóa thêm trên ciphertext, không thay DEK/khóa space phía client — kèm kiểm thử âm server chỉ có khóa bộ đệm và ciphertext bộ đệm vẫn không giải mã được nội dung.
- **Mức TLS tối thiểu:** ứng viên chỉ TLS 1.3 hoặc TLS 1.2+ chưa chốt; trong lúc chờ không kết nối nào dưới TLS 1.2. Bằng chứng cần: kiểm thử tương thích provider/thiết bị ở G1 và kết luận thẩm định G2.

## Phương án đã cân nhắc

- **Khóa byte-layout ngay trong ADR này:** giúp code sớm ổn định, nhưng khóa crypto trước thẩm định G2 và biến bố cục tạm thời thành cam kết tương thích; bị loại — đặc tả v1 chốt ở G2 mới là nguồn bố cục.
- **Mỗi nền tảng tự định dạng riêng rồi chuyển đổi:** tránh vector dùng chung, nhưng nhân đôi bề mặt lỗi và nguy cơ lệch định dạng giữa iOS/Android; bị loại bởi yêu cầu vector chung Rust/iOS/Android.
- **Không mã thuật toán trong định dạng, suy ra từ phiên bản app:** đơn giản hơn, nhưng mất đường di trú thuật toán và khả năng đọc dữ liệu cũ khi đổi thuật toán; bị loại bởi yêu cầu phiên bản + mã thuật toán + đường di trú.
- **Tin manifest từ server không neo:** đơn giản hơn cho máy mới, nhưng server độc hại quay lại manifest cũ được; bị loại — B-S1/neo sequence là điều kiện chốt G2.

## Hệ quả

- Dễ hơn: một bề mặt định dạng duy nhất có phiên bản/mã thuật toán/di trú, kiểm chứng được bằng vector chung và fuzz trước khi dữ liệu thật phụ thuộc vào nó.
- Khó hơn: prototype trước G2 có thể phải đổi bố cục; mọi định dạng phải mang AAD ràng buộc ID/phiên bản/epoch và trình đọc phải fail-closed với dữ liệu lệch, cắt cụt hoặc rollback.
- Việc phải làm thêm: viết đặc tả v1 đủ tám hạng mục bề mặt ở trên (ghi rõ phạm vi hai hạng mục kế hoạch rộng hơn gates), sinh vector dùng chung, fuzz reader, mô hình Tamarin/ProVerif, chốt B-S1/B-S3 và băm manifest, chứng minh ở G2 cơ chế khóa bộ đệm do server cấp không đưa server tới bản rõ, thẩm định độc lập lần 1.
- Điều kiện xem lại: thẩm định G2 yêu cầu đổi khung định dạng; benchmark G3 đảo ngược giả định thuật toán/khúc/Argon2id; hoặc phát hiện định dạng không di trú được sang thuật toán mới mà không mã hóa lại toàn bộ.

ADR này không tick/ký cổng nào, không tuyên bố AC nào đạt.
