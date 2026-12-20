# Đặc tả sản phẩm và nghiệp vụ — DuetVault: Két riêng tư & Space chia sẻ

**Phiên bản:** 1.18 — 20/12/2026 (lịch sử thay đổi: xem §21)  
**Trạng thái:** Tên công khai là **DuetVault** (Smith chọn 20/12/2026); **DuoVault** chỉ còn là codename nội bộ và tên repo hiện tại, bản đồng bộ này không đổi tên repo/package và mockup chưa đồng bộ tên. Các mục [Đề xuất] là cơ sở cho prototype G1; mục có hạn G1–G6 vẫn mở tới cổng đó. Bản 1.18 đồng bộ các quyết định CTO 20/12/2026 vào spec; chưa ký G0, không ô cổng nào được tick chỉ vì đồng bộ tài liệu.  
**Nguồn số chuẩn:** [quyết định CTO 20/12/2026](../docs/process/cto-decisions-2026-12-20.md) (mã CTO-…); §14.2 là bảng chỉ mục tham số trỏ về nguồn đó. Khi spec và quyết định CTO lệch nhau, **quyết định CTO thắng** và phải sửa cả hai trong cùng một PR.  
**Nền tảng:** iOS và Android · **Ngôn ngữ:** Tiếng Việt, tiếng Anh  
**Đối tượng:** Chủ sản phẩm, thiết kế, kỹ thuật, kiểm thử, vận hành và chuyên gia bảo mật

## 1. Mục tiêu và cách đọc

Ứng dụng cho phép người dùng lưu ảnh/video trong két cá nhân trên điện thoại và chia sẻ chọn lọc qua một space riêng cho hai người. Bảo mật thực tế, hiệu năng và trải nghiệm là ưu tiên; dịch vụ cần có khả năng mở rộng toàn cầu. Không cam kết lịch phát hành trước khi kiểm chứng kỹ thuật và kiểm toán bảo mật.

- **[Đã thống nhất]:** quyết định trong phỏng vấn; dùng làm yêu cầu sản phẩm.
- **[Đề xuất]:** quy tắc bổ sung để các luồng hoàn chỉnh; kỹ thuật/chính sách sản phẩm do Ember CTO duyệt/ghi nhận, chi tiền/pháp lý/phát hành cho người dùng thật thuộc Smith.
- **[Cần kiểm chứng]:** chưa đủ bằng chứng kỹ thuật/vận hành để cam kết; có điều kiện đạt ở §19.
- **[Chưa chốt]:** cần quyết định trước khi thiết kế chi tiết hoặc phát hành.

Từ “phải” trong tài liệu là mục tiêu hoặc điều kiện nghiệm thu của phương án được chọn, không phải khẳng định hệ thống đã có khả năng đó. Riêng chính sách sổ/nhật ký ở §4.4, §11 và §14.2 là **chính sách đích**: code hiện tại chưa hỗ trợ làn khẩn cấp (xem cảnh báo ở §4.4), nên không được trích các mục đó như thể code đã đạt.

## 2. Ranh giới sản phẩm

### 2.1. MVP [Đã thống nhất]

Két cá nhân ngoại tuyến trên một máy chính (FR-02a); nhập/xem/xuất ảnh và video; mã hóa đầu cuối và space hai người; tài khoản email/OTP và passkey tùy chọn; thiết bị tin cậy; khôi phục; space với quyền và thời hạn; kiểm soát xem; cloud người dùng; cloud ứng dụng làm phương án dự phòng cho gói trả phí; sao lưu két; lịch sử và thông báo; gói miễn phí/trả phí; xóa, khôi phục và chuyển chủ; tiếng Việt/Anh.

**Đã thống nhất là có trong MVP:** cơ chế gói trả phí và việc cloud ứng dụng chỉ dành cho gói trả phí. **Chưa chốt:** giá, hạn mức, khu vực và danh sách tính năng trả phí ngoài dung lượng (xem §10).

### 2.2. Sau MVP [Đã thống nhất]

Space nhóm; truyền trực tiếp nội dung space giữa điện thoại của hai người dùng (khác với chuyển két giữa hai máy của cùng một người tại FR-02a, vốn thuộc MVP); xử lý đầy đủ Live Photo/Motion Photo, ảnh RAW, PDF và Word. Khi hỗ trợ ảnh động/RAW, bản đầy đủ trong két được giữ; bản trong space chỉ cần là ảnh thông thường. Với PDF/Word, người được mời chỉ xem trong ứng dụng, không sửa/xuất.

Đồng bộ két giữa nhiều thiết bị cũng là sau MVP. Không thiết kế space như hệ thống quản trị doanh nghiệp hoặc chat đầy đủ trong MVP. Chi phí TURN/relay cho truyền nội dung space chỉ cần dự toán cho giai đoạn sau MVP; relay cho chuyển két giữa hai máy của cùng người dùng thuộc MVP (FR-02a, §14).

### 2.3. Phạm vi đã chốt sau review [Đã thống nhất]

- Két chỉ nằm trên một máy chính; chuyển két giữa hai máy qua kết nối cục bộ hoặc relay (FR-02a).
- Bộ đệm ciphertext nội dung space có giới hạn (FR-09a).
- Đổi email, kể cả khi mất email cũ (FR-02b).

## 3. Khái niệm và chủ thể

| Thuật ngữ | Định nghĩa |
|---|---|
| Két cá nhân | Dữ liệu mã hóa của một người trong bộ nhớ ứng dụng trên thiết bị; có thể sao lưu theo lựa chọn. |
| Tài khoản | Danh tính dùng cho đăng nhập, lời mời, quyền và gói; không tự chứa khóa giải mã dưới dạng nhà cung cấp đọc được. |
| Thiết bị tin cậy | Thiết bị được cấp và giữ vật liệu khóa theo quy trình xác minh; không đồng nhất với việc chỉ đăng nhập email thành công. |
| Space | Không gian dùng chung hai tài khoản; có chủ, tối đa một người được mời, cấu hình quyền, chính sách và dữ liệu riêng. |
| Chủ space | Tạo/cấu hình space, mời, thu hồi quyền, khôi phục và chuyển quyền chủ. |
| Thành viên | Người được mời đã chấp nhận và được cấp khóa/quyền; có các quyền mà chủ chọn. |
| Bản gốc két | Nội dung thuộc két của người thêm, độc lập với bản trong space. |
| Bản space | Bản mã hóa riêng, gắn với space; có thể được tạo từ bản tối ưu, không phải liên kết trực tiếp đến bản gốc két. |
| Cloud cá nhân | Google Drive, OneDrive hoặc iCloud do người dùng kết nối; từng khả năng phụ thuộc kiểm chứng. |
| Cloud ứng dụng | Hạ tầng do dịch vụ vận hành, dành cho gói trả phí, chỉ sử dụng sau khi hỏi người dùng. |
| Nhật ký | Các sự kiện nghiệp vụ và bảo mật, không bao gồm nội dung ảnh/video, không ghi từng lượt xem. |

## 4. Nguyên tắc bảo vệ và giới hạn cam kết

### 4.1. Mô hình đe dọa

Thiết kế hướng tới giảm nguy cơ: người khác mượn máy đã mở khóa, mất/cướp máy, rò rỉ dữ liệu cloud hoặc đường truyền, lộ tệp khi chia sẻ, truy cập sai quyền và thay đổi dữ liệu mã hóa. Dữ liệu có thể bị lộ nếu thiết bị bị chiếm quyền, người được phép quay bằng máy khác, chụp/ghi qua đường mà hệ điều hành không phát hiện, hoặc đã lưu được dữ liệu/khóa bằng cách khác. Không quảng bá “chống rò rỉ tuyệt đối”, “không thể chụp” hoặc “không thể sao chép”.

**Phân biệt quyền và khóa:** kiểm tra quyền online, chặn nút xuất và che màn hình ràng buộc ứng dụng chính thức. Vì mọi lần đọc ciphertext đi qua server (FR-11), thu hồi **chặn cấp vé/lease mới ngay** khi server ghi nhận; vé đọc đã cấp trước thu hồi còn sống tối đa **90 giây** và proxy chỉ còn phục vụ tối đa **256 MiB byte hậu-thu-hồi/thiết bị/space**, phiên xem khóa khi làm mới lease thất bại, tối đa **5 phút**. Vé xóa/ghi đè là ngoại lệ: phải kiểm online epoch/policy/membership/manifest hoặc qua CAS manifest, không kiểm được thì fail-closed (§4.4). Vì vậy **cấm quảng bá thu hồi tức thời**; độ trễ tối đa trên là giới hạn phải nói rõ. Tuy nhiên, khi người xem đã được cấp khóa và nhận ciphertext, thu hồi quyền không chứng minh xóa được khóa hay dữ liệu đã giữ trên thiết bị bị can thiệp. Xoay khóa chỉ bảo vệ quyền truy cập về sau; không thu hồi plaintext/ciphertext và khóa đã bị sao chép. Các giới hạn này phải hiển thị trước khi chủ xác nhận chia sẻ.

### 4.2. Đường biên và dữ liệu hệ thống

Nội dung, ảnh thu nhỏ, tiêu đề, tên gốc, EXIF và khóa giải mã được bảo vệ; máy chủ không nhận plaintext hay khóa giải mã dưới dạng có thể đọc. Hệ thống vẫn có thể xử lý email, định danh tài khoản/thiết bị, quan hệ thành viên, thời điểm, trạng thái quyền, kích thước và dữ liệu vận hành cần thiết. Danh mục metadata thực tế, thời hạn lưu và bên nhận phải được lập data map và công bố trong chính sách riêng tư. Không khẳng định hệ thống “không biết gì về người dùng”.

[Đề xuất] Kích thước ciphertext có thể làm lộ loại/độ dài nội dung, nên mọi tệp được **đệm kích thước** trước khi mã hóa (§4.3a); quota tính theo kích thước sau đệm, phần tăng thêm tối đa khoảng 12% và phải hiển thị trong cách tính dung lượng (§10). Nhà cung cấp cloud cá nhân thấy được metadata như tên tệp mã hóa, kích thước, thời điểm tải lên/đọc và việc truy cập đến từ server của ứng dụng (không thấy danh tính thành viên, FR-11); dùng tên tệp ngẫu nhiên, không dùng tên gốc.

### 4.3. Thiết kế mật mã [Đề xuất; bắt buộc thẩm định độc lập]

- Dùng thư viện uy tín, được duy trì, kiểm toán và hỗ trợ cả hai nền tảng. Tệp lớn dùng streaming authenticated encryption có kiểm tra tính toàn vẹn theo phần và hỗ trợ truy cập phần phù hợp trình phát; không tự viết thuật toán hay tự ghép nonce/chunk.
- Khóa ngẫu nhiên riêng cho mỗi tệp; khóa tệp được bọc bởi khóa không gian/két phù hợp; định dạng có phiên bản, mô tả thuật toán và cơ chế di trú. Quy trình chống sửa đổi/tráo tệp, cắt cụt và phát lại phiên bản cũ phải được đánh giá; AEAD theo phần không tự giải quyết mọi rollback.
- Khóa két được bọc độc lập cho mật khẩu/khôi phục và cho thiết bị tin cậy khi bật sinh trắc học. Bản bọc thiết bị bảo vệ bằng API hệ điều hành; không lưu mật khẩu hoặc khóa plaintext trong log, cloud hay analytics.
- Dẫn xuất từ mật khẩu dùng Argon2id hoặc phương án được chuyên gia duyệt; tham số chuẩn hóa, salt ngẫu nhiên, có phiên bản và được đo trên máy thấp nhất hỗ trợ. Chống đoán offline phụ thuộc độ mạnh mật khẩu và tham số, không phụ thuộc giới hạn nhập OTP trên server.
- Passkey chỉ xác thực tài khoản; không thay mật khẩu két hay khóa khôi phục. Việc dùng phần mở rộng PRF của passkey để bọc khóa là phương án sau MVP, cần kiểm chứng hỗ trợ trên hai nền tảng.
- Thiết bị mới chỉ nhận khóa sau khi xác minh thiết bị đang tin cậy hoặc khôi phục hợp lệ. Mời/chuyển khóa phải gắn với danh tính khóa đã xác minh; chống thay khóa công khai và tấn công trung gian. Khi mất hết khóa, đăng nhập email không khôi phục được dữ liệu.
- Xóa key khỏi bộ nhớ, dữ liệu tạm và ảnh xem trước theo khả năng nền tảng; không hứa xóa vật lý tuyệt đối trên bộ nhớ flash.
- **Chống server/provider tráo, giấu hoặc quay lại dữ liệu:** vì server trung gian nằm trên đường dữ liệu, máy khách không tin server về nội dung. Mỗi tệp mã hóa với dữ liệu liên kết (associated data) gồm ID space/két, ID tệp và phiên bản, để không thể đem tệp của space này thả vào space khác hoặc đổi chỗ hai tệp. Mỗi space có **danh mục (manifest)** liệt kê tệp, kích thước và mã băm, có số phiên bản tăng dần và được ký bằng khóa thiết bị của người thay đổi; máy khách nhớ phiên bản cao nhất đã thấy và báo lỗi nếu server trả danh mục cũ hơn, thiếu tệp hoặc tệp không khớp. Cơ chế cụ thể thẩm định ở G2.
- **Vector kiểm thử dùng chung:** định dạng mã hóa, danh mục và giao thức ghép cặp phải có bộ vector kiểm thử chung chạy trên cả iOS và Android (và server nếu liên quan), để hai nền tảng không lệch nhau về định dạng.

### 4.3a. Cây khóa, thuật toán và bảo vệ siêu dữ liệu [Đề xuất; chốt ở G2, bắt buộc thẩm định độc lập]

Mục tiêu: không ai ngoài thiết bị được cấp khóa đọc được nội dung, kể cả server, nhà cung cấp cloud và kẻ thu thập dữ liệu hôm nay để giải mã bằng máy tính lượng tử sau này.

**Cây khóa**

- **Khóa tệp (DEK):** 256-bit ngẫu nhiên, riêng cho từng tệp và từng ảnh thu nhỏ. Lộ một khóa chỉ ảnh hưởng một tệp; chia sẻ chỉ cần bọc lại khóa, không mã hóa lại tệp.
- **Khóa chủ két (VMK):** 256-bit ngẫu nhiên, bọc mọi DEK của két và khóa siêu dữ liệu. VMK được bọc **độc lập** bằng ba đường:
  1. khóa phần cứng của máy tin cậy (Secure Enclave / Android Keystore, ưu tiên StrongBox), yêu cầu sinh trắc học và mất hiệu lực khi thêm vân tay/khuôn mặt mới;
  2. khóa dẫn xuất từ mật khẩu két bằng Argon2id;
  3. khóa khôi phục 256-bit trong Recovery Kit.
  Mất một đường vẫn mở được bằng đường khác; mất cả ba thì dữ liệu không khôi phục được (đúng cam kết §4.3).
- **Khóa siêu dữ liệu:** riêng, bọc bởi VMK (két) hoặc khóa space; mã hóa tên tệp, ngày chụp, album, chú thích và EXIF.
- **Khóa space theo epoch:** mỗi space có khóa riêng, gắn số epoch. Tạo epoch mới khi thành viên rời, bị xóa, thiết bị bị thu hồi, hoặc khi chủ khôi phục space sau yêu cầu xóa (AC-61). Tệp mới dùng epoch mới; tệp cũ giữ epoch cũ (không hứa thu hồi dữ liệu đã nhận, §4.1). Khóa space gửi đến thiết bị thành viên bằng HPKE sau khi xác minh khóa (FR-05).
- **Khóa danh tính thiết bị:** cặp khóa trao đổi khóa và ký sinh trong lõi dùng chung, lưu dạng bọc bởi khóa phần cứng. Khóa thiết bị **P-256 là ứng viên** cho ký yêu cầu API và proof-of-possession của vé (§4.4), chốt ở G1/G2 — đây là một trong ba chỗ dùng thuật toán ký phải tách bạch: ký manifest/gói chuyển két (Ed25519 đề xuất G2), ký vé (Ed25519/PASETO ứng viên ADR G1), khóa thiết bị/PoP (P-256 ứng viên G1/G2); không chỗ nào suy ra chỗ kia đã chốt.

**Thuật toán đề xuất**

| Việc | Đề xuất | Yêu cầu |
|---|---|---|
| Mã hóa nội dung | XChaCha20-Poly1305 hoặc AES-256-GCM theo cấu trúc **STREAM**: khúc cố định (64 KiB–1 MiB, chốt ở G3), nonce suy ra từ số thứ tự khúc, cờ khúc cuối | Tua video được; phát hiện cắt bớt, đảo thứ tự, ghép khúc. Dùng thư viện có sẵn, không tự ghép. |
| Dữ liệu liên kết mỗi khúc | Phiên bản định dạng, mã thuật toán, ID tệp, ID space/két, epoch | Chống tráo tệp, thả tệp sang space khác, lùi phiên bản. |
| Mật khẩu → khóa | Argon2id, salt ngẫu nhiên 16 byte, bộ nhớ cao nhất máy thấp nhất chịu được (đo ở G3) | Kèm độ dài tối thiểu và chặn mật khẩu phổ biến khi tạo két. |
| Bọc khóa cho thiết bị/thành viên | HPKE (RFC 9180) với **KEM lai X25519 + ML-KEM-768** (ví dụ X-Wing) | **Hậu lượng tử ngay từ bản đầu**, vì ảnh riêng tư cần bí mật lâu dài. |
| Ký danh mục, gói chuyển két | **Ed25519 là đề xuất G2** (chưa khóa, ADR-0006 giữ trạng thái Đề xuất) có bộ đếm phiên bản; định dạng chừa chỗ chữ ký lai **Ed25519 + ML-DSA-65** | Bật chữ ký lai khi thư viện trên cả hai nền tảng đạt yêu cầu G2. |
| Ký vé truy cập | **Ed25519/PASETO là ứng viên**, chưa chọn | Chốt bằng ADR ở G1 theo chính sách vé §4.4; không bắt buộc Ed25519. |
| Khóa thiết bị / proof-of-possession | **P-256 là ứng viên** | Chốt ở G1/G2 cùng định dạng vé và replay cache. |
| Ghép cặp chuyển két | Noise với PSK từ QR, trộn thêm bí mật ML-KEM vào PSK | Chống nghe lén, đứng giữa và thu thập để giải mã sau. |
| Đường truyền | Mức TLS tối thiểu chưa chốt (ứng viên: chỉ TLS 1.3, hoặc TLS 1.2+); chốt kèm kiểm thử tương thích provider/thiết bị ở G1 và thẩm định G2. Trong lúc chờ: không kết nối nào dưới TLS 1.2, ưu tiên TLS 1.3 + trao đổi khóa lai X25519MLKEM768 nơi nền tảng/provider hỗ trợ, ghim khóa có pin dự phòng. | Lớp thêm; nội dung vẫn được mã hóa đầu cuối độc lập. Tiêu chí chốt: tương thích provider (Drive/OneDrive, cloud ứng dụng) và thiết bị ở mức hệ điều hành tối thiểu, hỗ trợ trao đổi khóa lai X25519MLKEM768 và ghim khóa có pin dự phòng, hành vi khi provider/thiết bị không đạt mức chọn, và kết luận thẩm định G2; không hạ xuống dưới TLS 1.2 trong bất kỳ trường hợp nào. |

Mọi định dạng có **số phiên bản và mã thuật toán** để đổi thuật toán mà không phá dữ liệu cũ (tính linh hoạt mật mã).

**Bảo vệ siêu dữ liệu**

- Mã hóa tên tệp, ngày chụp, album, chú thích, EXIF; tên đối tượng trên cloud là ngẫu nhiên (§4.2).
- **Đệm kích thước** mọi tệp theo phương pháp kiểu Padmé (phần tăng tối đa khoảng 12%) trước khi mã hóa.
- **Gỡ vị trí GPS mặc định** khi đưa nội dung vào space; người thêm có thể chọn giữ cho từng lần chia sẻ. Trong két riêng, EXIF giữ nguyên nhưng được mã hóa.
- Server ghi log tối thiểu; quan hệ chia sẻ và thời điểm truy cập là dữ liệu nhạy cảm, áp dụng thời hạn lưu trong data map (§4.2).

**Cài đặt và kiểm chứng**

- Chỉ dùng thư viện đã kiểm toán hoặc kiểm chứng hình thức (ví dụ `aws-lc-rs`, `libcrux` cho ML-KEM, RustCrypto, `hpke-rs`); không tự cài đặt thuật toán; thao tác với bí mật chạy thời gian hằng.
- Khóa trong bộ nhớ được xóa sau khi dùng; không ghi khóa vào log, báo lỗi hay analytics. Giải mã chỉ trong bộ nhớ; **không ghi bản rõ ra tệp tạm** — trình phát nhận từng khúc đã giải mã và xác thực.
- Fuzz trình đọc mọi định dạng; vector kiểm thử chung (mục dưới).
- Mô hình hóa giao thức ghép cặp, cấp khóa space và đổi epoch bằng công cụ kiểm chứng hình thức (Tamarin hoặc ProVerif) trước G2.
- Kiểm toán độc lập hai lần: thiết kế ở G2, code ở G5.

**Giới hạn phải nói rõ với người dùng:** máy đã mở khóa bị mã độc chiếm quyền, mật khẩu két yếu, và quay màn hình bằng máy khác nằm ngoài khả năng bảo vệ của mã hóa (§4.1).

### 4.4. Kiểm soát bảo mật hệ thống [Đề xuất; bắt buộc trong phạm vi G5]

- **Xác thực lại (reauth) cho thao tác phá hủy hoặc nhạy cảm:** đăng nhập bằng OTP email chỉ đủ để dùng tài khoản ở mức thấp; **OTP không đủ** cho thao tác nhạy cảm hoặc cấp khóa. Reauth hiệu lực **5 phút**, gắn với **tài khoản + thiết bị + thao tác + đích**, dùng **một lần**, **không batch nhiều đích** trong một lần reauth; thực hiện bằng thiết bị tin cậy + mật khẩu két hoặc sinh trắc học. **Ngoại lệ:** khởi tạo đổi email khi mất email cũ thì **sinh trắc học không đủ** — bắt buộc thiết bị tin cậy + mật khẩu két (không thay bằng sinh trắc) hoặc khóa khôi phục, cộng OTP email mới (FR-02b, AC-47). Thao tác nhạy cảm gồm tối thiểu: xóa tài khoản, xóa space, xóa tệp, thu hồi thành viên/thiết bị, đổi cấu hình space, chuyển chủ, ngắt/kết nối cloud, chuyển két/promote, đổi email (FR-02b), tắt/đổi đích sao lưu, thêm thiết bị, xuất két. Server kiểm tra yêu cầu này, không chỉ ứng dụng. **Ma trận reauth đầy đủ thao tác × thiết bị × phương thức chốt trọn ở G1**; hiện code (`sensitive_action.rs`) đóng **9 thao tác chỉ máy chính** là mặc định tạm fail-closed — `DeleteAccount`, `DeleteSpace`, `DeleteItem`, `RevokeMember`, `ChangeSpaceConfiguration`, `TransferOwnership`, `DisconnectCloud`, `TransferVault`, `DisableBackup` — chưa phải ma trận cuối; không suy ra thao tác/thiết bị/phương thức ngoài 9 thao tác đó đã được phép, ma trận đầy đủ vẫn chốt ở G1. Theo code hiện tại, `RevokeDevice` và `ChangeEmail` còn email cũ được phép trên **mọi thiết bị tin cậy** (không chỉ máy chính); ngược lại **kết nối cloud mới, đổi đích sao lưu, thêm thiết bị và xuất két chưa có enum/cổng** trong `sensitive_action.rs` — residual cần bổ sung quyết định CTO/ma trận G1 (cto-decisions mục 16 #22), không suy ra các thao tác này đã được phép hay đã có cổng reauth.
- **OTP, assertion, grant:** mã OTP hiệu lực **10 phút**, tối đa **5 lần thử**, gửi lại sau **60 giây**; trần độc lập từng chiều, chạm một trần là chặn và đổi chiều khác không lách được: **email đích ≤5 challenge/giờ, tài khoản ≤5 challenge/giờ, thiết bị ≤5 challenge/giờ, IP ≤20 challenge/giờ**. **Challenge mới hủy challenge cũ** cùng tài khoản/email + mục đích + đích: mã cũ lập tức vô hiệu, không song song hai mã còn hiệu lực. Assertion sau OTP hiệu lực ≤ **10 phút**. Assertion provider/cloud hiệu lực ≤ **15 phút**, ràng buộc đồng thời **account + device + operation + target + audience + nonce**, dùng **một lần**. Grant nhạy cảm hiệu lực ≤ **5 phút**, ràng buộc đồng thời account + device + operation + target + audience + nonce, dùng một lần, và **kế thừa reauth đã sinh ra nó**: không sống lâu hơn reauth, không mạnh hơn phương thức/mức đảm bảo của reauth, không mở rộng thao tác/đích; reauth hết hạn/bị thu hồi thì grant vô hiệu ngay. Pepper và entropy của OTP chốt ở **G2 (B-S3)**. **Giờ server quyết định mọi thời hạn** (lease, vé, OTP, assertion, grant, TTL); dung sai đồng hồ máy ±2 phút chỉ để hiển thị/cảnh báo, không kéo dài hạn nào.
- **Phiên gắn với thiết bị:** mỗi thiết bị có cặp khóa sinh trong Secure Enclave/Keystore (không xuất được; P-256 là ứng viên khóa thiết bị/PoP, chốt G1/G2); token truy cập ngắn hạn và mỗi yêu cầu quan trọng được ký bằng khóa thiết bị, để token bị lộ không dùng được ở máy khác. App Attest/Play Integrity chỉ dùng như tín hiệu rủi ro, không làm điều kiện duy nhất.
- **Lease, vé, thu hồi, proof-of-possession (chính sách đã chọn; định dạng/thuật toán ký vé chốt bằng ADR G1, thẩm định G2):** lease xem **5 phút**, làm mới khi còn **50%** thời lượng, tính theo giờ server. Vé hiệu lực ≤ **90 giây**, dùng **một lần**, mỗi vé tối đa **64 MiB** khớp ranh giới khúc mã hóa, gắn với **space/đối tượng/thao tác/khoảng byte/thiết bị/epoch/policy**; vé đọc không dùng để ghi/xóa, retry phải xin vé mới. Trần server thực thi cho mọi thao tác (đọc, ghi, xóa, prefetch): tối đa **4 vé outstanding/thiết bị/space**, **20 vé outstanding/tài khoản**, cấp mới ≤ **60 vé/phút/tài khoản**; prefetch chỉ cho đối tượng đang xem + đoạn kế tiếp và tính vào các trần này. Thu hồi: **chặn cấp vé/lease mới ngay**; vé đọc cũ còn sống ≤90 giây, byte proxy còn phục vụ sau thu hồi tối đa **256 MiB/thiết bị/space** rồi cắt kể cả khi vé còn hạn, phiên xem khóa ≤5 phút; **cấm quảng bá thu hồi tức thời**. Vé đọc **không** kiểm thu hồi online từng request ở proxy — đó là cơ sở của số độ trễ ≤90 giây; nếu G1/G2 chọn kiểm thu hồi online từng request đọc thì phải sửa số độ trễ và ghi hệ quả hiệu năng/điểm lỗi. Vé **xóa/ghi đè** (và thao tác phá hủy tương đương) phải **kiểm online epoch/policy/membership/manifest tại thời điểm thực thi, hoặc commit qua CAS manifest bắt buộc**; không kiểm được online/CAS thất bại thì **fail-closed**, không xóa/ghi đè. **Mọi commit** (upload, ghi đè, xóa, đổi metadata/manifest) dùng CAS theo bộ fence **(`epoch`, `policy_version`, `membership_version`, `manifest_version`)** kỳ vọng; lệch bất kỳ thành phần nào thì commit bị từ chối hoặc đưa vào cách ly, không trộn một phần vào trạng thái mới. Upload thuộc epoch cũ bị từ chối hoặc **cách ly TTL ≤7 ngày**, tính quota 100% (§10), không thành viên nào đọc được, chỉ promote sau khi **thiết bị tin cậy mã hóa lại bằng DEK mới + xác minh** toàn vẹn/manifest rồi commit dưới fence hiện tại; hết TTL chưa promote thì xóa bản cách ly, không promote nguyên trạng ciphertext epoch cũ. Broker **tự kiểm** chủ/space/đối tượng/thao tác/đích cho từng vé, không tin client; vé đọc qua proxy không thành quyền xóa. Mỗi request/range phải chứng minh giữ khóa thiết bị (proof-of-possession) bằng chữ ký trên **canonical payload** (mã hóa xác định, có domain separation + phiên bản) ràng buộc đồng thời **ticket ID, method, space, object, range byte, body hash** (hash của thân rỗng cho request không thân), **audience** (proxy/broker + môi trường), **thời điểm + challenge** của server; server giữ **replay cache theo thiết bị** (thiết bị + ticket ID + challenge/nonce) ít nhất tới khi vé hết hạn theo giờ server; **replay cache theo thiết bị và bộ đếm byte hậu-thu-hồi 256 MiB/thiết bị/space là trạng thái dùng chung nguyên tử giữa mọi instance/vùng proxy (hoặc vé gắn một instance/vùng, instance khác từ chối vé đó); ngoài hai trạng thái đó proxy không lưu trạng thái nghiệp vụ khác**; replay hoặc sai bất kỳ trường nào đều từ chối, vé sao chép sang máy khác bị từ chối. PoP chỉ chứng minh giữ khóa thiết bị + ràng buộc payload/chống replay. Định dạng/thuật toán ký vé (Ed25519/PASETO là ứng viên), loại khóa thiết bị (P-256 là ứng viên), replay cache/nonce/clock/hiệu năng, xoay khóa và thu hồi hàng loạt chưa khóa, chốt ở G1/G2.
- **Sổ, nhật ký, tombstone (chính sách đích):** trần bản ghi: operation theo account **200.000**, operation theo space **200.000**, device directive **50.000**, nhật ký space **90 ngày** trần **50.000**, nhật ký bảo mật **365 ngày** trần **50.000**, giao thông báo terminal **90 ngày**, tombstone băm **180 ngày** rồi purge; trần byte mỗi bản ghi operation/nhật ký bảo mật **≤4 KiB**, nhật ký space/device directive **≤2 KiB**, vượt trần bị từ chối hoặc rút gọn theo schema cố định, không lưu payload tự do. Trong phần dung lượng thường ngoài làn khẩn cấp, không một tác nhân (account/device/member) nào chiếm quá **10%** trần của một sổ và không một loại sự kiện thường nào chiếm quá **25%**. Cảnh báo ở **80%**, đồng thời chạy checkpoint hash-chain, compaction operation đã bị thay thế và archival đoạn sổ đã niêm phong sang lưu trữ append-only/WORM; chỉ giải phóng dung lượng chính sau khi xác minh chuỗi liên tục từ checkpoint tới đầu chuỗi hiện tại; không evict bản ghi chưa hết retention. Dành **5%** dung lượng làm **làn khẩn cấp** cho thu hồi, xóa, đóng tài khoản, wipe, hủy đổi email, sự kiện bảo mật; khi đầy thật, sự kiện thường trả lỗi rõ ràng cho thử lại sau purge/archival, nhật ký bảo mật không ngừng ghi sự kiện bảo mật thật (đi làn khẩn cấp và tràn sang archival; cả hai không ghi được thì chặn thao tác nhạy cảm không khẩn cấp theo fail-closed, còn hành động phòng thủ vẫn thực thi và ghi bản ghi khẩn cấp ký số vào hàng đợi bền kèm cảnh báo vận hành — không âm thầm bỏ sự kiện). Purge ít nhất hằng ngày theo giờ server, áp cho nhật ký hết retention, giao thông báo terminal và tombstone hết hạn, **không áp cho operation ledger**. Tombstone dùng **HMAC bằng khóa riêng** tách khỏi khóa/pepper cơ sở dữ liệu, có phiên bản khóa; **epoch và checkpoint giữ ≥365 ngày**, lâu hơn tombstone 180 ngày. **CẢNH BÁO giới hạn khẳng định: code hiện tại KHÔNG hỗ trợ làn khẩn cấp** và chưa được khẳng định hỗ trợ checkpoint/compaction/archival, hạn mức phụ, trần byte/bản ghi hay tombstone HMAC khóa riêng; operation ledger hiện bất biến vĩnh viễn (không purge/TTL/eviction), khi đầy **chặn mọi ghi kể cả thao tác khẩn cấp**. Chỉ nối production sau khi triển khai và kiểm chứng bằng kiểm thử trên code thật từng cơ chế, gồm thao tác/sự kiện bảo mật khẩn cấp ghi được khi sổ đầy.
- **Token broker cô lập:** chỉ một dịch vụ nhỏ, tách mạng và quyền, được gọi KMS để giải mã refresh token cloud. Nó chỉ thực hiện các thao tác trong danh sách cho phép trên đúng thư mục/đối tượng đã đăng ký của space (hoặc tác vụ xóa ở FR-15), không có API “đọc tệp tùy ý” hay “xuất token”. Không có tài khoản người vận hành nào đọc được token dạng rõ; mọi lần dùng KMS được ghi nhật ký kiểm toán. Có quy trình xoay khóa KMS và quy trình khi nghi lộ token (thu hồi hàng loạt ở provider, báo người dùng kết nối lại).
- **Giới hạn lạm dụng:** giới hạn tần suất cho OTP (trần độc lập ở trên), đăng nhập, lời mời, ghép cặp, proxy, relay và cấp vé; không để lộ email có tồn tại hay không qua thông báo lỗi hoặc thời gian phản hồi.
- **Bí mật và chuỗi cung ứng:** không đưa bí mật vào mã ứng dụng; bí mật server trong kho bí mật có xoay vòng. Ghim phiên bản thư viện, có SBOM, quét lỗ hổng phụ thuộc trong CI, build có ký và tái lập được ở mức hợp lý; tách quyền phát hành ứng dụng và quyền truy cập hạ tầng.
- **Mạng:** Mức TLS tối thiểu chưa chốt (ứng viên: chỉ TLS 1.3, hoặc TLS 1.2+); chốt kèm kiểm thử tương thích provider/thiết bị ở G1 và thẩm định G2. Trong lúc chờ: không kết nối nào dưới TLS 1.2, ưu tiên TLS 1.3 + trao đổi khóa lai X25519MLKEM768 nơi nền tảng/provider hỗ trợ, ghim khóa có pin dự phòng. Tiêu chí chốt: tương thích provider (Drive/OneDrive, cloud ứng dụng) và thiết bị ở mức hệ điều hành tối thiểu, hỗ trợ trao đổi khóa lai X25519MLKEM768 và ghim khóa có pin dự phòng, hành vi khi provider/thiết bị không đạt mức chọn, và kết luận thẩm định G2; không hạ xuống dưới TLS 1.2 trong bất kỳ trường hợp nào. HSTS cho trang web/email liên kết. Chỉ ghim chứng chỉ (pinning) nếu có quy trình xoay an toàn, vì pin sai có thể làm ứng dụng mất kết nối hàng loạt.
- **Domain, cookie, passkey, email gửi, môi trường:** domain là `duetvault.nttung.dev` (với `api.`/`app.`/`staging-api.`/`staging-app.`/`mail.`/`staging-mail.` dưới nó). Cookie phiên production là **host-only, tên có tiền tố `__Host-`, `Secure`, `Path=/`, cấm thuộc tính `Domain`** (kể cả domain cha) để subdomain khác không đặt/đọc được cookie production; **cookie staging cũng `__Host-` host-only, `Secure`, `Path=/`, cấm `Domain` như production** (không nới lỏng ở staging). **RP ID passkey bằng đúng host production** (`app.duetvault.nttung.dev`); staging dùng RP ID đúng host staging riêng (`staging-app.duetvault.nttung.dev`), credential staging không dùng được ở production và ngược lại. Email gửi dùng **subdomain riêng từng môi trường** (production `mail.duetvault.nttung.dev`, staging `staging-mail.duetvault.nttung.dev`), mỗi môi trường SPF/DKIM selector riêng và DMARC **strict alignment `aspf=s; adkim=s`**; **policy `p=` của DMARC chưa chốt trong quyết định CTO — strict alignment một mình chưa đủ, phải bổ sung `p=quarantine` hoặc `p=reject` (kèm `pct` nếu dùng) trước beta thật; giá trị cụ thể để CTO quyết sau, không tự chốt tại đây**; không dùng chung khóa DKIM/credential gửi. Staging mail chỉ gửi tới allowlist địa chỉ thử và đánh dấu staging: **cần CTO chốt trước beta thật** (residual cto-decisions mục 16 #23), chưa khẳng định là chính sách đã chốt. DNS production bật **CAA** (chỉ CA được duyệt), **DNSSEC**, registrar **lock + MFA**; khi gỡ host/IP phải **gỡ bản ghi DNS/delegation trước, chờ hết TTL/xác minh không còn phân giải, rồi mới thả IP/hosting** để chống subdomain takeover. Beta kín dữ liệu giả/tài khoản thử thuộc **staging** (một VPS Singapore được); beta có người dùng thật/dữ liệu thật thuộc **production**, phải tách compartment (cloud account/project, IAM, mạng/VPC/firewall, backup vault + khóa sao lưu, CI environment + credential triển khai, cơ sở dữ liệu, secret, khóa ký vé, OAuth client, bucket, email gửi, push credential, DNS zone/delegation, observability/log sink/alert, quyền admin/break-glass) và **host/kernel riêng** trước khi mở, **không waiver** bằng chấp nhận rủi ro một VPS; có cổng phát hiện dữ liệu thật trong staging (phát hiện thì khóa staging, di trú qua đường được duyệt hoặc xóa có xác minh, xoay credential, rà soát rồi mới mở lại). Trước beta thật phải ghi quyết định registrable domain production riêng so với subdomain của `nttung.dev`; mua domain và tra cứu/đăng ký thương hiệu DuetVault thuộc Smith/pháp lý.
- **Ứng phó sự cố:** kênh nhận báo cáo lỗ hổng công khai; playbook cho lộ token cloud, lộ khóa KMS, server bị chiếm, phát hành bản lỗi; có thể buộc cập nhật ứng dụng (§14a) và tạm dừng proxy/relay theo khu vực.
- **Thiết bị root/jailbreak:** chỉ là tín hiệu rủi ro hiển thị cho chủ theo chính sách thiết bị (FR-10); không quảng bá phát hiện được mọi trường hợp.

## 5. Luồng tài khoản, két và khôi phục

### FR-01. Tạo tài khoản và két

1. Nhập email; xác nhận OTP. Có thể đăng ký passkey.
2. Tạo mật khẩu/cụm mật khẩu két; thông báo nếu mật khẩu yếu. [Đề xuất: ngưỡng và chính sách cụ thể do kiểm thử và chuyên gia duyệt.]
3. Sinh khóa; thiết lập khóa/cụm khôi phục theo lựa chọn; hướng dẫn cất ở nơi độc lập. Cho phép chọn tệp hoặc cụm từ, không tự động tải bản không bảo vệ lên cloud.
4. Giới thiệu sao lưu mã hóa và cho phép bỏ qua; đề nghị bật sinh trắc học.
5. Khi mất cả bản dữ liệu, thiết bị tin cậy và khóa khôi phục, không hứa có thể lấy lại nội dung.

### FR-02. Mở két, đổi thiết bị, đặt lại mật khẩu

- Mở bằng sinh trắc học nếu đã bật hoặc mật khẩu két; khóa theo cài đặt và khi rời nền theo chính sách nền tảng.
- **Thêm thiết bị:** chỉ **máy chính phê duyệt + reauth 5 phút** (§4.4), hoặc đi đường **khôi phục**; thiết bị phụ/thiết bị tin cậy không phải máy chính không phê duyệt được. OTP/passkey chỉ **xác thực**, **không cấp khóa**; nếu không có máy chính/khôi phục hợp lệ, không dùng riêng OTP để cấp khóa. Trước khi phê duyệt, hai máy hiển thị để người dùng **đối chiếu fingerprint khóa công khai của thiết bị mới + nền tảng** (hệ điều hành/model/phiên bản app); lệch bất kỳ trường nào thì hủy pending. Pending thêm thiết bị hiệu lực **15 phút**, dùng **một lần**, gắn với account + khóa công khai/fingerprint + nền tảng của thiết bị mới. Tối đa **3 lần thêm thiết bị thành công/24 giờ/tài khoản** (đường khôi phục cũng tính vào trần này); **cảnh báo gần trần** khi đã thêm 2 lần trong 24 giờ (email + push tới máy chính) và chặn lần thứ 4 tới khi hết cửa sổ. Trần tối đa **10 thiết bị tin cậy/tài khoản**. Thông báo email + push khi thêm thiết bị (§11).
- Quên mật khẩu nhưng còn thiết bị đã có khóa: sau sinh trắc học hợp lệ, cho đặt mật khẩu mới bằng cách bọc lại khóa, không bắt buộc mã hóa lại toàn bộ media. Bảo đảm xác thực gắn với thao tác truy xuất khóa. [Đề xuất] Bản bọc khóa bằng sinh trắc học bị vô hiệu khi người dùng thêm/đổi vân tay hoặc khuôn mặt trong hệ điều hành (iOS: `biometryCurrentSet`; Android: `setInvalidatedByBiometricEnrollment`), để người biết mã mở máy không thể tự thêm sinh trắc học rồi đặt lại mật khẩu két; khi đó phải nhập mật khẩu két hoặc khóa khôi phục.
- Người được mời mất thiết bị có thể dùng khôi phục hoặc được chủ xác minh và cấp lại quyền cho thiết bị mới. Chủ chỉ làm được điều này nếu còn quyền truy cập và khóa cần thiết; không thể phục hồi dữ liệu không còn bản mã hóa hay khóa.

### FR-02a. Máy chính của két [Đã thống nhất: một máy chính; chi tiết là Đề xuất]

- **Một két, một máy chính:** tại mỗi thời điểm, két của một tài khoản chỉ nằm trên đúng một thiết bị gọi là máy chính. Server lưu thiết bị nào là máy chính (metadata vận hành), không lưu nội dung hay khóa két. Không đồng bộ két giữa các thiết bị trong MVP.
- **Thiết bị tin cậy khác:** vẫn đăng nhập, mở space, xem nội dung space và nhận thông báo theo quyền. Vì bản space được tạo từ két (FR-07), chỉ máy chính được thêm nội dung vào space [Đề xuất]. Thiết bị khác không thấy nội dung két.
- **Chuyển máy chính:** máy mới trở thành máy chính sau khi được xác minh (FR-02) và nhận két bằng một trong các cách:
  1. Khôi phục từ bản sao lưu két (FR-13) với mật khẩu két hoặc khóa khôi phục — có trong MVP.
  2. Chuyển trực tiếp từ máy cũ còn hoạt động — **có trong MVP** [Đã thống nhất]. Áp dụng khi máy cũ còn mở được két, kể cả khi người dùng chưa bật sao lưu; không cần cloud.

  **Quy tắc chuyển trực tiếp [Đề xuất; thẩm định cùng G2]:**
  - Chỉ chuyển giữa hai thiết bị của **cùng tài khoản**; máy mới đã đăng nhập và được máy cũ xác minh theo FR-02. Máy cũ phải xác thực sinh trắc học hoặc mật khẩu két trước khi bắt đầu.
  - Ghép cặp bằng QR hiển thị trên một máy và quét bằng máy kia (hoặc mã ngắn để đối chiếu), tạo kênh mã hóa có xác thực giữa hai máy; chống thiết bị thứ ba chen vào. Ghép cặp hiệu lực **15 phút**, dùng **một lần**. Không dựa riêng vào việc hai máy cùng mạng Wi‑Fi. **Không đổi kênh giữa chừng, không ghi đè phiên đang chạy**; muốn đổi thì hủy và tạo phiên mới. Đang chờ đổi email (FR-02b) thì chặn confirm/promote, TTL vẫn chạy và phải cảnh báo hạn còn lại.
  - Kênh truyền: kết nối cục bộ (cùng Wi‑Fi hoặc kết nối trực tiếp do nền tảng hỗ trợ) giữa iOS↔iOS, Android↔Android và iOS↔Android; công nghệ cụ thể cần kiểm chứng ở G1. Khi không kết nối cục bộ được, cho phép chuyển qua **relay Internet** do dịch vụ vận hành [Đã thống nhất].
  - **Quy tắc relay [Đề xuất; thẩm định cùng G2]:**
    - Chỉ là phương án dự phòng: ứng dụng thử kết nối cục bộ trước; người dùng được báo rằng dữ liệu sẽ đi qua Internet và máy chủ trung chuyển, kèm dung lượng ước tính, và phải đồng ý trước khi bắt đầu.
    - Ghép cặp vẫn bằng QR hoặc đối chiếu mã khi hai máy ở cạnh nhau, như kết nối cục bộ; không hỗ trợ ghép cặp từ xa trong MVP để tránh bị lừa ghép với máy lạ.
    - Mã hóa đầu cuối giữa hai máy bằng khóa thiết lập lúc ghép cặp; relay chỉ thấy ciphertext của kênh, không có khóa, và không thể giả làm một trong hai máy.
    - Phiên relay gắn với tài khoản và cặp thiết bị đã xác minh, dùng một lần, tối đa **24 giờ**; được tiếp tục phần đã xác minh trong hạn đó. Trần chống lạm dụng/Sybil: tối đa **3 phiên relay/24 giờ/tài khoản**, tổng byte một phiên ≤ trần gói dưới đây cộng tối đa 10% cho retry phần đã xác minh; vượt trần thì dừng phiên và báo lý do chống lạm dụng.
    - **Trần kích thước gói** (relay và lưu tạm): tối đa bằng **dung lượng ciphertext của két đã khai báo lúc ghép cặp + 5% + 16 MiB** phụ trội đóng gói; server từ chối phần vượt trần và không nhận gói không khai báo trước dung lượng. Trần này theo kích thước két thật, không phải hạn mức gói trả phí.
    - Mạng: Wi‑Fi mặc định; dữ liệu di động chỉ khi người dùng cho phép, kèm dung lượng ước tính. Ngắt kết nối thì tiếp tục từ phần đã xác minh như kết nối cục bộ.
    - Metadata relay nhận được (tài khoản, IP, thời điểm, dung lượng) phải nằm trong data map (§4.2); log không ghi tên tệp hay nội dung.
    - **Không tính vào quota space, nhưng có trần chống lạm dụng** [Đã thống nhất theo quyết định CTO]: relay chuyển két không tính vào quota space (§10) và không phải tính năng trả phí; cách diễn đạt cũ về chuyển két không giới hạn bị bỏ — trần gói theo két, trần phiên relay/lưu tạm và giới hạn tốc độ ở trên là trần chống lạm dụng, không được dùng như hạn mức gói; khi bị chặn vì nghi lạm dụng, báo lý do và cách liên hệ hỗ trợ.
    - Hai cách truyền qua relay: (a) thời gian thực khi cả hai máy cùng online, chỉ dùng bộ đệm tạm và xóa khi phiên kết thúc; (b) **lưu tạm (store-and-forward)** [Đã thống nhất]: máy cũ tải ciphertext lên relay, máy mới tải về sau, hai máy không cần online cùng lúc sau bước ghép cặp.
  - **Quy tắc lưu tạm [Đề xuất; thẩm định cùng G2]:**
    - Ghép cặp vẫn phải làm tại chỗ trước khi tải lên; dữ liệu lưu tạm được mã hóa bằng khóa ngẫu nhiên đủ mạnh trao đổi lúc ghép cặp, không dẫn xuất từ mã ngắn hay mật khẩu, để bản lưu trên server không bị dò khóa offline. Server không có khóa này.
    - Chỉ gửi được cho đúng máy mới đã ghép cặp; tải xuống cần xác thực tài khoản và thiết bị đó. **Một phiên lưu tạm/tài khoản**, **không gia hạn**, tối đa **3 phiên lưu tạm/30 ngày/tài khoản** và byte lưu tạm ≤ trần gói ở trên.
    - Thời hạn lưu: **TTL 7 ngày kể từ khi tải lên xong**, hiển thị rõ cho người dùng trước khi đồng ý. Xóa khỏi relay khi máy đích nhận đủ, khi hủy, khi hết hạn, khi thu hồi, hoặc khi báo mất. Phân biệt **nguồn mất/thu hồi** với **đích mất/thu hồi**: nếu **máy nguồn** bị mất/thu hồi sau khi tải lên xong, giữ bản lưu tạm để máy đích vẫn nhận được trong TTL (bản lưu chỉ máy đích giải mã và tải được, AC-35), đồng thời cảnh báo người dùng nhận sớm; nếu **máy đích** bị mất/thu hồi thì hủy phiên và xóa bản lưu tạm/bản đích, không promote được. Xóa theo trạng thái ở §9.1: chưa xác nhận xóa thì không báo “đã xóa”.
    - Máy cũ vẫn là máy chính và giữ nguyên két trong suốt thời gian lưu tạm; nội dung thêm vào két sau khi tải lên không có trong bản chuyển — cảnh báo và cho tải lên lại trước khi máy mới nhận.
    - Không phải sao lưu: UI không gọi đây là bản sao lưu; sau thời hạn lưu tạm, dữ liệu không còn để khôi phục. Người dùng cần sao lưu (FR-13) nếu muốn bảo vệ lâu dài.
    - Không tính vào quota space như relay thời gian thực, nhưng chịu trần gói theo két và trần phiên chống lạm dụng ở trên; tệp lưu tạm không thể chia sẻ cho tài khoản khác.
    - Vị trí lưu trữ, khu vực dữ liệu, thời hạn và metadata lưu tạm phải có trong data map và chính sách riêng tư (§4.2).
  - **Promote (áp dụng mọi kênh chuyển két):** trạng thái ReceivedVerified phải **khởi tạo promote trong 7 ngày** kể từ khi xác minh nhận đủ; hết hạn thì **xóa bản đích**. Khởi tạo promote cần **xác thực tươi bằng mật khẩu két hoặc sinh trắc học** trên máy đích (reauth 5 phút gắn thao tác/đích, §4.4), **thông báo tới máy nguồn** (push, cộng email khi hoàn tất/hết hạn theo §11) và mở **cửa sổ hủy 24 giờ trước khi promote có hiệu lực**: trong 24 giờ đó máy nguồn/thiết bị tin cậy khác hủy được; **promote bị chậm có chủ đích 24 giờ**, máy đích chưa thành máy chính và máy nguồn vẫn là máy chính cho tới khi cửa sổ hủy kết thúc không bị hủy. Promote phải khởi tạo chậm nhất **24 giờ trước mốc hết 7 ngày ReceivedVerified**; khởi tạo muộn hơn bị từ chối và bản đích bị xóa ở mốc 7 ngày. **Tổng cửa sổ đích tối đa là 7 + 7 ngày** (7 ngày lưu tạm kể từ tải lên xong + 7 ngày ReceivedVerified gồm cửa sổ hủy 24 giờ), không cộng thêm. Nguồn mất/thu hồi trong TTL thì máy đích vẫn nhận/promote được theo AC-35; đích mất/thu hồi thì hủy/xóa, không promote.
  - Chỉ chuyển ciphertext; khóa két được bọc lại cho máy mới qua kênh đã xác thực. Máy mới kiểm tra toàn vẹn từng tệp và toàn bộ danh mục trước khi xác nhận.
  - Hiển thị tổng dung lượng, kiểm tra bộ nhớ trống trên máy mới trước khi bắt đầu, tiến trình theo tệp và thời gian ước tính; khuyến nghị cắm sạc và giữ màn hình mở do hạn chế chạy nền.
  - Bị ngắt giữa chừng: tiếp tục từ phần đã xác minh khi ghép cặp lại; máy cũ vẫn là máy chính cho đến khi promote có hiệu lực sau cửa sổ hủy 24 giờ ở trên. Chỉ khi đó mới đổi máy chính và hạ vai trò máy cũ; két trên máy cũ chỉ bị xóa sau bước này.
  - Ghi sự kiện vào nhật ký bảo mật và thông báo qua email; không ghi tên tệp hay nội dung.
- **Không để hai két song song:** khi máy mới được đặt làm máy chính, máy cũ bị hạ vai trò; lần kết nối kế tiếp, máy cũ ngừng ghi vào két và xóa két cục bộ (trong phạm vi nền tảng cho phép, xem §4.3). Trước khi chuyển, nếu máy cũ còn hoạt động và có nội dung chưa nằm trong bản sao lưu gần nhất, cảnh báo và đề nghị sao lưu trước. Khi khôi phục từ sao lưu, hiển thị thời điểm sao lưu để người dùng biết nội dung sau thời điểm đó không có.
- **Mất máy chính:** đánh dấu thiết bị bị mất/thu hồi từ thiết bị tin cậy khác hoặc qua khôi phục tài khoản; nếu máy đó kết nối lại, ứng dụng xóa két cục bộ và khóa vật liệu khóa thiết bị. Dữ liệu trên máy mất vẫn được mã hóa; không hứa xóa được nếu máy không bao giờ kết nối lại.
- **Cảnh báo từ đầu:** trong FR-01 phải nói rõ rằng nếu không bật sao lưu, mất hoặc hỏng máy chính là mất toàn bộ két; không dùng giọng thúc ép nhưng không được giấu điều này.
- **Sao lưu của hệ điều hành (O7):** **loại két khỏi sao lưu/chuyển máy của hệ điều hành ngay từ prototype**; khôi phục chỉ qua sao lưu mã hóa của ứng dụng (FR-13) và chuyển két (mục này). Xác nhận ở G2 (§18.1).

### FR-02b. Đổi email tài khoản [Đã thống nhất; chi tiết theo quyết định CTO-EMAIL-01]

Email là danh tính đăng nhập và kênh thông báo bảo mật, nên đổi email được xử lý như thao tác nhạy cảm (dễ bị dùng để chiếm tài khoản).

- **Còn truy cập email cũ:** OTP **hai phía** (email cũ + email mới) + reauth (§4.4); có hiệu lực **ngay** khi hoàn tất.
- **Mất email cũ — điều kiện khởi tạo:** chỉ khởi tạo được từ **thiết bị tin cậy + mật khẩu két** (**sinh trắc học không đủ**, không thay mật khẩu két) **hoặc khóa khôi phục**, cộng **OTP email mới** (AC-47). Thiếu một trong các yếu tố này thì không tạo được yêu cầu đổi email. Không có thiết bị tin cậy lẫn khóa khôi phục thì không đổi được email; không có kênh hỗ trợ xác minh thủ công trong MVP. Server xác minh khóa khôi phục bằng vật liệu công khai sinh từ khóa khôi phục (cơ chế cụ thể thẩm định ở G2), không nhận khóa khôi phục.
- **Mất email cũ — thời gian chờ:** chờ **72 giờ** mới hiệu lực. Thông báo tới email cũ, email mới và các thiết bị. Yêu cầu gắn với **thiết bị/phiên khởi tạo**; chặn thao tác nhạy cảm áp theo thiết bị/phiên đó (hàng dưới), trong khi **thiết bị tin cậy khác và email cũ vẫn giữ quyền phòng thủ**: hủy yêu cầu đổi email, thu hồi phiên/thiết bị/thành viên và khóa tài khoản — các hành động phòng thủ này không bị chặn bởi trạng thái chờ. (Mức xác thực yêu cầu cho quyền phòng thủ qua email cũ chưa chốt — điểm mở để CTO quyết sau; không suy ra email cũ đơn thuần đủ cho mọi hành động phòng thủ.)
- **Chặn trong lúc chờ 72 giờ:** từ **thiết bị/phiên khởi tạo**: thêm thiết bị; xuất két; xóa tài khoản/space/tệp; đổi cấu hình space; chuyển chủ; chuyển két/promote; ngắt hoặc kết nối mới cloud; đổi OAuth scope; tắt sao lưu; đổi email lần nữa. **Toàn tài khoản** (mọi thiết bị, trừ phòng thủ hủy/thu hồi ở trên): **mời/chia sẻ, thêm hoặc xác nhận thành viên; thêm/xóa passkey; đổi mật khẩu két hoặc khóa khôi phục; đổi đích sao lưu**.
- **Vẫn cho phép trong lúc chờ:** xem nội dung; tạo space trên máy chính và upload **chỉ vào space không có thành viên nào khác** nếu còn quota, **chỉ từ máy chính**, và **không mời ai vào space đó trong lúc chờ**; upload vào space có thành viên khác bị cấm trong lúc chờ (thiết bị phụ không upload); hủy yêu cầu đổi email và thu hồi phòng thủ theo trên.
- **Khởi tạo lại sau hủy:** sau khi một yêu cầu đổi email bị hủy, **cooldown 24 giờ** mới được khởi tạo lại, và trần **3 lần khởi tạo/30 ngày/tài khoản** (tính cả lần bị hủy/hết hạn/hoàn tất).
- **Sau khi đổi xong:** thu hồi phiên gắn với email cũ. Giữ nguyên passkey, thiết bị, khóa và gói theo **account ID** (không theo email). Email cũ **không** dùng để đăng nhập và **không** nhận lời mời nữa. Email mới không được trùng tài khoản khác. Ghi sự kiện vào nhật ký bảo mật.
- **Ảnh hưởng tới space:** quan hệ thành viên và danh tính khóa gắn với ID tài khoản, nên không cần xác minh lại khóa. Người còn lại trong space được thông báo rằng email hiển thị của đối phương đã đổi; lời mời đang chờ (mã/link) vẫn dùng được.
- **Không ảnh hưởng** tài khoản cloud đã kết nối (OAuth riêng với provider).

### FR-03. Nhập và xuất két

Chọn ảnh/video bằng trình chọn hệ điều hành; hiển thị dung lượng, tiến trình, lỗi và tình trạng thành công theo tệp. Ước tính không gian cần thiết, kiểm tra thiếu dung lượng trước và trong xử lý; xử lý tệp tạm an toàn khi bị ngắt. Bản gốc thư viện chỉ xóa sau xác nhận rõ ràng của người dùng khi nhập đã thành công; không khẳng định đã xóa các bản khác, mục đã xóa gần đây hay cloud. Việc xóa cần quyền truy cập thư viện cao hơn quyền chọn ảnh và đi qua hộp thoại xác nhận của hệ điều hành (iOS PhotoKit; Android `MediaStore.createDeleteRequest`); chỉ xin quyền này khi người dùng chọn xóa, nếu từ chối thì vẫn giữ tệp đã nhập.

Xem ảnh, phát và tua video trong két. Người sở hữu có thể xuất bản plaintext khỏi két cá nhân sau xác nhận; giải thích bản xuất được ứng dụng ngoài quản lý và không còn được két bảo vệ.

## 6. Space: tạo, mời và phân quyền

### FR-04. Tạo space

Chỉ **máy chính** tạo space (MVP); két phải đang mở, người dùng xác nhận đích lưu và quota, két đang khóa thì mở khóa trước. Chủ chọn cloud mặc định, cấu hình: quyền thành viên, chế độ truy cập, thời hạn, hành vi hết hạn, watermark, bộ đệm (FR-09a), chính sách thiết bị không xác định bảo vệ, quyền xóa và cơ chế xóa ngay/khôi phục 24 giờ. Trước xác nhận, hiển thị giới hạn quota gói miễn phí **5 GiB = 5.368.709.120 byte ciphertext sau đệm** (§10, đơn vị canonical là byte), trần phụ thành viên không phải chủ ≤25% quota space (gói free ≤1,25 GiB/thành viên), dung lượng cloud còn trống nếu biết, bản space độc lập bản gốc, không đảm bảo chống sao chép và tác động lên hai người. Thời hạn đếm theo lựa chọn ở dưới (mặc định từ lúc thành viên tham gia); ngày giờ hiển thị theo múi giờ địa phương nhưng lưu và đánh giá theo UTC theo đồng hồ server [Đề xuất].

**Một khái niệm thời hạn duy nhất [Đề xuất]:** “thời hạn” ở đây chính là chế độ “Theo thời hạn” tại FR-08, không phải hai bộ đếm riêng. Space dùng chế độ Tự do hoặc Cùng online thì mặc định không có hạn, trừ khi chủ đặt thêm. **Mốc bắt đầu đếm [Đã thống nhất]:** chủ chọn một trong hai — **từ lúc thành viên tham gia** (mặc định; thời gian chờ lời mời không bị trừ, chọn 24 giờ là được xem đủ 24 giờ) hoặc **từ lúc tạo space** (thời gian chờ bị trừ; lời mời hiển thị thời hạn còn lại và hết hiệu lực khi space hết hạn). “Tham gia” là lúc chủ xác nhận khóa và cấp quyền xong (FR-05). Space chưa có thành viên thì chưa đếm khi chọn mặc định.

**Đổi cấu hình sau khi tạo [Đề xuất]:** chủ được đổi cấu hình (FR-06); mọi thay đổi ảnh hưởng thành viên (quyền, chế độ truy cập, thời hạn, hành vi hết hạn, cơ chế xóa/khôi phục, watermark) được ghi nhật ký và thông báo cho thành viên trước lần xem kế tiếp. Thay đổi cơ chế xóa từ “xóa ngay” sang “khôi phục 24 giờ” hoặc ngược lại chỉ áp dụng cho yêu cầu xóa phát sinh sau thay đổi.

### FR-05. Mời và cấp khóa

Tạo mã/đường dẫn **hết hạn sau 72 giờ và chỉ dùng được 1 lần** [Đã thống nhất]; mỗi space chỉ có một lời mời còn hiệu lực, tạo lời mời mới thì lời mời cũ bị hủy. Lời mời bị tiêu hao khi người nhận bấm tham gia; nếu bước xác minh khóa thất bại hoặc chủ từ chối, chủ tạo lời mời mới. Nếu space đếm thời hạn từ lúc tạo, lời mời hết hiệu lực sớm hơn khi space hết hạn trước 72 giờ. Người nhận đăng nhập, mở lời mời; hai bên đối chiếu mã/QR qua kênh tin cậy theo UX xác minh được kiểm duyệt. Chủ xác nhận đúng tài khoản/khóa trước khi mã hóa và cấp khóa space cho thiết bị thành viên. Lời mời không chứa khóa plaintext, không cho phép chỉ có link là có quyền giải mã. Có thể hủy hoặc hết hạn lời mời; thao tác tham gia phải idempotent. Nếu người nhận dùng gói miễn phí và đã tham gia đủ 3 space của người khác, ứng dụng báo trước khi chấp nhận, không để lời mời rơi vào trạng thái treo; lời mời vẫn còn hiệu lực đến hạn để họ rời space khác hoặc nâng cấp. Suất joined tính **từ khi tiêu hao lời mời** (kể cả đang chờ xác nhận) và suốt thời gian là thành viên; lời mời chưa nhận không tính suất (§10). Chờ xác nhận thành viên tối đa **72 giờ** kể từ khi tiêu hao lời mời; quá hạn thì trạng thái chờ hết hiệu lực. **Người được mời tự rút khỏi trạng thái chờ xác nhận** được bất cứ lúc nào và suất joined được **giải phóng ngay**; lời mời đã tiêu hao không dùng lại được. Xác nhận/thu hồi thành viên chỉ **máy chính của chủ space**; thiết bị phụ không xác nhận/thu hồi thành viên và không tạo space.

### FR-06. Ma trận quyền MVP

| Tác vụ | Chủ | Thành viên |
|---|---|---|
| Xem khi đáp ứng chính sách và xác thực | Có | Có, khi được cấp quyền |
| Thêm ảnh/video | Có | Nếu được cấp quyền thêm |
| Xóa bản space do chính mình thêm | Có | Nếu được cấp quyền |
| Xóa bản space do người kia thêm | Có [Đã thống nhất] | Không trong MVP |
| Thu hồi thành viên/thay cấu hình | Có | Không |
| Rời space | Không (phải chuyển chủ hoặc xóa space) | Có |
| Xóa cả space | Có | Nếu được chủ cấp quyền |
| Khôi phục trong thời hạn | Có | Không |
| Xem nhật ký | Có, 90 ngày | Chỉ thành viên hiện tại, sự kiện từ `joined_at` của **lần tham gia hiện tại** trong trần 90 ngày; tham gia lại thì `joined_at` là mốc mới, không xem sự kiện khoảng gián đoạn hay trước lần tham gia hiện tại; cựu thành viên không xem được |
| Xuất/tải nội dung từ giao diện space | Không | Không |

Xóa tài khoản/space không xóa bản gốc trong két người khác. Chủ rút quyền: chặn cấp vé/lease mới ngay, vé đọc cũ sống ≤90 giây trong trần byte hậu-thu-hồi 256 MiB/thiết bị/space, phiên khóa ≤5 phút, không quảng bá thu hồi tức thời (§4.1, §4.4); cập nhật bộ khóa/epoch khi cần để bảo vệ dữ liệu tương lai. Thiết bị phụ không tạo space, không thu hồi thành viên, không xác nhận thành viên.

**Sở hữu dữ liệu space [Đề xuất]:** mọi bản space, kể cả do thành viên thêm, được lưu trên cloud của space (cloud do chủ chọn) và tính vào quota của chủ; riêng thành viên không phải chủ bị trần phụ ≤25% quota space cho tổng ciphertext mình đóng góp + đặt chỗ đang giữ (§10), chủ không nâng trần này cho một thành viên bằng cấu hình thường. Quy tắc này được hiển thị cho cả hai bên trước khi tham gia.

**Tệp của thành viên khi họ không còn trong space [Đã thống nhất]:**
- **Mặc định giữ lại** trong space, vẫn tính quota của chủ; nhật ký vẫn ghi người đã thêm.
- **Thành viên tự rời hoặc xóa tài khoản:** được chọn “giữ lại” (mặc định) hoặc “xóa các tệp tôi đã thêm” ngay trên màn hình xác nhận. Nếu chọn xóa, áp dụng cơ chế xóa của space (xóa ngay hoặc giữ 24 giờ, FR-14); màn hình phải nói rõ chủ có thể khôi phục trong 24 giờ nếu space dùng chế độ đó. Lựa chọn này không phụ thuộc quyền “xóa bản do chính mình thêm” ở ma trận trên, vì đây là quyền rút nội dung của chính mình khi rời.
- **Bị chủ thu hồi:** tệp được giữ lại; thành viên không được hỏi.
- Chủ được thông báo khi thành viên rời, kèm việc tệp được giữ hay xóa. Bản gốc trong két của thành viên không bị ảnh hưởng trong mọi trường hợp.

**Chủ xóa tệp do thành viên thêm [Đã thống nhất; chi tiết là Đề xuất]:** vì bản space nằm trên cloud và tính vào quota của chủ, chủ được xóa bất kỳ tệp nào trong space, kể cả tệp thành viên thêm.
- Trước khi tham gia, thành viên được báo rằng chủ có quyền này.
- Xác nhận trước khi xóa, nêu rõ tệp do thành viên thêm; bản gốc trong két của thành viên không bị ảnh hưởng.
- Áp dụng cơ chế xóa của space (FR-14): “xóa ngay” hoặc giữ 24 giờ để khôi phục. Trong 24 giờ, chỉ chủ khôi phục được; quota chỉ giải phóng khi xóa hoàn tất (§10).
- Ghi nhật ký (người xóa, người đã thêm, thời điểm; không ghi tên tệp plaintext) và thông báo cho thành viên; thông báo không kèm ảnh hay tên tệp (§11).
- Thành viên có quyền thêm thì có thể thêm lại từ két của họ; ứng dụng không tự chặn việc thêm lại trong MVP.

### FR-07. Thêm nội dung và tối ưu

Người thêm chọn bản từ két. Bản gốc luôn giữ riêng; bản space là bản sao riêng. Mặc định chất lượng gốc; có thể tạo bản tối ưu cục bộ. Loại bỏ metadata vị trí khỏi bản space bằng xử lý phù hợp từng định dạng; kiểm tra cả metadata liên quan trong video, ảnh thu nhỏ và bản tối ưu. Không hứa xóa được nội dung vị trí nằm trong chính hình ảnh. Không gửi plaintext đến server để xử lý. Nếu không thể loại bỏ vị trí đáng tin cậy, không đưa tệp vào space cho đến khi có cách xử lý đã kiểm chứng; báo rõ lý do [Đề xuất].

Bản xem nhanh và bản gốc trong space đều được bảo vệ và tính quota; chức năng “xem chất lượng gốc” không tạo nút xuất. Lựa chọn tạo bản gốc cùng bản tối ưu phải được giải thích do phát sinh thêm dung lượng.

## 7. Quy tắc truy cập và phiên xem

### FR-08. Ba chế độ

- **Tự do:** thành viên được cấp quyền xem khi có mạng; chủ không cần online. Thành viên đọc ciphertext qua server trung gian (FR-11) nên không cần thiết bị của chủ hoạt động.
- **Cùng online:** chủ chọn: (i) cả hai mở ứng dụng và online, (ii) cả hai cùng mở space, hoặc (iii) thành viên gửi yêu cầu và chủ chấp thuận từng phiên. Khi không còn điều kiện, ngừng/ẩn theo chính sách phiên; không dùng trạng thái online như bằng chứng con người đang nhìn màn hình.
- **Theo thời hạn:** chọn 1 giờ, 24 giờ, 7 ngày, 30 ngày hoặc tự đặt [các mức là đề xuất UI]. Đếm từ lúc thành viên tham gia (mặc định) hoặc từ lúc tạo, theo lựa chọn ở FR-04; khi hết hạn theo cấu hình, ngừng quyền thành viên và cho chủ gia hạn, hoặc xóa cho cả hai.

Mỗi lần vào space phải xác thực sinh trắc học hoặc mật khẩu két. Lúc có mạng, ứng dụng xác minh tài khoản, thiết bị, thành viên, trạng thái space, thời hạn và chính sách trước khi cấp phiên. Lease xem **5 phút**, làm mới khi còn **50%** thời lượng, tính theo **giờ server**; dung sai đồng hồ máy ±2 phút chỉ để hiển thị/cảnh báo, không kéo dài hạn (O8, kiểm chứng ở G1 bằng S10). Vé đọc/ghi theo §4.4 (≤90 giây, một lần dùng, ≤64 MiB, trần outstanding/cấp, PoP, fence).

### FR-09. Mất mạng, thu hồi và hoạt động nền

Nếu đang xem và mạng mất, cho tối đa 30 giây để khôi phục; khi có lại mạng phải kiểm tra quyền trước khi tiếp tục. Sau 30 giây không xác minh được, dừng/ẩn nội dung. Thu hồi/hết hạn: server chặn cấp vé/lease mới ngay khi ghi nhận; vé đọc đã cấp còn sống ≤90 giây trong trần byte hậu-thu-hồi 256 MiB/thiết bị/space, phiên xem khóa khi làm mới lease thất bại, tối đa 5 phút; ứng dụng chính thức dừng/ẩn khi nhận được sự kiện thu hồi, nhưng không quảng bá thu hồi tức thời và khi offline không thể cam kết nhận tức thời (§4.4). Két cá nhân vẫn có thể sử dụng ngoại tuyến; nội dung space thì không xem được khi ngoại tuyến trong MVP, kể cả khi đã có bộ đệm (FR-09a). Ẩn nội dung khi chuyển nền và che ảnh xem trước ở app switcher; quy tắc tiếp tục phiên cần xác thực lại và kiểm tra quyền.

### FR-09a. Bộ đệm nội dung space [Đã thống nhất: bộ đệm có giới hạn; chi tiết là Đề xuất]

Thiết bị của chủ và thành viên được lưu đệm **ciphertext** nội dung space đã xem để xem lại nhanh và giảm băng thông proxy (FR-11, §14).
- **Vẫn cần online:** bộ đệm không cho xem ngoại tuyến; mỗi lần xem vẫn phải xác thực và có lease hợp lệ từ server (FR-08, FR-09).
- **Chỉ lưu thứ đã xem:** không tải trước trong MVP. Chỉ lưu ciphertext đã xác thực toàn vẹn; không lưu plaintext, ảnh thu nhỏ giải mã hay khung hình video ra đĩa.
- **Giới hạn:** dung lượng tối đa mặc định **2 GiB mỗi thiết bị** — đây chính là buffer an toàn 2 GiB/thiết bị của quota (§10), không phải buffer riêng hay hạn mức cộng thêm; người dùng **chỉnh/tắt được**; xóa **LRU** khi đầy và mục không được xem trong **7 ngày** thì bị xóa. Không tính vào quota space; hiển thị dung lượng đang dùng và nút xóa bộ đệm. Prefetch vé (nếu có) chỉ cho đối tượng đang xem + đoạn kế tiếp và tính vào trần vé §4.4; bộ đệm vẫn chỉ lưu thứ đã xem.
- **Chủ kiểm soát:** chủ có thể tắt bộ đệm cho space trong cấu hình (FR-04); thay đổi áp dụng và xóa bộ đệm của thành viên ở lần kết nối kế tiếp.
- **Xóa khi mất quyền:** xóa bộ đệm của space khi thiết bị nhận được thu hồi, hết hạn, tạm khóa, rời/xóa space, chủ tắt bộ đệm, đăng xuất, thu hồi thiết bị hoặc xóa tài khoản. Nếu thiết bị đang offline thì xóa ở lần kết nối kế tiếp, trước khi hiển thị bất cứ gì.
- **Khóa bộ đệm cần server [Đề xuất; thẩm định ở G2]:** bộ đệm được mã hóa thêm một lớp bằng khóa dẫn xuất từ khóa thiết bị (Keychain/Keystore) và một khóa ngẫu nhiên theo thiết bị do server cấp kèm lease. Khóa server cấp không giải mã được nội dung (nội dung vẫn mã hóa đầu cuối), nhưng server xóa nó khi thu hồi, nên bộ đệm còn sót trên máy offline không mở được bằng ứng dụng chính thức. Không quảng bá đây là chống sao chép tuyệt đối (§4.1).
- **Vị trí lưu:** trong vùng riêng của ứng dụng, loại khỏi sao lưu hệ điều hành và không hiện trong ứng dụng Tệp/Files.

### FR-10. Chống chụp và sự kiện

Màn hình space không có xuất/tải/chia sẻ; áp dụng cho cả hai. Watermark do chủ bật/tắt. Android dùng cơ chế bảo vệ hệ thống phù hợp; iOS nghiên cứu khả năng che nội dung khi chụp/ghi, đồng thời dùng API công khai để phát hiện trạng thái thu màn hình khi phù hợp. Khi **phát hiện được** sự kiện chụp/ghi lúc nội dung nhạy cảm đang hiển thị: cảnh báo thành viên, báo chủ, tạm khóa; chỉ chủ mở lại. Không hứa phát hiện được thao tác bị hệ điều hành chặn, chụp bằng thiết bị khác hoặc mọi phương pháp sao chép; phân biệt “bị chặn” và “được phát hiện” trong log.

Lưu ý: trên iOS, thông báo chụp màn hình đến **sau khi** ảnh đã được lưu, nên nếu chưa che được nội dung thì ảnh chụp vẫn chứa nội dung; tạm khóa chỉ là biện pháp phản ứng, không phải ngăn chặn. Trạng thái quay màn hình/phản chiếu thì kiểm tra được trong lúc xem và phải ẩn nội dung ngay khi bật.

[Đề xuất] Tạm khóa chỉ áp dụng cho thành viên đó trong space đó, không khóa tài khoản hay space khác. **Nội dung watermark [Đã thống nhất]:** **mã ngắn của người xem + thời điểm xem**, không hiển thị email hay tên. Mã ngắn là bí danh riêng cho từng cặp (người xem, space), không phải ID tài khoản, để không thể dùng mã ở space này lần ra tài khoản ở space khác; chủ tra được mã thuộc về ai ngay trong ứng dụng. Watermark vẽ đè lên nội dung, lặp lại và đổi vị trí theo thời gian để khó cắt bỏ; áp dụng cho cả ảnh và video. Không quảng bá watermark là bằng chứng pháp lý.

Chủ chọn chính sách thiết bị không đạt/không xác định: chặn xem hoặc cho xem sau cảnh báo. Không giả định app có thể tự chứng minh chống chụp hoạt động trên mọi máy. Phải xây dựng danh sách hỗ trợ và xử lý unknown; không quảng bá thiết bị “an toàn” chỉ vì không phát hiện lỗi. Với iOS, giải pháp dựa trên cấu trúc nội bộ chưa được Apple tài liệu hóa phải được đánh giá rủi ro tương thích và App Review trước khi chọn; không coi cách của Telegram là bảo đảm có thể tái sử dụng.

## 8. Cloud, sao lưu và tính khả thi

### FR-11. Lưu trữ và kết nối

Cloud của space do chủ chọn trong Google Drive/OneDrive/iCloud hoặc cloud ứng dụng (gói trả phí). Không mặc định các nhà cung cấp có cùng API, quyền hoặc tính năng chạy nền. Không thu thập mật khẩu cloud; dùng luồng ủy quyền OAuth của nhà cung cấp với phạm vi tối thiểu (chỉ thư mục/tệp do ứng dụng tạo).

**Kiến trúc truy cập: server trung gian (hướng B) [Đã thống nhất]**

Thành viên không truy cập trực tiếp cloud của chủ. Dịch vụ ứng dụng giữ quyền truy cập cloud của chủ và chuyển ciphertext giữa cloud và thiết bị thành viên sau khi kiểm tra quyền.

- **Không cần tài khoản provider cho thành viên:** người được mời chỉ cần tài khoản ứng dụng; không thấy email hay tài khoản cloud của chủ, và provider không biết danh tính thành viên. Chạy được iOS↔Android với mọi provider mà server truy cập được.
- **Kiểm soát quyền thật ở tầng lưu trữ:** mỗi yêu cầu đọc/ghi ciphertext đi qua server và được kiểm tra tài khoản, thiết bị, thành viên, trạng thái space, thời hạn, chế độ truy cập và lease (FR-08) khi cấp vé/lease. Broker **tự kiểm** chủ/space/đối tượng/thao tác/đích cho từng vé, không tin client; vé đọc qua proxy không thành quyền xóa. Thu hồi/hết hạn/tạm khóa/Cùng online chặn cấp vé/lease mới ngay ở server; vé đọc cũ sống ≤90 giây trong trần byte hậu-thu-hồi 256 MiB/thiết bị/space và proxy không kiểm thu hồi online từng request đọc, vé xóa/ghi đè kiểm online epoch/policy/membership/manifest hoặc CAS manifest fail-closed, mọi commit fence (`epoch`, `policy_version`, `membership_version`, `manifest_version`) theo §4.4. Giới hạn ở §4.1 vẫn áp dụng cho dữ liệu đã tải về trước đó.
- **Token của chủ:** refresh token chỉ lưu ở server, mã hóa bằng KMS/HSM, tách quyền truy cập, không ghi log, không bao giờ gửi đến thiết bị thành viên (token có phạm vi trên mọi tệp ứng dụng của chủ, gồm cả sao lưu két). Chỉ dùng cho thao tác trên space của chính chủ đó. Chủ ngắt kết nối trong app hoặc thu hồi trong trang cài đặt của provider → space chuyển Locked với lý do “mất kết nối cloud” (§9.1, FR-12).
- **Truyền dữ liệu:** server proxy luồng ciphertext, hỗ trợ range request để tua video; thành viên thêm nội dung thì cũng tải lên qua server vào cloud của chủ. Server không có khóa giải mã, không lưu ciphertext ngoài bộ đệm cần cho việc truyền. [Cần kiểm chứng] URL tải xuống ngắn hạn của provider **chỉ được dùng thay proxy khi chứng minh đạt mọi bất biến vé/PoP ở §4.4 theo checklist sau** — hiệu lực ≤90 giây, một lần dùng, tối đa 64 MiB; ràng buộc đồng thời **space + object + range byte + epoch + policy** (kèm thiết bị/thao tác đọc); trần outstanding **4 vé/thiết bị/space + 20 vé/tài khoản + cấp ≤60 vé/phút/tài khoản** áp cho URL như vé; proof-of-possession ràng buộc thiết bị/request và **replay nguyên tử** (tiêu thụ một lần không dùng lại được kể cả request đồng thời); **fence** (`epoch`, `policy_version`, `membership_version`, `manifest_version`) lệch thì URL vô hiệu/không cấp; đếm byte hậu-thu-hồi cắt ở 256 MiB/thiết bị/space, thu hồi chặn cấp URL mới ngay — **và kiểm toán xác nhận ghi rõ trước khi bật** các bất biến đó trên provider cụ thể, xác nhận này thuộc **cổng kiểm toán G5**; chưa có xác nhận kiểm toán G5 hoặc không đạt bất kỳ bất biến nào thì **bắt buộc đi qua proxy**, không cấp URL tải trực tiếp chỉ để giảm băng thông. **Cấm tường minh dùng URL provider để tải lên/ghi/xóa thay vé** — URL ngắn hạn nếu được bật chỉ cho đọc, thao tác ghi/xóa luôn qua broker/proxy với vé và kiểm online/CAS ở §4.4.
- **Nhật ký và metadata:** server thấy được ai đọc đối tượng ciphertext nào, khi nào. Không lưu thành nhật ký từng lượt xem (§11); log vận hành chỉ ở dạng gộp hoặc thời hạn ngắn, ghi trong data map (§4.2).
- **Chống lạm dụng và chi phí:** băng thông proxy do dịch vụ chịu, kể cả gói miễn phí; đặt giới hạn tốc độ/lưu lượng theo space để chống dùng làm CDN, không dùng làm hạn mức gói ẩn. Mô hình chi phí ở §14.

**Google Drive:** dùng phạm vi `drive.file` hoặc `drive.appdata`. Vì không cần chia sẻ cho thành viên, `appDataFolder` dùng được và giúp người dùng không vô tình xóa tệp; đánh đổi là người dùng khó tự kiểm tra/xóa và cần xem cách xóa khi gỡ ứng dụng. [Đề xuất] So sánh hai phạm vi ở G1 cùng quy trình xét duyệt OAuth của Google.

**OneDrive:** dùng thư mục ứng dụng (App Folder) với phạm vi tương ứng; kiểm chứng refresh token phía server, giới hạn tần suất và range request.

**iCloud [Cần kiểm chứng, rủi ro cao]:** iCloud Drive không có API để server truy cập dữ liệu riêng của người dùng như Drive/OneDrive; CloudKit Web Services cần kiểm chứng xem có cho server dùng lâu dài quyền của người dùng hay không. Giả định làm việc: iCloud **không** dùng được làm cloud của space theo hướng B và chỉ dùng cho sao lưu két trên iOS; khi đó UI không cho chọn iCloud cho space. Nếu G1 chứng minh được cách tuân thủ chính sách Apple, cập nhật lại mục này.

Google Drive và OneDrive là provider chính; iCloud dùng cho **sao lưu két**, không giả định đạt vai trò provider space (O13). Kết luận của G1 phải ghi rõ cho từng provider: phạm vi OAuth, khả năng server giữ quyền lâu dài, range request, giới hạn tần suất, chi phí và thông tin provider nhìn thấy.

### FR-12. Fallback và phục hồi

Người dùng có thể bật tự chuyển sang cloud cá nhân dự phòng đã kết nối; chỉ thực hiện khi còn bản nguồn đọc được hoặc bản sao hợp lệ. Chuyển bằng ciphertext, xác minh tính toàn vẹn và hoàn tất trước khi xóa bản nguồn; nếu lỗi dừng và hiển thị trạng thái. Khi đề xuất dùng **cloud của ứng dụng**, phải hỏi trước từng lần theo lựa chọn hiện tại; gói trả phí mới dùng được. Nếu gói miễn phí không có cloud khả dụng, báo không khả dụng và hướng dẫn kết nối nhà cung cấp; không tự nâng cấp hay tự dùng cloud trả phí.

Người dùng ngắt kết nối hoặc xóa tệp trực tiếp: hiển thị lỗi, cho kết nối lại hoặc tạo lại nội dung còn bản gốc khi được đồng ý. Ứng dụng không tạo lại được nội dung do thành viên thêm khi không còn bản sao/khóa hợp lệ; thành viên cần tự thêm lại từ két của họ, và UI phải nói rõ mục nào cần thêm lại. Phục hồi từng phần không thông báo sai là đã khôi phục đủ.

### FR-13. Sao lưu két

Người dùng chọn thủ công/tự động, Wi-Fi mặc định cho tải lên, có quyền cho mạng di động. Sao lưu được mã hóa trước khi gửi; biểu diễn phiên bản, tiến trình, lần thành công gần nhất, lỗi và khôi phục thử. Lưu khóa khôi phục độc lập với dữ liệu sao lưu; khôi phục phải có cả dữ liệu và khóa. Kiểm tra sao lưu hằng ngày khi có Wi-Fi và đang sạc; **không hứa** chạy nền đúng giờ (giới hạn hệ điều hành). Không đưa bản giải mã tạm vào backup mặc định của hệ điều hành; két bị loại khỏi sao lưu/chuyển máy của hệ điều hành (FR-02a, O7).

- **Sàn bản hoàn chỉnh:** luôn giữ tối thiểu **2 bản hoàn chỉnh** đã xác minh; cấu hình được **2–5** bản, mặc định **2**, cộng **1 bản đang ghi**. Không xóa bản hoàn chỉnh cuối cùng trước khi bản mới được xác minh. Sàn 2 bản tính theo **miền lỗi độc lập** (khác provider/tài khoản lưu trữ hoặc một bản cục bộ + một bản cloud): hai bản cùng một miền lỗi vẫn tính đủ số lượng nhưng giao diện phải **cảnh báo rõ chỉ có một miền lỗi** và không tuyên bố chịu được mất provider/tài khoản đó.
- **Pin bản:** pin một bản tối đa **30 ngày tuyệt đối** kể từ lúc pin; **không gia hạn**, pin lại cùng bản không đặt lại đồng hồ. Hết 30 ngày bản pin trở lại vòng đời thường/purge theo chính sách. Pin không phá sàn 2 bản hoàn chỉnh. **Purge/mã hóa lại thắng pin:** khi xoay mật khẩu két/khóa khôi phục/khóa bọc sao lưu, thu hồi thiết bị, hoặc đóng tài khoản kèm yêu cầu xóa sao lưu, bản pin bị hủy theo (purge hoặc mã hóa lại/bọc lại khóa mới và xác minh như bản thường); không giữ bản cũ mở được bằng mật khẩu/khóa cũ chỉ vì đang pin.
- **Tắt sao lưu:** cần reauth (§4.4); thông báo bảo mật (§11).
- **Đổi đích sao lưu:** cần **reauth** và **thông báo** email + push tới thiết bị tin cậy. Không xóa bản ở đích cũ cho tới khi đích mới có ≥1 bản hoàn chỉnh; chỉ coi đổi đích xong khi đích mới đạt sàn 2 bản theo miền lỗi ở trên. Trong lúc chờ đổi email, đổi đích sao lưu bị cấm (FR-02b).
- **Xoay mật khẩu/khóa, thu hồi thiết bị:** khi đổi mật khẩu két, xoay khóa khôi phục/khóa bọc sao lưu, thu hồi thiết bị có thể đã chạm bản sao lưu, hoặc đóng tài khoản kèm yêu cầu xóa sao lưu: bản cũ phải **purge hoặc mã hóa lại/bọc lại khóa mới và xác minh**; không giữ bản cũ mở được bằng mật khẩu/khóa cũ, **kể cả bản đang pin — pin bị hủy theo purge/mã hóa lại, không giữ lại bản cũ vì pin**. Xoay theo kế hoạch: tạo đủ sàn bản mới đã xác minh trước rồi mới purge bản cũ. Nghi ngờ lộ/thiết bị mất: purge/bọc lại ngay cả khi tạm thời dưới sàn, kèm cảnh báo rõ khoảng trống sàn.
- **Khôi phục/promote:** chỉ trên **máy chính mới**; mật khẩu két/khóa khôi phục đi đường riêng, không qua OTP/email đơn thuần.

**Đường truyền sao lưu [Đề xuất]:** sao lưu két đi **trực tiếp từ máy chính lên cloud cá nhân** bằng quyền OAuth do thiết bị giữ (Keychain/Keystore), không đi qua proxy của server trung gian. Lý do: két có thể 50–200 GB, đi qua proxy sẽ tạo chi phí băng thông lớn và đưa thêm một điểm lỗi vào đường sao lưu. Server chỉ dùng token của mình cho space và cho việc xóa sau khi đóng tài khoản (FR-15); API proxy không cho đọc/ghi đối tượng sao lưu (§4.4). Sao lưu dùng định dạng có danh mục (manifest) được xác thực và phiên bản tăng dần để phát hiện thiếu tệp hoặc bị quay lại bản cũ; giữ sàn bản hoàn chỉnh theo quy tắc trên để bản đang ghi dở không làm hỏng bản tốt trước đó.

## 9. Xóa, khôi phục và chuyển quyền

### 9.1. Trạng thái và ưu tiên [Đề xuất để triển khai nhất quán]

| Trạng thái | Hiệu lực |
|---|---|
| Draft / Invited | Space tạo nhưng chưa đủ hai người; theo hạn mức và thời hạn đã chọn. Cả hai đều tính suất owned (§10; code gộp `DraftOrInvited`). |
| Active | Đáp ứng các điều kiện truy cập. |
| Locked | Bị khóa bởi sự kiện bảo mật, vượt gói, mất cloud hoặc chính sách; nêu lý do cụ thể. |
| Delete pending local | Máy gửi chưa liên lạc được dịch vụ; không tuyên bố thiết bị kia đã bị khóa. Tính suất owned; `DeletePending` (gồm `DeletePendingLocal`/`DeletePendingProvider` trong code) có hạn tối đa 30 ngày + đường thoát kiểm toán (§10). |
| Delete pending provider | Dịch vụ đã chặn quyền; việc xóa ở cloud đang chờ. Tính suất owned; hạn tối đa 30 ngày + đường thoát kiểm toán, quá hạn vẫn khóa, không tuyên bố đã xóa, không tự mở lại/tự xóa dữ liệu (§10). |
| Transfer pending | Chủ cũ đã đóng tài khoản, đang chờ chuyển chủ (FR-15): chỉ xem, không thêm/xóa nội dung, không đổi cấu hình; tối đa 7 ngày. Chuyển tự nguyện không dùng trạng thái này. |
| Recovery hold | **Cửa sổ khôi phục 24 giờ** kể từ khi server ghi nhận yêu cầu xóa; hết 24 giờ không còn khôi phục được. Dữ liệu và nhật ký chưa xóa hoàn toàn trong lúc chờ xóa terminal. Tính quota 100% và suất owned; **trần trạng thái `RecoveryHold` tối đa 30 ngày** + đường thoát kiểm toán (§10) — trần 30 ngày là hạn xử lý trạng thái/xóa, **không kéo dài cửa sổ khôi phục 24 giờ**. |
| Deleted | Đã hoàn tất các bước xóa ứng dụng có thể xác nhận; không khẳng định xóa bản ngoài hệ thống hoặc toàn bộ sao lưu nhà cung cấp. Nhật ký space bị xóa cùng space, tombstone băm giữ 180 ngày và chứng cứ tối thiểu phía tài khoản bị ảnh hưởng giữ trong nhật ký tài khoản (§11). Thôi tính suất owned/joined khi Deleted hoàn tất. |

**Thứ tự ưu tiên khi nhiều trạng thái cùng áp dụng [Đề xuất]:** Deleted > Delete pending provider > Recovery hold > Locked (sự kiện bảo mật) > Transfer pending > Locked (mất cloud, vượt gói, chính sách) > Active > Draft/Invited. Trạng thái do server quyết định là nguồn sự thật duy nhất; mọi commit dùng CAS theo bộ fence (`epoch`, `policy_version`, `membership_version`, `manifest_version`) kỳ vọng (§4.4); lệch bất kỳ thành phần nào thì commit bị từ chối hoặc đưa vào cách ly, không trộn một phần vào trạng thái mới, để tránh hai thao tác đồng thời ghi đè nhau (ví dụ chủ xóa tệp trong lúc thành viên đang tải lên, thu hồi trong lúc chuyển chủ).

Quyền thu hồi, hết hạn, tạm khóa và xóa phải được kiểm tra lại khi kết nối; trạng thái xóa và giao dịch di chuyển có thể thử lại an toàn. Nếu cloud không xác nhận xóa, hiện “đang chờ xóa”, không hiện “đã xóa vĩnh viễn”.

### FR-14. Xóa và khôi phục

Chủ chọn từ lúc tạo xóa ngay hoặc khôi phục 24 giờ. Người được cấp quyền có thể xóa cho cả hai. Nếu có recovery hold, chủ có thể khôi phục kể cả khi người còn lại yêu cầu xóa; giao diện phải nói rõ trước xác nhận. Nhật ký giữ trong 24 giờ để khôi phục cùng space, sau đó xóa cùng space khi Deleted; tombstone băm giữ 180 ngày và chứng cứ tối thiểu phía tài khoản bị ảnh hưởng giữ trong nhật ký tài khoản của từng người (§11). Recovery hold và DeletePending tính quota 100%/suất owned, trần trạng thái tối đa 30 ngày + đường thoát kiểm toán (§10); trần 30 ngày không kéo dài cửa sổ khôi phục 24 giờ ở trên. Ảnh gốc trong két mỗi người không tự xóa.
**Mốc 24 giờ và trường hợp offline/provider lỗi [Đã thống nhất]:**
- 24 giờ tính theo **đồng hồ server, từ lúc server ghi nhận** yêu cầu xóa; không dùng đồng hồ máy.
- Máy đang offline: yêu cầu nằm chờ trên máy ở trạng thái Delete pending local, người dùng hủy được; UI không nói space đã bị xóa hay người kia đã bị chặn. Khi máy kết nối, server kiểm tra lại quyền và trạng thái (yêu cầu bị bỏ nếu space đã thay đổi theo cách khiến nó không còn hợp lệ, ví dụ người gửi đã bị thu hồi).
- Hết 24 giờ: space chuyển Delete pending provider và **không còn khôi phục được**, kể cả khi provider đang lỗi; việc xóa trên cloud được thử lại ở nền và chỉ báo “đã xóa” khi provider xác nhận (§9.1). Thời hạn khôi phục không bị kéo dài vì lỗi provider.

**Khôi phục sau khi thành viên yêu cầu xóa [Đã thống nhất]:**
- Space khôi phục **chỉ còn chủ**; thành viên không tự quay lại, chủ muốn thì mời lại theo FR-05 (xác minh khóa lại từ đầu). Khóa space được xoay khi khôi phục.
- Thông báo xóa/khôi phục/chuyển chủ mặc định **chỉ gửi thành viên hiện tại**. Cựu thành viên (người yêu cầu xóa) **chỉ** được thông báo space đã được chủ khôi phục khi có **nghĩa vụ an toàn/pháp lý cụ thể** gắn với việc kết thúc quan hệ (§11, AC-61); không có nghĩa vụ cụ thể thì không gửi. Khi gửi theo ngoại lệ đó, dùng ID thông báo một lần không chứa ID ổn định tái dùng được, payload tối thiểu chỉ loại sự kiện + ID một lần đó. Màn hình xác nhận xóa của thành viên nói trước khả năng chủ khôi phục và hệ quả không còn trong space (H5) — cảnh báo trước này không tự tạo nghĩa vụ gửi thông báo sau khôi phục.
- Xóa do hết hạn (FR-08) cũng dùng cơ chế xóa của space: nếu space chọn “khôi phục 24 giờ” thì có 24 giờ, chủ khôi phục thì space trở lại chỉ còn chủ, chưa gia hạn thì vẫn ở trạng thái hết hạn cho đến khi chủ gia hạn.
- Khi chủ tự xóa space rồi khôi phục trong 24 giờ, thành viên (nếu chưa rời) được khôi phục cùng, vì họ không yêu cầu xóa.

### FR-15. Chuyển chủ và xóa tài khoản

Khi xóa tài khoản, người dùng chọn xóa các space mình tạo hoặc chuyển chủ. Chuyển vai trò không cần người kia phê duyệt từng lần, nhưng người nhận phải đã kết nối và cấp quyền cloud thích hợp; không thể cưỡng chế truy cập cloud chưa được cấp quyền. Nếu không đủ điều kiện thì chưa chuyển. Xác định an toàn danh tính/khóa của chủ mới và xác minh sao chép dữ liệu; không xóa nguồn trước khi xác nhận chuyển thành công.

**Quy trình chuyển chủ [Đã thống nhất: cho 7 ngày kết nối khi chủ đóng tài khoản; chi tiết là Đề xuất]:**
- **Chép dữ liệu:** server trung gian (FR-11) chép ciphertext từ cloud của chủ cũ sang cloud chủ mới đã kết nối, kiểm tra toàn vẹn từng đối tượng, rồi mới đổi vai trò; chỉ sau đó mới xóa bản trên cloud chủ cũ. Không giải mã trên server. Khóa space đã có trên thiết bị chủ mới (là thành viên); không cần mã hóa lại nội dung. [Đề xuất] Sau khi chuyển, xoay khóa space cho nội dung mới.
- **Điều kiện cloud chủ mới:** đã kết nối provider mà server truy cập được (FR-11) hoặc cloud ứng dụng (gói trả phí), và đủ dung lượng trống ước tính. Quota ứng dụng vượt thì vẫn chuyển rồi khóa theo quy tắc 7 ngày bên dưới.
- **Chủ còn tài khoản (chuyển tự nguyện):** space vẫn Active và dùng bình thường; yêu cầu chuyển chờ đến khi thành viên kết nối cloud phù hợp rồi mới chép (lúc chép, tạm chặn thêm/xóa nội dung). Chủ cũ giữ quyền chủ và hủy yêu cầu được bất cứ lúc nào; không có hạn 7 ngày.
- **Chủ xóa tài khoản và thành viên chưa sẵn sàng:** tài khoản chủ vẫn đóng ngay (FR-15, R9). Space vào Transfer pending tối đa **7 ngày**; server giữ riêng token cloud của chủ cũ (như CloudDeletionTask) chỉ để chép dữ liệu. Thành viên được báo ngay qua app và email với hạn chót và hướng dẫn kết nối cloud. Trong 7 ngày, thành viên vẫn xem được nội dung theo chính sách space nhưng không thêm/xóa.
  - Chuyển xong trong hạn → thành viên thành chủ; token chủ cũ bị hủy sau khi xóa bản nguồn.
  - Hết 7 ngày chưa chuyển được (chưa kết nối, thiếu dung lượng, hoặc chủ cũ đã thu hồi quyền ứng dụng ở provider) → xóa space theo quy trình xóa sau khi đóng tài khoản (R9), không có khôi phục 24 giờ; báo cả thành viên và email của chủ cũ.
  - Màn hình xác nhận xóa tài khoản của chủ phải nêu thời hạn 7 ngày, việc giữ token cho mục đích chuyển và khả năng space bị xóa nếu thành viên không kịp.

Suất owned tính cho space nhận chuyển chủ **từ lúc chấp nhận**; chuyển chủ đang chờ thì **cả hai phía đều tính** suất, thôi tính khi chuyển chủ hoàn tất hoặc Deleted hoàn tất (§10). Nếu nhận chuyển chủ vượt suất/quota, không tự xóa/rời space: chặn tạo/nhận thêm space, khóa xử lý trong **7 ngày** và giữ nguyên dữ liệu; **sau 7 ngày vẫn vượt suất thì tiếp tục khóa** các thao tác làm tăng suất/ghi mới và giữ nguyên dữ liệu, không tự xóa, tới khi người dùng xử lý xong (nâng gói, rời, chuyển chủ hoặc xóa theo lựa chọn của họ); xem/xuất/xóa dữ liệu của mình vẫn được phép trong lúc khóa. Cách đếm quota/suất đã chốt ở §10 không chờ giá; giá/gói và bảo trì space bị khóa trên cloud ứng dụng thuộc O11/O12 để Smith quyết trước G6, không bịa giá tại đây.

Nếu space không chuyển được khi xóa tài khoản: trước xác nhận, liệt kê space sẽ bị xóa và nói rõ không thể khôi phục; sau xác nhận, tự yêu cầu xóa space ngay cùng tài khoản, không áp dụng 24 giờ. Nếu provider offline, khóa khi server nhận lệnh, giữ trạng thái yêu cầu xóa và chỉ báo hoàn tất khi xác nhận được theo chính sách. Nếu không thể xử lý xác thực/xóa an toàn, không được tuyên bố xóa hoàn tất.

**Đóng tài khoản và xóa cloud [Đã thống nhất: đóng ngay, xóa sau; chi tiết theo quyết định CTO-CLOSE-01]:**
- Tài khoản đóng **ngay** khi người dùng xác nhận: thu hồi phiên/thiết bị/push, chặn truy cập space, **không mở lại** được. Space đang chờ chuyển chủ: pending tối đa **7 ngày**, trong lúc chờ chỉ xem — không thêm/xóa/đổi; hết hạn thì xóa space, **không** recovery hold.
- Những gì chưa xóa xong trên cloud (space không chuyển được; sao lưu két nếu người dùng chọn xóa) chuyển thành tác vụ xóa nền. Xóa nền hoàn tất ≤ **30 ngày** kể từ `closed_at`, **không gia hạn** hạn xóa; thử lại có backoff, mỗi tệp có trạng thái chờ xóa/đã xóa (§9.1).
- **Thả email và hủy token là hai việc tách riêng:** token provider cần cho xóa được giữ dạng mã hóa, giới hạn **chỉ-xóa bằng allowlist thao tác ở token-broker** (không phải scope OAuth provider thu hẹp — không tuyên bố provider đã cấp scope chỉ-xóa; broker chỉ được gọi các thao tác xóa trong allowlist trên đúng đối tượng đã đăng ký), **tới khi xóa terminal** (provider xác nhận từng mục) hoặc tới khi có quyết định **legal hold** chuyển việc giữ token/email sang chế độ pháp lý; token không bị hủy chỉ vì chạm mốc 30 ngày khi xóa chưa terminal, nhưng quá 30 ngày chưa terminal là vi phạm hạn xóa phải leo thang và email vẫn không được thả. Khi xóa terminal: thu hồi/hủy token và xác minh.
- Email kết quả chỉ nói “đã xóa xong” khi **provider xác nhận từng mục**; nếu thất bại phải nêu rõ phần **chưa xóa** và cách người dùng tự xóa (ví dụ tự xóa thư mục của ứng dụng trên provider).
- **Cách ly email:** email bị cách ly **30 ngày** sau đóng và **chỉ được thả khi đồng thời đã hết cách ly và xóa đã terminal**; nếu có legal hold thì email giữ theo hold, không thả tự động. Sau khi thả, đăng ký lại là tài khoản **hoàn toàn mới**: ID mới, không nối quan hệ/lời mời cũ. Thông báo và lời mời phân giải theo **account ID**, không theo email tại thời điểm giao; khi đóng tài khoản, mọi thông báo/lời mời đang chờ của account ID đó bị **hủy**, tài khoản mới cùng email không nhận/không chấp nhận được chúng.
- **Thuê bao:** **không hứa** hủy/hoàn tiền; cảnh báo người dùng về quản lý thuê bao phía store. Giá/gói/hoàn thuộc Smith/pháp lý.
- Sao lưu két trên iCloud (chỉ thiết bị truy cập được, FR-11): ứng dụng xóa từ thiết bị trước khi đóng tài khoản nếu người dùng chọn xóa; nếu thiết bị không làm được, báo ngay trên màn hình xác nhận rằng người dùng phải tự xóa.
- Màn hình xác nhận xóa tài khoản và chính sách riêng tư phải nói rõ việc giữ token chỉ-xóa theo allowlist broker (không phải scope provider) tới terminal/legal hold và cách ly email 30 ngày chỉ thả khi hết cách ly và xóa terminal.

Khi xóa tài khoản, hỏi giữ hay yêu cầu xóa bản sao lưu cá nhân trên cloud; giải thích ảnh hưởng và khả năng thao tác phụ thuộc nhà cung cấp.

## 10. Gói, quota và thanh toán

### Quy định đã chọn

- **Đơn vị canonical là byte**; mọi so sánh quota thực hiện trên byte. Gói miễn phí: **5 GiB = 5.368.709.120 byte ciphertext sau đệm** trong các space mình sở hữu. UI hiển thị GiB, màn chi tiết hiển thị thêm số byte chính xác. Tính vào quota: ciphertext **sau đệm** của bản gốc, bản tối ưu, thumbnail, và phần dung lượng do thành viên thêm vào space. Không tính vào quota: két cá nhân, bản sao lưu két, dữ liệu relay, dữ liệu lưu tạm khi chuyển két (nhưng relay/lưu tạm chịu trần chống lạm dụng ở FR-02a). Buffer an toàn **2 GiB/thiết bị** chính là bộ đệm nội dung đã xem của FR-09a (mặc định 2 GiB, chỉnh/tắt được, xóa LRU và sau 7 ngày không xem, xóa khi mất quyền/chủ tắt bộ đệm/đăng xuất/thu hồi thiết bị), không phải buffer riêng hay hạn mức cộng thêm.
- **Đặt chỗ (reservation):** đặt chỗ **tính ngay** vào quota khi tạo, **TTL 24 giờ** kể từ lúc tạo (giờ server), không tự gia hạn ngầm; hủy hoặc hết hạn đặt chỗ thì giải phóng quota. Commit sau khi đặt chỗ hết hạn bị từ chối và phải đặt chỗ lại theo quota hiện tại. Commit lặp (retry/idempotent) **không tính đôi**.
- **Hạn mức phụ thành viên:** mỗi thành viên không phải chủ bị trần **≤25% quota của space** cho tổng ciphertext mình đóng góp + đặt chỗ đang giữ của mình (gói free 5 GiB ⇒ ≤1,25 GiB/thành viên). Chủ space không nâng trần này cho một thành viên bằng cấu hình thường; vượt trần thì chặn ghi mới của thành viên đó, không xóa dữ liệu đã có.
- **Cách ly epoch cũ:** ciphertext upload thuộc epoch cũ bị cách ly (§4.4) tính **100%** vào quota space trong suốt TTL cách ly ≤7 ngày; không đọc được bởi thành viên và chỉ promote sau mã hóa lại bằng DEK mới trên thiết bị tin cậy + xác minh.
- **Xóa:** chỉ giải phóng quota khi **provider xác nhận đã xóa** hoặc đối soát (reconciliation) xác nhận không còn đối tượng.
- **Recovery hold / DeletePending:** tính **100%** dung lượng tới khi xác nhận xóa xong; cả hai có **hạn tối đa 30 ngày**: trong hạn phải đi tới một đường thoát có kiểm toán — xóa terminal, khôi phục về Active bằng reauth của chủ, hoặc leo thang xử lý thủ công có ghi nhật ký kiểm toán (ai quyết, lý do, bằng chứng provider). Quá 30 ngày mà provider chưa xác nhận xóa thì space vẫn khóa, không tuyên bố đã xóa, không tự mở lại và không tự xóa dữ liệu; leo thang/kiểm toán tiếp tục tới khi terminal. Riêng `RecoveryHold`: 24 giờ là cửa sổ khôi phục (FR-14), 30 ngày là trần trạng thái để đi tới đường thoát kiểm toán/xóa terminal — hai mốc khác nhau, trần 30 ngày không cho khôi phục sau 24 giờ.
- **Bản sao di chuyển:** không tính trùng nếu cùng chủ, cùng space, **một lần chạy** di chuyển tại một thời điểm, đóng băng ghi trong lúc di chuyển, TTL **7 ngày**. Vẫn phải kiểm tra dung lượng trống của provider đích. Hết hạn hoặc thất bại: xóa bản sao di chuyển và tính lại quota. Tần suất di chuyển chưa đặt số trong bản này (không bịa số); giới hạn tần suất và kiểm thử âm chống lạm dụng giữ dung lượng phải chốt/kiểm chứng trước khi triển khai tính năng liên quan.
- **Provider không rõ dung lượng trống:** cloud cá nhân cho đặt chỗ theo quota ứng dụng + cảnh báo người dùng, **biết chắc thiếu** dung lượng thì chặn; cloud ứng dụng **fail-closed** (không rõ thì chặn ghi mới). Hiển thị quota ứng dụng và dung lượng nhà cung cấp như hai giới hạn độc lập.
- **Vượt quota:** **không tự xóa** dữ liệu. Chặn thao tác làm tăng dung lượng; vẫn cho xem, xóa, xuất và khôi phục.
- **Suất space gói free: owned 1, joined 3.** Owned tính suất khi space ở trạng thái Draft, Invited, Active, Locked, RecoveryHold, DeletePending, và space **nhận chuyển chủ từ lúc chấp nhận**; thôi tính khi Deleted hoàn tất hoặc chuyển chủ hoàn tất; chuyển chủ đang chờ **cả hai phía đều tính** suất. Code `DraftOrInvited` gộp Draft và Invited (cả hai tính suất owned); `DeletePending` tương ứng `DeletePendingLocal`/`DeletePendingProvider` trong code (đều tính suất owned tới khi Deleted hoàn tất). Joined tính suất **từ khi tiêu hao lời mời** (kể cả đang chờ xác nhận) và suốt thời gian là thành viên; lời mời chưa nhận không tính; thôi tính khi rời, bị thu hồi, hoặc space Deleted hoàn tất. Người được mời **tự rút** khỏi trạng thái chờ xác nhận được bất cứ lúc nào và suất joined **giải phóng ngay**; lời mời đã tiêu hao không dùng lại được.
- **Vượt suất:** **không tự xóa/rời** space. Chặn tạo/nhận thêm space. Khóa xử lý trong **7 ngày** và giữ nguyên dữ liệu; **sau 7 ngày vẫn vượt suất thì tiếp tục khóa** các thao tác làm tăng suất/ghi mới và giữ nguyên dữ liệu, không tự xóa, tới khi người dùng xử lý xong; xem/xuất/xóa dữ liệu của mình vẫn được phép trong lúc khóa.
- Trả phí: tăng dung lượng và có thể thêm space/quyền nâng cao; cloud ứng dụng là lựa chọn trả phí. **Giá, hạn mức gói trả phí, khu vực, chu kỳ và tính năng trả phí để Smith quyết trước G6 (O11/O12)**; cách đếm quota và suất ở trên đã chốt ngay, không chờ giá, và bản này không bịa giá.
- [Đề xuất] Quá hạn thanh toán hoặc downgrade: không âm thầm xóa; báo trạng thái, chặn thao tác vượt quota và có đường xử lý. Quy tắc cụ thể, hoàn tiền, thuế và tích hợp thanh toán phải chốt theo thị trường và chính sách cửa hàng trước khi công bố. Thuê bao số mua trong ứng dụng về nguyên tắc phải qua In-App Purchase/Google Play Billing; trạng thái gói được server xác minh từ biên nhận cửa hàng, đồng bộ giữa iOS và Android cho cùng tài khoản.

## 11. Lịch sử và thông báo

**Nhật ký space:** gồm tham gia/rời, thêm/xóa nội dung, thay đổi quyền, thu hồi, tạm khóa, yêu cầu xóa/khôi phục và chuyển chủ; không ghi từng lượt xem, không ghi tên tệp. **Chủ xem được 90 ngày; thành viên hiện tại chỉ xem được sự kiện từ `joined_at` của lần tham gia hiện tại trở đi, trong trần 90 ngày** — mỗi lần tham gia lại là một mốc `joined_at` mới; không xem lịch sử trước lần tham gia hiện tại, kể cả sự kiện trong khoảng gián đoạn giữa hai lần tham gia hay giai đoạn tham gia trước đó. **Thành viên cũ không xem được**, kể cả phần thời gian từng là thành viên. Xóa cùng space khi Deleted; recovery 24 giờ giữ nhật ký tới khi xóa hoàn tất. **Chứng cứ tối thiểu phía tài khoản bị ảnh hưởng** (chủ và thành viên tại thời điểm xóa) giữ trong nhật ký tài khoản của từng người: chỉ loại sự kiện, thời điểm, trạng thái xóa terminal/chưa terminal và tham chiếu HMAC một chiều — không tên space/tệp/thành viên, không ID space ổn định tái dùng được. Tombstone băm giữ 180 ngày; epoch/checkpoint giữ ≥365 ngày (§4.4). [Đề xuất] Nhật ký cần chống sửa/xóa không có quyền, hiển thị múi giờ và phân biệt sự kiện do hệ thống nhận với sự kiện ứng dụng không thể quan sát; không dùng log làm bằng chứng tuyệt đối về việc không có sao chép.

**Nhật ký tài khoản/bảo mật:** chỉ chủ tài khoản trên **thiết bị tin cậy**; phiên **OTP-only bị chặn**. Retention tối thiểu hóa theo trần sổ ở §4.4 (nhật ký bảo mật 365 ngày, trần 50.000); nếu luật yêu cầu khác, Smith/pháp lý quyết trước G6.

**Kênh thông báo theo loại sự kiện:**

| Loại sự kiện | Kênh |
|---|---|
| Bảo mật: thiết bị mới, đổi email, khôi phục, đóng tài khoản, thu hồi, ngắt cloud, tắt sao lưu | Email + push tới thiết bị tin cậy + nhật ký |
| Sao lưu thất bại | Push máy chính; thêm email khi **3 lần liên tục** thất bại hoặc **> 7 ngày** không có bản sao lưu mới |
| Mời, thành viên rời/bị thu hồi, đổi cấu hình, chụp màn hình | Push thành viên hiện tại + nhật ký; **không** email |
| Xóa/khôi phục space, chuyển chủ, sắp xóa do đóng tài khoản | Push + email + nhật ký, **chỉ thành viên hiện tại mặc định**; cựu thành viên chỉ theo ngoại lệ nghĩa vụ an toàn/pháp lý cụ thể + ID một lần ở dưới |
| Nội dung mới trong space | Push các thành viên còn lại, **tắt được theo từng space**; không email, không thông báo lượt xem |
| Chuyển két | Push hai máy; email khi hoàn tất hoặc hết hạn |

- Push TTL **24 giờ**. Tắt được thông báo nội dung mới; **không** tắt được email bảo mật cốt lõi.
- **Email bảo mật — retry:** tối đa **8 lần thử / 72 giờ**; claim **60 giây**; backoff bắt đầu **1 phút**, nhân đôi, trần **6 giờ**, jitter **±20%**. Hết tuổi: trạng thái Expired/dead-letter + cảnh báo bảo mật.
- **Riêng tư payload:** không tracking/pixel. Payload chỉ loại sự kiện + ID nội bộ; không ảnh, tên tệp, tên space, tên thành viên. Khi gửi thất bại, ghi trạng thái và thử lại theo chính sách trên; không tự coi người nhận đã đọc.
- **Người nhận:** không gửi thông báo của space cho thành viên cũ (đã rời/bị thu hồi), **trừ ngoại lệ kết thúc quan hệ**: cựu thành viên **chỉ** nhận thông báo khi có **nghĩa vụ an toàn hoặc pháp lý cụ thể** gắn với việc kết thúc quan hệ (ví dụ sắp xóa space do đóng tài khoản, chuyển chủ làm thay đổi trách nhiệm dữ liệu của họ, khôi phục space mà họ đã bị loại thành viên theo AC-61 khi việc khôi phục chạm dữ liệu/nghĩa vụ của họ); **các ví dụ này KHÔNG mặc định đủ điều kiện** — từng ca phải có nghĩa vụ cụ thể được ghi vào nhật ký quyết định (nghĩa vụ gì, căn cứ nào, ai quyết) trước khi gửi, không có nghĩa vụ cụ thể ghi được thì không gửi; tiêu chí đủ điều kiện chi tiết là residual cần bổ sung quyết định CTO (cto-decisions mục 16 #15), không tự suy từ ví dụ. Thông báo dùng **ID thông báo một lần, không chứa ID ổn định tái dùng được** của space/account/thành viên, không cho phép tương quan các thông báo hay dùng lại để truy cập; payload tối thiểu chỉ loại sự kiện + ID một lần đó.
- Thông báo/lời mời phân giải theo **account ID**; đóng tài khoản thì hủy mọi thông báo/lời mời đang chờ của account ID đó (FR-15).

## 12. Hiệu năng, trải nghiệm và khả dụng

- Mục tiêu hỗ trợ video 1–5 GB và máy tầm trung cũ; phiên bản tối thiểu tạm dùng **iOS 16+, Android 10 (API 29)+**, bổ sung ít nhất một máy Android thật tầm trung trước các spike cần phần cứng S4–S7; chốt ở G3 (O9).
- Mã hóa/giải mã theo luồng và bộ đệm giới hạn; không nạp toàn bộ video vào RAM. Hỗ trợ tua và phát khi dữ liệu cần thiết đã nhận và xác thực, khi nhà cung cấp và định dạng hỗ trợ.
- Cho chọn bản tối ưu khi mạng di động; thông báo chất lượng và dữ liệu mạng. Bản gốc vẫn giữ trong két; xem bản gốc trong space chỉ có nếu bản đó đã được đưa lên.
- Tải lên Wi-Fi mặc định, có thể cho phép dữ liệu di động; hỗ trợ khôi phục khi nền tảng/provider cho phép, kiểm tra lại tệp và session trước khi tiếp tục. Hủy không làm mất bản gốc.
- Tình trạng dễ hiểu: chờ Wi-Fi, đang mã hóa, tải lên, đã xác nhận, bị tạm dừng, hết dung lượng, cần kết nối lại, thất bại và thử lại. Không báo thành công nếu chưa kiểm tra hoàn tất.
- [Chưa chốt] Ngưỡng P50/P95 cho mở két, xem ảnh, thời gian khởi phát video, tua, tốc độ nhập, pin/nhiệt, độ tin cậy upload; xác định qua benchmark iOS/Android, mạng Wi-Fi/4G, nội dung và mức pin thực tế. Không đưa số đo chưa có bằng chứng thành cam kết.
- [Đề xuất] Thiết kế hỗ trợ Dynamic Type/font scaling, VoiceOver/TalkBack, tương phản và thông báo không dựa riêng vào màu sắc; kiểm thử che màn hình không vô tình làm nội dung không dùng được với công nghệ hỗ trợ.
- [Đề xuất] **Ảnh thu nhỏ của space:** không tải từng ảnh thu nhỏ qua một yêu cầu proxy/provider riêng (độ trễ mỗi lần gọi provider cao và tốn hạn mức API). Gom ảnh thu nhỏ đã mã hóa thành gói theo trang, lưu như một đối tượng, đưa vào bộ đệm (FR-09a); lưới ảnh hiển thị được sau một vài yêu cầu.
- [Đề xuất] **Kích thước phần mã hóa:** chọn để cân bằng giữa tua video (phần nhỏ) và chi phí xác thực/yêu cầu (phần lớn); range request luôn khớp ranh giới phần. Giá trị chốt theo đo đạc ở G3.
- [Đề xuất] **Proxy:** truyền theo luồng, không gom cả tệp vào bộ nhớ server; tái sử dụng kết nối đến provider; có cơ chế chống quá tải (backpressure); đặt ở nhiều vùng gần người dùng.
- [Đề xuất] **Két trên máy:** chỉ mục két (danh sách, kích thước, ảnh thu nhỏ) nằm trong cơ sở dữ liệu cục bộ được mã hóa để mở két và cuộn danh sách mà không giải mã từng tệp; ảnh thu nhỏ két lưu sẵn ở dạng mã hóa.

### 12.1. Độ tin cậy và vận hành [Đề xuất]

- **Server trung gian nằm trên đường dữ liệu của space:** server/proxy ngừng thì không xem được space. Proxy chạy nhiều instance/nhiều vùng và nhiều vùng khả dụng (AZ), có kiểm tra sức khỏe và tự thay thế; **replay cache theo thiết bị và bộ đếm byte hậu-thu-hồi 256 MiB/thiết bị/space là trạng thái dùng chung nguyên tử giữa mọi instance/vùng proxy (hoặc vé gắn một instance/vùng, instance khác từ chối vé đó); ngoài hai trạng thái đó proxy không lưu trạng thái nghiệp vụ khác** (§4.4). Khi dịch vụ gián đoạn: két vẫn dùng ngoại tuyến; space hiển thị “dịch vụ tạm gián đoạn”; **không** đổi trạng thái space, không xóa bộ đệm và không tính là thu hồi chỉ vì lỗi phía server. Có trang trạng thái dịch vụ.
- **Hạn mức API của provider tính theo cả dự án:** mọi lượt gọi Drive/OneDrive của toàn bộ người dùng đi qua một vài OAuth client của dịch vụ, nên có thể chạm hạn mức chung. Theo dõi mức dùng, lùi lại có jitter khi gặp 429/503, ưu tiên thao tác tương tác (xem) hơn tác vụ nền (đối soát, xóa), xin tăng hạn mức trước khi mở rộng người dùng (R16).
- **Sức khỏe token cloud:** theo dõi lỗi làm mới token; báo chủ kết nối lại sớm khi có dấu hiệu lỗi, trước khi space phải chuyển Locked.
- **Tải lên hai pha:** đặt chỗ quota → tải lên với tên tạm → kiểm tra kích thước/mã băm → ghi vào danh mục space (commit) → mới hiển thị cho người kia và thông báo. Lỗi ở bất kỳ bước nào không để lại tệp nửa vời hiển thị trong space. **Tác vụ đối soát** định kỳ so danh mục với provider: dọn tệp mồ côi sau thời gian chờ, đánh dấu tệp bị thiếu (người dùng xóa trực tiếp trên cloud) và giải phóng quota tương ứng.
- **Lưu trữ trên máy không hỏng khi bị ngắt:** ghi tệp theo kiểu tệp tạm rồi đổi tên nguyên tử; cơ sở dữ liệu cục bộ có nhật ký giao dịch; kiểm tra toàn vẹn khi khởi động; nâng cấp cấu trúc dữ liệu cục bộ có bước sao lưu trước và quay lại được. Ứng dụng bị tắt, hết pin hay hết bộ nhớ giữa chừng không làm mất két.
- **Tác vụ nền:** khóa idempotency cho mọi tác vụ; thử lại có lùi theo hàm mũ và jitter; tác vụ thất bại quá số lần chuyển vào hàng chờ lỗi có cảnh báo cho vận hành, không im lặng bỏ qua.
- **Sao lưu và phục hồi phía server:** cơ sở dữ liệu nghiệp vụ (tài khoản, thiết bị, thành viên, khóa đã bọc, trạng thái, danh mục) là dữ liệu sống còn — mất nó là mất quyền truy cập space dù ciphertext còn trên cloud. Sao lưu mã hóa, đa vùng khả dụng, diễn tập khôi phục định kỳ. **Mục tiêu đã chốt (CTO O10): RPO ≤ 15 phút, RTO ≤ 4 giờ** — sao lưu WAL liên tục phải đạt mục tiêu này ngay từ khi nối production, không hoãn tới G3; G3 chỉ đo P50/P95, đặt SLO và kiểm chứng đạt RPO/RTO đã chốt, không cam kết công khai trước G6.
- **Chỉ số theo dõi (SLI):** tỷ lệ mở space thành công, thời gian ra khung hình đầu, tỷ lệ lỗi proxy/provider, tỷ lệ tải lên thành công, tỷ lệ chuyển két thành công, tỷ lệ khôi phục sao lưu thành công, tuổi của tác vụ xóa/đối soát. Mục tiêu SLO đặt ở G3; cảnh báo theo SLO.

## 13. Yêu cầu thông báo lỗi

| Tình huống | Hành vi bắt buộc |
|---|---|
| Mật khẩu sai hoặc OTP hết hạn | Thông báo chung, cho thử lại; giới hạn lạm dụng phù hợp, không tiết lộ trạng thái nhạy cảm quá mức. |
| Quên mật khẩu, không còn khóa/thiết bị | Giải thích không thể giải mã; không bán lời hứa khôi phục bằng email. |
| Không đủ bộ nhớ máy/cloud/quota | Nêu giới hạn nào, dung lượng ước tính, cách giải phóng/nâng cấp/tối ưu; giữ bản gốc. |
| Mất mạng khi xem | Chờ tối đa 30 giây, ẩn/dừng nếu chưa xác minh được; kiểm tra quyền khi online lại. |
| Thiếu quyền/space hết hạn/bị khóa | Hiển thị lý do trong phạm vi phù hợp và hướng dẫn liên hệ chủ; không lộ nội dung. |
| Cloud ngắt quyền/mất tệp | Báo cloud hoặc tệp không khả dụng; chỉ tự chuyển cloud dự phòng theo sự đồng ý đã chọn. |
| Dữ liệu mã hóa lỗi/xác thực không đạt | Dừng, không phát phần chưa xác thực; báo tệp lỗi và cho kiểm tra bản sao hợp lệ. |
| Yêu cầu xóa chưa tới server | Giữ chờ gửi; không nói người khác đã bị khóa. |
| Đã khóa nhưng provider chưa xóa | Ghi chờ xóa, thử lại an toàn; không nói xóa vĩnh viễn đã hoàn thành. |
| Tải hoặc sao lưu bị ngắt | Giữ trạng thái; tự tiếp tục khi được nền tảng cho phép, kiểm tra tính toàn vẹn; cho hủy. |
| Thiết bị không xác định hỗ trợ chống chụp | Áp dụng lựa chọn của chủ; không khẳng định đã bảo vệ. |
| Dịch vụ hoặc provider gián đoạn/chạm hạn mức | Báo “tạm gián đoạn” hoặc “tạm chậm”; két vẫn dùng được; không nói dữ liệu bị mất hay quyền bị thu hồi. |
| Danh mục space không khớp (thiếu, cũ, bị tráo) | Báo lỗi toàn vẹn; không hiển thị phần không xác minh được; gợi ý thử lại và liên hệ hỗ trợ. |
| Cần xác thực lại cho thao tác nhạy cảm | Yêu cầu mật khẩu két/sinh trắc học trên thiết bị tin cậy; trên máy chưa tin cậy thì giải thích vì sao không làm được. |
| Ứng dụng dưới phiên bản tối thiểu | Yêu cầu cập nhật; không ghi dữ liệu mới bằng định dạng cũ. |

## 14. Đề xuất kiến trúc mức cao

1. **Ứng dụng di động:** UI, xác thực sinh trắc học, tệp, khóa thiết bị, metadata bảo vệ, tạo phiên, mã hóa, giải mã, watermark, phát media và quản lý upload.
2. **Dịch vụ ứng dụng:** tài khoản, OTP/passkey, đăng ký thiết bị, lời mời, chính sách/quyền, thuê bao/quota, trạng thái xóa, nhật ký và thông báo; không nhận khóa giải mã có thể đọc hoặc plaintext media.
3. **Lưu trữ và trung chuyển:** tách thành dịch vụ riêng khỏi dịch vụ nghiệp vụ — (a) *token broker* duy nhất được giải mã và dùng refresh token cloud (§4.4); (b) *proxy ciphertext* cho space; (c) *relay chuyển két* (FR-02a). Mỗi dịch vụ mở rộng, giới hạn tải và triển khai độc lập để lỗi hoặc tải cao của một phần không kéo sập phần khác. Adapter Google Drive/OneDrive/iCloud và cloud ứng dụng; năng lực hỗ trợ riêng cho từng provider; server trung gian (FR-11) giữ token cloud của chủ trong kho bí mật được mã hóa và proxy ciphertext có kiểm tra quyền; không đưa token cloud vào app của người khác; ghi rõ trách nhiệm lưu ciphertext, API metadata và băng thông.
4. **Quan sát:** đo lỗi, độ trễ, hiệu suất, quota và bảo mật không chứa nội dung/khóa. Tránh ghi email, link mời, token, nội dung hoặc tên tệp nhạy cảm vào log.
5. **Mở rộng:** tách nghiệp vụ quản lý quyền khỏi các tác vụ upload/xóa bất đồng bộ; idempotency, retry có backoff, giới hạn tải và cơ chế phục hồi trạng thái. Chi phí storage/egress/API/OTP/audit/DR và số người dùng cần mô hình riêng; chi phí relay cho chuyển két (FR-02a) thuộc MVP và do dịch vụ chịu, không tính vào quota space nhưng chịu trần gói theo két và trần phiên chống lạm dụng: dự toán băng thông và dung lượng lưu tạm (két trung bình/lớn, ví dụ 50–200 GB, giữ tối đa TTL lưu tạm 7 ngày + cửa sổ promote) theo tần suất đổi máy, tỷ lệ phải dùng relay và tỷ lệ dùng lưu tạm; TURN cho truyền nội dung space phát sinh sau MVP. Băng thông proxy ciphertext của server trung gian (FR-11) thuộc MVP và do dịch vụ chịu: dự toán theo số lượt xem, dung lượng video, tỷ lệ tua và tỷ lệ trúng bộ đệm (FR-09a), gồm cả gói miễn phí.

**Lựa chọn framework:** Flutter kết hợp native từng nền tảng là phương án cần đánh giá; chưa cam kết đến khi benchmark video, luồng khóa, bảo vệ màn hình, chạy nền và bảo trì chứng minh phù hợp. Tuyệt đối không tự tạo thư viện mật mã chỉ để dùng chung code.

### 14.1. Khả năng bảo trì [Đề xuất]

- **Phiên bản và tương thích:** API server có phiên bản và hỗ trợ ít nhất phiên bản ứng dụng liền trước. Server công bố phiên bản ứng dụng tối thiểu; khi có lỗi bảo mật hoặc đổi định dạng không tương thích thì buộc cập nhật kèm thông báo rõ, không làm hỏng dữ liệu đã có. Định dạng tệp mã hóa, danh mục, sao lưu và gói chuyển két đều có số phiên bản; bản mới đọc được bản cũ; di trú có kiểm thử và chạy được lại an toàn.
- **Adapter provider:** một giao diện chung cho mọi provider và một bảng năng lực theo provider (range request, hạn mức, kích thước tối đa, cách xóa). Kiểm thử hợp đồng tự động chạy định kỳ với tài khoản thử của từng provider để phát hiện sớm khi provider đổi API hoặc chính sách.
- **Lõi dùng chung:** logic định dạng, giao thức ghép cặp và máy trạng thái nên viết một lần dùng cho cả hai nền tảng (gọi thư viện mật mã đã kiểm toán), hoặc nếu viết hai bản thì bắt buộc dùng chung vector kiểm thử (§4.3). Chốt cùng lựa chọn framework ở G1/G2.
- **Cờ tính năng phía server:** relay, lưu tạm, bộ đệm, từng provider và từng chế độ truy cập có thể tắt nhanh theo khu vực khi có sự cố, không cần phát hành ứng dụng mới.
- **Mã lỗi ổn định:** danh mục mã lỗi dùng chung app–server, ánh xạ sang thông báo §13 bằng hai ngôn ngữ; log và hỗ trợ khách hàng dùng mã lỗi, không dùng nội dung nhạy cảm.
- **Truy vết:** mã truy vết xuyên suốt ứng dụng → server → proxy → provider, không chứa email, token, tên tệp hay nội dung.
- **Tham số tập trung:** mọi con số nghiệp vụ nằm trong bảng chỉ mục §14.2 và trỏ về nguồn mã CTO; cấu hình từ server trong giới hạn an toàn; mỗi lần đổi được ghi nhật ký thay đổi. Không rải hằng số trong mã và không tự đặt hằng số lệch §14.2/quyết định CTO.

### 14.2. Tham số vận hành — bảng chỉ mục nguồn chuẩn

Bảng này là **chỉ mục** các tham số vận hành: mỗi dòng ghi giá trị hiện hành và **nguồn mã CTO** (hoặc mục spec gốc) để tra cứu, không phải một nguồn sự thật thứ hai độc lập. Nguồn chuẩn của các số có mã CTO là [quyết định CTO 20/12/2026](../docs/process/cto-decisions-2026-12-20.md). **Quy tắc lệch: khi bảng này/spec lệch với quyết định CTO thì quyết định CTO thắng, và phải sửa cả hai trong cùng một PR** (kèm mã CTO trong mô tả PR); không sửa một phía rồi để phía kia lệch. Số ghi “chính sách đích” chưa được khẳng định là hành vi code hiện tại, đặc biệt làn khẩn cấp của sổ.

| Tham số | Giá trị | Trạng thái | Nguồn |
|---|---|---|---|
| Quota gói free | 5 GiB = 5.368.709.120 byte ciphertext sau đệm; đơn vị canonical byte; UI GiB + chi tiết byte | Đã chốt | CTO-QUOTA-01 (mục 3); §10 |
| Tính/không tính quota | Tính: bản gốc, bản tối ưu, thumbnail, phần thành viên thêm (sau đệm). Không tính: két, sao lưu két, relay, lưu tạm chuyển két | Đã chốt | CTO-QUOTA-01; §10 |
| Buffer bộ đệm FR-09a | Mặc định 2 GiB/thiết bị, chỉnh/tắt được, xóa LRU và sau 7 ngày không xem, xóa khi mất quyền/chủ tắt/đăng xuất/thu hồi thiết bị | Đã chốt | CTO-QUOTA-01; FR-09a |
| Trần phụ thành viên | ≤25% quota space (free ≤1,25 GiB/thành viên) gồm đóng góp + đặt chỗ; chủ không nâng bằng cấu hình thường | Đã chốt | CTO-QUOTA-01; §10 |
| Đặt chỗ quota | Tính ngay khi tạo, TTL 24 giờ giờ server, không tự gia hạn; commit quá hạn bị từ chối; commit lặp không tính đôi | Đã chốt | CTO-QUOTA-01; §10 |
| RecoveryHold/DeletePending | Tính quota 100%, suất owned, trần trạng thái tối đa 30 ngày + đường thoát kiểm toán; quá hạn vẫn khóa, không tuyên bố đã xóa/tự mở/tự xóa; riêng RecoveryHold cửa sổ khôi phục chỉ 24 giờ, trần 30 ngày không kéo dài cửa sổ khôi phục | Đã chốt | CTO-QUOTA-01, CTO-SLOT-01; §9.1, §10 |
| Bản sao di chuyển | Miễn tính trùng nếu cùng chủ/space, một lần chạy, đóng băng ghi, TTL 7 ngày; kiểm tra dung lượng đích; hết hạn/thất bại xóa bản sao và tính lại. Tần suất di chuyển chưa đặt số | Đã chốt điều kiện; tần suất còn mở | CTO-QUOTA-01; §10 |
| Provider không rõ dung lượng | Cloud cá nhân: đặt chỗ theo quota + cảnh báo, biết chắc thiếu thì chặn. Cloud ứng dụng: fail-closed | Đã chốt | CTO-QUOTA-01; §10 |
| Vượt quota | Không tự xóa; chặn tăng dung lượng; vẫn xem/xóa/xuất/khôi phục | Đã chốt | CTO-QUOTA-01; §10 |
| Suất free | Owned 1, joined 3; cách đếm trạng thái/tiêu hao lời mời/tự rút pending giải phóng ngay ở §10; vượt suất khóa xử lý 7 ngày, sau đó vẫn khóa giữ dữ liệu, không tự xóa | Đã chốt | CTO-SLOT-01 (mục 12); §10 |
| Lease xem | 5 phút, làm mới khi còn 50%, giờ server; dung sai đồng hồ máy ±2 phút chỉ hiển thị/cảnh báo | Đã chốt chính sách; kiểm chứng G1 (S10) | CTO-G0-01, CTO-BS2-01; FR-08, O8 |
| Vé truy cập | ≤90 giây, một lần dùng, ≤64 MiB/vé, gắn space/đối tượng/thao tác/khoảng byte/thiết bị/epoch/policy; vé đọc không ghi/xóa | Đã chốt chính sách; định dạng ADR G1 | CTO-BS2-01 (mục 14); §4.4 |
| Trần vé | 4 outstanding/thiết bị/space mọi thao tác + 20/tài khoản + cấp ≤60/phút/tài khoản; prefetch chỉ đối tượng đang xem + đoạn kế tiếp | Đã chốt chính sách; kiểm chứng G1/G4 | CTO-BS2-01; §4.4 |
| Độ trễ thu hồi | Chặn cấp vé/lease mới ngay; vé đọc cũ ≤90 giây, byte hậu-thu-hồi ≤256 MiB/thiết bị/space, phiên khóa ≤5 phút; cấm quảng bá tức thời; vé đọc không kiểm thu hồi online từng request | Đã chốt chính sách | CTO-BS2-01; §4.1, §4.4, AC-37 |
| Vé phá hủy + fence commit | Vé xóa/ghi đè kiểm online epoch/policy/membership/manifest hoặc CAS manifest, fail-closed; mọi commit CAS fence (`epoch`, `policy_version`, `membership_version`, `manifest_version`) | Đã chốt chính sách; kiểm chứng G1/G4 | CTO-BS2-01; §4.4, §9.1 |
| Cách ly epoch cũ | TTL ≤7 ngày, quota 100%, không đọc được; promote chỉ sau mã hóa lại DEK mới trên thiết bị tin cậy + xác minh + fence hiện tại | Đã chốt chính sách | CTO-BS2-01, CTO-QUOTA-01; §4.4 |
| Proof-of-possession | Canonical payload ràng buộc ticket ID/method/space/object/range/body hash/audience/thời điểm+challenge; replay cache theo thiết bị tới khi vé hết hạn; replay cache + bộ đếm byte hậu-thu-hồi 256 MiB là trạng thái dùng chung nguyên tử giữa mọi instance/vùng proxy (hoặc vé gắn một instance/vùng), ngoài ra proxy không lưu trạng thái nghiệp vụ khác | Đã chốt chính sách; khóa/format G1/G2 | CTO-BS2-01; §4.4 |
| Reauth | 5 phút, một lần, gắn account+device+operation+target, không batch nhiều đích; OTP không đủ; mất email cũ sinh trắc không đủ. Ma trận đầy đủ G1, tạm 9 thao tác chỉ máy chính fail-closed | Đã chốt số; ma trận còn mở G1 | CTO-AUTH-01 (mục 4); §4.4 |
| OTP | 10 phút, 5 lần thử, gửi lại 60 giây; trần độc lập email ≤5, tài khoản ≤5, thiết bị ≤5, IP ≤20 challenge/giờ; challenge mới hủy cũ; assertion sau OTP ≤10 phút; pepper/entropy G2 | Đã chốt số; B-S3 G2 | CTO-AUTH-01; §4.4 |
| Assertion provider / grant | Assertion ≤15 phút ràng buộc account+device+operation+target+audience+nonce một lần; grant ≤5 phút cùng ràng buộc, một lần, kế thừa reauth | Đã chốt | CTO-AUTH-01; §4.4 |
| Chờ xác nhận thành viên | Tối đa 72 giờ từ tiêu hao lời mời | Đã chốt | CTO-AUTH-01, CTO-SLOT-01; FR-05 |
| Đổi email còn cũ | OTP hai phía + reauth, hiệu lực ngay | Đã chốt | CTO-EMAIL-01 (mục 5); FR-02b, AC-46 |
| Đổi email mất cũ | Thiết bị tin cậy + mật khẩu két (sinh trắc không đủ) hoặc khóa khôi phục + OTP mới; chờ 72 giờ; chặn theo thiết bị/phiên khởi tạo + toàn tài khoản mời/passkey/mật khẩu két/đích sao lưu; phòng thủ thiết bị khác/email cũ; upload chỉ space không thành viên từ máy chính; cooldown 24 giờ, trần 3/30 ngày; sau đổi thu hồi phiên email cũ, giữ passkey/thiết bị/khóa/gói theo account ID | Đã chốt | CTO-EMAIL-01; FR-02b, AC-47 |
| Thêm thiết bị | Chỉ máy chính + reauth hoặc khôi phục; đối chiếu fingerprint + nền tảng; pending 15 phút một lần; ≤3 lần/24 giờ, cảnh báo khi 2; trần 10 thiết bị tin cậy; tạo space chỉ máy chính; thiết bị phụ không tạo/thu hồi/xác nhận thành viên | Đã chốt | CTO-DEVICE-01 (mục 6); FR-02, FR-04, FR-06 |
| Sao lưu két | Sàn 2 bản hoàn chỉnh, cấu hình 2–5 mặc định 2 + 1 đang ghi; miền lỗi độc lập + cảnh báo một miền; pin tuyệt đối ≤30 ngày không gia hạn; đổi đích reauth + thông báo, xong khi đích mới đạt sàn 2; purge/mã hóa lại khi xoay mật khẩu/khóa/thu hồi thiết bị; khôi phục chỉ máy chính mới; kiểm tra hằng ngày khi Wi-Fi + sạc, không hứa nền đúng giờ | Đã chốt | CTO-BACKUP-01 (mục 7); FR-13 |
| Chuyển két | Ghép cặp 15 phút một lần; relay ≤24 giờ, ≤3 phiên/24 giờ; trần gói = ciphertext két khai báo +5% +16 MiB; lưu tạm TTL 7 ngày từ tải xong, một phiên, không gia hạn, ≤3/30 ngày; promote khởi tạo trong 7 ngày ReceivedVerified, chậm nhất 24 giờ trước mốc hết, xác thực tươi mật khẩu/sinh trắc + thông báo nguồn + cửa sổ hủy 24 giờ trước hiệu lực; tổng 7+7 ngày; không tính quota nhưng trần chống lạm dụng; nguồn mất/thu hồi đích nhận trong TTL, đích mất/thu hồi hủy/xóa | Đã chốt | CTO-TRANSFER-01 (mục 8); FR-02a, AC-34, AC-35 |
| Đóng tài khoản | Đóng ngay, không mở lại; chuyển quyền chờ ≤7 ngày chỉ xem, hết hạn xóa không recovery hold; xóa nền ≤30 ngày không gia hạn; tách thả email khỏi hủy token (token chỉ-xóa theo allowlist broker, không phải scope provider, tới terminal/legal hold); email cách ly 30 ngày chỉ thả khi hết cách ly VÀ xóa terminal; hủy thông báo/lời mời theo account ID; không hứa hủy/hoàn thuê bao | Đã chốt; pháp lý retention trước G6 | CTO-CLOSE-01 (mục 9); FR-15 |
| Nhật ký | Space: chủ 90 ngày, thành viên hiện tại từ `joined_at` của lần tham gia hiện tại (tham gia lại = mốc mới, không xem khoảng gián đoạn/trước lần tham gia hiện tại), cựu thành viên không xem; tài khoản chỉ thiết bị tin cậy, OTP-only chặn; space Deleted xóa nhật ký + tombstone 180 ngày + chứng cứ tối thiểu HMAC phía tài khoản bị ảnh hưởng; epoch/checkpoint ≥365 ngày | Đã chốt; pháp lý trước G6 | CTO-LOG-01 (mục 13), CTO-LEDGER-01; §11 |
| Trần sổ | Operation 200.000/account, 200.000/space; directive 50.000; nhật ký space 90 ngày/50.000; bảo mật 365 ngày/50.000; giao thông báo terminal 90 ngày; tombstone 180 ngày; trần byte 4 KiB operation/bảo mật, 2 KiB space/directive | Đã chốt chính sách đích | CTO-LEDGER-01 (mục 10); §4.4 |
| Hạn mức phụ + checkpoint sổ | Tác nhân ≤10%/sổ, loại sự kiện thường ≤25% ngoài làn khẩn cấp; cảnh báo 80% + checkpoint/compaction/archival, chỉ giải phóng sau xác minh chuỗi; purge hằng ngày chỉ nhật ký/giao terminal/tombstone | Đã chốt chính sách đích | CTO-LEDGER-01; §4.4 |
| Làn khẩn cấp sổ | 5% cho thu hồi/xóa/đóng/wipe/hủy đổi email/sự kiện bảo mật. CẢNH BÁO: code hiện tại KHÔNG hỗ trợ làn khẩn cấp, đầy chặn mọi ghi kể cả khẩn cấp; chưa nối production tới khi triển khai + kiểm chứng code thật | Chính sách đích; code còn mở | CTO-LEDGER-01; §4.4 |
| Thông báo | Kênh theo §11; push TTL 24 giờ; email bảo mật retry 8 lần/72 giờ, claim 60 giây, backoff 1 phút nhân đôi trần 6 giờ jitter ±20%, Expired/dead-letter + cảnh báo; payload tối thiểu không tracking; cựu thành viên chỉ nghĩa vụ an toàn/pháp lý cụ thể + ID một lần | Đã chốt | CTO-NOTIFY-01 (mục 11); §11 |
| Môi trường/domain | Beta giả = staging một VPS được; beta thật = production tách compartment + host/kernel riêng trước mở, không waiver; cổng phát hiện dữ liệu thật trong staging; domain `duetvault.nttung.dev`, cookie `__Host-` host-only Secure Path=/ cấm Domain, RP ID đúng host production, staging RP ID `staging-app.duetvault.nttung.dev`, sender production `mail.duetvault.nttung.dev`/staging `staging-mail.duetvault.nttung.dev` SPF/DKIM/DMARC strict `aspf=s; adkim=s` (policy `p=` DMARC chưa chốt, bổ sung quarantine/reject +pct trước beta thật, CTO quyết sau), CAA/DNSSEC/registrar lock+MFA, gỡ DNS trước thả IP | Đã chốt trừ DMARC `p=` còn mở; mua domain/thương hiệu Smith | CTO-INFRA-01 (mục 2); §4.4 |
| TLS đường truyền | Mức tối thiểu chưa chốt (ứng viên chỉ TLS 1.3 hoặc TLS 1.2+); trong lúc chờ không dưới TLS 1.2, ưu tiên TLS 1.3 + X25519MLKEM768 nơi hỗ trợ, ghim khóa có pin dự phòng; chốt kèm tương thích provider/thiết bị G1 + thẩm định G2 | Chưa chốt | CTO-SYNC-01 điểm 4; §4.3a, §4.4 |
| Thuật toán ký tách ba chỗ | Ký manifest/gói: Ed25519 đề xuất G2. Ký vé: Ed25519/PASETO ứng viên ADR G1. Khóa thiết bị/PoP: P-256 ứng viên G1/G2. ADR-0006 giữ Đề xuất, không khóa crypto | Đề xuất/ứng viên | CTO-BS2-01; §4.3a, §4.4 |
| Chờ mất mạng lúc xem | 30 giây | Đã thống nhất | FR-09 |
| Khôi phục sau xóa space/tệp | 24 giờ theo giờ server từ lúc server ghi nhận | Đã thống nhất | FR-14 |
| Lời mời | 72 giờ, 1 lần; 1 lời mời hiệu lực mỗi space | Đã thống nhất | FR-05 |
| Hệ điều hành tối thiểu | iOS 16+, Android 10 (API 29)+; thêm máy Android thật tầm trung trước S4–S7; chốt G3 | Tạm dùng | CTO-G0-01; O9 |
| RPO / RTO dữ liệu server | ≤15 phút / ≤4 giờ; P50/P95 và SLO đo G3, không cam kết công khai trước G6 | Đã chốt mục tiêu; SLO G3 | CTO-G0-01; §12.1, O10 |
| Giá/gói O11/O12 | Không ghi giá tại đây; Smith quyết trước G6. Cách đếm quota/suất đã chốt không chờ giá | Để Smith | CTO-OWNER-01 (mục 15); §10, §18.1 |

## 15. Nghiệp vụ tham khảo: hành trình chính

### H1 — Tạo két và nhập video

Người dùng xác nhận email → tạo két và phương án khôi phục → có thể bỏ qua sao lưu hoặc thiết lập → chọn video → hệ thống kiểm tra dung lượng/loại tệp → mã hóa → xác nhận kiểm tra hoàn tất → hiển thị trong két → người dùng tự chọn có yêu cầu xóa bản gốc thư viện. Nếu lỗi, giữ bản gốc và hiển thị lỗi theo tệp.

### H2 — Tạo space và mời

Chủ chọn cloud, quyền và thời hạn → xác nhận giới hạn sao chép và phí nếu có → tạo space → gửi mã/link mời → người nhận xác thực → hai bên xác minh danh tính khóa → chủ cấp quyền → thành viên mở space bằng xác thực. Trước quyền xem không cấp khóa cho người chưa được xác minh.

### H3 — Chia sẻ video lớn (1–5 GB)

Chủ chọn video → hiển thị dung lượng mã hóa ước tính + bản tối ưu và quota thực → nếu thiếu, đề nghị xóa bớt/nâng cấp/tối ưu → loại bỏ vị trí của bản chia sẻ → mã hóa và upload theo Wi-Fi → xác nhận lưu thành công → thông báo thành viên. Nếu mạng ngắt, lưu trạng thái và tiếp tục khi có thể. Gói miễn phí không đảm bảo video plaintext đúng 5 GB sẽ vừa quota 5 GiB ciphertext sau đệm.

### H4 — Người xem chụp màn hình

Ứng dụng áp dụng bảo vệ trên thiết bị. Nếu **thực sự nhận được** tín hiệu chụp/ghi hợp lệ trong màn hình nhạy cảm, ẩn nội dung, tạm khóa thành viên trong space đó, ghi sự kiện và thông báo chủ; chủ kiểm tra rồi mở lại. Với ảnh chụp màn hình trên iOS, tín hiệu đến sau khi ảnh đã được lưu (FR-10). Không hứa có thể nhận biết thao tác đã bị chặn hoặc mọi loại quay/chụp.

### H5 — Thành viên xóa space

Nếu chủ đã cấp quyền xóa, thành viên thấy cảnh báo về bản gốc và chế độ khôi phục; xác nhận → ứng dụng gửi yêu cầu → server xác nhận thì ngừng quyền → xóa ngay hoặc giữ 24 giờ theo cấu hình → trạng thái cloud phản ánh xác nhận thực tế. Chủ có thể khôi phục trong 24 giờ dù thành viên yêu cầu xóa; khi đó space trở lại chỉ còn chủ, thành viên không tự quay lại; thông báo khôi phục mặc định chỉ gửi thành viên hiện tại, cựu thành viên chỉ nhận khi có nghĩa vụ an toàn/pháp lý cụ thể bằng ID một lần không ổn định (§11, AC-61). Màn hình xác nhận của thành viên nói trước khả năng chủ khôi phục và hệ quả không còn trong space.

### H6 — Đổi máy hoặc mất máy

Đăng nhập email trên máy mới → không cấp khóa chỉ dựa vào OTP → xác nhận qua thiết bị tin cậy hoặc khóa khôi phục → nếu muốn dùng két trên máy này, đặt làm máy chính (FR-02a): khôi phục két từ bản sao lưu hoặc chuyển trực tiếp từ máy cũ nếu máy cũ còn hoạt động → máy cũ bị hạ vai trò. Nếu chỉ cần xem space, máy mới có thể là thiết bị tin cậy phụ mà không nhận két. Với space của người khác, có thể nhờ chủ xác minh và cấp lại quyền nếu chủ còn khóa và dữ liệu. Nếu không đủ khóa/dữ liệu, hiển thị giới hạn và hướng xử lý, không tự hứa khôi phục.

## 16. Mô hình dữ liệu logic

| Đối tượng | Thuộc tính chính | Bảo vệ và quan hệ |
|---|---|---|
| Account | ID, email, trạng thái, gói, cách ly email sau đóng | Định danh và metadata dịch vụ; không lưu khóa plaintext. Thông báo/lời mời phân giải theo account ID; email cách ly 30 ngày chỉ thả khi hết cách ly và xóa terminal (FR-15). |
| CloudDeletionTask | ID, tham chiếu token cloud (chỉ-xóa theo allowlist broker, không phải scope provider), email liên hệ/cách ly, danh sách đối tượng cần xóa, trạng thái từng đối tượng, hạn xóa 30 ngày, trạng thái terminal/legal hold | Tách khỏi tài khoản đã đóng; token mã hóa như StorageConnection, giữ tới xóa terminal hoặc legal hold, không hủy chỉ vì chạm 30 ngày; thả email tách khỏi hủy token, chỉ khi hết cách ly 30 ngày và xóa terminal. |
| Device | ID, khóa công khai/fingerprint, nền tảng, trạng thái tin cậy/máy chính, pending thêm thiết bị 15 phút một lần, thời gian | Thêm chỉ máy chính + reauth hoặc khôi phục, đối chiếu fingerprint/nền tảng, trần 10 thiết bị và 3 lần thêm/24 giờ; thu hồi thiết bị. |
| Vault | ID, cấu hình khóa bọc, trạng thái backup | Mỗi người có két; cấu trúc và metadata nhạy cảm bảo vệ. |
| VaultItem | ID, loại, dung lượng, vị trí bản mã hóa | Bản gốc trong két, thuộc người thêm. |
| Space | ID, chủ, provider, trạng thái, chính sách truy cập/xóa, hạn, mốc đếm hạn (tham gia/tạo), watermark, epoch khóa hiện tại, `policy_version`, `membership_version`, `manifest_version` | Tối đa 2 thành viên MVP; mọi commit CAS theo fence bốn thành phần (§4.4); suất/quota theo trạng thái (§10). |
| Membership | Account/device, vai trò, quyền, trạng thái (gồm chờ xác nhận tối đa 72 giờ, tự rút pending), `joined_at`, mã watermark riêng theo space | Liên kết lời mời, khóa bọc và quyền theo phiên bản; suất joined tính từ tiêu hao lời mời, nhật ký thành viên chỉ từ `joined_at` của lần tham gia hiện tại (tham gia lại = mốc `joined_at` mới, không xem khoảng gián đoạn hay trước lần tham gia hiện tại). |
| SpaceItem | ID, người thêm, bản mã hóa, bản tối ưu, kích thước sau đệm, epoch khóa, phiên bản định dạng | Độc lập VaultItem; không lưu tên/vị trí plaintext nếu không cần thiết. |
| SpaceManifest | Space, phiên bản, danh sách tệp + mã băm, chữ ký thiết bị người thay đổi | Máy khách xác minh và nhớ phiên bản cao nhất đã thấy (§4.3); server chỉ lưu, không ký thay. |
| StorageConnection | Chủ kết nối, provider, phạm vi OAuth, trạng thái/quyền | Refresh token chỉ ở server, mã hóa bằng KMS/HSM, không ghi log, không gửi đến thiết bị khác; thu hồi khi chủ ngắt kết nối. |
| RecoveryBackup | Loại, phiên bản, thời điểm, trạng thái, miền lỗi, pin tuyệt đối ≤30 ngày | Dữ liệu mã hóa; sàn 2 bản hoàn chỉnh cấu hình 2–5 mặc định 2 + 1 đang ghi; không xem là khóa khôi phục. |
| AuditEvent | Space/account, loại, người thực hiện, thời điểm, trạng thái, tham chiếu HMAC chứng cứ tối thiểu khi space xóa | Không ghi từng lượt xem/tên tệp; nhật ký space chủ 90 ngày, thành viên hiện tại từ `joined_at` của lần tham gia hiện tại, cựu thành viên không xem; xóa cùng space, chứng cứ tối thiểu phía tài khoản bị ảnh hưởng (§11). |
| Job | ID idempotency, loại upload/xóa/chuyển, trạng thái, retry | Cho phép phục hồi an toàn; không xác nhận sai thành công. |
| VaultTransfer | ID, tài khoản, máy nguồn, máy đích, kênh (cục bộ/relay/lưu tạm), dung lượng ciphertext két khai báo, trần gói (+5% +16 MiB), tiến trình, TTL lưu tạm 7 ngày từ tải xong, mốc ReceivedVerified/promote/cửa sổ hủy 24 giờ, trạng thái nguồn/đích mất-thu hồi | Không chứa khóa hay tên tệp; ciphertext lưu tạm gắn với bản ghi này và bị xóa theo vòng đời của nó; tổng cửa sổ đích tối đa 7+7 ngày (FR-02a). |
| Ticket/Lease | ID vé, space, đối tượng, thao tác, khoảng byte ≤64 MiB, thiết bị, epoch, policy, hạn ≤90 giây một lần dùng; lease 5 phút refresh 50%; byte hậu-thu-hồi đã phục vụ | Trần 4/thiết bị/space + 20/tài khoản + cấp 60/phút/tài khoản; PoP canonical payload + replay cache theo thiết bị; vé đọc không kiểm thu hồi online, vé phá hủy kiểm online/CAS (§4.4). |
| OperationLedger / Tombstone | Account/space, loại sự kiện, tác nhân, hash-chain checkpoint, trần bản ghi/byte, tombstone HMAC khóa riêng 180 ngày, epoch/checkpoint ≥365 ngày | Chính sách đích §4.4; code hiện tại chưa hỗ trợ làn khẩn cấp, đầy chặn mọi ghi, chưa nối production. |
| NotificationDelivery | Account ID, loại sự kiện, kênh, ID nội bộ hoặc ID một lần cho cựu thành viên, trạng thái retry/dead-letter | Push TTL 24 giờ; email bảo mật 8 lần/72 giờ claim 60 giây backoff 1 phút nhân đôi trần 6 giờ jitter ±20%; payload tối thiểu không tracking (§11). |

## 17. Tiêu chí nghiệm thu trọng yếu

| ID | Kịch bản | Kết quả chấp nhận |
|---|---|---|
| AC-01 | Nhập tệp rồi lỗi giữa chừng | Bản gốc còn nguyên; không ghi thành công giả; dọn hoặc khôi phục tệp tạm an toàn. |
| AC-02 | OTP đúng trên máy lạ không có khóa | Đăng nhập có thể thành công, nhưng không xem được két/space cho tới khi xác minh hoặc khôi phục khóa hợp lệ. |
| AC-03 | Quên mật khẩu, còn thiết bị sinh trắc học tin cậy | Sau xác thực bảo vệ khóa, đặt mật khẩu mới và mở dữ liệu; không cần tải lại plaintext lên server. |
| AC-04 | Mời nhầm tài khoản/khóa | Không cấp khóa trước khi chủ xác minh và xác nhận; mã/link bị hủy hoặc hết hạn không dùng được. |
| AC-05 | Xóa ảnh gốc sau khi chia sẻ | Bản space vẫn tồn tại; UI giải thích đây là bản độc lập. |
| AC-06 | Thêm ảnh có tọa độ GPS | Bản space không còn metadata vị trí đã được hỗ trợ kiểm thử; bản gốc két giữ nguyên. |
| AC-07 | Mất mạng đang xem | Không quá 30 giây tiếp tục theo chính sách; sau đó dừng/ẩn; khi online lại xác minh trước tiếp tục. |
| AC-08 | Phát hiện sự kiện chụp khi đang xem | Dừng/ẩn, thông báo và tạm khóa; chủ mới có thể mở lại. Test ghi rõ thiết bị nào sự kiện thực sự quan sát được. |
| AC-09 | Thiết bị không xác định bảo vệ | Thực thi đúng cấu hình chủ: chặn hoặc cảnh báo trước xem; không đánh dấu an toàn sai. |
| AC-10 | Thành viên được cấp quyền xóa space | Không còn truy cập khi server xác nhận; 24 giờ khôi phục nếu đã thiết lập; UI cảnh báo chủ có thể khôi phục. |
| AC-11 | Xóa khi server/provider offline | Phân biệt chưa gửi, đã khóa/chờ provider và hoàn tất; không khai báo đã xóa trên cloud khi chưa xác nhận. |
| AC-12 | 5 GiB quota gần đầy | Quota byte canonical 5 GiB = 5.368.709.120 byte ciphertext sau đệm gồm bản gốc/bản tối ưu/thumbnail/phần thành viên thêm; đặt chỗ tính ngay TTL 24 giờ, commit quá hạn bị từ chối, commit lặp không tính đôi, trần phụ thành viên ≤25% (≤1,25 GiB free); không upload vượt quota; đưa lựa chọn xử lý và không mất bản gốc. |
| AC-13 | Upload video bị ngắt | Trạng thái còn chính xác; tiếp tục khi nền tảng hỗ trợ, hoặc báo cần thao tác; kiểm tra toàn vẹn trước thành công. |
| AC-14 | Đổi provider khi nguồn không còn đọc được | Không công bố chuyển thành công; báo thiếu nguồn và khôi phục phần khả dụng. |
| AC-15 | Chuyển chủ vượt gói | Khóa space, báo 7 ngày, hết hạn vẫn khóa và không tự xóa dữ liệu. |
| AC-16 | Xóa tài khoản có space không thể chuyển | Liệt kê trước khi xác nhận; sau xác nhận yêu cầu xóa ngay không khôi phục; không báo hoàn tất cloud nếu provider chưa xác nhận. |
| AC-17 | Xóa space có khôi phục | Nhật ký và dữ liệu ở trạng thái khôi phục tối đa 24 giờ, sau đó xử lý xóa; cả hai xem được lịch sử khi còn quyền. |
| AC-18 | Người miễn phí và paid fallback | Không âm thầm ghi lên cloud ứng dụng hoặc tự nâng cấp; giải thích lựa chọn và điều kiện trả phí. |
| AC-19 | Dữ liệu mã hóa bị sửa/cắt cụt | Không phát nội dung chưa xác thực; lỗi được nhận diện, không ghi plaintext/token vào log. |
| AC-20 | App switcher, thông báo và watermark | Nội dung nhạy cảm không lộ qua preview/push theo các trường hợp kiểm thử; watermark theo cấu hình chủ. |
| AC-21 | Chế độ Cùng online, một bên thoát/mất mạng | Theo biến thể (i)/(ii)/(iii) đã chọn, nội dung ngừng/ẩn trong thời gian chính sách; với (iii), không xem được khi chủ chưa chấp thuận phiên. |
| AC-22 | Space theo thời hạn đến hạn | Thành viên mất quyền khi server xác nhận hết hạn; thực hiện đúng hành vi hết hạn đã cấu hình (chờ chủ gia hạn hoặc xóa); với chế độ đếm từ lúc tạo, lời mời hiển thị thời hạn còn lại; với chế độ mặc định, thời hạn bắt đầu từ lúc thành viên được cấp quyền. |
| AC-23 | Thu hồi thành viên rồi thêm nội dung mới | Thiết bị bị thu hồi không giải mã được nội dung thêm sau thu hồi (khóa đã xoay); UI không tuyên bố đã thu hồi nội dung cũ. |
| AC-24 | Người miễn phí nhận lời mời thứ 4 | Được báo trước khi chấp nhận; không tham gia vượt hạn mức; lời mời không bị tiêu hao. |
| AC-25 | Thêm/đổi sinh trắc học trong hệ điều hành | Không mở két hoặc đặt lại mật khẩu bằng sinh trắc học mới; yêu cầu mật khẩu két hoặc khóa khôi phục. |
| AC-26 | Khôi phục két từ sao lưu trên máy mới | Có cả dữ liệu và khóa thì khôi phục đúng, kiểm tra toàn vẹn; thiếu một trong hai thì báo rõ, không khôi phục một phần mà báo đủ. |
| AC-27 | Chuyển chủ thành công | Chủ mới nhận khóa sau xác minh; dữ liệu đã chép và kiểm tra trước khi xóa nguồn; nhật ký ghi sự kiện; quota tính cho chủ mới. |
| AC-28 | Đăng nhập thiết bị mới | Thiết bị tin cậy và email đều nhận thông báo; thiết bị mới không có khóa cho tới khi được duyệt. |
| AC-29 | Đặt máy mới làm máy chính khi máy cũ còn hoạt động | Cảnh báo nội dung chưa sao lưu; sau khi chuyển, máy cũ ngừng ghi và xóa két cục bộ khi kết nối lại; không có thời điểm nào hai máy cùng ghi vào két. |
| AC-30 | Thiết bị tin cậy phụ mở ứng dụng | Xem được space theo quyền; không thấy nội dung két; không thêm được nội dung vào space. |
| AC-31 | Chuyển két trực tiếp giữa hai máy (gồm iOS↔Android) | Chỉ ghép cặp được khi cùng tài khoản, đã xác minh và quét QR/đối chiếu mã; chỉ truyền ciphertext; máy mới kiểm tra toàn vẹn đủ mới trở thành máy chính; két máy cũ chỉ xóa sau xác nhận. |
| AC-32 | Chuyển trực tiếp bị ngắt hoặc máy mới thiếu bộ nhớ | Báo trước khi bắt đầu nếu thiếu bộ nhớ; nếu ngắt, máy cũ vẫn là máy chính và giữ nguyên két; tiếp tục được từ phần đã xác minh; không báo thành công giả. |
| AC-33 | Không kết nối cục bộ được, chuyển qua relay | Chỉ dùng relay sau khi người dùng đồng ý và thấy dung lượng ước tính; relay chỉ nhận ciphertext kênh, không lưu sau phiên; dữ liệu di động chỉ khi được cho phép; kết quả toàn vẹn giống chuyển cục bộ. |
| AC-34 | Người dùng gói miễn phí chuyển két lớn qua relay | Không bị yêu cầu nâng cấp vì dung lượng két thật trong trần gói (ciphertext két khai báo +5% +16 MiB); không trừ quota space; bị chặn khi vượt trần gói, quá 3 phiên relay/24 giờ hoặc 3 phiên lưu tạm/30 ngày, kèm lý do chống lạm dụng. |
| AC-35 | Chuyển két bằng lưu tạm, máy mới nhận sau | Máy cũ tải lên khi máy mới offline; lưu tạm TTL 7 ngày từ tải xong, một phiên không gia hạn; máy đích nhận/kiểm tra đủ (ReceivedVerified) rồi khởi tạo promote trong 7 ngày, chậm nhất 24 giờ trước mốc hết, xác thực tươi mật khẩu/sinh trắc + thông báo nguồn + cửa sổ hủy 24 giờ trước hiệu lực, tổng cửa sổ đích 7+7 ngày; dữ liệu trên relay bị xóa sau nhận đủ, khi hủy, hết hạn, thu hồi hoặc báo mất; nguồn mất/thu hồi sau tải xong thì đích vẫn nhận/promote được trong TTL, đích mất/thu hồi thì hủy/xóa không promote; server không giải mã được; UI không gọi là sao lưu. |
| AC-36 | Thành viên không có tài khoản Google/Microsoft xem space trên Drive/OneDrive của chủ | Xem được qua server trung gian; không thấy email/tài khoản cloud của chủ; thiết bị thành viên không bao giờ nhận token cloud của chủ (kiểm tra bằng phân tích lưu lượng và bộ nhớ). |
| AC-37 | Chủ thu hồi thành viên hoặc space hết hạn khi thành viên đang online | Server chặn cấp vé/lease mới ngay khi ghi nhận; vé đọc đã cấp còn sống ≤90 giây và byte hậu-thu-hồi ≤256 MiB/thiết bị/space, phiên xem khóa khi làm mới lease thất bại ≤5 phút; vé xóa/ghi đè kiểm online epoch/policy/membership/manifest hoặc CAS fail-closed; UI không quảng bá thu hồi tức thời và không tuyên bố đã thu hồi dữ liệu tải trước đó. |
| AC-38 | Chủ thu hồi quyền ứng dụng trong trang cài đặt của provider | Space chuyển Locked với lý do mất kết nối cloud; cả hai bên được báo; chủ kết nối lại thì mở khóa; không mất dữ liệu nếu tệp còn trên cloud. |
| AC-39 | Tua video lớn qua proxy | Range request đúng đoạn, xác thực từng phần trước khi phát (AC-19); độ trễ được đo và báo cáo ở G3. |
| AC-40 | Chủ xóa tệp do thành viên thêm | Có xác nhận nêu rõ người đã thêm; theo cơ chế xóa ngay/khôi phục 24 giờ của space; chỉ chủ khôi phục được; thành viên nhận thông báo không kèm ảnh/tên tệp; nhật ký ghi sự kiện; bản gốc trong két thành viên còn nguyên. |
| AC-41 | Xóa tài khoản khi provider lỗi | Tài khoản đóng ngay, không mở lại; xóa nền ≤30 ngày không gia hạn; token chỉ-xóa theo allowlist broker (không phải scope provider) giữ tới xóa terminal/legal hold, không hủy chỉ vì chạm 30 ngày; email cách ly 30 ngày chỉ thả khi hết cách ly và xóa terminal; chỉ báo “đã xóa xong” khi provider xác nhận từng mục, chưa terminal thì nêu phần chưa xóa và hướng dẫn tự xóa. |
| AC-42 | Người dùng thu hồi quyền ứng dụng ở provider sau khi đóng tài khoản | Không báo xóa hoàn tất khi chưa terminal; email nêu dữ liệu chưa xóa và cách tự xóa; token chỉ-xóa theo allowlist broker (không phải scope provider) và email cách ly xử lý tách riêng theo FR-15 (token tới terminal/legal hold, email chỉ thả khi hết cách ly và xóa terminal); thông báo/lời mời theo account ID cũ đã hủy, tài khoản mới cùng email không nhận được. |
| AC-43 | Xem lại video đã xem trong space | Phát từ bộ đệm ciphertext sau khi có lease hợp lệ; không có plaintext trên đĩa; bộ đệm không vượt giới hạn, xóa theo LRU/7 ngày. |
| AC-44 | Bị thu hồi khi máy thành viên đang offline | Khi máy kết nối lại, bộ đệm của space bị xóa trước khi hiển thị gì; trong lúc offline, ứng dụng chính thức không mở được bộ đệm vì không có lease/khóa server. |
| AC-45 | Chủ tắt bộ đệm cho space | Thành viên không lưu đệm mới; bộ đệm cũ bị xóa ở lần kết nối kế tiếp; nhật ký ghi thay đổi cấu hình. |
| AC-46 | Đổi email khi còn email cũ | Phải qua OTP cả email cũ và mới + reauth (§4.4); có hiệu lực ngay; đăng nhập bằng email cũ không còn được; passkey, thiết bị, khóa, gói giữ nguyên. |
| AC-47 | Đổi email khi mất email cũ | Chỉ khởi tạo được từ thiết bị tin cậy + mật khẩu két (sinh trắc không đủ) hoặc khóa khôi phục, cộng OTP email mới; chờ 72 giờ; chặn theo thiết bị/phiên khởi tạo và toàn tài khoản mời/chia sẻ/xác nhận thành viên, thêm/xóa passkey, đổi mật khẩu két/khóa khôi phục, đổi đích sao lưu; thiết bị tin cậy khác/email cũ vẫn hủy/thu hồi phòng thủ được; upload chỉ vào space không thành viên khác từ máy chính, không mời vào space đó trong lúc chờ; cooldown 24 giờ sau hủy, trần 3 lần/30 ngày; sau đổi thu hồi phiên email cũ, giữ passkey/thiết bị/khóa/gói theo account ID; không có thiết bị lẫn khóa khôi phục thì bị từ chối. |
| AC-48 | Thành viên space đổi email | Không cần xác minh lại khóa; người còn lại được thông báo email hiển thị đã đổi; quyền và nội dung space không đổi. |
| AC-49 | Chủ xóa tài khoản, chọn chuyển space, thành viên chưa kết nối cloud | Tài khoản chủ đóng ngay; space vào Transfer pending (chỉ xem); thành viên được báo hạn 7 ngày; kết nối kịp thì chép, kiểm tra toàn vẹn rồi mới đổi chủ và xóa nguồn; quá hạn thì xóa space theo R9 và báo cả hai. |
| AC-50 | Chủ chuyển chủ tự nguyện khi thành viên chưa kết nối cloud | Space vẫn Active và dùng bình thường; yêu cầu chờ không hạn; chủ cũ vẫn là chủ và hủy được; khi thành viên kết nối thì chép, kiểm tra rồi mới đổi chủ; không mất dữ liệu. |
| AC-51 | Kẻ chiếm email đăng nhập trên máy lạ | Không xóa được tài khoản/space/tệp, không thu hồi thiết bị, không đổi cấu hình, không ngắt cloud; server từ chối vì không phải thiết bị tin cậy đã xác thực lại; chủ tài khoản nhận cảnh báo. |
| AC-52 | Server hoặc provider trả danh mục cũ, thiếu tệp, hoặc tráo tệp giữa hai space | Máy khách phát hiện qua dữ liệu liên kết và danh mục có ký/phiên bản; báo lỗi toàn vẹn, không hiển thị như dữ liệu hợp lệ. |
| AC-53 | Ứng dụng bị tắt hoặc mất mạng giữa lúc tải lên space | Không có tệp nửa vời hiển thị cho người kia; quota đặt chỗ được giải phóng hoặc tiếp tục; tác vụ đối soát dọn tệp mồ côi. |
| AC-54 | Provider trả lỗi hạn mức (429/503) hàng loạt | Lùi lại có jitter; ưu tiên thao tác xem; hiển thị trạng thái “tạm chậm”; không đổi trạng thái space hay báo mất dữ liệu; cảnh báo vận hành. |
| AC-55 | Server/proxy gián đoạn | Két vẫn dùng ngoại tuyến; space báo gián đoạn; không xóa bộ đệm, không tính là thu hồi; tự phục hồi khi dịch vụ trở lại. |
| AC-56 | Máy hết pin hoặc ứng dụng bị tắt khi đang ghi két hoặc nâng cấp dữ liệu cục bộ | Mở lại không mất két; kiểm tra toàn vẹn khi khởi động; nâng cấp dở dang quay lại hoặc tiếp tục an toàn. |
| AC-57 | Token cloud của chủ bắt đầu lỗi làm mới | Chủ được báo kết nối lại trước khi space bị khóa; sau khi kết nối lại, space trở lại Active mà không mất dữ liệu. |
| AC-58 | Ứng dụng cũ gặp định dạng mới hoặc dưới phiên bản tối thiểu | Không ghi đè hay làm hỏng dữ liệu; hiển thị yêu cầu cập nhật rõ ràng; bản mới đọc được dữ liệu cũ. |
| AC-59 | Sao lưu két bị ngắt giữa chừng | Bản sao lưu hoàn chỉnh trước đó vẫn khôi phục được; bản dở dang không bị coi là bản mới nhất. |
| AC-60 | Thành viên tự rời và chọn “xóa các tệp tôi đã thêm” | Chỉ tệp do họ thêm bị xóa theo cơ chế xóa của space; nếu có 24 giờ thì chủ khôi phục được và màn hình đã nói trước; chủ được thông báo; bản gốc két thành viên còn nguyên. Bị thu hồi thì tệp được giữ, không hỏi thành viên. |
| AC-61 | Chủ khôi phục space sau khi thành viên yêu cầu xóa | Space trở lại chỉ còn chủ, khóa đã xoay; thiết bị thành viên không giải mã được nội dung mới; cựu thành viên chỉ nhận thông báo khi có nghĩa vụ an toàn/pháp lý cụ thể gắn với việc khôi phục, bằng ID thông báo một lần không chứa ID ổn định tái dùng, payload chỉ loại sự kiện + ID một lần; muốn có lại thì phải mời và xác minh lại. |
| AC-62 | Yêu cầu xóa gửi từ máy offline; provider lỗi khi hết 24 giờ | Máy hiện “chờ gửi”, hủy được; 24 giờ tính từ lúc server nhận; hết 24 giờ thì không khôi phục được dù provider còn lỗi; UI hiện “đang chờ xóa” đến khi provider xác nhận. |
| AC-63 | Dùng lời mời quá 72 giờ, dùng lần thứ hai, hoặc dùng lời mời cũ sau khi đã tạo lời mời mới | Bị từ chối với thông báo rõ; không lộ thông tin space; chủ tạo lại được. |
| AC-64 | Watermark khi xem ảnh/video | Hiển thị mã ngắn + thời điểm, không có email/tên; mã khác nhau giữa các space của cùng người xem; chủ tra được mã ra người xem; vị trí thay đổi theo thời gian. |
| AC-65 | Server hoặc provider cắt bớt, đảo thứ tự, ghép khúc của tệp, hoặc tráo tệp sang space khác | Máy khách từ chối hiển thị, báo lỗi toàn vẹn; không hiển thị phần đã bị sửa |
| AC-66 | Xóa thành viên rồi chủ thêm tệp mới | Tệp mới dùng epoch mới; thiết bị của người đã bị xóa không giải mã được tệp mới dù có ciphertext |
| AC-67 | Kiểm tra định dạng bọc khóa space và gói ghép cặp | Dùng KEM lai X25519 + ML-KEM-768; vector kiểm thử khớp trên iOS, Android và server |
| AC-68 | Chia sẻ ảnh có GPS vào space với cài đặt mặc định | Bản trong space không còn GPS; bản trong két giữ nguyên (đã mã hóa); chọn “giữ vị trí” thì GPS được giữ |
| AC-69 | Xem ảnh/video, rồi kiểm tra thư mục tạm và log của app | Không có bản rõ, khóa hay tên tệp gốc; kích thước tệp trên cloud là kích thước sau đệm |

## 18. Rủi ro và quyết định cần duyệt

| ID | Vấn đề | Trạng thái/điều kiện |
|---|---|---|
| R1 | Chặn sao chụp tuyệt đối là bất khả thi | Đã làm rõ giới hạn; UX và marketing phải phản ánh. |
| R2 | Tích hợp iCloud/Drive/OneDrive và chính sách provider | Cần prototype, kiểm thử OAuth phía server, quota và chi phí; giả định iCloud không dùng được cho space (FR-11); chưa cam kết ba provider đều đạt. |
| R3 | iOS che ảnh chụp dùng chi tiết nội bộ của hệ thống | Cần đánh giá API công khai, tương thích, App Review; có chính sách chặn/cho phép đối với unknown. |
| R4 | Cloud ứng dụng fallback chỉ trả phí | Người miễn phí có thể không dùng được space nếu provider cá nhân không tương thích; phải giải thích trước. |
| R5 | Chuyển chủ khi thành viên chưa kết nối cloud | Đã chốt (FR-15): chuyển tự nguyện thì chờ không hạn và chủ hủy được; chủ xóa tài khoản thì giữ token chủ cũ tối đa 7 ngày để thành viên kết nối, quá hạn thì xóa theo R9. Rủi ro còn lại: thành viên không kịp kết nối và mất space; giữ token sau khi đóng tài khoản phải được công bố và kiểm toán. |
| R6 | Chủ khôi phục space 24 giờ dù người còn lại xóa | Đã chọn; space khôi phục chỉ còn chủ, khóa được xoay; thông báo khôi phục chỉ gửi thành viên hiện tại mặc định, cựu thành viên chỉ khi có nghĩa vụ an toàn/pháp lý cụ thể + ID một lần không ổn định (FR-14, §11). Phải nói rõ cho cả hai trước khi tham gia và khi xác nhận xóa. |
| R7 | Metadata vị trí trong nhiều codec/định dạng | Cần kiểm thử theo format; không thể cam kết xóa vị trí thể hiện trong hình ảnh. |
| R8 | Giữ space bị khóa vô thời hạn sau 7 ngày | Đã chọn không tự xóa: vượt suất/quota khóa xử lý 7 ngày, sau đó vẫn khóa thao tác tăng suất/ghi mới và giữ dữ liệu tới khi người dùng xử lý; xem/xuất/xóa dữ liệu của mình vẫn được. Trên cloud cá nhân, dịch vụ không tốn lưu trữ; còn trên cloud ứng dụng cần dự toán chi phí, giới hạn vận hành và chính sách thông báo; giá/bảo trì O11/O12 để Smith quyết trước G6, cách đếm quota/suất đã chốt ở §10. |
| R9 | Xóa provider sau khi đóng tài khoản | Đã chốt: đóng ngay, xóa nền ≤30 ngày không gia hạn; tách thả email khỏi hủy token — token chỉ-xóa theo allowlist broker (không phải scope provider) giữ tới xóa terminal/legal hold, email cách ly 30 ngày chỉ thả khi hết cách ly và xóa terminal, hủy thông báo/lời mời theo account ID (FR-15). Rủi ro còn lại: token bị người dùng thu hồi hoặc hết hạn khiến không xóa được terminal — chỉ báo được qua email nêu phần chưa xóa; việc giữ token/email sau khi đóng phải được công bố và kiểm toán; retention theo luật do Smith/pháp lý chốt trước G6. |
| R10 | Không đủ định lượng hiệu năng/giá/thiết bị | Benchmark và Ember CTO duyệt kỹ thuật trước cam kết; giá/chi tiền do Smith quyết; không tự gán SLA hay giá. |
| R11 | Chủ xóa từng tệp do thành viên thêm | Đã chốt: chủ được xóa (FR-06). Rủi ro còn lại: thành viên có thể bất ngờ nếu không đọc thông báo trước khi tham gia — cần UX nêu rõ và thông báo khi xóa. |
| R12 | Bị thu hồi sau khi đã nhận khóa | Không thể bảo đảm thu hồi dữ liệu đã sao chép; đánh giá quyền và xoay khóa chỉ bảo vệ truy cập tương lai trong giới hạn thiết bị. |
| R13 | Kiến trúc truy cập cloud: server trung gian (hướng B) | Đã chốt (FR-11). Rủi ro còn lại: server tập trung refresh token cloud của mọi chủ space (mục tiêu tấn công giá trị cao, cần KMS/HSM, phân quyền, giám sát, kiểm toán G5); chi phí băng thông proxy do dịch vụ chịu; xét duyệt OAuth của Google/Microsoft; server thấy mẫu truy cập ciphertext. |
| R14 | Két chỉ trên một máy chính | Đã chốt (FR-02a). Chuyển trực tiếp giữa hai máy (cục bộ, dự phòng relay Internet) đã đưa vào MVP. Rủi ro còn lại: chi phí băng thông và lưu trữ relay (gồm lưu tạm) do dịch vụ chịu, không tính quota space nhưng có trần gói theo két và trần phiên chống lạm dụng (FR-02a); server giữ ciphertext két trong TTL lưu tạm và cửa sổ promote, cần nằm trong phạm vi kiểm toán G5 — cần mô hình chi phí, giới hạn chống lạm dụng và theo dõi; nếu chi phí vượt ngân sách, thay đổi kỹ thuật/chính sách do Ember CTO quyết và chi tiền do Smith quyết, báo trước cho người dùng; người dùng không bật sao lưu vẫn mất toàn bộ két khi mất/hỏng máy (chuyển trực tiếp cần máy cũ còn hoạt động); kết nối cục bộ chéo iOS↔Android cần kiểm chứng ở G1; cần đo tỷ lệ bật sao lưu. |
| R15 | Chính sách cửa hàng và pháp lý cho nội dung người dùng được mã hóa | App Store/Google Play có thể yêu cầu cơ chế chặn/báo cáo người dùng với nội dung do người dùng tạo; cần quy trình xử lý yêu cầu từ cơ quan có thẩm quyền, tuân thủ GDPR và Nghị định 13/2023/NĐ-CP về bảo vệ dữ liệu cá nhân; tư vấn pháp lý trước G6. |
| R16 | Hạn mức API của provider tính theo dự án | Mọi người dùng chia chung hạn mức của OAuth client của dịch vụ; tăng trưởng có thể làm chậm/lỗi đồng loạt. Cần đo ở G1, xin tăng hạn mức, ưu tiên thao tác tương tác (§12.1). |
| R17 | Server trung gian là điểm lỗi chung của mọi space | Gián đoạn server = không xem được space. Cần kiến trúc đa vùng, suy giảm có kiểm soát, trang trạng thái, SLO và diễn tập sự cố (§12.1). |
| R18 | Thư viện mật mã hậu lượng tử còn mới | ML-KEM/ML-DSA đã chuẩn hóa (FIPS 203/204) nhưng thư viện và hỗ trợ trên từng nền tảng còn ít được kiểm toán hơn thuật toán cổ điển. Luôn dùng dạng **lai** (cổ điển + hậu lượng tử) để an toàn ít nhất bằng thuật toán cổ điển; chốt thư viện ở G2; định dạng có phiên bản để thay thế. |

### 18.1. Điểm còn mở

| ID | Nội dung | Mục | Hạn chốt |
|---|---|---|---|
| O1 | Bản do thành viên thêm khi họ rời, bị thu hồi hoặc xóa tài khoản | FR-06 | Đã chốt (1.14) |
| O2 | Khôi phục space sau khi thành viên xóa; xóa do hết hạn; thông báo | FR-14 | Đã chốt (1.14) |
| O3 | Điểm bắt đầu 24 giờ, yêu cầu xóa khi offline, provider lỗi | FR-14 | Đã chốt (1.14) |
| O4 | Hạn và số lần dùng của lời mời | FR-05 | Đã chốt (1.15) |
| O5 | Cho chọn “đếm thời hạn từ khi thành viên tham gia” | FR-04 | Đã chốt (1.15) |
| O6 | Nội dung watermark | FR-10 | Đã chốt (1.15) |
| O7 | Loại két khỏi sao lưu của hệ điều hành | FR-02a | **Đã chốt chính sách:** loại két khỏi sao lưu/chuyển máy của hệ điều hành ngay từ prototype; khôi phục chỉ qua sao lưu mã hóa của ứng dụng (FR-13) và chuyển két (FR-02a). Xác nhận ở G2. |
| O8 | Thời lượng lease và sai lệch đồng hồ cho phép | FR-08 | **Đã chốt chính sách:** lease 5 phút, làm mới khi còn 50%, tính theo giờ server, dung sai đồng hồ máy ±2 phút chỉ hiển thị/cảnh báo không kéo dài hạn. Chốt kiểm chứng ở **G1** dựa trên S10. |
| O9 | Phiên bản iOS/Android tối thiểu và danh sách máy kiểm thử | §12 | **Tạm dùng:** iOS 16+, Android 10 (API 29)+; bổ sung ít nhất một máy Android thật tầm trung trước các spike cần phần cứng (S4–S7). Chốt ở G3; mua máy/đứng tên thuộc Smith. |
| O10 | Ngưỡng P50/P95, SLO, RPO/RTO | §12, §12.1 | Sao lưu server: **RPO ≤ 15 phút, RTO ≤ 4 giờ**. P50/P95 và SLO đo ở G3; **không cam kết công khai trước G6**. |
| O11 | Quota và bảo trì space bị khóa vô thời hạn trên cloud ứng dụng | FR-15, §10 | Cách đếm quota/suất đã chốt ở §10 không chờ giá; **giá/bảo trì để Smith quyết trước G6**, không bịa giá. |
| O12 | Giá, hạn mức, khu vực và tính năng trả phí | §10 | **Giá/gói để Smith quyết trước G6**; cách đếm quota và suất chốt ngay theo §10, không chờ giá. |
| O13 | Provider nào đạt theo hướng B (R2) | FR-11 | Google Drive và OneDrive là provider chính; iCloud dùng cho **sao lưu két** (không giả định đạt vai trò provider space). Kết luận ở G1 theo spike S1–S3. |

## 19. Kế hoạch kiểm chứng và cổng phát hành

**G0 — Duyệt yêu cầu:** Ember CTO ký phần kỹ thuật, Smith xác nhận phần chi tiền/pháp lý/phát hành; duyệt các [Đề xuất] và các điểm còn mở ở §18.1 theo cột “Hạn chốt”; R2 kết luận ở G1. Bằng chứng G0 là Docker Compose cục bộ toàn backend (PostgreSQL, app, token-broker, proxy, relay, reverse proxy; chỉ dữ liệu giả), VPS staging hoãn tới đầu G1; đồng bộ tài liệu không tự tick ô cổng hay ký G0.

**G1 — Prototype kỹ thuật:** đầu G1 dựng staging trên VPS + smoke test đạt trước khi kết luận S6, S10 hoặc spike server thật nào (mua VPS do Smith quyết/chi; một VPS Singapore chỉ cho dev/staging/beta kín dữ liệu giả). ADR B-S2 (định dạng/thuật toán ký vé, khóa thiết bị/PoP, replay cache) và ma trận reauth đầy đủ thao tác × thiết bị × phương thức chốt ở G1; kiểm thử tương thích TLS provider/thiết bị cho mức TLS tối thiểu chưa chốt (§4.4). ma trận iOS→iOS, Android→Android, iOS↔Android cho từng provider: đăng nhập/ủy quyền, quyền đọc ciphertext, tua/range request, upload lớn, retry nền, thu hồi/xóa, thất bại và quota; OAuth phía server và refresh token dài hạn, proxy có range request, độ trễ tua video qua proxy, khả năng dùng iCloud theo hướng B; test screenshot/record/app switcher, bảo vệ iOS và quy định App Store; chuyển két trực tiếp giữa hai máy (iOS↔iOS, Android↔Android, iOS↔Android) với két lớn, quyền mạng cục bộ và hạn chế chạy nền; tỷ lệ phải chuyển sang relay, tốc độ relay qua Wi‑Fi/4G và khả năng tiếp tục sau ngắt; hạn mức API theo dự án của từng provider dưới tải giả lập; thời gian tải lưới ảnh thu nhỏ qua proxy. Không dùng kết quả một cặp thiết bị để suy ra tất cả phiên bản.

**G2 — Prototype mật mã và recovery:** ADR-0006 giữ Đề xuất tới G2, không khóa crypto/Ed25519 manifest trước thẩm định; B-S1 (manifest rollback/split-view) và B-S3 (pepper/entropy) chốt ở G2; mức TLS tối thiểu thẩm định ở G2. review định dạng, mã hóa theo phần, khóa theo thiết bị, xác minh mời, mất máy, thiết bị bị thu hồi, thay đổi khóa, dữ liệu sửa/cắt cụt/rollback, backup, di trú provider và thất bại; dữ liệu liên kết, danh mục có ký/phiên bản và vector kiểm thử chung hai nền tảng (§4.3). Không phát hành nếu mô hình E2EE dựa trên ủy quyền server cấp lại plaintext. Bổ sung: cây khóa và thuật toán ở §4.3a, mô hình kiểm chứng hình thức cho ghép cặp/cấp khóa/đổi epoch, kết quả fuzz trình đọc định dạng.

**G3 — Benchmark:** xác định model máy tầm trung đại diện, OS hỗ trợ, các mức mạng/độ trễ, video, dung lượng và nhiệt độ; đo pin/RAM/P50/P95, độ trễ qua proxy theo vùng, kích thước phần mã hóa; đề xuất SLO và ngân sách chi phí theo kết quả, đồng thời kiểm chứng đạt mục tiêu đã chốt RPO ≤ 15 phút/RTO ≤ 4 giờ (O10, §12.1) — G3 không chốt lại hay hoãn sao lưu WAL. Tối ưu và lặp trên thiết bị thật.

**G4 — Kiểm thử nghiệp vụ:** kiểm thử âm chính sách CTO (quota/đặt chỗ/trần phụ, reauth/OTP/assertion/grant, đổi email, thêm thiết bị, sao lưu, chuyển két/promote, đóng tài khoản, suất, nhật ký/thông báo, vé/PoP/fence/cách ly epoch, đầy sổ/làn khẩn cấp trên code thật — code hiện tại chưa hỗ trợ làn khẩn cấp và chưa nối production) và hoàn tất AC-01 đến AC-69 cùng kiểm thử tải, truy cập đồng thời, retry, vận hành và phục hồi; tiêm lỗi có chủ đích (provider 429/503, server mất một vùng, ngắt mạng, tắt ứng dụng giữa chừng); nâng cấp từ phiên bản ứng dụng cũ; diễn tập khôi phục cơ sở dữ liệu server; có xử lý lỗi cho các nhà cung cấp và các trạng thái xóa không đồng bộ.

**G5 — Kiểm toán độc lập trước công khai:** đánh giá mật mã, app iOS/Android, backend, xác minh danh tính/thiết bị, cloud/OAuth, kho lưu refresh token, token broker và proxy ciphertext của server trung gian, xác thực lại cho thao tác nhạy cảm (§4.4), chuỗi cung ứng và quy trình build, xử lý metadata, chống giả quyền, rủi ro sao lưu và xóa. Lỗ hổng nghiêm trọng/cao phải được xử lý và xác minh lại hoặc có quyết định phát hành chính thức bằng văn bản của Smith (phát hành/chi tiền/pháp lý) và chuyên gia bảo mật, với phần kỹ thuật do Ember CTO ghi nhận [Đề xuất].

**G6 — Phát hành:** xác nhận chính sách riêng tư, điều khoản, cửa hàng, thanh toán, ngôn ngữ, quyền riêng tư, cơ chế chặn/báo cáo và tuân thủ pháp lý theo R15, hỗ trợ người dùng, trang trạng thái, cơ chế buộc cập nhật, playbook sự cố (§4.4), khôi phục/khóa tài khoản; giá O11/O12 và tra cứu/đăng ký thương hiệu DuetVault do Smith/pháp lý chốt trước phát hành; beta người dùng thật/dữ liệu thật là production, tách compartment + host/kernel riêng trước khi mở, không waiver một VPS; quy định SLA/SLO chỉ sau khi đo và duyệt. Nếu provider chưa đạt, cho phép cloud ứng dụng trả phí sau khi hỏi; không tự động thay đổi quyết định thành “miễn phí” hay hứa đủ cả ba provider.

## 20. Tài liệu tham khảo chính

1. [Google Tink — mã hóa tệp lớn bằng Streaming AEAD](https://developers.google.com/tink/encrypt-large-files-or-data-streams) và [chi tiết Streaming AEAD](https://developers.google.com/tink/streaming-aead).
2. [OWASP — hướng dẫn Argon2id và tham số](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html).
3. [Android — Android Keystore](https://developer.android.com/privacy-and-security/keystore) và [bảo vệ màn hình nhạy cảm](https://developer.android.com/security/fraud-prevention/activities).
4. [Apple — xác thực sinh trắc học với Keychain](https://developer.apple.com/documentation/localauthentication/accessing-keychain-items-with-face-id-or-touch-id), [thông báo chụp màn hình](https://developer.apple.com/documentation/uikit/uiapplication/userdidtakescreenshotnotification), [App Review Guidelines](https://developer.apple.com/app-store/review/guidelines/).
5. [Mã nguồn Telegram iOS — cơ chế bảo vệ lớp hiển thị](https://github.com/TelegramMessenger/Telegram-iOS/blob/master/submodules/UIKitRuntimeUtils/Source/UIKitRuntimeUtils/UIKitUtils.m) và [Telegram FAQ — giới hạn chống sao chép](https://telegram.org/faq).
6. [Google Drive — giới hạn chia sẻ appDataFolder](https://developers.google.com/workspace/drive/api/guides/appdata), [tổng quan Drive API](https://developers.google.com/workspace/drive/api/guides/about-sdk).
7. [IETF RFC 8656 — TURN và chi phí trung chuyển](https://www.rfc-editor.org/rfc/rfc8656.pdf#page=7).

## 21. Lịch sử thay đổi

### 1.18 — 20/12/2026

- Đồng bộ quyết định CTO 20/12/2026 vào spec: tên công khai DuetVault (DuoVault là codename nội bộ/tên repo, mockup chưa đồng bộ); quota byte canonical 5 GiB, buffer 2 GiB, đặt chỗ/trần phụ/recovery/di chuyển/suất (§10, FR-04, FR-09a, AC-12); lease/vé/PoP/fence/cách ly epoch và độ trễ thu hồi (§4.1, §4.4, FR-08, FR-09, AC-37); reauth/OTP/assertion/grant và ma trận tạm 9 thao tác (§4.4); đổi email trọn FR-02b/AC-47; thêm thiết bị (FR-02); chuyển két trần gói/tần suất/promote/nguồn-đích mất-thu hồi (FR-02a, AC-34, AC-35); sao lưu miền lỗi/pin/purge (FR-13); đóng tài khoản tách thả email/hủy token, cách ly email, hủy thông báo/lời mời theo account ID (FR-15); nhật ký/thông báo/cựu thành viên ID một lần (§11, AC-61); sổ/tombstone chính sách đích kèm cảnh báo code chưa hỗ trợ làn khẩn cấp (§4.4); domain/cookie/RP ID/sender/compartment D12 (§4.4); §14.2 thành bảng chỉ mục cột nguồn mã CTO, quy tắc lệch CTO thắng sửa cả hai cùng PR; O7–O13, R8/R9/R14, §19 cập nhật thẩm quyền CTO/Smith.
- Còn mở có chủ đích: mức TLS tối thiểu chưa chốt (câu thống nhất §4.3a/§4.4, chốt G1/G2); ADR-0006/crypto giữ Đề xuất G2, ký vé Ed25519/PASETO và khóa thiết bị P-256 là ứng viên G1/G2; B-S1/B-S3 G2; ma trận reauth đầy đủ G1; tần suất di chuyển chưa đặt số; giá O11/O12 và thương hiệu/domain production thuộc Smith/pháp lý; code/mockup chưa đồng bộ trong bản này.

### 1.17 — 13/12/2026

- G0: chủ sản phẩm duyệt các mục [Đề xuất] làm cơ sở cho prototype G1 (chi tiết quyết định D1–D12 trong `docs/process/g0-decisions-needed.md`). Mục có hạn G1–G6 vẫn mở tới cổng đó.
- §18.1: tạm chốt O7 (loại két khỏi sao lưu/chuyển máy của hệ điều hành, xác nhận ở G2); ghi giả thuyết O8 cho spike S10; tạm dùng O9 (iOS 16+, Android 10+, thêm máy Android thật) và O10 (RPO ≤ 15 phút, RTO ≤ 4 giờ cho sao lưu server); O11, O12 để mở tới trước G6; giả định làm việc cho O13.

### 1.16 — 12/12/2026

- Thêm §4.3a: cây khóa (DEK, VMK bọc ba đường, khóa siêu dữ liệu, khóa space theo epoch), bảng thuật toán, mật mã **lai hậu lượng tử** (X25519 + ML-KEM-768) cho bọc khóa và ghép cặp, TLS 1.3 lai, chữ ký lai để ngỏ.
- Bảo vệ siêu dữ liệu: đệm kích thước tệp (quyết định thay cho “đánh giá” ở §4.2), gỡ GPS mặc định khi chia sẻ vào space, log tối thiểu.
- Yêu cầu cài đặt: không ghi bản rõ ra tệp tạm, xóa khóa khỏi bộ nhớ, fuzz, kiểm chứng hình thức giao thức, kiểm toán hai lần.
- Cập nhật §4.2, §16 (epoch khóa, kích thước sau đệm, phiên bản định dạng), G2; thêm AC-65…AC-69, R18; G4 thành AC-01…AC-69.

### 1.15 — 12/12/2026

- Chốt O4 (FR-05): lời mời hết hạn sau 72 giờ, dùng 1 lần, mỗi space chỉ 1 lời mời hiệu lực.
- Chốt O5 (FR-04, FR-08): thời hạn space mặc định đếm từ lúc thành viên tham gia; chủ vẫn chọn được “từ lúc tạo”. Thay cho quy tắc cũ “luôn đếm từ lúc tạo”.
- Chốt O6 (FR-10): watermark là mã ngắn theo từng space + thời điểm, không email/tên; chủ tra được mã.
- Cập nhật §14.2, §18.1, AC-22; thêm AC-63, AC-64; G4 thành AC-01…AC-64.

### 1.14 — 12/12/2026

- Chốt O1 (FR-06): tệp của thành viên mặc định được giữ; tự rời hoặc xóa tài khoản thì thành viên được chọn xóa tệp của mình theo cơ chế xóa của space; bị thu hồi thì giữ.
- Chốt O2 (FR-14): chủ khôi phục sau khi thành viên xóa → space chỉ còn chủ, xoay khóa, báo thành viên; xóa do hết hạn cũng theo cơ chế 24 giờ của space.
- Chốt O3 (FR-14): 24 giờ tính theo đồng hồ server từ lúc server nhận; yêu cầu offline chờ trên máy và hủy được; hết 24 giờ thì không khôi phục được dù provider lỗi, xóa cloud thử lại ở nền.
- Cập nhật H5, R6, §18.1; thêm AC-60…AC-62; G4 thành AC-01…AC-62.

### 1.13 — 12/12/2026 (review ổn định, hiệu năng, bảo mật, bảo trì, tin cậy)

- **Bảo mật:** thêm §4.4 — xác thực lại trên thiết bị tin cậy cho mọi thao tác phá hủy/nhạy cảm (kẻ chiếm email không xóa được dữ liệu), phiên gắn khóa thiết bị, token broker cô lập, giới hạn lạm dụng, chuỗi cung ứng, ứng phó sự cố. §4.3: dữ liệu liên kết và danh mục có ký/phiên bản để chống server tráo, giấu hoặc quay lại tệp; vector kiểm thử chung hai nền tảng.
- **Tin cậy/ổn định:** thêm §12.1 — suy giảm có kiểm soát khi server gián đoạn, hạn mức API provider theo dự án, sức khỏe token, tải lên hai pha và đối soát, ghi nguyên tử trên máy, hàng chờ lỗi, sao lưu/khôi phục server (RPO/RTO đề xuất), SLI. §9.1: thêm thứ tự ưu tiên trạng thái và kiểm soát ghi đồng thời. FR-13: giữ ≥ 2 bản sao lưu hoàn chỉnh, danh mục có phiên bản.
- **Hiệu năng:** gói ảnh thu nhỏ, kích thước phần mã hóa, proxy theo luồng nhiều vùng, chỉ mục két mã hóa (§12). Sao lưu két đi thẳng từ máy lên cloud, không qua proxy (FR-13).
- **Bảo trì:** thêm §14.1 (phiên bản API/định dạng, ứng dụng tối thiểu, adapter provider + kiểm thử hợp đồng, lõi dùng chung, cờ tính năng, mã lỗi, truy vết) và §14.2 (bảng tham số). §14: tách token broker, proxy, relay thành dịch vụ riêng. Sắp lại quy tắc relay trong FR-02a.
- **Sửa mâu thuẫn:** §4.2 còn nói provider thấy “tài khoản được chia sẻ” dù đã chọn hướng B; G0 nói chỉ còn R2 trong khi còn nhiều điểm mở — gom vào §18.1 (O1…O13) có hạn chốt.
- Thêm R16, R17; AC-51…AC-59; 4 dòng mới ở §13; thực thể SpaceManifest ở §16; cập nhật G0–G6.

### 1.12 — 12/12/2026

- Chốt R5 (FR-15): server chép ciphertext sang cloud chủ mới, kiểm tra rồi mới đổi chủ và xóa nguồn. Chuyển tự nguyện thì space vẫn dùng bình thường, yêu cầu chờ không hạn và hủy được; chủ xóa tài khoản thì giữ token chủ cũ tối đa 7 ngày để thành viên kết nối cloud, quá hạn thì xóa theo R9.
- Thêm trạng thái Transfer pending (§9.1); làm rõ việc giữ space bị khóa trên cloud cá nhân không tốn lưu trữ dịch vụ (FR-15, R8); cập nhật R5, G0; thêm AC-49, AC-50; G4 thành AC-01…AC-50.

### 1.11 — 12/12/2026

- Chốt đổi email (FR-02b): còn email cũ thì xác minh cả hai; mất email cũ thì dùng thiết bị tin cậy với mật khẩu két hoặc khóa khôi phục, kèm OTP email mới và thời gian chờ 72 giờ có thể hủy; không có hỗ trợ thủ công trong MVP.
- §2.3 chuyển thành danh sách các mục đã chốt; cập nhật G0; thêm AC-46…AC-48; G4 thành AC-01…AC-48.

### 1.10 — 12/12/2026

- Chốt bộ đệm nội dung space: cho lưu đệm ciphertext có giới hạn (FR-09a) — vẫn cần online và lease để xem, chỉ lưu thứ đã xem, mặc định 2 GB/thiết bị, xóa LRU và sau 7 ngày, chủ tắt được, xóa khi mất quyền; đề xuất lớp khóa bộ đệm do server cấp kèm lease.
- Bỏ mục bộ đệm khỏi §2.3; cập nhật FR-04, FR-09, §14; thêm AC-43…AC-45; G4 thành AC-01…AC-45.

### 1.9 — 12/12/2026

- Chốt R9: xóa tài khoản thì đóng ngay; server giữ riêng token cloud và email tối đa 30 ngày để xóa nền dữ liệu cloud, rồi hủy cả hai; email kết quả hoặc hướng dẫn tự xóa nếu thất bại (FR-15). Sao lưu két trên iCloud do thiết bị xóa trước khi đóng.
- Thêm thực thể CloudDeletionTask (§16); cập nhật R9, G0; thêm AC-41, AC-42; G4 thành AC-01…AC-42.

### 1.8 — 12/12/2026

- Chốt R11: chủ được xóa từng tệp do thành viên thêm (FR-06), với báo trước khi tham gia, xác nhận, cơ chế xóa ngay/khôi phục 24 giờ của space, nhật ký và thông báo; bản gốc két thành viên không bị ảnh hưởng.
- Cập nhật R11, G0; thêm AC-40; G4 thành AC-01…AC-40.

### 1.7 — 12/12/2026

- Chốt R13: thành viên truy cập cloud của chủ qua **server trung gian** (hướng B). Viết lại FR-11: không cần tài khoản provider cho thành viên, kiểm tra quyền ở tầng lưu trữ, refresh token chỉ ở server (KMS/HSM, không gửi đến thiết bị khác), proxy có range request, không lưu nhật ký từng lượt xem, chống lạm dụng băng thông.
- Google Drive: dùng được `appDataFolder` vì không còn cần chia sẻ; OneDrive dùng App Folder; iCloud giả định không dùng được cho space, chỉ cho sao lưu két.
- Cập nhật §4.1 (thu hồi chặn được tải dữ liệu mới), FR-08 (chế độ Tự do khả thi), §14 (token, chi phí proxy), §16 StorageConnection, R2, R13, G0, G1, G5; thêm AC-36…AC-39; G4 thành AC-01…AC-39.

### 1.6 — 12/12/2026

- Cho phép relay lưu tạm (store-and-forward) khi chuyển két (FR-02a): ghép cặp tại chỗ, khóa ngẫu nhiên không dẫn xuất từ mã ngắn, chỉ gửi cho máy đã ghép, đề xuất giữ 7 ngày, xóa khi nhận xong/hủy/hết hạn/thu hồi máy đích (mất máy nguồn thì vẫn giữ để máy đích nhận), không phải sao lưu, miễn phí không giới hạn.
- Cập nhật §10, §14 (chi phí lưu tạm), §16 (thêm VaultTransfer), R14; thêm AC-35; G4 thành AC-01…AC-35.

### 1.5 — 12/12/2026

- Chốt relay chuyển két miễn phí, không giới hạn dung lượng cho mọi gói (FR-02a); giới hạn chỉ dùng để chống lạm dụng.
- Cập nhật §10 (không tính quota), §14 (dịch vụ chịu chi phí), R14; thêm AC-34; G4 thành AC-01…AC-34.

### 1.4 — 12/12/2026

- Cho phép chuyển két qua relay Internet khi không kết nối cục bộ được (FR-02a), kèm quy tắc: đồng ý trước, ghép cặp tại chỗ, mã hóa đầu cuối, không lưu sau phiên, giới hạn chống lạm dụng, Wi‑Fi mặc định. Còn mở: store-and-forward và hạn mức relay cho gói miễn phí.
- Cập nhật §2.2, §14 (dự toán băng thông relay), R14, G1; thêm AC-33; G4 thành AC-01…AC-33.

### 1.3 — 12/12/2026

- Đưa chuyển két trực tiếp giữa hai máy của cùng người dùng vào MVP (FR-02a), kèm quy tắc ghép cặp, truyền ciphertext, kiểm tra toàn vẹn, xử lý ngắt; relay qua Internet còn chưa chốt.
- §2.2: phân biệt với truyền trực tiếp nội dung space giữa hai người dùng (vẫn sau MVP).
- Cập nhật H6, R14, §14 (chi phí relay), G1 (kiểm thử chuyển két chéo nền tảng); thêm AC-31, AC-32; G4 thành AC-01…AC-32.

### 1.2 — 12/12/2026

- Chốt R14: két chỉ nằm trên **một máy chính**; đồng bộ nhiều thiết bị chuyển sang sau MVP (§2.1, §2.2, §2.3).
- Thêm FR-02a: vai trò máy chính, thiết bị tin cậy phụ chỉ dùng space, chuyển máy chính qua sao lưu (chuyển trực tiếp còn chưa chốt), chống hai két song song, mất máy, cảnh báo khi chưa bật sao lưu.
- Cập nhật H6, R14, G0; thêm AC-29, AC-30; G4 thành AC-01…AC-30.

### 1.1 — 12/12/2026 (sau review)

**Sửa mâu thuẫn**
- §2.1/§2.2: thống nhất cloud ứng dụng trả phí thuộc MVP; chỉ giá/hạn mức/tính năng trả phí còn chưa chốt.
- §10: quota tính theo space **sở hữu** (gồm space nhận chuyển chủ), khớp với FR-15/AC-15; nêu rõ nội dung thành viên thêm tính vào quota chủ.
- FR-04/FR-08: gộp “thời hạn space” và chế độ “Theo thời hạn” thành một khái niệm; nêu tác động của việc đếm từ lúc tạo.
- §2.2/§14: chi phí TURN gắn với truyền trực tiếp (sau MVP).
- H3: đổi tiêu đề “video 5 GB” thành “video lớn (1–5 GB)” vì video 5 GB không vừa quota miễn phí.

**Bổ sung quy tắc còn thiếu**
- §2.3: két một/nhiều thiết bị, bộ đệm nội dung space, đổi email.
- §4.2: rò rỉ kích thước, metadata ở provider; §4.3: vai trò của passkey.
- FR-02: vô hiệu khóa sinh trắc học khi đổi sinh trắc học hệ điều hành.
- FR-03: quyền và hộp thoại hệ điều hành khi xóa bản gốc thư viện.
- FR-04: thông báo khi chủ đổi cấu hình. FR-05: giới hạn 3 space tham gia khi nhận lời mời.
- FR-06: quyền rời space; sở hữu dữ liệu space khi thành viên rời/xóa tài khoản.
- FR-08/FR-09: điều kiện kỹ thuật của chế độ Tự do; space không xem ngoại tuyến.
- FR-10: tín hiệu chụp màn hình iOS đến sau khi ảnh đã lưu; phạm vi tạm khóa; nội dung watermark.
- FR-11: bảng lựa chọn kiến trúc truy cập cloud (A/B/C); giả định iCloud chỉ cho iOS↔iOS.
- FR-14: khôi phục space sau khi thành viên xóa, recovery khi hết hạn.
- §10: In-App Purchase/Google Play Billing.
- AC-21…AC-28; R13…R15; cập nhật G0, G4, G6.

Bản 1.0 được giữ nguyên tại `spec-ung-dung-ket-anh-video.v1.0.md`.
