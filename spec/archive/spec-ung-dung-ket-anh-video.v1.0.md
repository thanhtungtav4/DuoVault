# Đặc tả sản phẩm và nghiệp vụ — Két riêng tư & Space chia sẻ

**Phiên bản:** 1.0 — 12/12/2026  
**Trạng thái:** Spec để duyệt; chưa triển khai  
**Nền tảng:** iOS và Android · **Ngôn ngữ:** Tiếng Việt, tiếng Anh  
**Đối tượng:** Chủ sản phẩm, thiết kế, kỹ thuật, kiểm thử, vận hành và chuyên gia bảo mật

## 1. Mục tiêu và cách đọc

Ứng dụng cho phép người dùng lưu ảnh/video trong két cá nhân trên điện thoại và chia sẻ chọn lọc qua một space riêng cho hai người. Bảo mật thực tế, hiệu năng và trải nghiệm là ưu tiên; dịch vụ cần có khả năng mở rộng toàn cầu. Không cam kết lịch phát hành trước khi kiểm chứng kỹ thuật và kiểm toán bảo mật.

- **[Đã thống nhất]:** quyết định trong phỏng vấn; dùng làm yêu cầu sản phẩm.
- **[Đề xuất]:** quy tắc bổ sung để các luồng hoàn chỉnh; cần chủ sản phẩm duyệt.
- **[Cần kiểm chứng]:** chưa đủ bằng chứng kỹ thuật/vận hành để cam kết; có điều kiện đạt ở §19.
- **[Chưa chốt]:** cần quyết định trước khi thiết kế chi tiết hoặc phát hành.

Từ “phải” trong tài liệu là mục tiêu hoặc điều kiện nghiệm thu của phương án được chọn, không phải khẳng định hệ thống đã có khả năng đó.

## 2. Ranh giới sản phẩm

### 2.1. MVP [Đã thống nhất]

Két cá nhân ngoại tuyến; nhập/xem/xuất ảnh và video; mã hóa đầu cuối và space hai người; tài khoản email/OTP và passkey tùy chọn; thiết bị tin cậy; khôi phục; space với quyền và thời hạn; kiểm soát xem; cloud người dùng; cloud dự phòng trả phí; sao lưu két; lịch sử và thông báo; gói miễn phí/trả phí; xóa, khôi phục và chuyển chủ; tiếng Việt/Anh.

### 2.2. Sau MVP [Đã thống nhất]

Space nhóm; truyền trực tiếp giữa hai điện thoại; xử lý đầy đủ Live Photo/Motion Photo, ảnh RAW, PDF và Word. Khi hỗ trợ ảnh động/RAW, bản đầy đủ trong két được giữ; bản trong space chỉ cần là ảnh thông thường. Với PDF/Word, người được mời chỉ xem trong ứng dụng, không sửa/xuất.

Không thiết kế space như hệ thống quản trị doanh nghiệp hoặc chat đầy đủ trong MVP. Chức năng gói trả phí ngoài hạn mức và cloud dự phòng chưa chốt.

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

**Phân biệt quyền và khóa:** kiểm tra quyền online, chặn nút xuất và che màn hình ràng buộc ứng dụng chính thức. Khi người xem đã được cấp khóa và nhận ciphertext, thu hồi quyền không chứng minh xóa được khóa hay dữ liệu đã giữ trên thiết bị bị can thiệp. Xoay khóa chỉ bảo vệ quyền truy cập về sau; không thu hồi plaintext/ciphertext và khóa đã bị sao chép. Các giới hạn này phải hiển thị trước khi chủ xác nhận chia sẻ.

### 4.2. Đường biên và dữ liệu hệ thống

Nội dung, ảnh thu nhỏ, tiêu đề, tên gốc, EXIF và khóa giải mã được bảo vệ; máy chủ không nhận plaintext hay khóa giải mã dưới dạng có thể đọc. Hệ thống vẫn có thể xử lý email, định danh tài khoản/thiết bị, quan hệ thành viên, thời điểm, trạng thái quyền, kích thước và dữ liệu vận hành cần thiết. Danh mục metadata thực tế, thời hạn lưu và bên nhận phải được lập data map và công bố trong chính sách riêng tư. Không khẳng định hệ thống “không biết gì về người dùng”.

### 4.3. Thiết kế mật mã [Đề xuất; bắt buộc thẩm định độc lập]

- Dùng thư viện uy tín, được duy trì, kiểm toán và hỗ trợ cả hai nền tảng. Tệp lớn dùng streaming authenticated encryption có kiểm tra tính toàn vẹn theo phần và hỗ trợ truy cập phần phù hợp trình phát; không tự viết thuật toán hay tự ghép nonce/chunk.
- Khóa ngẫu nhiên riêng cho mỗi tệp; khóa tệp được bọc bởi khóa không gian/két phù hợp; định dạng có phiên bản, mô tả thuật toán và cơ chế di trú. Quy trình chống sửa đổi/tráo tệp, cắt cụt và phát lại phiên bản cũ phải được đánh giá; AEAD theo phần không tự giải quyết mọi rollback.
- Khóa két được bọc độc lập cho mật khẩu/khôi phục và cho thiết bị tin cậy khi bật sinh trắc học. Bản bọc thiết bị bảo vệ bằng API hệ điều hành; không lưu mật khẩu hoặc khóa plaintext trong log, cloud hay analytics.
- Dẫn xuất từ mật khẩu dùng Argon2id hoặc phương án được chuyên gia duyệt; tham số chuẩn hóa, salt ngẫu nhiên, có phiên bản và được đo trên máy thấp nhất hỗ trợ. Chống đoán offline phụ thuộc độ mạnh mật khẩu và tham số, không phụ thuộc giới hạn nhập OTP trên server.
- Thiết bị mới chỉ nhận khóa sau khi xác minh thiết bị đang tin cậy hoặc khôi phục hợp lệ. Mời/chuyển khóa phải gắn với danh tính khóa đã xác minh; chống thay khóa công khai và tấn công trung gian. Khi mất hết khóa, đăng nhập email không khôi phục được dữ liệu.
- Xóa key khỏi bộ nhớ, dữ liệu tạm và ảnh xem trước theo khả năng nền tảng; không hứa xóa vật lý tuyệt đối trên bộ nhớ flash.

## 5. Luồng tài khoản, két và khôi phục

### FR-01. Tạo tài khoản và két

1. Nhập email; xác nhận OTP. Có thể đăng ký passkey.
2. Tạo mật khẩu/cụm mật khẩu két; thông báo nếu mật khẩu yếu. [Đề xuất: ngưỡng và chính sách cụ thể do kiểm thử và chuyên gia duyệt.]
3. Sinh khóa; thiết lập khóa/cụm khôi phục theo lựa chọn; hướng dẫn cất ở nơi độc lập. Cho phép chọn tệp hoặc cụm từ, không tự động tải bản không bảo vệ lên cloud.
4. Giới thiệu sao lưu mã hóa và cho phép bỏ qua; đề nghị bật sinh trắc học.
5. Khi mất cả bản dữ liệu, thiết bị tin cậy và khóa khôi phục, không hứa có thể lấy lại nội dung.

### FR-02. Mở két, đổi thiết bị, đặt lại mật khẩu

- Mở bằng sinh trắc học nếu đã bật hoặc mật khẩu két; khóa theo cài đặt và khi rời nền theo chính sách nền tảng.
- Thêm thiết bị: email xác thực tài khoản; thiết bị mới phải được thiết bị tin cậy xác minh hoặc sử dụng cơ chế khôi phục hợp lệ. Thông báo trong ứng dụng và qua email. Nếu không có thiết bị tin cậy, không dùng riêng OTP để cấp khóa.
- Quên mật khẩu nhưng còn thiết bị đã có khóa: sau sinh trắc học hợp lệ, cho đặt mật khẩu mới bằng cách bọc lại khóa, không bắt buộc mã hóa lại toàn bộ media. Bảo đảm xác thực gắn với thao tác truy xuất khóa; thay đổi sinh trắc học của hệ điều hành xử lý theo chính sách bảo mật thực tế.
- Người được mời mất thiết bị có thể dùng khôi phục hoặc được chủ xác minh và cấp lại quyền cho thiết bị mới. Chủ chỉ làm được điều này nếu còn quyền truy cập và khóa cần thiết; không thể phục hồi dữ liệu không còn bản mã hóa hay khóa.

### FR-03. Nhập và xuất két

Chọn ảnh/video bằng trình chọn hệ điều hành; hiển thị dung lượng, tiến trình, lỗi và tình trạng thành công theo tệp. Ước tính không gian cần thiết, kiểm tra thiếu dung lượng trước và trong xử lý; xử lý tệp tạm an toàn khi bị ngắt. Bản gốc thư viện chỉ xóa sau xác nhận rõ ràng của người dùng khi nhập đã thành công; không khẳng định đã xóa các bản khác, mục đã xóa gần đây hay cloud.

Xem ảnh, phát và tua video trong két. Người sở hữu có thể xuất bản plaintext khỏi két cá nhân sau xác nhận; giải thích bản xuất được ứng dụng ngoài quản lý và không còn được két bảo vệ.

## 6. Space: tạo, mời và phân quyền

### FR-04. Tạo space

Chủ tạo space, chọn cloud mặc định, cấu hình: quyền thành viên, chế độ truy cập, thời hạn, hành vi hết hạn, watermark, chính sách thiết bị không xác định bảo vệ, quyền xóa và cơ chế xóa ngay/khôi phục 24 giờ. Trước xác nhận, hiển thị giới hạn 5 GB, dung lượng cloud còn trống nếu biết, bản space độc lập bản gốc, không đảm bảo chống sao chép và tác động lên hai người. Đếm thời hạn từ lúc tạo; ngày giờ hiển thị theo múi giờ địa phương nhưng lưu và đánh giá theo UTC [Đề xuất].

### FR-05. Mời và cấp khóa

Tạo mã/đường dẫn có hạn và hạn chế sử dụng [thời gian cụ thể chưa chốt]. Người nhận đăng nhập, mở lời mời; hai bên đối chiếu mã/QR qua kênh tin cậy theo UX xác minh được kiểm duyệt. Chủ xác nhận đúng tài khoản/khóa trước khi mã hóa và cấp khóa space cho thiết bị thành viên. Lời mời không chứa khóa plaintext, không cho phép chỉ có link là có quyền giải mã. Có thể hủy hoặc hết hạn lời mời; thao tác tham gia phải idempotent.

### FR-06. Ma trận quyền MVP

| Tác vụ | Chủ | Thành viên |
|---|---|---|
| Xem khi đáp ứng chính sách và xác thực | Có | Có, khi được cấp quyền |
| Thêm ảnh/video | Có | Nếu được cấp quyền thêm |
| Xóa bản space do chính mình thêm | Có | Nếu được cấp quyền |
| Xóa bản space do người kia thêm | Chưa xác định ngoại lệ ngoài xóa cả space [Cần duyệt] | Không trong MVP |
| Thu hồi thành viên/thay cấu hình | Có | Không |
| Xóa cả space | Có | Nếu được chủ cấp quyền |
| Khôi phục trong thời hạn | Có | Không |
| Xem nhật ký | Có | Có khi còn là thành viên |
| Xuất/tải nội dung từ giao diện space | Không | Không |

Xóa tài khoản/space không xóa bản gốc trong két người khác. Chủ rút quyền phải chặn phiên khi dịch vụ và máy khách xác nhận được; cập nhật bộ khóa khi cần để bảo vệ dữ liệu tương lai. Lưu ý giới hạn đã nêu tại §4.

### FR-07. Thêm nội dung và tối ưu

Người thêm chọn bản từ két. Bản gốc luôn giữ riêng; bản space là bản sao riêng. Mặc định chất lượng gốc; có thể tạo bản tối ưu cục bộ. Loại bỏ metadata vị trí khỏi bản space bằng xử lý phù hợp từng định dạng; kiểm tra cả metadata liên quan trong video, ảnh thu nhỏ và bản tối ưu. Không hứa xóa được nội dung vị trí nằm trong chính hình ảnh. Không gửi plaintext đến server để xử lý. Nếu không thể loại bỏ vị trí đáng tin cậy, không đưa tệp vào space cho đến khi có cách xử lý đã kiểm chứng; báo rõ lý do [Đề xuất].

Bản xem nhanh và bản gốc trong space đều được bảo vệ và tính quota; chức năng “xem chất lượng gốc” không tạo nút xuất. Lựa chọn tạo bản gốc cùng bản tối ưu phải được giải thích do phát sinh thêm dung lượng.

## 7. Quy tắc truy cập và phiên xem

### FR-08. Ba chế độ

- **Tự do:** thành viên được cấp quyền xem khi có mạng; chủ không cần online.
- **Cùng online:** chủ chọn: (i) cả hai mở ứng dụng và online, (ii) cả hai cùng mở space, hoặc (iii) thành viên gửi yêu cầu và chủ chấp thuận từng phiên. Khi không còn điều kiện, ngừng/ẩn theo chính sách phiên; không dùng trạng thái online như bằng chứng con người đang nhìn màn hình.
- **Theo thời hạn:** chọn 1 giờ, 24 giờ, 7 ngày, 30 ngày hoặc tự đặt [các mức là đề xuất UI]. Tính từ khi tạo; khi hết hạn theo cấu hình, ngừng quyền thành viên và cho chủ gia hạn, hoặc xóa cho cả hai.

Mỗi lần vào space phải xác thực sinh trắc học hoặc mật khẩu két. Lúc có mạng, ứng dụng xác minh tài khoản, thiết bị, thành viên, trạng thái space, thời hạn và chính sách trước khi cấp phiên. [Đề xuất] Dùng lease ngắn và kênh sự kiện để cập nhật thu hồi; giá trị chính xác và sai lệch đồng hồ cần kiểm chứng.

### FR-09. Mất mạng, thu hồi và hoạt động nền

Nếu đang xem và mạng mất, cho tối đa 30 giây để khôi phục; khi có lại mạng phải kiểm tra quyền trước khi tiếp tục. Sau 30 giây không xác minh được, dừng/ẩn nội dung. Nếu nhận thu hồi hoặc hết hạn khi kết nối được, dừng ngay; khi offline không thể cam kết nhận tức thời. Két cá nhân vẫn có thể sử dụng ngoại tuyến. Ẩn nội dung khi chuyển nền và che ảnh xem trước ở app switcher; quy tắc tiếp tục phiên cần xác thực lại và kiểm tra quyền.

### FR-10. Chống chụp và sự kiện

Màn hình space không có xuất/tải/chia sẻ; áp dụng cho cả hai. Watermark do chủ bật/tắt. Android dùng cơ chế bảo vệ hệ thống phù hợp; iOS nghiên cứu khả năng che nội dung khi chụp/ghi, đồng thời dùng API công khai để phát hiện trạng thái thu màn hình khi phù hợp. Khi **phát hiện được** sự kiện chụp/ghi lúc nội dung nhạy cảm đang hiển thị: cảnh báo thành viên, báo chủ, tạm khóa; chỉ chủ mở lại. Không hứa phát hiện được thao tác bị hệ điều hành chặn, chụp bằng thiết bị khác hoặc mọi phương pháp sao chép; phân biệt “bị chặn” và “được phát hiện” trong log.

Chủ chọn chính sách thiết bị không đạt/không xác định: chặn xem hoặc cho xem sau cảnh báo. Không giả định app có thể tự chứng minh chống chụp hoạt động trên mọi máy. Phải xây dựng danh sách hỗ trợ và xử lý unknown; không quảng bá thiết bị “an toàn” chỉ vì không phát hiện lỗi. Với iOS, giải pháp dựa trên cấu trúc nội bộ chưa được Apple tài liệu hóa phải được đánh giá rủi ro tương thích và App Review trước khi chọn; không coi cách của Telegram là bảo đảm có thể tái sử dụng.

## 8. Cloud, sao lưu và tính khả thi

### FR-11. Lưu trữ và kết nối

Cloud mặc định người dùng chọn trong Google Drive/OneDrive/iCloud. Không mặc định các nhà cung cấp có cùng API, quyền hoặc tính năng chạy nền. Không thu thập mật khẩu cloud; dùng luồng ủy quyền của nhà cung cấp, phạm vi tối thiểu. Cần kiểm chứng chủ cloud và thành viên dùng được gì trên từng cặp iOS/Android; trường hợp thành viên phải có tài khoản nhà cung cấp, phạm vi quyền hoặc cần dịch vụ trung gian phải được hiển thị trước khi mời.

**Google Drive:** `appDataFolder` không hỗ trợ chia sẻ tệp; không được mô tả luồng chia sẻ như thể có thể cấp trực tiếp folder ẩn đó. Cần so sánh folder/tệp có thể chia sẻ chỉ chứa ciphertext với một kiến trúc truy cập khác, xét OAuth, chia sẻ, quota, range request, chi phí và rò rỉ metadata. Cloud cá nhân có thể để người được cấp quyền truy cập ciphertext ngoài app; điều này không đồng nghĩa plaintext công khai, nhưng cũng không bảo đảm không thể trích xuất khi họ có khóa.

**iCloud/OneDrive:** kiểm chứng thực tế từng nền tảng, quyền truy cập chéo, xác thực, background upload, chia sẻ, dữ liệu bị di chuyển/xóa và giới hạn nhà cung cấp. Không lấy trải nghiệm iCloud trên iOS làm bằng chứng Android truy cập được API tương đương.

### FR-12. Fallback và phục hồi

Người dùng có thể bật tự chuyển sang cloud cá nhân dự phòng đã kết nối; chỉ thực hiện khi còn bản nguồn đọc được hoặc bản sao hợp lệ. Chuyển bằng ciphertext, xác minh tính toàn vẹn và hoàn tất trước khi xóa bản nguồn; nếu lỗi dừng và hiển thị trạng thái. Khi đề xuất dùng **cloud của ứng dụng**, phải hỏi trước từng lần theo lựa chọn hiện tại; gói trả phí mới dùng được. Nếu gói miễn phí không có cloud khả dụng, báo không khả dụng và hướng dẫn kết nối nhà cung cấp; không tự nâng cấp hay tự dùng cloud trả phí.

Người dùng ngắt kết nối hoặc xóa tệp trực tiếp: hiển thị lỗi, cho kết nối lại hoặc tạo lại nội dung còn bản gốc khi được đồng ý. Thành viên tự bổ sung lại nội dung họ từng thêm nếu không còn bản sao/khóa hợp lệ. Phục hồi từng phần không thông báo sai là đã khôi phục đủ.

### FR-13. Sao lưu két

Người dùng chọn thủ công/tự động, Wi-Fi mặc định cho tải lên, có quyền cho mạng di động. Sao lưu được mã hóa trước khi gửi; biểu diễn phiên bản, tiến trình, lần thành công gần nhất, lỗi và khôi phục thử. Lưu khóa khôi phục độc lập với dữ liệu sao lưu; khôi phục phải có cả dữ liệu và khóa. Thiết bị/iOS có thể giới hạn chạy nền; tự tiếp tục “khi có thể”, không hứa hoàn tất ngay sau khi đóng ứng dụng. Không đưa bản giải mã tạm vào backup mặc định của hệ điều hành.

## 9. Xóa, khôi phục và chuyển quyền

### 9.1. Trạng thái và ưu tiên [Đề xuất để triển khai nhất quán]

| Trạng thái | Hiệu lực |
|---|---|
| Draft / Invited | Space tạo nhưng chưa đủ hai người; theo hạn mức và thời hạn đã chọn. |
| Active | Đáp ứng các điều kiện truy cập. |
| Locked | Bị khóa bởi sự kiện bảo mật, vượt gói, mất cloud hoặc chính sách; nêu lý do cụ thể. |
| Delete pending local | Máy gửi chưa liên lạc được dịch vụ; không tuyên bố thiết bị kia đã bị khóa. |
| Delete pending provider | Dịch vụ đã chặn quyền; việc xóa ở cloud đang chờ. |
| Recovery hold | Được khôi phục trong 24 giờ; dữ liệu và nhật ký chưa xóa hoàn toàn. |
| Deleted | Đã hoàn tất các bước xóa ứng dụng có thể xác nhận; không khẳng định xóa bản ngoài hệ thống hoặc toàn bộ sao lưu nhà cung cấp. |

Quyền thu hồi, hết hạn, tạm khóa và xóa phải được kiểm tra lại khi kết nối; trạng thái xóa và giao dịch di chuyển có thể thử lại an toàn. Nếu cloud không xác nhận xóa, hiện “đang chờ xóa”, không hiện “đã xóa vĩnh viễn”.

### FR-14. Xóa và khôi phục

Chủ chọn từ lúc tạo xóa ngay hoặc khôi phục 24 giờ. Người được cấp quyền có thể xóa cho cả hai. Nếu có recovery hold, chủ có thể khôi phục kể cả khi người còn lại yêu cầu xóa; giao diện phải nói rõ trước xác nhận. Nhật ký giữ trong 24 giờ để khôi phục cùng space, sau đó xóa. Ảnh gốc trong két mỗi người không tự xóa. Thời điểm bắt đầu 24 giờ, đồng hồ chuẩn, xử lý yêu cầu xóa offline và grace hết hạn trong lúc provider lỗi cần thống nhất tại thiết kế chi tiết [Chưa chốt].

### FR-15. Chuyển chủ và xóa tài khoản

Khi xóa tài khoản, người dùng chọn xóa các space mình tạo hoặc chuyển chủ. Chuyển vai trò không cần người kia phê duyệt từng lần, nhưng người nhận phải đã kết nối và cấp quyền cloud thích hợp; không thể cưỡng chế truy cập cloud chưa được cấp quyền. Nếu không đủ điều kiện thì chưa chuyển. Xác định an toàn danh tính/khóa của chủ mới và xác minh sao chép dữ liệu; không xóa nguồn trước khi xác nhận chuyển thành công.

Nếu nhận chuyển chủ vượt hạn mức, space bị khóa. Người nhận có 7 ngày xử lý; hết hạn vẫn khóa và giữ dữ liệu cho đến khi xử lý, không tự xóa. [Cần chốt] Cách tính quota, lưu trữ và bảo trì khi giữ vô thời hạn.

Nếu space không chuyển được khi xóa tài khoản: trước xác nhận, liệt kê space sẽ bị xóa và nói rõ không thể khôi phục; sau xác nhận, tự yêu cầu xóa space ngay cùng tài khoản, không áp dụng 24 giờ. Nếu provider offline, khóa khi server nhận lệnh, giữ trạng thái yêu cầu xóa và chỉ báo hoàn tất khi xác nhận được theo chính sách. [Cần chốt] Phương thức giữ quyền xóa provider sau khi tài khoản ứng dụng đóng, hạn thử lại và xử lý nếu ủy quyền bị thu hồi. Nếu không thể xử lý xác thực/xóa an toàn, không được tuyên bố xóa hoàn tất.

Khi xóa tài khoản, hỏi giữ hay yêu cầu xóa bản sao lưu cá nhân trên cloud; giải thích ảnh hưởng và khả năng thao tác phụ thuộc nhà cung cấp.

## 10. Gói, quota và thanh toán

### Quy định đã chọn

- Miễn phí: tạo 1 space, tham gia tối đa 3 space do người khác tạo; tổng 5 GB bản mã hóa thực tế trong các space mình tạo, gồm bản tối ưu. Quota này không tính két cá nhân và sao lưu két.
- Trả phí: tăng dung lượng và có thể thêm space/quyền nâng cao; cloud ứng dụng là lựa chọn trả phí. Giá, hạn mức, khu vực, chu kỳ và tính năng trả phí chưa chốt.
- Cần hiển thị quota ứng dụng và dung lượng nhà cung cấp như hai giới hạn độc lập. 5 GB tệp plaintext có thể không vừa 5 GB ciphertext, đặc biệt khi lưu thêm bản tối ưu.
- [Đề xuất] Thống nhất đơn vị GB hoặc GiB trên UI và cách tính overhead; quota đặt chỗ khi upload, giải phóng khi hủy/xóa được xác nhận, thao tác lặp không tính đôi. Mức tính dữ liệu trong recovery hold và bản sao di chuyển cần xác định trước triển khai.
- [Đề xuất] Quá hạn thanh toán hoặc downgrade: không âm thầm xóa; báo trạng thái, chặn thao tác vượt quota và có đường xử lý. Quy tắc cụ thể, hoàn tiền, thuế và tích hợp thanh toán phải chốt theo thị trường và chính sách cửa hàng trước khi công bố.

## 11. Lịch sử và thông báo

Nhật ký gồm tham gia/rời, thêm/xóa nội dung, thay đổi quyền, thu hồi, tạm khóa, yêu cầu xóa/khôi phục và chuyển chủ; cả hai thành viên còn quyền xem được. Giữ 90 ngày khi space tồn tại; không ghi từng lượt xem. Xóa cùng space; recovery 24 giờ giữ nhật ký tới khi xóa hoàn tất. [Đề xuất] Nhật ký cần chống sửa/xóa không có quyền, hiển thị múi giờ và phân biệt sự kiện do hệ thống nhận với sự kiện ứng dụng không thể quan sát; bảo vệ tên tệp/metadata nhạy cảm. Không dùng log làm bằng chứng tuyệt đối về việc không có sao chép.

Push/email cho thiết bị mới, sự kiện bảo mật và nội dung mới; không push từng lượt xem. Nội dung push mặc định không kèm ảnh, tên tệp hay nội dung nhạy cảm. Khi gửi thất bại, ghi trạng thái và thử lại theo chính sách; không tự coi người nhận đã đọc.

## 12. Hiệu năng, trải nghiệm và khả dụng

- Mục tiêu hỗ trợ video 1–5 GB và máy tầm trung cũ; phiên bản iOS/Android tối thiểu và danh sách máy kiểm thử [Chưa chốt].
- Mã hóa/giải mã theo luồng và bộ đệm giới hạn; không nạp toàn bộ video vào RAM. Hỗ trợ tua và phát khi dữ liệu cần thiết đã nhận và xác thực, khi nhà cung cấp và định dạng hỗ trợ.
- Cho chọn bản tối ưu khi mạng di động; thông báo chất lượng và dữ liệu mạng. Bản gốc vẫn giữ trong két; xem bản gốc trong space chỉ có nếu bản đó đã được đưa lên.
- Tải lên Wi-Fi mặc định, có thể cho phép dữ liệu di động; hỗ trợ khôi phục khi nền tảng/provider cho phép, kiểm tra lại tệp và session trước khi tiếp tục. Hủy không làm mất bản gốc.
- Tình trạng dễ hiểu: chờ Wi-Fi, đang mã hóa, tải lên, đã xác nhận, bị tạm dừng, hết dung lượng, cần kết nối lại, thất bại và thử lại. Không báo thành công nếu chưa kiểm tra hoàn tất.
- [Chưa chốt] Ngưỡng P50/P95 cho mở két, xem ảnh, thời gian khởi phát video, tua, tốc độ nhập, pin/nhiệt, độ tin cậy upload; xác định qua benchmark iOS/Android, mạng Wi-Fi/4G, nội dung và mức pin thực tế. Không đưa số đo chưa có bằng chứng thành cam kết.
- [Đề xuất] Thiết kế hỗ trợ Dynamic Type/font scaling, VoiceOver/TalkBack, tương phản và thông báo không dựa riêng vào màu sắc; kiểm thử che màn hình không vô tình làm nội dung không dùng được với công nghệ hỗ trợ.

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

## 14. Đề xuất kiến trúc mức cao

1. **Ứng dụng di động:** UI, xác thực sinh trắc học, tệp, khóa thiết bị, metadata bảo vệ, tạo phiên, mã hóa, giải mã, watermark, phát media và quản lý upload.
2. **Dịch vụ ứng dụng:** tài khoản, OTP/passkey, đăng ký thiết bị, lời mời, chính sách/quyền, thuê bao/quota, trạng thái xóa, nhật ký và thông báo; không nhận khóa giải mã có thể đọc hoặc plaintext media.
3. **Lưu trữ:** adapter Google Drive/OneDrive/iCloud và cloud ứng dụng; năng lực hỗ trợ riêng cho từng provider; không đưa token cloud vào app của người khác. Chỉ sử dụng dịch vụ trung gian/token theo thiết kế đã kiểm toán; ghi rõ trách nhiệm lưu ciphertext, API metadata và băng thông.
4. **Quan sát:** đo lỗi, độ trễ, hiệu suất, quota và bảo mật không chứa nội dung/khóa. Tránh ghi email, link mời, token, nội dung hoặc tên tệp nhạy cảm vào log.
5. **Mở rộng:** tách nghiệp vụ quản lý quyền khỏi các tác vụ upload/xóa bất đồng bộ; idempotency, retry có backoff, giới hạn tải và cơ chế phục hồi trạng thái. Chi phí storage/egress/API/TURN/OTP/audit/DR và số người dùng cần mô hình riêng.

**Lựa chọn framework:** Flutter kết hợp native từng nền tảng là phương án cần đánh giá; chưa cam kết đến khi benchmark video, luồng khóa, bảo vệ màn hình, chạy nền và bảo trì chứng minh phù hợp. Tuyệt đối không tự tạo thư viện mật mã chỉ để dùng chung code.

## 15. Nghiệp vụ tham khảo: hành trình chính

### H1 — Tạo két và nhập video

Người dùng xác nhận email → tạo két và phương án khôi phục → có thể bỏ qua sao lưu hoặc thiết lập → chọn video → hệ thống kiểm tra dung lượng/loại tệp → mã hóa → xác nhận kiểm tra hoàn tất → hiển thị trong két → người dùng tự chọn có yêu cầu xóa bản gốc thư viện. Nếu lỗi, giữ bản gốc và hiển thị lỗi theo tệp.

### H2 — Tạo space và mời

Chủ chọn cloud, quyền và thời hạn → xác nhận giới hạn sao chép và phí nếu có → tạo space → gửi mã/link mời → người nhận xác thực → hai bên xác minh danh tính khóa → chủ cấp quyền → thành viên mở space bằng xác thực. Trước quyền xem không cấp khóa cho người chưa được xác minh.

### H3 — Chia sẻ video 5 GB

Chủ chọn video → hiển thị dung lượng mã hóa ước tính + bản tối ưu và quota thực → nếu thiếu, đề nghị xóa bớt/nâng cấp/tối ưu → loại bỏ vị trí của bản chia sẻ → mã hóa và upload theo Wi-Fi → xác nhận lưu thành công → thông báo thành viên. Nếu mạng ngắt, lưu trạng thái và tiếp tục khi có thể. Gói miễn phí không đảm bảo video plaintext đúng 5 GB sẽ vừa quota 5 GB.

### H4 — Người xem chụp màn hình

Ứng dụng áp dụng bảo vệ trên thiết bị. Nếu **thực sự nhận được** tín hiệu chụp/ghi hợp lệ trong màn hình nhạy cảm, ẩn nội dung, tạm khóa thành viên, ghi sự kiện và thông báo chủ; chủ kiểm tra rồi mở lại. Không hứa có thể nhận biết thao tác đã bị chặn hoặc mọi loại quay/chụp.

### H5 — Thành viên xóa space

Nếu chủ đã cấp quyền xóa, thành viên thấy cảnh báo về bản gốc và chế độ khôi phục; xác nhận → ứng dụng gửi yêu cầu → server xác nhận thì ngừng quyền → xóa ngay hoặc giữ 24 giờ theo cấu hình → trạng thái cloud phản ánh xác nhận thực tế. Chủ có thể khôi phục trong 24 giờ dù thành viên yêu cầu xóa.

### H6 — Đổi máy hoặc mất máy

Đăng nhập email trên máy mới → không cấp khóa chỉ dựa vào OTP → xác nhận qua thiết bị tin cậy hoặc khóa khôi phục; khôi phục nội dung từ bản sao. Với space của người khác, có thể nhờ chủ xác minh và cấp lại quyền nếu chủ còn khóa và dữ liệu. Nếu không đủ khóa/dữ liệu, hiển thị giới hạn và hướng xử lý, không tự hứa khôi phục.

## 16. Mô hình dữ liệu logic

| Đối tượng | Thuộc tính chính | Bảo vệ và quan hệ |
|---|---|---|
| Account | ID, email, trạng thái, gói | Định danh và metadata dịch vụ; không lưu khóa plaintext. |
| Device | ID, khóa công khai, trạng thái tin cậy, thời gian | Đăng ký và xác minh với vật liệu khóa; thu hồi thiết bị. |
| Vault | ID, cấu hình khóa bọc, trạng thái backup | Mỗi người có két; cấu trúc và metadata nhạy cảm bảo vệ. |
| VaultItem | ID, loại, dung lượng, vị trí bản mã hóa | Bản gốc trong két, thuộc người thêm. |
| Space | ID, chủ, provider, trạng thái, chính sách truy cập/xóa, hạn | Tối đa 2 thành viên MVP, version chính sách. |
| Membership | Account/device, vai trò, quyền, trạng thái | Liên kết lời mời, khóa bọc và quyền theo phiên bản. |
| SpaceItem | ID, người thêm, bản mã hóa, bản tối ưu, kích thước | Độc lập VaultItem; không lưu tên/vị trí plaintext nếu không cần thiết. |
| StorageConnection | Chủ kết nối, provider, trạng thái/quyền | Token bảo vệ và thu hồi; không chia sẻ token plaintext giữa người dùng. |
| RecoveryBackup | Loại, phiên bản, thời điểm, trạng thái | Dữ liệu mã hóa; không xem là khóa khôi phục. |
| AuditEvent | Space, loại, người thực hiện, thời điểm, trạng thái | Không ghi từng lượt xem; 90 ngày và xóa theo vòng đời space. |
| Job | ID idempotency, loại upload/xóa/chuyển, trạng thái, retry | Cho phép phục hồi an toàn; không xác nhận sai thành công. |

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
| AC-12 | 5 GB quota gần đầy | Tính bản mã hóa/bản tối ưu; không upload vượt quota; đưa lựa chọn xử lý và không mất bản gốc. |
| AC-13 | Upload video bị ngắt | Trạng thái còn chính xác; tiếp tục khi nền tảng hỗ trợ, hoặc báo cần thao tác; kiểm tra toàn vẹn trước thành công. |
| AC-14 | Đổi provider khi nguồn không còn đọc được | Không công bố chuyển thành công; báo thiếu nguồn và khôi phục phần khả dụng. |
| AC-15 | Chuyển chủ vượt gói | Khóa space, báo 7 ngày, hết hạn vẫn khóa và không tự xóa dữ liệu. |
| AC-16 | Xóa tài khoản có space không thể chuyển | Liệt kê trước khi xác nhận; sau xác nhận yêu cầu xóa ngay không khôi phục; không báo hoàn tất cloud nếu provider chưa xác nhận. |
| AC-17 | Xóa space có khôi phục | Nhật ký và dữ liệu ở trạng thái khôi phục tối đa 24 giờ, sau đó xử lý xóa; cả hai xem được lịch sử khi còn quyền. |
| AC-18 | Người miễn phí và paid fallback | Không âm thầm ghi lên cloud ứng dụng hoặc tự nâng cấp; giải thích lựa chọn và điều kiện trả phí. |
| AC-19 | Dữ liệu mã hóa bị sửa/cắt cụt | Không phát nội dung chưa xác thực; lỗi được nhận diện, không ghi plaintext/token vào log. |
| AC-20 | App switcher, thông báo và watermark | Nội dung nhạy cảm không lộ qua preview/push theo các trường hợp kiểm thử; watermark theo cấu hình chủ. |

## 18. Rủi ro và quyết định cần duyệt

| ID | Vấn đề | Trạng thái/điều kiện |
|---|---|---|
| R1 | Chặn sao chụp tuyệt đối là bất khả thi | Đã làm rõ giới hạn; UX và marketing phải phản ánh. |
| R2 | Tích hợp iCloud/Drive/OneDrive chéo nền tảng và chính sách provider | Cần prototype, kiểm thử quyền, bảo mật, quota và chi phí; chưa cam kết ba provider đều đạt. |
| R3 | iOS che ảnh chụp dùng chi tiết nội bộ của hệ thống | Cần đánh giá API công khai, tương thích, App Review; có chính sách chặn/cho phép đối với unknown. |
| R4 | Cloud ứng dụng fallback chỉ trả phí | Người miễn phí có thể không dùng được space nếu provider cá nhân không tương thích; phải giải thích trước. |
| R5 | Chủ tự chuyển quyền nhưng không thể ép cloud của thành viên | Chỉ chuyển khi cloud phù hợp đã được kết nối/cấp quyền; xử lý nguồn khi xóa tài khoản. |
| R6 | Chủ khôi phục space 24 giờ dù người còn lại xóa | Đã chọn; phải được báo rõ cho cả hai trước khi dùng và xác nhận xóa. |
| R7 | Metadata vị trí trong nhiều codec/định dạng | Cần kiểm thử theo format; không thể cam kết xóa vị trí thể hiện trong hình ảnh. |
| R8 | Giữ space bị khóa vô thời hạn sau 7 ngày | Đã chọn không tự xóa; cần dự toán chi phí, trạng thái cloud, giới hạn vận hành và chính sách thông báo. |
| R9 | Xóa provider sau khi đóng tài khoản, token hết hạn | Cần thiết kế hàng đợi/xác nhận an toàn; nếu không khả thi phải thay đổi thứ tự đóng hoặc báo dữ liệu chưa xóa. |
| R10 | Không đủ định lượng hiệu năng/giá/thiết bị | Benchmark và chủ sản phẩm duyệt trước cam kết; không tự gán SLA hay giá. |
| R11 | Xóa từng tệp do người kia thêm | Quyền chủ ngoài thao tác xóa toàn space chưa được phỏng vấn cụ thể; cần chốt trước thiết kế phân quyền. |
| R12 | Bị thu hồi sau khi đã nhận khóa | Không thể bảo đảm thu hồi dữ liệu đã sao chép; đánh giá quyền và xoay khóa chỉ bảo vệ truy cập tương lai trong giới hạn thiết bị. |

## 19. Kế hoạch kiểm chứng và cổng phát hành

**G0 — Duyệt yêu cầu:** duyệt các [Đề xuất] và đóng quyết định ảnh hưởng kiến trúc, đặc biệt R2, R5, R9, R11; chi tiết kinh doanh có thể tiếp tục để mở nếu không cản prototype.

**G1 — Prototype kỹ thuật:** ma trận iOS→iOS, Android→Android, iOS↔Android cho từng provider: đăng nhập/ủy quyền, quyền đọc ciphertext, tua/range request, upload lớn, retry nền, thu hồi/xóa, thất bại và quota; test screenshot/record/app switcher, bảo vệ iOS và quy định App Store. Không dùng kết quả một cặp thiết bị để suy ra tất cả phiên bản.

**G2 — Prototype mật mã và recovery:** review định dạng, mã hóa theo phần, khóa theo thiết bị, xác minh mời, mất máy, thiết bị bị thu hồi, thay đổi khóa, dữ liệu sửa/cắt cụt/rollback, backup, di trú provider và thất bại. Không phát hành nếu mô hình E2EE dựa trên ủy quyền server cấp lại plaintext.

**G3 — Benchmark:** xác định model máy tầm trung đại diện, OS hỗ trợ, các mức mạng/độ trễ, video, dung lượng và nhiệt độ; đo pin/RAM/P50/P95; đề xuất SLO và ngân sách chi phí theo kết quả. Tối ưu và lặp trên thiết bị thật.

**G4 — Kiểm thử nghiệp vụ:** hoàn tất AC-01 đến AC-20 cùng kiểm thử tải, truy cập đồng thời, retry, vận hành và phục hồi; có xử lý lỗi cho các nhà cung cấp và các trạng thái xóa không đồng bộ.

**G5 — Kiểm toán độc lập trước công khai:** đánh giá mật mã, app iOS/Android, backend, xác minh danh tính/thiết bị, cloud/OAuth, xử lý metadata, chống giả quyền, rủi ro sao lưu và xóa. Lỗ hổng nghiêm trọng/cao phải được xử lý và xác minh lại hoặc có quyết định phát hành chính thức bằng văn bản của chủ sản phẩm và chuyên gia bảo mật [Đề xuất].

**G6 — Phát hành:** xác nhận chính sách riêng tư, điều khoản, cửa hàng, thanh toán, ngôn ngữ, quyền riêng tư, hỗ trợ người dùng và playbook sự cố, khôi phục/khóa tài khoản; quy định SLA/SLO chỉ sau khi đo và duyệt. Nếu provider chưa đạt, cho phép cloud ứng dụng trả phí sau khi hỏi; không tự động thay đổi quyết định thành “miễn phí” hay hứa đủ cả ba provider.

## 20. Tài liệu tham khảo chính

1. [Google Tink — mã hóa tệp lớn bằng Streaming AEAD](https://developers.google.com/tink/encrypt-large-files-or-data-streams) và [chi tiết Streaming AEAD](https://developers.google.com/tink/streaming-aead).
2. [OWASP — hướng dẫn Argon2id và tham số](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html).
3. [Android — Android Keystore](https://developer.android.com/privacy-and-security/keystore) và [bảo vệ màn hình nhạy cảm](https://developer.android.com/security/fraud-prevention/activities).
4. [Apple — xác thực sinh trắc học với Keychain](https://developer.apple.com/documentation/localauthentication/accessing-keychain-items-with-face-id-or-touch-id), [thông báo chụp màn hình](https://developer.apple.com/documentation/uikit/uiapplication/userdidtakescreenshotnotification), [App Review Guidelines](https://developer.apple.com/app-store/review/guidelines/).
5. [Mã nguồn Telegram iOS — cơ chế bảo vệ lớp hiển thị](https://github.com/TelegramMessenger/Telegram-iOS/blob/master/submodules/UIKitRuntimeUtils/Source/UIKitRuntimeUtils/UIKitUtils.m) và [Telegram FAQ — giới hạn chống sao chép](https://telegram.org/faq).
6. [Google Drive — giới hạn chia sẻ appDataFolder](https://developers.google.com/workspace/drive/api/guides/appdata), [tổng quan Drive API](https://developers.google.com/workspace/drive/api/guides/about-sdk).
7. [IETF RFC 8656 — TURN và chi phí trung chuyển](https://www.rfc-editor.org/rfc/rfc8656.pdf#page=7).
