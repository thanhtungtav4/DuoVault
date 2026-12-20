# ADR-0012: Cloud ứng dụng chỉ cho gói trả phí qua broker/proxy, kiến trúc chốt trước M2/beta thật, nhà cung cấp và chi phí do Smith quyết trước G6

- **Trạng thái:** Đề xuất (kiến trúc chốt trước M2/beta thật; nhà cung cấp/vùng/chi phí Smith quyết trước G6)
- **Ngày:** 2026-12-20
- **Liên quan:** [spec §2.1, FR-11, FR-12, §10](../../spec/spec-ung-dung-ket-anh-video.md); [data-map mục 2](../process/data-map.md); [ADR-0005](0005-oci-singapore-arm.md); [ADR-0009](0009-moi-truong-domain-cach-ly.md); [quyết định CTO mục 15, CTO-OWNER-01](../process/cto-decisions-2026-12-20.md); O11, O12

## Bối cảnh

MVP đã thống nhất có cloud ứng dụng làm phương án dự phòng cho gói trả phí, bên cạnh cloud cá nhân của chủ (Google Drive/OneDrive; iCloud không giả định đạt vai trò provider space). Cloud ứng dụng khác cloud cá nhân ở chủ sở hữu, token và hệ quả xóa nên không gộp chung một dòng trong data-map. Dịch vụ chịu chi phí/quota lưu trữ của cloud ứng dụng, nên nhà cung cấp, vùng và chi phí là quyết định chi tiền thuộc Smith (CTO-OWNER-01), trong khi kiến trúc truy cập phải chốt trước khi M2 xây space lõi trên nó và trước beta thật.

## Quyết định

Chỉ các điểm đã có nguồn chốt dưới đây được ghi nhận; ADR này không chọn nhà cung cấp, vùng hay mức chi nào thay Smith.

- **Chỉ gói trả phí:** cloud ứng dụng chỉ dành cho gói trả phí (spec §2.1, FR-11). Gói miễn phí không có cloud khả dụng thì báo không khả dụng và hướng dẫn kết nối nhà cung cấp cá nhân; không tự nâng cấp hay tự dùng cloud trả phí (FR-12).
- **Hỏi trước từng lần fallback:** khi đề xuất dùng cloud của ứng dụng phải hỏi trước từng lần theo lựa chọn hiện tại của người dùng (FR-12); không tự chuyển, không ghi âm thầm sang cloud ứng dụng khi cloud cá nhân lỗi/thiếu dung lượng.
- **Qua broker/proxy như provider cá nhân:** thành viên không truy cập trực tiếp cloud ứng dụng; mọi đọc/ghi ciphertext đi qua broker/proxy sau kiểm tra quyền như cloud cá nhân (FR-11), server không thấy bản rõ và không có khóa giải mã. Vé, fence và kiểm online/CAS cho thao tác phá hủy áp dụng như mọi provider.
- **Quota không rõ thì fail-closed chặn ghi:** cloud ứng dụng không rõ dung lượng trống thì chặn ghi mới; hiển thị quota ứng dụng và dung lượng nhà cung cấp như hai giới hạn độc lập (spec §10). Biết chắc thiếu dung lượng cũng chặn; không ghi thử rồi mới báo lỗi.
- **Đếm quota theo spec §10:** đơn vị canonical là byte; gói miễn phí 5 GiB ciphertext sau đệm trong các space mình sở hữu; suất space gói free owned 1/joined 3; cách đếm quota/suất đã chốt ngay, không chờ giá. Vượt quota/suất không tự xóa dữ liệu: chặn thao tác làm tăng dung lượng/suất, vẫn cho xem, xóa, xuất và khôi phục.
- **Xóa vật lý gồm mọi phiên bản:** xóa đối tượng trên cloud ứng dụng phải là xóa vật lý thật — gồm mọi phiên bản đối tượng, delete marker và phần tải dở (multipart chưa hoàn tất) nếu nhà cung cấp bật versioning/soft-delete, không chỉ tạo delete marker che bản hiện tại; chỉ giải phóng quota và chỉ tuyên bố đã xóa khi nhà cung cấp xác nhận đã xóa hoặc đối soát xác nhận không còn đối tượng.

## Chưa khóa

Các điểm sau **chưa khóa**; bằng chứng/quyết định cần để chốt ghi kèm:

- **Nhà cung cấp và vùng lưu trữ:** chưa chọn. OCI/Object Storage trong kế hoạch và ADR-0005 chỉ là bố trí staging/relay/sao lưu DB cho dev/staging/beta kín dữ liệu giả, không suy ra là nhà cung cấp cloud ứng dụng production. Bằng chứng cần: so sánh nhà cung cấp theo chi phí lưu trữ/băng thông, vùng, khả năng xóa vật lý mọi phiên bản/delete marker/multipart có xác minh, giới hạn tần suất và range request; quyết định chi tiền của Smith trước G6.
- **Giữ space bị khóa và bảo trì (O11):** space bị khóa vượt gói giữ bao lâu trên cloud ứng dụng, giới hạn vận hành và chính sách thông báo chưa chốt; quy tắc không tự xóa và khóa xử lý đã chốt ở spec §10 không tự suy ra thời hạn bảo trì. Bằng chứng cần: dự toán chi phí giữ dữ liệu bị khóa và quyết định của Smith trước G6.
- **Giá và hạn mức gói trả phí (O12):** chưa chốt, thuộc Smith trước G6; ADR này không ghi mức giá, hạn mức trả phí, khu vực hay tính năng trả phí nào ngoài dung lượng và cloud ứng dụng đã thống nhất ở spec §2.1/§10.
- **Compartment production:** bucket/credential/IAM của cloud ứng dụng production phải tách compartment theo ADR-0009 trước beta thật; bố trí cụ thể chưa chốt. Bằng chứng cần: thiết kế compartment production (cloud account/project, IAM, mạng, backup, CI credential, host/kernel riêng) được kiểm chứng trước beta thật, không waiver bằng bố trí một VPS staging.

## Phương án đã cân nhắc

- **Adapter S3-compatible sau interface chung:** một interface lưu trữ chung cho cloud ứng dụng (và relay/sao lưu DB khi phù hợp), nhà cung cấp cụ thể cắm sau adapter. Ưu: đổi nhà cung cấp/vùng không sửa logic space/quota/xóa; kiểm thử xóa vật lý/versioning tập trung ở adapter. Nhược: tính năng riêng của từng nhà cung cấp (lớp lưu trữ, chính sách vòng đời, xác nhận xóa) có thể không khớp interface chung và phải lộ ra thành khả năng khai báo của adapter, không giả định mọi nhà cung cấp như nhau.
- **Tích hợp riêng từng nhà cung cấp:** dùng tối đa tính năng gốc của nhà cung cấp đã chọn. Ưu: tận dụng chính sách vòng đời/xóa gốc, ít lớp trừu tượng. Nhược: khóa chặt vào nhà cung cấp trước khi Smith chốt chi phí/vùng, đổi nhà cung cấp phải viết lại đường xóa/đối soát/quota và kiểm chứng lại từ đầu.
- **Chỉ cloud cá nhân, bỏ cloud ứng dụng:** tránh chi phí lưu trữ của dịch vụ, nhưng trái phạm vi MVP đã thống nhất (cloud ứng dụng cho gói trả phí là đường lui khi provider cá nhân không đạt); bị loại.

Hướng kiến trúc để chốt trước M2/beta thật là interface chung với adapter theo nhà cung cấp, nhưng lựa chọn adapter/nhà cung cấp cụ thể vẫn chờ quyết định chi tiền của Smith; ADR này không tự chốt nhà cung cấp.

## Hệ quả

- Dễ hơn: space trên cloud ứng dụng dùng cùng đường broker/proxy, vé, fence, quota và xóa như cloud cá nhân; người dùng không bị chuyển sang lưu trữ trả phí âm thầm.
- Khó hơn: dịch vụ chịu chi phí lưu trữ/băng thông và trách nhiệm xóa vật lý có xác minh; quota không rõ phải chặn ghi nên cần đối soát dung lượng nhà cung cấp đáng tin; space bị khóa giữ dữ liệu tốn chi phí trong lúc chờ O11.
- Việc phải làm thêm: chốt kiến trúc interface/adapter trước M2; kiểm thử âm xóa vật lý mọi phiên bản/delete marker/multipart và quota fail-closed trên nhà cung cấp ứng viên; dự toán chi phí cho Smith quyết nhà cung cấp/vùng/O11/O12 trước G6; thiết kế compartment production theo ADR-0009 trước beta thật.
- Điều kiện xem lại: nhà cung cấp ứng viên không chứng minh được xóa vật lý có xác minh hoặc quota fail-closed; chi phí dự toán vượt mức Smith duyệt; hoặc provider cá nhân đạt đủ khiến nhu cầu cloud ứng dụng thay đổi phạm vi.

ADR này không tick/ký cổng nào, không tuyên bố AC nào đạt.
