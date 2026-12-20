# Checklist thương hiệu và domain DuetVault (nháp)

> **NHÁP CHƯA HIỆU LỰC — KHÔNG CÔNG BỐ.** Đây là checklist nháp nội bộ, **không phải tư vấn pháp lý**, không khẳng định quyền thương hiệu và không khẳng định bất kỳ domain nào còn trống hay mua được. Tra cứu/đăng ký thương hiệu, mua domain và mọi chi tiền/phát hành phải được **Smith duyệt** cùng tư vấn pháp lý. Checklist này **không tick ô cổng nào** trong [gates.md](../process/gates.md). Chỉ mục: [README.md](README.md).

## 1. Trạng thái tên gọi hiện tại

- **DuetVault** là tên công khai Smith chọn ngày 20/12/2026, thay tên DuoVault do trùng sản phẩm cùng tên của XTI Co. (ghi nhận trong [quyết định CTO 20/12/2026](../process/cto-decisions-2026-12-20.md) mục 15).
- **DuoVault** chỉ còn là codename nội bộ và tên repo hiện tại; không dùng làm tên công khai, tên store hay tên miền hướng người dùng. Việc đổi tên repo/package (nếu có) là quyết định riêng, không suy ra từ checklist này.
- Kiểm tra nhanh ngày 20/12/2026 chưa thấy app nào dùng tên DuetVault. **Kiểm nhanh không thay tra cứu chính thức**: chưa tra cứu cơ sở dữ liệu thương hiệu, chưa đánh giá khả năng đăng ký, phạm vi lớp hàng hóa/dịch vụ hay xung đột tại từng thị trường.

## 2. Checklist thương hiệu

- [ ] [SMITH/PHÁP LÝ CHỐT: thị trường phát hành và danh sách quốc gia/khu vực cần tra cứu thương hiệu DuetVault]
- [ ] [SMITH/PHÁP LÝ CHỐT: đơn vị/pháp lý thực hiện tra cứu chính thức, ngân sách và hạn hoàn thành]
- [ ] Tra cứu chính thức tên DuetVault (và biến thể gần) tại từng thị trường: thương hiệu đã đăng ký/đang chờ, tên doanh nghiệp, tên app trên App Store/Google Play, tên miền và tài khoản mạng xã hội liên quan.
- [ ] Đánh giá khả năng đăng ký và rủi ro xung đột, gồm sản phẩm DuoVault của XTI Co. và các tên tương tự trong cùng lĩnh vực lưu trữ/bảo mật.
- [ ] [SMITH/PHÁP LÝ CHỐT: quyết định nộp đơn đăng ký thương hiệu, lớp hàng hóa/dịch vụ, chủ sở hữu đứng tên và ngân sách]
- [ ] Kiểm tra tên hiển thị, bundle ID/package name, tài khoản nhà phát triển và trang store không dùng codename DuoVault hướng người dùng.
- [ ] Ghi kết quả tra cứu và quyết định vào hồ sơ phát hành; điều kiện G6 trong [gates.md](../process/gates.md) yêu cầu tra cứu/đăng ký chính thức xong trước phát hành.

Các ô trên chưa được đánh dấu đạt; đánh dấu chỉ khi có bằng chứng tra cứu/quyết định của Smith, không đánh dấu dựa trên kiểm nhanh.

## 3. Domain hiện tại và quyết định registrable domain

- Domain làm việc hiện tại theo D11: `duetvault.nttung.dev`, với subdomain `api.`, `app.`, `staging-api.`, `staging-app.`, `mail.`, `staging-mail.` dưới nó. Đây là subdomain của domain cá nhân `nttung.dev`, không phải registrable domain riêng của sản phẩm.
- Trước beta người dùng thật phải ghi quyết định: giữ `duetvault.nttung.dev` cho production hay chuyển sang registrable domain production riêng. [SMITH/PHÁP LÝ CHỐT: registrable domain production, việc mua/gia hạn domain và ngân sách]. Checklist này **không khẳng định domain nào còn trống**; tình trạng đăng ký chỉ xác nhận tại thời điểm Smith quyết mua qua nhà đăng ký.
- Cân nhắc khi quyết: rủi ro domain cha (chính sách DMARC `sp=reject` của `nttung.dev`, kiểm soát DNS/registrar dùng chung), thương hiệu và độ tin cậy khi người dùng thấy domain, tách biệt pháp lý/tài sản sản phẩm khỏi domain cá nhân, chi phí và công sức di trú nếu đổi sau beta.

## 4. Ảnh hưởng kỹ thuật nếu đổi domain production

Đổi registrable domain không phải đổi nhãn hiển thị; các ràng buộc sau gắn với host/domain và phải lập kế hoạch di trú, kiểm thử âm lại trước beta thật:

| Hạng mục | Ràng buộc hiện tại (D11/H8) | Hệ quả khi đổi domain |
|---|---|---|
| Passkey RP ID | RP ID bằng đúng host production (`app.duetvault.nttung.dev`); staging `staging-app.duetvault.nttung.dev`; credential môi trường này không dùng được ở môi trường kia | RP ID mới làm credential passkey cũ không xác thực được trên host mới; cần kế hoạch đăng ký lại passkey/di trú tài khoản, không hứa chuyển đổi tự động |
| Cookie phiên | `__Host-`, host-only, `Secure`, `Path=/`, cấm thuộc tính `Domain` | Cookie host cũ không gửi sang host mới; phiên đăng nhập lại; kiểm thử âm cookie đặt `Domain` cha vẫn phải đạt |
| OAuth client/redirect | OAuth client tách theo môi trường/compartment D12; redirect URI đăng ký tại Google/Microsoft | Đăng ký lại redirect URI và có thể phải xét duyệt OAuth lại; token/refresh token cũ xử lý theo quy trình thu hồi/di trú (kiểm toán ở G5) |
| Email/DMARC | Sender `mail.duetvault.nttung.dev` / `staging-mail.duetvault.nttung.dev`, SPF/DKIM selector riêng, DMARC đích `p=reject; sp=reject; pct=100; aspf=s; adkim=s` kèm `psd=n; sp=reject; np=reject`, ramp none→quarantine→reject trước beta thật | Domain mới cần SPF/DKIM/DMARC riêng và ramp lại từ đầu; không phát hành thật khi pct<100 hoặc policy lỏng hơn đích; uy tín gửi thư xây lại |
| DNS/bảo mật domain | CAA, DNSSEC, registrar lock+MFA; gỡ bản ghi DNS/delegation trước khi thả IP/hosting | Áp dụng cho domain mới từ đầu; domain/host cũ gỡ theo quy trình chống subdomain takeover |
| Liên kết người dùng | Lời mời, liên kết hỗ trợ/trang trạng thái, tài liệu store | Liên kết cũ hết hiệu lực hoặc chuyển hướng có kiểm soát; lời mời đang chờ xử lý theo account ID, không theo domain |

## 5. Thứ tự thực hiện đề xuất

1. Smith/pháp lý chốt thị trường và tra cứu thương hiệu chính thức (mục 2).
2. Smith quyết registrable domain production và mua domain nếu chọn domain riêng, trước khi khóa RP ID/OAuth/DMARC cho beta thật.
3. CTO cập nhật D11/ADR domain, cấu hình cookie/RP ID/sender/DMARC theo domain đã quyết; kiểm thử âm domain/môi trường ở G1/G5 chạy lại trên domain cuối.
4. Ghi quyết định và bằng chứng vào hồ sơ G6; không mở beta thật khi quyết định domain chưa ghi (gates G6).

## 6. Nguồn đối chiếu

[Quyết định CTO 20/12/2026](../process/cto-decisions-2026-12-20.md) mục 2 (D11/D12), mục 15; [gates.md](../process/gates.md) G1/G5/G6; [data-map.md](../process/data-map.md) mục 7–8; [threat-model.md](../process/threat-model.md) TM-006.
