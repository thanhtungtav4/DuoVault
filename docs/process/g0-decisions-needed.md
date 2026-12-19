# Quyết định G0 D1–D12

- **Ngày duyệt gốc:** 13/12/2026 (chủ sản phẩm duyệt toàn bộ D1–D12).
- **Trạng thái tệp này:** bản làm lại ngày 19/12/2026 trên máy Muse. Bản gốc do Codex lập trên máy Mac ngày 13–14/12/2026 không có trên GitHub (nhánh `codex/g0-readiness` nhắc trong commit `6e6e3e4` không tồn tại trong repo này), nên nội dung dưới đây chỉ khôi phục từ bằng chứng còn lại.
- **Quy tắc khôi phục:** mục nào không có bằng chứng thì ghi rõ đã duyệt nhưng nội dung gốc thất lạc và cần Smith xác nhận lại. Không suy diễn, không gán nội dung cho một mã D khi bằng chứng chỉ nói về cả nhóm.
- **Liên quan:** spec §18.1, §19 (G0), §21 bản 1.17; [gates.md](gates.md); [ADR-0008](../adr/0008-mobile-app-architecture.md).

> Tệp này ghi lại quyết định đã duyệt để đối chiếu khi ký G0; nó không phải chữ ký duyệt G0. Ô ký trong [gates.md](gates.md) vẫn để trống cho Smith. **Tick D1–D7 và tick backlog spike trong [gates.md](gates.md) chưa đủ để ký G0** (nội dung từng mã D1–D7 còn chờ xác nhận, timebox spike chưa duyệt, ô monorepo/CI/VPS chưa đạt); ba đường xử lý ô VPS chờ PO chọn ghi ở [gates.md](gates.md) mục G0.

## 1. Bảng tổng hợp

| Mã | Nội dung khôi phục được | Mức khôi phục | Bằng chứng |
|---|---|---|---|
| D1 | Đã duyệt 13/12/2026, nội dung gốc thất lạc, cần Smith xác nhận lại | Chỉ biết thuộc nhóm D1–D7 (mục 2) | [gates.md](gates.md) ô G0 thứ nhất; spec §21 bản 1.17 |
| D2 | Đã duyệt 13/12/2026, nội dung gốc thất lạc, cần Smith xác nhận lại | Chỉ biết thuộc nhóm D1–D7 (mục 2) | Như D1 |
| D3 | Đã duyệt 13/12/2026, nội dung gốc thất lạc, cần Smith xác nhận lại | Chỉ biết thuộc nhóm D1–D7 (mục 2) | Như D1 |
| D4 | Đã duyệt 13/12/2026, nội dung gốc thất lạc, cần Smith xác nhận lại | Chỉ biết thuộc nhóm D1–D7 (mục 2) | Như D1 |
| D5 | Đã duyệt 13/12/2026, nội dung gốc thất lạc, cần Smith xác nhận lại | Chỉ biết thuộc nhóm D1–D7 (mục 2) | Như D1 |
| D6 | Đã duyệt 13/12/2026, nội dung gốc thất lạc, cần Smith xác nhận lại | Chỉ biết thuộc nhóm D1–D7 (mục 2) | Như D1 |
| D7 | Đã duyệt 13/12/2026, nội dung gốc thất lạc, cần Smith xác nhận lại | Chỉ biết thuộc nhóm D1–D7 (mục 2) | Như D1 |
| D8 | ADR-0008 (kiến trúc app) chấp nhận có điều kiện cho đường native | Khôi phục đầy đủ (mục 3) | [ADR-0008](../adr/0008-mobile-app-architecture.md); [gates.md](gates.md) |
| D9 | Docker cục bộ | Khôi phục một phần (mục 4) | Smith cung cấp lại 19/12/2026; không có trong repo hiện tại |
| D10 | VPS hoãn | Khôi phục một phần (mục 4) | Như D9 |
| D11 | Domain chưa chọn | Khôi phục một phần (mục 4) | Như D9 |
| D12 | Cách ly hai môi trường | Khôi phục một phần (mục 4) | Như D9 |

## 2. D1–D7: nội dung chung khôi phục được, không gán theo từng mã

Bằng chứng trong repo chỉ xác định **phạm vi chung** của nhóm D1–D7, không xác định mã nào ứng với nội dung nào:

- [gates.md](gates.md) ghi nhóm D1–D7 là: chủ sản phẩm duyệt các mục [Đề xuất] của spec hiện hành và các điểm mở ở spec §18.1 theo hạn chốt (13/12/2026, spec 1.17).
- Spec §21 bản 1.17 ghi: duyệt các mục [Đề xuất] làm cơ sở cho prototype G1; mục có hạn G1–G6 vẫn mở tới cổng đó; và tóm tắt cách xử lý O7–O13 ở §18.1 như bảng dưới.

| Điểm mở | Cách xử lý đã ghi trong spec 1.17 (§18.1, §21) | Hạn chốt còn lại |
|---|---|---|
| O7 — Loại két khỏi sao lưu hệ điều hành | Tạm chốt: loại két khỏi sao lưu và chuyển máy của hệ điều hành ngay từ prototype; khôi phục chỉ qua sao lưu mã hóa của ứng dụng (FR-13) và chuyển két (FR-02a) | Xác nhận ở G2 |
| O8 — Thời lượng lease, sai lệch đồng hồ | Chưa chốt; giả thuyết cho spike S10: lease 5 phút, làm mới khi còn 50%, tính theo giờ server, dung sai đồng hồ máy ±2 phút, mất kết nối quá hạn lease thì khóa xem | G1/G2 theo spec §18.1 — **chờ thống nhất với [gates.md](gates.md)** (gates đang ghi chốt ở G1); chưa tự sửa spec/gates về hạn này |
| O9 — Phiên bản hệ điều hành tối thiểu, máy kiểm thử | Tạm dùng: iOS 16+, Android 10 (API 29)+; bổ sung ít nhất một máy Android thật tầm trung trước các spike cần phần cứng (S4–S7) | G3 |
| O10 — Ngưỡng P50/P95, SLO, RPO/RTO | Tạm dùng cho sao lưu server: RPO ≤ 15 phút, RTO ≤ 4 giờ; P50/P95 và SLO đo ở G3, không công bố cam kết trước G6 | G3 |
| O11 — Quota, bảo trì space bị khóa trên cloud ứng dụng | Để mở, không cản prototype | Trước G6 |
| O12 — Giá, hạn mức, khu vực, tính năng trả phí | Để mở, không cản prototype | Trước G6 |
| O13 — Provider nào đạt theo hướng B | Giả định làm việc: Google Drive và OneDrive là ứng viên chính; iCloud qua CloudKit Web Services nhiều khả năng không đạt | G1 theo spike S1–S3 |

**Cần Smith xác nhận lại:** cách chia nội dung trên cho từng mã D1–D7 (nếu bản gốc có chia), và có quyết định nào trong D1–D7 nằm ngoài phạm vi “duyệt [Đề xuất] + §18.1” hay không. Trước khi Smith xác nhận, không tài liệu nào được trích một mã D1–D7 riêng lẻ như một quyết định cụ thể.

## 3. D8: ADR-0008 chấp nhận có điều kiện

Khôi phục đầy đủ từ [ADR-0008](../adr/0008-mobile-app-architecture.md) (trạng thái: Chấp nhận có điều kiện, G0, 13/12/2026):

- Kiến trúc app cho **đường native**: iOS SwiftUI + MVVM + Swift Concurrency, DI bằng khởi tạo thủ công; Android Jetpack Compose + MVVM, Coroutines/Flow, Hilt; lõi Rust làm API thường, tải lớn/chạy nền dùng API hệ điều hành trên tệp đã mã hóa; binding bằng `uniffi-bindgen`, XCFramework, `cargo-ndk`.
- **Điều kiện:** ADR-0002 (native hay Flutter) chỉ chốt ở G1 sau spike S8/S9. Nếu S9 kết luận Flutter + lõi Rust tốt hơn rõ rệt trên S4/S5 thì viết ADR mới thay thế ADR-0008.
- **Rủi ro đã chấp nhận:** UI viết trong G1 có thể phải bỏ; giới hạn bằng cách chỉ viết UI tối thiểu cho spike tới khi G1 khóa stack. Lõi Rust không bị ảnh hưởng vì dùng chung cho cả hai hướng.

## 4. D9–D12: khôi phục một phần, chi tiết cần Smith xác nhận

Bốn mục này không xuất hiện trong repo hiện tại; nội dung dưới đây là phần Smith cung cấp lại ngày 19/12/2026 khi giao việc làm lại tài liệu G0. Chỉ ghi đúng phần đã biết, phần còn lại để ngỏ.

### D9 — Docker cục bộ

- **Đã biết:** dùng Docker cục bộ.
- **Chưa rõ, cần Smith xác nhận:** phạm vi dịch vụ chạy bằng Docker cục bộ (toàn bộ backend hay một phần), có dùng Docker Compose hay không, và chạy trên máy nào. Kế hoạch §3.7 và [ADR-0005](../adr/0005-oci-singapore-arm.md) nói về Docker Compose trên VPS, nhưng đó là tài liệu kế hoạch, không phải bằng chứng cho chi tiết của D9.
- **Liên quan ô VPS của G0:** một trong ba đường chờ PO chọn ở [gates.md](gates.md) là sửa tiêu chí ô monorepo/CI/VPS thành bằng chứng Docker cục bộ theo D9; chưa chọn thì D9 không tự thay thế tiêu chí VPS hiện hành.

### D10 — VPS hoãn

- **Đã biết:** việc dựng môi trường trên VPS bị hoãn.
- **Hệ quả đang áp dụng:** ô “Monorepo, CI và môi trường dev/staging trên VPS chạy được” trong [gates.md](gates.md) chưa được đánh dấu, vì chưa chứng minh được trên máy này và VPS đang hoãn theo D10.
- **Chưa rõ, cần Smith xác nhận:** hoãn tới khi nào hoặc tới điều kiện gì. [ADR-0005](../adr/0005-oci-singapore-arm.md) vẫn ở trạng thái Chấp nhận cho dev, staging, beta kín; D10 hoãn việc dựng, không tự nó hủy lựa chọn hạ tầng trong ADR-0005 — Smith xác nhận cách hiểu này khi ký G0.
- **Xung đột chưa thống nhất:** kế hoạch Giai đoạn 0 yêu cầu dựng VPS OCI cho dev/staging trong giai đoạn chuẩn bị G0, còn D10 hoãn VPS và D11 chưa chọn domain. Hệ quả kéo theo chưa rõ cho: vùng lưu trữ của relay/Object Storage, tên miền gửi email OTP, và môi trường chạy spike cần server (S6 relay, S10 khung lease). Ba đường xử lý (hoãn ký G0 / waiver PO kèm hạn / sửa tiêu chí thành Docker cục bộ D9) ghi ở [gates.md](gates.md) mục G0, chờ PO chọn.

### D11 — Domain chưa chọn

- **Đã biết:** chưa chọn tên miền (domain).
- **Hệ quả đang áp dụng:** chưa có domain cho môi trường dev/staging; đây là một lý do ô monorepo/CI/VPS trong [gates.md](gates.md) chưa được đánh dấu.
- **Chưa rõ, cần Smith xác nhận:** khi nào chọn domain và domain dùng cho những gì (staging, email gửi OTP, trang trạng thái…).

### D12 — Cách ly hai môi trường

- **Đã biết:** hai môi trường phải cách ly nhau.
- **Chưa rõ, cần Smith xác nhận:** hai môi trường nào (ví dụ dev/staging hay dev/production) và mức cách ly (cơ sở dữ liệu, bí mật, dữ liệu thử, tài khoản provider). Kế hoạch §3.5 có nhắc dev/staging tách database và tên miền, nhưng không có bằng chứng đó là nội dung của D12 nên không ghi thay cho quyết định gốc.

#### Ranh giới dev/staging/production — chưa chốt (chờ D12 + PO)

Bảng dưới chỉ liệt kê câu hỏi phải chốt, không ghi quyết định thay PO. Nhãn giai đoạn hiện có: [ADR-0005](../adr/0005-oci-singapore-arm.md) chấp nhận **một VPS Singapore** cho dev, staging, beta kín (điểm lỗi duy nhất, không cho phát hành công khai); production tách compartment/máy riêng trước beta công khai theo lộ trình kế hoạch §3.7. D9 (Docker cục bộ), D10 (VPS hoãn), D11 (domain chưa chọn) và D12 (cách ly hai môi trường) đều chưa rõ chi tiết nên chưa khẳng định được môi trường nào đang/chuẩn bị chạy ở đâu.

| Câu hỏi chờ chốt | Vì sao cần chốt trước |
|---|---|
| Ba môi trường dev, staging, production gồm những gì; D12 cách ly cặp nào trong ba môi trường này | Tránh dùng chung CSDL/bí mật giữa môi trường thử và môi trường thật |
| Mỗi môi trường chạy ở đâu (Docker cục bộ theo D9, VPS theo ADR-0005, hay nơi khác) và domain nào (D11) | Quyết định ô VPS của G0 và nơi chạy spike S6/S10 |
| Cách ly tới mức nào: CSDL, bí mật/khóa (gồm khóa ký vé, OAuth client secret), tài khoản provider thử, dữ liệu giả, log/Sentry | Bí mật dev lộ không được chạm production; dữ liệu thử không lẫn dữ liệu thật |
| Ai được truy cập môi trường nào, quy trình thăng cấp dev → staging → production | Kiểm soát thay đổi trước beta kín/công khai |
| Multi-region/proxy nhiều vùng thuộc giai đoạn nào | Hiện chỉ là lộ trình (kế hoạch §3.7 bước 2–3), chưa phải hiện trạng; xem [threat-model.md](threat-model.md) TM-009 |

## 5. Việc cần Smith xác nhận trước khi ký G0

1. Cách chia D1–D7 theo từng mã, hoặc xác nhận ghi theo nhóm như mục 2 là đủ.
2. Chi tiết D9 (phạm vi Docker cục bộ), D10 (hoãn VPS tới khi nào), D11 (khi nào chọn domain), D12 (hai môi trường nào, cách ly tới mức nào) — gồm ranh giới dev/staging/production ở mục 4.
3. Chọn một trong ba đường xử lý ô monorepo/CI/VPS ở [gates.md](gates.md) mục G0 (hoãn ký / waiver kèm hạn / sửa tiêu chí thành Docker cục bộ D9). Tick D1–D7 và backlog spike chưa đủ để ký G0.
4. Thống nhất hạn chốt O8 giữa spec §18.1 (G1/G2) và [gates.md](gates.md) (G1); tài liệu quy trình không tự sửa spec về điểm này.
5. Ký duyệt G0 trong [gates.md](gates.md) khi các ô còn lại đạt hoặc có quyết định chấp nhận rủi ro bằng văn bản.
6. Ghi nhận các điểm chặn bảo mật B-S1–B-S4 và điểm không chặn ở mục 6 dưới đây cùng hạn chốt của chúng; ghi nhận không phải chốt thiết kế/thông số, và tick backlog spike chưa khẳng định tiêu chí bảo mật đủ cho tới khi danh sách kiểm thử âm B-S4 được duyệt cùng timebox.

## 6. Điểm chặn bảo mật B-S1–B-S4 và điểm không chặn — điểm mở/điều kiện có hạn

Bổ sung 19/12/2026 theo rà soát Security Bug Hunter. Mục này chỉ ghi điểm mở, tiêu chí và hạn chốt; không tự chốt thiết kế hay thông số, không thay chữ ký G0.

| Mã | Nội dung | Ghi ở đâu | Hạn chốt / điều kiện |
|---|---|---|---|
| B-S1 | Manifest rollback/split-view/đầu độc phiên bản: neo tin cậy phiên bản cho máy mới/cài lại/khôi phục sao lưu, ràng buộc chữ ký với quyền + epoch + policy-version, xử lý fork/split-view, giới hạn còn lại; giảm thiểu rollback hiện tại chưa đủ, liên hệ AC-52 | [threat-model.md](threat-model.md) TM-007 + mục B-S1; [data-map.md](data-map.md) mục 3; [gates.md](gates.md) G2 | Bắt buộc chốt ở G2 (đặc tả/mô hình); PO ghi nhận điểm mở khi ký G0 |
| B-S2 | Thu hồi/epoch/vé: epoch-fence khi commit upload epoch cũ sau xoay epoch; giới hạn prefetch vé + đo độ trễ thu hồi tối đa gồm vé đã cấp; proof-of-possession gắn vé với thiết bị; liên hệ AC-23/AC-66 | [threat-model.md](threat-model.md) mục B-S2; [data-map.md](data-map.md) mục 3; [gates.md](gates.md) G1 | Chốt ở G1/G2 cùng thời hạn vé/lease (O8) |
| B-S3 | Pepper/bí mật: HMAC pepper ngoài CSDL + so sánh hằng thời gian cho thẻ OTP/lời mời (và session/refresh token app), entropy tối thiểu mã mời chưa đặt số; danh mục bí mật vận hành mở rộng (khóa ký app/CI secrets, mTLS app–broker, credential CSDL riêng, Object Storage, `APP_KEY`/session framework, webhook cửa hàng) | [data-map.md](data-map.md) mục 3 và mục 8; [gates.md](gates.md) G2 | Thuật toán thẻ + entropy chốt ở G2; nơi giữ/xoay bí mật chốt trước beta |
| B-S4 | Kiểm thử âm đăng ký trước tối thiểu cho S1/S2 (token liệt kê/xóa sao lưu/space khác, sau thu hồi, IDOR đối tượng chủ khác), S6 (chen ghép cặp, sai tài khoản, replay relay, máy khác tải lưu tạm, xóa thật hết hạn), S10 (độ trễ thu hồi gồm vé, đồng hồ lùi, replay lease), S11 (phạm vi đọc auth/session/mã hóa đăng ký trước), S8 (bí mật FFI/panic/fuzz), S9 (tiêu chí bảo mật riêng không bù trừ điểm rubric) | [spike-backlog.md](spike-backlog.md) từng spike; [gates.md](gates.md) G0/G1 | Danh sách kiểm thử âm duyệt cùng timebox trước khi chạy spike; tick backlog ở G0 chỉ khẳng định backlog tồn tại |

Điểm không chặn, ghi thành điểm mở/điều kiện (hạn đề xuất chờ PO xác nhận khi ký G0):

| Điểm mở | Ghi ở đâu | Điều kiện/hạn đề xuất |
|---|---|---|
| Đồng vị trí một VPS (app/broker/proxy/relay/CSDL cùng máy) và chấp nhận rủi ro beta | [threat-model.md](threat-model.md) TM-006; [gates.md](gates.md) G6 | Chấp nhận rủi ro bằng văn bản kèm hạn tách máy trước beta có người dùng thật |
| Định nghĩa mức phiên OTP và kiểm thử IDOR | [threat-model.md](threat-model.md) TM-004; [gates.md](gates.md) G4 | Định nghĩa trước G4, IDOR kiểm chứng ở G4 |
| Broker-side authorization và khả năng xóa của proxy | [threat-model.md](threat-model.md) mục điểm không chặn; [gates.md](gates.md) G1 | Chốt thiết kế ở G1 cùng đường proxy/token |
| Race quota/lời mời/máy chính; Sybil relay | [threat-model.md](threat-model.md) mục điểm không chặn; [spike-backlog.md](spike-backlog.md) S6; [gates.md](gates.md) G4/G6 | Race kiểm chứng ở G4; chống Sybil relay chốt trước beta |
| Grafana Cloud và allowlist payload push/email/Sentry | [data-map.md](data-map.md) mục 7; [gates.md](gates.md) G5 | Allowlist chốt trước beta, kiểm chứng ở G5, công bố trước G6 |
| Xóa vật lý relay khi Object Storage có versioning | [data-map.md](data-map.md) mục 6; [spike-backlog.md](spike-backlog.md) S6 | Kiểm thử âm ở S6, xác minh xóa thật trước beta |
| Tài khoản thử Apple/Google tách khỏi cá nhân; xóa máy sau spike | [test-devices.md](test-devices.md); [spike-backlog.md](spike-backlog.md) | Điều kiện trước spike đầu tiên cần tài khoản/máy đó; PO quyết người đứng tên và máy chuyên dụng |
