# Chia việc và kiểm soát tiến độ

Mục tiêu: mọi việc đều đủ nhỏ để xong trong vài ngày, gắn được với một yêu cầu của spec, và có điểm kiểm tra rõ ràng. Quy trình nhánh/commit/PR ở [CONTRIBUTING.md](../../CONTRIBUTING.md); cổng phát hành ở [gates.md](gates.md).

## 1. Cây công việc 4 tầng

```
Giai đoạn / Cổng (G0–G6)          ← GitHub Milestone "G1 — Prototype kỹ thuật"
  └─ Mốc MVP (M1–M4)               ← GitHub Milestone "M1 — Nền tảng"
       └─ Epic (1–3 tuần)          ← Issue có label type/epic, liệt kê issue con
            └─ Issue (≤ 3 ngày)    ← đơn vị nhận việc
                 └─ PR (≤ ~400 dòng) ← một hoặc vài PR cho mỗi issue
```

| Tầng | Kích thước | Ai chịu trách nhiệm | Xong khi |
|---|---|---|---|
| Cổng G | vài tuần – vài tháng | Chủ sản phẩm + trưởng kỹ thuật | Checklist cổng được ký ([gates.md](gates.md)) |
| Mốc M | 4–6 tuần | Trưởng kỹ thuật | Mọi AC của mốc đạt trên bản TestFlight/Play Internal, có demo |
| Epic | 1–3 tuần | Một người “sở hữu” | Mọi issue con Done; AC của epic có test |
| Issue | 0,5–3 ngày | Người nhận | Đạt Definition of Done (mục 4) |
| PR | ≤ ~400 dòng | Người mở PR | Được duyệt, CI xanh, squash merge |

**Quy tắc cắt:** issue ước lượng quá 3 ngày phải tách. Cách tách ưu tiên theo thứ tự:

1. **Lát cắt dọc** theo hành vi người dùng: “nhập một ảnh vào két và xem lại” trước, “nhập nhiều ảnh, có tiến độ, hủy được” sau.
2. Theo trường hợp: đường thành công trước, rồi từng nhánh lỗi (mỗi nhánh lỗi thường là một AC).
3. Theo tầng chỉ khi bắt buộc (ví dụ định dạng trong `core` phải xong và có vector trước khi app dùng).

Việc chưa xong nhưng cần merge để tránh nhánh sống lâu → giấu sau **feature flag**, mặc định tắt.

## 2. Loại issue

| Loại | Mẫu | Dùng khi |
|---|---|---|
| Tính năng | `feature` | Làm một phần hành vi có AC |
| Lỗi | `bug` | Hành vi sai so với spec/AC |
| Spike | `spike` | Trả lời một câu hỏi kỹ thuật có thời hạn (S1–S11 và các spike sau) |
| Epic | `type/epic` (mở bằng mẫu feature, đổi label) | Gom các issue của một khối việc |
| Nợ kỹ thuật | label `tech-debt` | Dọn dẹp, refactor có lý do cụ thể |

## 3. Definition of Ready (được nhận việc khi)

- [ ] Ghi rõ mã FR/AC/O/R liên quan (hoặc ghi “không có” cho việc kỹ thuật thuần, kèm lý do).
- [ ] Có tiêu chí chấp nhận kiểm chứng được (người khác đọc vẫn biết khi nào xong).
- [ ] Ước lượng ≤ 3 ngày; lớn hơn thì đã tách.
- [ ] Phụ thuộc đã rõ: issue/ADR/spike nào phải xong trước.
- [ ] Nếu đổi định dạng, giao thức, schema hoặc vượt một epic: đã có design note được duyệt ([mẫu](../design-notes/TEMPLATE.md)).
- [ ] Đã gắn label `area/…`, `type/…`, `size/…` và milestone.

## 4. Definition of Done (xong khi)

- [ ] PR đã merge vào `main`, CI xanh.
- [ ] Có test tự động cho tiêu chí chấp nhận; AC liên quan đã cập nhật trong [ma trận truy vết](ac-traceability.md).
- [ ] Không còn `TODO` không có issue đi kèm.
- [ ] Tài liệu đã cập nhật nếu hành vi/quyết định thay đổi (spec, ADR, README thư mục).
- [ ] Đã qua checklist bảo mật nếu PR có label `security-impact` ([security-rules §8](../standards/security-rules.md)).
- [ ] Tính năng chưa hoàn chỉnh nằm sau feature flag tắt.

Mốc (M) chỉ Done khi thêm: bản build lên TestFlight/Play Internal, demo, và toàn bộ AC của mốc chạy đạt.

## 5. Spike

- Mỗi spike có **câu hỏi**, **thời hạn cố định** (timebox) và **tiêu chí đạt/loại** viết trước khi bắt đầu.
- Code spike nằm ở nhánh `spike/…`, **không merge**.
- Kết quả: báo cáo trong `docs/spikes/` theo [mẫu](../spikes/TEMPLATE.md); nếu dẫn tới chốt/loại phương án thì viết thêm ADR.
- Hết timebox mà chưa có câu trả lời: dừng, báo cáo những gì đã biết, quyết định gia hạn một lần hoặc chọn phương án an toàn.

## 6. Nhịp làm việc

| Nhịp | Nội dung | Thời lượng gợi ý |
|---|---|---|
| Sprint | 2 tuần; chỉ kéo issue đã Ready | — |
| Lập kế hoạch sprint | Chọn issue theo milestone; kiểm tra tổng ước lượng ≤ ~70% thời gian (chừa cho review, lỗi, nợ kỹ thuật) | 30–60 phút |
| Đồng bộ | Mỗi ngày hoặc cách ngày, chỉ nói việc bị chặn | 10 phút |
| Demo | Cuối sprint, chạy trên máy thật | 30 phút |
| Retro | Một điều giữ, một điều đổi, ai làm | 20 phút |
| Rà nợ kỹ thuật | Mỗi sprint dành ~15% cho issue `tech-debt` | — |

## 7. Bảng theo dõi

GitHub Project với các cột: **Backlog → Ready → Doing → Review → Done**.

- Giới hạn việc đang làm: tối đa 2 issue ở Doing mỗi người.
- Issue nằm ở Review quá 1 ngày làm việc → nhắc người review.
- Issue nằm ở Doing quá ước lượng gấp đôi → tách hoặc báo chặn.

## 8. Label

| Nhóm | Giá trị |
|---|---|
| `type/` | `feature`, `bug`, `spike`, `epic`, `docs`, `chore` |
| `area/` | `core`, `ios`, `android`, `backend`, `broker`, `proxy`, `relay`, `infra`, `spec`, `design`, `tooling` |
| `size/` | `S` (≤ 0,5 ngày), `M` (1–2 ngày), `L` (3 ngày — cân nhắc tách) |
| Khác | `security-impact`, `tech-debt`, `blocked`, `needs-design-note` |
