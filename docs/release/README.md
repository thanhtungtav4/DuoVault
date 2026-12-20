# DuetVault — Chỉ mục tài liệu phát hành và vận hành (nháp)

> **NHÁP CHƯA HIỆU LỰC — KHÔNG CÔNG BỐ.** Tài liệu này là bản nháp nội bộ, **không phải tư vấn pháp lý** và không tạo cam kết với người dùng, đối tác hay cơ quan nào. Mọi nội dung pháp lý, chi tiền và phát hành cho người dùng thật phải được **Smith duyệt** (cùng tư vấn pháp lý do Smith chỉ định) trước khi dùng. Việc tồn tại các nháp này **không tick bất kỳ ô cổng G0–G6 nào** và không thay bằng chứng kiểm chứng tại [gates.md](../process/gates.md).

## 1. Mục đích và phạm vi

Thư mục này gom các nháp phục vụ cổng phát hành (G5/G6) và vận hành của **DuetVault** (tên công khai Smith chọn 20/12/2026; **DuoVault** chỉ là codename nội bộ/tên repo hiện tại). Các nháp được viết để khớp số liệu và giới hạn đã chốt trong nguồn chuẩn (mục 4), đồng thời để trống mọi điểm thuộc thẩm quyền Smith/pháp lý bằng placeholder dạng `[SMITH/PHÁP LÝ CHỐT: ...]` (mục 3). Không nháp nào được trích dẫn ra ngoài, đưa lên store, website hay tài liệu người dùng khi còn trạng thái nháp.

## 2. Chỉ mục

| # | Tài liệu | Vai trò | Cổng liên quan |
|---|---|---|---|
| 1 | [drafts/privacy-policy-draft.md](drafts/privacy-policy-draft.md) | Nháp chính sách riêng tư, đối chiếu data-map mục 1–9 | G6 (pháp lý chốt trước) |
| 2 | [drafts/terms-draft.md](drafts/terms-draft.md) | Nháp điều khoản sử dụng, không bịa giá/hoàn tiền/SLA | G6 (O11/O12 Smith chốt) |
| 3 | [g5-independent-audit-plan.md](g5-independent-audit-plan.md) | Kế hoạch kiểm toán độc lập khớp gates G5 | G5 |
| 4 | [trademark-domain-checklist.md](trademark-domain-checklist.md) | Checklist thương hiệu/domain; tra cứu chính thức thuộc Smith/pháp lý | Trước beta thật/G6 |
| 5 | [../operations/runbook.md](../operations/runbook.md) | Runbook vận hành: môi trường, triển khai, hỗ trợ | G4–G6 |
| 6 | [../operations/incident-playbooks.md](../operations/incident-playbooks.md) | Playbook sự cố theo từng kịch bản | G5/G6 |

## 3. Placeholder register

Mọi placeholder trong 6 tài liệu trên thuộc một trong các nhóm dưới đây. Placeholder còn tồn tại nghĩa là điểm đó **chưa chốt**; không được suy ra giá trị mặc định từ nháp. Nhãn `[SMITH/PHÁP LÝ CHỐT: ...]` trong nháp là nhãn chung cho điểm chưa chốt; **chủ quyết định là cột "Ai chốt" dưới đây**: điểm kỹ thuật/vận hành do **CTO** chốt (Smith chỉ duyệt khi chạm chi tiền, pháp lý hoặc công bố/phát hành), điểm pháp lý/chi tiền/phát hành do **Smith + pháp lý** chốt.

| Nhóm placeholder | Nội dung chờ chốt | Ai chốt | Hạn |
|---|---|---|---|
| Pháp nhân/địa chỉ/liên hệ | `[SMITH/PHÁP LÝ CHỐT: pháp nhân vận hành, địa chỉ, email/kênh liên hệ riêng tư, hỗ trợ, báo cáo lỗ hổng]` | Smith + pháp lý | Trước G6/công bố |
| Thị trường/luật | `[SMITH/PHÁP LÝ CHỐT: thị trường phát hành, luật áp dụng, tuổi tối thiểu, căn cứ xử lý dữ liệu, retention theo luật]` | Smith + pháp lý | Trước G6 |
| Giá/gói O11–O12 | `[SMITH/PHÁP LÝ CHỐT: giá, hạn mức gói trả phí, bảo trì space bị khóa trên cloud ứng dụng (O11), hoàn tiền/thuế theo khu vực (O12)]` | Smith | Trước G6 |
| Nhà cung cấp chưa chốt | Email, Sentry/quan sát, Grafana Cloud, OCI/KMS (kho bí mật), vùng relay và cloud ứng dụng hiện là **đề xuất**, chưa phải lựa chọn cuối: `[SMITH/PHÁP LÝ CHỐT: nhà cung cấp/vùng/thời hạn giữ của từng bên nhận phụ]` | Smith (chi tiền) + CTO (kỹ thuật) | Trước beta thật/G6, ghi vào chính sách riêng tư |
| Thương hiệu/domain | `[SMITH/PHÁP LÝ CHỐT: kết quả tra cứu/đăng ký thương hiệu DuetVault, registrable domain production và việc mua domain]` | Smith + pháp lý | Trước beta thật |
| Kiểm toán G5 | `[SMITH/PHÁP LÝ CHỐT: đơn vị kiểm toán, ngân sách, lịch và điều khoản công bố kết quả]` | Smith | Trước G5 |
| Vận hành | `[SMITH/PHÁP LÝ CHỐT: người trực/on-call, kênh trang trạng thái, thời hạn phản hồi hỗ trợ]` | Smith (người/chi phí) + CTO (quy trình kỹ thuật) | Trước beta thật |
| Phê duyệt production | `[SMITH/PHÁP LÝ CHỐT: người phê duyệt triển khai production và cửa sổ bảo trì]` (runbook mục 3); mở beta thật/chi tiền hạ tầng vẫn do Smith duyệt, không suy ra từ phê duyệt triển khai thường | Smith | Trước beta thật |
| Buộc cập nhật | `[SMITH/PHÁP LÝ CHỐT: chính sách buộc cập nhật và hỗ trợ phiên bản cũ]` (runbook mục 3), gồm người quyết bật buộc cập nhật khi bản cũ/bản lỗi không an toàn (playbook mục 11) | CTO (ngưỡng an toàn kỹ thuật) + Smith (phát hành) | Trước beta thật |
| Kênh báo cáo lỗ hổng | `[SMITH/PHÁP LÝ CHỐT: kênh báo cáo lỗ hổng bảo mật và khóa mã hóa liên hệ nếu có]` + `[SMITH/PHÁP LÝ CHỐT: thời hạn phản hồi/công bố và chính sách ghi nhận người báo cáo]` (playbook mục 12); không hứa thưởng/thời hạn sửa khi chưa chốt | Smith + pháp lý | Trước beta thật |
| Ngưỡng dừng phát hành | `[SMITH/PHÁP LÝ CHỐT: ngưỡng dừng phát hành và người quyết buộc cập nhật]` (playbook mục 11): tỷ lệ/tín hiệu lỗi nào thì dừng phát hành theo tỷ lệ, rút bản lỗi | CTO (ngưỡng kỹ thuật) + Smith (phát hành) | Trước beta thật |
| NDA/hợp đồng kiểm toán | `[SMITH/PHÁP LÝ CHỐT: điều khoản hợp đồng kiểm toán, NDA, xử lý dữ liệu trong quá trình kiểm toán]` (kế hoạch kiểm toán G5 mục 3), kèm quyền truy cập cấp cho đơn vị kiểm toán và thu hồi sau kiểm toán | Smith + pháp lý | Trước G5 |
| Nơi lưu báo cáo kiểm toán | `[SMITH/PHÁP LÝ CHỐT: nơi lưu và thời hạn giữ báo cáo kiểm toán]` (kế hoạch kiểm toán G5 mục 4), gồm bằng chứng re-test và ai được đọc | Smith + pháp lý | Trước G5 |
| Thời hạn giữ kỹ thuật/vận hành | `[SMITH/PHÁP LÝ CHỐT: thời hạn lưu log app]`, `[SMITH/PHÁP LÝ CHỐT: thời hạn lưu metadata truy cập proxy]`, `[SMITH/PHÁP LÝ CHỐT: thời hạn lưu metadata relay]`, `[SMITH/PHÁP LÝ CHỐT: thời hạn giữ credential passkey sau khi thu hồi và thời hạn hết hạn phiên đăng nhập]`, `[SMITH/PHÁP LÝ CHỐT: thời hạn lưu IP/thời điểm truy cập API/đăng nhập]` (privacy mục 2–3) | CTO chốt số kỹ thuật/tối thiểu hóa; Smith + pháp lý duyệt căn cứ và nội dung công bố | Trước G6/công bố |
| Thời hạn giữ pháp lý | `[SMITH/PHÁP LÝ CHỐT: thời hạn giữ chứng cứ tối thiểu sau Deleted]`, `[SMITH/PHÁP LÝ CHỐT: thời hạn lưu hồ sơ thanh toán theo pháp lý/thuế]`, `[SMITH/PHÁP LÝ CHỐT: thời hạn giữ bản sao lưu CSDL]`, `[SMITH/PHÁP LÝ CHỐT: hạn giữ email cựu thành viên và căn cứ pháp lý]`, `[SMITH/PHÁP LÝ CHỐT: retention pháp lý và căn cứ xử lý từng nhóm dữ liệu]` (privacy mục 3, 5, 7) | Smith + pháp lý (CTO đề xuất phương án kỹ thuật) | Trước G6/công bố |
| Phân tích sản phẩm | `[SMITH/PHÁP LÝ CHỐT: có dùng phân tích sản phẩm của bên thứ ba hay không]` (privacy mục 5); nếu dùng phải bổ sung bên nhận/allowlist vào chính sách trước khi bật | Smith (có dùng/chi tiền) + pháp lý (căn cứ); CTO (allowlist kỹ thuật) | Trước khi bật/G6 |
| Nội dung cấm | `[SMITH/PHÁP LÝ CHỐT: cam kết nội dung, nội dung bị cấm, cơ chế chặn/báo cáo và xử lý vi phạm theo thị trường phát hành]` (terms) | Smith + pháp lý (CTO: cơ chế kỹ thuật nếu có) | Trước G6 |
| Chấm dứt/tạm khóa tài khoản | `[SMITH/PHÁP LÝ CHỐT: điều kiện tạm khóa/chấm dứt tài khoản do vi phạm, quy trình thông báo/khiếu nại, hệ quả lên dữ liệu và thời hạn xuất dữ liệu trước chấm dứt]` (terms) | Smith + pháp lý (CTO: hệ quả kỹ thuật lên dữ liệu) | Trước G6 |
| Trách nhiệm/bảo đảm | `[SMITH/PHÁP LÝ CHỐT: giới hạn trách nhiệm, loại trừ bảo đảm, bồi thường, bất khả kháng theo luật áp dụng]` và `[SMITH/PHÁP LÝ CHỐT: có cam kết khả dụng/SLA công khai hay không, điều kiện bảo trì và thông báo gián đoạn]` (terms) | Smith + pháp lý (CTO: số liệu khả dụng kỹ thuật, không tự cam kết SLA) | Trước G6 |
| Quyền người dùng/thay đổi văn bản | `[SMITH/PHÁP LÝ CHỐT: quyền truy cập/chỉnh sửa/xóa/xuất dữ liệu, cách thực hiện, thời hạn phản hồi, cơ chế khiếu nại]` (privacy mục 8), `[SMITH/PHÁP LÝ CHỐT: cách thông báo thay đổi chính sách/điều khoản/giá, thời điểm áp dụng, quyền chấm dứt khi không đồng ý]` | Smith + pháp lý (CTO: tính khả thi kỹ thuật, ví dụ xuất bản rõ trên thiết bị) | Trước G6 |

## 4. Bảng truy vết nguồn

Số liệu trong các nháp lấy từ các nguồn chuẩn dưới đây; khi lệch nhau, quyết định CTO thắng và phải sửa cả hai trong cùng một PR (spec §1). Nháp không tự đặt số mới.

| Nguồn chuẩn | Nội dung dùng trong nháp |
|---|---|
| [spec 1.20](../../spec/spec-ung-dung-ket-anh-video.md) (§4, §9–§14.2, §19) | Giới hạn cam kết, vòng đời xóa/chuyển chủ, quota/suất, thông báo, tham số vận hành |
| [Quyết định CTO 20/12/2026](../process/cto-decisions-2026-12-20.md) | Số chuẩn: free 5 GiB = 5.368.709.120 byte, owned 1/joined 3, trần phụ thành viên 25%, đặt chỗ TTL 24 giờ, vé ≤90 giây, byte hậu-thu-hồi ≤256 MiB/thiết bị/space và ≤1,25 GiB/tài khoản, lease/phiên khóa ≤5 phút, recovery hold 24 giờ/trần trạng thái 30 ngày, đóng tài khoản ngay không mở lại/xóa nền ≤30 ngày, chuyển chủ chờ ≤7 ngày, email cách ly 30 ngày, nhật ký space 90/bảo mật 365/giao terminal 90/tombstone 180/checkpoint ≥365 ngày, RPO ≤15 phút/RTO ≤4 giờ là mục tiêu nội bộ không phải SLA |
| [data-map.md](../process/data-map.md) mục 1–9 | Danh mục dữ liệu, dạng lưu, provider nhìn thấy gì, bên nhận phụ, bí mật vận hành, điểm chưa chốt |
| [threat-model.md](../process/threat-model.md) TM-001…TM-009 | Giới hạn bảo vệ, ngữ nghĩa vé/lease/thu hồi, D12 cách ly môi trường |
| [gates.md](../process/gates.md) G5/G6 | Phạm vi kiểm toán độc lập, điều kiện phát hành, vai ký (CTO kỹ thuật; Smith chi tiền/pháp lý/phát hành) |

## 5. Quy tắc viết chung cho mọi nháp

- Không mô tả hệ thống như thể không xử lý metadata nào; server vẫn xử lý email, định danh, quan hệ thành viên, thời điểm, kích thước và trạng thái vận hành (spec §4.2).
- Không dùng thuật ngữ "zero-knowledge" như một khẳng định bao trùm; mô tả cụ thể dữ liệu nào là ciphertext, dữ liệu nào là metadata đọc được.
- Thu hồi quyền được mô tả kèm độ trễ tối đa (vé đọc đã cấp ≤90 giây, byte hậu-thu-hồi ≤256 MiB/thiết bị/space, phiên khóa ≤5 phút), không mô tả như có hiệu lực ngay lập tức trên mọi byte đã cấp.
- Xóa được mô tả theo phạm vi hệ thống kiểm soát và xác nhận của provider; không hứa xóa khỏi bản sao ngoài kiểm soát (bản người khác đã sao chép, sao lưu của chính người dùng trên cloud cá nhân, bộ nhớ flash).
- Email/OTP đơn thuần không mở được két và không khôi phục được dữ liệu két; mất cả ba đường mở khóa (phần cứng+sinh trắc, mật khẩu két, khóa khôi phục) thì dữ liệu không khôi phục được.
- Chống chụp/ghi màn hình chỉ theo khả năng nền tảng và phát hiện sự kiện; không hứa ngăn được mọi cách chụp, quay bằng máy khác hay sao chép bởi người đã được cấp quyền xem.
- RPO ≤15 phút/RTO ≤4 giờ là mục tiêu nội bộ để diễn tập, không phải cam kết mức dịch vụ với người dùng.

## 6. Điều kiện gỡ trạng thái nháp

Một tài liệu chỉ được gỡ header nháp khi **đồng thời** đạt các điều kiện sau, ghi lại bằng chứng trong PR gỡ nháp:

1. Mọi placeholder `[SMITH/PHÁP LÝ CHỐT: ...]` trong tài liệu đã được thay bằng nội dung Smith/pháp lý duyệt, hoặc bị loại bỏ có ghi lý do.
2. Số liệu đối chiếu lại với spec/CTO/data-map tại thời điểm gỡ; danh mục metadata và bên nhận thực tế (data-map mục 9) đã chốt và khớp bản công bố.
3. Cổng liên quan (G5 cho kiểm toán, G6 cho chính sách/điều khoản) đã có bằng chứng đạt và chữ ký theo vai ở [gates.md](../process/gates.md); gỡ nháp không tự tick cổng.
4. Smith duyệt tường minh việc công bố/phát hành tài liệu đó; duyệt một tài liệu không suy ra duyệt các tài liệu còn lại.
5. Bản công bố được lưu phiên bản, ngày hiệu lực và kênh công bố do Smith chỉ định; bản nháp cũ giữ trong lịch sử git, không sửa ngược.

Chưa đạt đủ các điều kiện trên thì tài liệu giữ nguyên trạng thái nháp, kể cả khi đã dùng để chuẩn bị nội bộ.
