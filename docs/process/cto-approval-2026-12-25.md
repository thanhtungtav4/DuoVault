# Quyết định CTO 25/12/2026 — duyệt G0 brief (PR #32) và ADR-0014 (PR #30)

- **Người quyết:** Ember, vai CTO (Smith mở lại việc 25/12/2026; Claude điều phối và review, Dot review chéo và sửa lỗi).
- **Phạm vi:** trả lời Q2–Q6 của [g0-approval-brief.md](g0-approval-brief.md) (PR #32) và Q10–Q13 + mâu thuẫn dòng 112 của ADR-0014 (PR #30) đối chiếu mục 4 [cto-decisions-2026-12-20.md](cto-decisions-2026-12-20.md).
- **Không** tick ô cổng, **không** ký G0, không sửa backlog/gates/plan trong tệp này. Phần được duyệt do Claude đưa vào backlog/gates/plan trong PR riêng, Dot review chéo. Q1 và Q7 của brief là của Smith, tệp này không quyết thay.

## Phần 1 — G0 approval brief (PR #32), Q2–Q6

### Q2. "Ngày" trong timebox — **DUYỆT, kèm một điều kiện**

Một ngày = một ngày làm việc của một luồng, không tính thời gian chờ tài khoản/máy/Apple/Google, như đề xuất.

Điều kiện bổ sung: **hết timebox là dừng và báo cáo**, không tự gia hạn. Gia hạn phải được duyệt lại kèm bằng chứng đã đo và câu hỏi còn lại; spike hết giờ mà chưa kết luận thì ghi "chưa kết luận", không suy thành đạt hay loại. Lý do: timebox chỉ có nghĩa nếu điểm dừng là thật; nếu không, tổng 57 ngày ở Q3 chỉ là ước lượng không trần.

### Q3. Timebox mục 3 — **DUYỆT**

Duyệt bảng timebox như đề xuất, gồm S10 tăng 3 → 5 ngày, tổng 57 ngày-luồng (backend 24, mobile 29, lõi Rust 4), điểm dừng S11 cuối ngày 2, và điều kiện S6 dùng đồng hồ giả lập cho ca 24 giờ/7 ngày/30 ngày (ca giả lập phải ghi rõ, xem Q4).

Lý do duyệt S10 = 5: danh sách ca âm bổ sung ở Q4 (đồng thời, restart, mất kết nối, đổi khóa ký) là yêu cầu bắt buộc của CTO mục 7/14 và ô G1, không phải phần tùy chọn; 3 ngày không đủ chạy trên tiến trình/CSDL/mạng thật.

Ghi nhận rủi ro, không chặn duyệt: luồng mobile chỉ còn 1 ngày dự phòng trong khung 6 tuần. Nếu Smith không cấp luồng mobile thứ hai (Q7), mặc định chấp nhận kéo dài giai đoạn khi có một lần gia hạn được duyệt theo Q2; không cắt ca âm để giữ lịch.

Việc ngoài timebox (khung vé tối thiểu cho token-broker/proxy/relay) phải có issue và ước lượng riêng **trước** khi S10 và phần vé của S1/S2 bắt đầu; không lấy giờ của S10 để dựng khung vé.

### Q4. Danh sách kiểm thử âm B-S4 mục 4 — **DUYỆT kèm bổ sung như đề xuất**

Duyệt toàn bộ mục 4, gồm:

- Bổ sung S1/S2 (token không lọt log/lỗi; tách kết quả provider và broker/proxy, chưa có khung vé thì chỉ kết luận phần provider).
- Bổ sung S6 (két trên 5 GiB qua relay bị từ chối; chuyển trực tiếp quá 15 phút dừng an toàn, không để két dở dùng được, ghi cỡ két lớn nhất kịp chuyển; ca đồng hồ giả lập ghi rõ).
- Bổ sung S8 (bộ đọc khúc/manifest vứt đi để fuzz, mỗi điểm vào ít nhất 1 giờ, không còn crash chưa giải thích; không suy ra định dạng G2 an toàn).
- Ngưỡng chặn S9 như đề xuất (bốn lỗi loại hướng) — xem thêm Q5.
- Tám ca thêm cho S10 như liệt kê; đây là điều kiện bắt buộc trước khi kết luận S10, không phải danh mục tùy chọn.
- S4: khúc video bị sửa/tráo/cắt cụt thì trình phát dừng, không phát phần chưa xác thực. S3: iCloud bất ngờ đạt thì chạy đủ bộ ca âm S1 trước khi dùng cho space.
- S11: duyệt danh mục, **chưa duyệt để chạy**; ghim phiên bản framework và danh sách crate/tệp/hàm cụ thể trước, duyệt lại rồi mới đọc mã.

Quy tắc chung giữ nguyên: ca nào truy cập/thao tác được là phát hiện chặn, không tính đạt. Mức 15 phút chuyển trực tiếp giữ nguyên theo CTO mục 8; chỉ xét lại bằng quyết định mới sau số đo S6.

### Q5. Rubric và ngưỡng thắng S9 — **DUYỆT, kèm hai làm rõ**

Giữ trọng số 30/25/20/15/10, chấm mỗi tiêu chí 0–100. Flutter chỉ thắng khi **đồng thời**: hơn native ít nhất 15 điểm tổng, không thua ở S4 và S5, và không vướng ngưỡng chặn ở Q4.

Làm rõ:

1. **Hòa hoặc gần hòa thì giữ native.** Native là mặc định đương nhiệm; Flutter phải thắng rõ theo ngưỡng trên mới đổi hướng. Không có vòng chấm lại để "gỡ hòa".
2. Mỗi điểm chấm phải kèm bằng chứng đo được (số đo, ca kiểm thử, tài liệu chính thức), ghi trong báo cáo S9; điểm không bằng chứng coi như chưa chấm. Ngưỡng chặn xét trước điểm số: vướng một lỗi chặn là loại hướng đó bất kể điểm.

Lý do: đổi stack là quyết định khó đảo ngược; gánh nặng chứng minh nằm ở hướng thay thế, và S4/S5 là hai tiêu chí chạm trực tiếp bảo mật/trải nghiệm cốt lõi nên không được đánh đổi bằng điểm ở tiêu chí khác.

### Q6. Code spike S10/S11 đã trên `main` — **DUYỆT ngoại lệ, kèm điều kiện**

Giữ nguyên, không viết lại lịch sử `main`. Ghi thành ngoại lệ trong backlog/gates: code spike S10/S11 nằm riêng trong `spikes/`.

Điều kiện:

1. Code trong `spikes/` **không được** crate production import, không nằm trong đường build phát hành; Claude/Dot kiểm chứng điều này khi ghi ngoại lệ, thấy vi phạm thì báo cáo thay vì lặng lẽ sửa.
2. Spike mới theo đúng quy tắc nhánh, không merge code spike vào `main` nữa; ngoại lệ này không thành tiền lệ.
3. Kết luận S10/S11 hiện tại vẫn là "chưa kết luận" như báo cáo đã ghi; việc code nằm trên `main` không nâng mức bằng chứng.

Lý do: viết lại lịch sử phá mọi mốc commit đã dẫn chiếu trong docs/báo cáo, thiệt hại lớn hơn lợi ích; rủi ro thật của code spike trên `main` là bị production dùng nhầm, và điều kiện 1 chặn đúng rủi ro đó.

## Phần 2 — ADR-0014 (PR #30), Q10–Q13 và mâu thuẫn dòng 112

Đối chiếu mục 4 CTO-AUTH-01: ADR-0014 không trái các trần đã khóa (OTP 10 phút/5 lần thử/60 giây, trần phát hành 5/5/5/20, ngân sách đoán bền vững 25 lần/giờ/tài khoản, OTP không đủ cho thao tác nhạy cảm/cấp khóa). Các quyết định dưới đây bổ sung chỗ ADR còn mở; số của chủ dự án ở Q3/Q7 của ADR được CTO ghi nhận ở cuối phần này.

### Q10. Gộp IPv6 theo tiền tố nào — **CHỐT: /64**

Trục IP của mọi rate-limit tiền-xác-thực (phát hành OTP, kiểm OTP, genesis, login attempt) gộp IPv6 theo **/64**, IPv4 theo /32. Dev hiện chỉ IPv4 được phép tạm thời; staging không mở cho người thử ngoài đội trước khi /64 được thực thi và có kiểm thử âm xoay địa chỉ trong cùng /64 không lách được trần.

Lý do: /64 là đơn vị cấp phát hộ gia đình/thiết bị chuẩn; gộp hẹp hơn (từng địa chỉ) cho phép xoay địa chỉ trong một mạng lách trần IP vô hạn, gộp rộng hơn (/56, /48) phạt oan nhiều hộ dùng chung nhà mạng. Trần IP là chống lạm dụng theo nguồn, không phải ngân sách đoán theo đích (ngân sách đó nằm ở trục tài khoản), nên /64 là điểm cân bằng đúng vai trò của nó. Rủi ro IP dùng chung (CGNAT, Wi-Fi công cộng) chấp nhận như hiện hành ở IPv4.

### Q11. Đăng nhập máy lạ có gửi cảnh báo không — **CHỐT: có, là điều kiện trước người thử ngoài đội**

Đăng nhập OTP thành công từ `installation_id` chưa từng thấy trên tài khoản phải sinh cảnh báo bảo mật. Trong lát dev: ghi sự kiện audit và gửi thư cảnh báo tới địa chỉ email vừa dùng đăng nhập qua Mailpit (địa chỉ có sẵn tại thời điểm đăng nhập nên việc chỉ lưu thẻ HMAC ở Q5 của ADR không chặn được cảnh báo này; không cần lưu email rõ). Kênh và mẫu thư production chốt cùng lát thông báo bảo mật (CTO-NOTIFY-01), nhưng **không mở cho người thử ngoài đội khi chưa có cảnh báo thật**.

Lý do: phiên OTP-only gần như không có quyền, nhưng nó là tín hiệu sớm nhất của việc email bị chiếm; không cảnh báo thì chủ tài khoản không biết để khóa tài khoản/đổi email. Cảnh báo gửi tới chính địa chỉ đã nhận mã OTP nên kẻ chiếm email cũng thấy thư — vẫn có giá trị vì chủ tài khoản thật cũng thấy, và sự kiện audit còn lại cho điều tra. Không gửi cảnh báo cho mọi lần đăng nhập (spam, người dùng bỏ qua); chỉ máy lạ.

### Q12. Giữ hàng phiên/yêu cầu đã hết hạn bao lâu — **CHỐT số**

- Hàng phiên đã hết hạn hoặc đã thu hồi: giữ **30 ngày** kể từ hết hạn/thu hồi, sau đó xóa cứng.
- Hàng challenge OTP đã hết hạn/đã dùng/đã hủy: giữ **7 ngày** kể từ hết hạn, sau đó xóa cứng.
- Hàng bộ đếm tần suất: xóa khi cửa sổ trống và đã qua **24 giờ** kể từ mốc cuối.

Dev xóa thủ công được phép tạm thời; staging phải có job dọn tự động theo đúng các số trên trước khi mở cho người thử ngoài đội. Số này là trần giữ tối đa, không phải mục tiêu giữ đủ; pháp lý ở G6 có thể rút ngắn, không kéo dài lặng lẽ.

Lý do: 30 ngày phiên đủ cho điều tra sự cố và đối chiếu audit mà không biến bảng phiên thành lịch sử đăng nhập vĩnh viễn; challenge OTP không còn giá trị sau khi hết hạn ngoài chống lạm dụng ngắn hạn nên 7 ngày là đủ; bộ đếm giữ lâu hơn cửa sổ chỉ tạo dữ liệu hành vi không cần thiết.

### Q13. Đủ 5 phiên thì từ chối hay thu hồi phiên cũ nhất — **CHỐT: thu hồi phiên `otp_only` cũ nhất**

Lần đăng nhập OTP thứ 6 **thu hồi phiên `otp_only` cũ nhất** của tài khoản, ghi audit lý do thu hồi và kích hoạt cảnh báo Q11, rồi cấp phiên mới. Không từ chối đăng nhập mới. Phiên thiết bị tin cậy (khi có) **không bao giờ** bị đăng nhập OTP thu hồi; trần 5 chỉ đếm và chỉ thu hồi trong nhóm `otp_only`.

Lý do: từ chối tạo đường khóa chủ tài khoản ra ngoài — kẻ chiếm email chỉ cần đăng nhập 5 lần là chủ thật bị kẹt tới 7 ngày vì lát này không có cách đăng xuất phiên khác, và chính chủ mất token (gỡ app, mất phản hồi) cũng tự kẹt. Thu hồi cũ nhất thì kẻ chiếm email đẩy được phiên cũ ra, nhưng phiên `otp_only` không có quyền gì để mất, chủ đăng nhập lại được ngay, và cảnh báo Q11 + audit làm hành vi đó lộ diện. Đánh đổi này đúng với mức quyền của phiên; khi phiên có quyền thật (thiết bị tin cậy), quy tắc đã tách nhóm ở trên giữ nguyên an toàn.

### Mâu thuẫn dòng 112 CTO-AUTH-01 với Q7 của ADR-0014 — **CHỐT: hai bucket riêng, sửa chữ dòng 112**

Dòng 112 hiện ghi rate-limit login attempt "**Không đếm** phát hành/kiểm mã OTP hay trình khóa khôi phục (ngân sách domain riêng)". Q7 của ADR-0014 (chủ dự án duyệt) đặt trần kiểm mã OTP 20 lần/giờ/thiết bị và 60 lần/giờ/IP — trùng số với trần login attempt nhưng nếu đếm chung một bucket thì trái chữ dòng 112.

Quyết định CTO:

1. **Hai bucket độc lập, hằng riêng, không alias**: login attempt giữ `LOGIN_ATTEMPT_MAX_PER_DEVICE_PER_HOUR=20` / `LOGIN_ATTEMPT_MAX_PER_IP_PER_HOUR=60` và vẫn không đếm OTP; kiểm mã OTP có bucket riêng `OTP_CHECK_MAX_PER_DEVICE_PER_HOUR=20` / `OTP_CHECK_MAX_PER_IP_PER_HOUR=60`, cửa sổ trượt nửa mở `(now − 3_600, now]` giờ server, admission nguyên tử, tiêu hao không hoàn, lỗi generic `otp.not_available`, không `retry_after`/phân biệt trục. Trùng số hôm nay là hai quyết định độc lập, như các cặp hằng trùng số trước đây.
2. Sửa chữ dòng 112 tối thiểu để hết mâu thuẫn: thay "**Không đếm** phát hành/kiểm mã OTP" bằng "**Không đếm** phát hành/kiểm mã OTP **vào bucket này**; kiểm mã OTP có bucket riêng theo quyết định CTO 25/12/2026". Phần còn lại của dòng 112 giữ nguyên.
3. Không đổi ngân sách đoán: trần tài khoản 5 challenge/giờ × 5 lần thử = 25 lần đoán/giờ/tài khoản vẫn là lớp chặn đoán chính; bucket kiểm OTP là chống lạm dụng theo nguồn và thỏa security-rules §5.13 (mọi endpoint không cần xác thực có rate limit), không thay thế trần theo tài khoản.

Lý do bác phương án bucket chung: đếm chung cho phép spam kiểm OTP khóa luôn đường đăng nhập passkey/thiết bị tin cậy tương lai và ngược lại — hai bề mặt tiền-xác-thực khác nhau không được DoS chéo nhau; đồng thời làm mờ ngân sách của từng domain khi điều tra lạm dụng.

### Ghi nhận số của chủ dự án (Q3, Q7 của ADR-0014) vào CTO-AUTH-01

CTO ghi nhận và đề nghị Claude thêm hai hàng vào mục 4 khi đưa ADR-0014 vào docs, Dot review chéo:

- **Phiên OTP-only**: token mờ 256 bit, server chỉ lưu thẻ HMAC; hạn tuyệt đối **7 ngày** từ lúc cấp theo giờ server, không kéo dài khi dùng, không hạn nhàn rỗi riêng; tối đa **5 phiên `otp_only` đang hoạt động/tài khoản**, đầy thì thu hồi cũ nhất theo Q13; mức `otp_only` chỉ xem tình trạng phiên của chính mình và đăng xuất; server luôn tự cấp `device_id`, không tin `device_id` máy khách khai. Cấm mượn `MAX_SESSION_SECS` (phiên xem nội dung) cho số 7 ngày.
- **Rate-limit kiểm mã OTP**: như mục mâu thuẫn dòng 112 ở trên.

Hai hàng này ghi rõ nguồn: số 7 ngày/5 phiên và trần kiểm OTP là quyết định của chủ dự án 25/12/2026, CTO ghi nhận 25/12/2026; chỉ áp dụng dev cục bộ dữ liệu giả theo điều kiện của ADR-0014, xét lại khi ADR khóa thiết bị/B-S2 và G2 chốt.

## Việc tiếp theo (không thuộc tệp này)

- Claude: đưa phần được duyệt của brief vào spike-backlog/gates/plan, thêm hai hàng CTO ở trên và sửa chữ dòng 112, ghi ngoại lệ Q6 kèm kiểm chứng điều kiện 1 — mỗi việc một PR, Dot review chéo.
- Smith: Q1 (người duyệt kỹ thuật/ký G0) và Q7 (tài khoản, máy Android, VPS) của brief.
- G0 vẫn chưa ký; duyệt các mục trên không tự tick ô cổng nào.
