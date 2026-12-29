# Playbook sự cố DuetVault (nháp)

> **NHÁP CHƯA HIỆU LỰC — KHÔNG CÔNG BỐ.** Đây là playbook nháp nội bộ, **không phải tư vấn pháp lý** và chưa phải quy trình ứng phó chính thức. Thông báo cho người dùng/cơ quan, chi tiền và phát hành phải được **Smith duyệt** cùng pháp lý khi sự cố thật xảy ra. Playbook này **không tick ô cổng nào** trong [gates.md](../process/gates.md). Runbook đi kèm: [runbook.md](runbook.md).

## 0. Nguyên tắc chung mọi sự cố

1. **Chặn lan trước, điều tra sau:** thu hồi/khóa/cắt credential nghi lộ trước khi chờ chứng minh đầy đủ (fail-closed); không tự mở lại theo thời gian.
2. **Giữ bằng chứng đã lọc:** lưu mốc thời gian, ID nội bộ, trạng thái và nhật ký liên quan; không sao chép secret, token, khóa, OTP, nội dung hay PII không cần thiết vào ticket/chat. Dữ liệu thật không đưa vào staging để điều tra.
3. **Nói đúng giới hạn:** không hứa thu hồi được nội dung đã sao chép, không hứa xóa khỏi bản sao ngoài kiểm soát, không tuyên bố đã xóa khi provider chưa xác nhận từng mục.
4. **Leo thang:** [SMITH/PHÁP LÝ CHỐT: người trực sự cố, kênh leo thang, ngưỡng báo Smith và pháp lý, mẫu thông báo người dùng]. Sự cố chạm dữ liệu thật, khóa/token hàng loạt, hoặc nghĩa vụ thông báo pháp lý phải báo Smith ngay khi phát hiện.
5. **Sau sự cố:** ghi nhật ký sự cố, nguyên nhân gốc, biện pháp đã làm, kiểm thử hồi quy/kiểm thử âm bổ sung; cập nhật threat-model/data-map nếu giả định thay đổi.

Số chuẩn liên quan: vé ≤90 giây, byte hậu-thu-hồi ≤256 MiB/thiết bị/space và ≤1,25 GiB/tài khoản, lease/phiên khóa ≤5 phút, recovery hold 24 giờ/trần trạng thái 30 ngày, xóa nền ≤30 ngày, chuyển chủ chờ ≤7 ngày, email cách ly 30 ngày, nhật ký space 90/bảo mật 365/giao terminal 90/tombstone 180/checkpoint ≥365 ngày, RPO ≤15 phút/RTO ≤4 giờ là mục tiêu nội bộ không phải SLA.

## 1. Lộ token/khóa/pepper vận hành

Phạm vi: khóa ký vé, credential cloud-broker/KMS, khóa giải mã refresh token, pepper HMAC (OTP/mã mời/session), khóa ký biên nhận commit, OAuth client secret, credential email/DKIM, push credential, khóa ký app/CI secrets, credential tài khoản nhà phát triển, `APP_KEY`, webhook secret, khóa mã hóa sao lưu CSDL, khóa riêng TLS và tài khoản ACME, chứng chỉ/khóa riêng mTLS từng dịch vụ, credential CSDL riêng của từng dịch vụ, credential Object Storage (relay lưu tạm/cloud ứng dụng) (data-map mục 8).

1. Xác định vật liệu nghi lộ và phạm vi: môi trường nào, từ khi nào, kèm dữ liệu nào (ví dụ pepper lộ kèm CSDL thì mã OTP/mã mời còn hạn dò offline được; khóa giải mã refresh token lộ kèm CSDL token thì refresh token mọi chủ space dùng được).
2. Xoay/thu hồi ngay: phát hành khóa/credential mới, proxy **và relay** từ chối `kid` cũ sau cutover (vé/phiên relay ký khóa cũ hết hiệu lực tại cutover), thu hồi phiên/token/challenge liên quan, xoay pepper kèm đường chuyển đổi thẻ cũ theo phiên bản pepper.
3. Nếu refresh token có thể đã lộ: thu hồi tại provider theo từng kết nối, buộc kết nối lại cloud; space mất kết nối chuyển Locked, không tự mở.
4. Rà soát nhật ký dùng khóa/token trong cửa sổ nghi lộ; kiểm tra thao tác bất thường (cấp vé, xóa, đổi email, thêm thiết bị).
5. Thông báo người dùng bị ảnh hưởng theo quyết định Smith/pháp lý; bổ sung kiểm thử âm F10 cho vật liệu đã lộ.

## 2. Proxy/relay bị chiếm

1. Cách ly instance nghi chiếm khỏi lưu lượng, cắt credential của instance (gồm credential Object Storage của relay và credential CSDL/mTLS của instance nếu có; xoay credential Object Storage của relay sang credential mới phạm vi bucket/prefix tối thiểu trước khi nhận lưu lượng lại), xoay khóa ký vé và **cắt `kid` cũ ngay tại cutover** (proxy **và relay** từ chối `kid` cũ, không chờ vé ký khóa cũ hết hạn); proxy/relay chỉ giữ khóa công khai xác minh vé, nhưng access token provider (nếu chọn đường proxy cầm access token) có phạm vi mọi tệp ứng dụng của chủ gồm sao lưu két trong thời hạn token — **thu hồi access token đó ngay tại provider/token-broker, không để tự hết hạn**, và rà soát truy cập provider; nếu nghi refresh token cũng đã chạm thì thu hồi tại provider theo từng kết nối như mục 1. Đồng thời **thu hồi toàn cục vé đang outstanding, lease và phiên liên quan** (mọi space/thiết bị đã đi qua instance nghi chiếm; không xác định được phạm vi thì thu hồi toàn hệ thống và buộc xác thực lại), không dựa vào hạn vé ≤90 giây/lease ≤5 phút để chờ hết hạn.
2. Kiểm tra bound hậu-thu-hồi: vé ≤90 giây, trần outstanding 4/20/60, byte hậu-thu-hồi ≤256 MiB/thiết bị/space và ≤1,25 GiB/tài khoản kể cả slow-stream; xác định byte/đối tượng đã phục vụ bất thường qua metadata gộp, không suy ra nội dung.
3. Relay lưu tạm: kiểm tra đối tượng chuyển két trong TTL 7 ngày, xóa vật lý gồm mọi phiên bản/delete marker/multipart nếu nghi chạm; không tuyên bố đã xóa khi chưa xác minh.
4. Dựng lại instance từ image sạch, credential mới, kiểm thử âm vé/PoP/replay/kid cũ trước khi nhận lưu lượng lại.

## 3. Space Locked/Frozen

- **Locked (nghi lộ khóa/khóa tài khoản):** vé cũ không phục vụ byte mới qua proxy+relay; kiểm online/feed vô hiệu hóa/cắt `kid` bắt buộc, không kiểm được thì fail-closed 0 byte mới. Chỉ mở sau mã hóa lại bằng DEK mới bởi thiết bị tin cậy hoặc purge xác minh; VMK/khóa bọc nghi lộ áp F3: xoay VMK + epoch/DEK mọi space/két liên quan, mã hóa lại, purge bản cũ/cách ly/sao lưu/thumbnail/bản tối ưu hoặc giữ Locked; cấm chỉ bọc lại DEK cũ trừ chứng minh G2 DEK không thể đã mở. Hỗ trợ không mở khóa thay người dùng và không xin mật khẩu két/khóa khôi phục/OTP.
- **Frozen (bằng chứng fork/split-view):** chỉ đóng băng khi server kiểm chứng được cặp bằng chứng fork (hai biên nhận commit do server ký; manifest head có chữ ký thiết bị không đủ, vì ký lại sau khi ghi lỗi hay hai người sửa cùng lúc cũng tạo ra hai head khác nhau) cùng space/sequence nhưng hash/fence mâu thuẫn; chữ ký người báo một mình không đủ. Khi Frozen: chặn commit/ghi/cấp vé ghi thường, đọc nhánh fork hạn chế ở mốc neo chung đã xác minh, thu hồi/xóa khẩn cấp/phòng thủ vẫn đi. Mở chỉ sau đối chiếu sequence/hash/fence qua thiết bị tin cậy/kênh ngoài băng và chọn nhánh có kiểm toán; xác nhận chủ không kèm đối chiếu không mở phá hủy.

## 4. Provider cloud lỗi/giới hạn

1. Phân biệt lỗi tạm thời (429/503, mất vùng) với mất quyền (token bị thu hồi, quota chủ hết, tệp bị chủ xóa trực tiếp): lùi lại có jitter, ưu tiên thao tác xem; mất quyền thì space Locked "mất kết nối cloud", hướng dẫn chủ kết nối lại.
2. Không tuyên bố xóa/thành công khi provider chưa xác nhận; job xóa/di chuyển giữ trạng thái chờ, đối soát lại khi provider hồi phục. Cloud ứng dụng không rõ dung lượng trống thì fail-closed chặn ghi mới; cloud cá nhân biết chắc thiếu dung lượng thì chặn, chưa chắc thì cảnh báo.
3. Két cá nhân vẫn dùng ngoại tuyến; không xóa bộ đệm, không tính gián đoạn là thu hồi quyền.
4. Cập nhật trang trạng thái theo kênh Smith duyệt; ghi thời gian gián đoạn và phạm vi provider/vùng bị ảnh hưởng.

## 5. Khôi phục cơ sở dữ liệu máy chủ

1. Tuyên bố sự cố, đóng băng ghi không cần thiết, xác định mốc khôi phục theo mục tiêu nội bộ RPO ≤15 phút/RTO ≤4 giờ (mục tiêu diễn tập, không hứa với người dùng).
2. Khôi phục từ sao lưu mã hóa bằng khóa sao lưu tách khỏi bản sao; xác minh toàn vẹn, sequence/checkpoint và fence sau khôi phục; đối soát manifest với provider, quét orphan quanh điểm khôi phục.
3. **Đối chiếu thu hồi sau mốc sao lưu trước khi mở lại (fail-closed):** bản khôi phục có thể làm sống lại trạng thái đã bị thu hồi sau mốc sao lưu. Trước khi nhận ghi/cấp vé mới, đối chiếu với nguồn ngoài bản sao (nhật ký bảo mật/checkpoint còn giữ được, biên nhận commit, trạng thái provider) và áp lại mọi thu hồi đã xảy ra sau mốc: phiên đã thu hồi, thiết bị đã thu hồi/báo mất, passkey đã xóa, thành viên đã rời/bị thu hồi khỏi space, yêu cầu đổi email đã hủy (không sống lại thành đang chờ) và đổi email đã hoàn tất (không quay lui về email cũ). Thiết bị/passkey/thành viên thêm sau mốc mà bản khôi phục không còn thì không tự khôi phục quyền — đăng ký/tham gia lại qua đường tin cậy. **Giữ khóa/fail-closed tới khi đối chiếu xong:** space/tài khoản chưa đối chiếu xong giữ Locked, không cấp vé/lease/phiên khóa mới, không mở khóa, không tự mở theo thời gian; mục nào không đối chiếu được thì giữ khóa và leo thang, không suy ra là chưa bị thu hồi.
4. Vé/lease/phiên cấp trước sự cố: thu hồi toàn bộ, không chờ hết hạn ≤90 giây/≤5 phút và không phát lại grant/OTP đã tiêu thụ; exact-retry quá tombstone 180 ngày xử lý như thao tác mới qua fence.
5. Diễn tập khôi phục định kỳ trước sự cố thật (gates G4), gồm ca thu hồi sau mốc sao lưu ở bước 3; sau khôi phục thật, kiểm thử âm race/fence và ghi khoảng dữ liệu mất (nếu có) trung thực.

## 6. Xóa bị kẹt (delete pending quá hạn)

1. Xác định mục kẹt: DeletePending/RecoveryHold chạm trần 30 ngày, xóa nền đóng tài khoản quá 30 ngày, chuyển chủ chờ quá 7 ngày, cách ly epoch cũ quá TTL 7 ngày.
2. Kiểm tra bằng chứng provider từng mục (mọi phiên bản, delete marker, multipart chưa hoàn tất); thử lại idempotent qua allowlist chỉ-xóa; token chỉ-xóa giữ tới terminal/legal hold, không hủy chỉ vì chạm mốc 30 ngày, email không thả trước terminal.
3. Quá hạn chưa terminal: leo thang xử lý thủ công có nhật ký kiểm toán (ai quyết, lý do, bằng chứng provider), space vẫn khóa, không tuyên bố đã xóa, không tự mở lại, không tự xóa dữ liệu ngoài quy trình. Email kết quả chỉ nói đã xóa xong khi provider xác nhận từng mục; phần chưa xóa nêu rõ và cách người dùng tự xóa.

## 7. Dữ liệu thật xuất hiện trong staging

1. **Khóa staging ngay:** thu hồi phiên/credential liên quan, dừng gửi mail staging, giữ bằng chứng đã lọc.
2. Xác định nguồn (sao chép production gỡ lỗi, tài khoản thử dùng dữ liệu thật, cấu hình trỏ nhầm) và phạm vi dữ liệu/credential đã chạm.
3. Di trú dữ liệu thật về production qua đường được duyệt **hoặc** xóa có xác minh; xoay credential có thể đã lộ; rà soát sự cố rồi mới mở lại staging. Không waiver D12 bằng chấp nhận rủi ro.
4. Bổ sung cổng phát hiện/quét và kiểm thử canary dữ liệu thật giả lập trước khi mở lại.

## 8. Staging mail/DMARC sự cố

1. Staging gửi ngoài allowlist, thiếu `[STAGING]`, gửi OTP/thông báo thật, hoặc credential ngoài giới hạn From/người nhận: dừng gửi staging ngay (fail-closed), thu hồi/xoay credential và DKIM selector staging, rà soát nhật ký gửi và người nhận bị ảnh hưởng.
2. DMARC lỏng hơn đích (`p=reject; sp=reject; pct=100; aspf=s; adkim=s`, kèm `psd=n; np=reject` và bản ghi từng subdomain gửi), DKIM `d=`/envelope lệch From, SPF không `-all`: chặn mở beta thật tới khi đạt đích; kiểm tra cả `sp=` domain cha và receiver legacy/tree-walk.
3. Email mạo danh tên miền do lộ credential/DKIM: xoay selector (selector mới trước, gỡ cũ sau TTL, thu hồi ngay khi nghi lộ), kiểm tra báo cáo `rua`, thông báo theo quyết định Smith/pháp lý.

## 9. Thông báo gửi nhầm cựu thành viên

1. Dừng dispatch liên quan, hủy thông báo space đang chờ của cựu thành viên; kiểm tra subscription space đã hủy khi rời/bị thu hồi chưa, phân biệt push token thiết bị/tài khoản (không tự xóa) với subscription space.
2. Xác định nguyên nhân: membership không kiểm lại lúc dispatch, ngoại lệ ngoài bảng quy tắc đóng, quyết định thủ công thiếu tiền điều kiện/tách người phê duyệt, ID ổn định tái dùng, gửi trùng hai worker hoặc fence/`membership_version` lệch vẫn gửi.
3. Đánh giá payload đã gửi (chỉ loại sự kiện + ID một lần hay lộ thêm metadata), ghi nhật ký, thông báo người bị ảnh hưởng theo Smith/pháp lý; bổ sung kiểm thử âm F5/H4 trước khi bật lại đường gửi ngoại lệ.

## 10. Chiếm tài khoản

1. Khóa tài khoản phòng thủ (`LockAccount`) khi có dấu hiệu chiếm: thu hồi phiên/thiết bị nghi ngờ, chặn cấp vé/lease mới, giữ space Locked nếu nghi lộ khóa. Hành động phòng thủ không bị chặn bởi trạng thái chờ đổi email, nhưng mức xác thực không hạ xuống: `CancelEmailChange` (hủy đổi email) và `LockAccount` đều cần **thiết bị tin cậy + reauth**; **email cũ/OTP đơn thuần bị từ chối** (kể cả OTP gửi tới email cũ, và không có nhánh OTP email cũ + passkey) — email cũ chỉ nhận thông báo và là kênh cảnh báo, không tự nó hủy được yêu cầu đổi email hay khóa được tài khoản. Hỗ trợ không thực hiện hai thao tác này thay người dùng chỉ dựa trên việc họ đọc được email cũ. **Khoảng trống đã biết:** hiện **chưa có đường ops/hỗ trợ thay thế** để thực thi `LockAccount`/`CancelEmailChange` cho người dùng đã mất mọi thiết bị tin cậy; interim là fail-closed trong phạm vi hệ thống kiểm soát được (không hạ mức xác thực, không cấp vé/lease/khóa mới cho thiết bị lạ, giữ space Locked nếu nghi lộ khóa, email cũ chỉ nhận thông báo cảnh báo) và không hứa chặn được yêu cầu đổi email đang chờ trong ca này. Không tự chế quy trình hỗ trợ tại sự cố; đường ops nếu có phải được thiết kế, kiểm toán và chốt trước beta thật.
2. Kiểm tra chuỗi sự kiện: OTP bất thường, thêm thiết bị, đổi email đang chờ 72 giờ (hủy yêu cầu bằng `CancelEmailChange` từ thiết bị tin cậy + reauth nếu không phải chủ; email cũ/OTP đơn thuần bị từ chối), thêm/xóa passkey, ngắt/đổi cloud, tắt sao lưu, chuyển chủ/xóa đang chờ.
3. Khôi phục quyền kiểm soát chỉ qua thiết bị tin cậy + mật khẩu két/khóa khôi phục theo quy trình; hỗ trợ không xin mật khẩu két/khóa khôi phục/OTP và không đặt lại khóa thay người dùng.
4. Sau khi giành lại: xoay mật khẩu két/khóa khôi phục nếu nghi lộ (áp F3 nếu VMK/khóa bọc có thể đã mở), thu hồi thiết bị lạ, rà soát nhật ký bảo mật 365 ngày.

## 11. Bản phát hành lỗi

1. Dừng phát hành theo tỷ lệ, rút bản lỗi khỏi kênh phân phối nếu có thể, bật cơ chế buộc cập nhật khi bản lỗi không an toàn: [SMITH/PHÁP LÝ CHỐT: ngưỡng dừng phát hành và người quyết buộc cập nhật].
2. Đánh giá bản lỗi có chạm khóa, vé, xóa, quota hay dữ liệu thật không; nếu có, xử lý đồng thời theo playbook tương ứng ở trên.
3. Phát hành bản sửa kèm kiểm thử hồi quy, SBOM cập nhật, ghi chú phát hành trung thực; không sửa ngược lịch sử bản đã phát hành.

## 12. Báo cáo lỗ hổng từ bên ngoài

- Kênh nhận báo cáo: [SMITH/PHÁP LÝ CHỐT: kênh báo cáo lỗ hổng bảo mật và khóa mã hóa liên hệ nếu có].
- Tiếp nhận: xác nhận đã nhận, phân loại mức, tái hiện trên dữ liệu giả/staging, không yêu cầu người báo cáo truy cập dữ liệu thật hay giữ dữ liệu người dùng. [SMITH/PHÁP LÝ CHỐT: thời hạn phản hồi/công bố và chính sách ghi nhận người báo cáo].
- **Không hứa thưởng, không hứa thời hạn sửa/công bố** trong phản hồi mặc định; mọi cam kết thưởng/thời hạn/công bố phải được Smith duyệt từng trường hợp.
- Lỗ hổng nghiêm trọng/cao xử lý như phát hiện kiểm toán G5: sửa, kiểm thử âm, kiểm tra lại; quyết định phát hành khi chưa sửa cần văn bản của Smith và chuyên gia bảo mật.

## 13. Sổ/nhật ký đầy, archival lỗi và fail-mode nhật ký bảo mật

Trạng thái code hiện tại (chuẩn: quyết định CTO mục 10, dòng 271/408): làn khẩn cấp 5% đã thực thi ở hai operation ledger domain (ghi thường dừng ở `cap - reserve`, kind khẩn cấp ghi tới `cap`); chưa checkpoint/compaction/archival, hạn mức phụ, trần byte/bản ghi, fail-mode nhật ký bảo mật, tombstone HMAC khóa riêng và chưa nối production; operation ledger bất biến vĩnh viễn (không purge/TTL/eviction), chạm `cap` thật mới chặn mọi ghi mới. Các bước dưới đây là chính sách đích để vận hành/diễn tập khi từng cơ chế được triển khai và kiểm chứng; không trích như thể code hiện tại đã có đủ.

1. **Cảnh báo sớm (80% trần):** khi một sổ/nhật ký chạm 80% trần, cảnh báo vận hành và chạy checkpoint hash-chain, compaction các operation đã bị thay thế, archival đoạn sổ đã niêm phong sang lưu trữ append-only/WORM. Chỉ giải phóng dung lượng chính sau khi xác minh chuỗi liên tục từ checkpoint tới đầu chuỗi hiện tại; **không evict bản ghi chưa hết retention** và không purge operation ledger để lấy chỗ.
2. **Một tác nhân/loại sự kiện làm đầy sổ:** kiểm tra hạn mức phụ đích (một tác nhân không quá 10% trần một sổ, một loại sự kiện thường không quá 25% phần dung lượng thường) — chạm hạn mức phụ thì chặn/rút gọn sự kiện thường của tác nhân/loại đó trước, không để một nguồn ăn vào làn khẩn cấp 5% của mọi người; đồng thời rà soát lạm dụng (OTP/lời mời/ghép cặp/cấp vé) theo TM-009.
3. **Gần đầy/đầy thật:** sự kiện thường trả lỗi rõ ràng, cho thử lại sau purge/archival; thu hồi, xóa, đóng tài khoản, wipe, hủy đổi email và sự kiện bảo mật đi làn khẩn cấp. Purge hằng ngày chỉ áp nhật ký hết retention, giao thông báo terminal và tombstone hết hạn — không áp operation ledger. Nếu operation ledger chạm `cap` thật thì mọi ghi mới bị chặn: leo thang ngay cho Smith/CTO, không tự ý xóa/purge/evict bản ghi để mở lại ghi.
4. **Archival/compaction lỗi:** dừng giải phóng dung lượng chính ngay; giữ nguyên đoạn sổ chưa archival xác minh, không compaction tiếp trên chuỗi chưa xác minh checkpoint, không tuyên bố đã archival. Kiểm tra tính liên tục của hash-chain từ checkpoint, sửa đường archival (quyền ghi WORM, dung lượng, credential) rồi chạy lại và xác minh lại trước khi giải phóng. Archival lỗi kéo dài tới khi sổ đầy thì xử lý như mục 3, ưu tiên làn khẩn cấp cho hành động phòng thủ.
5. **Fail-mode nhật ký bảo mật:** nhật ký bảo mật không ngừng ghi sự kiện bảo mật thật khi đầy — sự kiện thật đi làn khẩn cấp và tràn sang archival append-only. Nếu cả làn khẩn cấp lẫn archival đều không ghi được: chặn thao tác nhạy cảm không khẩn cấp (fail-closed), còn hành động phòng thủ (thu hồi/đóng tài khoản/wipe/hủy đổi email) vẫn thực thi và ghi bản ghi khẩn cấp ký số vào hàng đợi bền để nạp lại khi nhật ký hồi phục, kèm cảnh báo vận hành — **không âm thầm bỏ sự kiện bảo mật thật**. Sau khi hồi phục: nạp lại hàng đợi bền, đối chiếu thiếu/hỏng bản ghi, ghi nhật ký sự cố và bổ sung kiểm thử âm đầy sổ/archival lỗi/fail-mode trước khi đóng sự cố.

## 14. Nguồn đối chiếu

[Quyết định CTO 20/12/2026](../process/cto-decisions-2026-12-20.md); [threat-model.md](../process/threat-model.md) TM-001…TM-009; [data-map.md](../process/data-map.md) mục 7–8; [gates.md](../process/gates.md) G4/G5; [spec 1.20](../../spec/spec-ung-dung-ket-anh-video.md) §4.4, §9, §11.
