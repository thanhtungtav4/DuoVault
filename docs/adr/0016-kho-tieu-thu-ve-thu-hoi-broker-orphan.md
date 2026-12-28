# ADR-0016: Kho tiêu thụ vé nguyên tử toàn cục trên PostgreSQL, phạm vi thu hồi Cùng online riêng, broker kiểm quyền từng thao tác, dọn orphan theo sổ đăng ký

- **Trạng thái:** Đề xuất (nháp của Ember, 28/12/2026; chưa được Smith duyệt, không tick cổng, không nâng AC)
- **Ngày:** 2026-12-28
- **Liên quan:** CTO-BS2-01 mục 14 (gồm bổ sung F1/F6 thoát Cùng online), ADR-0010, ADR-0004 (PostgreSQL, chưa Redis), spec §4.4/FR-11; AC-21, AC-37, AC-52, AC-66. Việc 6 (tải lên space), việc 7 (lease/vé đọc/proxy).

ADR này chỉ chốt các điểm mục 14 còn để mở mà **không** khóa thuật toán G2: kiến trúc kho tiêu thụ vé, phạm vi thu hồi khi thoát Cùng online, cách broker kiểm quyền từng thao tác, dọn orphan. Định dạng/thuật toán ký vé, loại khóa thiết bị PoP, mã hóa canonical payload, quy trình xoay `kid` vẫn để G1/G2 như ADR-0010.

## Bối cảnh

Mục 14 cho hai kiến trúc kho trạng thái vé: kho nguyên tử toàn cục, hoặc vé gắn instance/vùng (audience) để instance khác từ chối; ADR G1 chọn bằng số đo S10, mà S10 hiện mới giả lập logic thuần, chưa staging/thiết bị/mạng thật. Hạ tầng hiện tại là một VPS ARM (ADR-0005/0009), PostgreSQL là kho dữ liệu + queue (ADR-0004), chưa Redis. Trần vé 4/thiết bị/space, 20/tài khoản, 60 cấp/phút/tài khoản và bound byte hậu-thu-hồi 256 MiB/thiết bị/space, 1,25 GiB/tài khoản đều là trần **toàn cục theo tài khoản/thiết bị**, không theo instance.

Thoát Cùng online hiện mượn phạm vi thu hồi `Member` và bump epoch/membership_version toàn space mỗi lần ra/vào (bổ sung F1/F6), vì domain chưa có phạm vi riêng; hệ quả là mọi thành viên khác cũng bị fence đổi, vé đang bay của người không liên quan bị ảnh hưởng.

Broker phải tự kiểm chủ/space/đối tượng/thao tác/đích từng vé (mục 14), nhưng chưa chốt kiểm ở đâu, kiểm lại lúc nào, và trạng thái nào broker được tin từ vé đã ký so với phải hỏi lại kho.

Orphan gồm đối tượng đã tải lên provider chưa commit manifest, bản cách ly epoch cũ, phần multipart dở; mục 14 đòi purge quét quanh điểm tuyến tính hóa và lặp tới khi hết, nhưng chưa chốt sổ theo dõi, ai quét, và tránh xóa nhầm đối tượng đang được commit khác tham chiếu.

## Quyết định

### 1. Kho tiêu thụ vé: kho nguyên tử toàn cục trên PostgreSQL, một writer logic

- Trạng thái vé, replay cache, bộ đếm byte hậu-thu-hồi, trần outstanding 4/20/60 nằm trong PostgreSQL, cùng cụm với membership/epoch/policy. Cấp vé, tiêu thụ vé, chuyển trạng thái terminal đều là giao dịch SQL nguyên tử có khóa hàng theo khóa hẹp nhất đủ đúng: cấp vé khóa theo (tài khoản) cho trần 20/60 và (thiết bị, space) cho trần 4; tiêu thụ khóa hàng vé theo ticket ID (CAS trạng thái `issued -> in_flight`, đúng một thắng); giải phóng slot CAS `in_flight -> terminal` exactly-once.
- Proxy/broker không giữ trạng thái vé riêng có thẩm quyền và **không có credential PostgreSQL**; chúng gọi API nội bộ của app (mục 5) trước khi phục vụ byte đầu tiên, app là bên duy nhất chạm CSDL. Không phục vụ byte nào trước khi giao dịch tiêu thụ commit (mục 14). Kho lỗi/không tới được: fail-closed mọi thao tác vé kể cả đọc.
- Audience trong vé vẫn ràng buộc proxy/broker + môi trường như mục 14, nhưng audience là ràng buộc định tuyến/chống dùng sai chỗ, **không** phải cơ chế chống double-spend. Vé trình ở instance khác vẫn bị kho toàn cục từ chối nếu đã tiêu thụ.
- Replay cache là bảng PostgreSQL khóa theo (thiết bị, ticket ID, challenge/nonce), giữ ít nhất tới hạn vé + dung sai đồng hồ server; dọn theo lô có trần, không xóa mục còn trong cửa sổ.
- Điều kiện xem lại bằng số đo: nếu S10 trên staging cho thấy độ trễ tiêu thụ vé qua PostgreSQL phá ngân sách phát video (tua, AC-39) hoặc một VPS không đủ throughput ở trần 60 vé/phút/tài khoản nhân số tài khoản mục tiêu, mới xét tách kho theo vùng kèm vé gắn vùng; khi đó trần tài khoản 20/1,25 GiB phải được chia ngân sách theo vùng sao cho tổng không vượt, và ADR thay thế phải chứng minh lại bound. Chưa có số đo đó thì không tách.

Lý do: trần và bound hậu-thu-hồi đều toàn cục theo tài khoản; vé gắn instance làm double-spend an toàn nhưng trần 20/tài khoản và 1,25 GiB/tài khoản thành bài toán chia ngân sách giữa instance, sai một chỗ là bound thủng. Một VPS + PostgreSQL đã là kiến trúc chốt; thêm kho riêng (Redis) là thêm bề mặt vận hành và một nguồn sự thật thứ hai cho trạng thái phải nhất quán mạnh. Độ trễ một giao dịch SQL nội bộ nhỏ so với hạn vé 90 giây và khúc 64 MiB.

### 2. Phạm vi thu hồi khi thoát Cùng online: phạm vi riêng theo (space, tài khoản, thiết bị, phiên Cùng online)

- Thêm phạm vi thu hồi `CoOnlineExit` khóa theo (space, tài khoản, thiết bị, `co_online_session_id`/lease ID), tách khỏi `Member`/`Device`/`Account`/`SpaceLocked`. Dấu thu hồi ghi trong giao dịch thoát/mất hiện diện, kèm fence tại thời điểm thoát (epoch, membership_version, policy_version) và thời điểm commit server.
- Vé đọc cấp trước dấu: ân hạn tới hạn vé trong trần đặt chỗ byte H1 như bổ sung F1/F6. Vé ghi/ghi đè/xóa cấp trước dấu: chặn khi tiêu thụ sau dấu. Không cấp vé/lease mới cho phiên đã thoát; vào lại Cùng online tạo phiên mới, lease mới, không hồi sinh phiên cũ.
- Thoát Cùng online **không** bump epoch/membership_version toàn space nữa khi phạm vi riêng đã nối vào domain + kho vé; thành viên khác và vé của họ không bị ảnh hưởng. Trong lúc domain chưa có phạm vi riêng, giữ cách mượn `Member` + bump như hiện tại và ghi là residual, không tuyên bố đã tách.
- Mất hiện diện phát hiện tại/sau hạn lease giữ nguyên recovery hẹp của bổ sung F1: chỉ lập dấu khi ảnh chụp mới khẳng định `NotSatisfied`/`Unknown`, đúng chủ thể, fence không lùi; hết hạn tự nhiên không ghi dấu.
- Thu hồi thành viên thật, thu hồi thiết bị, khóa tài khoản, `Locked` nghi lộ vẫn dùng phạm vi rộng hơn và thắng phạm vi Cùng online khi chồng nhau (áp dòng chặt nhất, mục 7/14). Dấu Cùng online không làm yếu các phạm vi đó và không reset bộ đếm byte hậu-thu-hồi của phạm vi rộng hơn.

Lý do: ra/vào Cùng online là sự kiện thường xuyên của một thiết bị; bump epoch toàn space phạt mọi thành viên, làm vé/commit đang bay của người khác lệch fence và tạo động cơ né cơ chế. Phạm vi hẹp đúng chủ thể giữ nguyên ngữ nghĩa ân hạn đã chốt mà không lan sang người khác.

### 3. Broker kiểm quyền từng thao tác: vé là bằng chứng đã cấp, broker kiểm lại trạng thái quyết định tại tiêu thụ và tại commit

- Tại **cấp vé**: giao dịch tuyến tính hóa kiểm membership, epoch, policy, trạng thái space, tin cậy thiết bị, trạng thái tài khoản/phiên, trần 4/20/60 (mục 14, không đổi).
- Tại **tiêu thụ vé**: broker/proxy xác minh chữ ký vé + PoP + mọi trường ràng buộc (account, membership_version, audience, object version/hash, epoch/policy, range, method, body hash, challenge), rồi giao dịch tiêu thụ trong kho kiểm thêm: vé chưa tiêu thụ/chưa hết hạn theo giờ kho, không có dấu thu hồi chặn thao tác này (vé ghi/xóa sau dấu thu hồi; mọi vé sau `Locked`/khóa tài khoản; `kid` đã cutover), đặt chỗ byte H1. Vé đọc thường sau thu hồi thành viên/Cùng online vẫn ân hạn như mục 14, không kiểm thu hồi online từng request đọc ngoài các ngoại lệ đã chốt.
- Tại **thực thi phá hủy** (xóa/ghi đè): kiểm online epoch/policy/membership/manifest hiện tại hoặc CAS manifest bắt buộc, fail-closed khi không kiểm được (mục 14, không đổi). Broker không tự suy quyền xóa từ vé đọc, không tin nhãn thao tác/đích của client; đích provider suy từ sổ đối tượng phía server theo (space, object ID), không từ URL/path client gửi.
- Tại **commit upload/manifest/metadata**: kiểm state + membership + policy + fence + actor trong cùng giao dịch commit (mục 14, không đổi). Vé ghi đã tiêu thụ không thay thế kiểm commit; commit lệch fence bị từ chối/cách ly.
- Broker không cache quyết định quyền qua khỏi một thao tác: mỗi vé, mỗi commit, mỗi phá hủy kiểm lại. Cache chỉ được phép cho dữ liệu không quyết định quyền (ví dụ định tuyến), và mọi cache trạng thái thu hồi phải có hạn dùng ngắn hơn cửa sổ ân hạn tương ứng, ghi rõ; mặc định là không cache.
- Lỗi phân biệt tối thiểu ra ngoài: generic not-available cho lệch quyền/thu hồi/không tồn tại, không oracle phân biệt space/đối tượng/thành viên; chi tiết chỉ vào audit phía server không chứa tên tệp.

Lý do: vé ký chứng minh "đã được cấp lúc T với các ràng buộc này", không chứng minh "vẫn còn quyền lúc thực thi" cho thao tác phá hủy/commit. Tách ba điểm kiểm (cấp, tiêu thụ, commit/thực thi) khớp ba điểm tuyến tính hóa mục 14 đã chốt và tránh broker thành nơi tin client.

### 4. Dọn orphan: sổ đăng ký đối tượng trước khi tải, quét theo sổ, xóa có xác minh, lặp tới hết

- Mọi đối tượng/multipart/cách ly phía provider phải có hàng sổ đăng ký phía server **trước** khi byte đầu tiên rời máy khách/broker: (space ID, object ID không tái dùng, loại: pending-upload/quarantine/multipart, epoch/fence lúc tạo, chủ thể tạo, hạn giữ, trạng thái). Không có hàng sổ thì broker không cấp vé ghi cho đối tượng đó.
- Commit manifest chuyển hàng sổ sang `committed` trong cùng giao dịch commit; commit bị từ chối/cách ly chuyển sang `quarantine` với TTL ≤ 7 ngày tính quota (mục 14) hoặc `pending-delete` nếu không được cách ly. Chuyển trạng thái space/thu hồi bump fence và đánh dấu hàng sổ thuộc fence cũ để quét.
- Worker dọn orphan quét theo sổ, không quét mù provider: lấy lô có trần theo (trạng thái, hạn giữ, space), khóa hàng, kiểm lại đối tượng không được manifest hiện tại tham chiếu và không có commit đang bay giữ fence hợp lệ, rồi xóa phía provider qua allowlist chỉ-xóa, xác minh đã mất (HEAD/list theo tiền tố của đúng object ID), mới đánh dấu `purged`. Xóa chưa xác minh thì chưa tuyên bố đã xóa, hàng ở lại để quét lại với backoff có trần.
- Quét lặp quanh điểm tuyến tính hóa chuyển trạng thái/xóa space và định kỳ cho pending quá hạn; dừng khi một vòng quét trọn vẹn không còn hàng thuộc space ở trạng thái cần dọn. Đối tượng provider không có hàng sổ (lệch sổ) chỉ được báo cáo để operator đối chiếu, không tự xóa theo suy đoán, trừ tiền tố dành riêng cho space đã `Deleted` và đã qua thời gian ân hạn ghi trong runbook.
- Multipart dở: abort multipart khi hết hạn giữ hoặc fence lệch, xác minh phần đã abort; phần multipart tính quota/orphan như đối tượng thường cho tới khi xác minh xong.
- Sổ đăng ký không chứa tên tệp/bản rõ; object ID ngẫu nhiên không tái dùng; audit dọn chỉ ghi loại sự kiện, số lượng, kết quả xác minh.

Lý do: quét mù provider không phân biệt được orphan thật với đối tượng đang commit, và xóa nhầm là mất dữ liệu không khôi phục. Sổ đăng ký biến orphan thành trạng thái phía server kiểm được, khớp nguyên tắc manifest là nguồn sự thật và purge có xác minh của mục 14.

### 5. Ranh giới chạm PostgreSQL, proxy chết giữa vé, permit chunk, thứ tự khóa hàng

Bổ sung sau review của Claude 28/12/2026, trước khi Dot làm việc 6/7.

**Ai chạm PostgreSQL.** Chỉ app có credential CSDL (role app ít quyền như các slice hiện tại). Proxy và broker không có credential CSDL, không kết nối trực tiếp PostgreSQL kể cả chỉ-đọc. Mọi thao tác trạng thái vé — tiêu thụ, kết thúc (finish/abort), permit chunk, kiểm online cho phá hủy — đi qua API nội bộ của app: proxy/broker trình vé + PoP + challenge, app xác minh và chạy giao dịch kho, trả quyết định kèm ngân sách byte/deadline. Xác thực proxy/broker↔app ở mức thiết kế: kênh nội bộ không lộ ra ngoài (mạng nội bộ/loopback theo ADR-0009), mỗi thành phần một danh tính riêng xác thực lẫn nhau (mTLS hoặc token dịch vụ ngắn hạn do app cấp, xoay vòng được, thu hồi được; cơ chế cụ thể chốt G1, không khóa thuật toán G2), app kiểm audience/môi trường trong vé khớp danh tính gọi. API nội bộ chỉ có các thao tác vé đóng danh sách, không có truy vấn tùy ý, không trả hàng CSDL thô. Không gọi được app/không xác thực được: fail-closed, 0 byte mới, không phục vụ theo quyết định cache.

**Proxy chết khi vé `in_flight`.** Slot outstanding chỉ tính khi vé chưa terminal **và** chưa qua deadline theo giờ CSDL (deadline không vượt hạn vé). Proxy chết không cần ai trả slot ngay: qua deadline, vé tự hết tính slot dù hàng còn `in_flight`; worker dọn chuyển hàng sang terminal (aborted/expired) sau, exactly-once bằng CAS, không giải phóng hai lần. Byte đã đặt chỗ H1 lúc tiêu thụ không hoàn khi proxy chết/abort/hết deadline — hoàn byte sẽ mở đường tiêu thụ lại vượt bound hậu-thu-hồi. Vé đã qua deadline không tiêu thụ lại, không finish thành công muộn; finish muộn chỉ ghi nhận terminal nếu chưa có.

**Stream đang chảy khi space vào `Locked`/khóa tài khoản.** Proxy xin permit qua API nội bộ app trước **mỗi** chunk tối đa 1 MiB (F10), permit kiểm trạng thái `Locked` của space và khóa tài khoản tại thời điểm cấp permit, co theo ngân sách deadline còn lại; tại/sau deadline permit 0 byte. Không hỏi được app thì dừng stream, không tự cấp permit theo trạng thái cũ. Byte đã rời proxy trước commit `Locked`/khóa không tính lỗi; chunk đầu tiên sau commit đó phải là 0 byte. Permit thường (không `Locked`/khóa) không biến thành kiểm thu hồi online từng request đọc ngoài ngoại lệ đã chốt ở mục 3 — permit chỉ xét deadline, ngân sách byte và hai trạng thái cắt ngay này.

**Thứ tự khóa hàng chung.** Mọi giao dịch cấp, tiêu thụ, thu hồi, commit, purge khóa theo một thứ tự duy nhất, khớp AT-B4 và thứ tự registry hiện tại (đầu sổ registry thiết bị trước, rồi đầu sổ thao tác/audit): (1) đầu sổ registry thiết bị của tài khoản actor/chủ thể khi thao tác chạm tin cậy thiết bị; (2) đầu sổ lớp trước theo AT-B4 (đóng tài khoản → nghĩa vụ → kết nối → đổi email → cloud → sao lưu/snapshot → space → vòng đời → membership → cấu hình → lời mời → upload → xóa tệp); (3) đầu sổ vé theo `account_id` tăng dần khi fanout nhiều tài khoản, xong bundle một tài khoản mới sang tài khoản kế; (4) hàng vé/dấu/served/charge/refs theo sequence tăng dần, hàng vé cuối trong lớp 5; (5) hàng sổ đăng ký đối tượng theo object ID tăng dần khi purge/commit chạm nhiều đối tượng; (6) audit/outbox/mục sổ thao tác ghi sau cùng. Không giao dịch nào khóa ngược thứ tự này; cần hàng lớp trước sau khi đã giữ đầu sổ vé thì rollback và làm lại giao dịch mới, không chờ khóa ngược. Hàng `spaces`/`leases`/`account_devices` chỉ đọc để xét điều kiện thì share-lock trước đầu sổ vé như AT-B4.

**Challenge cháy, vé không cháy theo.** Theo F4/F8, mục challenge/body-digest kỳ vọng một lần dùng: trình sai/hết hạn thì mục challenge cháy. Vé thì khác: trình sai PoP/sai thao tác/sai range **không** tiêu thụ vé; vé chỉ cháy khi giao dịch tiêu thụ thắng (CAS `issued -> in_flight` commit). Lần trình sai bị từ chối generic, không dò từng trường, và không làm máy gốc mất vé oan; nhưng mỗi lần trình cần challenge mới và vẫn chịu trần tần suất trình để chống dò.

## Phương án đã cân nhắc

- **Vé gắn instance/vùng làm cơ chế chống double-spend chính** — giảm phụ thuộc kho toàn cục khi đa vùng, nhưng trần tài khoản và bound byte toàn cục phải chia ngân sách theo vùng, vé cầm trước thu hồi cộng dồn qua vùng dễ vượt 1,25 GiB/tài khoản. Không chọn cho kiến trúc một VPS hiện tại; xem lại khi có số đo S10 và nhu cầu đa vùng thật.
- **Redis/kho nguyên tử riêng cho vé** — nhanh, nhưng thêm hệ phải vận hành, sao lưu, và nhất quán với membership trong PostgreSQL thành hai nguồn sự thật; ADR-0004 đã chốt chưa Redis. Không chọn.
- **Giữ mượn phạm vi `Member` + bump epoch toàn space cho Cùng online lâu dài** — ít code hơn, nhưng phạt thành viên không liên quan và làm fence đổi vì sự kiện thường xuyên. Chỉ giữ làm residual tạm thời.
- **Broker tin vé đã ký cho mọi thao tác, không kiểm lại** — nhanh, nhưng vé phá hủy cấp trước thu hồi thực thi được, trái mục 14. Bị loại.
- **Kiểm thu hồi online từng request đọc** — rút độ trễ dưới 90 giây nhưng đổi số đã chốt và thêm điểm lỗi; mục 14/ADR-0010 đã không chọn, ADR này không mở lại.
- **Quét provider theo tiền tố để tìm orphan** — không cần sổ, nhưng rủi ro xóa nhầm đối tượng đang commit và không chứng minh được đã hết orphan thuộc space. Chỉ dùng đối chiếu báo cáo, không tự xóa.

## Hệ quả

- Dễ hơn: một nguồn sự thật PostgreSQL cho vé/replay/byte/trần; bound hậu-thu-hồi chứng minh bằng giao dịch SQL; thoát Cùng online không lan fence; orphan có sổ để quét lặp và xác minh.
- Khó hơn: proxy/broker phụ thuộc PostgreSQL cho byte đầu tiên của mỗi vé (fail-closed khi kho lỗi); bảng vé/replay cần dọn theo lô và chỉ mục đúng khóa; domain phải thêm phạm vi thu hồi Cùng online và nối vào kho vé trước khi bỏ bump epoch toàn space; sổ đăng ký đối tượng phải ghi trước tải lên nên luồng upload thêm một giao dịch.
- Việc phải làm thêm: migration bảng vé/replay/đếm byte/sổ đối tượng với grant ít quyền; test race theo danh sách ca tấn công/race việc 6–9; số đo S10 staging cho độ trễ tiêu thụ vé; runbook đối chiếu lệch sổ.
- Điều kiện xem lại: số đo S10/staging cho thấy PostgreSQL không đạt độ trễ/throughput; chuyển đa vùng/nhiều VPS; thẩm định G2 yêu cầu khác về PoP/replay; Smith quyết chi phí hạ tầng khác (mục dưới).

## Để Smith quyết (tiền/pháp lý/sản phẩm, ADR này không quyết)

- Chi phí/băng thông proxy khi mọi byte đọc qua proxy thay URL provider; ngưỡng chuyển đa vùng/nhiều VPS và chi phí kèm theo.
- Có quảng bá độ trễ thu hồi ≤90 giây/ân hạn Cùng online trong tài liệu người dùng hay không, và wording pháp lý của bound byte hậu-thu-hồi.
- Retention sổ đăng ký đối tượng/audit dọn orphan nếu luật yêu cầu khác trần tối thiểu hóa hiện tại.
- Gói trả phí nào được cloud ứng dụng/proxy dung lượng lớn (liên quan ADR-0012, giá trước G6).

ADR này không tick/ký cổng nào, không tuyên bố AC nào đạt, không khóa thuật toán G2.
