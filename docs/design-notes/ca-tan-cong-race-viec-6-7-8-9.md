# Ca tấn công và race cho việc 6, 7, 8, 9 — danh sách để viết test

- **Trạng thái:** Nháp của Ember, 28/12/2026. Chưa được Smith duyệt, không tick cổng, không nâng AC, dữ liệu giả.
- **Nguồn bất biến:** CTO-BS2-01 mục 14, ADR-0010, ADR-0016 (nháp cùng đợt). AC ghi theo ma trận truy vết; ca nào AC chưa phủ hết thì ghi thêm mục CTO/spec.
- **Cách đọc:** mỗi ca gồm trạng thái ban đầu, hai thứ tự commit (A trước B / B trước A), kết quả bắt buộc. Test phải chạy cả hai thứ tự và khẳng định kết quả cuối, không chỉ khẳng định một thứ tự "thường gặp". "Commit" nghĩa giao dịch server tương ứng commit thành công; byte đã rời proxy trước điểm commit thu hồi không thu hồi được và không tính là lỗi.

Ký hiệu: M = thành viên, O = chủ space, D = thiết bị, fence = (epoch, policy_version, membership_version, manifest_version, state_version).

## Việc 6 — Tải lên space

| # | Trạng thái ban đầu | Hai thứ tự commit | Kết quả bắt buộc | AC |
|---|---|---|---|---|
| 6.1 | M đang upload, đối tượng đã lên provider, chưa commit manifest; O thu hồi M | Thu hồi trước commit upload / commit trước thu hồi | Thu hồi trước: commit bị từ chối hoặc cách ly TTL ≤7 ngày tính quota, không vào manifest, M không đọc lại được. Commit trước: nội dung thuộc space, M mất quyền đọc sau thu hồi theo bound vé; orphan quét không xóa đối tượng đã commit | AC-37, AC-23 |
| 6.2 | M upload thuộc epoch cũ, O xoay epoch/DEK giữa chừng | Xoay epoch trước commit / commit trước xoay | Trước: từ chối/cách ly, cấm promote nguyên trạng ciphertext epoch cũ, chỉ promote sau mã hóa lại DEK mới + xác minh trên thiết bị tin cậy. Sau: nội dung epoch cũ phải nằm trong diện mã hóa lại/purge của quy trình xoay | AC-66, AC-37 |
| 6.3 | Hai thiết bị của M (hoặc M và O) commit manifest cùng fence kỳ vọng, byte cả hai đã lên provider và có sổ | Commit A trước B / B trước A | Đúng một thắng CAS manifest_version; bên thua **không** bị cách ly chỉ vì manifest_version/generation đã tiến: được commit lại trên manifest mới (CAS fence mới) mà **không tải lại byte**, miễn epoch/policy/membership/state/actor không đổi và đối tượng còn đúng hash/sổ; không trộn một phần, không mất nội dung bên thắng, sequence đơn điệu không fork lặng lẽ; commit lại vẫn thua CAS thì lặp lại với manifest mới nhất, không nhân đôi mục/quota | AC-52 |
| 6.4 | Upload gần đầy quota 5 GiB, hai upload song song cùng xin chỗ | A giữ chỗ trước B / B trước A | Tổng giữ chỗ + đã dùng không vượt quota tại mọi điểm commit; bên thua nhận lỗi quota generic, phần đã tải của bên thua thành orphan có sổ và bị dọn, không tính quota hai lần sau dọn xác minh | AC-12 |
| 6.5 | Upload bị ngắt mạng/app bị tắt giữa multipart, vé phần tải đã lỗi/hết hạn/chưa terminal, rồi retry cùng object ID | Retry trước khi abort multipart cũ xong / abort xong mới retry; xin cấp lại vé phần lỗi với cùng range+digest / range hoặc digest khác | Không hai multipart cùng object ID cùng sống tới commit; vé phần lỗi được **cấp lại chỉ với đúng cùng object, range và digest** đã ghi sổ (cùng actor/space/fence), cấp lại không đổi đích/range/digest, không nhân đôi quota/slot, vé cũ terminal exactly-once trước hoặc cùng giao dịch cấp lại; range/digest khác bị từ chối generic, muốn đổi phải hủy upload và bắt đầu object mới; commit chỉ nhận bộ phần đầy đủ đúng hash; phần dở bị abort + xác minh, tính orphan tới khi xác minh xong | AC-13, AC-53 |
| 6.6 | Provider trả 429/503 hàng loạt giữa upload, client retry dồn dập | Retry trong lúc provider lỗi / sau khi provider hồi | Backoff có trần, không nhân bản đối tượng, không vượt trần vé cấp 60/phút/tài khoản, lỗi generic không lộ trạng thái space; commit cuối đúng một lần | AC-54, AC-55 |
| 6.7 | M bị thu hồi thiết bị / tài khoản bị khóa / phiên bị thu hồi khi commit đang bay | Mất điều kiện actor trước commit / commit trước | Trước: commit từ chối/cách ly như lệch fence. Sau: commit có hiệu lực, nhưng không cấp vé/lease/commit mới cho actor đó nữa | AC-37 |
| 6.8 | Space chuyển Deleted/RecoveryHold/Locked khi upload đang bay | Chuyển trạng thái trước commit / commit trước chuyển | Trước: commit từ chối/cách ly, purge quét orphan quanh điểm tuyến tính hóa lặp tới hết. Sau: đối tượng nằm trong diện xóa/giữ của trạng thái mới, không đọc được trái trạng thái | AC-37, AC-17 |
| 6.9 | Client khai object ID/đích provider của space khác, hoặc tái dùng object ID đã xóa | Khai sai trước cấp vé ghi / đổi đích sau cấp vé | Broker suy đích từ sổ đăng ký phía server, lệch space/object/đích bị từ chối generic; ID đã xóa không tái dùng được | AC-52, AC-65 |
| 6.10 | Metadata/tên tệp/GPS trong ảnh thêm vào space mặc định | Upload thường / upload khi cài đặt tắt bộ đệm hoặc đổi policy giữa chừng | Bản space không còn metadata vị trí đã hỗ trợ kiểm thử theo cài đặt tại commit; policy đổi trước commit thì commit theo policy mới hoặc bị từ chối lệch fence, không lặng lẽ theo policy cũ | AC-06, AC-68, AC-45 |
| 6.11 | Commit upload thành công nhưng phản hồi mất, client retry commit | Retry cùng idempotency/fence / retry fence mới | Không nhân đôi mục manifest/quota; retry nhận kết quả của commit đầu hoặc từ chối lệch fence rõ ràng, không tạo bản sao thứ hai | AC-53 |
| 6.12 | Đối tượng pending-upload quá hạn giữ, worker dọn orphan đang xóa, client commit muộn | Worker khóa/xóa trước commit / commit khóa trước worker | Đúng một thắng theo khóa hàng sổ: xóa thắng thì commit muộn bị từ chối và không hồi sinh đối tượng; commit thắng thì worker không xóa đối tượng đã commit | AC-53, CTO mục 14 |

### Bảng fence việc 6 — chuyển trạng thái nào phải làm hỏng upload đang bay (CTO B4)

Nguồn: CTO mục 14 hàng Commit upload/manifest (F2/B4) và Fence mọi commit; B4 mục 16. Dot viết test fence theo từng dòng, cả hai thứ tự commit. "Làm hỏng" = commit đang bay bị từ chối/cách ly, không trộn vào trạng thái mới; cấp vé/lease mới cũng bị chặn theo F1/B4.

| Chuyển trạng thái commit trước commit upload | Upload đang bay | Cấp vé ghi mới |
|---|---|---|
| Xoay epoch/DEK | Từ chối/cách ly epoch cũ, chỉ promote sau mã hóa lại + xác minh | Chặn tới fence mới |
| Đổi policy_version | Từ chối/cách ly lệch fence, không lặng lẽ theo policy cũ | Theo policy mới |
| Đổi membership_version (thêm/xóa/thu hồi thành viên) | Từ chối/cách ly như lệch fence | Chặn cho actor mất membership |
| Space → Deleted / RecoveryHold / Locked / Frozen | Từ chối/cách ly, purge quét orphan quanh điểm tuyến tính hóa lặp tới hết | Chặn (Frozen: chỉ phòng thủ/thu hồi/xóa khẩn cấp) |
| Thu hồi thiết bị actor / mất tin cậy thiết bị | Từ chối/cách ly như lệch fence | Chặn |
| Tài khoản actor đóng/khóa | Từ chối/cách ly; Locked/khóa tài khoản không ân hạn byte mới | Chặn |
| Phiên actor hết hạn/bị thu hồi | Từ chối/cách ly | Chặn |
| Thoát/mất hiện diện Cùng online (dấu thu hồi) | Vé ghi cấp trước dấu bị chặn khi tiêu thụ/commit sau dấu | Chặn tới phiên Cùng online mới |
| Chỉ manifest_version/generation tiến vì commit ảnh khác, các fence trên không đổi | **Không** làm hỏng: bên thua CAS commit lại trên manifest mới, không tải lại byte (ca 6.3) | Không chặn |
| Vé phần tải lỗi/hết hạn, fence không đổi | Cấp lại chỉ đúng cùng range+digest (ca 6.5), không phải hủy upload | Cấp lại trong trần 4/20/60 |

## Việc 7 — Lease, vé đọc, proxy/broker

| # | Trạng thái ban đầu | Hai thứ tự commit | Kết quả bắt buộc | AC |
|---|---|---|---|---|
| 7.1 | Một vé đọc hợp lệ, hai request đồng thời ở hai instance proxy trình cùng vé + PoP | Instance A tiêu thụ trước B / B trước A | Đúng một thắng giao dịch tiêu thụ; bên thua 0 byte; không byte nào phục vụ trước commit tiêu thụ; outstanding giảm exactly-once khi terminal | AC-37 |
| 7.2 | Vé bị sao chép sang máy khác, PoP bằng khóa thiết bị khác hoặc thiếu PoP | Trình máy gốc trước / máy sao chép trước | Máy sao chép luôn bị từ chối kể cả trình trước; mục challenge cháy theo F4/F8 nhưng vé **không** cháy: trình sai PoP không tiêu thụ vé, máy gốc trình lại với challenge mới vẫn dùng được vé; vé chỉ cháy khi giao dịch tiêu thụ thắng | AC-37, AC-44 |
| 7.3 | Replay nguyên request + challenge sau khi đã phục vụ, gồm sau proxy khởi động lại | Replay trước hạn vé / sau hạn vé | Cả hai bị từ chối; replay cache bền qua restart tới ít nhất hạn vé; không phục vụ byte lần hai | AC-37 |
| 7.4 | Thu hồi M khi 4 stream đọc chậm đã tiêu thụ vé trickle qua điểm thu hồi, M xin vé mới | Thu hồi trước xin vé mới / xin vé mới commit trước thu hồi | Trước: xin mới bị từ chối. Sau: vé đó thuộc bound hậu-thu-hồi; tổng byte phục vụ sau thu hồi ≤256 MiB/thiết bị/space và ≤1,25 GiB/tài khoản; stream abort tại deadline ≤ hạn vé, slot in-flight không giải phóng sớm | AC-37 |
| 7.5 | Feed vô hiệu hóa chậm/đứt hoàn toàn khi thu hồi | Feed tới trước hạn vé / feed không bao giờ tới | Bound cấu trúc vẫn giữ: tải mới chặn ≤90 giây, byte hậu-thu-hồi trong trần, không cần feed để đúng bound thường; riêng Locked/khóa tài khoản thì feed đứt = fail-closed 0 byte mới | AC-37 |
| 7.6 | Space vào Locked nghi lộ/khóa tài khoản khi stream đang chảy, vé còn hạn | Locked commit trước chunk kế tiếp / chunk rời proxy trước commit | Chunk sau commit: 0 byte mới, stream abort, kid liên quan bị cắt; byte đã rời trước commit không tính lỗi. Không kiểm online được thì fail-closed | AC-37, AC-52 |
| 7.7 | Vé xóa/ghi đè cấp trước thu hồi/đổi epoch/policy/membership/manifest, thực thi sau | Thay đổi commit trước thực thi / thực thi commit trước thay đổi | Trước: kiểm online/CAS chặn, không xóa/ghi đè, fail-closed khi dịch vụ kiểm không tới được. Sau: phá hủy có hiệu lực, ghi nhật ký/thông báo, xóa provider bước hai idempotent có xác minh | AC-37, AC-40 |
| 7.8 | Vé đọc đem ghi/xóa; vé ghi đem đọc; range vượt 64 MiB/lệch khúc/tràn biên đoạn | Trình sai thao tác trước / trình đúng thao tác sau trên cùng vé | Sai thao tác/range bị từ chối generic; vé đọc không thành quyền xóa qua broker; mục challenge cháy theo F4/F8 nhưng vé **không** cháy khi trình sai thao tác/range; trình đúng sau đó với challenge mới vẫn tiêu thụ được, vé chỉ cháy khi giao dịch tiêu thụ thắng | AC-37, AC-39 |
| 7.9 | 10 thiết bị cùng xin vé, vượt 4/thiết bị/space, 20/tài khoản, 60 cấp/phút | Cấp đồng thời theo mọi thứ tự xen kẽ | Không thời điểm nào vượt trần tại commit cấp; bên thua bị từ chối, không cấp vượt rồi thu lại; prefetch tính vào trần như thao tác khác | AC-37 |
| 7.10 | Lease sắp hết, M mất hiện diện Cùng online, refresh lease và thoát Cùng online đua nhau | Thoát/dấu thu hồi trước refresh / refresh commit trước dấu | Trước: refresh và cấp vé mới bị từ chối. Sau: lease đó thuộc ân hạn tới hạn, vé đọc cũ ân hạn trong trần byte, vé ghi/xóa cấp trước dấu bị chặn khi tiêu thụ sau dấu, phiên xem khóa ≤5 phút | AC-21, AC-37 |
| 7.11 | Vào lại Cùng online ngay sau thoát, vé/phiên cũ còn hạn | Vào lại trước khi vé cũ hết hạn / sau khi hết hạn | Phiên mới, lease mới; vé phiên cũ không hồi sinh, không cấp thêm dưới phiên cũ; bộ đếm byte phạm vi rộng hơn không bị reset oan | AC-21 |
| 7.12 | Xoay kid ký vé khi vé cũ còn hạn, proxy và relay nhận cutover lệch thời điểm | Proxy cắt trước relay / relay cắt trước proxy | Tại/sau cutover cả hai từ chối kid cũ, vé ký khóa cũ chết tại cutover không chờ hết hạn; phía chưa nhận cutover không phục vụ byte bằng kid cũ sau mốc đã công bố, không kiểm được thì fail-closed | AC-37 |
| 7.13 | Đồng hồ client/proxy lệch ±120 giây và hơn, vé gần hết hạn | Trình vé khi đồng hồ máy chậm / máy nhanh | Hạn quyết theo giờ kho/server; lệch đồng hồ không kéo dài vé, không làm vé hợp lệ chết sớm ngoài dung sai đã chốt | AC-37, AC-07 |
| 7.14 | Mất mạng đang xem, lease hết trong lúc offline, nối lại | Nối lại trước hạn lease / sau hạn | Trước: tiếp tục trong hạn tiếp tục 30 giây không vượt hạn lease. Sau: phải refresh xét lại quyền, quyền đã rút thì từ chối, không xem tiếp bằng lease cũ | AC-07, AC-44 |
| 7.15 | URL provider cấp trước Locked/Frozen, fetch sau | Fetch trước commit Locked/Frozen / sau commit | Sau commit: không phục vụ byte mới trái trạng thái; không chứng minh được vô hiệu tại fetch trên provider đó thì URL provider bị cấm, bắt buộc qua proxy | AC-52, AC-36 |
| 7.16 | Broker bị lừa chủ/space/đích: vé space A trình cho đối tượng space B, đổi audience/môi trường | Đổi trường trước tiêu thụ / đổi sau tiêu thụ ở commit | Mọi lệch account/membership_version/audience/object version/hash/epoch/policy bị từ chối generic, không oracle phân biệt tồn tại | AC-52, AC-65 |

## Việc 8 — Vòng đời space

| # | Trạng thái ban đầu | Hai thứ tự commit | Kết quả bắt buộc | AC |
|---|---|---|---|---|
| 8.1 | Mời thành viên, O hủy lời mời khi người được mời đang accept | Hủy trước accept commit / accept trước hủy | Trước: accept bị từ chối, không thành thành viên. Sau: thành viên đã vào, hủy lời mời không tự thu hồi thành viên; muốn loại phải thu hồi riêng | AC-04, AC-63 |
| 8.2 | Lời mời quá 72 giờ, dùng lần hai, lời mời cũ sau khi đã tạo lời mời mới | Dùng lời mời cũ trước mới / mới trước cũ | Cũ/hết hạn/đã dùng đều bị từ chối; chỉ lời mời hiện hành dùng được đúng một lần | AC-63 |
| 8.3 | M tự rời và chọn xóa các tệp mình đã thêm, O thêm tệp mới cùng lúc | Rời/xóa yêu cầu trước commit của O / commit của O trước | Tệp của M bị xóa theo lựa chọn, tệp O không bị xóa oan; M mất quyền đọc theo bound thu hồi; nhật ký không lộ cho cựu thành viên | AC-60, AC-66 |
| 8.4 | O xóa thành viên rồi thêm tệp mới; thành viên cũ còn vé/lease cũ | Thêm tệp trước thu hồi xong / sau thu hồi | Tệp mới không đọc được bằng vé/lease cũ của cựu thành viên; epoch/membership fence đổi chặn cấp mới | AC-66, AC-23 |
| 8.5 | Chuyển chủ thành công; thành viên chưa kết nối cloud; chủ mới vượt gói | Chuyển chủ trước kết nối cloud / kết nối trước chuyển | Chuyển chủ không làm mất quyền đọc hợp lệ đã chốt, không vượt suất gói free/paid; ca vượt gói bị chặn rõ ràng, chủ cũ không mất quyền giữa chừng | AC-27, AC-15, AC-50 |
| 8.6 | Xóa space có khôi phục, thành viên yêu cầu xóa tệp mình, O khôi phục | Yêu cầu xóa trước khôi phục / khôi phục trước yêu cầu | Khôi phục không hồi sinh quyền của cựu thành viên, không xóa oan tệp còn thuộc space; thông báo/trạng thái chờ đúng AC-61, đề xuất gửi thủ công không tự gửi | AC-17, AC-61 |
| 8.7 | Space theo thời hạn đến hạn khi đang xem/upload | Hết hạn trước commit/refresh / commit/refresh trước hết hạn | Trước: chặn cấp mới/commit như thu hồi. Sau: thuộc bound ân hạn vé, phiên khóa khi refresh thất bại | AC-22, AC-37 |
| 8.8 | Người miễn phí nhận lời mời thứ 4, suất space free đua nhau hai lời mời | Accept A trước B / B trước A | Đúng một chiếm suất cuối; bên thua bị từ chối rõ ràng, không vượt trần suất tại commit | AC-24, AC-18 |
| 8.9 | Fork/split-view manifest, máy mới không neo xin ghi/xóa | Fork phát hiện trước commit mới / commit mới trước phát hiện | Space Frozen: chặn commit/ghi/cấp vé ghi, đọc chỉ mốc neo chung đã xác minh, thu hồi/xóa khẩn cấp vẫn đi, không tự chọn nhánh | AC-52 |
| 8.10 | Chủ xóa tệp do thành viên thêm khi thành viên đang đọc tệp đó | Xóa commit trước tiêu thụ vé đọc / tiêu thụ trước xóa | Trước: vé đọc không phục vụ byte của phiên bản đã xóa ngoài ân hạn đã chốt cho vé cấp trước; sau: stream thuộc bound, xóa provider xác minh, manifest không còn mục | AC-40 |
| 8.11 | Đổi provider khi nguồn không còn đọc được, token cloud chủ lỗi làm mới | Đổi provider trước token lỗi / token lỗi trước đổi | Không tuyên bố đã chuyển khi chưa xác minh bản đích; lỗi token fail-closed cho ghi mới, không lộ token, không mất manifest | AC-14, AC-57, AC-38 |
| 8.12 | Thành viên đổi email khi đang là thành viên, lời mời gửi email cũ | Đổi email trước accept / accept trước đổi | Lời mời gắn đúng tài khoản/khóa đã mời, không chuyển sang người giữ email cũ; thành viên hiện tại không mất quyền oan | AC-48, AC-46 |

## Việc 9 — Tài khoản và sao lưu

| # | Trạng thái ban đầu | Hai thứ tự commit | Kết quả bắt buộc | AC |
|---|---|---|---|---|
| 9.1 | Đóng/xóa tài khoản có space không thể chuyển, đang có upload/vé đang bay | Đóng tài khoản trước commit/cấp vé / commit/cấp vé trước đóng | Trước: chặn cấp/commit mới, vé cũ theo ngoại lệ khóa tài khoản 0 byte mới. Sau: hệ quả đóng tài khoản áp lên trạng thái đã commit, không mất dấu vết chứng cứ tối thiểu phía tài khoản bị ảnh hưởng | AC-16, AC-41 |
| 9.2 | Chủ xóa tài khoản chọn chuyển space, thành viên chưa kết nối cloud | Chuyển trước đóng / đóng trước chuyển xong | Không đóng xong khi chuyển chưa xác minh; space không mồ côi không chủ; thành viên không mất quyền đọc hợp lệ giữa chừng | AC-49 |
| 9.3 | Sao lưu két bị ngắt giữa chừng, khôi phục từ bản sao lưu dở | Khôi phục trước khi sao lưu hoàn tất xác minh / sau hoàn tất | Bản dở không được coi là sao lưu hợp lệ; khôi phục chỉ từ bản đã xác minh toàn vẹn, két cũ không bị ghi đè bởi bản dở | AC-59, AC-26 |
| 9.4 | Khôi phục két từ sao lưu cũ trên máy mới sau khi đã thu hồi thiết bị/đổi mật khẩu/xoay khóa | Khôi phục neo cũ trước thu hồi mới nhất / sau | Máy mới không neo/neo cũ bị hạn chế fail-closed; sao lưu cũ không hồi sinh quyền/thiết bị đã thu hồi, không mở được nội dung epoch sau sao lưu | AC-26, AC-52 |
| 9.5 | Đặt máy mới làm máy chính khi máy cũ còn hoạt động, hai máy cùng ghi | Máy mới thành chính trước ghi của máy cũ / máy cũ ghi trước | Đúng một máy chính tại mỗi điểm commit; máy phụ mất quyền mint grant nhạy cảm; không fork két lặng lẽ | AC-29, AC-30 |
| 9.6 | Đăng nhập thiết bị mới, OTP đúng trên máy lạ không có khóa, kẻ chiếm email | OTP trước đăng ký thiết bị tin cậy / đăng ký trước OTP | OTP-only bị chặn thao tác nhạy cảm và nhật ký tài khoản; thiết bị mới chỉ tin cậy qua quy trình đã chốt, không tự thành tin cậy nhờ OTP | AC-28, AC-02, AC-51 |
| 9.7 | Quên mật khẩu còn thiết bị sinh trắc học tin cậy; đổi sinh trắc học trong hệ điều hành giữa chừng | Đổi sinh trắc học trước reset / reset trước đổi | Reset chỉ qua máy chính + sinh trắc tập hiện tại theo AC-03; sinh trắc mới thêm không tự cấp quyền mở két cũ | AC-03, AC-25 |
| 9.8 | Chuyển két trực tiếp bị ngắt, máy mới thiếu bộ nhớ, chuyển qua relay khi không cục bộ được | Ngắt trước xác nhận nhận đủ / sau xác nhận | Chưa xác nhận đủ thì máy cũ không xóa két; nhận dở không thành két hợp lệ; relay giữ bound gói miễn phí và hạn phiên | AC-31, AC-32, AC-33, AC-34 |
| 9.9 | Chuyển két bằng lưu tạm, người nhận nhận sau khi người gửi thu hồi/hết hạn | Thu hồi/hết hạn trước nhận / nhận trước | Trước: gói lưu tạm không mở được nữa, bị xóa theo hạn. Sau: két đã chuyển, thu hồi gói không xóa két đã nhận | AC-35 |
| 9.10 | Đổi email mất email cũ, đồng thời phiên cũ xin thao tác nhạy cảm | Đổi email trước thao tác / thao tác trước đổi | Phiên/thiết bị mất điều kiện bị chặn tại commit thao tác nhạy cảm; grant reauth tiêu thụ nguyên tử cùng giao dịch hệ quả, hai giao dịch cùng grant chỉ một thắng | AC-47, AC-46 |
| 9.11 | Xóa tài khoản khi provider lỗi, người dùng thu hồi quyền app ở provider sau đóng tài khoản | Provider lỗi trước xóa xác minh / thu hồi quyền trước xóa xong | Chưa xác minh xóa thì chưa tuyên bố đã xóa; hàng chờ xóa lặp tới xác minh hoặc hết hạn theo chính sách, không lộ dữ liệu trong lúc chờ | AC-41, AC-42, AC-62 |
| 9.12 | Sao lưu/khôi phục đua với xoay VMK/DEK nghi lộ | Xoay khóa trước sao lưu mới / sao lưu cũ hoàn tất trước xoay | Sao lưu chứa khóa cũ nghi lộ bị đánh dấu không dùng để mở lại nguyên trạng; mở lại chỉ sau mã hóa lại DEK mới hoặc purge xác minh, cấm chỉ bọc lại DEK cũ khi chưa chứng minh G2 | AC-26, CTO mục 7/14 |

## Ghi chú viết test

- Mỗi ca cần test ở tầng thấp nhất chứng minh được bất biến (domain/SQL giao dịch) cộng ít nhất một ca tích hợp qua broker/proxy thật cho việc 7; giả lập logic thuần không thay số đo staging cho độ trễ/byte giao thật.
- Khẳng định số đo bound bằng byte thật phục vụ sau điểm commit thu hồi, không bằng số vé đã cấp.
- Ngữ nghĩa cháy đã chốt (ADR-0016 mục 5): mục challenge cháy khi trình sai/hết hạn theo F4/F8, vé không cháy theo; vé chỉ cháy khi giao dịch tiêu thụ thắng. Test 7.2/7.8 khẳng định đúng ngữ nghĩa này.
