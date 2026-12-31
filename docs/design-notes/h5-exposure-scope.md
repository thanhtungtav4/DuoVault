# H5 — phạm vi vật liệu nghi lộ: kỳ vọng trước chạy

Đề xuất/kiểm thử trên core ứng viên, base `18bb643`, dữ liệu hoàn toàn giả.
Không khóa codec, không đóng G2/H5/H6. H5/CTO F3 ở
[security-rules](../standards/security-rules.md) mục 11 và
[quyết định CTO](../process/cto-decisions-2026-12-20.md) mục 7: khi nghi lộ
áp hợp các chiều chặt nhất; không đợi chứng minh đã lộ. Khi nói “không mở”,
đòi không đọc được **bytes thật dưới context đúng của đích**, không chỉ
đổi context của cùng blob để tạo lỗi sớm. Có ciphertext/slot/grant đã giữ
lại trong mỗi giả định; không suy quyền server/online từ khả năng offline.

## Bảng kỳ vọng viết trước khi chạy

| Vật liệu nghi lộ (độc lập) | Phạm vi phải mở/khả năng có thể làm | Không được suy ra hoặc phải từ chối | Đối chứng |
| --- | --- | --- | --- |
| Seed ký thiết bị Ed25519 | Chữ ký dưới signing identity bị lộ; có thể tạo chữ ký/catalog/grant mới với key do người ký chọn nơi caller vẫn tin key cũ. | Không giải HPKE tới KEM key độc lập, VMK, DEK, ciphertext; không ký dưới identity khác. Không chứng minh server cấp quyền cho chữ ký giả sau cut. | Source signature/manifest và grant thật; signer-only vs KEM-only cùng recipient. |
| Seed KEM X-Wing của thiết bị | Mở các grant **đã được mã hóa tới cùng KEM**, bao gồm epoch cũ hoặc mới nếu được cấp cho cùng KEM; mở file qua epoch key đó. | Grant đến KEM khác, epoch/space không có grant, private signing seed hoặc VMK độc lập. | Đổi context/fingerprint là lớp API; so secret thực của HPKE với đúng target header, không coi API từ chối nhầm scope là proof cô lập raw key. |
| Khóa bọc hardware DeviceWrapKey | Mở sealed device identity và mọi VMK slot đúng key đã giữ; nếu state chuyển được bọc dưới key đó thì cũng mở state. | Không mở các blob thật mã hóa dưới khóa wrap độc lập, VMK/vault/epoch mới không có slot tương ứng. Không tuyên bố hardware attestation. | Cùng vật liệu tái dùng ở scope khác có thể mở slot của scope đó; khác key phải không. |
| Space epoch key | Tất cả DEK/metadata được bọc dưới key ở đúng space/epoch, cả hai file/thumbnail. | Epoch trước/sau bằng key mới độc lập, space khác, VMK và file không thuộc key đã lộ. | Cùng một plaintext, các scope và object khác nhau; re-label raw key theo context đích vẫn không mở ciphertext dưới key độc lập. |
| DEK file | Exact tệp đã mã hóa với DEK, dù bản cũ được đối phương giữ; bản bọc lại DEK cũ vẫn mở nội dung cũ. | Tệp/phiên bản/epoch được mã hóa bằng DEK mới; không tự suy container/metadata key, tệp khác. | Cả hai suite; rewrap-vs-rotate với cùng plaintext, đúng context đích; không coi purge cục bộ xóa bản copy ngoài. |
| VMK | Mọi DEK/metadata và backup body dưới VMK đó, bản đã giữ trong cùng generation kể cả rewrap credential. | Vault khác/space key độc lập/VMK mới sau rotation; không suy mật khẩu gốc hoặc recovery key. | Mã hóa lại thật + fresh ID, VMK và DEK mới; bản cũ kẻ khác giữ vẫn đọc được bằng vật liệu cũ. |
| Mật khẩu két | Mọi slot/backup được tạo bằng đúng mật khẩu (bao gồm vault khác nếu tái dùng mật khẩu, kể cả salt khác). | Slot password khác, recovery/device-wrap/space key độc lập; đổi mật khẩu không thu hồi VMK/DEK đã giải. | Cũ/mới và vault khác, same-password reuse control. |
| Recovery key | Mọi slot/backup đã tạo với đúng recovery key, kể cả bản trước rotation và scope khác nếu key tái dùng. | Recovery key khác, password/hardware key độc lập, VMK/DEK generation mới nếu không có slot mới bọc cùng secret. | Đi qua RecoveryKey API thật và ciphertext. |
| Khóa bọc sao lưu | Nếu có vật liệu riêng: mở backup/body/VMK được bọc dưới nó, không backup khác khóa. **Base hiện mã `backup::create/open` dùng VMK trực tiếp cho Backup body**, chưa có kiểu independent BackupWrapKey: test VMK-as-backup-wrap, báo thiếu primitive riêng. | Không giả bằng một thuật toán mới hoặc khẳng định độc lập chưa được hiện thực. | Đúng backup body/trust scope, wrong independent VMK và bản cũ giữ lại. |
| Bí mật QR | Có thể scan đúng offer còn hạn và khởi tạo phiên của mình; biết QR không chứng minh identity người gửi. | Không tự mở honest reply/final/package từ phiên có ephemeral khác, offer/vault khác; không suy chứng minh xác suất SAS 8 chữ số. | Hai scan một offer, honest reply của scan A không nhận bởi B; đúng A có control. |
| Khóa phiên ghép đôi | Nếu giữ transport state đúng phiên: mở final mang package key; nếu package key lộ: mở package đúng session, VMK/DEK bên trong kéo theo dữ liệu dưới các khóa đó. | Phiên độc lập dù cùng transfer ID/vault, package khóa khác; không suy đọc vault khác trừ key reuse. Snow không xuất raw transport secret: test possession of actual state, không claim raw extraction/erasure. | Noise thực và package reader thực, hai phiên độc lập; ghi rõ phạm vi tái sử dụng VMK sau khi pack. |

Kỳ vọng F3: nghi lộ khóa nào cũng khóa ngay, không đọc/ghi/cấp khóa mới; thu
hồi trước phân phối. Đối với DEK/VMK-wrap có thể mở, không được chỉ rewrap;
phải xoay epoch/DEK & VMK nếu phù hợp, mã hóa lại, purge verified mọi
phiên bản/marker/multipart/cách ly/thumbnail/backup (hoặc giữ Locked).
Từng bằng chứng thiếu hoặc out-of-order giữ khóa; timer không có cạnh mở.
Chỉ đạt `ReadyForPolicyReview` (vẫn Locked) khi đủ chứng cứ; không viết luồng
unlock. Hai lựa chọn chính sách cần Smith quyết định sau thẩm định: một là
mặc định full reencrypt mọi ca nghi lộ VMK/DEK/wrap; hai là ngoại lệ rewrap
chỉ với chứng minh G2 độc lập DEK chưa thể tiếp cận (hardware/attestation hoặc
không tồn tại bản wrapped tương ứng). Không tự cấp ngoại lệ thứ hai.

Kết quả/giới hạn sẽ bổ sung sau; đây là bảng dự kiến, chưa phải verdict.
