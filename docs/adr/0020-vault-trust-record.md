# ADR-0020: Mốc DVTR và xoay thế hệ két cá nhân

- **Trạng thái:** Đề xuất, chờ review chéo và Smith.
- **Ngày:** 2026-12-29
- **Liên quan:** ADR-0011, [kho két](../design-notes/vault-store.md), G2, FR-03/FR-13.

## Quyết định đề xuất

Mốc giữ ngoài thư mục, thay nguyên tử/so đúng toàn byte bằng CAS bền.
DVTR layout 1: magic 4 | phiên bản prototype u16 BE | layout u16 BE |
flag pending u8 (0/1) | current | next nếu flag 1.
Mỗi state 129 byte: DVAN 89 | key generation u64 BE | SHA-256 ring 32.
Tổng 138 hoặc 267 byte; parser chỉ nhận đúng độ dài, scope Vault, generation
dương và quan hệ tăng một bước. Mốc không giữ khóa bí mật. Không đọc DVAN cũ
như quyền mới; mốc thiếu/legacy/hỏng chỉ mở xem, đối chiếu độc lập trước trust.

Cùng epoch, thay catalog phải tăng sequence và giữ ring; thay ring phải tăng
generation và giữ anchor. Xoay tăng cả epoch/sequence/generation đúng một.
Namespace epoch 1 giữ tên trước; epoch cao hơn dùng tiền tố
`@<16 chữ số hex chữ thường>-`. Cặp keys/catalog chỉ là ứng viên.
Mốc pending cho chọn next đúng cặp; nếu đổi epoch còn cần inventory toàn vẹn
và AEAD trước committed. Current-only có thể hủy pending sau khi sửa cặp bền.
Lỗi I/O không chứng minh thiếu; CAS không rõ thì đọc lại, không dọn.
Committed không quay về epoch cũ. Restore kiểm đủ inventory trước prepare;
fresh restore thường chỉ xem, pairing typed hoặc xác thực head độc lập mới
được tạo mốc.

Tệp mất/hỏng sau committed là lỗi riêng từng object, không khóa cả két.
Mở két chỉ so có/không và độ dài, không đọc nội dung ảnh; nội dung hỏng lộ
khi xem hoặc gọi `check`. Đọc cả két lúc mở đo được khoảng 0,63 s/GiB trên Mac
với đĩa trong RAM, quá chậm cho két lớn. Commit thường không scan ảnh cũ.
Khi exact mốc cuối bền, dọn epoch khác dù một ảnh hiện tại hỏng; không giữ
khóa cũ như đường mở dự phòng. Không xóa nếu mốc không rõ. Xoay từ nguồn
có tệp hỏng phải từ chối trước prepare; người dùng có thể xóa mục hỏng rồi xoay.

## Hệ quả

VMK, metadata key, DEK, ID mới; caller phải xác thực lại, cấp credential độc lập
và remap mọi quan hệ metadata theo schema. Không đổi wire/vector cũ.
Không chứng minh xóa vật lý hoặc mất quyền mở bản sao cũ; app phải thay backup,
có chính sách Recovery Kit và CAS native thực. Adapter dev chỉ chứng minh
mutex cùng tiến trình và lease thư mục. Không nâng AC, không đóng G2.
