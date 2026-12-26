# PostgreSQL 0035 — kiểm membership khi đổi chủ space

Nháp, PostgreSQL 17 dùng một lần, chưa áp production, không nâng AC/gate hoặc khóa crypto.

Migration 0035 thêm constraint trigger duy nhất
`trg_spaces_membership_owner_valid`, `AFTER UPDATE OF owner_account_id ON app.spaces`,
`DEFERRABLE INITIALLY DEFERRED FOR EACH ROW`, `WHEN (OLD.owner_account_id IS DISTINCT FROM NEW.owner_account_id)`.
Hàm `app.validate_space_membership()` từ 0007 đã đọc lại trạng thái hiện tại của space và membership theo `NEW.space_id`. Cùng cột tồn tại ở cả hai bảng. Không đổi function body, ACL, role, index, column hoặc hàng dữ liệu.

Transaction đổi chủ phải giữ bundle nhất quán: space + slot lời mời + membership tương ứng; các kiểm hiện có vẫn chạy, validator mới kiểm tại COMMIT. Việc chạm cột owner nhưng không đổi giá trị không queue event. Không tự sửa dữ liệu cũ hay thêm đường bypass; catalog fingerprint app phải cập nhật cùng migration. G1 vẫn cần lưu aggregate và thực thi đầy đủ protocol trong cùng giao dịch, không thay thế các kiểm nghiệp vụ ngoài phạm vi validator.

Kiểm độc lập bằng `tools/db/test_pg17.py` dùng cluster PG17 disposable, dữ liệu fake, SET ROLE app; bằng chứng gồm từ chối bundle thiếu membership ở COMMIT SQLSTATE 55000, rollback nguyên trạng, bundle đầy đủ commit, same-owner UPDATE không kích hoạt validator. Static checker pin đúng câu DDL và mutation fixtures; catalog 63 bảng, 88 hàm, 174 index, 120 user triggers. Runner đối chiếu ledger chính xác, reconnect 0 pending. Không mô tả cách khai thác công khai.
