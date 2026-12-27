# Projection eligibility cho thông báo OTP email

Trạng thái: DRAFT. Bản PostgreSQL 17 cục bộ với dữ liệu giả; chưa claim/dispatch, chưa chọn sink vận hành, chưa mở route production, không nâng cổng hay AC.

Migration 0038 bổ sung đúng một projection keyed theo delivery_id, eligibility và version; ứng dụng đọc/thêm và chỉ cập nhật hai cột eligibility/version, worker chỉ SELECT. Không địa chỉ, token, ID người nhận bổ sung, quyền đọc bảng nguồn, hàm SECURITY DEFINER hoặc thêm outbox. Version 1 có eligibility; mất thẩm quyền chuyển duy nhất sang false/version 2, không phục hồi event cũ. Bảng nguồn và queue giữ nguyên ACL.

Nguồn đầu tiên là OTP sign-in email: transaction ghi CAS của defence head thật, immutable attempt reference, audit burn witness và queue parent; guard kiểm source id/purpose/account, same transaction xmin, exact failed head, witness timestamp, email hiện tại và closure active theo thứ tự khóa chuẩn. Chỉ source đã nối và đủ bằng chứng mới nhận projection; push, former và nguồn khác chưa nối, không tự suy từ role hiện tại. Identity lịch sử ở attempt ref không được thay vai trò current email. Trường hợp ngoài head shape đã chứng minh giữ audit/queue nhưng không tạo eligibility.

Đổi current email hoặc rời closure active cập nhật projection cùng giao dịch nguồn. Guard BEFORE UPDATE chỉ cho true→false/v+1 và dùng advisory lock sau khi có row lock; READ COMMITTED bắt buộc. App trực tiếp chỉ có thể làm mất eligibility (fail closed), không tái kích hoạt. Worker sau này khóa queue row rồi advisory rồi đọc projection mới, claim guard phải kiểm fence kể cả direct DML; **chưa có đường claim/dispatch sản phẩm trong lát này**. Guard SQL claim lịch sử chưa thay, không được coi là dispatcher an toàn. Engine POC đã chứng minh hai thứ tự khóa, nguồn chờ OTP genesis và từ chối snapshot isolation cũ trên toy fixture; test thực phải chứng minh source/ACL/catalog và race trên bảng thật.

Preflight 0038 pin nguyên fingerprint catalog 0037 thực đo qua app/owner; readiness pin fingerprint mới từ disposable fixture. No backfill of historical events: absent projection stays fail closed. No dead-letter alert claim.
