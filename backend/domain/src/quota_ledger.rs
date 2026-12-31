//! Sổ quota lưu trữ §10: aggregate [`AccountQuotaLedger`] là đích tiêu
//! thụ phía server của mọi hiệu ứng quota mà các aggregate nguồn đã
//! phát — đặt chỗ/commit/đóng upload ([`crate::upload`]: hiệu ứng đặt
//! chỗ quota ứng dụng + provider, chuyển đặt chỗ thành đã dùng, giải
//! phóng đặt chỗ khi đóng), giải phóng quota tệp khi xóa hoàn tất
//! ([`crate::item_deletion::ItemDeletionEffect::ReleaseItemQuota`],
//! chỉ ở `Deleted` sau xác nhận provider, mục `Used` tính đủ tới lúc
//! đó kể cả recovery hold — không thao tác sổ lúc hold), giải phóng
//! quota space khi space `Deleted` và chuyển hạch toán quota khi
//! chuyển chủ ([`crate::lifecycle`]), giữ quota bản sao di chuyển
//! cloud từ lúc bắt đầu chuyển tới terminal sau dọn `Confirmed` cả
//! hai hướng ([`crate::space_cloud_migration`]). Một sổ cho đúng một
//! tài khoản chủ space, sở hữu hạch toán byte ciphertext của các space
//! tài khoản đó sở hữu: đặt chỗ upload, convert thành đã dùng, giải
//! phóng khi upload đóng/xóa tệp/xóa space, giữ quota bản sao di
//! chuyển, chuyển hạch toán giữa hai sổ khi chuyển chủ. Module này
//! không tuyên bố AC nào đạt và không tick traceability: còn thiếu
//! DB/wiring/UI và các quyết định của Smith ở cuối doc.
//!
//! Ngoài phạm vi, cố ý không mã hóa: suất sở hữu/tham gia space
//! ([`crate::quota::ownership_admission`]/
//! [`crate::quota::join_eligibility`] giữ nguyên, định nghĩa đếm chờ
//! Smith); giá/gói/thanh toán/downgrade; đơn vị đã chốt GiB byte
//! canonical (CTO-QUOTA-01) — sổ chỉ làm việc trên byte
//! `u64`/`u128`, `limit` do tầng gọi truyền tường minh mỗi lần xét
//! đặt chỗ/giữ mới, không tự đổi
//! [`crate::cto_policy::FREE_STORAGE_BYTES`] thành hạn mức của gói
//! hiện hành (hạn mức trả phí O12 chưa chốt), không hằng số gói
//! riêng, không `Default`; cloud ứng dụng/iCloud (đích chỉ là
//! [`StorageConnectionId`] mờ); két cá nhân/sao lưu két/relay (không
//! mục `DoesNotCount` nào trong sổ — chúng không bao giờ vào sổ);
//! cache thiết bị; manifest/hash/tên tệp/nội dung/PII/token/đường dẫn
//! provider; DB/SQL/CAS thật; UI. Mức tính recovery hold/bản sao di
//! chuyển theo CTO-QUOTA-01 đã nối: recovery hold tính 100% (mục
//! `Used` tính tới giải phóng ở `Deleted`), bản sao di chuyển không
//! tính trùng có điều kiện trong TTL miễn trừ 7 ngày (kể cả
//! `total_bytes = 0` vẫn ghi mục `Held`), hết TTL còn `Held` tính
//! lại vào admission; domain không tự xóa bản sao phía provider khi
//! hết TTL (nghĩa vụ tầng gọi): hết TTL không tự xóa, sổ chỉ chiếu
//! mục `Held` tới hạn qua truy vấn thuần
//! [`AccountQuotaLedger::expired_migration_copies_at`] cho scheduler
//! tầng gọi (G1) quan sát hết hạn ở aggregate chuyển cloud — pha lần
//! chuyển quyết định phía dọn, quota chỉ nhả khi dọn `Confirmed`
//! terminal.
//!
//! # Mục, tổng và xét dung lượng
//!
//! Hai loại mục đóng, khóa duy nhất trong sổ và khử trùng lặp toàn cục
//! ở tầng gọi theo `item_id`/`migration_id`:
//!
//! - **Item** khóa `item_id`, lưu đủ trục
//!   [`ExpectedUploadBinding`] lịch sử lúc đặt chỗ (`space_id`,
//!   `upload_id`, `reserve_operation_id`, `actor`/`added_by`,
//!   `device_id`, `owner_at_reserve`, `destination`, `epoch`,
//!   `policy_version`, `bundle`, byte bằng tổng bundle,
//!   `provider_reserved`, `reserved_at`, `deadline`,
//!   `max_evidence_window_secs`) — sổ là hàng chỉ mục đặt chỗ/sổ quota
//!   độc lập mà [`crate::upload`] yêu cầu để suy hàng rào lịch sử khi
//!   dựng lại upload. Trạng thái `Reserved -> Used -> Released` hoặc
//!   `Reserved -> Released`, nguyên nhân giải phóng đóng
//!   [`QuotaReleaseCause`] với ma trận: `UploadClosed` chỉ từ
//!   `Reserved`, `ItemDeleted`/`SpaceDeleted` chỉ từ `Used`.
//!   `added_by`/`owner_at_reserve` bất biến; phân loại
//!   chủ thêm/thành viên thêm không lưu, suy từ `added_by` so chủ sổ
//!   **hiện tại** khi truy vấn ([`QuotaItemClassification`]) nên sau
//!   chuyển chủ phân loại suy lại theo chủ mới.
//! - **MigrationCopy** khóa `SpaceCloudMigrationId`, trục `space_id`,
//!   `from`/`to` [`StorageConnectionId`] khác nhau, byte bằng
//!   `total_bytes`, `held_at`; `Held -> Released` nguyên nhân
//!   `MigrationTerminal` duy nhất, chỉ khi lần chuyển terminal sau
//!   dọn `Confirmed` (thành công dọn nguồn, thất bại/hủy dọn đích —
//!   cả hai hướng cùng một đường giải phóng, đúng một lần; commit
//!   chưa terminal không giải phóng).
//!
//! Marker đóng: [`SpaceQuotaRelease`] khi giải phóng quota space
//! (kể cả space không mục `Used` nào vẫn ghi marker `Applied` để
//! chống giải phóng đôi/hồi sinh) và [`QuotaTransferMarker`] cả hai
//! phía khi chuyển hạch toán. Marker tính vào số mục theo dõi của
//! trần chính sách và purge theo retention như mục `Released`.
//!
//! Tổng suy trực tiếp từ mục tại mỗi lần truy vấn, không bộ đếm lưu:
//! [`AccountQuotaLedger::totals`] trả `used_bytes`/`reserved_bytes`/
//! `migration_held_bytes` thô (mọi bản sao `Held`) dạng `u128` (tổng
//! nhiều mục có thể vượt `u64::MAX`) cho audit, còn
//! [`AccountQuotaLedger::totals_at`] trả tổng đã tính tại `now` (chỉ
//! bản sao hết TTL miễn trừ còn `Held` vào `migration_held_bytes`), và
//! [`AccountQuotaLedger::provider_reserved_bytes`] theo đích chỉ tính
//! mục `Reserved` có `provider_reserved` tại đích đó (mục `Used` đã
//! nằm trong dung lượng trống provider quan sát được, không trừ hai
//! lần). Tổng đã tính tại `now` vượt `limit` là trạng thái hợp lệ
//! (downgrade, nhận chuyển chủ vượt hạn mức, bản sao hết TTL): đặt
//! chỗ/giữ mới chặn fail-closed theo
//! [`crate::quota::storage_admission`] hiện hành kể cả 0 byte khi đã
//! vượt (không đường thoát riêng cho di chuyển), còn convert/giải
//! phóng/chuyển hạch toán/purge không bao giờ bị `limit` chặn.
//! Admission kẹp tổng
//! `u128` về [`ByteCount`] và tái dùng nguyên văn
//! [`crate::quota::upload_admission`] cho hai giới hạn độc lập (quota
//! ứng dụng và dung lượng provider đã biết); khi tổng vượt
//! `u64::MAX`, shortfall tính exact trên `u128` rồi kẹp để quyết định
//! chặn không đổi vì kẹp. `provider_available = Some` xét giới hạn
//! provider và ghi `provider_reserved = true`, `None` nghĩa không
//! biết dung lượng provider nên không đặt chỗ provider
//! (`provider_reserved = false`, theo upload hiện hữu cho phép đặt
//! chỗ app-only; không biến thể `Unknown` nào trong API). Giữ bản sao
//! di chuyển chỉ xét quota ứng dụng
//! `used + reserved + held_hết_hạn <= limit` checked (không cộng
//! `total_bytes` lần này), kèm một lần chạy/space và tần suất tối đa
//! 3 lần bắt đầu/30 ngày/tài khoản đếm `held_at` cửa sổ trượt nửa mở
//! gồm cả mục đã `Released` còn theo dõi; mục di chuyển chỉ purge
//! khi qua cả retention lẫn sàn `held_at + 30 ngày` nên purge không
//! xóa được lịch sử đếm trong cửa sổ. Đặt chỗ mới loại bản sao còn
//! TTL miễn trừ
//! và cộng bản sao hết TTL còn `Held`.
//!
//! # Pha đóng, chính sách
//!
//! [`AccountQuotaLedgerPolicy`] (`max_tracked_entries` +
//! `terminal_retention_seconds`, cả hai dương) do tầng gọi cấp tường
//! minh và lưu cùng bản ghi, không `Default`/hằng số; giá trị/chặn
//! trên chờ Smith. Trần chỉ chặn đặt chỗ/giữ mới khi sổ đầy
//! (fail-closed, không bỏ/ghi đè/tự purge), không chặn
//! convert/giải phóng/chuyển/purge/đóng. Pha
//! `Open -> Closed -> Deleted`: `Closed` chỉ khi khẳng định đóng tài
//! khoản và không còn mục `Reserved`/`Used`/`MigrationHeld` nào
//! (nghĩa vụ quota phải xong trước khi đóng sổ); purge chạy ở
//! `Open`/`Closed`; `Deleted` tombstone chỉ từ `Closed` đã purge
//! rỗng (không còn mục/marker). Mọi mutation ở `Deleted` fail-closed
//! kể cả thử lại exact thao tác cuối — kết cục exact của thử lại đó do
//! sổ khử trùng lặp vĩnh viễn tầng gọi trả, domain không hồi sinh.
//! Ở `Closed`, thử lại exact còn dấu vết vẫn nhận `AlreadyApplied`,
//! mutation mới (trừ purge/xóa sổ) bị từ chối. Ghi không phải xóa sổ
//! mà `generation` kết quả chạm `u64::MAX` bị từ chối
//! `GenerationExhausted` (cực đại chỉ khả thi ở tombstone `Deleted`
//! khi dựng lại); chỉ xóa sổ từ `Closed` rỗng ở `u64::MAX - 1` lên
//! đúng cực đại.
//!
//! # Khẳng định nguồn, thao tác, hiệu ứng
//!
//! Mọi mutation nhận khẳng định trường riêng tư, không `Clone`, tiêu
//! hao theo giá trị kể cả khi bị từ chối, constructor duy nhất
//! `from_server_verification(...)`: biên nhận mint **chỉ** từ kết cục
//! `Applied` của aggregate nguồn trong cùng giao dịch mà hiệu ứng
//! quota của kết cục đó bằng đúng thao tác này, trục/`occurred_at`
//! của chính thao tác nguồn đó (bất biến tầng gọi; constructor tự
//! thân không chứng minh được, rủi ro tồn dư như mọi khẳng định
//! `from_server_verification` khác). Mỗi mutation kèm
//! [`QuotaOperationId`] + `now` phía server và trả
//! [`QuotaLedgerOutcome`]: đúng một hiệu ứng đóng mỗi lần ghi
//! `Applied` (chuyển hạch toán mỗi sổ một hiệu ứng), thứ tự cố định
//! theo biến thể [`QuotaLedgerEffect`]. Phi-hiệu-ứng tường minh:
//! không xóa đối tượng provider, không hủy upload/lời mời/lease,
//! không đổi `limit`/gói, không giải phóng suất sở hữu/tham gia
//! space, không thông báo/audit (audit/thông báo thuộc aggregate
//! nguồn). `owner_at_reserve` phải bằng chủ sổ tại đặt chỗ, kể cả
//! khi nhận diện thử lại đặt chỗ (khẳng định đặt chỗ gốc trình vào sổ
//! chủ mới sau chuyển chủ là transplant, bị từ chối; thử lại còn ép
//! `occurred_at == reserved_at` và `provider_reserved` suy đúng từ
//! `provider_available`). Convert mới/giữ bản sao di chuyển/giải
//! phóng chỉ thực hiện trên sổ chủ hiện tại và khẳng định ghi mới
//! mang chủ hiện tại đó (giữ bản sao mang chủ khác trình vào sổ này
//! bị từ chối gắn kết); riêng nhận diện thử lại convert theo trục
//! `owner` gốc của lần convert đó — luôn là `owner_at_reserve` vì
//! mục `Reserved` chặn chuyển chủ — nên sau chuyển chủ thử lại exact
//! mang chủ cũ nhận `AlreadyApplied`, trục chủ mới chế bị từ chối.
//! Convert mới vào space
//! đã có marker giải phóng/chuyển ra bị từ chối xung đột sau nhận
//! diện thử lại exact (mục `Reserved` còn lại khi space `Deleted`
//! giải phóng theo đường upload đóng, không thành `Used` kẹt quota).
//! Giải phóng space chỉ
//! giải phóng mục `Used` của space thành `Released{SpaceDeleted}`
//! một lần ghi kèm marker, không đụng `Reserved`/`MigrationHeld`
//! (chúng giải phóng sau theo đường upload đóng/di chuyển terminal).
//! Chuyển hạch toán chuyển mọi mục `Used` của space, trục lịch sử
//! giữ nguyên, mục `Released` ở lại sổ cũ làm tombstone, marker cả
//! hai phía, `generation` cả hai sổ tăng 1, không xét
//! `limit`/trần phía nhận (nhận vượt hạn mức vẫn nhận, khóa xử lý
//! thuộc vòng đời), từ chối khi nguồn còn `Reserved`/`MigrationHeld`
//! của space, hai sổ cùng tài khoản, đích đã có mục/marker của
//! space — kể cả chuyển ngược về sổ cũ còn tombstone/marker của
//! space đó — hoặc mục sắp chuyển va khóa
//! `item_id`/`upload_id`/`reserve_operation_id` với entry đích kể cả
//! space khác: fail-closed xung đột, không hồi sinh hạch toán cũ.
//!
//! Thứ tự kiểm cố định mọi mutation, lỗi không mutate, khẳng định đã
//! trình bị cháy: chính sách dương -> đồng hồ đơn điệu (`now` không
//! trước mốc thao tác cuối kể cả thử lại) -> pha (`Deleted` từ chối
//! mọi mutation) -> thử lại/xung đột -> gắn kết exact (kể cả
//! `occurred_at` không sau `now`, không lùi so mốc sự kiện cuối) ->
//! ma trận trạng thái x nguyên nhân -> trần mục (chỉ đặt chỗ/giữ
//! mới) -> admission -> `generation` checked.
//!
//! # Idempotency / rehydrate fail-closed
//!
//! (a) Trạng thái mục đơn điệu là bằng chứng: trình lại đúng chuyển
//! trạng thái mọi trục exact nhận `AlreadyApplied` không hiệu
//! ứng/không tăng `generation`, kể cả khi thao tác đó không còn là
//! thao tác cuối và kể cả sổ đầy/`generation` cực đại; khác trục cùng
//! khóa là xung đột generic; đặt chỗ lại `item_id` đã `Released` là
//! xung đột chống hồi sinh. (b) Thao tác không dấu vết mục
//! (purge/đóng/xóa/chuyển-giải phóng space rỗng) nhận diện qua
//! fingerprint thao tác cuối. Fingerprint đóng mọi trục ý định,
//! không gồm `limit`/`provider_available`/`now`, gồm
//! `provider_reserved` suy ra; thử lại exact không xét lại admission.
//! Tầng gọi khử trùng lặp vĩnh viễn `(account_id, operation UUID)` +
//! `item_id`/`migration_id` toàn cục: A-B-A sau purge và thử lại ở
//! `Deleted` dựa sổ tầng gọi đó, domain chỉ nhận diện dấu vết còn
//! theo dõi/thao tác cuối. Purge không mục/marker đủ tuổi là
//! `NoChange` không ghi/không tiêu hao định danh (dùng lại định danh
//! đó cho purge sau được); trình khẳng định giải phóng sai đường
//! thống nhất mọi đường (thử lại exact fingerprint cuối vẫn
//! `AlreadyApplied`, cùng định danh khác ý định xung đột, còn lại
//! gắn kết sai generic); purge xóa mục `Released` + marker có
//! `released_at + terminal_retention_seconds <= now` checked (tràn
//! cộng thì giữ lại), riêng mục di chuyển còn phải qua sàn
//! `held_at + 30 ngày` để lịch sử tần suất không bị purge sớm.
//!
//! [`AccountQuotaLedger::to_record`]/
//! `AccountQuotaLedger::rehydrate`: hàng rào kỳ vọng độc lập
//! (`account_id`, `generation`, chính sách exact) suy từ hàng
//! CSDL/khóa khử trùng lặp, không chép từ bản ghi; lệch là
//! `SnapshotMismatch`. Dựng lại fail-closed mọi bản ghi bất khả thi:
//! khóa/marker trùng (kiểm duy nhất tuyến tính/log, không O(n^2)),
//! trục mục không nhất quán (tổng bundle, ma trận nguyên nhân, mốc
//! không lùi/không sau `now`, `Released{ItemDeleted}` không giải
//! phóng trước genesis của sổ mang nó), pha x mục, trạng thái mục
//! còn theo dõi được bộ đếm ghi chống lưng tối thiểu (`Reserved` ≤
//! `reserve_writes`, `Held` ≤ `hold_writes`, mục đã convert còn theo
//! dõi ≤ `convert_writes + entries_transferred_in`,
//! `Released{UploadClosed|ItemDeleted}` còn theo dõi ≤
//! `release_writes`, `Released{MigrationTerminal}` còn theo dõi ≤
//! `migration_release_writes`, tổng mục Item còn theo dõi ≤
//! `reserve_writes + entries_transferred_in`, tổng mục di chuyển còn
//! theo dõi ≤ `hold_writes`), marker count/byte khả thi (tổng
//! `entry_count` marker chuyển In/Out còn theo dõi không vượt
//! `entries_transferred_in`/`out`, số marker không vượt số lần ghi,
//! marker giải phóng space count/byte bằng exact mục
//! `Released{SpaceDeleted}` còn theo dõi của space đó — marker và
//! mục của nó cùng mốc hết retention nên purge cùng lúc), mục `Used`
//! cùng space với marker giải phóng hoặc `Released{ItemDeleted}`
//! giải phóng sau marker đó, mục
//! `Used`/`Released{ItemDeleted|SpaceDeleted}` mang chủ tại đặt chỗ
//! khác chủ sổ/đặt chỗ trước genesis vượt quá cover
//! `entries_transferred_in`, fingerprint khả thi (giữ bản sao ép
//! `owner` bằng chủ sổ, convert ép `owner` bằng `owner_at_reserve`
//! của mục, `ReleaseItem{ItemDeleted}` exact `space_id`/`added_by`
//! của mục, purge không còn mục/marker hết retention tại `purge_now`
//! còn theo dõi) và `resulting_generation` bằng exact `generation`,
//! bộ đếm tích lũy đủ phương trình `generation` exact (mục
//! tạo/purge/chuyển vào/ra, số lần ghi theo loại — lệch +-1 bất kỳ
//! bộ đếm/`generation` bị từ chối), `generation = u64::MAX` ở pha
//! chưa `Deleted` bị từ chối. Chính sách chỉ kiểm hợp lệ nội tại,
//! không phán lịch sử: hạ trần không brick sổ, đổi retention trên sổ
//! chưa mang fingerprint purge không brick. Trên sổ đang mang
//! fingerprint purge tại `purge_now`, đổi retention chỉ brick ngoài
//! cửa sổ khả thi của chính sổ đó: tăng quá `purge_now - created_at`
//! phá mốc biên genesis, hoặc giảm tới mức có mục `Released`/marker
//! còn theo dõi hết retention tại `purge_now` (retention mới
//! `<= purge_now - released_at`/`at` của mục/marker đó); trong cửa
//! sổ (kể cả hai biên) dựng lại được, dù mốc purge tương lai đổi
//! theo giá trị mới. Di trú chính sách theo giai đoạn, không ghi đè
//! retention hàng loạt cho mọi sổ: xét từng sổ theo fingerprint/cửa
//! sổ của nó, hàng rào kỳ vọng khi dựng lại phải mang chính sách đã
//! lưu của chính sổ đó (không phải giá trị toàn cục mới, lệch là
//! `SnapshotMismatch`), sổ ngoài cửa sổ giữ retention đã lưu tới khi
//! thao tác ghi `Applied` sau ghi đè fingerprint. Lỡ đổi ngoài cửa
//! sổ thì khôi phục bằng revert retention trong bản ghi + hàng rào
//! kỳ vọng về giá trị đã lưu trước khi đổi (mục/marker/bộ đếm không
//! bị đụng). Riêng sổ `Closed` mang fingerprint purge không có thao
//! tác ghi thường nào ghi đè fingerprint (purge `NoChange` không
//! ghi, xóa chỉ khi rỗng, purge `Applied` tiếp chỉ khi mục/marker
//! hết retention theo retention đã lưu và khi đó cửa sổ tính lại
//! theo `purge_now` mới) nên chờ ghi sau có thể không bao giờ tới:
//! giữ retention đã lưu tới khi xóa sổ, hoặc chỉ đổi trong cửa sổ.
//!
//! Aggregate/bản ghi/khẳng định/hiệu ứng/kết cục/fingerprint không
//! `Clone`/`Copy`/`Default`/`Serialize`, trục giá trị không
//! `Default`/`Serialize`, không cache qua request. `Debug` che định
//! danh/byte/mục (aggregate/bản ghi chỉ tên kiểu + `generation` +
//! pha). Ra ngoài chỉ `public_code`: generic
//! `quota.ledger_not_available` mọi lỗi, trừ
//! `quota.app_quota_exceeded`/`quota.provider_capacity_exceeded` hiển
//! thị riêng hai giới hạn (§10/§13; cả hai cùng chặn thì mã app,
//! shortfall cả hai chỉ lỗi nội bộ). Gắn kết sai và không tồn tại
//! cùng generic, không oracle. Truy vấn thuần
//! ([`AccountQuotaLedger::totals`],
//! [`AccountQuotaLedger::provider_reserved_bytes`],
//! [`AccountQuotaLedger::expected_upload_binding`],
//! [`AccountQuotaLedger::expected_item_binding`],
//! [`AccountQuotaLedger::expired_migration_copies_at`], trạng thái mục) tự
//! thân không cấp quyền gì; tầng gọi vẫn phải ủy quyền theo actor +
//! space + `policy_version` hiện tại ở aggregate nguồn.
//!
//! # Hợp đồng tầng gọi / DB
//!
//! Một giao dịch/CAS `generation` duy nhất cho mỗi thao tác: ghi
//! aggregate nguồn + sổ quota (cả hai sổ khi chuyển chủ) + audit +
//! outbox + sổ khử trùng lặp vĩnh viễn; một phía lỗi hủy toàn bộ,
//! không để hiệu ứng nguồn đã commit mà hạch toán quota thiếu và
//! ngược lại. Mọi giá trị thẩm quyền (chủ hiện tại, `limit`,
//! `provider_available`, trục mục, `now`) suy từ CSDL/server trong
//! giao dịch đó, không từ request/đồng hồ máy khách; chỉ mint khẳng
//! định từ kết cục `Applied` + hiệu ứng quota đúng loại của chính
//! giao dịch đó. Rate-limit endpoint đặt chỗ/giữ thuộc tầng gọi.
//! Sổ rỗng genesis trong bundle tạo tài khoản
//! ([`crate::account_creation`]) không phải cấp hạn mức: `limit` vẫn
//! do tầng gọi truyền mỗi lần xét theo gói hiện hành.
//!
//! Đích tiêu thụ khử trùng lặp: sổ
//! [`crate::operation_ledger::AccountOperationLedger`] của chủ
//! quota, họ `Quota` mọi kind kết cục `Applied` (chuyển hạch toán
//! ghi cả hai sổ chủ cũ/chủ mới cùng UUID theo hướng; purge
//! `NoChange` không ghi sổ) — tra trước thao tác, ghi sau kết cục
//! đã ghi trong cùng giao dịch. Module này không đổi hành vi/API
//! vì đích đó.
//!
//! # Điểm chờ Smith (đóng fail-closed / tham số hóa)
//!
//! Giá trị + chặn trên `max_tracked_entries` +
//! `terminal_retention_seconds` và hành vi sản phẩm khi sổ đầy (hiện
//! fail-closed chặn đặt chỗ/giữ mới); `limit` gói trả phí (O12) +
//! wiring limit theo gói (đơn vị GiB byte canonical đã chốt
//! CTO-QUOTA-01); scheduler/DB/provider thật xóa bản sao phía
//! provider khi hết TTL miễn trừ (G1; domain đã có chiếu tới hạn +
//! quan sát hết hạn ở aggregate chuyển cloud, hết TTL không tự xóa,
//! quota chỉ nhả khi dọn `Confirmed` terminal; lịch sử đếm tần suất
//! đã có sàn purge `held_at + 30 ngày` ở domain — mốc 30 ngày là leo
//! thang kiểm toán, không tự `Deleted`/giải phóng); trần chống lạm dụng
//! relay/lưu tạm
//! chuyển két (#17, không tuyên bố AC-34); downgrade/quá hạn thanh
//! toán/quota space khóa
//! vô thời hạn (O11); định nghĩa đếm suất sở hữu/tham gia (ngoài phạm
//! vi sổ này); provider `Unknown` cho đặt chỗ app-only hay chặn
//! (hiện theo upload hiện hữu: cho phép, `provider_available = None`
//! không đặt chỗ provider); nhịp dọn mục `Reserved` khi space
//! `Deleted`/tài khoản đóng (hiện giữ tới upload đóng, đóng sổ bị
//! chặn khi còn nghĩa vụ); D1-D7/D11 và các hướng fail-closed cũ giữ
//! nguyên.
//! ```compile_fail
//! use duovault_domain::quota_ledger::AccountQuotaLedgerPolicy;
//! let _value = AccountQuotaLedgerPolicy::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::QuotaLedgerPhase;
//! let _value = QuotaLedgerPhase::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::QuotaReleaseCause;
//! let _value = QuotaReleaseCause::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::QuotaItemClassification;
//! let _value = QuotaItemClassification::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::QuotaItemEntryState;
//! let _value = QuotaItemEntryState::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::QuotaMigrationEntryState;
//! let _value = QuotaMigrationEntryState::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::QuotaLedgerTotals;
//! let _value = QuotaLedgerTotals::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::QuotaLedgerCounters;
//! let _value = QuotaLedgerCounters::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::ExpectedAccountQuotaLedgerBinding;
//! let _value = ExpectedAccountQuotaLedgerBinding::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::ExpectedItemBinding;
//! let _value = ExpectedItemBinding::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::ExpiredMigrationCopy;
//! let _value = ExpiredMigrationCopy::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::ExpiredMigrationCopy;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<ExpiredMigrationCopy>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::QuotaLedgerEntry;
//! let _value = QuotaLedgerEntry::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::QuotaLedgerMarker;
//! let _value = QuotaLedgerMarker::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::SpaceQuotaRelease;
//! let _value = SpaceQuotaRelease::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::QuotaTransferMarker;
//! let _value = QuotaTransferMarker::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::QuotaTransferDirection;
//! let _value = QuotaTransferDirection::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::VerifiedQuotaReleaseCause;
//! let _value = VerifiedQuotaReleaseCause::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::AccountQuotaLedger;
//! let _value = AccountQuotaLedger::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::AccountQuotaLedgerRecord;
//! let _value = AccountQuotaLedgerRecord::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::VerifiedQuotaReserveAssertion;
//! let _value = VerifiedQuotaReserveAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::VerifiedQuotaConvertAssertion;
//! let _value = VerifiedQuotaConvertAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::VerifiedQuotaReleaseAssertion;
//! let _value = VerifiedQuotaReleaseAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::VerifiedQuotaMigrationHoldAssertion;
//! let _value = VerifiedQuotaMigrationHoldAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::VerifiedQuotaTransferAssertion;
//! let _value = VerifiedQuotaTransferAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::VerifiedQuotaCloseAssertion;
//! let _value = VerifiedQuotaCloseAssertion::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::QuotaLedgerEffect;
//! let _value = QuotaLedgerEffect::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::QuotaLedgerOutcome;
//! let _value = QuotaLedgerOutcome::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::QuotaOperationFingerprint;
//! let _value = QuotaOperationFingerprint::default();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::AccountQuotaLedger;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<AccountQuotaLedger>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::AccountQuotaLedger;
//! fn needs_copy<T: Copy>() {}
//! needs_copy::<AccountQuotaLedger>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::AccountQuotaLedger;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<AccountQuotaLedger>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::AccountQuotaLedgerRecord;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<AccountQuotaLedgerRecord>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::AccountQuotaLedgerRecord;
//! fn needs_copy<T: Copy>() {}
//! needs_copy::<AccountQuotaLedgerRecord>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::AccountQuotaLedgerRecord;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<AccountQuotaLedgerRecord>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::VerifiedQuotaReserveAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VerifiedQuotaReserveAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::VerifiedQuotaReserveAssertion;
//! fn needs_copy<T: Copy>() {}
//! needs_copy::<VerifiedQuotaReserveAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::VerifiedQuotaReserveAssertion;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<VerifiedQuotaReserveAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::VerifiedQuotaConvertAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VerifiedQuotaConvertAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::VerifiedQuotaConvertAssertion;
//! fn needs_copy<T: Copy>() {}
//! needs_copy::<VerifiedQuotaConvertAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::VerifiedQuotaConvertAssertion;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<VerifiedQuotaConvertAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::VerifiedQuotaReleaseAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VerifiedQuotaReleaseAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::VerifiedQuotaReleaseAssertion;
//! fn needs_copy<T: Copy>() {}
//! needs_copy::<VerifiedQuotaReleaseAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::VerifiedQuotaReleaseAssertion;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<VerifiedQuotaReleaseAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::VerifiedQuotaMigrationHoldAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VerifiedQuotaMigrationHoldAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::VerifiedQuotaMigrationHoldAssertion;
//! fn needs_copy<T: Copy>() {}
//! needs_copy::<VerifiedQuotaMigrationHoldAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::VerifiedQuotaMigrationHoldAssertion;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<VerifiedQuotaMigrationHoldAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::VerifiedQuotaTransferAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VerifiedQuotaTransferAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::VerifiedQuotaTransferAssertion;
//! fn needs_copy<T: Copy>() {}
//! needs_copy::<VerifiedQuotaTransferAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::VerifiedQuotaTransferAssertion;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<VerifiedQuotaTransferAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::VerifiedQuotaCloseAssertion;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<VerifiedQuotaCloseAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::VerifiedQuotaCloseAssertion;
//! fn needs_copy<T: Copy>() {}
//! needs_copy::<VerifiedQuotaCloseAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::VerifiedQuotaCloseAssertion;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<VerifiedQuotaCloseAssertion>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::QuotaLedgerEffect;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<QuotaLedgerEffect>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::QuotaLedgerEffect;
//! fn needs_copy<T: Copy>() {}
//! needs_copy::<QuotaLedgerEffect>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::QuotaLedgerEffect;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<QuotaLedgerEffect>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::QuotaLedgerOutcome;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<QuotaLedgerOutcome>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::QuotaLedgerOutcome;
//! fn needs_copy<T: Copy>() {}
//! needs_copy::<QuotaLedgerOutcome>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::QuotaLedgerOutcome;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<QuotaLedgerOutcome>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::QuotaOperationFingerprint;
//! fn needs_clone<T: Clone>() {}
//! needs_clone::<QuotaOperationFingerprint>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::QuotaOperationFingerprint;
//! fn needs_copy<T: Copy>() {}
//! needs_copy::<QuotaOperationFingerprint>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::QuotaOperationFingerprint;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<QuotaOperationFingerprint>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::AccountQuotaLedgerPolicy;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<AccountQuotaLedgerPolicy>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::QuotaLedgerPhase;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<QuotaLedgerPhase>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::QuotaReleaseCause;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<QuotaReleaseCause>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::QuotaItemClassification;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<QuotaItemClassification>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::QuotaItemEntryState;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<QuotaItemEntryState>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::QuotaMigrationEntryState;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<QuotaMigrationEntryState>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::QuotaLedgerTotals;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<QuotaLedgerTotals>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::QuotaLedgerCounters;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<QuotaLedgerCounters>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::ExpectedAccountQuotaLedgerBinding;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<ExpectedAccountQuotaLedgerBinding>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::ExpectedItemBinding;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<ExpectedItemBinding>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::QuotaLedgerEntry;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<QuotaLedgerEntry>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::QuotaLedgerMarker;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<QuotaLedgerMarker>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::SpaceQuotaRelease;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<SpaceQuotaRelease>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::QuotaTransferMarker;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<QuotaTransferMarker>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::QuotaTransferDirection;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<QuotaTransferDirection>();
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::VerifiedQuotaReleaseCause;
//! fn needs_serialize<T: serde::Serialize>() {}
//! needs_serialize::<VerifiedQuotaReleaseCause>();
//! ```
//!
//!
//! # Tripwire visibility `rehydrate`/`from_storage` đã thu hẹp
//!
//! `AccountQuotaLedgerRecord::from_storage` (arity 12),
//! `AccountQuotaLedger::rehydrate` (arity 3)
//! đã thu xuống `pub(crate)` (cặp record/aggregate
//! cùng mức khi có cặp): caller hợp lệ ngoài crate hiện
//! không có. Mỗi block `compile_fail` dưới đây gọi đúng
//! tên + arity đó từ crate ngoài bằng `todo!()`; nó chỉ đỏ
//! (doctest fail) khi đúng tên/arity/receiver đó tái xuất
//! hiện gọi được từ ngoài crate. Disclaimer trung thực:
//! doctest từ crate ngoài không phân biệt hàm vắng
//! mặt/private/`pub(crate)`/`cfg(test)` — mọi dạng đều
//! không gọi được từ ngoài nên xanh như nhau, không pin mức
//! visibility nội bộ; tripwire không chặn rename/tên khác,
//! arity khác, `From`/free function/trait method/impl,
//! receiver khác hay wrapper ở nơi khác, và không chứng
//! minh không còn đường forge nào khác. Mức thu hẹp dựa vào
//! visibility + review + grep inventory, không dựa riêng
//! doctest. Re-widen protocol: chỉ mở lại `pub` khi có
//! caller hợp lệ ngoài crate do adapter wiring thật, ghi rõ
//! caller/lý do trong residual doc, gỡ/điều chỉnh tripwire
//! tương ứng trong cùng thay đổi, giữ cặp record/aggregate
//! cùng mức và review lại; không mở vì tiện test/fixture.
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::AccountQuotaLedgerRecord;
//! let _ = AccountQuotaLedgerRecord::from_storage(
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(), todo!(),
//!     todo!(), todo!(), todo!(), todo!(),
//! );
//! ```
//!
//! ```compile_fail
//! use duovault_domain::quota_ledger::AccountQuotaLedger;
//! let _ = AccountQuotaLedger::rehydrate(todo!(), todo!(), todo!());
//! ```
//!
//! # Tripwire visibility mint đã thu hẹp (đợt narrow 48 hàm, Tier A/B)
//!
//! `AccountQuotaLedger::create`,
//! `VerifiedQuotaReserveAssertion::from_server_verification`,
//! `VerifiedQuotaConvertAssertion::from_server_verification`,
//! `VerifiedQuotaReleaseAssertion::from_server_verification`,
//! `VerifiedQuotaMigrationHoldAssertion::from_server_verification`,
//! `VerifiedQuotaTransferAssertion::from_server_verification`,
//! `VerifiedQuotaCloseAssertion::from_server_verification` đã thu xuống
//! `pub(crate)`: caller hợp lệ ngoài crate hiện không có; chỉ nội bộ
//! domain (gồm domain test) gọi. Không blanket-seal, không
//! feature/re-export mở lại. Mỗi block `compile_fail` dưới đây là một
//! path-expression đúng tên hàm đó từ crate ngoài (doctest là external
//! crate nên bắt visibility): nếu mutation mở lại `pub`, path resolve
//! được và block biên dịch thành công, doctest `compile_fail` sẽ đỏ.
//! Disclaimer blindness trung thực: doctest không phân biệt hàm vắng
//! mặt/private/`pub(crate)`/`cfg(test)` — mọi dạng không gọi được từ
//! ngoài đều xanh như nhau, không pin mức visibility nội bộ; tripwire
//! không chặn rename/tên khác, `From`/free function/trait
//! method/wrapper/re-export ở nơi khác, và không chứng minh không còn
//! đường forge/mint nào khác. Mức thu hẹp dựa vào visibility + review +
//! grep inventory, không dựa riêng doctest. Re-widen protocol: chỉ mở
//! lại `pub` khi adapter wiring thật có caller hợp lệ ngoài crate, ghi
//! rõ caller/lý do trong residual doc, gỡ/điều chỉnh tripwire tương ứng
//! trong cùng thay đổi và cross-review; không mở vì tiện test/fixture.
//!
//! ```compile_fail
//! let _ = duovault_domain::quota_ledger::AccountQuotaLedger::create;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::quota_ledger::VerifiedQuotaReserveAssertion::from_server_verification;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::quota_ledger::VerifiedQuotaConvertAssertion::from_server_verification;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::quota_ledger::VerifiedQuotaReleaseAssertion::from_server_verification;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::quota_ledger::VerifiedQuotaMigrationHoldAssertion::from_server_verification;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::quota_ledger::VerifiedQuotaTransferAssertion::from_server_verification;
//! ```
//!
//! ```compile_fail
//! let _ = duovault_domain::quota_ledger::VerifiedQuotaCloseAssertion::from_server_verification;
//! ```

use std::collections::{HashMap, HashSet};
use std::fmt;

use thiserror::Error;
use uuid::Uuid;

use crate::ids::{
    AccountId, ItemId, QuotaOperationId, SpaceCloudMigrationId, SpaceId, StorageConnectionId,
    TransferId,
};
use crate::invite::UnixSeconds;
use crate::quota::{ByteCount, UploadAdmission, UploadBlocker, upload_admission};
use crate::upload::ExpectedUploadBinding;

const PUBLIC_CODE: &str = "quota.ledger_not_available";
const PUBLIC_CODE_APP_QUOTA: &str = "quota.app_quota_exceeded";
const PUBLIC_CODE_PROVIDER_CAPACITY: &str = "quota.provider_capacity_exceeded";

macro_rules! redacted_debug {
    ($($name:ident),+ $(,)?) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    )+};
}

/// Getter `Copy` cùng tên trường cho aggregate/bản ghi/khẳng định:
/// một định nghĩa duy nhất thay vì chép từng getter giống hệt.
macro_rules! copy_getters {
    ($name:ident; $($field:ident: $ty:ty),+ $(,)?) => {
        impl $name {
            $(
                #[must_use]
                pub const fn $field(&self) -> $ty {
                    self.$field
                }
            )+
        }
    };
}

/// Chính sách sổ quota do tầng gọi truyền tường minh và lưu cùng bản
/// ghi: trần số mục + marker theo dõi và retention (giây) của mục
/// `Released`/marker trước khi purge được. Giá trị + chặn trên chưa
/// chốt nên không `Default`/hằng số trong domain; cả hai dương mới
/// hợp lệ. Trần/retention cực lớn là cấu hình sai phía tầng gọi (sổ
/// phình không chặn, metadata hạch toán giữ lâu), domain cố ý không
/// tự đặt chặn trên khi Smith chưa chốt số. Đổi
/// `terminal_retention_seconds` trên sổ đang mang fingerprint purge
/// làm thao tác cuối chỉ brick rehydrate ngoài cửa sổ khả thi của
/// chính sổ đó (tăng quá `purge_now - created_at`, hoặc giảm tới
/// mức mục/marker còn theo dõi hết retention tại `purge_now`) — di
/// trú theo giai đoạn từng sổ, không ghi đè hàng loạt, như hợp đồng
/// cấu hình ở doc module.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct AccountQuotaLedgerPolicy {
    pub max_tracked_entries: usize,
    pub terminal_retention_seconds: i64,
}

impl AccountQuotaLedgerPolicy {
    /// Tính dương hai trục, dùng chung cho genesis sổ, mọi mutation
    /// và kiểm cấu trúc chính sách quota trong kế hoạch tạo tài khoản
    /// (một định nghĩa duy nhất, không chép trục kiểm).
    pub(crate) fn validate(self) -> Result<(), QuotaLedgerError> {
        if self.max_tracked_entries == 0 || self.terminal_retention_seconds <= 0 {
            return Err(QuotaLedgerError::InvalidPolicy);
        }
        Ok(())
    }
}

/// Pha đóng của sổ: `Open` ghi theo luật từng đường; `Closed` sau
/// khẳng định đóng tài khoản khi không còn nghĩa vụ quota, chỉ purge/
/// xóa sổ (thử lại exact còn dấu vết vẫn `AlreadyApplied`); `Deleted`
/// terminal tombstone, mọi mutation fail-closed không hồi sinh.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum QuotaLedgerPhase {
    Open,
    Closed,
    Deleted,
}

/// Nguyên nhân giải phóng một mục, đóng. Ma trận: `UploadClosed` chỉ
/// mục Item từ `Reserved`, `ItemDeleted`/`SpaceDeleted` chỉ mục Item
/// từ `Used`, `MigrationTerminal` chỉ mục MigrationCopy từ `Held`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum QuotaReleaseCause {
    /// Upload đóng sau dọn đối tượng tạm xong, đặt chỗ giải phóng.
    UploadClosed,
    /// Tệp xóa hoàn tất ở provider (`Deleted` của xóa tệp, gồm sau
    /// recovery hold), quota đã dùng giải phóng.
    ItemDeleted,
    /// Space `Deleted`, mọi mục `Used` của space giải phóng một lần.
    SpaceDeleted,
    /// Lần chuyển cloud terminal sau dọn `Confirmed` cả hai hướng.
    MigrationTerminal,
}

/// Phân loại nội dung theo người thêm so chủ sổ **hiện tại**, suy khi
/// truy vấn từ `added_by`, không lưu trong mục: sau chuyển chủ, nội
/// dung chủ cũ thêm thành thành viên thêm theo chủ mới và ngược lại.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum QuotaItemClassification {
    OwnerAdded,
    MemberAdded,
}

/// Trạng thái một mục Item. `Released` giữ `converted_at` (`None` chỉ
/// `UploadClosed`, `Some` chỉ `ItemDeleted`/`SpaceDeleted`) để ma
/// trận nguyên nhân kiểm được khi dựng lại.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum QuotaItemEntryState {
    Reserved,
    Used {
        converted_at: UnixSeconds,
    },
    Released {
        cause: QuotaReleaseCause,
        converted_at: Option<UnixSeconds>,
        released_at: UnixSeconds,
    },
}

impl QuotaItemEntryState {
    const fn released_at(self) -> Option<UnixSeconds> {
        match self {
            Self::Released { released_at, .. } => Some(released_at),
            Self::Reserved | Self::Used { .. } => None,
        }
    }

    const fn is_active(self) -> bool {
        matches!(self, Self::Reserved | Self::Used { .. })
    }
}

/// Trạng thái một mục MigrationCopy: `Held` từ bắt đầu chuyển tới
/// terminal sau dọn `Confirmed`; trong TTL miễn trừ 7 ngày không
/// tính trùng quota, hết TTL còn `Held` tính lại vào admission.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum QuotaMigrationEntryState {
    Held,
    Released {
        cause: QuotaReleaseCause,
        released_at: UnixSeconds,
    },
}

impl QuotaMigrationEntryState {
    const fn released_at(self) -> Option<UnixSeconds> {
        match self {
            Self::Released { released_at, .. } => Some(released_at),
            Self::Held => None,
        }
    }
}

/// Một mục sổ đã ghi, payload đóng tối thiểu. Không tên tệp/email/
/// token/hash/manifest/đường dẫn provider. Trục giá trị `Copy` cố ý
/// để tầng gọi ánh xạ hàng CSDL; bản ghi chứa mục thì không `Clone`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum QuotaLedgerEntry {
    Item {
        binding: ExpectedUploadBinding,
        state: QuotaItemEntryState,
    },
    MigrationCopy {
        migration_id: SpaceCloudMigrationId,
        space_id: SpaceId,
        from: StorageConnectionId,
        to: StorageConnectionId,
        bytes: ByteCount,
        held_at: UnixSeconds,
        state: QuotaMigrationEntryState,
    },
}

impl QuotaLedgerEntry {
    /// Khóa duy nhất của mục trong sổ (`item_id`/`migration_id` cùng
    /// miền UUID, va khóa chéo hai loại mục là xung đột).
    fn key_uuid(self) -> Uuid {
        match self {
            Self::Item { binding, .. } => binding.item_id.as_uuid(),
            Self::MigrationCopy { migration_id, .. } => migration_id.as_uuid(),
        }
    }

    const fn space_id(self) -> SpaceId {
        match self {
            Self::Item { binding, .. } => binding.space_id,
            Self::MigrationCopy { space_id, .. } => space_id,
        }
    }

    const fn released_at(self) -> Option<UnixSeconds> {
        match self {
            Self::Item { state, .. } => state.released_at(),
            Self::MigrationCopy { state, .. } => state.released_at(),
        }
    }

    /// Mục còn nghĩa vụ quota (chặn đóng sổ): Item `Reserved`/`Used`,
    /// MigrationCopy `Held`.
    const fn is_active(self) -> bool {
        match self {
            Self::Item { state, .. } => state.is_active(),
            Self::MigrationCopy { state, .. } => {
                matches!(state, QuotaMigrationEntryState::Held)
            }
        }
    }

    /// Mốc sự kiện lớn nhất trục mục mang theo, cho kiểm mốc không
    /// lùi khi dựng lại.
    fn latest_timestamp(self) -> UnixSeconds {
        match self {
            Self::Item { binding, state } => {
                let mut latest = binding.reserved_at;
                if let QuotaItemEntryState::Used { converted_at } = state {
                    latest = latest.max(converted_at);
                }
                if let QuotaItemEntryState::Released {
                    converted_at,
                    released_at,
                    ..
                } = state
                {
                    if let Some(converted_at) = converted_at {
                        latest = latest.max(converted_at);
                    }
                    latest = latest.max(released_at);
                }
                latest
            }
            Self::MigrationCopy { held_at, state, .. } => match state {
                QuotaMigrationEntryState::Held => held_at,
                QuotaMigrationEntryState::Released { released_at, .. } => held_at.max(released_at),
            },
        }
    }
}

/// Marker giải phóng quota một space đã `Deleted`: ghi một lần kèm
/// lần giải phóng (kể cả 0 mục `Used`), chống giải phóng đôi/hồi
/// sinh đặt chỗ vào space đó trên sổ này, purge theo retention.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SpaceQuotaRelease {
    pub space_id: SpaceId,
    pub released_entry_count: u64,
    pub released_bytes: u128,
    pub at: UnixSeconds,
}

/// Hướng chuyển hạch toán so với sổ mang marker.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum QuotaTransferDirection {
    /// Hạch toán của space chuyển khỏi sổ này sang chủ mới.
    Out,
    /// Hạch toán của space chuyển vào sổ này từ chủ cũ.
    In,
}

/// Marker chuyển hạch toán quota một space, ghi cả hai phía trong
/// cùng giao dịch chuyển chủ: phía nguồn giữ tombstone chống chuyển
/// ngược/hồi sinh, phía đích giữ dấu vết nhận.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct QuotaTransferMarker {
    pub space_id: SpaceId,
    pub direction: QuotaTransferDirection,
    pub other_owner: AccountId,
    pub transfer_id: TransferId,
    pub entry_count: u64,
    pub bytes: u128,
    pub at: UnixSeconds,
}

/// Marker đóng của sổ, purge theo retention như mục `Released`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum QuotaLedgerMarker {
    SpaceQuotaRelease(SpaceQuotaRelease),
    Transfer(QuotaTransferMarker),
}

impl QuotaLedgerMarker {
    const fn space_id(self) -> SpaceId {
        match self {
            Self::SpaceQuotaRelease(marker) => marker.space_id,
            Self::Transfer(marker) => marker.space_id,
        }
    }

    const fn at(self) -> UnixSeconds {
        match self {
            Self::SpaceQuotaRelease(marker) => marker.at,
            Self::Transfer(marker) => marker.at,
        }
    }
}

/// Tổng hạch toán suy trực tiếp từ mục, `u128` vì tổng nhiều mục có
/// thể vượt `u64::MAX`. Không bộ đếm lưu đứng sau các số này.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct QuotaLedgerTotals {
    pub used_bytes: u128,
    pub reserved_bytes: u128,
    pub migration_held_bytes: u128,
}

impl QuotaLedgerTotals {
    /// Tổng ba trục của chính ảnh chụp này. Với
    /// [`AccountQuotaLedger::totals_at`] đây là tổng đã tính vào hạn
    /// mức tại `now`; với [`AccountQuotaLedger::totals`] thô nó gồm
    /// cả bản sao còn TTL miễn trừ (audit).
    #[must_use]
    pub const fn committed_bytes(self) -> u128 {
        self.used_bytes + self.reserved_bytes + self.migration_held_bytes
    }
}

/// Hàng rào item tối thiểu cho đích tiêu thụ xóa tệp: đúng trục
/// `space_id`/`item_id`/`added_by`/`bytes` của mục, phân loại suy
/// theo chủ sổ hiện tại. Tự thân không cấp quyền xóa/giữ tệp.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExpectedItemBinding {
    pub item_id: ItemId,
    pub space_id: SpaceId,
    pub added_by: AccountId,
    pub bytes: ByteCount,
    pub classification: QuotaItemClassification,
}

/// Một mục bản sao di chuyển còn `Held` đã tới hạn TTL miễn trừ tại
/// thời điểm truy vấn
/// [`AccountQuotaLedger::expired_migration_copies_at`]: trục mờ tối
/// thiểu để tầng gọi (scheduler G1) mint khẳng định quan sát hết hạn
/// cho aggregate chuyển cloud trong cùng giao dịch. Truy vấn thuần:
/// tự thân **không** cấp quyền xóa bản sao phía provider, không giải
/// phóng quota và không đổi trạng thái lần chuyển — pha của lần
/// chuyển quyết định phía nào được dọn, quota chỉ nhả khi dọn
/// `Confirmed` terminal. `deadline` là `held_at + TTL` trên `i128`
/// để mốc cực trị không tràn miền `UnixSeconds`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExpiredMigrationCopy {
    owner: AccountId,
    migration_id: SpaceCloudMigrationId,
    space_id: SpaceId,
    from: StorageConnectionId,
    to: StorageConnectionId,
    bytes: ByteCount,
    held_at: UnixSeconds,
    deadline: i128,
}

copy_getters!(
    ExpiredMigrationCopy;
    owner: AccountId,
    migration_id: SpaceCloudMigrationId,
    space_id: SpaceId,
    from: StorageConnectionId,
    to: StorageConnectionId,
    bytes: ByteCount,
    held_at: UnixSeconds,
    deadline: i128
);

/// Bộ đếm tích lũy của sổ, đủ phương trình `generation` exact khi
/// dựng lại: `generation = 1 +` tổng số lần ghi theo loại, mục hiện
/// có `= entries_created + entries_transferred_in -
/// entries_transferred_out - entries_purged`, marker hiện có `=
/// space_release_writes + transfer_writes - markers_purged`, và
/// `entries_created = reserve_writes + hold_writes`. Lệch +-1 bất kỳ
/// bộ đếm nào làm bản ghi bất khả thi.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct QuotaLedgerCounters {
    pub entries_created: u64,
    pub entries_purged: u64,
    pub entries_transferred_in: u64,
    pub entries_transferred_out: u64,
    pub markers_purged: u64,
    pub reserve_writes: u64,
    pub convert_writes: u64,
    pub release_writes: u64,
    pub hold_writes: u64,
    pub migration_release_writes: u64,
    pub space_release_writes: u64,
    pub transfer_writes: u64,
    pub purge_writes: u64,
    pub close_writes: u64,
    pub delete_writes: u64,
}

impl QuotaLedgerCounters {
    const ZERO: Self = Self {
        entries_created: 0,
        entries_purged: 0,
        entries_transferred_in: 0,
        entries_transferred_out: 0,
        markers_purged: 0,
        reserve_writes: 0,
        convert_writes: 0,
        release_writes: 0,
        hold_writes: 0,
        migration_release_writes: 0,
        space_release_writes: 0,
        transfer_writes: 0,
        purge_writes: 0,
        close_writes: 0,
        delete_writes: 0,
    };

    /// Tổng mục + marker đã purge tích lũy, `u128` để cộng không tràn.
    const fn total_purged(self) -> u128 {
        self.entries_purged as u128 + self.markers_purged as u128
    }

    /// Tổng số lần ghi `Applied` mọi loại, `u128` để cộng không tràn
    /// khi đối chiếu phương trình `generation`.
    const fn total_writes(self) -> u128 {
        self.reserve_writes as u128
            + self.convert_writes as u128
            + self.release_writes as u128
            + self.hold_writes as u128
            + self.migration_release_writes as u128
            + self.space_release_writes as u128
            + self.transfer_writes as u128
            + self.purge_writes as u128
            + self.close_writes as u128
            + self.delete_writes as u128
    }
}

/// Khẳng định đặt chỗ quota trường riêng tư, không `Clone`, tiêu hao
/// theo giá trị kể cả khi bị từ chối. Chỉ mint từ kết cục `Applied`
/// của đặt chỗ upload trong cùng giao dịch mà hiệu ứng đặt chỗ quota
/// của kết cục đó bằng đúng mục này: `binding` là hàng rào lịch sử
/// của chính lần đặt chỗ đó (`reserved_at = occurred_at`, byte bằng
/// tổng bundle, `provider_reserved` suy từ `provider_available`),
/// `limit`/`provider_available` là ảnh chụp thẩm quyền tại giao dịch
/// đó, không trục fingerprint ý định.
pub struct VerifiedQuotaReserveAssertion {
    binding: ExpectedUploadBinding,
    limit: ByteCount,
    provider_available: Option<ByteCount>,
    occurred_at: UnixSeconds,
}

impl VerifiedQuotaReserveAssertion {
    /// Mint khẳng định sau khi tầng gọi đã kiểm kết cục `Applied` của
    /// đặt chỗ upload + hiệu ứng đặt chỗ quota đúng mục trong cùng
    /// giao dịch. Hàm này không tự kiểm được kết cục đó; nghĩa vụ
    /// mint đúng và khử trùng lặp `item_id` thuộc tầng gọi (doc
    /// module).
    #[must_use]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        binding: ExpectedUploadBinding,
        limit: ByteCount,
        provider_available: Option<ByteCount>,
        occurred_at: UnixSeconds,
    ) -> Self {
        Self {
            binding,
            limit,
            provider_available,
            occurred_at,
        }
    }
}

/// Khẳng định convert đặt chỗ thành đã dùng, trường riêng tư, không
/// `Clone`, tiêu hao theo giá trị kể cả khi bị từ chối. Chỉ mint từ
/// kết cục `Applied` của commit upload trong cùng giao dịch mà hiệu
/// ứng chuyển quota thành đã dùng bằng đúng `item_id`/`bytes` này;
/// `owner` là chủ space hiện tại tại commit. Convert chỉ xảy ra khi
/// mục còn `Reserved` trên sổ `owner_at_reserve` (mục `Reserved`
/// chặn chuyển chủ) nên trục `owner` của lần convert gốc luôn bằng
/// `owner_at_reserve`: ghi mới ép `owner` bằng chủ sổ hiện tại, còn
/// nhận diện thử lại theo `owner_at_reserve` — sau chuyển chủ thử
/// lại exact mang chủ cũ vẫn `AlreadyApplied` trên sổ chủ mới, trục
/// chủ mới chế bị từ chối.
pub struct VerifiedQuotaConvertAssertion {
    owner: AccountId,
    item_id: ItemId,
    space_id: SpaceId,
    bytes: ByteCount,
    occurred_at: UnixSeconds,
}

impl VerifiedQuotaConvertAssertion {
    /// Mint khẳng định sau khi tầng gọi đã kiểm kết cục `Applied` của
    /// commit upload + hiệu ứng convert quota đúng mục trong cùng
    /// giao dịch (doc module).
    #[must_use]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        owner: AccountId,
        item_id: ItemId,
        space_id: SpaceId,
        bytes: ByteCount,
        occurred_at: UnixSeconds,
    ) -> Self {
        Self {
            owner,
            item_id,
            space_id,
            bytes,
            occurred_at,
        }
    }
}

/// Nguyên nhân + trục gắn kết của một lần giải phóng quota, đóng
/// theo đường nguồn: upload đóng chỉ `item_id`/`bytes` (hiệu ứng
/// giải phóng đặt chỗ của upload), xóa tệp đủ
/// `item_id`/`space_id`/`added_by`/`bytes` (hiệu ứng
/// `ReleaseItemQuota`), xóa space chỉ `space_id` (giải phóng mọi mục
/// `Used` của space một lần), di chuyển terminal đủ
/// `migration_id`/`space_id`/`bytes` sau dọn `Confirmed`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum VerifiedQuotaReleaseCause {
    UploadClosed {
        item_id: ItemId,
        bytes: ByteCount,
    },
    ItemDeleted {
        item_id: ItemId,
        space_id: SpaceId,
        added_by: AccountId,
        bytes: ByteCount,
    },
    SpaceDeleted {
        space_id: SpaceId,
    },
    MigrationTerminal {
        migration_id: SpaceCloudMigrationId,
        space_id: SpaceId,
        bytes: ByteCount,
    },
}

impl VerifiedQuotaReleaseCause {
    const fn cause(self) -> QuotaReleaseCause {
        match self {
            Self::UploadClosed { .. } => QuotaReleaseCause::UploadClosed,
            Self::ItemDeleted { .. } => QuotaReleaseCause::ItemDeleted,
            Self::SpaceDeleted { .. } => QuotaReleaseCause::SpaceDeleted,
            Self::MigrationTerminal { .. } => QuotaReleaseCause::MigrationTerminal,
        }
    }
}

/// Khẳng định giải phóng quota trường riêng tư, không `Clone`, tiêu
/// hao theo giá trị kể cả khi bị từ chối. Chỉ mint từ kết cục
/// `Applied` của aggregate nguồn trong cùng giao dịch mà hiệu ứng
/// giải phóng quota của kết cục đó bằng đúng nguyên nhân/trục này;
/// `owner` là chủ space hiện tại (sổ đích là sổ của chủ đó, kể cả
/// mục đã chuyển chủ). Đường dùng phải khớp nguyên nhân:
/// `UploadClosed`/`ItemDeleted` qua giải phóng từng mục,
/// `SpaceDeleted` qua giải phóng space, `MigrationTerminal` qua
/// giải phóng bản sao di chuyển; trình sai đường bị từ chối gắn kết
/// thống nhất mọi đường, trừ thử lại exact fingerprint thao tác cuối
/// (cùng định danh + ý định) vẫn `AlreadyApplied` và cùng định danh
/// khác ý định vẫn xung đột, bất kể trình qua đường nào.
pub struct VerifiedQuotaReleaseAssertion {
    owner: AccountId,
    cause: VerifiedQuotaReleaseCause,
    occurred_at: UnixSeconds,
}

impl VerifiedQuotaReleaseAssertion {
    /// Mint khẳng định sau khi tầng gọi đã kiểm kết cục `Applied` của
    /// aggregate nguồn + hiệu ứng giải phóng quota đúng nguyên nhân
    /// trong cùng giao dịch (doc module).
    #[must_use]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        owner: AccountId,
        cause: VerifiedQuotaReleaseCause,
        occurred_at: UnixSeconds,
    ) -> Self {
        Self {
            owner,
            cause,
            occurred_at,
        }
    }

    /// Fingerprint ứng viên theo nguyên nhân (đường đúng của nguyên
    /// nhân đó), dùng chung cho nhận diện thử lại/xung đột thao tác
    /// cuối ở cả ba đường giải phóng: trình sai đường nhưng trùng
    /// exact thao tác cuối vẫn `AlreadyApplied`, cùng định danh khác
    /// ý định vẫn xung đột, còn lại sai đường là gắn kết sai thống
    /// nhất mọi đường.
    fn fingerprint_candidate(&self, operation_id: QuotaOperationId) -> QuotaOperationFingerprint {
        match self.cause {
            VerifiedQuotaReleaseCause::UploadClosed { .. }
            | VerifiedQuotaReleaseCause::ItemDeleted { .. } => {
                QuotaOperationFingerprint::ReleaseItem {
                    operation_id,
                    owner: self.owner,
                    cause: self.cause,
                    occurred_at: self.occurred_at,
                    resulting_generation: 0,
                }
            }
            VerifiedQuotaReleaseCause::SpaceDeleted { space_id } => {
                QuotaOperationFingerprint::ReleaseSpace {
                    operation_id,
                    owner: self.owner,
                    space_id,
                    occurred_at: self.occurred_at,
                    released_entry_count: 0,
                    released_bytes: 0,
                    resulting_generation: 0,
                }
            }
            VerifiedQuotaReleaseCause::MigrationTerminal {
                migration_id,
                space_id,
                bytes,
            } => QuotaOperationFingerprint::ReleaseMigration {
                operation_id,
                owner: self.owner,
                migration_id,
                space_id,
                bytes,
                occurred_at: self.occurred_at,
                resulting_generation: 0,
            },
        }
    }
}

/// Khẳng định giữ quota bản sao di chuyển trường riêng tư, không
/// `Clone`, tiêu hao theo giá trị kể cả khi bị từ chối. Chỉ mint từ
/// kết cục `Applied` của bắt đầu chuyển cloud trong cùng giao dịch,
/// trục bằng đúng lần chuyển đó (`bytes = total_bytes`, kể cả 0 vẫn
/// ghi mục), `owner` là chủ space hiện tại (sổ đích là sổ của chủ
/// đó; khẳng định mang chủ khác trình vào sổ này bị từ chối gắn kết,
/// không ghi giữ quota vào sổ tài khoản khác), `limit` là hạn mức
/// ứng dụng thẩm quyền tại giao dịch đó, không trục fingerprint ý
/// định. Chỉ xét quota ứng dụng, không đặt chỗ provider cho bản sao.
pub struct VerifiedQuotaMigrationHoldAssertion {
    owner: AccountId,
    migration_id: SpaceCloudMigrationId,
    space_id: SpaceId,
    from: StorageConnectionId,
    to: StorageConnectionId,
    bytes: ByteCount,
    limit: ByteCount,
    occurred_at: UnixSeconds,
}

impl VerifiedQuotaMigrationHoldAssertion {
    /// Mint khẳng định sau khi tầng gọi đã kiểm kết cục `Applied` của
    /// bắt đầu chuyển cloud trong cùng giao dịch (doc module).
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        owner: AccountId,
        migration_id: SpaceCloudMigrationId,
        space_id: SpaceId,
        from: StorageConnectionId,
        to: StorageConnectionId,
        bytes: ByteCount,
        limit: ByteCount,
        occurred_at: UnixSeconds,
    ) -> Self {
        Self {
            owner,
            migration_id,
            space_id,
            from,
            to,
            bytes,
            limit,
            occurred_at,
        }
    }
}

/// Khẳng định chuyển hạch toán quota khi chuyển chủ trường riêng tư,
/// không `Clone`, tiêu hao theo giá trị kể cả khi bị từ chối. Chỉ
/// mint từ kết cục `Applied` của commit chuyển chủ vòng đời trong
/// cùng giao dịch mà hiệu ứng chuyển hạch toán quota bằng đúng
/// `space_id`/`transfer_id` này, `from_owner`/`to_owner` là chủ cũ/
/// chủ mới của chính lần chuyển đó.
pub struct VerifiedQuotaTransferAssertion {
    space_id: SpaceId,
    from_owner: AccountId,
    to_owner: AccountId,
    transfer_id: TransferId,
    occurred_at: UnixSeconds,
}

impl VerifiedQuotaTransferAssertion {
    /// Mint khẳng định sau khi tầng gọi đã kiểm kết cục `Applied` của
    /// commit chuyển chủ + hiệu ứng chuyển hạch toán quota đúng trục
    /// trong cùng giao dịch (doc module).
    #[must_use]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        space_id: SpaceId,
        from_owner: AccountId,
        to_owner: AccountId,
        transfer_id: TransferId,
        occurred_at: UnixSeconds,
    ) -> Self {
        Self {
            space_id,
            from_owner,
            to_owner,
            transfer_id,
            occurred_at,
        }
    }
}

/// Khẳng định đóng sổ quota trường riêng tư, không `Clone`, tiêu hao
/// theo giá trị kể cả khi bị từ chối. Chỉ mint từ kết cục `Applied`
/// của xác nhận đóng tài khoản trong cùng giao dịch; sổ chỉ đóng khi
/// không còn nghĩa vụ quota nào, khẳng định tự thân không chứng minh
/// tài khoản đã đóng (bất biến tầng gọi, doc module).
pub struct VerifiedQuotaCloseAssertion {
    account_id: AccountId,
    occurred_at: UnixSeconds,
}

impl VerifiedQuotaCloseAssertion {
    /// Mint khẳng định sau khi tầng gọi đã kiểm kết cục `Applied` của
    /// xác nhận đóng tài khoản trong cùng giao dịch (doc module).
    #[must_use]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) const fn from_server_verification(
        account_id: AccountId,
        occurred_at: UnixSeconds,
    ) -> Self {
        Self {
            account_id,
            occurred_at,
        }
    }
}

/// Hiệu ứng tầng gọi phải thực thi đúng một lần sau lần ghi
/// `Applied`, enum đóng thứ tự cố định: đúng một hiệu ứng mỗi lần ghi
/// (chuyển hạch toán mỗi sổ một). Phi-hiệu-ứng ở doc module: không
/// xóa provider, không hủy upload/lời mời/lease, không đổi
/// limit/gói, không giải phóng suất space.
#[derive(PartialEq, Eq)]
pub enum QuotaLedgerEffect {
    QuotaReserved {
        item_id: ItemId,
        bytes: ByteCount,
        provider_reserved: bool,
    },
    QuotaConvertedToUsed {
        item_id: ItemId,
        bytes: ByteCount,
    },
    QuotaReleased {
        item_id: ItemId,
        bytes: ByteCount,
        cause: QuotaReleaseCause,
    },
    MigrationQuotaHeld {
        migration_id: SpaceCloudMigrationId,
        bytes: ByteCount,
    },
    MigrationQuotaReleased {
        migration_id: SpaceCloudMigrationId,
        bytes: ByteCount,
    },
    SpaceQuotaReleased {
        space_id: SpaceId,
        entry_count: u64,
        bytes: u128,
    },
    QuotaTransferredOut {
        space_id: SpaceId,
        entry_count: u64,
        bytes: u128,
    },
    QuotaTransferredIn {
        space_id: SpaceId,
        entry_count: u64,
        bytes: u128,
    },
    QuotaEntriesPurged {
        count: u64,
    },
    QuotaLedgerClosed,
    QuotaLedgerDeleted,
}

/// Kết cục một lần ghi sổ (chuyển hạch toán trả một kết cục cho mỗi
/// sổ).
#[derive(PartialEq, Eq)]
pub enum QuotaLedgerOutcome {
    Applied {
        effects: Vec<QuotaLedgerEffect>,
    },
    /// Thử lại exact theo dấu vết mục/marker hoặc fingerprint thao
    /// tác cuối: không hiệu ứng mới, không ghi, không xét lại
    /// admission.
    AlreadyApplied,
    /// Purge không mục/marker đủ tuổi: không ghi, không tiêu hao
    /// định danh.
    NoChange,
}

/// Fingerprint thao tác cuối đã ghi, mọi trục ý định (không
/// `limit`/`provider_available`/`now`, gồm `provider_reserved` suy
/// ra trong `binding` đặt chỗ), cho idempotency thử lại ngay sau nó
/// và kiểm khả thi khi dựng lại. Tầng gọi vẫn khử trùng lặp vĩnh viễn
/// `(account_id, operation UUID)` (A-B-A, doc module).
#[derive(PartialEq, Eq)]
pub enum QuotaOperationFingerprint {
    Reserve {
        operation_id: QuotaOperationId,
        binding: ExpectedUploadBinding,
        resulting_generation: u64,
    },
    Convert {
        operation_id: QuotaOperationId,
        owner: AccountId,
        item_id: ItemId,
        space_id: SpaceId,
        bytes: ByteCount,
        occurred_at: UnixSeconds,
        resulting_generation: u64,
    },
    ReleaseItem {
        operation_id: QuotaOperationId,
        owner: AccountId,
        cause: VerifiedQuotaReleaseCause,
        occurred_at: UnixSeconds,
        resulting_generation: u64,
    },
    HoldMigration {
        operation_id: QuotaOperationId,
        owner: AccountId,
        migration_id: SpaceCloudMigrationId,
        space_id: SpaceId,
        from: StorageConnectionId,
        to: StorageConnectionId,
        bytes: ByteCount,
        occurred_at: UnixSeconds,
        resulting_generation: u64,
    },
    ReleaseMigration {
        operation_id: QuotaOperationId,
        owner: AccountId,
        migration_id: SpaceCloudMigrationId,
        space_id: SpaceId,
        bytes: ByteCount,
        occurred_at: UnixSeconds,
        resulting_generation: u64,
    },
    ReleaseSpace {
        operation_id: QuotaOperationId,
        owner: AccountId,
        space_id: SpaceId,
        occurred_at: UnixSeconds,
        released_entry_count: u64,
        released_bytes: u128,
        resulting_generation: u64,
    },
    Transfer {
        operation_id: QuotaOperationId,
        space_id: SpaceId,
        from_owner: AccountId,
        to_owner: AccountId,
        transfer_id: TransferId,
        occurred_at: UnixSeconds,
        entry_count: u64,
        bytes: u128,
        resulting_generation: u64,
    },
    Purge {
        operation_id: QuotaOperationId,
        /// Mốc purge đã ghi, chỉ để kiểm khả thi retention khi dựng
        /// lại; không trục ý định khi đối chiếu thử lại.
        purge_now: UnixSeconds,
        count: u64,
        entries_purged: u64,
        markers_purged: u64,
        resulting_generation: u64,
    },
    Close {
        operation_id: QuotaOperationId,
        account_id: AccountId,
        occurred_at: UnixSeconds,
        resulting_generation: u64,
    },
    Delete {
        operation_id: QuotaOperationId,
        occurred_at: UnixSeconds,
        resulting_generation: u64,
    },
}

/// Trục chung mọi biến thể fingerprint (`operation_id` +
/// `resulting_generation`): một danh sách biến thể duy nhất sinh cả
/// hai getter và phép đóng dấu `generation` kết quả lên ứng viên đã
/// dùng nhận diện thử lại (ứng viên mang 0, trục kết quả count/byte
/// của giải phóng space/chuyển/purge do từng mutation điền trước khi
/// đóng dấu) — trục ý định chỉ định nghĩa một lần ở ứng viên, không
/// dựng lại fingerprint lần hai ở cuối mutation.
macro_rules! fingerprint_common_axes {
    ($($variant:ident),+ $(,)?) => {
        impl QuotaOperationFingerprint {
            const fn operation_id(&self) -> QuotaOperationId {
                match self {
                    $(Self::$variant { operation_id, .. })|+ => *operation_id,
                }
            }

            const fn resulting_generation(&self) -> u64 {
                match self {
                    $(Self::$variant {
                        resulting_generation,
                        ..
                    })|+ => *resulting_generation,
                }
            }

            fn with_resulting_generation(mut self, generation: u64) -> Self {
                match &mut self {
                    $(Self::$variant {
                        resulting_generation,
                        ..
                    })|+ => *resulting_generation = generation,
                }
                self
            }
        }
    };
}

fingerprint_common_axes!(
    Reserve,
    Convert,
    ReleaseItem,
    HoldMigration,
    ReleaseMigration,
    ReleaseSpace,
    Transfer,
    Purge,
    Close,
    Delete
);

impl QuotaOperationFingerprint {
    /// Mốc sự kiện nguồn của thao tác; purge/xóa sổ không khẳng định
    /// nguồn nên `None` (mốc của chúng là `now` đã ghi riêng).
    const fn occurred_at(&self) -> Option<UnixSeconds> {
        match self {
            Self::Reserve { binding, .. } => Some(binding.reserved_at),
            Self::Convert { occurred_at, .. }
            | Self::ReleaseItem { occurred_at, .. }
            | Self::HoldMigration { occurred_at, .. }
            | Self::ReleaseMigration { occurred_at, .. }
            | Self::ReleaseSpace { occurred_at, .. }
            | Self::Transfer { occurred_at, .. }
            | Self::Close { occurred_at, .. } => Some(*occurred_at),
            Self::Purge { .. } | Self::Delete { .. } => None,
        }
    }

    /// Cùng ý định thao tác: mọi trục ý định exact, bỏ qua
    /// `resulting_generation`, mốc/count purge, mốc xóa sổ và
    /// count/byte kết quả giải phóng space/chuyển (kết quả suy từ
    /// trạng thái, không trục ý định trình bày).
    fn same_intent(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::Reserve {
                    operation_id: a,
                    binding: x,
                    ..
                },
                Self::Reserve {
                    operation_id: b,
                    binding: y,
                    ..
                },
            ) => a == b && x == y,
            (
                Self::Convert {
                    operation_id: a,
                    owner: o1,
                    item_id: i1,
                    space_id: s1,
                    bytes: b1,
                    occurred_at: t1,
                    ..
                },
                Self::Convert {
                    operation_id: b,
                    owner: o2,
                    item_id: i2,
                    space_id: s2,
                    bytes: b2,
                    occurred_at: t2,
                    ..
                },
            ) => a == b && o1 == o2 && i1 == i2 && s1 == s2 && b1 == b2 && t1 == t2,
            (
                Self::ReleaseItem {
                    operation_id: a,
                    owner: o1,
                    cause: c1,
                    occurred_at: t1,
                    ..
                },
                Self::ReleaseItem {
                    operation_id: b,
                    owner: o2,
                    cause: c2,
                    occurred_at: t2,
                    ..
                },
            ) => a == b && o1 == o2 && c1 == c2 && t1 == t2,
            (
                Self::HoldMigration {
                    operation_id: a,
                    owner: o1,
                    migration_id: m1,
                    space_id: s1,
                    from: f1,
                    to: d1,
                    bytes: b1,
                    occurred_at: t1,
                    ..
                },
                Self::HoldMigration {
                    operation_id: b,
                    owner: o2,
                    migration_id: m2,
                    space_id: s2,
                    from: f2,
                    to: d2,
                    bytes: b2,
                    occurred_at: t2,
                    ..
                },
            ) => {
                a == b
                    && o1 == o2
                    && m1 == m2
                    && s1 == s2
                    && f1 == f2
                    && d1 == d2
                    && b1 == b2
                    && t1 == t2
            }
            (
                Self::ReleaseMigration {
                    operation_id: a,
                    owner: o1,
                    migration_id: m1,
                    space_id: s1,
                    bytes: b1,
                    occurred_at: t1,
                    ..
                },
                Self::ReleaseMigration {
                    operation_id: b,
                    owner: o2,
                    migration_id: m2,
                    space_id: s2,
                    bytes: b2,
                    occurred_at: t2,
                    ..
                },
            ) => a == b && o1 == o2 && m1 == m2 && s1 == s2 && b1 == b2 && t1 == t2,
            (
                Self::ReleaseSpace {
                    operation_id: a,
                    owner: o1,
                    space_id: s1,
                    occurred_at: t1,
                    ..
                },
                Self::ReleaseSpace {
                    operation_id: b,
                    owner: o2,
                    space_id: s2,
                    occurred_at: t2,
                    ..
                },
            ) => a == b && o1 == o2 && s1 == s2 && t1 == t2,
            (
                Self::Transfer {
                    operation_id: a,
                    space_id: s1,
                    from_owner: f1,
                    to_owner: d1,
                    transfer_id: x1,
                    occurred_at: t1,
                    ..
                },
                Self::Transfer {
                    operation_id: b,
                    space_id: s2,
                    from_owner: f2,
                    to_owner: d2,
                    transfer_id: x2,
                    occurred_at: t2,
                    ..
                },
            ) => a == b && s1 == s2 && f1 == f2 && d1 == d2 && x1 == x2 && t1 == t2,
            (
                Self::Purge {
                    operation_id: a, ..
                },
                Self::Purge {
                    operation_id: b, ..
                },
            ) => a == b,
            (
                Self::Close {
                    operation_id: a,
                    account_id: x1,
                    occurred_at: t1,
                    ..
                },
                Self::Close {
                    operation_id: b,
                    account_id: x2,
                    occurred_at: t2,
                    ..
                },
            ) => a == b && x1 == x2 && t1 == t2,
            (
                Self::Delete {
                    operation_id: a, ..
                },
                Self::Delete {
                    operation_id: b, ..
                },
            ) => a == b,
            _ => false,
        }
    }

    /// Nhân bản nội bộ cho `to_record` (kiểu công khai cố ý không
    /// `Clone`).
    fn duplicate(&self) -> Self {
        match *self {
            Self::Reserve {
                operation_id,
                binding,
                resulting_generation,
            } => Self::Reserve {
                operation_id,
                binding,
                resulting_generation,
            },
            Self::Convert {
                operation_id,
                owner,
                item_id,
                space_id,
                bytes,
                occurred_at,
                resulting_generation,
            } => Self::Convert {
                operation_id,
                owner,
                item_id,
                space_id,
                bytes,
                occurred_at,
                resulting_generation,
            },
            Self::ReleaseItem {
                operation_id,
                owner,
                cause,
                occurred_at,
                resulting_generation,
            } => Self::ReleaseItem {
                operation_id,
                owner,
                cause,
                occurred_at,
                resulting_generation,
            },
            Self::HoldMigration {
                operation_id,
                owner,
                migration_id,
                space_id,
                from,
                to,
                bytes,
                occurred_at,
                resulting_generation,
            } => Self::HoldMigration {
                operation_id,
                owner,
                migration_id,
                space_id,
                from,
                to,
                bytes,
                occurred_at,
                resulting_generation,
            },
            Self::ReleaseMigration {
                operation_id,
                owner,
                migration_id,
                space_id,
                bytes,
                occurred_at,
                resulting_generation,
            } => Self::ReleaseMigration {
                operation_id,
                owner,
                migration_id,
                space_id,
                bytes,
                occurred_at,
                resulting_generation,
            },
            Self::ReleaseSpace {
                operation_id,
                owner,
                space_id,
                occurred_at,
                released_entry_count,
                released_bytes,
                resulting_generation,
            } => Self::ReleaseSpace {
                operation_id,
                owner,
                space_id,
                occurred_at,
                released_entry_count,
                released_bytes,
                resulting_generation,
            },
            Self::Transfer {
                operation_id,
                space_id,
                from_owner,
                to_owner,
                transfer_id,
                occurred_at,
                entry_count,
                bytes,
                resulting_generation,
            } => Self::Transfer {
                operation_id,
                space_id,
                from_owner,
                to_owner,
                transfer_id,
                occurred_at,
                entry_count,
                bytes,
                resulting_generation,
            },
            Self::Purge {
                operation_id,
                purge_now,
                count,
                entries_purged,
                markers_purged,
                resulting_generation,
            } => Self::Purge {
                operation_id,
                purge_now,
                count,
                entries_purged,
                markers_purged,
                resulting_generation,
            },
            Self::Close {
                operation_id,
                account_id,
                occurred_at,
                resulting_generation,
            } => Self::Close {
                operation_id,
                account_id,
                occurred_at,
                resulting_generation,
            },
            Self::Delete {
                operation_id,
                occurred_at,
                resulting_generation,
            } => Self::Delete {
                operation_id,
                occurred_at,
                resulting_generation,
            },
        }
    }
}

/// Hàng rào kỳ vọng độc lập khi dựng lại từ bản ghi: tài khoản +
/// `generation` + chính sách exact suy từ hàng CSDL/khóa khử trùng
/// lặp, không lấy từ chính bản ghi hay request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExpectedAccountQuotaLedgerBinding {
    pub account_id: AccountId,
    pub generation: u64,
    pub policy: AccountQuotaLedgerPolicy,
}

/// Lỗi sổ quota phía server. Phân biệt lý do/shortfall cho nội bộ;
/// ra ngoài chỉ `public_code` (generic, trừ hai mã vượt giới hạn hiển
/// thị riêng §10/§13), cấm đưa `Display`/`Debug` ra API hay log.
/// Gắn kết sai và mục không tồn tại cùng biến thể generic, không
/// oracle phân biệt tồn tại.
#[derive(Clone, Copy, PartialEq, Eq, Error)]
pub enum QuotaLedgerError {
    #[error("quota ledger not available")]
    InvalidPolicy,
    #[error("quota ledger not available")]
    ClockRollback,
    #[error("quota ledger not available")]
    InvalidPhase,
    #[error("quota ledger not available")]
    AssertionMismatch,
    #[error("quota ledger not available")]
    OperationConflict,
    #[error("quota ledger not available")]
    InvalidState,
    #[error("quota ledger not available")]
    LedgerFull,
    /// Vượt tần suất bắt đầu di chuyển 3 lần/30 ngày/tài khoản
    /// (CTO-QUOTA-01); mã công khai generic như mọi lý do khác.
    #[error("quota ledger not available")]
    MigrationStartRateLimited,
    #[error("quota ledger not available")]
    GenerationExhausted,
    #[error("quota ledger not available")]
    CounterExhausted,
    #[error("quota ledger not available")]
    SnapshotMismatch,
    #[error("quota ledger not available")]
    InvalidRecord,
    /// Vượt quota ứng dụng của chủ space; `shortfall` là phần thiếu
    /// exact kẹp trong miền `u64`, chỉ nội bộ.
    #[error("quota ledger not available")]
    AppQuotaExceeded { shortfall: ByteCount },
    /// Vượt dung lượng provider đã biết tại đích; `shortfall` chỉ
    /// nội bộ.
    #[error("quota ledger not available")]
    ProviderCapacityExceeded { shortfall: ByteCount },
    /// Cả hai giới hạn cùng chặn; shortfall cả hai chỉ nội bộ, mã
    /// công khai là mã quota ứng dụng.
    #[error("quota ledger not available")]
    BothQuotaExceeded {
        app_shortfall: ByteCount,
        provider_shortfall: ByteCount,
    },
}

impl QuotaLedgerError {
    /// Mã lỗi công khai được phép trả ra ngoài: generic duy nhất cho
    /// mọi lý do, trừ vượt quota ứng dụng/provider hiển thị riêng
    /// (§10/§13); cả hai cùng chặn thì mã quota ứng dụng.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        match self {
            Self::AppQuotaExceeded { .. } | Self::BothQuotaExceeded { .. } => PUBLIC_CODE_APP_QUOTA,
            Self::ProviderCapacityExceeded { .. } => PUBLIC_CODE_PROVIDER_CAPACITY,
            _ => PUBLIC_CODE,
        }
    }
}

redacted_debug!(
    AccountQuotaLedgerPolicy,
    QuotaLedgerPhase,
    QuotaReleaseCause,
    QuotaItemClassification,
    QuotaItemEntryState,
    QuotaMigrationEntryState,
    QuotaLedgerEntry,
    SpaceQuotaRelease,
    QuotaTransferDirection,
    QuotaTransferMarker,
    QuotaLedgerMarker,
    QuotaLedgerTotals,
    ExpectedItemBinding,
    ExpiredMigrationCopy,
    QuotaLedgerCounters,
    VerifiedQuotaReserveAssertion,
    VerifiedQuotaConvertAssertion,
    VerifiedQuotaReleaseCause,
    VerifiedQuotaReleaseAssertion,
    VerifiedQuotaMigrationHoldAssertion,
    VerifiedQuotaTransferAssertion,
    VerifiedQuotaCloseAssertion,
    QuotaLedgerEffect,
    QuotaLedgerOutcome,
    QuotaOperationFingerprint,
    ExpectedAccountQuotaLedgerBinding,
    QuotaLedgerError,
);

/// Kẹp tổng `u128` về miền [`ByteCount`] cho phép xét dung lượng
/// hiện hành; quyết định chặn khi tổng vượt `u64::MAX` được giữ exact
/// ở [`admission_error`], không đổi vì kẹp.
fn clamped_byte_count(value: u128) -> ByteCount {
    ByteCount::new(u64::try_from(value).unwrap_or(u64::MAX))
}

/// Bundle hợp lệ và tổng của nó, cùng luật đặt chỗ upload: ít nhất
/// gốc hoặc tối ưu, mọi đối tượng có mặt lớn hơn 0, tổng không tràn
/// `u64` (do đó lớn hơn 0).
fn validated_bundle_total(binding: &ExpectedUploadBinding) -> Option<ByteCount> {
    let bundle = binding.bundle;
    if bundle.original.is_none() && bundle.optimized.is_none() {
        return None;
    }
    if [bundle.original, bundle.optimized, bundle.preview]
        .into_iter()
        .flatten()
        .any(|size| size.get() == 0)
    {
        return None;
    }
    bundle.total()
}

/// Mốc hết retention chưa: `released_at + retention <= now` cộng
/// checked, tràn thì chưa hết hạn, giữ lại.
fn retention_expired(released_at: UnixSeconds, retention_seconds: i64, now: UnixSeconds) -> bool {
    released_at
        .get()
        .checked_add(retention_seconds)
        .is_some_and(|expiry| expiry <= now.get())
}

/// Mốc `held_at + after_secs` đã tới tại `now` chưa, tính trên
/// `i128` để mốc cực trị không tràn (tới tại đúng mốc; trước đó
/// chưa). Dùng cho sàn purge lịch sử tần suất của bản sao di
/// chuyển; deadline TTL miễn tính trùng có định nghĩa riêng ở
/// [`migration_exemption_deadline`] để dùng chung với aggregate
/// chuyển cloud.
fn migration_deadline_reached(held_at: UnixSeconds, after_secs: i64, now: UnixSeconds) -> bool {
    i128::from(now.get()) >= i128::from(held_at.get()) + i128::from(after_secs)
}

/// Deadline hết TTL miễn tính trùng của bản sao di chuyển:
/// `held_at + TTL` trên `i128` để mốc cực trị không tràn miền
/// `UnixSeconds`. Định nghĩa duy nhất cho sổ quota (chiếu mục tới
/// hạn) và aggregate chuyển cloud (quan sát hết hạn/kiểm khả thi
/// khi dựng lại) — semantics `held_at` không đổi.
pub(crate) fn migration_exemption_deadline(held_at: UnixSeconds) -> i128 {
    i128::from(held_at.get()) + i128::from(crate::cto_policy::MIGRATION_COPY_EXEMPTION_TTL_SECS)
}

/// TTL miễn tính trùng bản sao di chuyển đã hết tại `now` chưa
/// (hết hạn tại đúng `held_at + TTL`; trước đó còn miễn).
pub(crate) fn migration_exemption_expired(held_at: UnixSeconds, now: UnixSeconds) -> bool {
    i128::from(now.get()) >= migration_exemption_deadline(held_at)
}

/// Trần số lần bắt đầu di chuyển trong một cửa sổ tần suất, miền
/// `usize` cho đếm live lẫn kiểm khả thi khi dựng lại.
fn migration_max_starts() -> usize {
    usize::try_from(crate::cto_policy::MIGRATION_MAX_STARTS_PER_WINDOW).unwrap_or(usize::MAX)
}

/// Lần bắt đầu tại `held_at` có nằm trong cửa sổ tần suất nửa mở
/// `(at - 30 ngày, at]` của lần bắt đầu tại `at` không: giãn đúng
/// 30 ngày thì lần đầu đã ra khỏi cửa sổ. Một định nghĩa duy nhất
/// cho đếm tần suất live (mọi `held_at` còn theo dõi so với
/// `occurred_at`) và kiểm khả thi khi dựng lại (nhóm
/// `held_at` đã sắp xếp liên tiếp: lần cuối so với lần đầu).
fn migration_start_in_window(held_at: UnixSeconds, at: UnixSeconds) -> bool {
    let elapsed = i128::from(at.get()) - i128::from(held_at.get());
    elapsed >= 0 && elapsed < i128::from(crate::cto_policy::MIGRATION_START_WINDOW_SECS)
}

/// Mục `Released` purge được tại `now` chưa (purge live và kiểm
/// fingerprint purge khi dựng lại dùng chung một định nghĩa): hết
/// retention chính sách, và riêng mục MigrationCopy còn phải qua
/// sàn lịch sử tần suất `held_at + 30 ngày` kể cả retention cấu
/// hình ngắn hơn — nếu không release + purge + hold lại lách trần
/// 3 lần bắt đầu/30 ngày (sàn retention hiệu dụng của mục di
/// chuyển, không ép sàn 30 ngày cho mọi mục/marker).
fn entry_purge_expired(entry: &QuotaLedgerEntry, retention_seconds: i64, now: UnixSeconds) -> bool {
    if !entry
        .released_at()
        .is_some_and(|at| retention_expired(at, retention_seconds, now))
    {
        return false;
    }
    match *entry {
        QuotaLedgerEntry::MigrationCopy { held_at, .. } => {
            migration_deadline_reached(held_at, crate::cto_policy::MIGRATION_START_WINDOW_SECS, now)
        }
        QuotaLedgerEntry::Item { .. } => true,
    }
}

/// Marker đã hết retention tại `now` chưa, cùng luật với mục.
fn marker_retention_expired(
    marker: &QuotaLedgerMarker,
    retention_seconds: i64,
    now: UnixSeconds,
) -> bool {
    retention_expired(marker.at(), retention_seconds, now)
}

/// Count/byte mục Item của một space theo trạng thái chọn, một định
/// nghĩa duy nhất cho đếm chuyển hạch toán/giải phóng space và đối
/// chiếu fingerprint của chúng khi dựng lại.
fn space_item_totals(
    entries: &[QuotaLedgerEntry],
    space_id: SpaceId,
    include: impl Fn(QuotaItemEntryState) -> bool,
) -> (u64, u128) {
    let mut count = 0_u64;
    let mut bytes = 0_u128;
    for entry in entries {
        if let QuotaLedgerEntry::Item { binding, state } = *entry
            && binding.space_id == space_id
            && include(state)
        {
            count += 1;
            bytes += u128::from(binding.total.get());
        }
    }
    (count, bytes)
}

/// Bất đẳng thức chống lưng bộ đếm `value <= first + second` trên
/// `u128` để cộng hai bộ đếm `u64` không tràn: một định nghĩa duy
/// nhất cho mọi kiểm bộ đếm ghi/marker khi dựng lại.
fn within_sum(value: u64, first: u64, second: u64) -> bool {
    u128::from(value) <= u128::from(first) + u128::from(second)
}

/// Nâng mốc muộn nhất theo space trong thống kê kiểm marker.
fn bump_latest(latest: &mut HashMap<Uuid, UnixSeconds>, space: Uuid, at: UnixSeconds) {
    let current = latest.entry(space).or_insert(at);
    *current = (*current).max(at);
}

/// Aggregate sổ quota của một tài khoản chủ space. Trường riêng tư,
/// không `Clone`/`Copy`/`Default`/`Serialize`, `Debug` chỉ tên kiểu
/// kèm `generation` và pha; tầng gọi ghi bản ghi qua
/// [`AccountQuotaLedger::to_record`] trong cùng giao dịch/CAS với
/// aggregate nguồn (doc module).
pub struct AccountQuotaLedger {
    account_id: AccountId,
    policy: AccountQuotaLedgerPolicy,
    phase: QuotaLedgerPhase,
    entries: Vec<QuotaLedgerEntry>,
    markers: Vec<QuotaLedgerMarker>,
    counters: QuotaLedgerCounters,
    created_at: UnixSeconds,
    closed_at: Option<UnixSeconds>,
    last_occurred_at: Option<UnixSeconds>,
    last_operation_at: UnixSeconds,
    generation: u64,
    last_operation: Option<QuotaOperationFingerprint>,
}

impl fmt::Debug for AccountQuotaLedger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountQuotaLedger")
            .field("generation", &self.generation)
            .field("phase", &PhaseName(self.phase))
            .finish_non_exhaustive()
    }
}

/// Tên pha cho `Debug` aggregate/bản ghi: chỉ tên biến thể, không
/// định danh/byte/mục.
struct PhaseName(QuotaLedgerPhase);

impl fmt::Debug for PhaseName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.0 {
            QuotaLedgerPhase::Open => "Open",
            QuotaLedgerPhase::Closed => "Closed",
            QuotaLedgerPhase::Deleted => "Deleted",
        })
    }
}

copy_getters!(
    AccountQuotaLedger;
    account_id: AccountId,
    policy: AccountQuotaLedgerPolicy,
    phase: QuotaLedgerPhase,
    counters: QuotaLedgerCounters,
    created_at: UnixSeconds,
    closed_at: Option<UnixSeconds>,
    last_occurred_at: Option<UnixSeconds>,
    generation: u64
);

/// Trục một mục Item đã tra theo khóa kèm vị trí trong sổ: một
/// định nghĩa duy nhất cho truy vấn và mọi mutation từng mục, thay
/// cặp tra chỉ số + destructure `unreachable!` chép ở từng đường.
#[derive(Clone, Copy)]
struct ItemEntryAxes {
    index: usize,
    binding: ExpectedUploadBinding,
    state: QuotaItemEntryState,
}

/// Trục một mục MigrationCopy đã tra theo khóa kèm vị trí, như
/// [`ItemEntryAxes`].
#[derive(Clone, Copy)]
struct MigrationEntryAxes {
    index: usize,
    space_id: SpaceId,
    from: StorageConnectionId,
    to: StorageConnectionId,
    bytes: ByteCount,
    held_at: UnixSeconds,
    state: QuotaMigrationEntryState,
}

impl AccountQuotaLedger {
    /// Genesis rỗng cho tài khoản mới tạo: `generation` 1, pha
    /// `Open`, chưa mục/marker/thao tác cuối, mốc tạo là `now` phía
    /// server. Kế hoạch
    /// [`crate::account_creation::plan_account_creation`] dựng
    /// genesis này trong bundle tạo tài khoản; sổ rỗng tự thân không
    /// cấp hạn mức/gói và không cấp quyền tạo tài khoản/space.
    ///
    /// # Errors
    ///
    /// [`QuotaLedgerError::InvalidPolicy`] khi trần hoặc retention
    /// không dương.
    pub(crate) fn create(
        account_id: AccountId,
        policy: AccountQuotaLedgerPolicy,
        now: UnixSeconds,
    ) -> Result<Self, QuotaLedgerError> {
        policy.validate()?;
        Ok(Self {
            account_id,
            policy,
            phase: QuotaLedgerPhase::Open,
            entries: Vec::new(),
            markers: Vec::new(),
            counters: QuotaLedgerCounters::ZERO,
            created_at: now,
            closed_at: None,
            last_occurred_at: None,
            last_operation_at: now,
            generation: 1,
            last_operation: None,
        })
    }

    /// Số mục + marker đang theo dõi, tính vào trần chính sách khi
    /// đặt chỗ/giữ mới. Có thể vượt trần sau chuyển vào/giải phóng
    /// space/hạ trần: trần chỉ chặn đặt chỗ/giữ mới.
    #[must_use]
    pub fn tracked_count(&self) -> usize {
        self.entries.len() + self.markers.len()
    }

    /// Tổng hạch toán suy trực tiếp từ mục, không bộ đếm lưu. Truy
    /// vấn thuần, tự thân không cấp quyền gì.
    #[must_use]
    pub fn totals(&self) -> QuotaLedgerTotals {
        let mut totals = QuotaLedgerTotals {
            used_bytes: 0,
            reserved_bytes: 0,
            migration_held_bytes: 0,
        };
        for entry in &self.entries {
            match *entry {
                QuotaLedgerEntry::Item { binding, state } => match state {
                    QuotaItemEntryState::Reserved => {
                        totals.reserved_bytes += u128::from(binding.total.get());
                    }
                    QuotaItemEntryState::Used { .. } => {
                        totals.used_bytes += u128::from(binding.total.get());
                    }
                    QuotaItemEntryState::Released { .. } => {}
                },
                QuotaLedgerEntry::MigrationCopy { bytes, state, .. } => {
                    if matches!(state, QuotaMigrationEntryState::Held) {
                        totals.migration_held_bytes += u128::from(bytes.get());
                    }
                }
            }
        }
        totals
    }

    /// Tổng **đã tính vào quota** tại `now`: như
    /// [`AccountQuotaLedger::totals`] nhưng `migration_held_bytes` chỉ
    /// gồm bản sao còn `Held` đã hết TTL miễn trừ
    /// ([`crate::cto_policy::MIGRATION_COPY_EXEMPTION_TTL_SECS`] kể từ
    /// `held_at`, hết hạn tại đúng `held_at + TTL`); bản sao còn trong
    /// TTL không tính trùng (CTO-QUOTA-01). [`AccountQuotaLedger::totals`]
    /// giữ nguyên tổng thô mọi bản sao `Held` cho audit. Truy vấn
    /// thuần, tự thân không cấp quyền gì và không xóa bản sao phía
    /// provider khi hết TTL (nghĩa vụ tầng gọi).
    #[must_use]
    pub fn totals_at(&self, now: UnixSeconds) -> QuotaLedgerTotals {
        let mut totals = self.totals();
        totals.migration_held_bytes = self
            .expired_held_migration_copies(now)
            .map(|copy| u128::from(copy.bytes.get()))
            .sum();
        totals
    }

    /// Mục bản sao di chuyển còn `Held` đã hết TTL miễn trừ tại
    /// `now`, theo thứ tự sổ: định nghĩa lọc duy nhất cho
    /// [`AccountQuotaLedger::totals_at`] và
    /// [`AccountQuotaLedger::expired_migration_copies_at`].
    fn expired_held_migration_copies(
        &self,
        now: UnixSeconds,
    ) -> impl Iterator<Item = ExpiredMigrationCopy> + '_ {
        let owner = self.account_id;
        self.entries.iter().filter_map(move |entry| match *entry {
            QuotaLedgerEntry::MigrationCopy {
                migration_id,
                space_id,
                from,
                to,
                bytes,
                held_at,
                state,
            } if matches!(state, QuotaMigrationEntryState::Held)
                && migration_exemption_expired(held_at, now) =>
            {
                Some(ExpiredMigrationCopy {
                    owner,
                    migration_id,
                    space_id,
                    from,
                    to,
                    bytes,
                    held_at,
                    deadline: migration_exemption_deadline(held_at),
                })
            }
            _ => None,
        })
    }

    /// Chiếu các mục bản sao di chuyển còn `Held` đã hết TTL miễn
    /// trừ tại `now` (`now >= held_at + TTL`, hết hạn tại đúng mốc;
    /// phép so trên `i128` nên `held_at` cực trị không tràn), gồm cả
    /// mục `bytes = 0`, sắp xếp theo `(deadline, migration_id)` để
    /// scheduler tầng gọi xử lý xác định. Truy vấn **thuần**: không
    /// mutate sổ, không giải phóng quota, không cấp quyền xóa bản
    /// sao phía provider và không đổi pha lần chuyển — hết TTL
    /// không tự xóa; tầng gọi mint khẳng định quan sát hết hạn từ
    /// đúng mục `Held` này trong cùng giao dịch với aggregate
    /// chuyển cloud, pha của lần chuyển quyết định phía dọn, quota
    /// chỉ nhả khi dọn `Confirmed` terminal. Mục đã `Released`
    /// không xuất hiện.
    #[must_use]
    pub fn expired_migration_copies_at(&self, now: UnixSeconds) -> Vec<ExpiredMigrationCopy> {
        let mut due: Vec<ExpiredMigrationCopy> = self.expired_held_migration_copies(now).collect();
        due.sort_by_key(|copy| (copy.deadline, copy.migration_id));
        due
    }

    /// Byte đang đặt chỗ ở provider tại đúng đích: chỉ mục `Reserved`
    /// có `provider_reserved` tại đích đó. Truy vấn thuần, không cấp
    /// quyền ghi provider.
    #[must_use]
    pub fn provider_reserved_bytes(&self, destination: StorageConnectionId) -> u128 {
        self.entries
            .iter()
            .filter_map(|entry| match *entry {
                QuotaLedgerEntry::Item { binding, state }
                    if binding.destination == destination
                        && binding.provider_reserved
                        && matches!(state, QuotaItemEntryState::Reserved) =>
                {
                    Some(u128::from(binding.total.get()))
                }
                _ => None,
            })
            .sum()
    }

    /// Hàng rào lịch sử lúc đặt chỗ của một mục Item ở mọi trạng
    /// thái, nguồn độc lập để dựng lại upload. `None` khi không có
    /// mục Item đó trên sổ này; tự thân không cấp quyền commit/hủy.
    #[must_use]
    pub fn expected_upload_binding(&self, item_id: ItemId) -> Option<ExpectedUploadBinding> {
        self.item_entry(item_id).map(|entry| entry.binding)
    }

    /// Hàng rào item tối thiểu + phân loại suy theo chủ sổ hiện tại.
    /// `None` khi không có mục Item đó; tự thân không cấp quyền
    /// xóa/giữ tệp.
    #[must_use]
    pub fn expected_item_binding(&self, item_id: ItemId) -> Option<ExpectedItemBinding> {
        self.expected_upload_binding(item_id)
            .map(|binding| ExpectedItemBinding {
                item_id: binding.item_id,
                space_id: binding.space_id,
                added_by: binding.actor,
                bytes: binding.total,
                classification: if binding.actor == self.account_id {
                    QuotaItemClassification::OwnerAdded
                } else {
                    QuotaItemClassification::MemberAdded
                },
            })
    }

    /// Trạng thái tối thiểu của một mục Item. Truy vấn thuần.
    #[must_use]
    pub fn item_entry_state(&self, item_id: ItemId) -> Option<QuotaItemEntryState> {
        self.item_entry(item_id).map(|entry| entry.state)
    }

    /// Trạng thái tối thiểu của một mục MigrationCopy. Truy vấn
    /// thuần.
    #[must_use]
    pub fn migration_entry_state(
        &self,
        migration_id: SpaceCloudMigrationId,
    ) -> Option<QuotaMigrationEntryState> {
        self.migration_entry(migration_id).map(|entry| entry.state)
    }

    /// Chính sách dương + đồng hồ đơn điệu, hai bước đầu mọi
    /// mutation kể cả thử lại.
    fn check_prelude(&self, now: UnixSeconds) -> Result<(), QuotaLedgerError> {
        self.policy.validate()?;
        if now < self.created_at || now < self.last_operation_at {
            return Err(QuotaLedgerError::ClockRollback);
        }
        Ok(())
    }

    /// Pha `Deleted` từ chối mọi mutation kể cả thử lại exact thao
    /// tác cuối (doc module).
    fn check_not_deleted(&self) -> Result<(), QuotaLedgerError> {
        if self.phase == QuotaLedgerPhase::Deleted {
            return Err(QuotaLedgerError::InvalidPhase);
        }
        Ok(())
    }

    /// Pha `Closed` từ chối mutation mới ngoài purge/xóa sổ; thử lại
    /// exact đã được nhận diện trước bước này.
    fn check_open_for_new_write(&self) -> Result<(), QuotaLedgerError> {
        if self.phase != QuotaLedgerPhase::Open {
            return Err(QuotaLedgerError::InvalidPhase);
        }
        Ok(())
    }

    /// Nhận diện thử lại/xung đột theo fingerprint thao tác cuối:
    /// cùng định danh + cùng ý định là `AlreadyApplied`, cùng định
    /// danh khác ý định là xung đột, khác định danh thì chưa kết
    /// luận (`None`, xét dấu vết mục/marker tiếp).
    fn last_operation_retry(
        &self,
        candidate: &QuotaOperationFingerprint,
    ) -> Option<Result<QuotaLedgerOutcome, QuotaLedgerError>> {
        let last = self.last_operation.as_ref()?;
        if last.operation_id() != candidate.operation_id() {
            return None;
        }
        Some(if last.same_intent(candidate) {
            Ok(QuotaLedgerOutcome::AlreadyApplied)
        } else {
            Err(QuotaLedgerError::OperationConflict)
        })
    }

    /// Gắn kết mốc sự kiện nguồn của mutation mới: không sau `now`,
    /// không trước genesis, không lùi so mốc sự kiện cuối.
    fn check_occurred_at(
        &self,
        occurred_at: UnixSeconds,
        now: UnixSeconds,
    ) -> Result<(), QuotaLedgerError> {
        if occurred_at > now
            || occurred_at < self.created_at
            || self.last_occurred_at.is_some_and(|last| occurred_at < last)
        {
            return Err(QuotaLedgerError::AssertionMismatch);
        }
        Ok(())
    }

    /// `generation` của một lần ghi **không phải** xóa sổ: kết quả
    /// chạm `u64::MAX` bị từ chối `GenerationExhausted`, vì
    /// `generation = u64::MAX` chỉ khả thi ở pha `Deleted` tombstone
    /// khi dựng lại — ghi live tới cực đại ở pha chưa `Deleted` sẽ
    /// tạo bản ghi không rehydrate được. Chỉ
    /// [`AccountQuotaLedger::delete`] được lên cực đại.
    fn next_generation(&self) -> Result<u64, QuotaLedgerError> {
        self.generation
            .checked_add(1)
            .filter(|generation| *generation < u64::MAX)
            .ok_or(QuotaLedgerError::GenerationExhausted)
    }

    /// `generation` của lần xóa sổ: được lên đúng `u64::MAX`
    /// tombstone `Deleted` (bản ghi đó rehydrate được), tràn qua cực
    /// đại mới bị từ chối.
    fn next_generation_for_delete(&self) -> Result<u64, QuotaLedgerError> {
        self.generation
            .checked_add(1)
            .ok_or(QuotaLedgerError::GenerationExhausted)
    }

    /// Ghi sổ sách chung một lần ghi `Applied` từ khẳng định nguồn:
    /// `generation` mới, mốc sự kiện/thao tác cuối, fingerprint.
    /// Bộ đếm theo loại do từng thao tác tăng trước khi gọi.
    fn record_write(
        &mut self,
        generation: u64,
        occurred_at: UnixSeconds,
        now: UnixSeconds,
        fingerprint: QuotaOperationFingerprint,
    ) {
        self.generation = generation;
        self.last_occurred_at = Some(occurred_at);
        self.last_operation_at = now;
        self.last_operation = Some(fingerprint);
    }

    fn item_entry(&self, item_id: ItemId) -> Option<ItemEntryAxes> {
        self.entries
            .iter()
            .enumerate()
            .find_map(|(index, entry)| match *entry {
                QuotaLedgerEntry::Item { binding, state } if binding.item_id == item_id => {
                    Some(ItemEntryAxes {
                        index,
                        binding,
                        state,
                    })
                }
                _ => None,
            })
    }

    fn migration_entry(&self, migration_id: SpaceCloudMigrationId) -> Option<MigrationEntryAxes> {
        self.entries
            .iter()
            .enumerate()
            .find_map(|(index, entry)| match *entry {
                QuotaLedgerEntry::MigrationCopy {
                    migration_id: id,
                    space_id,
                    from,
                    to,
                    bytes,
                    held_at,
                    state,
                } if id == migration_id => Some(MigrationEntryAxes {
                    index,
                    space_id,
                    from,
                    to,
                    bytes,
                    held_at,
                    state,
                }),
                _ => None,
            })
    }

    fn has_release_marker(&self, space_id: SpaceId) -> bool {
        self.markers.iter().any(|marker| {
            matches!(marker, QuotaLedgerMarker::SpaceQuotaRelease(m) if m.space_id == space_id)
        })
    }

    fn has_transfer_out_marker(&self, space_id: SpaceId) -> bool {
        self.markers.iter().any(|marker| {
            matches!(
                marker,
                QuotaLedgerMarker::Transfer(m)
                    if m.space_id == space_id
                        && m.direction == QuotaTransferDirection::Out
            )
        })
    }

    /// Space không còn thuộc sổ này để đặt chỗ/giữ/convert mới: đã
    /// giải phóng quota khi xóa hoặc đã chuyển hạch toán ra. Ghi mới
    /// vào đó là hồi sinh hạch toán, xung đột fail-closed.
    fn check_space_still_owned(&self, space_id: SpaceId) -> Result<(), QuotaLedgerError> {
        if self.has_release_marker(space_id) || self.has_transfer_out_marker(space_id) {
            return Err(QuotaLedgerError::OperationConflict);
        }
        Ok(())
    }

    fn check_cap(&self) -> Result<(), QuotaLedgerError> {
        if self.tracked_count() >= self.policy.max_tracked_entries {
            return Err(QuotaLedgerError::LedgerFull);
        }
        Ok(())
    }

    /// Đặt chỗ quota một mục Item từ kết cục `Applied` của đặt chỗ
    /// upload, theo đúng thứ tự kiểm cố định ở doc module: admission
    /// hai giới hạn độc lập (quota ứng dụng gồm đã dùng + đặt chỗ +
    /// bản sao giữ, provider nếu biết dung lượng trống), lỗi phân
    /// biệt giới hạn chặn. Thử lại exact theo dấu vết mục/fingerprint
    /// không xét lại admission/`limit`, nhưng kiểm đủ mọi trục exact
    /// như ghi mới: `binding` exact mục đã ghi,
    /// `occurred_at == reserved_at`, `provider_reserved` suy đúng từ
    /// `provider_available` và `owner_at_reserve` bằng chủ sổ — lệch
    /// trục nào (kể cả transplant khẳng định đặt chỗ gốc vào sổ chủ
    /// mới sau chuyển chủ) là xung đột generic, không mutate.
    ///
    /// # Errors
    ///
    /// [`QuotaLedgerError`] phân biệt lý do cho phía server; ra ngoài
    /// chỉ `public_code`. Sổ không đổi khi lỗi, khẳng định đã trình
    /// bị cháy.
    pub fn reserve_item(
        &mut self,
        assertion: VerifiedQuotaReserveAssertion,
        operation_id: QuotaOperationId,
        now: UnixSeconds,
    ) -> Result<QuotaLedgerOutcome, QuotaLedgerError> {
        self.check_prelude(now)?;
        self.check_not_deleted()?;
        let binding = assertion.binding;
        // Trục khẳng định ngoài `binding` cũng là trục exact của lần
        // đặt chỗ gốc: fingerprint không mang `occurred_at`/
        // `provider_available` nên cả hai đường nhận diện thử lại
        // (fingerprint thao tác cuối và dấu vết mục) đều phải ép
        // chúng, cùng `owner_at_reserve` bằng chủ sổ — khẳng định
        // đặt chỗ gốc trình vào sổ chủ mới sau chuyển chủ là
        // transplant, không phải thử lại.
        let assertion_axes_exact = assertion.occurred_at == binding.reserved_at
            && binding.provider_reserved == assertion.provider_available.is_some()
            && binding.owner_at_reserve == self.account_id;
        let candidate = QuotaOperationFingerprint::Reserve {
            operation_id,
            binding,
            resulting_generation: 0,
        };
        if let Some(retry) = self.last_operation_retry(&candidate) {
            return match retry {
                Ok(QuotaLedgerOutcome::AlreadyApplied) if !assertion_axes_exact => {
                    Err(QuotaLedgerError::OperationConflict)
                }
                other => other,
            };
        }
        // Dấu vết mục: exact mọi trục là thử lại, khác trục cùng khóa
        // (kể cả đã Released) là xung đột chống hồi sinh; UUID mục
        // trùng mục di chuyển cũng xung đột.
        if let Some(recorded) = self.item_entry(binding.item_id) {
            return if recorded.binding == binding && assertion_axes_exact {
                Ok(QuotaLedgerOutcome::AlreadyApplied)
            } else {
                Err(QuotaLedgerError::OperationConflict)
            };
        }
        if self
            .entries
            .iter()
            .any(|entry| entry.key_uuid() == binding.item_id.as_uuid())
        {
            return Err(QuotaLedgerError::OperationConflict);
        }
        self.check_open_for_new_write()?;
        // Gắn kết exact: chủ tại đặt chỗ là chủ sổ, bundle/tổng hợp
        // lệ, deadline sau mốc đặt chỗ, trần cửa sổ bằng chứng
        // thuộc `1..=900` (bản sao trần `UploadPolicy` đã chốt
        // CTO, như `upload` rehydrate ép — sổ không được đặt chỗ
        // quota cho binding mà upload không dựng lại được),
        // provider_reserved suy đúng từ provider_available,
        // reserved_at là mốc sự kiện, space còn thuộc sổ, upload/
        // thao tác đặt chỗ chưa dùng cho mục khác.
        if binding.owner_at_reserve != self.account_id
            || validated_bundle_total(&binding) != Some(binding.total)
            || binding.deadline <= binding.reserved_at
            || binding.max_evidence_window_secs <= 0
            || binding.max_evidence_window_secs > crate::cto_policy::SYSTEM_EVIDENCE_WINDOW_SECS
            || binding.provider_reserved != assertion.provider_available.is_some()
            || binding.reserved_at != assertion.occurred_at
        {
            return Err(QuotaLedgerError::AssertionMismatch);
        }
        self.check_occurred_at(assertion.occurred_at, now)?;
        self.check_space_still_owned(binding.space_id)?;
        if self.entries.iter().any(|entry| {
            matches!(entry, QuotaLedgerEntry::Item { binding: other, .. }
                if other.upload_id == binding.upload_id
                    || other.reserve_operation_id == binding.reserve_operation_id)
        }) {
            return Err(QuotaLedgerError::OperationConflict);
        }
        self.check_cap()?;
        // Admission hai giới hạn độc lập trên tổng suy từ mục tại
        // `now`: bản sao còn TTL miễn trừ không tính, bản sao hết TTL
        // còn `Held` tính lại (CTO-QUOTA-01).
        let totals = self.totals_at(now);
        let provider_reserved = self.provider_reserved_bytes(binding.destination);
        if let Some(error) = admission_error(
            totals.used_bytes,
            totals.reserved_bytes + totals.migration_held_bytes,
            binding.total,
            assertion.limit,
            assertion.provider_available,
            provider_reserved,
        ) {
            return Err(error);
        }
        // CTO-QUOTA-01: sau kiểm retry và hai hạn mức chung. Sổ thuộc
        // chủ hiện tại, kể cả mục Used chuyển từ chủ cũ. Chỉ giải phóng
        // sau UploadClosed/ItemDeleted, không suy đã dọn từ đồng hồ.
        if binding.actor != self.account_id {
            let contributed: u128 = self
                .entries
                .iter()
                .filter_map(|entry| match entry {
                    QuotaLedgerEntry::Item {
                        binding: prior,
                        state,
                    } if prior.space_id == binding.space_id
                        && prior.actor == binding.actor
                        && state.is_active() =>
                    {
                        Some(u128::from(prior.total.get()))
                    }
                    _ => None,
                })
                .sum();
            let cap = crate::cto_policy::member_contribution_subcap(assertion.limit.get());
            let total = contributed + u128::from(binding.total.get());
            if total > u128::from(cap) {
                return Err(QuotaLedgerError::AppQuotaExceeded {
                    shortfall: clamped_byte_count(total - u128::from(cap)),
                });
            }
        }
        let generation = self.next_generation()?;
        self.entries.push(QuotaLedgerEntry::Item {
            binding,
            state: QuotaItemEntryState::Reserved,
        });
        self.counters.entries_created += 1;
        self.counters.reserve_writes += 1;
        self.record_write(
            generation,
            assertion.occurred_at,
            now,
            candidate.with_resulting_generation(generation),
        );
        Ok(QuotaLedgerOutcome::Applied {
            effects: vec![QuotaLedgerEffect::QuotaReserved {
                item_id: binding.item_id,
                bytes: binding.total,
                provider_reserved: binding.provider_reserved,
            }],
        })
    }

    /// Convert đặt chỗ thành đã dùng từ kết cục `Applied` của commit
    /// upload: ghi mới exact byte/space/chủ hiện tại, chỉ từ
    /// `Reserved`, không bị `limit`/trần chặn. Thử lại exact khi mục
    /// đã `Used` hoặc đã giải phóng sau convert là `AlreadyApplied`
    /// (kể cả mục `Released{SpaceDeleted}` giữ `converted_at` của lần
    /// convert trước marker giải phóng), nhận diện theo trục `owner`
    /// gốc của lần convert — luôn `owner_at_reserve` vì mục
    /// `Reserved` chặn chuyển chủ — nên sau chuyển chủ thử lại mang
    /// chủ cũ vẫn `AlreadyApplied` trên sổ chủ mới, trục chủ mới chế
    /// bị từ chối. Convert mới vào space đã có marker
    /// giải phóng/chuyển ra bị từ chối xung đột: đặt chỗ còn
    /// `Reserved` khi space `Deleted` giải phóng theo đường upload
    /// đóng, không convert thành `Used` cho space đã xóa (quota kẹt
    /// không đường giải phóng).
    ///
    /// # Errors
    ///
    /// Như [`AccountQuotaLedger::reserve_item`].
    pub fn convert_item_to_used(
        &mut self,
        assertion: VerifiedQuotaConvertAssertion,
        operation_id: QuotaOperationId,
        now: UnixSeconds,
    ) -> Result<QuotaLedgerOutcome, QuotaLedgerError> {
        self.check_prelude(now)?;
        self.check_not_deleted()?;
        let candidate = QuotaOperationFingerprint::Convert {
            operation_id,
            owner: assertion.owner,
            item_id: assertion.item_id,
            space_id: assertion.space_id,
            bytes: assertion.bytes,
            occurred_at: assertion.occurred_at,
            resulting_generation: 0,
        };
        if let Some(retry) = self.last_operation_retry(&candidate) {
            return retry;
        }
        let Some(ItemEntryAxes {
            index,
            binding,
            state,
        }) = self.item_entry(assertion.item_id)
        else {
            self.check_open_for_new_write()?;
            return Err(QuotaLedgerError::AssertionMismatch);
        };
        // Nhận diện thử lại theo trục `owner` gốc của lần convert
        // (`owner_at_reserve`: convert chỉ xảy ra khi mục còn
        // `Reserved` trên sổ chủ đó), ghi mới vẫn ép `owner` bằng
        // chủ sổ hiện tại. Sau chuyển chủ, thử lại exact mang chủ cũ
        // là `AlreadyApplied`, trục chủ mới chế rơi xuống đường ghi
        // mới và bị từ chối (mốc lùi/trạng thái không còn
        // `Reserved`).
        let retry_axes_exact = assertion.owner == binding.owner_at_reserve
            && binding.space_id == assertion.space_id
            && binding.total == assertion.bytes;
        let new_write_axes_exact = assertion.owner == self.account_id
            && binding.space_id == assertion.space_id
            && binding.total == assertion.bytes;
        let converted_at = match state {
            QuotaItemEntryState::Used { converted_at } => Some(converted_at),
            QuotaItemEntryState::Released {
                cause: QuotaReleaseCause::ItemDeleted | QuotaReleaseCause::SpaceDeleted,
                converted_at,
                ..
            } => converted_at,
            _ => None,
        };
        if retry_axes_exact && converted_at.is_some() {
            return if converted_at == Some(assertion.occurred_at) {
                Ok(QuotaLedgerOutcome::AlreadyApplied)
            } else {
                Err(QuotaLedgerError::OperationConflict)
            };
        }
        self.check_open_for_new_write()?;
        if !new_write_axes_exact {
            return Err(QuotaLedgerError::AssertionMismatch);
        }
        self.check_occurred_at(assertion.occurred_at, now)?;
        // Sau nhận diện thử lại exact ở trên, trước mutation: space
        // đã giải phóng quota/chuyển ra thì convert mới là hồi sinh
        // hạch toán cho space không còn thuộc sổ.
        self.check_space_still_owned(binding.space_id)?;
        if !matches!(state, QuotaItemEntryState::Reserved) {
            return Err(QuotaLedgerError::InvalidState);
        }
        let generation = self.next_generation()?;
        self.entries[index] = QuotaLedgerEntry::Item {
            binding,
            state: QuotaItemEntryState::Used {
                converted_at: assertion.occurred_at,
            },
        };
        self.counters.convert_writes += 1;
        self.record_write(
            generation,
            assertion.occurred_at,
            now,
            candidate.with_resulting_generation(generation),
        );
        Ok(QuotaLedgerOutcome::Applied {
            effects: vec![QuotaLedgerEffect::QuotaConvertedToUsed {
                item_id: assertion.item_id,
                bytes: assertion.bytes,
            }],
        })
    }

    /// Giải phóng quota một mục Item theo nguyên nhân đóng
    /// `UploadClosed` (chỉ từ `Reserved`) hoặc `ItemDeleted` (chỉ từ
    /// `Used`, exact space/`added_by`/byte/chủ hiện tại). Nguyên nhân
    /// `SpaceDeleted`/`MigrationTerminal` trình sai đường bị từ chối
    /// gắn kết (trừ thử lại exact fingerprint cuối, thống nhất mọi
    /// đường): chúng có đường riêng kèm marker/terminal. Không bị
    /// `limit`/trần chặn; thử lại exact cùng nguyên nhân là
    /// `AlreadyApplied`, đã giải phóng nguyên nhân khác là xung đột.
    ///
    /// # Errors
    ///
    /// Như [`AccountQuotaLedger::reserve_item`].
    pub fn release_item(
        &mut self,
        assertion: VerifiedQuotaReleaseAssertion,
        operation_id: QuotaOperationId,
        now: UnixSeconds,
    ) -> Result<QuotaLedgerOutcome, QuotaLedgerError> {
        self.check_prelude(now)?;
        self.check_not_deleted()?;
        let candidate = assertion.fingerprint_candidate(operation_id);
        if let Some(retry) = self.last_operation_retry(&candidate) {
            return retry;
        }
        let (item_id, bytes) = match assertion.cause {
            VerifiedQuotaReleaseCause::UploadClosed { item_id, bytes }
            | VerifiedQuotaReleaseCause::ItemDeleted { item_id, bytes, .. } => (item_id, bytes),
            VerifiedQuotaReleaseCause::SpaceDeleted { .. }
            | VerifiedQuotaReleaseCause::MigrationTerminal { .. } => {
                self.check_open_for_new_write()?;
                return Err(QuotaLedgerError::AssertionMismatch);
            }
        };
        let Some(ItemEntryAxes {
            index,
            binding,
            state,
        }) = self.item_entry(item_id)
        else {
            self.check_open_for_new_write()?;
            return Err(QuotaLedgerError::AssertionMismatch);
        };
        let axes_exact = assertion.owner == self.account_id
            && binding.total == bytes
            && match assertion.cause {
                VerifiedQuotaReleaseCause::UploadClosed { .. } => true,
                VerifiedQuotaReleaseCause::ItemDeleted {
                    space_id, added_by, ..
                } => binding.space_id == space_id && binding.actor == added_by,
                _ => unreachable!("nguyên nhân sai đường đã bị từ chối ở trên"),
            };
        if axes_exact
            && let QuotaItemEntryState::Released {
                cause, released_at, ..
            } = state
            && cause == assertion.cause.cause()
        {
            return if released_at == assertion.occurred_at {
                Ok(QuotaLedgerOutcome::AlreadyApplied)
            } else {
                Err(QuotaLedgerError::OperationConflict)
            };
        }
        self.check_open_for_new_write()?;
        if !axes_exact {
            return Err(QuotaLedgerError::AssertionMismatch);
        }
        self.check_occurred_at(assertion.occurred_at, now)?;
        let converted_at = match (state, assertion.cause.cause()) {
            (QuotaItemEntryState::Reserved, QuotaReleaseCause::UploadClosed) => None,
            (QuotaItemEntryState::Used { converted_at }, QuotaReleaseCause::ItemDeleted) => {
                Some(converted_at)
            }
            (QuotaItemEntryState::Released { .. }, _) => {
                return Err(QuotaLedgerError::OperationConflict);
            }
            _ => return Err(QuotaLedgerError::InvalidState),
        };
        let generation = self.next_generation()?;
        self.entries[index] = QuotaLedgerEntry::Item {
            binding,
            state: QuotaItemEntryState::Released {
                cause: assertion.cause.cause(),
                converted_at,
                released_at: assertion.occurred_at,
            },
        };
        self.counters.release_writes += 1;
        self.record_write(
            generation,
            assertion.occurred_at,
            now,
            candidate.with_resulting_generation(generation),
        );
        Ok(QuotaLedgerOutcome::Applied {
            effects: vec![QuotaLedgerEffect::QuotaReleased {
                item_id,
                bytes,
                cause: assertion.cause.cause(),
            }],
        })
    }

    /// Giữ quota bản sao di chuyển từ kết cục `Applied` của bắt đầu
    /// chuyển cloud: ghi mục `Held` đủ `total_bytes` (kể cả 0) nhưng
    /// **không tính trùng** vào quota trong TTL miễn trừ 7 ngày
    /// (CTO-QUOTA-01), chỉ xét quota ứng dụng
    /// `used + reserved + held_hết_hạn <= limit` checked trên `u128`
    /// (không cộng `total_bytes` lần này; vượt quota sẵn thì chặn
    /// fail-closed, không đường thoát riêng). Điều kiện miễn ở sổ:
    /// cùng chủ (khẳng định mang chủ sổ), một lần chạy/space (còn mục
    /// `Held` chưa `Released` cùng `space_id` kể cả đã hết TTL thì
    /// chặn giữ mới), tần suất tối đa 3 lần bắt đầu/30 ngày/tài khoản
    /// đếm `held_at` cửa sổ trượt nửa mở gồm cả mục đã `Released` còn
    /// theo dõi; đóng băng ghi + dung lượng trống đích `Known` đã
    /// chứng minh ở aggregate chuyển trước khi mint khẳng định này
    /// (bất biến tầng gọi). Thử lại exact theo dấu vết mục là
    /// `AlreadyApplied` không xét lại `limit`/tần suất và không tái
    /// miễn (mốc `held_at` gốc giữ nguyên).
    ///
    /// # Errors
    ///
    /// Như [`AccountQuotaLedger::reserve_item`].
    pub fn hold_migration_copy(
        &mut self,
        assertion: VerifiedQuotaMigrationHoldAssertion,
        operation_id: QuotaOperationId,
        now: UnixSeconds,
    ) -> Result<QuotaLedgerOutcome, QuotaLedgerError> {
        self.check_prelude(now)?;
        self.check_not_deleted()?;
        let candidate = QuotaOperationFingerprint::HoldMigration {
            operation_id,
            owner: assertion.owner,
            migration_id: assertion.migration_id,
            space_id: assertion.space_id,
            from: assertion.from,
            to: assertion.to,
            bytes: assertion.bytes,
            occurred_at: assertion.occurred_at,
            resulting_generation: 0,
        };
        if let Some(retry) = self.last_operation_retry(&candidate) {
            return retry;
        }
        if let Some(recorded) = self.migration_entry(assertion.migration_id) {
            return if assertion.owner == self.account_id
                && recorded.space_id == assertion.space_id
                && recorded.from == assertion.from
                && recorded.to == assertion.to
                && recorded.bytes == assertion.bytes
                && recorded.held_at == assertion.occurred_at
            {
                Ok(QuotaLedgerOutcome::AlreadyApplied)
            } else {
                Err(QuotaLedgerError::OperationConflict)
            };
        }
        if self
            .entries
            .iter()
            .any(|entry| entry.key_uuid() == assertion.migration_id.as_uuid())
        {
            return Err(QuotaLedgerError::OperationConflict);
        }
        self.check_open_for_new_write()?;
        // Gắn kết chủ: khẳng định giữ của chủ khác trình vào sổ này
        // (transplant) bị từ chối generic, không ghi vào sổ tài
        // khoản khác.
        if assertion.owner != self.account_id || assertion.from == assertion.to {
            return Err(QuotaLedgerError::AssertionMismatch);
        }
        self.check_occurred_at(assertion.occurred_at, now)?;
        self.check_space_still_owned(assertion.space_id)?;
        // Một lần chạy/space: còn bản sao `Held` chưa `Released` cùng
        // space (kể cả đã hết TTL miễn trừ) thì không giữ bản thứ hai.
        if self.entries.iter().any(|entry| {
            matches!(entry, QuotaLedgerEntry::MigrationCopy { space_id, state, .. }
                if *space_id == assertion.space_id
                    && matches!(state, QuotaMigrationEntryState::Held))
        }) {
            return Err(QuotaLedgerError::OperationConflict);
        }
        self.check_cap()?;
        // Tần suất bắt đầu: đếm `held_at` mọi mục bản sao còn theo
        // dõi (kể cả `Released`) trong cửa sổ trượt nửa mở
        // `(occurred_at - 30 ngày, occurred_at]`; đủ 3 thì chặn lần
        // thứ tư. Purge không xóa được lịch sử trong cửa sổ: mục di
        // chuyển có sàn purge `held_at + 30 ngày` (entry_purge_expired).
        let starts_in_window = self
            .entries
            .iter()
            .filter(|entry| {
                matches!(entry, QuotaLedgerEntry::MigrationCopy { held_at, .. }
                    if migration_start_in_window(*held_at, assertion.occurred_at))
            })
            .count();
        if starts_in_window >= migration_max_starts() {
            return Err(QuotaLedgerError::MigrationStartRateLimited);
        }
        // Admission fail-closed khi đã vượt quota: chỉ tổng đã tính
        // tại `now` (gồm bản sao hết TTL còn `Held`), không cộng
        // `total_bytes` của lần chuyển này — cùng helper admission
        // với đặt chỗ upload ở `additional = 0`, không giới hạn
        // provider (shortfall exact/kẹp một định nghĩa).
        let totals = self.totals_at(now);
        if let Some(error) = admission_error(
            totals.used_bytes,
            totals.reserved_bytes + totals.migration_held_bytes,
            ByteCount::new(0),
            assertion.limit,
            None,
            0,
        ) {
            return Err(error);
        }
        let generation = self.next_generation()?;
        self.entries.push(QuotaLedgerEntry::MigrationCopy {
            migration_id: assertion.migration_id,
            space_id: assertion.space_id,
            from: assertion.from,
            to: assertion.to,
            bytes: assertion.bytes,
            held_at: assertion.occurred_at,
            state: QuotaMigrationEntryState::Held,
        });
        self.counters.entries_created += 1;
        self.counters.hold_writes += 1;
        self.record_write(
            generation,
            assertion.occurred_at,
            now,
            candidate.with_resulting_generation(generation),
        );
        Ok(QuotaLedgerOutcome::Applied {
            effects: vec![QuotaLedgerEffect::MigrationQuotaHeld {
                migration_id: assertion.migration_id,
                bytes: assertion.bytes,
            }],
        })
    }

    /// Giải phóng quota bản sao di chuyển chỉ khi lần chuyển terminal
    /// sau dọn `Confirmed` cả hai hướng, exact
    /// `space_id`/byte/chủ hiện tại, đúng một lần, kể cả sau khi TTL
    /// miễn trừ đã hết. Không bị `limit`/trần chặn; thử lại exact là
    /// `AlreadyApplied`. Domain không tự xóa bản sao phía provider
    /// khi hết TTL/terminal (nghĩa vụ tầng gọi).
    ///
    /// # Errors
    ///
    /// Như [`AccountQuotaLedger::reserve_item`].
    pub fn release_migration_copy(
        &mut self,
        assertion: VerifiedQuotaReleaseAssertion,
        operation_id: QuotaOperationId,
        now: UnixSeconds,
    ) -> Result<QuotaLedgerOutcome, QuotaLedgerError> {
        self.check_prelude(now)?;
        self.check_not_deleted()?;
        // Thử lại/xung đột fingerprint cuối xét trước gắn kết sai
        // đường, thống nhất mọi đường giải phóng.
        let candidate = assertion.fingerprint_candidate(operation_id);
        if let Some(retry) = self.last_operation_retry(&candidate) {
            return retry;
        }
        let (migration_id, space_id, bytes) = match assertion.cause {
            VerifiedQuotaReleaseCause::MigrationTerminal {
                migration_id,
                space_id,
                bytes,
            } => (migration_id, space_id, bytes),
            _ => {
                self.check_open_for_new_write()?;
                return Err(QuotaLedgerError::AssertionMismatch);
            }
        };
        let Some(recorded) = self.migration_entry(migration_id) else {
            self.check_open_for_new_write()?;
            return Err(QuotaLedgerError::AssertionMismatch);
        };
        let index = recorded.index;
        let state = recorded.state;
        let axes_exact = assertion.owner == self.account_id
            && recorded.space_id == space_id
            && recorded.bytes == bytes;
        if axes_exact && let QuotaMigrationEntryState::Released { released_at, .. } = state {
            return if released_at == assertion.occurred_at {
                Ok(QuotaLedgerOutcome::AlreadyApplied)
            } else {
                Err(QuotaLedgerError::OperationConflict)
            };
        }
        self.check_open_for_new_write()?;
        if !axes_exact {
            return Err(QuotaLedgerError::AssertionMismatch);
        }
        self.check_occurred_at(assertion.occurred_at, now)?;
        let generation = self.next_generation()?;
        if let QuotaLedgerEntry::MigrationCopy { state, .. } = &mut self.entries[index] {
            *state = QuotaMigrationEntryState::Released {
                cause: QuotaReleaseCause::MigrationTerminal,
                released_at: assertion.occurred_at,
            };
        }
        self.counters.migration_release_writes += 1;
        self.record_write(
            generation,
            assertion.occurred_at,
            now,
            candidate.with_resulting_generation(generation),
        );
        Ok(QuotaLedgerOutcome::Applied {
            effects: vec![QuotaLedgerEffect::MigrationQuotaReleased {
                migration_id,
                bytes,
            }],
        })
    }

    /// Giải phóng quota một space đã `Deleted`: mọi mục Item `Used`
    /// của space thành `Released{SpaceDeleted}` một lần ghi kèm
    /// marker [`SpaceQuotaRelease`] (không mục `Used` vẫn ghi marker
    /// `Applied`), không đụng `Reserved`/`MigrationHeld`. Không bị
    /// `limit`/trần chặn; thử lại exact theo marker là
    /// `AlreadyApplied`.
    ///
    /// # Errors
    ///
    /// Như [`AccountQuotaLedger::reserve_item`].
    pub fn release_space(
        &mut self,
        assertion: VerifiedQuotaReleaseAssertion,
        operation_id: QuotaOperationId,
        now: UnixSeconds,
    ) -> Result<QuotaLedgerOutcome, QuotaLedgerError> {
        self.check_prelude(now)?;
        self.check_not_deleted()?;
        // Thử lại/xung đột fingerprint cuối xét trước gắn kết sai
        // đường, thống nhất mọi đường giải phóng.
        let mut candidate = assertion.fingerprint_candidate(operation_id);
        if let Some(retry) = self.last_operation_retry(&candidate) {
            return retry;
        }
        let space_id = match assertion.cause {
            VerifiedQuotaReleaseCause::SpaceDeleted { space_id } => space_id,
            _ => {
                self.check_open_for_new_write()?;
                return Err(QuotaLedgerError::AssertionMismatch);
            }
        };
        // Dấu vết marker: exact mốc/chủ và không còn mục Used của
        // space là thử lại; marker khác mốc hoặc còn Used là xung đột.
        if let Some(marker) = self.markers.iter().find_map(|marker| match *marker {
            QuotaLedgerMarker::SpaceQuotaRelease(marker) if marker.space_id == space_id => {
                Some(marker)
            }
            _ => None,
        }) {
            let still_used = self.entries.iter().any(|entry| {
                matches!(entry, QuotaLedgerEntry::Item { binding, state }
                    if binding.space_id == space_id
                        && matches!(state, QuotaItemEntryState::Used { .. }))
            });
            return if assertion.owner == self.account_id
                && marker.at == assertion.occurred_at
                && !still_used
            {
                Ok(QuotaLedgerOutcome::AlreadyApplied)
            } else {
                Err(QuotaLedgerError::OperationConflict)
            };
        }
        self.check_open_for_new_write()?;
        if assertion.owner != self.account_id {
            return Err(QuotaLedgerError::AssertionMismatch);
        }
        self.check_occurred_at(assertion.occurred_at, now)?;
        if self.has_transfer_out_marker(space_id) {
            return Err(QuotaLedgerError::OperationConflict);
        }
        let generation = self.next_generation()?;
        let (released_entry_count, released_bytes) =
            space_item_totals(&self.entries, space_id, |state| {
                matches!(state, QuotaItemEntryState::Used { .. })
            });
        for entry in &mut self.entries {
            if let QuotaLedgerEntry::Item { binding, state } = entry
                && binding.space_id == space_id
                && let QuotaItemEntryState::Used { converted_at } = *state
            {
                *state = QuotaItemEntryState::Released {
                    cause: QuotaReleaseCause::SpaceDeleted,
                    converted_at: Some(converted_at),
                    released_at: assertion.occurred_at,
                };
            }
        }
        self.markers
            .push(QuotaLedgerMarker::SpaceQuotaRelease(SpaceQuotaRelease {
                space_id,
                released_entry_count,
                released_bytes,
                at: assertion.occurred_at,
            }));
        self.counters.space_release_writes += 1;
        // Điền trục kết quả vào ứng viên (0 lúc nhận diện thử lại).
        match &mut candidate {
            QuotaOperationFingerprint::ReleaseSpace {
                released_entry_count: count,
                released_bytes: bytes,
                ..
            } => {
                *count = released_entry_count;
                *bytes = released_bytes;
            }
            _ => unreachable!("ứng viên giải phóng space đúng nguyên nhân đã kiểm"),
        }
        self.record_write(
            generation,
            assertion.occurred_at,
            now,
            candidate.with_resulting_generation(generation),
        );
        Ok(QuotaLedgerOutcome::Applied {
            effects: vec![QuotaLedgerEffect::SpaceQuotaReleased {
                space_id,
                entry_count: released_entry_count,
                bytes: released_bytes,
            }],
        })
    }

    /// Chuyển hạch toán quota của một space từ sổ chủ cũ sang sổ chủ
    /// mới trong cùng giao dịch commit chuyển chủ: chuyển mọi mục
    /// Item `Used` của space, trục lịch sử giữ nguyên, mục `Released`
    /// ở lại sổ cũ tombstone, marker cả hai phía, `generation` cả hai
    /// tăng 1, mỗi sổ một hiệu ứng. Không xét `limit`/trần phía nhận.
    /// Từ chối khi nguồn còn `Reserved`/`MigrationHeld` của space,
    /// hai sổ cùng tài khoản, đích đã có mục/marker của space (kể cả
    /// chuyển ngược về sổ cũ còn tombstone/marker), mục sắp chuyển
    /// va khóa `item_id`/`upload_id`/`reserve_operation_id` với
    /// entry đích kể cả space khác, hoặc space đã giải phóng/chuyển
    /// ra khỏi nguồn. Thử lại exact theo marker/
    /// fingerprint cả hai phía là `AlreadyApplied` cả hai sổ.
    ///
    /// # Errors
    ///
    /// Như [`AccountQuotaLedger::reserve_item`]; lỗi bất kỳ phía nào
    /// không mutate cả hai sổ.
    pub fn transfer_space_accounting(
        from: &mut Self,
        to: &mut Self,
        assertion: VerifiedQuotaTransferAssertion,
        operation_id: QuotaOperationId,
        now: UnixSeconds,
    ) -> Result<(QuotaLedgerOutcome, QuotaLedgerOutcome), QuotaLedgerError> {
        from.check_prelude(now)?;
        to.check_prelude(now)?;
        from.check_not_deleted()?;
        to.check_not_deleted()?;
        let mut candidate = QuotaOperationFingerprint::Transfer {
            operation_id,
            space_id: assertion.space_id,
            from_owner: assertion.from_owner,
            to_owner: assertion.to_owner,
            transfer_id: assertion.transfer_id,
            occurred_at: assertion.occurred_at,
            entry_count: 0,
            bytes: 0,
            resulting_generation: 0,
        };
        // Thử lại exact: fingerprint cuối cả hai phía cùng ý định,
        // hoặc marker cả hai phía exact trục/count/byte. Một phía
        // khớp một phía không là cặp sổ không nhất quán, xung đột.
        let from_fingerprint_retry = from
            .last_operation
            .as_ref()
            .is_some_and(|last| last.same_intent(&candidate));
        let to_fingerprint_retry = to
            .last_operation
            .as_ref()
            .is_some_and(|last| last.same_intent(&candidate));
        let from_marker = from.transfer_marker(
            assertion.space_id,
            QuotaTransferDirection::Out,
            assertion.transfer_id,
        );
        let to_marker = to.transfer_marker(
            assertion.space_id,
            QuotaTransferDirection::In,
            assertion.transfer_id,
        );
        let marker_pair_exact = match (from_marker, to_marker) {
            (Some(out), Some(inbound)) => {
                assertion.from_owner == from.account_id
                    && assertion.to_owner == to.account_id
                    && out.other_owner == assertion.to_owner
                    && inbound.other_owner == assertion.from_owner
                    && out.at == assertion.occurred_at
                    && inbound.at == assertion.occurred_at
                    && out.entry_count == inbound.entry_count
                    && out.bytes == inbound.bytes
            }
            _ => false,
        };
        if (from_fingerprint_retry && to_fingerprint_retry) || marker_pair_exact {
            return Ok((
                QuotaLedgerOutcome::AlreadyApplied,
                QuotaLedgerOutcome::AlreadyApplied,
            ));
        }
        if from_fingerprint_retry
            || to_fingerprint_retry
            || from_marker.is_some()
            || to_marker.is_some()
        {
            return Err(QuotaLedgerError::OperationConflict);
        }
        // Cùng định danh thao tác cuối khác ý định ở bất kỳ phía nào
        // là xung đột khóa khử trùng lặp.
        for ledger in [&*from, &*to] {
            if ledger
                .last_operation
                .as_ref()
                .is_some_and(|last| last.operation_id() == operation_id)
            {
                return Err(QuotaLedgerError::OperationConflict);
            }
        }
        from.check_open_for_new_write()?;
        to.check_open_for_new_write()?;
        if assertion.from_owner != from.account_id
            || assertion.to_owner != to.account_id
            || from.account_id == to.account_id
        {
            return Err(QuotaLedgerError::AssertionMismatch);
        }
        from.check_occurred_at(assertion.occurred_at, now)?;
        to.check_occurred_at(assertion.occurred_at, now)?;
        from.check_space_still_owned(assertion.space_id)?;
        if to
            .entries
            .iter()
            .any(|entry| entry.space_id() == assertion.space_id)
            || to
                .markers
                .iter()
                .any(|marker| marker.space_id() == assertion.space_id)
        {
            return Err(QuotaLedgerError::OperationConflict);
        }
        // Va khóa với sổ đích kể cả space khác: mục sắp chuyển trùng
        // item_id/upload_id/reserve_operation_id với entry đích (kể
        // cả item_id trùng khóa migration_id của mục di chuyển đích)
        // sẽ tạo khóa trùng trên sổ đích, bản ghi không rehydrate
        // được — từ chối xung đột trước khi mutate phía nào.
        let mut destination_keys: HashSet<Uuid> = HashSet::new();
        for entry in &to.entries {
            match *entry {
                QuotaLedgerEntry::Item { binding, .. } => {
                    destination_keys.insert(binding.item_id.as_uuid());
                    destination_keys.insert(binding.upload_id.as_uuid());
                    destination_keys.insert(binding.reserve_operation_id.as_uuid());
                }
                QuotaLedgerEntry::MigrationCopy { .. } => {
                    destination_keys.insert(entry.key_uuid());
                }
            }
        }
        if from.entries.iter().any(|entry| {
            matches!(
                entry,
                QuotaLedgerEntry::Item {
                    binding,
                    state: QuotaItemEntryState::Used { .. }
                } if binding.space_id == assertion.space_id
                    && (destination_keys.contains(&binding.item_id.as_uuid())
                        || destination_keys.contains(&binding.upload_id.as_uuid())
                        || destination_keys
                            .contains(&binding.reserve_operation_id.as_uuid()))
            )
        }) {
            return Err(QuotaLedgerError::OperationConflict);
        }
        // transfer_id đã có marker ở bất kỳ phía/space nào (thử lại
        // exact cặp marker đã nhận diện ở trên) cũng va khóa marker
        // sắp ghi.
        if [&*from, &*to].iter().any(|ledger| {
            ledger.markers.iter().any(|marker| {
                matches!(
                    marker,
                    QuotaLedgerMarker::Transfer(marker)
                        if marker.transfer_id == assertion.transfer_id
                )
            })
        }) {
            return Err(QuotaLedgerError::OperationConflict);
        }
        if from.entries.iter().any(|entry| {
            entry.space_id() == assertion.space_id
                && matches!(
                    entry,
                    QuotaLedgerEntry::Item {
                        state: QuotaItemEntryState::Reserved,
                        ..
                    } | QuotaLedgerEntry::MigrationCopy {
                        state: QuotaMigrationEntryState::Held,
                        ..
                    }
                )
        }) {
            return Err(QuotaLedgerError::InvalidState);
        }
        let from_generation = from.next_generation()?;
        let to_generation = to.next_generation()?;
        // Đếm mục chuyển trước khi mutate để bộ đếm checked không
        // tràn giữa chừng.
        let (entry_count, bytes) = space_item_totals(&from.entries, assertion.space_id, |state| {
            matches!(state, QuotaItemEntryState::Used { .. })
        });
        let transferred_out = from
            .counters
            .entries_transferred_out
            .checked_add(entry_count)
            .ok_or(QuotaLedgerError::CounterExhausted)?;
        let transferred_in = to
            .counters
            .entries_transferred_in
            .checked_add(entry_count)
            .ok_or(QuotaLedgerError::CounterExhausted)?;
        let mut staying = Vec::with_capacity(from.entries.len());
        let mut moving = Vec::new();
        for entry in from.entries.drain(..) {
            if matches!(
                entry,
                QuotaLedgerEntry::Item {
                    binding,
                    state: QuotaItemEntryState::Used { .. }
                } if binding.space_id == assertion.space_id
            ) {
                moving.push(entry);
            } else {
                staying.push(entry);
            }
        }
        from.entries = staying;
        to.entries.extend(moving);
        from.markers
            .push(QuotaLedgerMarker::Transfer(QuotaTransferMarker {
                space_id: assertion.space_id,
                direction: QuotaTransferDirection::Out,
                other_owner: assertion.to_owner,
                transfer_id: assertion.transfer_id,
                entry_count,
                bytes,
                at: assertion.occurred_at,
            }));
        to.markers
            .push(QuotaLedgerMarker::Transfer(QuotaTransferMarker {
                space_id: assertion.space_id,
                direction: QuotaTransferDirection::In,
                other_owner: assertion.from_owner,
                transfer_id: assertion.transfer_id,
                entry_count,
                bytes,
                at: assertion.occurred_at,
            }));
        from.counters.entries_transferred_out = transferred_out;
        from.counters.transfer_writes += 1;
        to.counters.entries_transferred_in = transferred_in;
        to.counters.transfer_writes += 1;
        // Điền trục kết quả vào ứng viên (0 lúc nhận diện thử lại);
        // hai phía cùng trục ý định, chỉ `generation` kết quả khác.
        match &mut candidate {
            QuotaOperationFingerprint::Transfer {
                entry_count: count,
                bytes: total,
                ..
            } => {
                *count = entry_count;
                *total = bytes;
            }
            _ => unreachable!("ứng viên chuyển hạch toán đúng biến thể đã dựng"),
        }
        from.record_write(
            from_generation,
            assertion.occurred_at,
            now,
            candidate
                .duplicate()
                .with_resulting_generation(from_generation),
        );
        to.record_write(
            to_generation,
            assertion.occurred_at,
            now,
            candidate.with_resulting_generation(to_generation),
        );
        Ok((
            QuotaLedgerOutcome::Applied {
                effects: vec![QuotaLedgerEffect::QuotaTransferredOut {
                    space_id: assertion.space_id,
                    entry_count,
                    bytes,
                }],
            },
            QuotaLedgerOutcome::Applied {
                effects: vec![QuotaLedgerEffect::QuotaTransferredIn {
                    space_id: assertion.space_id,
                    entry_count,
                    bytes,
                }],
            },
        ))
    }

    fn transfer_marker(
        &self,
        space_id: SpaceId,
        direction: QuotaTransferDirection,
        transfer_id: TransferId,
    ) -> Option<QuotaTransferMarker> {
        self.markers.iter().find_map(|marker| match *marker {
            QuotaLedgerMarker::Transfer(marker)
                if marker.space_id == space_id
                    && marker.direction == direction
                    && marker.transfer_id == transfer_id =>
            {
                Some(marker)
            }
            _ => None,
        })
    }

    /// Purge mục `Released` + marker hết retention chính sách tại
    /// `now` phía server, chạy ở `Open`/`Closed`. Không mục/marker
    /// đủ tuổi là `NoChange` không ghi/không tiêu hao định danh;
    /// thử lại exact thao tác cuối là `AlreadyApplied` (`now` không
    /// trục ý định). Tràn cộng retention thì giữ lại.
    ///
    /// # Errors
    ///
    /// Như [`AccountQuotaLedger::reserve_item`].
    pub fn purge_terminal(
        &mut self,
        operation_id: QuotaOperationId,
        now: UnixSeconds,
    ) -> Result<QuotaLedgerOutcome, QuotaLedgerError> {
        self.check_prelude(now)?;
        self.check_not_deleted()?;
        let mut candidate = QuotaOperationFingerprint::Purge {
            operation_id,
            purge_now: now,
            count: 0,
            entries_purged: 0,
            markers_purged: 0,
            resulting_generation: 0,
        };
        if let Some(retry) = self.last_operation_retry(&candidate) {
            return retry;
        }
        let retention = self.policy.terminal_retention_seconds;
        let entries_purged = self
            .entries
            .iter()
            .filter(|entry| entry_purge_expired(entry, retention, now))
            .count();
        let markers_purged = self
            .markers
            .iter()
            .filter(|marker| marker_retention_expired(marker, retention, now))
            .count();
        if entries_purged == 0 && markers_purged == 0 {
            return Ok(QuotaLedgerOutcome::NoChange);
        }
        let generation = self.next_generation()?;
        let entries_purged_u64 =
            u64::try_from(entries_purged).map_err(|_| QuotaLedgerError::CounterExhausted)?;
        let markers_purged_u64 =
            u64::try_from(markers_purged).map_err(|_| QuotaLedgerError::CounterExhausted)?;
        let total_entries_purged = self
            .counters
            .entries_purged
            .checked_add(entries_purged_u64)
            .ok_or(QuotaLedgerError::CounterExhausted)?;
        let total_markers_purged = self
            .counters
            .markers_purged
            .checked_add(markers_purged_u64)
            .ok_or(QuotaLedgerError::CounterExhausted)?;
        self.entries
            .retain(|entry| !entry_purge_expired(entry, retention, now));
        self.markers
            .retain(|marker| !marker_retention_expired(marker, retention, now));
        self.counters.entries_purged = total_entries_purged;
        self.counters.markers_purged = total_markers_purged;
        self.counters.purge_writes += 1;
        let count = entries_purged_u64 + markers_purged_u64;
        // Điền trục kết quả vào ứng viên (0 lúc nhận diện thử lại).
        match &mut candidate {
            QuotaOperationFingerprint::Purge {
                count: total,
                entries_purged,
                markers_purged,
                ..
            } => {
                *total = count;
                *entries_purged = entries_purged_u64;
                *markers_purged = markers_purged_u64;
            }
            _ => unreachable!("ứng viên purge đúng biến thể đã dựng"),
        }
        self.generation = generation;
        self.last_operation_at = now;
        self.last_operation = Some(candidate.with_resulting_generation(generation));
        Ok(QuotaLedgerOutcome::Applied {
            effects: vec![QuotaLedgerEffect::QuotaEntriesPurged { count }],
        })
    }

    /// Đóng sổ từ khẳng định đóng tài khoản: chỉ khi không còn mục
    /// `Reserved`/`Used`/`MigrationHeld` nào. Thử lại exact ở
    /// `Closed` là `AlreadyApplied`; đóng lại mốc khác là xung đột.
    ///
    /// # Errors
    ///
    /// Như [`AccountQuotaLedger::reserve_item`].
    pub fn close(
        &mut self,
        assertion: VerifiedQuotaCloseAssertion,
        operation_id: QuotaOperationId,
        now: UnixSeconds,
    ) -> Result<QuotaLedgerOutcome, QuotaLedgerError> {
        self.check_prelude(now)?;
        self.check_not_deleted()?;
        let candidate = QuotaOperationFingerprint::Close {
            operation_id,
            account_id: assertion.account_id,
            occurred_at: assertion.occurred_at,
            resulting_generation: 0,
        };
        if let Some(retry) = self.last_operation_retry(&candidate) {
            return retry;
        }
        if self.phase == QuotaLedgerPhase::Closed {
            return if assertion.account_id == self.account_id
                && self.closed_at == Some(assertion.occurred_at)
            {
                Ok(QuotaLedgerOutcome::AlreadyApplied)
            } else {
                Err(QuotaLedgerError::OperationConflict)
            };
        }
        if assertion.account_id != self.account_id {
            return Err(QuotaLedgerError::AssertionMismatch);
        }
        self.check_occurred_at(assertion.occurred_at, now)?;
        if self.entries.iter().any(|entry| entry.is_active()) {
            return Err(QuotaLedgerError::InvalidState);
        }
        let generation = self.next_generation()?;
        self.phase = QuotaLedgerPhase::Closed;
        self.closed_at = Some(assertion.occurred_at);
        self.counters.close_writes += 1;
        self.record_write(
            generation,
            assertion.occurred_at,
            now,
            candidate.with_resulting_generation(generation),
        );
        Ok(QuotaLedgerOutcome::Applied {
            effects: vec![QuotaLedgerEffect::QuotaLedgerClosed],
        })
    }

    /// Xóa sổ thành tombstone `Deleted`: chỉ từ `Closed` đã purge
    /// rỗng (không còn mục/marker). Không khẳng định nguồn riêng —
    /// nghĩa vụ đóng tài khoản đã ép ở `close`, xóa là dọn dẹp sau
    /// retention. Mọi mutation sau đó fail-closed kể cả thử lại exact
    /// chính lần xóa này (kết cục exact do sổ khử trùng lặp tầng gọi
    /// trả).
    ///
    /// # Errors
    ///
    /// Như [`AccountQuotaLedger::reserve_item`].
    pub fn delete(
        &mut self,
        operation_id: QuotaOperationId,
        now: UnixSeconds,
    ) -> Result<QuotaLedgerOutcome, QuotaLedgerError> {
        self.check_prelude(now)?;
        self.check_not_deleted()?;
        let candidate = QuotaOperationFingerprint::Delete {
            operation_id,
            occurred_at: now,
            resulting_generation: 0,
        };
        if let Some(retry) = self.last_operation_retry(&candidate) {
            return retry;
        }
        if self.phase != QuotaLedgerPhase::Closed
            || !self.entries.is_empty()
            || !self.markers.is_empty()
        {
            return Err(QuotaLedgerError::InvalidState);
        }
        let generation = self.next_generation_for_delete()?;
        self.phase = QuotaLedgerPhase::Deleted;
        self.counters.delete_writes += 1;
        self.generation = generation;
        self.last_operation_at = now;
        self.last_operation = Some(candidate.with_resulting_generation(generation));
        Ok(QuotaLedgerOutcome::Applied {
            effects: vec![QuotaLedgerEffect::QuotaLedgerDeleted],
        })
    }
}

/// Xét admission đặt chỗ hai giới hạn độc lập trên tổng `u128` suy từ
/// mục: kẹp về [`ByteCount`] và tái dùng nguyên văn
/// [`upload_admission`] khi mọi tổng vừa miền `u64`; khi tổng đã
/// tính/provider đặt chỗ vượt `u64::MAX`, shortfall tính exact trên
/// `u128` rồi kẹp để quyết định chặn và phân loại giới hạn không đổi
/// vì kẹp (tổng vượt `u64::MAX` luôn vượt mọi `limit`/`available`
/// miền `u64`, kể cả đặt chỗ 0 byte). `None` là được phép.
fn admission_error(
    used_bytes: u128,
    reserved_bytes: u128,
    additional: ByteCount,
    limit: ByteCount,
    provider_available: Option<ByteCount>,
    provider_reserved_bytes: u128,
) -> Option<QuotaLedgerError> {
    let max = u128::from(u64::MAX);
    let committed_bytes = used_bytes + reserved_bytes;
    // Nhánh exact chỉ khi một giới hạn thật sự bị vượt miền u64:
    // provider_reserved vượt u64 mà dung lượng provider Unknown thì
    // không có shortfall provider (đặt chỗ mới không giữ provider),
    // xét tiếp theo upload_admission như thường, không panic.
    if used_bytes > max
        || reserved_bytes > max
        || (provider_reserved_bytes > max && provider_available.is_some())
    {
        // Phần thiếu exact của một giới hạn: tổng đã tính + phần thêm
        // vượt giới hạn miền `u64`, một định nghĩa cho cả hai giới hạn.
        let shortfall = |committed: u128, bound: ByteCount| {
            (committed + u128::from(additional.get()))
                .checked_sub(u128::from(bound.get()))
                .filter(|shortfall| *shortfall > 0)
        };
        let app_shortfall = shortfall(committed_bytes, limit);
        let provider_shortfall =
            provider_available.and_then(|available| shortfall(provider_reserved_bytes, available));
        return Some(match (app_shortfall, provider_shortfall) {
            (Some(app), Some(provider)) => QuotaLedgerError::BothQuotaExceeded {
                app_shortfall: clamped_byte_count(app),
                provider_shortfall: clamped_byte_count(provider),
            },
            (Some(app), None) => QuotaLedgerError::AppQuotaExceeded {
                shortfall: clamped_byte_count(app),
            },
            (None, Some(provider)) => QuotaLedgerError::ProviderCapacityExceeded {
                shortfall: clamped_byte_count(provider),
            },
            (None, None) => {
                unreachable!("tổng vượt u64::MAX luôn vượt giới hạn miền u64 tương ứng")
            }
        });
    }
    match upload_admission(
        clamped_byte_count(used_bytes),
        clamped_byte_count(reserved_bytes),
        additional,
        limit,
        provider_available,
        clamped_byte_count(provider_reserved_bytes),
    ) {
        UploadAdmission::Allowed { .. }
        | UploadAdmission::AllowedProviderCapacityUnknown { .. } => None,
        UploadAdmission::Blocked(UploadBlocker::AppQuota { shortfall }) => {
            Some(QuotaLedgerError::AppQuotaExceeded { shortfall })
        }
        UploadAdmission::Blocked(UploadBlocker::ProviderCapacity { shortfall }) => {
            Some(QuotaLedgerError::ProviderCapacityExceeded { shortfall })
        }
        UploadAdmission::Blocked(UploadBlocker::Both {
            app_shortfall,
            provider_shortfall,
        }) => Some(QuotaLedgerError::BothQuotaExceeded {
            app_shortfall,
            provider_shortfall,
        }),
    }
}

/// Bản ghi lưu trữ của sổ quota. Trường riêng tư, không
/// `Clone`/`Copy`/`Default`/`Serialize`: tầng gọi ánh xạ hàng CSDL
/// qua `AccountQuotaLedgerRecord::from_storage` và tính nhất quán
/// kiểm ở `AccountQuotaLedger::rehydrate`, không ở đây. Mục/marker
/// đã purge không còn trong bản ghi, chỉ bộ đếm tích lũy +
/// fingerprint thao tác cuối giữ dấu vết.
pub struct AccountQuotaLedgerRecord {
    account_id: AccountId,
    policy: AccountQuotaLedgerPolicy,
    phase: QuotaLedgerPhase,
    entries: Vec<QuotaLedgerEntry>,
    markers: Vec<QuotaLedgerMarker>,
    counters: QuotaLedgerCounters,
    created_at: UnixSeconds,
    closed_at: Option<UnixSeconds>,
    last_occurred_at: Option<UnixSeconds>,
    last_operation_at: UnixSeconds,
    generation: u64,
    last_operation: Option<QuotaOperationFingerprint>,
}

impl fmt::Debug for AccountQuotaLedgerRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountQuotaLedgerRecord")
            .field("generation", &self.generation)
            .field("phase", &PhaseName(self.phase))
            .finish_non_exhaustive()
    }
}

copy_getters!(
    AccountQuotaLedgerRecord;
    account_id: AccountId,
    policy: AccountQuotaLedgerPolicy,
    phase: QuotaLedgerPhase,
    counters: QuotaLedgerCounters,
    created_at: UnixSeconds,
    closed_at: Option<UnixSeconds>,
    last_occurred_at: Option<UnixSeconds>,
    last_operation_at: UnixSeconds,
    generation: u64
);

impl AccountQuotaLedgerRecord {
    /// Dựng bản ghi từ hàng CSDL đã ánh xạ. Chỉ đến từ CSDL, không
    /// bao giờ nhận từ request; hàm này không kiểm nhất quán —
    /// `AccountQuotaLedger::rehydrate` với hàng rào kỳ vọng độc lập
    /// mới là nơi fail-closed.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) fn from_storage(
        account_id: AccountId,
        policy: AccountQuotaLedgerPolicy,
        phase: QuotaLedgerPhase,
        entries: Vec<QuotaLedgerEntry>,
        markers: Vec<QuotaLedgerMarker>,
        counters: QuotaLedgerCounters,
        created_at: UnixSeconds,
        closed_at: Option<UnixSeconds>,
        last_occurred_at: Option<UnixSeconds>,
        last_operation_at: UnixSeconds,
        generation: u64,
        last_operation: Option<QuotaOperationFingerprint>,
    ) -> Self {
        Self {
            account_id,
            policy,
            phase,
            entries,
            markers,
            counters,
            created_at,
            closed_at,
            last_occurred_at,
            last_operation_at,
            generation,
            last_operation,
        }
    }

    /// Mục còn theo dõi theo thứ tự ghi/chuyển vào.
    #[must_use]
    pub fn entries(&self) -> &[QuotaLedgerEntry] {
        &self.entries
    }

    /// Marker còn theo dõi theo thứ tự ghi.
    #[must_use]
    pub fn markers(&self) -> &[QuotaLedgerMarker] {
        &self.markers
    }

    /// Fingerprint thao tác cuối đã ghi, `None` chỉ ở genesis.
    #[must_use]
    pub fn last_operation(&self) -> Option<&QuotaOperationFingerprint> {
        self.last_operation.as_ref()
    }
}

impl AccountQuotaLedger {
    /// Ảnh chụp bản ghi để tầng gọi ghi CSDL trong cùng giao dịch/CAS
    /// `generation` với aggregate nguồn. Không cache qua request.
    #[must_use]
    pub fn to_record(&self) -> AccountQuotaLedgerRecord {
        AccountQuotaLedgerRecord {
            account_id: self.account_id,
            policy: self.policy,
            phase: self.phase,
            entries: self.entries.clone(),
            markers: self.markers.clone(),
            counters: self.counters,
            created_at: self.created_at,
            closed_at: self.closed_at,
            last_occurred_at: self.last_occurred_at,
            last_operation_at: self.last_operation_at,
            generation: self.generation,
            last_operation: self
                .last_operation
                .as_ref()
                .map(QuotaOperationFingerprint::duplicate),
        }
    }

    /// Dựng lại sổ từ bản ghi với hàng rào kỳ vọng độc lập
    /// (`account_id`, `generation`, chính sách exact) và `now` phía
    /// server, fail-closed mọi bản ghi bất khả thi theo doc module:
    /// duy nhất khóa/marker, trục mục nhất quán, pha x mục, trạng
    /// thái mục còn theo dõi được bộ đếm ghi chống lưng tối thiểu,
    /// marker count/byte khả thi (marker giải phóng space exact mục
    /// `SpaceDeleted` còn theo dõi), fingerprint khả thi (gồm purge
    /// không còn mục/marker hết retention tại `purge_now`) +
    /// `resulting_generation` exact, phương trình bộ đếm/
    /// `generation` exact, mốc không lùi/không sau `now`. Chính sách
    /// chỉ kiểm hợp lệ nội tại: hạ trần không brick, đổi retention
    /// trên fingerprint purge chỉ bất khả thi ngoài cửa sổ khả thi
    /// của chính sổ (doc module; hàng rào kỳ vọng mang chính sách đã
    /// lưu của chính sổ, lỡ đổi ngoài cửa sổ thì revert retention đã
    /// lưu). Rehydrate chỉ chứng minh tính khả thi
    /// của bản ghi, không chứng minh toàn bộ lịch sử — hàng rào
    /// binding + CSDL tầng gọi là chịu lực.
    ///
    /// # Errors
    ///
    /// [`QuotaLedgerError::InvalidPolicy`] chính sách không dương,
    /// [`QuotaLedgerError::SnapshotMismatch`] lệch hàng rào kỳ vọng,
    /// [`QuotaLedgerError::InvalidRecord`] bản ghi bất khả thi; cùng
    /// `public_code` generic.
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) fn rehydrate(
        record: AccountQuotaLedgerRecord,
        expected: ExpectedAccountQuotaLedgerBinding,
        now: UnixSeconds,
    ) -> Result<Self, QuotaLedgerError> {
        record.policy.validate()?;
        expected.policy.validate()?;
        if record.account_id != expected.account_id
            || record.generation != expected.generation
            || record.policy != expected.policy
        {
            return Err(QuotaLedgerError::SnapshotMismatch);
        }
        validate_record(&record, now)?;
        Ok(Self {
            account_id: record.account_id,
            policy: record.policy,
            phase: record.phase,
            entries: record.entries,
            markers: record.markers,
            counters: record.counters,
            created_at: record.created_at,
            closed_at: record.closed_at,
            last_occurred_at: record.last_occurred_at,
            last_operation_at: record.last_operation_at,
            generation: record.generation,
            last_operation: record.last_operation,
        })
    }
}

/// Kiểm khả thi toàn bộ bản ghi khi dựng lại. Mọi lệch là
/// `InvalidRecord` generic duy nhất.
fn validate_record(
    record: &AccountQuotaLedgerRecord,
    now: UnixSeconds,
) -> Result<(), QuotaLedgerError> {
    let invalid = QuotaLedgerError::InvalidRecord;
    let counters = record.counters;
    // Mốc nền và generation: genesis 1, cực đại chỉ tombstone.
    if record.generation == 0
        || (record.generation == u64::MAX && record.phase != QuotaLedgerPhase::Deleted)
        || record.created_at > now
        || record.last_operation_at < record.created_at
        || record.last_operation_at > now
        || record
            .last_occurred_at
            .is_some_and(|at| at < record.created_at || at > record.last_operation_at)
        || record
            .closed_at
            .is_some_and(|at| at < record.created_at || at > record.last_operation_at)
    {
        return Err(invalid);
    }
    // Phương trình bộ đếm/generation exact: lệch +-1 bất kỳ bộ đếm
    // nào phá ít nhất một phương trình.
    let entries_present = i128::from(counters.entries_created)
        + i128::from(counters.entries_transferred_in)
        - i128::from(counters.entries_transferred_out)
        - i128::from(counters.entries_purged);
    let markers_present = i128::from(counters.space_release_writes)
        + i128::from(counters.transfer_writes)
        - i128::from(counters.markers_purged);
    if counters.entries_created as u128
        != counters.reserve_writes as u128 + counters.hold_writes as u128
        || entries_present != record.entries.len() as i128
        || markers_present != record.markers.len() as i128
        || counters.total_writes() != u128::from(record.generation - 1)
        || counters.convert_writes > counters.reserve_writes
        || !within_sum(
            counters.release_writes,
            counters.reserve_writes,
            counters.entries_transferred_in,
        )
        || counters.migration_release_writes > counters.hold_writes
        || !within_sum(
            counters.entries_transferred_out,
            counters.entries_created,
            counters.entries_transferred_in,
        )
        // Chuyển vào/ra chỉ xảy ra trong lần ghi chuyển hạch toán:
        // bộ đếm chuyển dương mà không lần ghi chuyển nào là bất khả
        // thi kể cả marker đã purge hết.
        || ((counters.entries_transferred_in > 0 || counters.entries_transferred_out > 0)
            && counters.transfer_writes == 0)
    {
        return Err(invalid);
    }
    let total_purged = counters.total_purged();
    if (total_purged == 0) != (counters.purge_writes == 0)
        || total_purged < u128::from(counters.purge_writes)
    {
        return Err(invalid);
    }
    // Pha x bộ đếm đóng/xóa và mốc đóng.
    match record.phase {
        QuotaLedgerPhase::Open => {
            if counters.close_writes != 0
                || counters.delete_writes != 0
                || record.closed_at.is_some()
            {
                return Err(invalid);
            }
        }
        QuotaLedgerPhase::Closed => {
            if counters.close_writes != 1
                || counters.delete_writes != 0
                || record.closed_at.is_none()
                || record.last_occurred_at != record.closed_at
            {
                return Err(invalid);
            }
        }
        QuotaLedgerPhase::Deleted => {
            if counters.close_writes != 1
                || counters.delete_writes != 1
                || record.closed_at.is_none()
                || record.last_occurred_at != record.closed_at
                || !record.entries.is_empty()
                || !record.markers.is_empty()
            {
                return Err(invalid);
            }
        }
    }
    if record.phase != QuotaLedgerPhase::Open
        && record.entries.iter().any(|entry| entry.is_active())
    {
        return Err(invalid);
    }
    // Genesis exact hoặc fingerprint thao tác cuối khả thi.
    if record.generation == 1 {
        if record.phase != QuotaLedgerPhase::Open
            || !record.entries.is_empty()
            || !record.markers.is_empty()
            || counters != QuotaLedgerCounters::ZERO
            || record.last_operation.is_some()
            || record.last_occurred_at.is_some()
            || record.last_operation_at != record.created_at
        {
            return Err(invalid);
        }
        return Ok(());
    }
    let last = record.last_operation.as_ref().ok_or(invalid)?;
    if last.resulting_generation() != record.generation {
        return Err(invalid);
    }
    // Mốc sự kiện cuối: thao tác khẳng định nguồn đặt exact, purge/
    // xóa không đổi mốc sự kiện nguồn.
    match last.occurred_at() {
        Some(occurred_at) => {
            if record.last_occurred_at != Some(occurred_at) {
                return Err(invalid);
            }
        }
        None => {
            if record.last_occurred_at.is_none() && counters.close_writes == 0 {
                // Purge/xóa đều sau ít nhất một thao tác nguồn/đóng.
                return Err(invalid);
            }
        }
    }
    validate_entries_and_markers(record)?;
    validate_fingerprint(record, last)
}

/// Duy nhất khóa/marker (tuyến tính qua tập băm), trục mục nhất quán,
/// marker count/byte khả thi, mốc mục/marker không lùi/không sau mốc
/// sự kiện cuối.
fn validate_entries_and_markers(record: &AccountQuotaLedgerRecord) -> Result<(), QuotaLedgerError> {
    let invalid = QuotaLedgerError::InvalidRecord;
    let mut entry_keys: HashSet<Uuid> = HashSet::with_capacity(record.entries.len());
    let mut upload_ids: HashSet<Uuid> = HashSet::new();
    let mut reserve_operation_ids: HashSet<Uuid> = HashSet::new();
    // Mục Used/Released{ItemDeleted|SpaceDeleted} mang chủ tại đặt
    // chỗ khác chủ sổ hoặc đặt chỗ trước genesis chỉ tới sổ này qua
    // chuyển hạch toán vào (đặt chỗ trực tiếp ép chủ sổ + sau
    // genesis, mục Reserved/Released{UploadClosed} kiểm exact ở
    // dưới): số mục như vậy còn theo dõi không vượt tổng
    // entries_transferred_in, kể cả marker chuyển vào đã purge.
    let mut transferred_cover_needed = 0_u64;
    // Đếm trạng thái còn theo dõi cho kiểm bộ đếm ghi chống lưng tối
    // thiểu sau vòng lặp: mỗi mục còn theo dõi tiêu thụ một sự kiện
    // nguồn phân biệt (đặt chỗ/giữ/convert/giải phóng trên sổ này,
    // hoặc một suất entries_transferred_in cho mục đã convert tới
    // qua chuyển chủ), bộ đếm tích lũy không bao giờ giảm nên số còn
    // theo dõi không vượt bộ đếm tương ứng kể cả sau purge/chuyển ra.
    let mut item_tracked = 0_u64;
    let mut migration_tracked = 0_u64;
    let mut reserved_tracked = 0_u64;
    let mut held_tracked = 0_u64;
    let mut converted_tracked = 0_u64;
    let mut released_item_tracked = 0_u64;
    let mut released_migration_tracked = 0_u64;
    // Thống kê cùng một lượt duyệt mục cho kiểm marker ở dưới: mục
    // SpaceDeleted theo space, space còn mục active/Used, mốc muộn
    // nhất theo space (đặt chỗ/giữ/giải phóng, riêng ItemDeleted),
    // tránh quét lồng nhau O(n^2) và duyệt mục lần hai.
    let mut space_deleted: HashMap<Uuid, (u64, u128, UnixSeconds, bool)> = HashMap::new();
    let mut active_spaces: HashSet<Uuid> = HashSet::new();
    let mut used_spaces: HashSet<Uuid> = HashSet::new();
    let mut item_deleted_latest: HashMap<Uuid, UnixSeconds> = HashMap::new();
    let mut released_latest: HashMap<Uuid, UnixSeconds> = HashMap::new();
    let mut reserved_latest: HashMap<Uuid, UnixSeconds> = HashMap::new();
    let mut held_latest: HashMap<Uuid, UnixSeconds> = HashMap::new();
    // Một lần chạy/space + tần suất bắt đầu (CTO-QUOTA-01): hai mục
    // `Held` cùng space, hoặc 4 lần bắt đầu còn theo dõi trong một
    // cửa sổ 30 ngày, đều bất khả thi qua đường live.
    let mut held_spaces: HashSet<Uuid> = HashSet::new();
    let mut migration_held_ats: Vec<UnixSeconds> = Vec::new();
    for entry in &record.entries {
        if !entry_keys.insert(entry.key_uuid()) {
            return Err(invalid);
        }
        // Mốc mục không sau mốc sự kiện cuối: mọi trục thời gian của
        // mục đều <= occurred_at của thao tác ghi nó/chuyển vào, mốc
        // sự kiện cuối đơn điệu từ đó.
        if record
            .last_occurred_at
            .is_none_or(|last| entry.latest_timestamp() > last)
        {
            return Err(invalid);
        }
        let space = entry.space_id().as_uuid();
        if entry.is_active() {
            active_spaces.insert(space);
        }
        if let Some(released_at) = entry.released_at() {
            bump_latest(&mut released_latest, space, released_at);
        }
        match *entry {
            QuotaLedgerEntry::Item { binding, state } => {
                if !upload_ids.insert(binding.upload_id.as_uuid())
                    || !reserve_operation_ids.insert(binding.reserve_operation_id.as_uuid())
                    || validated_bundle_total(&binding) != Some(binding.total)
                    || binding.deadline <= binding.reserved_at
                    || binding.max_evidence_window_secs <= 0
                    || binding.max_evidence_window_secs
                        > crate::cto_policy::SYSTEM_EVIDENCE_WINDOW_SECS
                {
                    return Err(invalid);
                }
                let needs_transfer_cover = matches!(
                    state,
                    QuotaItemEntryState::Used { .. }
                        | QuotaItemEntryState::Released {
                            cause: QuotaReleaseCause::ItemDeleted | QuotaReleaseCause::SpaceDeleted,
                            ..
                        }
                );
                if needs_transfer_cover
                    && (binding.owner_at_reserve != record.account_id
                        || binding.reserved_at < record.created_at)
                {
                    transferred_cover_needed += 1;
                }
                item_tracked += 1;
                bump_latest(&mut reserved_latest, space, binding.reserved_at);
                match state {
                    QuotaItemEntryState::Reserved => reserved_tracked += 1,
                    QuotaItemEntryState::Used { .. } => {
                        converted_tracked += 1;
                        used_spaces.insert(space);
                    }
                    QuotaItemEntryState::Released {
                        cause, released_at, ..
                    } => match cause {
                        QuotaReleaseCause::UploadClosed => released_item_tracked += 1,
                        QuotaReleaseCause::ItemDeleted => {
                            converted_tracked += 1;
                            released_item_tracked += 1;
                            bump_latest(&mut item_deleted_latest, space, released_at);
                        }
                        QuotaReleaseCause::SpaceDeleted => {
                            converted_tracked += 1;
                            let stat =
                                space_deleted
                                    .entry(space)
                                    .or_insert((0, 0, released_at, false));
                            stat.0 += 1;
                            stat.1 += u128::from(binding.total.get());
                            if stat.2 != released_at {
                                stat.3 = true;
                            }
                        }
                        QuotaReleaseCause::MigrationTerminal => {}
                    },
                }
                match state {
                    QuotaItemEntryState::Reserved => {
                        // Mục Reserved không bao giờ chuyển sổ: đặt chỗ
                        // trên chính sổ này sau genesis.
                        if binding.reserved_at < record.created_at
                            || binding.owner_at_reserve != record.account_id
                        {
                            return Err(invalid);
                        }
                    }
                    QuotaItemEntryState::Used { converted_at } => {
                        if converted_at < binding.reserved_at {
                            return Err(invalid);
                        }
                    }
                    QuotaItemEntryState::Released {
                        cause,
                        converted_at,
                        released_at,
                    } => {
                        let matrix_ok = match cause {
                            QuotaReleaseCause::UploadClosed => {
                                converted_at.is_none()
                                    && binding.reserved_at >= record.created_at
                                    && binding.owner_at_reserve == record.account_id
                            }
                            QuotaReleaseCause::ItemDeleted => {
                                // Giải phóng xóa tệp ghi trên chính sổ
                                // này (mục Released không bao giờ
                                // chuyển vào; mục foreign tới qua
                                // chuyển chủ ở trạng thái Used rồi mới
                                // xóa trên sổ này): mốc giải phóng
                                // không trước genesis của sổ, cover
                                // entries_transferred_in không cứu
                                // được mốc trước genesis.
                                converted_at.is_some_and(|at| {
                                    binding.reserved_at <= at && at <= released_at
                                }) && released_at >= record.created_at
                            }
                            QuotaReleaseCause::SpaceDeleted => converted_at
                                .is_some_and(|at| binding.reserved_at <= at && at <= released_at),
                            QuotaReleaseCause::MigrationTerminal => false,
                        };
                        if !matrix_ok || released_at < binding.reserved_at {
                            return Err(invalid);
                        }
                    }
                }
            }
            QuotaLedgerEntry::MigrationCopy {
                from,
                to,
                held_at,
                state,
                ..
            } => {
                // Mục di chuyển không bao giờ chuyển sổ: giữ trên
                // chính sổ này sau genesis.
                if from == to || held_at < record.created_at {
                    return Err(invalid);
                }
                migration_tracked += 1;
                migration_held_ats.push(held_at);
                bump_latest(&mut held_latest, space, held_at);
                match state {
                    QuotaMigrationEntryState::Held => {
                        held_tracked += 1;
                        if !held_spaces.insert(space) {
                            return Err(invalid);
                        }
                    }
                    QuotaMigrationEntryState::Released { .. } => {
                        released_migration_tracked += 1;
                    }
                }
                if let QuotaMigrationEntryState::Released { cause, released_at } = state
                    && (cause != QuotaReleaseCause::MigrationTerminal || released_at < held_at)
                {
                    return Err(invalid);
                }
            }
        }
    }
    if transferred_cover_needed > record.counters.entries_transferred_in {
        return Err(invalid);
    }
    // Tần suất bắt đầu khả thi: sắp xếp `held_at` còn theo dõi, mọi
    // nhóm (trần + 1) lần liên tiếp phải giãn ít nhất cửa sổ 30 ngày
    // (cửa sổ nửa mở: giãn đúng 30 ngày thì lần đầu đã ra khỏi cửa
    // sổ của lần cuối). Sửa `held_at` để mở miễn/trần mới trên bản
    // ghi mang fingerprint giữ exact cũng bị validate_fingerprint
    // chặn (`held_at == occurred_at` của fingerprint).
    migration_held_ats.sort_unstable();
    let max_starts = migration_max_starts();
    if migration_held_ats
        .windows(max_starts + 1)
        .any(|group| migration_start_in_window(group[0], group[max_starts]))
    {
        return Err(invalid);
    }
    // Bộ đếm ghi chống lưng tối thiểu cho trạng thái còn theo dõi:
    // Reserved chỉ sinh từ đặt chỗ trên sổ này (chặn chuyển chủ nên
    // không tới qua chuyển vào), Held/mục di chuyển chỉ từ giữ trên
    // sổ này, mục đã convert từ convert trên sổ này hoặc chuyển vào
    // ở trạng thái Used, Released{UploadClosed|ItemDeleted} từ giải
    // phóng từng mục trên sổ này (mục Released không chuyển vào),
    // Released{MigrationTerminal} từ giải phóng di chuyển trên sổ
    // này, tổng mục Item từ đặt chỗ trên sổ này hoặc chuyển vào.
    // Bù chéo bộ đếm loại khác (vd Used mà convert_writes = 0 bù
    // reserve/purge, hai Reserved mà reserve_writes = 1 bù hold)
    // không cứu được từng bất đẳng thức.
    let counters = record.counters;
    if reserved_tracked > counters.reserve_writes
        || held_tracked > counters.hold_writes
        || !within_sum(
            converted_tracked,
            counters.convert_writes,
            counters.entries_transferred_in,
        )
        || released_item_tracked > counters.release_writes
        || released_migration_tracked > counters.migration_release_writes
        || !within_sum(
            item_tracked,
            counters.reserve_writes,
            counters.entries_transferred_in,
        )
        || migration_tracked > counters.hold_writes
    {
        return Err(invalid);
    }
    let mut release_spaces: HashSet<Uuid> = HashSet::new();
    // Marker chuyển còn theo dõi: duy nhất theo (space, hướng) —
    // chuyển vào/ra lại cùng space bị marker còn theo dõi chặn, chỉ
    // sau purge mới có marker mới — và duy nhất transfer_id. Tổng
    // entry_count marker In/Out còn theo dõi đối chiếu bộ đếm
    // entries_transferred_in/out tích lũy (marker đã purge làm tổng
    // còn theo dõi nhỏ hơn, không bao giờ lớn hơn).
    let mut transfer_keys: HashSet<(Uuid, bool)> = HashSet::new();
    let mut transfer_ids: HashSet<Uuid> = HashSet::new();
    let mut transfer_out_marker_at: HashMap<Uuid, UnixSeconds> = HashMap::new();
    let mut present_release_markers = 0_u64;
    let mut present_transfer_markers = 0_u64;
    let mut transfer_in_marker_entries = 0_u128;
    let mut transfer_out_marker_entries = 0_u128;
    for marker in &record.markers {
        if marker.at() < record.created_at
            || record
                .last_occurred_at
                .is_none_or(|last| marker.at() > last)
        {
            return Err(invalid);
        }
        let space = marker.space_id().as_uuid();
        match *marker {
            QuotaLedgerMarker::SpaceQuotaRelease(marker) => {
                present_release_markers += 1;
                if !release_spaces.insert(space)
                    || (marker.released_entry_count == 0) != (marker.released_bytes == 0)
                {
                    return Err(invalid);
                }
                // Giải phóng space đã chuyển mọi mục Used của space
                // thành Released{SpaceDeleted} và convert mới vào
                // space có marker bị chặn: mục Used cùng space với
                // marker là bất khả thi. Mục ItemDeleted của space
                // giải phóng không sau marker (xóa tệp sau khi space
                // Deleted không còn mục Used để giải phóng; mục
                // Reserved/Held còn lại giải phóng sau marker theo
                // đường upload đóng/di chuyển terminal thì hợp lệ).
                if used_spaces.contains(&space)
                    || item_deleted_latest
                        .get(&space)
                        .is_some_and(|released_at| *released_at > marker.at)
                    // Đặt chỗ/giữ mới sau marker bị chặn: mục của space
                    // đều đặt chỗ/giữ không sau marker (mục còn lại
                    // giải phóng sau marker thì hợp lệ ở trên).
                    || reserved_latest
                        .get(&space)
                        .is_some_and(|reserved_at| *reserved_at > marker.at)
                    || held_latest
                        .get(&space)
                        .is_some_and(|held_at| *held_at > marker.at)
                {
                    return Err(invalid);
                }
                // Marker count/byte bằng exact mục SpaceDeleted còn
                // theo dõi của space: marker và mục của nó cùng mốc
                // giải phóng nên cùng mốc hết retention, purge xóa cả
                // hai trong cùng một lần ghi — còn marker thì mọi mục
                // của nó còn theo dõi, không mục nào rời sổ theo
                // đường khác (mục Released không chuyển sổ, giải
                // phóng lại bị chặn). Marker chế count/byte không mục
                // chống lưng, hay mục đã "purge" riêng lẻ, đều bất
                // khả thi; marker rỗng count/byte 0 exact không mục.
                let (present_count, present_bytes, released_at, mixed_at) = space_deleted
                    .get(&space)
                    .copied()
                    .unwrap_or((0, 0, marker.at, false));
                if mixed_at
                    || released_at != marker.at
                    || present_count != marker.released_entry_count
                    || present_bytes != marker.released_bytes
                {
                    return Err(invalid);
                }
            }
            QuotaLedgerMarker::Transfer(marker) => {
                present_transfer_markers += 1;
                match marker.direction {
                    QuotaTransferDirection::In => {
                        transfer_in_marker_entries += u128::from(marker.entry_count);
                    }
                    QuotaTransferDirection::Out => {
                        transfer_out_marker_entries += u128::from(marker.entry_count);
                        transfer_out_marker_at.insert(space, marker.at);
                    }
                }
                let key = (space, marker.direction == QuotaTransferDirection::Out);
                if !transfer_keys.insert(key)
                    || !transfer_ids.insert(marker.transfer_id.as_uuid())
                    || marker.other_owner == record.account_id
                    || (marker.entry_count == 0) != (marker.bytes == 0)
                {
                    return Err(invalid);
                }
                // Sau chuyển ra không mục active nào của space còn
                // trên sổ này; marker giải phóng cùng space kiểm ở
                // cuối vòng lặp marker.
                if marker.direction == QuotaTransferDirection::Out && active_spaces.contains(&space)
                {
                    return Err(invalid);
                }
            }
        }
    }
    // Count marker còn theo dõi đối chiếu bộ đếm tích lũy: tổng
    // entry_count marker In/Out không vượt entries_transferred_in/
    // out, số marker từng loại không vượt số lần ghi loại đó.
    if transfer_in_marker_entries > u128::from(record.counters.entries_transferred_in)
        || transfer_out_marker_entries > u128::from(record.counters.entries_transferred_out)
        || present_transfer_markers > record.counters.transfer_writes
        || present_release_markers > record.counters.space_release_writes
    {
        return Err(invalid);
    }
    // Mục Released của space không giải phóng sau marker chuyển ra
    // cùng space: mục Used đã chuyển đi, Reserved/Held chặn chuyển,
    // đặt chỗ/giữ mới sau chuyển ra bị marker chặn — tombstone còn
    // theo dõi đều giải phóng trước lần chuyển đó. (Khác marker giải
    // phóng space: Reserved/Held còn lại giải phóng sau marker đó
    // hợp lệ, chỉ Used/ItemDeleted bị kiểm ở trên.)
    if transfer_out_marker_at.iter().any(|(space, marker_at)| {
        released_latest
            .get(space)
            .is_some_and(|released_at| released_at > marker_at)
    }) {
        return Err(invalid);
    }
    // Marker chuyển ra và marker giải phóng cùng space không cùng tồn
    // tại: đường nào trước cũng chặn đường còn lại.
    if transfer_out_marker_at
        .keys()
        .any(|space| release_spaces.contains(space))
    {
        return Err(invalid);
    }
    // Mục SpaceDeleted không marker: marker và mục của nó cùng mốc
    // hết retention nên purge cùng lúc, còn mục thì marker phải còn.
    if space_deleted
        .keys()
        .any(|space| !release_spaces.contains(space))
    {
        return Err(invalid);
    }
    Ok(())
}

/// Fingerprint thao tác cuối khả thi tại trạng thái hiện tại: thao
/// tác cuối chưa bị thao tác nào ghi đè nên dấu vết của nó exact.
fn validate_fingerprint(
    record: &AccountQuotaLedgerRecord,
    last: &QuotaOperationFingerprint,
) -> Result<(), QuotaLedgerError> {
    let invalid = QuotaLedgerError::InvalidRecord;
    let counters = record.counters;
    let open = record.phase == QuotaLedgerPhase::Open;
    match last {
        QuotaOperationFingerprint::Reserve { binding, .. } => {
            if !open
                || counters.reserve_writes == 0
                || !record.entries.iter().any(|entry| {
                    matches!(entry, QuotaLedgerEntry::Item { binding: recorded, state }
                        if recorded == binding
                            && matches!(state, QuotaItemEntryState::Reserved))
                })
            {
                return Err(invalid);
            }
        }
        QuotaOperationFingerprint::Convert {
            owner,
            item_id,
            space_id,
            bytes,
            occurred_at,
            ..
        } => {
            // Trục owner của lần convert gốc luôn owner_at_reserve
            // (mục Reserved chặn chuyển chủ) và bằng chủ sổ mang
            // fingerprint: mục foreign chuyển vào ở trạng thái Used
            // không thể mang fingerprint convert của sổ này.
            if !open
                || counters.convert_writes == 0
                || *owner != record.account_id
                || !record.entries.iter().any(|entry| {
                    matches!(entry, QuotaLedgerEntry::Item { binding, state }
                        if binding.item_id == *item_id
                            && binding.space_id == *space_id
                            && binding.total == *bytes
                            && binding.owner_at_reserve == *owner
                            && matches!(state, QuotaItemEntryState::Used { converted_at }
                                if *converted_at == *occurred_at))
                })
            {
                return Err(invalid);
            }
        }
        QuotaOperationFingerprint::ReleaseItem {
            owner,
            cause,
            occurred_at,
            ..
        } => {
            // ItemDeleted exact đủ trục gắn kết của mục
            // (space_id/added_by như đường giải phóng live): lệch
            // trục mà dựng lại được sẽ làm thử lại sai trục nhận
            // AlreadyApplied qua fingerprint còn đúng trục lại xung
            // đột. UploadClosed không mang hai trục đó.
            let (item_id, bytes, item_deleted_axes) = match *cause {
                VerifiedQuotaReleaseCause::UploadClosed { item_id, bytes } => {
                    (item_id, bytes, None)
                }
                VerifiedQuotaReleaseCause::ItemDeleted {
                    item_id,
                    space_id,
                    added_by,
                    bytes,
                } => (item_id, bytes, Some((space_id, added_by))),
                _ => return Err(invalid),
            };
            if !open
                || counters.release_writes == 0
                || *owner != record.account_id
                || !record.entries.iter().any(|entry| {
                    matches!(entry, QuotaLedgerEntry::Item { binding, state }
                        if binding.item_id == item_id
                            && binding.total == bytes
                            && item_deleted_axes.is_none_or(|(space_id, added_by)| {
                                binding.space_id == space_id && binding.actor == added_by
                            })
                            && matches!(state, QuotaItemEntryState::Released { cause: recorded, released_at, .. }
                                if *recorded == cause.cause() && *released_at == *occurred_at))
                })
            {
                return Err(invalid);
            }
        }
        QuotaOperationFingerprint::HoldMigration {
            owner,
            migration_id,
            space_id,
            from,
            to,
            bytes,
            occurred_at,
            ..
        } => {
            if !open
                || counters.hold_writes == 0
                || *owner != record.account_id
                || !record.entries.iter().any(|entry| {
                    matches!(entry, QuotaLedgerEntry::MigrationCopy {
                        migration_id: id,
                        space_id: recorded_space,
                        from: recorded_from,
                        to: recorded_to,
                        bytes: recorded_bytes,
                        held_at,
                        state,
                    } if *id == *migration_id
                        && *recorded_space == *space_id
                        && *recorded_from == *from
                        && *recorded_to == *to
                        && *recorded_bytes == *bytes
                        && *held_at == *occurred_at
                        && matches!(state, QuotaMigrationEntryState::Held))
                })
            {
                return Err(invalid);
            }
        }
        QuotaOperationFingerprint::ReleaseMigration {
            owner,
            migration_id,
            space_id,
            bytes,
            occurred_at,
            ..
        } => {
            if !open
                || counters.migration_release_writes == 0
                || *owner != record.account_id
                || !record.entries.iter().any(|entry| {
                    matches!(entry, QuotaLedgerEntry::MigrationCopy {
                        migration_id: id,
                        space_id: recorded_space,
                        bytes: recorded_bytes,
                        state,
                        ..
                    } if *id == *migration_id
                        && *recorded_space == *space_id
                        && *recorded_bytes == *bytes
                        && matches!(state, QuotaMigrationEntryState::Released { released_at, .. }
                            if *released_at == *occurred_at))
                })
            {
                return Err(invalid);
            }
        }
        QuotaOperationFingerprint::ReleaseSpace {
            owner,
            space_id,
            occurred_at,
            released_entry_count,
            released_bytes,
            ..
        } => {
            if !open || counters.space_release_writes == 0 || *owner != record.account_id {
                return Err(invalid);
            }
            let marker_exact = record.markers.iter().any(|marker| {
                matches!(marker, QuotaLedgerMarker::SpaceQuotaRelease(m)
                    if m.space_id == *space_id
                        && m.at == *occurred_at
                        && m.released_entry_count == *released_entry_count
                        && m.released_bytes == *released_bytes)
            });
            let (present_count, present_bytes) =
                space_item_totals(&record.entries, *space_id, |state| {
                    matches!(
                        state,
                        QuotaItemEntryState::Released {
                            cause: QuotaReleaseCause::SpaceDeleted,
                            ..
                        }
                    )
                });
            let still_used = record.entries.iter().any(|entry| {
                matches!(entry, QuotaLedgerEntry::Item { binding, state }
                    if binding.space_id == *space_id
                        && matches!(state, QuotaItemEntryState::Used { .. }))
            });
            if !marker_exact
                || still_used
                || present_count != *released_entry_count
                || present_bytes != *released_bytes
            {
                return Err(invalid);
            }
        }
        QuotaOperationFingerprint::Transfer {
            space_id,
            from_owner,
            to_owner,
            transfer_id,
            occurred_at,
            entry_count,
            bytes,
            ..
        } => {
            if !open || counters.transfer_writes == 0 || from_owner == to_owner {
                return Err(invalid);
            }
            let (direction, other_owner) = if *from_owner == record.account_id {
                (QuotaTransferDirection::Out, *to_owner)
            } else if *to_owner == record.account_id {
                (QuotaTransferDirection::In, *from_owner)
            } else {
                return Err(invalid);
            };
            let marker_exact = record.markers.iter().any(|marker| {
                matches!(marker, QuotaLedgerMarker::Transfer(m)
                    if m.space_id == *space_id
                        && m.direction == direction
                        && m.other_owner == other_owner
                        && m.transfer_id == *transfer_id
                        && m.entry_count == *entry_count
                        && m.bytes == *bytes
                        && m.at == *occurred_at)
            });
            if !marker_exact {
                return Err(invalid);
            }
            if direction == QuotaTransferDirection::In {
                // Vừa nhận chuyển: mục Used của space exact count/byte
                // marker, chưa mục nào khác của space trên sổ này.
                let foreign_entry = record.entries.iter().any(|entry| {
                    entry.space_id() == *space_id
                        && !matches!(
                            entry,
                            QuotaLedgerEntry::Item {
                                state: QuotaItemEntryState::Used { .. },
                                ..
                            }
                        )
                });
                let (present_count, present_bytes) =
                    space_item_totals(&record.entries, *space_id, |state| {
                        matches!(state, QuotaItemEntryState::Used { .. })
                    });
                if foreign_entry || present_count != *entry_count || present_bytes != *bytes {
                    return Err(invalid);
                }
            }
        }
        QuotaOperationFingerprint::Purge {
            purge_now,
            count,
            entries_purged,
            markers_purged,
            ..
        } => {
            // Purge khả thi tại mốc của nó theo retention lưu trữ:
            // mốc biên genesis + retention không vượt mốc purge (mục
            // đã purge không trước genesis), và purge là thao tác
            // cuối nên trạng thái hiện tại là trạng thái ngay sau
            // purge đó: không mục/marker nào hết retention tại
            // purge_now còn theo dõi (purge live xóa mọi mục/marker
            // đủ tuổi trong cùng một lần ghi, mục chưa hết retention
            // tại purge_now và mục active còn theo dõi thì hợp lệ).
            // Đổi retention trên fingerprint này chỉ bất khả thi
            // ngoài cửa sổ: tăng quá purge_now - created_at phá mốc
            // biên genesis dưới đây, giảm tới mức mục/marker còn theo
            // dõi hết retention tại purge_now phá kiểm ngay trên;
            // trong cửa sổ dựng lại được (di trú giai đoạn, doc
            // module).
            let retention = record.policy.terminal_retention_seconds;
            let tracked_expired_at_purge = record
                .entries
                .iter()
                .any(|entry| entry_purge_expired(entry, retention, *purge_now))
                || record
                    .markers
                    .iter()
                    .any(|marker| marker_retention_expired(marker, retention, *purge_now));
            let total_purged = counters.total_purged();
            if record.phase == QuotaLedgerPhase::Deleted
                || counters.purge_writes == 0
                || *count == 0
                || u128::from(*count) != u128::from(*entries_purged) + u128::from(*markers_purged)
                || *entries_purged > counters.entries_purged
                || *markers_purged > counters.markers_purged
                || (counters.purge_writes == 1 && u128::from(*count) != total_purged)
                || u128::from(*count) > total_purged - u128::from(counters.purge_writes - 1)
                || *purge_now != record.last_operation_at
                || tracked_expired_at_purge
                || !retention_expired(record.created_at, retention, *purge_now)
            {
                return Err(invalid);
            }
        }
        QuotaOperationFingerprint::Close {
            account_id,
            occurred_at,
            ..
        } => {
            if record.phase != QuotaLedgerPhase::Closed
                || *account_id != record.account_id
                || record.closed_at != Some(*occurred_at)
            {
                return Err(invalid);
            }
        }
        QuotaOperationFingerprint::Delete { occurred_at, .. } => {
            if record.phase != QuotaLedgerPhase::Deleted
                || *occurred_at != record.last_operation_at
                || record.closed_at.is_none_or(|closed| *occurred_at < closed)
            {
                return Err(invalid);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::{DeviceId, UploadId, UploadOperationId};
    use crate::lease::PolicyVersion;
    use crate::quota::upload_admission;
    use crate::sensitive_action::AccountRestriction;
    use crate::space::Epoch;
    use crate::upload::UploadBundle;

    const T0: i64 = 1_700_000_000;

    fn at(offset_secs: i64) -> UnixSeconds {
        UnixSeconds::new(T0 + offset_secs)
    }

    fn id<T>(raw: u128, from: fn(Uuid) -> Option<T>) -> T {
        from(Uuid::from_u128(raw)).unwrap()
    }

    fn owner() -> AccountId {
        id(1, AccountId::from_uuid)
    }
    fn member() -> AccountId {
        id(2, AccountId::from_uuid)
    }
    fn other_owner() -> AccountId {
        id(3, AccountId::from_uuid)
    }
    fn space(raw: u128) -> SpaceId {
        id(100 + raw, SpaceId::from_uuid)
    }
    fn item(raw: u128) -> ItemId {
        id(1000 + raw, ItemId::from_uuid)
    }
    fn destination(raw: u128) -> StorageConnectionId {
        id(500 + raw, StorageConnectionId::from_uuid)
    }
    fn migration(raw: u128) -> SpaceCloudMigrationId {
        id(2000 + raw, SpaceCloudMigrationId::from_uuid)
    }
    fn transfer(raw: u128) -> TransferId {
        id(3000 + raw, TransferId::from_uuid)
    }
    fn op(raw: u128) -> QuotaOperationId {
        id(9000 + raw, QuotaOperationId::from_uuid)
    }

    fn policy(
        max_tracked_entries: usize,
        terminal_retention_seconds: i64,
    ) -> AccountQuotaLedgerPolicy {
        AccountQuotaLedgerPolicy {
            max_tracked_entries,
            terminal_retention_seconds,
        }
    }

    fn new_ledger(account: AccountId) -> AccountQuotaLedger {
        AccountQuotaLedger::create(account, policy(1000, 100), at(0)).unwrap()
    }

    fn binding(
        raw: u128,
        space_raw: u128,
        actor: AccountId,
        owner_at_reserve: AccountId,
        bytes: u64,
        reserved_offset: i64,
        provider_reserved: bool,
    ) -> ExpectedUploadBinding {
        ExpectedUploadBinding {
            space_id: space(space_raw),
            upload_id: id(10_000 + raw, UploadId::from_uuid),
            item_id: item(raw),
            reserve_operation_id: id(20_000 + raw, UploadOperationId::from_uuid),
            actor,
            device_id: id(50, DeviceId::from_uuid),
            owner_at_reserve,
            destination: destination(1),
            epoch: Epoch::INITIAL,
            policy_version: PolicyVersion::new(1),
            bundle: UploadBundle {
                original: Some(ByteCount::new(bytes)),
                optimized: None,
                preview: None,
            },
            total: ByteCount::new(bytes),
            provider_reserved,
            reserved_at: at(reserved_offset),
            deadline: at(reserved_offset + 3600),
            max_evidence_window_secs: 600,
        }
    }

    /// Đặt chỗ mặc định: chủ sổ là `owner()`, đích 1, không đặt chỗ
    /// provider, limit lớn, `now = occurred_at`.
    fn reserve(
        ledger: &mut AccountQuotaLedger,
        raw: u128,
        space_raw: u128,
        actor: AccountId,
        bytes: u64,
        t: i64,
    ) -> Result<QuotaLedgerOutcome, QuotaLedgerError> {
        reserve_full(
            ledger,
            binding(raw, space_raw, actor, ledger.account_id(), bytes, t, false),
            ByteCount::new(1_000_000),
            None,
            op(100 + raw),
            t,
        )
    }

    fn reserve_full(
        ledger: &mut AccountQuotaLedger,
        binding: ExpectedUploadBinding,
        limit: ByteCount,
        provider_available: Option<ByteCount>,
        operation_id: QuotaOperationId,
        t: i64,
    ) -> Result<QuotaLedgerOutcome, QuotaLedgerError> {
        let occurred_at = binding.reserved_at;
        ledger.reserve_item(
            VerifiedQuotaReserveAssertion::from_server_verification(
                binding,
                limit,
                provider_available,
                occurred_at,
            ),
            operation_id,
            at(t),
        )
    }

    fn convert(
        ledger: &mut AccountQuotaLedger,
        raw: u128,
        space_raw: u128,
        bytes: u64,
        t: i64,
    ) -> Result<QuotaLedgerOutcome, QuotaLedgerError> {
        ledger.convert_item_to_used(
            VerifiedQuotaConvertAssertion::from_server_verification(
                ledger.account_id(),
                item(raw),
                space(space_raw),
                ByteCount::new(bytes),
                at(t),
            ),
            op(200 + raw),
            at(t),
        )
    }

    fn release(
        ledger: &mut AccountQuotaLedger,
        cause: VerifiedQuotaReleaseCause,
        operation_raw: u128,
        t: i64,
    ) -> Result<QuotaLedgerOutcome, QuotaLedgerError> {
        ledger.release_item(
            VerifiedQuotaReleaseAssertion::from_server_verification(
                ledger.account_id(),
                cause,
                at(t),
            ),
            op(operation_raw),
            at(t),
        )
    }

    fn release_upload_closed(
        ledger: &mut AccountQuotaLedger,
        raw: u128,
        bytes: u64,
        t: i64,
    ) -> Result<QuotaLedgerOutcome, QuotaLedgerError> {
        release(
            ledger,
            VerifiedQuotaReleaseCause::UploadClosed {
                item_id: item(raw),
                bytes: ByteCount::new(bytes),
            },
            300 + raw,
            t,
        )
    }

    fn release_item_deleted(
        ledger: &mut AccountQuotaLedger,
        raw: u128,
        space_raw: u128,
        actor: AccountId,
        bytes: u64,
        t: i64,
    ) -> Result<QuotaLedgerOutcome, QuotaLedgerError> {
        release(
            ledger,
            VerifiedQuotaReleaseCause::ItemDeleted {
                item_id: item(raw),
                space_id: space(space_raw),
                added_by: actor,
                bytes: ByteCount::new(bytes),
            },
            400 + raw,
            t,
        )
    }

    fn hold(
        ledger: &mut AccountQuotaLedger,
        raw: u128,
        space_raw: u128,
        bytes: u64,
        limit: u64,
        t: i64,
    ) -> Result<QuotaLedgerOutcome, QuotaLedgerError> {
        ledger.hold_migration_copy(
            VerifiedQuotaMigrationHoldAssertion::from_server_verification(
                ledger.account_id(),
                migration(raw),
                space(space_raw),
                destination(1),
                destination(2),
                ByteCount::new(bytes),
                ByteCount::new(limit),
                at(t),
            ),
            op(500 + raw),
            at(t),
        )
    }

    fn release_migration(
        ledger: &mut AccountQuotaLedger,
        raw: u128,
        space_raw: u128,
        bytes: u64,
        t: i64,
    ) -> Result<QuotaLedgerOutcome, QuotaLedgerError> {
        ledger.release_migration_copy(
            VerifiedQuotaReleaseAssertion::from_server_verification(
                ledger.account_id(),
                VerifiedQuotaReleaseCause::MigrationTerminal {
                    migration_id: migration(raw),
                    space_id: space(space_raw),
                    bytes: ByteCount::new(bytes),
                },
                at(t),
            ),
            op(600 + raw),
            at(t),
        )
    }

    fn do_release_space(
        ledger: &mut AccountQuotaLedger,
        space_raw: u128,
        t: i64,
    ) -> Result<QuotaLedgerOutcome, QuotaLedgerError> {
        ledger.release_space(
            VerifiedQuotaReleaseAssertion::from_server_verification(
                ledger.account_id(),
                VerifiedQuotaReleaseCause::SpaceDeleted {
                    space_id: space(space_raw),
                },
                at(t),
            ),
            op(700 + space_raw),
            at(t),
        )
    }

    fn assert_applied(outcome: QuotaLedgerOutcome, effect: QuotaLedgerEffect) {
        assert_eq!(
            outcome,
            QuotaLedgerOutcome::Applied {
                effects: vec![effect]
            }
        );
    }

    fn assert_totals(ledger: &AccountQuotaLedger, used: u128, reserved: u128, held: u128) {
        assert_eq!(
            ledger.totals(),
            QuotaLedgerTotals {
                used_bytes: used,
                reserved_bytes: reserved,
                migration_held_bytes: held,
            }
        );
    }

    #[test]
    fn genesis_empty_open_generation_one_and_policy_must_be_positive() {
        let ledger = new_ledger(owner());
        assert_eq!(ledger.account_id(), owner());
        assert_eq!(ledger.phase(), QuotaLedgerPhase::Open);
        assert_eq!(ledger.generation(), 1);
        assert_eq!(ledger.tracked_count(), 0);
        assert_totals(&ledger, 0, 0, 0);
        assert_eq!(ledger.provider_reserved_bytes(destination(1)), 0);
        assert_eq!(ledger.expected_upload_binding(item(1)), None);
        assert_eq!(ledger.expected_item_binding(item(1)), None);
        assert_eq!(ledger.item_entry_state(item(1)), None);
        assert_eq!(ledger.migration_entry_state(migration(1)), None);
        for bad in [policy(0, 100), policy(10, 0), policy(10, -1)] {
            assert_eq!(
                AccountQuotaLedger::create(owner(), bad, at(0)).err(),
                Some(QuotaLedgerError::InvalidPolicy)
            );
        }
    }

    #[test]
    fn reserve_convert_release_lifecycle_and_totals_exact() {
        let mut ledger = new_ledger(owner());
        assert_applied(
            reserve(&mut ledger, 1, 1, member(), 300, 10).unwrap(),
            QuotaLedgerEffect::QuotaReserved {
                item_id: item(1),
                bytes: ByteCount::new(300),
                provider_reserved: false,
            },
        );
        assert_totals(&ledger, 0, 300, 0);
        assert_eq!(ledger.generation(), 2);
        // Hàng rào lịch sử + phân loại thành viên thêm suy khi truy vấn.
        let expected = ledger.expected_upload_binding(item(1)).unwrap();
        assert_eq!(expected.actor, member());
        assert_eq!(expected.total, ByteCount::new(300));
        assert_eq!(
            ledger
                .expected_item_binding(item(1))
                .unwrap()
                .classification,
            QuotaItemClassification::MemberAdded
        );
        assert_applied(
            convert(&mut ledger, 1, 1, 300, 20).unwrap(),
            QuotaLedgerEffect::QuotaConvertedToUsed {
                item_id: item(1),
                bytes: ByteCount::new(300),
            },
        );
        assert_totals(&ledger, 300, 0, 0);
        assert_applied(
            release_item_deleted(&mut ledger, 1, 1, member(), 300, 30).unwrap(),
            QuotaLedgerEffect::QuotaReleased {
                item_id: item(1),
                bytes: ByteCount::new(300),
                cause: QuotaReleaseCause::ItemDeleted,
            },
        );
        assert_totals(&ledger, 0, 0, 0);
        assert_eq!(ledger.generation(), 4);
        // Hàng rào lịch sử còn truy vấn được ở trạng thái Released.
        assert!(ledger.expected_upload_binding(item(1)).is_some());
        assert!(matches!(
            ledger.item_entry_state(item(1)),
            Some(QuotaItemEntryState::Released {
                cause: QuotaReleaseCause::ItemDeleted,
                ..
            })
        ));
    }

    #[test]
    fn g4_two_threads_share_last_reservation() {
        let ledger = std::sync::Mutex::new(new_ledger(owner()));
        let start = std::sync::Barrier::new(2);
        let run = |id| {
            let request = binding(id, 1, owner(), owner(), 1, 10, false);
            start.wait();
            let mut guard = ledger.lock().unwrap();
            let result = reserve_full(&mut guard, request, ByteCount::new(1), None, op(id), 10);
            (id, result)
        };
        let mut results = std::thread::scope(|scope| {
            let workers = [1, 2].map(|id| scope.spawn(move || run(id)));
            workers.map(|worker| worker.join().unwrap())
        });
        results.sort_by_key(|r| r.1.is_err());
        let [(winner, first), (loser, second)] = results;
        assert_applied(
            first.unwrap(),
            QuotaLedgerEffect::QuotaReserved {
                item_id: item(winner),
                bytes: ByteCount::new(1),
                provider_reserved: false,
            },
        );
        assert_eq!(
            second.err(),
            Some(QuotaLedgerError::AppQuotaExceeded {
                shortfall: ByteCount::new(1)
            })
        );
        let ledger = ledger.into_inner().unwrap();
        assert_eq!(ledger.generation(), 2);
        assert_totals(&ledger, 0, 1, 0);
        assert!(ledger.expected_upload_binding(item(winner)).is_some());
        assert!(ledger.expected_upload_binding(item(loser)).is_none());
    }

    #[test]
    fn g4_last_byte_contenders_in_both_commit_orders() {
        for (winner, loser) in [(1, 2), (2, 1)] {
            let mut ledger = new_ledger(owner());
            let mut attempt = |id| {
                let request = binding(id, 1, owner(), owner(), 1, 10, false);
                let result =
                    reserve_full(&mut ledger, request, ByteCount::new(1), None, op(id), 10);
                let r = ledger.to_record();
                (
                    result,
                    (
                        r.generation,
                        r.entries,
                        r.markers,
                        r.counters,
                        r.phase,
                        r.last_operation,
                        r.last_operation_at,
                        r.last_occurred_at,
                    ),
                )
            };
            let (first, committed) = attempt(winner);
            assert_applied(
                first.unwrap(),
                QuotaLedgerEffect::QuotaReserved {
                    item_id: item(winner),
                    bytes: ByteCount::new(1),
                    provider_reserved: false,
                },
            );
            let (second, after) = attempt(loser);
            assert_eq!(
                second.err(),
                Some(QuotaLedgerError::AppQuotaExceeded {
                    shortfall: ByteCount::new(1)
                })
            );
            assert_eq!(after, committed);
            let (retry, after) = attempt(winner);
            assert_eq!(retry.unwrap(), QuotaLedgerOutcome::AlreadyApplied);
            assert_eq!(after, committed);
            assert_totals(&ledger, 0, 1, 0);
        }
    }

    #[test]
    fn g4_reservation_and_conversion_survive_lost_acknowledgements() {
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, member(), 300, 10).unwrap();
        ledger = rehydrate_record(ledger.to_record()).unwrap();
        assert_eq!(
            reserve(&mut ledger, 1, 1, member(), 300, 10),
            Ok(QuotaLedgerOutcome::AlreadyApplied)
        );
        assert_totals(&ledger, 0, 300, 0);
        assert_eq!(ledger.generation(), 2);
        convert(&mut ledger, 1, 1, 300, 20).unwrap();
        ledger = rehydrate_record(ledger.to_record()).unwrap();
        assert_eq!(
            convert(&mut ledger, 1, 1, 300, 20),
            Ok(QuotaLedgerOutcome::AlreadyApplied)
        );
        assert_eq!(
            reserve_full(
                &mut ledger,
                binding(1, 1, member(), owner(), 300, 10, false),
                ByteCount::ZERO,
                None,
                op(101),
                21
            ),
            Ok(QuotaLedgerOutcome::AlreadyApplied)
        );
        assert_totals(&ledger, 300, 0, 0);
        assert_eq!(ledger.generation(), 3);
    }

    fn contribute(
        ledger: &mut AccountQuotaLedger,
        raw: u128,
        space_raw: u128,
        actor: AccountId,
        bytes: u64,
        limit: u64,
        t: i64,
    ) -> Result<QuotaLedgerOutcome, QuotaLedgerError> {
        let request = binding(raw, space_raw, actor, ledger.account_id(), bytes, t, false);
        reserve_full(
            ledger,
            request,
            ByteCount::new(limit),
            None,
            op(100 + raw),
            t,
        )
    }

    fn over_by(bytes: u64) -> QuotaLedgerError {
        QuotaLedgerError::AppQuotaExceeded {
            shortfall: ByteCount::new(bytes),
        }
    }

    #[test]
    fn g4_member_isolation_rounding_and_retry() {
        let mut l = new_ledger(owner());
        for id in 1..=5 {
            assert!(matches!(
                contribute(&mut l, id, 1, member(), 1, 23, 10),
                Ok(QuotaLedgerOutcome::Applied { .. })
            ));
        }
        l = rehydrate_record(l.to_record()).unwrap();
        assert_eq!(
            contribute(&mut l, 5, 1, member(), 1, 23, 10),
            Ok(QuotaLedgerOutcome::AlreadyApplied)
        );
        assert_eq!(
            contribute(&mut l, 6, 1, member(), 1, 23, 11),
            Err(over_by(1))
        );
        assert!(matches!(
            contribute(&mut l, 7, 1, other_owner(), 5, 23, 11),
            Ok(QuotaLedgerOutcome::Applied { .. })
        ));
        assert!(matches!(
            contribute(&mut l, 8, 2, member(), 5, 23, 11),
            Ok(QuotaLedgerOutcome::Applied { .. })
        ));
        assert!(matches!(
            contribute(&mut l, 9, 1, owner(), 8, 23, 11),
            Ok(QuotaLedgerOutcome::Applied { .. })
        ));
        assert_totals(&l, 0, 23, 0);
    }

    #[test]
    fn g4_member_credit_requires_confirmed_release() {
        for close in [11, 3611] {
            let mut l = new_ledger(owner());
            assert!(matches!(
                contribute(&mut l, 1, 1, member(), 10, 40, 10),
                Ok(QuotaLedgerOutcome::Applied { .. })
            ));
            assert_eq!(
                contribute(&mut l, 2, 1, member(), 1, 40, close),
                Err(over_by(1))
            );
            release_upload_closed(&mut l, 1, 10, close).unwrap();
            assert!(matches!(
                contribute(&mut l, 2, 1, member(), 10, 40, close),
                Ok(QuotaLedgerOutcome::Applied { .. })
            ));
            convert(&mut l, 2, 1, 10, close).unwrap();
            let deletion = close + 86_400;
            assert_eq!(
                contribute(&mut l, 3, 1, member(), 1, 40, deletion - 1),
                Err(over_by(1))
            );
            release_item_deleted(&mut l, 2, 1, member(), 10, deletion).unwrap();
            assert!(matches!(
                contribute(&mut l, 3, 1, member(), 10, 40, deletion),
                Ok(QuotaLedgerOutcome::Applied { .. })
            ));
            assert_totals(&l, 0, 10, 0);
        }
    }

    #[test]
    fn g4_member_transfer_preserves_excess_and_changes_exemption() {
        let mut from = new_ledger(owner());
        let mut to = new_ledger(other_owner());
        assert!(matches!(
            contribute(&mut from, 1, 1, owner(), 12, 40, 10),
            Ok(QuotaLedgerOutcome::Applied { .. })
        ));
        convert(&mut from, 1, 1, 12, 11).unwrap();
        assert!(matches!(
            contribute(&mut from, 2, 1, other_owner(), 10, 40, 12),
            Ok(QuotaLedgerOutcome::Applied { .. })
        ));
        convert(&mut from, 2, 1, 10, 13).unwrap();
        do_transfer(&mut from, &mut to, 1, 1, 900, 14).unwrap();
        to = rehydrate_record(to.to_record()).unwrap();
        assert_eq!(
            contribute(&mut to, 3, 1, owner(), 1, 40, 15),
            Err(over_by(3))
        );
        assert!(matches!(
            contribute(&mut to, 4, 1, other_owner(), 11, 40, 15),
            Ok(QuotaLedgerOutcome::Applied { .. })
        ));
        assert_totals(&to, 22, 11, 0);
    }

    #[test]
    fn g4_member_large_limit() {
        let mut l = new_ledger(owner());
        let cap = u64::MAX / 4;
        assert!(matches!(
            contribute(&mut l, 1, 1, member(), cap, u64::MAX, 10),
            Ok(QuotaLedgerOutcome::Applied { .. })
        ));
        assert_eq!(
            contribute(&mut l, 2, 1, member(), 1, u64::MAX, 11),
            Err(over_by(1))
        );
        assert_eq!(
            contribute(&mut l, 3, 1, member(), u64::MAX, u64::MAX, 11),
            Err(over_by(cap))
        );
    }

    #[test]
    fn g4_member_contenders_share_one_byte() {
        let l = std::sync::Mutex::new(new_ledger(owner()));
        let start = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            let run = |id| {
                start.wait();
                contribute(&mut l.lock().unwrap(), id, 1, member(), 1, 4, 10)
            };
            let workers = [1, 2].map(|id| scope.spawn(move || run(id)));
            let mut results = workers.map(|w| w.join().unwrap());
            results.sort_by_key(Result::is_err);
            assert!(matches!(results[0], Ok(QuotaLedgerOutcome::Applied { .. })));
            assert_eq!(results[1], Err(over_by(1)));
        });
        assert_totals(&l.into_inner().unwrap(), 0, 1, 0);
    }

    #[test]
    fn g4_member_contribution_counts_committed_and_reserved_together() {
        let mut ledger = new_ledger(owner());
        let limit = ByteCount::new(5_368_709_120);
        let half = 671_088_640;
        for id in [1, 2] {
            reserve_full(
                &mut ledger,
                binding(id, 1, member(), owner(), half, 10, false),
                limit,
                None,
                op(100 + id),
                10,
            )
            .unwrap();
            if id == 1 {
                convert(&mut ledger, 1, 1, half, 10).unwrap();
            }
        }
        assert_totals(&ledger, u128::from(half), u128::from(half), 0);
        let before = ledger.to_record();
        let over = reserve_full(
            &mut ledger,
            binding(3, 1, member(), owner(), 1, 11, false),
            limit,
            None,
            op(103),
            11,
        );
        assert_eq!(
            over.err(),
            Some(QuotaLedgerError::AppQuotaExceeded {
                shortfall: ByteCount::new(1)
            })
        );
        assert_eq!(ledger.generation(), before.generation);
        assert_eq!(ledger.to_record().entries, before.entries);
        assert_totals(&ledger, u128::from(half), u128::from(half), 0);
    }

    #[test]
    fn admission_app_limit_boundary_and_already_over_blocks_zero_byte_hold() {
        let mut ledger = new_ledger(owner());
        // Vừa đúng limit qua, vượt 1 byte chặn với shortfall exact.
        let exact = binding(1, 1, owner(), owner(), 1000, 10, false);
        assert!(reserve_full(&mut ledger, exact, ByteCount::new(1000), None, op(1), 10).is_ok());
        let over = binding(2, 1, owner(), owner(), 1, 20, false);
        assert_eq!(
            reserve_full(&mut ledger, over, ByteCount::new(1000), None, op(2), 20).err(),
            Some(QuotaLedgerError::AppQuotaExceeded {
                shortfall: ByteCount::new(1)
            })
        );
        // Đã vượt sẵn (limit hạ xuống): giữ bản sao 0 byte cũng chặn
        // fail-closed theo storage_admission hiện hành.
        assert_eq!(
            hold(&mut ledger, 1, 1, 0, 500, 30).err(),
            Some(QuotaLedgerError::AppQuotaExceeded {
                shortfall: ByteCount::new(500)
            })
        );
        // Convert/giải phóng không bị limit chặn.
        assert!(convert(&mut ledger, 1, 1, 1000, 40).is_ok());
        assert!(release_item_deleted(&mut ledger, 1, 1, owner(), 1000, 50).is_ok());
        assert_totals(&ledger, 0, 0, 0);
    }

    #[test]
    fn admission_provider_limit_independent_and_none_means_no_provider_reservation() {
        let mut ledger = new_ledger(owner());
        // Provider Some vừa đúng: ghi provider_reserved, tính theo đích.
        let first = binding(1, 1, owner(), owner(), 400, 10, true);
        assert_applied(
            reserve_full(
                &mut ledger,
                first,
                ByteCount::new(10_000),
                Some(ByteCount::new(400)),
                op(1),
                10,
            )
            .unwrap(),
            QuotaLedgerEffect::QuotaReserved {
                item_id: item(1),
                bytes: ByteCount::new(400),
                provider_reserved: true,
            },
        );
        assert_eq!(ledger.provider_reserved_bytes(destination(1)), 400);
        assert_eq!(ledger.provider_reserved_bytes(destination(2)), 0);
        // Provider còn 400 trống nhưng đã đặt chỗ 400: đặt thêm 1 chặn
        // riêng giới hạn provider.
        let second = binding(2, 1, owner(), owner(), 1, 20, true);
        assert_eq!(
            reserve_full(
                &mut ledger,
                second,
                ByteCount::new(10_000),
                Some(ByteCount::new(400)),
                op(2),
                20,
            )
            .err(),
            Some(QuotaLedgerError::ProviderCapacityExceeded {
                shortfall: ByteCount::new(1)
            })
        );
        // Provider None: đặt chỗ app-only, không đặt chỗ provider.
        let third = binding(3, 1, owner(), owner(), 500, 30, false);
        assert!(reserve_full(&mut ledger, third, ByteCount::new(10_000), None, op(3), 30).is_ok());
        assert_eq!(ledger.provider_reserved_bytes(destination(1)), 400);
        // Convert giải phóng đặt chỗ provider của mục đó.
        assert!(convert(&mut ledger, 1, 1, 400, 40).is_ok());
        assert_eq!(ledger.provider_reserved_bytes(destination(1)), 0);
        // Cả hai giới hạn cùng chặn: lỗi nội bộ mang cả hai shortfall.
        let fourth = binding(4, 1, owner(), owner(), 100, 50, true);
        assert_eq!(
            reserve_full(
                &mut ledger,
                fourth,
                ByteCount::new(900),
                Some(ByteCount::new(50)),
                op(4),
                50,
            )
            .err(),
            Some(QuotaLedgerError::BothQuotaExceeded {
                app_shortfall: ByteCount::new(100),
                provider_shortfall: ByteCount::new(50),
            })
        );
    }

    #[test]
    fn admission_decision_matches_upload_admission_and_exact_model_at_extremes() {
        // Đối chiếu quyết định/phân loại/shortfall với upload_admission
        // nguyên văn khi tổng vừa miền u64, và với model exact u128 khi
        // tổng vượt u64::MAX.
        let cases: [(u128, u128, u64, u64, Option<u64>, u128); 11] = [
            (0, 0, 0, 0, Some(0), 0),
            (900, 50, 50, 1000, Some(100), 50),
            (900, 50, 51, 1000, Some(100), 50),
            (0, 0, 100, 1000, None, u128::from(u64::MAX)),
            (u128::from(u64::MAX), 0, 0, u64::MAX, Some(u64::MAX), 0),
            (
                u128::from(u64::MAX),
                u128::from(u64::MAX),
                1,
                u64::MAX,
                None,
                0,
            ),
            (u128::from(u64::MAX) + 5, 0, 0, u64::MAX, Some(u64::MAX), 0),
            (0, u128::from(u64::MAX) + 7, 0, u64::MAX, None, 0),
            (0, 0, 10, u64::MAX, Some(u64::MAX), u128::from(u64::MAX) + 3),
            (
                u128::from(u64::MAX) + 1,
                0,
                10,
                100,
                Some(5),
                u128::from(u64::MAX) + 1,
            ),
            // Security PoC: provider_reserved vượt u64 nhưng dung
            // lượng provider Unknown và quota ứng dụng vừa: không
            // panic, quyết định theo model exact (không shortfall).
            (0, 0, 10, u64::MAX, None, u128::from(u64::MAX) + 3),
        ];
        for (used, reserved, additional, limit, provider_available, provider_reserved) in cases {
            let error = admission_error(
                used,
                reserved,
                ByteCount::new(additional),
                ByteCount::new(limit),
                provider_available.map(ByteCount::new),
                provider_reserved,
            );
            // Model exact độc lập.
            let app_shortfall = (used + reserved + u128::from(additional))
                .checked_sub(u128::from(limit))
                .filter(|s| *s > 0)
                .map(clamped_byte_count);
            let provider_shortfall = provider_available.and_then(|available| {
                (provider_reserved + u128::from(additional))
                    .checked_sub(u128::from(available))
                    .filter(|s| *s > 0)
                    .map(clamped_byte_count)
            });
            let expected = match (app_shortfall, provider_shortfall) {
                (None, None) => None,
                (Some(shortfall), None) => Some(QuotaLedgerError::AppQuotaExceeded { shortfall }),
                (None, Some(shortfall)) => {
                    Some(QuotaLedgerError::ProviderCapacityExceeded { shortfall })
                }
                (Some(app_shortfall), Some(provider_shortfall)) => {
                    Some(QuotaLedgerError::BothQuotaExceeded {
                        app_shortfall,
                        provider_shortfall,
                    })
                }
            };
            assert_eq!(error, expected, "used={used} reserved={reserved}");
            // Khi mọi tổng vừa u64, quyết định trùng upload_admission.
            if used <= u128::from(u64::MAX)
                && reserved <= u128::from(u64::MAX)
                && provider_reserved <= u128::from(u64::MAX)
            {
                let direct = upload_admission(
                    clamped_byte_count(used),
                    clamped_byte_count(reserved),
                    ByteCount::new(additional),
                    ByteCount::new(limit),
                    provider_available.map(ByteCount::new),
                    clamped_byte_count(provider_reserved),
                );
                assert_eq!(
                    error.is_none(),
                    matches!(
                        direct,
                        UploadAdmission::Allowed { .. }
                            | UploadAdmission::AllowedProviderCapacityUnknown { .. }
                    )
                );
            }
        }
    }

    #[test]
    fn release_cause_state_matrix_and_double_release_pairs() {
        // Reserved: ItemDeleted sai ma trận, UploadClosed đúng; sau đó
        // mọi đường giải phóng/convert khác đều xung đột hoặc sai
        // trạng thái, tổng không đổi.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        assert_eq!(
            release_item_deleted(&mut ledger, 1, 1, owner(), 100, 20).err(),
            Some(QuotaLedgerError::InvalidState)
        );
        release_upload_closed(&mut ledger, 1, 100, 20).unwrap();
        assert_totals(&ledger, 0, 0, 0);
        assert_eq!(
            release_item_deleted(&mut ledger, 1, 1, owner(), 100, 30).err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        assert_eq!(
            convert(&mut ledger, 1, 1, 100, 30).err(),
            Some(QuotaLedgerError::InvalidState)
        );
        // Thử lại exact UploadClosed (occurred_at gốc) là AlreadyApplied.
        assert_eq!(
            ledger
                .release_item(
                    VerifiedQuotaReleaseAssertion::from_server_verification(
                        owner(),
                        VerifiedQuotaReleaseCause::UploadClosed {
                            item_id: item(1),
                            bytes: ByteCount::new(100),
                        },
                        at(20),
                    ),
                    op(301),
                    at(30),
                )
                .unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );

        // Used: UploadClosed sai ma trận, ItemDeleted đúng; giải phóng
        // đôi mọi cặp đường còn lại xung đột, convert thử lại exact
        // vẫn AlreadyApplied vì đã convert thật.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut ledger, 1, 1, 100, 20).unwrap();
        assert_eq!(
            release_upload_closed(&mut ledger, 1, 100, 30).err(),
            Some(QuotaLedgerError::InvalidState)
        );
        release_item_deleted(&mut ledger, 1, 1, owner(), 100, 30).unwrap();
        assert_eq!(
            release_upload_closed(&mut ledger, 1, 100, 40).err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        assert_eq!(
            ledger
                .convert_item_to_used(
                    VerifiedQuotaConvertAssertion::from_server_verification(
                        owner(),
                        item(1),
                        space(1),
                        ByteCount::new(100),
                        at(20),
                    ),
                    op(201),
                    at(40),
                )
                .unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        assert_totals(&ledger, 0, 0, 0);

        // SpaceDeleted rồi ItemDeleted/UploadClosed: xung đột.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut ledger, 1, 1, 100, 20).unwrap();
        do_release_space(&mut ledger, 1, 30).unwrap();
        assert_eq!(
            release_item_deleted(&mut ledger, 1, 1, owner(), 100, 40).err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        assert_eq!(
            release_upload_closed(&mut ledger, 1, 100, 40).err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        assert_totals(&ledger, 0, 0, 0);

        // Nguyên nhân trình sai đường bị từ chối gắn kết.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut ledger, 1, 1, 100, 20).unwrap();
        assert_eq!(
            release(
                &mut ledger,
                VerifiedQuotaReleaseCause::SpaceDeleted { space_id: space(1) },
                999,
                30,
            )
            .err(),
            Some(QuotaLedgerError::AssertionMismatch)
        );
        assert_eq!(
            ledger
                .release_migration_copy(
                    VerifiedQuotaReleaseAssertion::from_server_verification(
                        owner(),
                        VerifiedQuotaReleaseCause::UploadClosed {
                            item_id: item(1),
                            bytes: ByteCount::new(100),
                        },
                        at(30),
                    ),
                    op(998),
                    at(30),
                )
                .err(),
            Some(QuotaLedgerError::AssertionMismatch)
        );
        assert_totals(&ledger, 100, 0, 0);
    }

    #[test]
    fn reserve_binding_mismatches_are_generic_and_do_not_mutate() {
        let mut ledger = new_ledger(owner());
        // Chủ tại đặt chỗ khác chủ sổ.
        let wrong_owner = binding(1, 1, owner(), member(), 100, 10, false);
        assert_eq!(
            reserve_full(
                &mut ledger,
                wrong_owner,
                ByteCount::new(1000),
                None,
                op(1),
                10
            )
            .err(),
            Some(QuotaLedgerError::AssertionMismatch)
        );
        // Bundle chỉ preview / đối tượng 0 / tổng lệch bundle.
        let mut preview_only = binding(2, 1, owner(), owner(), 100, 10, false);
        preview_only.bundle = UploadBundle {
            original: None,
            optimized: None,
            preview: Some(ByteCount::new(100)),
        };
        assert_eq!(
            reserve_full(
                &mut ledger,
                preview_only,
                ByteCount::new(1000),
                None,
                op(2),
                10
            )
            .err(),
            Some(QuotaLedgerError::AssertionMismatch)
        );
        let mut zero_object = binding(3, 1, owner(), owner(), 100, 10, false);
        zero_object.bundle.preview = Some(ByteCount::ZERO);
        assert_eq!(
            reserve_full(
                &mut ledger,
                zero_object,
                ByteCount::new(1000),
                None,
                op(3),
                10
            )
            .err(),
            Some(QuotaLedgerError::AssertionMismatch)
        );
        let mut total_mismatch = binding(4, 1, owner(), owner(), 100, 10, false);
        total_mismatch.total = ByteCount::new(99);
        assert_eq!(
            reserve_full(
                &mut ledger,
                total_mismatch,
                ByteCount::new(1000),
                None,
                op(4),
                10
            )
            .err(),
            Some(QuotaLedgerError::AssertionMismatch)
        );
        // Deadline không sau đặt chỗ, trần cửa sổ không dương,
        // provider_reserved lệch suy ra, reserved_at lệch occurred_at.
        let mut bad_deadline = binding(5, 1, owner(), owner(), 100, 10, false);
        bad_deadline.deadline = bad_deadline.reserved_at;
        assert_eq!(
            reserve_full(
                &mut ledger,
                bad_deadline,
                ByteCount::new(1000),
                None,
                op(5),
                10
            )
            .err(),
            Some(QuotaLedgerError::AssertionMismatch)
        );
        let mut bad_window = binding(6, 1, owner(), owner(), 100, 10, false);
        bad_window.max_evidence_window_secs = 0;
        assert_eq!(
            reserve_full(
                &mut ledger,
                bad_window,
                ByteCount::new(1000),
                None,
                op(6),
                10
            )
            .err(),
            Some(QuotaLedgerError::AssertionMismatch)
        );
        let provider_mismatch = binding(7, 1, owner(), owner(), 100, 10, true);
        assert_eq!(
            reserve_full(
                &mut ledger,
                provider_mismatch,
                ByteCount::new(1000),
                None,
                op(7),
                10
            )
            .err(),
            Some(QuotaLedgerError::AssertionMismatch)
        );
        let occurred_mismatch = binding(8, 1, owner(), owner(), 100, 10, false);
        assert_eq!(
            ledger
                .reserve_item(
                    VerifiedQuotaReserveAssertion::from_server_verification(
                        occurred_mismatch,
                        ByteCount::new(1000),
                        None,
                        at(11),
                    ),
                    op(8),
                    at(11),
                )
                .err(),
            Some(QuotaLedgerError::AssertionMismatch)
        );
        assert_eq!(ledger.generation(), 1);
        assert_totals(&ledger, 0, 0, 0);
        // Upload/thao tác đặt chỗ trùng mục khác là xung đột.
        reserve(&mut ledger, 10, 1, owner(), 100, 20).unwrap();
        let mut duplicate_upload = binding(11, 1, owner(), owner(), 100, 30, false);
        duplicate_upload.upload_id = id(10_010, UploadId::from_uuid);
        assert_eq!(
            reserve_full(
                &mut ledger,
                duplicate_upload,
                ByteCount::new(1000),
                None,
                op(11),
                30
            )
            .err(),
            Some(QuotaLedgerError::OperationConflict)
        );
    }

    #[test]
    fn clock_monotonic_and_occurred_at_binding() {
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 100).unwrap();
        // now lùi so mốc thao tác cuối: kể cả thử lại exact.
        let retry = binding(1, 1, owner(), owner(), 100, 100, false);
        assert_eq!(
            reserve_full(&mut ledger, retry, ByteCount::new(1000), None, op(101), 50).err(),
            Some(QuotaLedgerError::ClockRollback)
        );
        // occurred_at sau now và occurred_at lùi so sự kiện cuối.
        assert_eq!(
            ledger
                .convert_item_to_used(
                    VerifiedQuotaConvertAssertion::from_server_verification(
                        owner(),
                        item(1),
                        space(1),
                        ByteCount::new(100),
                        at(200),
                    ),
                    op(201),
                    at(150),
                )
                .err(),
            Some(QuotaLedgerError::AssertionMismatch)
        );
        assert_eq!(
            ledger
                .convert_item_to_used(
                    VerifiedQuotaConvertAssertion::from_server_verification(
                        owner(),
                        item(1),
                        space(1),
                        ByteCount::new(100),
                        at(90),
                    ),
                    op(201),
                    at(150),
                )
                .err(),
            Some(QuotaLedgerError::AssertionMismatch)
        );
        assert!(convert(&mut ledger, 1, 1, 100, 150).is_ok());
    }

    #[test]
    fn release_space_releases_only_used_of_that_space_and_writes_marker() {
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut ledger, 1, 1, 100, 20).unwrap();
        reserve(&mut ledger, 2, 1, member(), 200, 30).unwrap();
        convert(&mut ledger, 2, 1, 200, 40).unwrap();
        // Mục Reserved của space và bản sao giữ không bị đụng.
        reserve(&mut ledger, 3, 1, owner(), 50, 50).unwrap();
        hold(&mut ledger, 1, 1, 70, 10_000, 60).unwrap();
        // Space khác giữ nguyên.
        reserve(&mut ledger, 4, 2, owner(), 90, 70).unwrap();
        convert(&mut ledger, 4, 2, 90, 80).unwrap();
        assert_totals(&ledger, 390, 50, 70);
        assert_applied(
            do_release_space(&mut ledger, 1, 90).unwrap(),
            QuotaLedgerEffect::SpaceQuotaReleased {
                space_id: space(1),
                entry_count: 2,
                bytes: 300,
            },
        );
        assert_totals(&ledger, 90, 50, 70);
        // Thử lại exact theo marker; mốc khác xung đột; đặt chỗ mới
        // vào space đã giải phóng là hồi sinh, xung đột.
        assert_eq!(
            do_release_space(&mut ledger, 1, 90).unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        assert_eq!(
            ledger
                .release_space(
                    VerifiedQuotaReleaseAssertion::from_server_verification(
                        owner(),
                        VerifiedQuotaReleaseCause::SpaceDeleted { space_id: space(1) },
                        at(95),
                    ),
                    op(701),
                    at(95),
                )
                .err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        assert_eq!(
            reserve(&mut ledger, 5, 1, owner(), 10, 100).err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        // Reserved/Held còn lại giải phóng sau theo đường riêng.
        release_upload_closed(&mut ledger, 3, 50, 110).unwrap();
        release_migration(&mut ledger, 1, 1, 70, 120).unwrap();
        assert_totals(&ledger, 90, 0, 0);
        // Space rỗng vẫn ghi marker Applied.
        assert_applied(
            do_release_space(&mut ledger, 9, 130).unwrap(),
            QuotaLedgerEffect::SpaceQuotaReleased {
                space_id: space(9),
                entry_count: 0,
                bytes: 0,
            },
        );
        assert_eq!(
            do_release_space(&mut ledger, 9, 130).unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
    }

    fn do_transfer(
        from: &mut AccountQuotaLedger,
        to: &mut AccountQuotaLedger,
        space_raw: u128,
        transfer_raw: u128,
        operation_raw: u128,
        t: i64,
    ) -> Result<(QuotaLedgerOutcome, QuotaLedgerOutcome), QuotaLedgerError> {
        let from_owner = from.account_id();
        let to_owner = to.account_id();
        AccountQuotaLedger::transfer_space_accounting(
            from,
            to,
            VerifiedQuotaTransferAssertion::from_server_verification(
                space(space_raw),
                from_owner,
                to_owner,
                transfer(transfer_raw),
                at(t),
            ),
            op(operation_raw),
            at(t),
        )
    }

    #[test]
    fn transfer_moves_used_keeps_tombstone_and_reclassifies() {
        let mut from = new_ledger(owner());
        let mut to = new_ledger(other_owner());
        // Chủ cũ thêm 100, chủ mới (lúc đó là thành viên) thêm 200,
        // một mục đã giải phóng ở lại tombstone.
        reserve(&mut from, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut from, 1, 1, 100, 20).unwrap();
        reserve(&mut from, 2, 1, other_owner(), 200, 30).unwrap();
        convert(&mut from, 2, 1, 200, 40).unwrap();
        reserve(&mut from, 3, 1, owner(), 50, 50).unwrap();
        convert(&mut from, 3, 1, 50, 60).unwrap();
        release_item_deleted(&mut from, 3, 1, owner(), 50, 70).unwrap();
        let from_generation = from.generation();
        let to_generation = to.generation();
        let (out, inbound) = do_transfer(&mut from, &mut to, 1, 1, 800, 80).unwrap();
        assert_applied(
            out,
            QuotaLedgerEffect::QuotaTransferredOut {
                space_id: space(1),
                entry_count: 2,
                bytes: 300,
            },
        );
        assert_applied(
            inbound,
            QuotaLedgerEffect::QuotaTransferredIn {
                space_id: space(1),
                entry_count: 2,
                bytes: 300,
            },
        );
        assert_eq!(from.generation(), from_generation + 1);
        assert_eq!(to.generation(), to_generation + 1);
        assert_totals(&from, 0, 0, 0);
        assert_totals(&to, 300, 0, 0);
        // Tombstone Released ở lại sổ cũ, mục Used sang sổ mới trục
        // lịch sử giữ nguyên, phân loại suy lại theo chủ mới.
        assert!(from.expected_upload_binding(item(3)).is_some());
        assert_eq!(from.expected_upload_binding(item(1)), None);
        assert_eq!(
            to.expected_upload_binding(item(1))
                .unwrap()
                .owner_at_reserve,
            owner()
        );
        assert_eq!(
            to.expected_item_binding(item(1)).unwrap().classification,
            QuotaItemClassification::MemberAdded
        );
        assert_eq!(
            to.expected_item_binding(item(2)).unwrap().classification,
            QuotaItemClassification::OwnerAdded
        );
        // Thử lại exact cả hai phía AlreadyApplied, không tăng generation.
        let (out, inbound) = AccountQuotaLedger::transfer_space_accounting(
            &mut from,
            &mut to,
            VerifiedQuotaTransferAssertion::from_server_verification(
                space(1),
                owner(),
                other_owner(),
                transfer(1),
                at(80),
            ),
            op(800),
            at(90),
        )
        .unwrap();
        assert_eq!(out, QuotaLedgerOutcome::AlreadyApplied);
        assert_eq!(inbound, QuotaLedgerOutcome::AlreadyApplied);
        assert_eq!(from.generation(), from_generation + 1);
        // Giải phóng mục đã chuyển chủ chỉ trên sổ chủ hiện tại với
        // khẳng định mang chủ hiện tại.
        assert_eq!(
            release_item_deleted(&mut from, 1, 1, owner(), 100, 100).err(),
            Some(QuotaLedgerError::AssertionMismatch)
        );
        assert_eq!(
            to.release_item(
                VerifiedQuotaReleaseAssertion::from_server_verification(
                    owner(),
                    VerifiedQuotaReleaseCause::ItemDeleted {
                        item_id: item(1),
                        space_id: space(1),
                        added_by: owner(),
                        bytes: ByteCount::new(100),
                    },
                    at(100),
                ),
                op(401),
                at(100),
            )
            .err(),
            Some(QuotaLedgerError::AssertionMismatch)
        );
        release_item_deleted(&mut to, 1, 1, owner(), 100, 100).unwrap();
        assert_totals(&to, 200, 0, 0);
        // Chuyển ngược về sổ cũ còn tombstone/marker: xung đột
        // fail-closed, không hồi sinh hạch toán cũ.
        assert_eq!(
            do_transfer(&mut to, &mut from, 1, 2, 801, 110).err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        // Đặt chỗ mới vào space đã chuyển ra khỏi sổ cũ: xung đột.
        assert_eq!(
            reserve(&mut from, 9, 1, owner(), 10, 120).err(),
            Some(QuotaLedgerError::OperationConflict)
        );
    }

    #[test]
    fn transfer_rejections_and_empty_space_and_over_limit_receive() {
        // Còn Reserved của space: từ chối, không mutate hai phía.
        let mut from = new_ledger(owner());
        let mut to = new_ledger(other_owner());
        reserve(&mut from, 1, 1, owner(), 100, 10).unwrap();
        assert_eq!(
            do_transfer(&mut from, &mut to, 1, 1, 800, 20).err(),
            Some(QuotaLedgerError::InvalidState)
        );
        assert_totals(&from, 0, 100, 0);
        assert_totals(&to, 0, 0, 0);
        // Còn MigrationHeld của space: từ chối.
        release_upload_closed(&mut from, 1, 100, 30).unwrap();
        hold(&mut from, 1, 1, 100, 10_000, 40).unwrap();
        assert_eq!(
            do_transfer(&mut from, &mut to, 1, 1, 800, 50).err(),
            Some(QuotaLedgerError::InvalidState)
        );
        release_migration(&mut from, 1, 1, 100, 60).unwrap();
        // Space rỗng (chỉ tombstone) chuyển được, marker cả hai phía.
        let (out, inbound) = do_transfer(&mut from, &mut to, 1, 1, 800, 70).unwrap();
        assert_applied(
            out,
            QuotaLedgerEffect::QuotaTransferredOut {
                space_id: space(1),
                entry_count: 0,
                bytes: 0,
            },
        );
        assert_applied(
            inbound,
            QuotaLedgerEffect::QuotaTransferredIn {
                space_id: space(1),
                entry_count: 0,
                bytes: 0,
            },
        );
        // Chuyển lại cùng space transfer khác: đích đã có marker.
        assert_eq!(
            do_transfer(&mut from, &mut to, 1, 2, 801, 80).err(),
            Some(QuotaLedgerError::OperationConflict)
        );

        // Hai sổ cùng tài khoản: từ chối gắn kết.
        let mut same_a = new_ledger(owner());
        let mut same_b = new_ledger(owner());
        assert_eq!(
            do_transfer(&mut same_a, &mut same_b, 1, 1, 800, 10).err(),
            Some(QuotaLedgerError::AssertionMismatch)
        );

        // Nhận vượt limit vẫn nhận: phía nhận đã đầy quota ứng dụng,
        // chuyển vào không xét limit/trần.
        let mut from = new_ledger(owner());
        let mut to = AccountQuotaLedger::create(other_owner(), policy(1, 100), at(0)).unwrap();
        reserve(&mut from, 1, 1, owner(), 5000, 10).unwrap();
        convert(&mut from, 1, 1, 5000, 20).unwrap();
        reserve(&mut from, 2, 1, owner(), 5000, 30).unwrap();
        convert(&mut from, 2, 1, 5000, 40).unwrap();
        // Sổ nhận đầy trần 1 mục và đã dùng 900.
        let full = binding(50, 2, other_owner(), other_owner(), 900, 10, false);
        reserve_full(&mut to, full, ByteCount::new(1000), None, op(50), 10).unwrap();
        convert(&mut to, 50, 2, 900, 20).unwrap();
        let (out, inbound) = do_transfer(&mut from, &mut to, 1, 1, 800, 50).unwrap();
        assert!(matches!(out, QuotaLedgerOutcome::Applied { .. }));
        assert!(matches!(inbound, QuotaLedgerOutcome::Applied { .. }));
        assert_totals(&to, 10_900, 0, 0);
        assert!(to.tracked_count() > 1);
    }

    #[test]
    fn migration_hold_exempt_within_ttl_and_releases_only_at_terminal() {
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 600, 10).unwrap();
        convert(&mut ledger, 1, 1, 600, 20).unwrap();
        // Giữ bản sao 400 không tính trùng trong TTL: used 600 <= limit.
        assert_applied(
            hold(&mut ledger, 1, 1, 400, 1000, 30).unwrap(),
            QuotaLedgerEffect::MigrationQuotaHeld {
                migration_id: migration(1),
                bytes: ByteCount::new(400),
            },
        );
        assert_totals(&ledger, 600, 0, 400);
        // Bản sao còn TTL không chặn upload: 600 + 401 mới vượt limit.
        let blocked = binding(2, 1, owner(), owner(), 401, 40, false);
        assert_eq!(
            reserve_full(&mut ledger, blocked, ByteCount::new(1000), None, op(2), 40).err(),
            Some(QuotaLedgerError::AppQuotaExceeded {
                shortfall: ByteCount::new(1)
            })
        );
        // Giữ thứ hai cùng space khi bản đầu còn Held: một lần chạy.
        assert_eq!(
            hold(&mut ledger, 2, 1, 1, 1000, 40).err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        assert_eq!(
            ledger
                .hold_migration_copy(
                    VerifiedQuotaMigrationHoldAssertion::from_server_verification(
                        owner(),
                        migration(3),
                        space(1),
                        destination(1),
                        destination(1),
                        ByteCount::new(0),
                        ByteCount::new(1000),
                        at(40),
                    ),
                    op(503),
                    at(40),
                )
                .err(),
            Some(QuotaLedgerError::AssertionMismatch)
        );
        // Commit chưa terminal không giải phóng: không đường nào khác
        // ngoài release terminal, totals giữ nguyên tới lúc đó.
        assert_totals(&ledger, 600, 0, 400);
        // Terminal hướng thành công (dọn nguồn) giải phóng đúng một lần.
        assert_applied(
            release_migration(&mut ledger, 1, 1, 400, 50).unwrap(),
            QuotaLedgerEffect::MigrationQuotaReleased {
                migration_id: migration(1),
                bytes: ByteCount::new(400),
            },
        );
        assert_totals(&ledger, 600, 0, 0);
        assert_eq!(
            ledger
                .release_migration_copy(
                    VerifiedQuotaReleaseAssertion::from_server_verification(
                        owner(),
                        VerifiedQuotaReleaseCause::MigrationTerminal {
                            migration_id: migration(1),
                            space_id: space(1),
                            bytes: ByteCount::new(400),
                        },
                        at(50),
                    ),
                    op(601),
                    at(60),
                )
                .unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        // Terminal hướng thất bại/hủy (dọn đích) cùng một đường.
        hold(&mut ledger, 2, 1, 400, 1000, 70).unwrap();
        release_migration(&mut ledger, 2, 1, 400, 80).unwrap();
        assert_totals(&ledger, 600, 0, 0);
        // total_bytes = 0 vẫn ghi mục, giải phóng được.
        hold(&mut ledger, 3, 1, 0, 1000, 90).unwrap();
        assert_eq!(
            ledger.migration_entry_state(migration(3)),
            Some(QuotaMigrationEntryState::Held)
        );
        assert_totals(&ledger, 600, 0, 0);
        release_migration(&mut ledger, 3, 1, 0, 100).unwrap();
        // Giải phóng sai byte/không tồn tại cùng generic. Lần bắt đầu
        // thứ tư giãn qua cửa sổ tần suất 30 ngày.
        let t4 = 110 + crate::cto_policy::MIGRATION_START_WINDOW_SECS;
        hold(&mut ledger, 4, 1, 10, 1000, t4).unwrap();
        assert_eq!(
            release_migration(&mut ledger, 4, 1, 11, t4 + 10).err(),
            Some(QuotaLedgerError::AssertionMismatch)
        );
        assert_eq!(
            release_migration(&mut ledger, 99, 1, 10, t4 + 10).err(),
            Some(QuotaLedgerError::AssertionMismatch)
        );
    }

    /// CTO-QUOTA-01: giữ bản sao khi used+reserved đúng limit qua dù
    /// total lớn; committed limit+1 chặn fail-closed shortfall exact,
    /// kể cả cực trị u128 kẹp shortfall.
    #[test]
    fn migration_hold_admission_at_limit_and_over_limit_exact_shortfall() {
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 600, 10).unwrap();
        convert(&mut ledger, 1, 1, 600, 20).unwrap();
        reserve(&mut ledger, 2, 1, owner(), 400, 25).unwrap();
        // used+reserved == limit, total u64::MAX vẫn qua (miễn trùng).
        hold(&mut ledger, 1, 1, u64::MAX, 1000, 30).unwrap();
        assert_totals(&ledger, 600, 400, u128::from(u64::MAX));
        assert_eq!(ledger.totals_at(at(30)).migration_held_bytes, 0);
        // committed == limit+1 (limit hạ 999): giữ space khác chặn.
        assert_eq!(
            hold(&mut ledger, 2, 2, 1, 999, 40).err(),
            Some(QuotaLedgerError::AppQuotaExceeded {
                shortfall: ByteCount::new(1)
            })
        );
        // Cực trị: committed vượt u64::MAX, shortfall kẹp MAX.
        let expiry = 30 + crate::cto_policy::MIGRATION_COPY_EXEMPTION_TTL_SECS;
        assert_eq!(
            ledger
                .hold_migration_copy(
                    VerifiedQuotaMigrationHoldAssertion::from_server_verification(
                        owner(),
                        migration(2),
                        space(2),
                        destination(1),
                        destination(2),
                        ByteCount::new(1),
                        ByteCount::ZERO,
                        at(expiry),
                    ),
                    op(502),
                    at(expiry),
                )
                .err(),
            Some(QuotaLedgerError::AppQuotaExceeded {
                shortfall: ByteCount::new(u64::MAX)
            })
        );
    }

    /// Biên TTL miễn trừ tại reserve: held_at+TTL-1 còn miễn,
    /// +TTL và +TTL+1 tính lại; totals thô giữ nguyên cho audit.
    #[test]
    fn migration_exemption_ttl_boundary_at_reserve() {
        let ttl = crate::cto_policy::MIGRATION_COPY_EXEMPTION_TTL_SECS;
        assert_eq!(ttl, 604_800);
        for (offset, exempt) in [(ttl - 1, true), (ttl, false), (ttl + 1, false)] {
            let mut ledger = new_ledger(owner());
            reserve(&mut ledger, 1, 1, owner(), 600, 10).unwrap();
            convert(&mut ledger, 1, 1, 600, 20).unwrap();
            hold(&mut ledger, 1, 1, 400, 1000, 30).unwrap();
            let now = 30 + offset;
            assert_eq!(ledger.totals().migration_held_bytes, 400);
            assert_eq!(
                ledger.totals_at(at(now)).migration_held_bytes,
                if exempt { 0 } else { 400 },
                "offset={offset}"
            );
            let result = reserve_full(
                &mut ledger,
                binding(2, 1, owner(), owner(), 400, now, false),
                ByteCount::new(1000),
                None,
                op(2),
                now,
            );
            if exempt {
                result.unwrap();
            } else {
                assert_eq!(
                    result.err(),
                    Some(QuotaLedgerError::AppQuotaExceeded {
                        shortfall: ByteCount::new(400)
                    }),
                    "offset={offset}"
                );
            }
        }
    }

    /// Một lần chạy/space kể cả hết TTL; thử lại exact sau hết hạn
    /// không tái miễn; giải phóng sau hết hạn qua.
    #[test]
    fn migration_one_run_per_space_retry_no_reexempt_release_after_expiry() {
        let ttl = crate::cto_policy::MIGRATION_COPY_EXEMPTION_TTL_SECS;
        let mut ledger = new_ledger(owner());
        hold(&mut ledger, 1, 1, 400, 1000, 30).unwrap();
        // Còn TTL: giữ thứ hai cùng space chặn.
        assert_eq!(
            hold(&mut ledger, 2, 1, 1, 1000, 40).err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        let expiry = 30 + ttl;
        // Hết TTL còn Held: vẫn chặn giữ thứ hai cùng space.
        assert_eq!(
            hold(&mut ledger, 2, 1, 1, 100_000, expiry).err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        // Thử lại exact sau hết hạn: AlreadyApplied, không tái miễn
        // (totals_at vẫn tính 400), không đổi generation.
        let generation = ledger.generation();
        assert_eq!(
            ledger
                .hold_migration_copy(
                    VerifiedQuotaMigrationHoldAssertion::from_server_verification(
                        owner(),
                        migration(1),
                        space(1),
                        destination(1),
                        destination(2),
                        ByteCount::new(400),
                        ByteCount::new(1000),
                        at(30),
                    ),
                    op(599),
                    at(expiry),
                )
                .unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        assert_eq!(ledger.generation(), generation);
        assert_eq!(ledger.totals_at(at(expiry)).migration_held_bytes, 400);
        // Giải phóng sau hết hạn qua; sau đó giữ lại cùng space được.
        release_migration(&mut ledger, 1, 1, 400, expiry + 10).unwrap();
        assert_eq!(ledger.totals_at(at(expiry + 10)).migration_held_bytes, 0);
        hold(&mut ledger, 2, 1, 10, 1000, expiry + 20).unwrap();
    }

    /// Tần suất 3 lần bắt đầu/30 ngày: lần 4 trong cửa sổ chặn kể cả
    /// các lần trước đã Released; đúng mốc lần đầu + 30 ngày thì qua
    /// (cửa sổ nửa mở), một giây trước vẫn chặn.
    #[test]
    fn migration_start_rate_limit_three_per_thirty_days_boundary() {
        let window = crate::cto_policy::MIGRATION_START_WINDOW_SECS;
        assert_eq!(window, 2_592_000);
        let mut ledger = new_ledger(owner());
        for raw in 1..=3_u128 {
            let t = 10 * i64::try_from(raw).unwrap();
            hold(&mut ledger, raw, raw, 10, 100_000, t).unwrap();
            release_migration(&mut ledger, raw, raw, 10, t + 1).unwrap();
        }
        // Lần 4 trong cửa sổ: chặn dù 3 lần trước đã Released.
        let fourth = 10 + window - 1;
        assert_eq!(
            hold(&mut ledger, 4, 4, 10, 100_000, fourth).err(),
            Some(QuotaLedgerError::MigrationStartRateLimited)
        );
        assert_eq!(
            QuotaLedgerError::MigrationStartRateLimited.public_code(),
            "quota.ledger_not_available"
        );
        // Đúng lần đầu + 30 ngày: lần đầu ra khỏi cửa sổ nửa mở.
        hold(&mut ledger, 4, 4, 10, 100_000, 10 + window).unwrap();
    }

    /// Security PoC: retention ngắn (100 giây) không được purge lịch
    /// sử bắt đầu di chuyển trước khi cửa sổ tần suất 30 ngày đóng —
    /// nếu không, release + purge + hold lại lách trần 3/30 ngày.
    /// Mục di chuyển chỉ purge khi cả retention lẫn `held_at + 30
    /// ngày` đã qua; bản ghi sau purge một phần vẫn rehydrate được.
    #[test]
    fn security_poc_purge_cannot_erase_migration_start_history_within_30d() {
        let window = crate::cto_policy::MIGRATION_START_WINDOW_SECS;
        let mut ledger = new_ledger(owner());
        for raw in 1..=3_u128 {
            let t = 10 * i64::try_from(raw).unwrap();
            hold(&mut ledger, raw, raw, 10, 100_000, t).unwrap();
            release_migration(&mut ledger, raw, raw, 10, t + 1).unwrap();
        }
        // Retention 100 giây đã hết từ lâu tại 200, nhưng cả ba lần
        // bắt đầu còn trong cửa sổ 30 ngày: purge không xóa được mục
        // nào và lần bắt đầu thứ tư vẫn bị chặn tần suất.
        assert_eq!(
            ledger.purge_terminal(op(900), at(200)).unwrap(),
            QuotaLedgerOutcome::NoChange
        );
        assert_eq!(ledger.tracked_count(), 3);
        assert_eq!(
            hold(&mut ledger, 4, 4, 10, 100_000, 201).err(),
            Some(QuotaLedgerError::MigrationStartRateLimited)
        );
        // Đúng mốc lần đầu + 30 ngày: chỉ mục đầu đủ tuổi purge
        // (hai mục sau còn trong cửa sổ), bản ghi rehydrate được và
        // lần bắt đầu mới qua vì lần đầu đã ra khỏi cửa sổ nửa mở.
        let boundary = 10 + window;
        assert!(matches!(
            ledger.purge_terminal(op(901), at(boundary)).unwrap(),
            QuotaLedgerOutcome::Applied { .. }
        ));
        assert_eq!(ledger.tracked_count(), 2);
        let record = ledger.to_record();
        let expected = expected_for(&record);
        let mut ledger = AccountQuotaLedger::rehydrate(record, expected, at(boundary)).unwrap();
        hold(&mut ledger, 4, 4, 10, 100_000, boundary).unwrap();
    }

    /// Rehydrate: sửa held_at trên bản ghi mang fingerprint giữ exact
    /// bị chặn (không mở miễn mới); hai Held cùng space bất khả thi.
    #[test]
    fn rehydrate_tampered_held_at_and_two_held_same_space_rejected() {
        let mut ledger = new_ledger(owner());
        hold(&mut ledger, 1, 1, 400, 1000, 30).unwrap();
        let mut record = ledger.to_record();
        if let QuotaLedgerEntry::MigrationCopy { held_at, .. } = &mut record.entries[0] {
            *held_at = at(31);
        }
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
        // Hai Held cùng space: dựng từ hai space rồi sửa space mục
        // thứ hai thành space đầu (fingerprint giữ mục thứ hai cũng
        // lệch, và kiểm một-lần-chạy chặn độc lập).
        let mut ledger = new_ledger(owner());
        hold(&mut ledger, 1, 1, 10, 100_000, 10).unwrap();
        hold(&mut ledger, 2, 2, 10, 100_000, 20).unwrap();
        let mut record = ledger.to_record();
        if let QuotaLedgerEntry::MigrationCopy { space_id, .. } = &mut record.entries[1] {
            *space_id = space(1);
        }
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
    }

    #[test]
    fn idempotency_every_operation_exact_retry_and_conflicts() {
        let mut ledger = new_ledger(owner());
        // Reserve thử lại exact không xét lại admission (limit hạ).
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        let retry_binding = binding(1, 1, owner(), owner(), 100, 10, false);
        assert_eq!(
            reserve_full(
                &mut ledger,
                retry_binding,
                ByteCount::ZERO,
                None,
                op(101),
                20
            )
            .unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        // Cùng khóa khác trục: xung đột, kể cả provider_reserved suy ra
        // khác (Some thay None).
        let different = binding(1, 1, owner(), owner(), 101, 10, false);
        assert_eq!(
            reserve_full(
                &mut ledger,
                different,
                ByteCount::new(1000),
                None,
                op(101),
                20
            )
            .err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        let provider_different = binding(1, 1, owner(), owner(), 100, 10, true);
        assert_eq!(
            reserve_full(
                &mut ledger,
                provider_different,
                ByteCount::new(1000),
                Some(ByteCount::new(1000)),
                op(101),
                20,
            )
            .err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        // Chen thao tác khác giữa rồi thử lại convert/release/hold:
        // dấu vết mục vẫn nhận diện.
        convert(&mut ledger, 1, 1, 100, 30).unwrap();
        reserve(&mut ledger, 2, 1, owner(), 50, 40).unwrap();
        assert_eq!(
            ledger
                .convert_item_to_used(
                    VerifiedQuotaConvertAssertion::from_server_verification(
                        owner(),
                        item(1),
                        space(1),
                        ByteCount::new(100),
                        at(30),
                    ),
                    op(201),
                    at(50),
                )
                .unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        hold(&mut ledger, 1, 1, 10, 100_000, 60).unwrap();
        assert_eq!(
            ledger
                .hold_migration_copy(
                    VerifiedQuotaMigrationHoldAssertion::from_server_verification(
                        owner(),
                        migration(1),
                        space(1),
                        destination(1),
                        destination(2),
                        ByteCount::new(10),
                        ByteCount::ZERO,
                        at(60),
                    ),
                    op(501),
                    at(70),
                )
                .unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        assert_eq!(
            hold(&mut ledger, 1, 1, 11, 100_000, 70).err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        release_migration(&mut ledger, 1, 1, 10, 80).unwrap();
        reserve(&mut ledger, 3, 2, owner(), 10, 90).unwrap();
        assert_eq!(
            ledger
                .release_migration_copy(
                    VerifiedQuotaReleaseAssertion::from_server_verification(
                        owner(),
                        VerifiedQuotaReleaseCause::MigrationTerminal {
                            migration_id: migration(1),
                            space_id: space(1),
                            bytes: ByteCount::new(10),
                        },
                        at(80),
                    ),
                    op(601),
                    at(100),
                )
                .unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        release_item_deleted(&mut ledger, 1, 1, owner(), 100, 110).unwrap();
        assert_eq!(
            ledger
                .release_item(
                    VerifiedQuotaReleaseAssertion::from_server_verification(
                        owner(),
                        VerifiedQuotaReleaseCause::ItemDeleted {
                            item_id: item(1),
                            space_id: space(1),
                            added_by: owner(),
                            bytes: ByteCount::new(100),
                        },
                        at(110),
                    ),
                    op(401),
                    at(120),
                )
                .unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        // Đặt chỗ lại item đã Released: xung đột chống hồi sinh.
        let resurrect = binding(1, 1, owner(), owner(), 100, 130, false);
        assert_eq!(
            reserve_full(
                &mut ledger,
                resurrect,
                ByteCount::new(1000),
                None,
                op(999),
                130
            )
            .err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        // Cùng operation_id thao tác cuối khác ý định: xung đột khóa.
        let generation = ledger.generation();
        assert_eq!(
            ledger
                .convert_item_to_used(
                    VerifiedQuotaConvertAssertion::from_server_verification(
                        owner(),
                        item(2),
                        space(1),
                        ByteCount::new(50),
                        at(140),
                    ),
                    op(401),
                    at(140),
                )
                .err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        assert_eq!(ledger.generation(), generation);
    }

    #[test]
    fn contract_a_b_a_after_purge_relies_on_caller_dedupe() {
        // Sau purge, dấu vết mục biến mất khỏi domain: đặt chỗ lại
        // cùng item_id không còn bị domain chặn. Hợp đồng tầng gọi:
        // khử trùng lặp vĩnh viễn (account_id, operation UUID) +
        // item_id/migration_id toàn cục phải chặn A-B-A trước khi
        // mint khẳng định; test này ghi rõ biên đó, không trình bày
        // domain tự chặn được.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        release_upload_closed(&mut ledger, 1, 100, 20).unwrap();
        let purged = ledger.purge_terminal(op(900), at(120)).unwrap();
        assert_applied(purged, QuotaLedgerEffect::QuotaEntriesPurged { count: 1 });
        assert_eq!(ledger.expected_upload_binding(item(1)), None);
        let again = binding(1, 1, owner(), owner(), 100, 130, false);
        assert!(matches!(
            reserve_full(&mut ledger, again, ByteCount::new(1000), None, op(901), 130).unwrap(),
            QuotaLedgerOutcome::Applied { .. }
        ));
    }

    #[test]
    fn cap_blocks_only_reserve_and_hold() {
        let mut ledger = AccountQuotaLedger::create(owner(), policy(2, 100), at(0)).unwrap();
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        reserve(&mut ledger, 2, 1, owner(), 100, 20).unwrap();
        // Đầy trần: reserve/hold mới chặn fail-closed.
        assert_eq!(
            reserve(&mut ledger, 3, 1, owner(), 1, 30).err(),
            Some(QuotaLedgerError::LedgerFull)
        );
        assert_eq!(
            hold(&mut ledger, 1, 1, 0, 100_000, 30).err(),
            Some(QuotaLedgerError::LedgerFull)
        );
        // Convert/release không bị trần chặn.
        convert(&mut ledger, 1, 1, 100, 40).unwrap();
        release_item_deleted(&mut ledger, 1, 1, owner(), 100, 50).unwrap();
        release_upload_closed(&mut ledger, 2, 100, 60).unwrap();
        // Purge không bị trần chặn, giải phóng chỗ.
        assert_applied(
            ledger.purge_terminal(op(900), at(200)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 2 },
        );
        reserve(&mut ledger, 3, 1, owner(), 1, 210).unwrap();
        release_upload_closed(&mut ledger, 3, 1, 220).unwrap();
        // Đóng sổ đầy mục Released vẫn được (trần không chặn đóng).
        ledger
            .close(
                VerifiedQuotaCloseAssertion::from_server_verification(owner(), at(230)),
                op(950),
                at(230),
            )
            .unwrap();
        assert_eq!(ledger.phase(), QuotaLedgerPhase::Closed);
    }

    #[test]
    fn purge_boundary_overflow_nochange_id_reuse_and_retry() {
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        release_upload_closed(&mut ledger, 1, 100, 20).unwrap();
        do_release_space(&mut ledger, 9, 30).unwrap();
        // Retention 100: mục hết hạn tại 120, marker tại 130.
        let generation = ledger.generation();
        assert_eq!(
            ledger.purge_terminal(op(900), at(119)).unwrap(),
            QuotaLedgerOutcome::NoChange
        );
        assert_eq!(ledger.generation(), generation);
        // NoChange không tiêu hao định danh: dùng lại op(900) purge
        // đúng biên giây 120 xóa mục, marker chưa đủ tuổi giữ lại.
        assert_applied(
            ledger.purge_terminal(op(900), at(120)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 1 },
        );
        assert_eq!(ledger.tracked_count(), 1);
        // Thử lại exact purge thao tác cuối: now khác vẫn AlreadyApplied.
        assert_eq!(
            ledger.purge_terminal(op(900), at(125)).unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        assert_applied(
            ledger.purge_terminal(op(901), at(130)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 1 },
        );
        assert_eq!(ledger.tracked_count(), 0);

        // Tràn cộng retention: giữ lại, NoChange.
        let mut ledger =
            AccountQuotaLedger::create(owner(), policy(10, 100), UnixSeconds::new(i64::MAX - 1000))
                .unwrap();
        let mut huge_binding = binding(1, 1, owner(), owner(), 100, 0, false);
        huge_binding.reserved_at = UnixSeconds::new(i64::MAX - 50);
        huge_binding.deadline = UnixSeconds::new(i64::MAX - 10);
        ledger
            .reserve_item(
                VerifiedQuotaReserveAssertion::from_server_verification(
                    huge_binding,
                    ByteCount::new(1000),
                    None,
                    UnixSeconds::new(i64::MAX - 50),
                ),
                op(1),
                UnixSeconds::new(i64::MAX - 50),
            )
            .unwrap();
        ledger
            .release_item(
                VerifiedQuotaReleaseAssertion::from_server_verification(
                    owner(),
                    VerifiedQuotaReleaseCause::UploadClosed {
                        item_id: item(1),
                        bytes: ByteCount::new(100),
                    },
                    UnixSeconds::new(i64::MAX - 40),
                ),
                op(2),
                UnixSeconds::new(i64::MAX - 40),
            )
            .unwrap();
        assert_eq!(
            ledger
                .purge_terminal(op(3), UnixSeconds::new(i64::MAX))
                .unwrap(),
            QuotaLedgerOutcome::NoChange
        );
        assert_eq!(ledger.tracked_count(), 1);
    }

    #[test]
    fn close_requires_no_obligations_and_deleted_is_terminal() {
        // Đóng còn nghĩa vụ từng loại bị từ chối.
        for setup in 0..3 {
            let mut ledger = new_ledger(owner());
            match setup {
                0 => {
                    reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
                }
                1 => {
                    reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
                    convert(&mut ledger, 1, 1, 100, 20).unwrap();
                }
                _ => {
                    hold(&mut ledger, 1, 1, 100, 100_000, 10).unwrap();
                }
            }
            assert_eq!(
                ledger
                    .close(
                        VerifiedQuotaCloseAssertion::from_server_verification(owner(), at(30)),
                        op(950),
                        at(30),
                    )
                    .err(),
                Some(QuotaLedgerError::InvalidState),
                "setup={setup}"
            );
            assert_eq!(ledger.phase(), QuotaLedgerPhase::Open);
        }
        // Xóa từ Open bị từ chối; đóng sai tài khoản lệch gắn kết.
        let mut ledger = new_ledger(owner());
        assert_eq!(
            ledger.delete(op(960), at(10)).err(),
            Some(QuotaLedgerError::InvalidState)
        );
        assert_eq!(
            ledger
                .close(
                    VerifiedQuotaCloseAssertion::from_server_verification(member(), at(10)),
                    op(950),
                    at(10),
                )
                .err(),
            Some(QuotaLedgerError::AssertionMismatch)
        );
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        release_upload_closed(&mut ledger, 1, 100, 20).unwrap();
        assert_applied(
            ledger
                .close(
                    VerifiedQuotaCloseAssertion::from_server_verification(owner(), at(30)),
                    op(950),
                    at(30),
                )
                .unwrap(),
            QuotaLedgerEffect::QuotaLedgerClosed,
        );
        // Closed: thử lại exact close/release còn dấu vết
        // AlreadyApplied, mutation mới bị từ chối, purge chạy được.
        assert_eq!(
            ledger
                .close(
                    VerifiedQuotaCloseAssertion::from_server_verification(owner(), at(30)),
                    op(951),
                    at(40),
                )
                .unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        assert_eq!(
            ledger
                .release_item(
                    VerifiedQuotaReleaseAssertion::from_server_verification(
                        owner(),
                        VerifiedQuotaReleaseCause::UploadClosed {
                            item_id: item(1),
                            bytes: ByteCount::new(100),
                        },
                        at(20),
                    ),
                    op(301),
                    at(40),
                )
                .unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        assert_eq!(
            reserve(&mut ledger, 2, 1, owner(), 1, 40).err(),
            Some(QuotaLedgerError::InvalidPhase)
        );
        assert_eq!(
            hold(&mut ledger, 1, 1, 0, 100_000, 40).err(),
            Some(QuotaLedgerError::InvalidPhase)
        );
        // Xóa khi chưa purge rỗng bị từ chối; purge ở Closed rồi xóa.
        assert_eq!(
            ledger.delete(op(960), at(50)).err(),
            Some(QuotaLedgerError::InvalidState)
        );
        assert_applied(
            ledger.purge_terminal(op(900), at(120)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 1 },
        );
        assert_applied(
            ledger.delete(op(960), at(130)).unwrap(),
            QuotaLedgerEffect::QuotaLedgerDeleted,
        );
        assert_eq!(ledger.phase(), QuotaLedgerPhase::Deleted);
        // Deleted: mọi mutation fail-closed kể cả thử lại exact thao
        // tác cuối (xóa/purge/đóng) và đặt chỗ mới.
        assert_eq!(
            ledger.delete(op(960), at(140)).err(),
            Some(QuotaLedgerError::InvalidPhase)
        );
        assert_eq!(
            ledger.purge_terminal(op(900), at(140)).err(),
            Some(QuotaLedgerError::InvalidPhase)
        );
        assert_eq!(
            ledger
                .close(
                    VerifiedQuotaCloseAssertion::from_server_verification(owner(), at(30)),
                    op(950),
                    at(140),
                )
                .err(),
            Some(QuotaLedgerError::InvalidPhase)
        );
        assert_eq!(
            reserve(&mut ledger, 3, 1, owner(), 1, 140).err(),
            Some(QuotaLedgerError::InvalidPhase)
        );
    }

    #[test]
    fn public_code_three_codes_and_debug_redacted() {
        assert_eq!(
            QuotaLedgerError::InvalidState.public_code(),
            "quota.ledger_not_available"
        );
        assert_eq!(
            QuotaLedgerError::AssertionMismatch.public_code(),
            "quota.ledger_not_available"
        );
        assert_eq!(
            QuotaLedgerError::AppQuotaExceeded {
                shortfall: ByteCount::new(1)
            }
            .public_code(),
            "quota.app_quota_exceeded"
        );
        assert_eq!(
            QuotaLedgerError::BothQuotaExceeded {
                app_shortfall: ByteCount::new(1),
                provider_shortfall: ByteCount::new(2),
            }
            .public_code(),
            "quota.app_quota_exceeded"
        );
        assert_eq!(
            QuotaLedgerError::ProviderCapacityExceeded {
                shortfall: ByteCount::new(1)
            }
            .public_code(),
            "quota.provider_capacity_exceeded"
        );

        let mut ledger = new_ledger(owner());
        reserve_full(
            &mut ledger,
            binding(1, 1, member(), owner(), 123_456_789, 10, false),
            ByteCount::new(u64::MAX),
            None,
            op(101),
            10,
        )
        .unwrap();
        let record = ledger.to_record();
        let rendered = format!(
            "{ledger:?} {record:?} {:?} {:?} {:?} {:?} {:?}",
            ledger.totals(),
            record.entries()[0],
            QuotaLedgerEffect::QuotaReserved {
                item_id: item(1),
                bytes: ByteCount::new(123_456_789),
                provider_reserved: false,
            },
            QuotaLedgerError::AppQuotaExceeded {
                shortfall: ByteCount::new(123_456_789)
            },
            record.last_operation().unwrap(),
        );
        assert!(!rendered.contains("123456789"), "{rendered}");
        assert!(
            !rendered.contains(&item(1).as_uuid().to_string()),
            "{rendered}"
        );
        assert!(
            !rendered.contains(&owner().as_uuid().to_string()),
            "{rendered}"
        );
        assert!(rendered.contains("AccountQuotaLedger"));
        assert!(rendered.contains("generation"));
    }

    /// Sổ phức hợp cho rehydrate: mục Used + Released + Held + marker
    /// giải phóng space, thao tác cuối hold.
    fn complex_ledger() -> AccountQuotaLedger {
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut ledger, 1, 1, 100, 20).unwrap();
        reserve(&mut ledger, 2, 2, member(), 200, 30).unwrap();
        convert(&mut ledger, 2, 2, 200, 40).unwrap();
        do_release_space(&mut ledger, 2, 50).unwrap();
        hold(&mut ledger, 1, 1, 70, 100_000, 60).unwrap();
        ledger
    }

    fn expected_for(record: &AccountQuotaLedgerRecord) -> ExpectedAccountQuotaLedgerBinding {
        ExpectedAccountQuotaLedgerBinding {
            account_id: record.account_id,
            generation: record.generation,
            policy: record.policy,
        }
    }

    fn rehydrate_record(
        record: AccountQuotaLedgerRecord,
    ) -> Result<AccountQuotaLedger, QuotaLedgerError> {
        let expected = expected_for(&record);
        AccountQuotaLedger::rehydrate(record, expected, at(1000))
    }

    /// PoC Security Bug Hunter (trần cửa sổ bằng chứng upload):
    /// `binding.max_evidence_window_secs` lưu trong sổ quota là
    /// bản sao trần `UploadPolicy` nên phải thuộc `1..=900`
    /// (`SYSTEM_EVIDENCE_WINDOW_SECS`) ở ghi mới lẫn rehydrate,
    /// như `upload` rehydrate đã ép; 901/`i64::MAX` không được
    /// đặt chỗ quota hay dựng lại sổ, không mutate.
    #[test]
    fn poc_reserve_and_rehydrate_reject_evidence_window_over_900() {
        // Đúng trần 900 qua; thử lại exact cùng binding là
        // AlreadyApplied, mutate trần lên 901 cùng operation là
        // xung đột, không mutate.
        let mut ledger = new_ledger(owner());
        let mut at_cap = binding(1, 1, owner(), owner(), 100, 10, false);
        at_cap.max_evidence_window_secs = 900;
        reserve_full(
            &mut ledger,
            at_cap,
            ByteCount::new(1_000_000),
            None,
            op(101),
            10,
        )
        .unwrap();
        let generation = ledger.generation();
        assert_eq!(
            reserve_full(
                &mut ledger,
                at_cap,
                ByteCount::new(1_000_000),
                None,
                op(101),
                10,
            ),
            Ok(QuotaLedgerOutcome::AlreadyApplied)
        );
        let mut over_cap_retry = at_cap;
        over_cap_retry.max_evidence_window_secs = 901;
        assert_eq!(
            reserve_full(
                &mut ledger,
                over_cap_retry,
                ByteCount::new(1_000_000),
                None,
                op(101),
                10,
            )
            .err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        assert_eq!(ledger.generation(), generation);

        // Ghi mới vượt trần (901, cực trị) bị từ chối generic,
        // không mutate/không đặt chỗ.
        for (raw, cap) in [(2, 901), (3, i64::MAX)] {
            let mut fresh = new_ledger(owner());
            let mut bad = binding(raw, 1, owner(), owner(), 100, 10, false);
            bad.max_evidence_window_secs = cap;
            assert_eq!(
                reserve_full(
                    &mut fresh,
                    bad,
                    ByteCount::new(1_000_000),
                    None,
                    op(100 + raw),
                    10,
                )
                .err(),
                Some(QuotaLedgerError::AssertionMismatch),
                "cap={cap}"
            );
            assert_eq!(fresh.generation(), 1);
            assert_totals(&fresh, 0, 0, 0);
        }

        // Rehydrate: record đúng trần dựng lại được; sửa cả entry
        // lẫn fingerprint lên 901 (chỉ trục trần sai) là
        // InvalidRecord.
        let record = ledger.to_record();
        assert!(rehydrate_record(record).is_ok());
        let mut record = ledger.to_record();
        for entry in &mut record.entries {
            if let QuotaLedgerEntry::Item { binding, .. } = entry {
                binding.max_evidence_window_secs = 901;
            }
        }
        if let Some(QuotaOperationFingerprint::Reserve { binding, .. }) = &mut record.last_operation
        {
            binding.max_evidence_window_secs = 901;
        }
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
    }

    /// QA bổ sung trần binding 900: 899 qua; 0/âm/`i64::MIN` ghi
    /// mới bị từ chối không mutate; rehydrate lệch trần chỉ một
    /// phía (entry hoặc fingerprint) cũng `InvalidRecord`.
    #[test]
    fn qa_binding_cap_899_nonpositive_and_one_sided_rehydrate() {
        let mut ledger = new_ledger(owner());
        let mut under_cap = binding(1, 1, owner(), owner(), 100, 10, false);
        under_cap.max_evidence_window_secs = 899;
        reserve_full(
            &mut ledger,
            under_cap,
            ByteCount::new(1_000_000),
            None,
            op(101),
            10,
        )
        .unwrap();
        assert!(rehydrate_record(ledger.to_record()).is_ok());

        for (raw, cap) in [(2, 0), (3, -1), (4, i64::MIN)] {
            let mut fresh = new_ledger(owner());
            let mut bad = binding(raw, 1, owner(), owner(), 100, 10, false);
            bad.max_evidence_window_secs = cap;
            assert_eq!(
                reserve_full(
                    &mut fresh,
                    bad,
                    ByteCount::new(1_000_000),
                    None,
                    op(100 + raw),
                    10,
                )
                .err(),
                Some(QuotaLedgerError::AssertionMismatch),
                "cap={cap}"
            );
            assert_eq!(fresh.generation(), 1);
            assert_totals(&fresh, 0, 0, 0);
        }

        // Chỉ entry lên 901 (fingerprint giữ 899): InvalidRecord.
        let mut record = ledger.to_record();
        for entry in &mut record.entries {
            if let QuotaLedgerEntry::Item { binding, .. } = entry {
                binding.max_evidence_window_secs = 901;
            }
        }
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
        // Chỉ fingerprint lên 901 (entry giữ 899): InvalidRecord.
        let mut record = ledger.to_record();
        if let Some(QuotaOperationFingerprint::Reserve { binding, .. }) = &mut record.last_operation
        {
            binding.max_evidence_window_secs = 901;
        }
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
    }

    #[test]
    fn rehydrate_round_trip_and_binding_mismatch() {
        let ledger = complex_ledger();
        let record = ledger.to_record();
        let expected = expected_for(&record);
        let rebuilt = AccountQuotaLedger::rehydrate(record, expected, at(1000)).unwrap();
        assert_eq!(rebuilt.generation(), ledger.generation());
        assert_eq!(rebuilt.totals(), ledger.totals());
        assert_eq!(rebuilt.tracked_count(), ledger.tracked_count());
        // Hàng rào kỳ vọng lệch tài khoản/generation/chính sách.
        for mutate in 0..3 {
            let record = complex_ledger().to_record();
            let mut expected = expected_for(&record);
            match mutate {
                0 => expected.account_id = member(),
                1 => expected.generation += 1,
                _ => expected.policy = policy(999, 100),
            }
            assert_eq!(
                AccountQuotaLedger::rehydrate(record, expected, at(1000)).err(),
                Some(QuotaLedgerError::SnapshotMismatch)
            );
        }
        // Chính sách không dương trong bản ghi.
        let mut record = complex_ledger().to_record();
        record.policy = policy(0, 100);
        let expected = expected_for(&record);
        assert_eq!(
            AccountQuotaLedger::rehydrate(record, expected, at(1000)).err(),
            Some(QuotaLedgerError::InvalidPolicy)
        );
    }

    #[test]
    fn rehydrate_rejects_crafted_records() {
        // Trùng khóa mục.
        let mut record = complex_ledger().to_record();
        let duplicate = record.entries[0];
        record.entries.push(duplicate);
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
        // Trùng marker giải phóng space.
        let mut record = complex_ledger().to_record();
        let duplicate = record.markers[0];
        record.markers.push(duplicate);
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
        // Lệch trục: tổng không bằng bundle.
        let mut record = complex_ledger().to_record();
        if let QuotaLedgerEntry::Item { binding, .. } = &mut record.entries[0] {
            binding.total = ByteCount::new(101);
        }
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
        // Lệch trục: from == to của mục di chuyển.
        let mut record = complex_ledger().to_record();
        for entry in &mut record.entries {
            if let QuotaLedgerEntry::MigrationCopy { from, to, .. } = entry {
                *to = *from;
            }
        }
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
        // Ma trận nguyên nhân: UploadClosed mà có converted_at.
        let mut record = complex_ledger().to_record();
        for entry in &mut record.entries {
            if let QuotaLedgerEntry::Item { state, .. } = entry
                && let QuotaItemEntryState::Released { cause, .. } = state
            {
                *cause = QuotaReleaseCause::UploadClosed;
            }
        }
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
        // Pha x mục: Closed còn mục Used/Held.
        let mut record = complex_ledger().to_record();
        record.phase = QuotaLedgerPhase::Closed;
        record.closed_at = Some(at(60));
        record.counters.close_writes = 1;
        record.generation += 1;
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
        // Marker bất khả thi: count 0 mà byte dương; count nhỏ hơn
        // mục SpaceDeleted còn theo dõi.
        let mut record = complex_ledger().to_record();
        if let QuotaLedgerMarker::SpaceQuotaRelease(marker) = &mut record.markers[0] {
            marker.released_entry_count = 0;
        }
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
        let mut record = complex_ledger().to_record();
        if let QuotaLedgerMarker::SpaceQuotaRelease(marker) = &mut record.markers[0] {
            marker.released_bytes = 199;
        }
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
        // Fingerprint bất khả thi: resulting_generation lệch.
        let mut record = complex_ledger().to_record();
        if let Some(QuotaOperationFingerprint::HoldMigration {
            resulting_generation,
            ..
        }) = &mut record.last_operation
        {
            *resulting_generation -= 1;
        }
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
        // Fingerprint bất khả thi: trục hold lệch mục Held.
        let mut record = complex_ledger().to_record();
        if let Some(QuotaOperationFingerprint::HoldMigration { bytes, .. }) =
            &mut record.last_operation
        {
            *bytes = ByteCount::new(71);
        }
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
        // Mốc sau now / mốc lùi.
        let mut record = complex_ledger().to_record();
        record.last_operation_at = at(2000);
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
        let mut record = complex_ledger().to_record();
        record.last_occurred_at = Some(at(59));
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
    }

    #[test]
    fn rehydrate_counter_or_generation_off_by_one_rejected() {
        // Lệch +-1 từng bộ đếm: phương trình exact phá vỡ.
        macro_rules! counter_fields {
            ($($field:ident),+ $(,)?) => {$(
                for delta in [1_u64, u64::MAX] {
                    let mut record = complex_ledger().to_record();
                    record.counters.$field = record.counters.$field.wrapping_add(delta);
                    assert_eq!(
                        rehydrate_record(record).err(),
                        Some(QuotaLedgerError::InvalidRecord),
                        "counter {} delta {delta}",
                        stringify!($field)
                    );
                }
            )+};
        }
        counter_fields!(
            entries_created,
            entries_purged,
            entries_transferred_in,
            entries_transferred_out,
            markers_purged,
            reserve_writes,
            convert_writes,
            release_writes,
            hold_writes,
            migration_release_writes,
            space_release_writes,
            transfer_writes,
            purge_writes,
            close_writes,
            delete_writes
        );
        // Generation +-1 (hàng rào kỳ vọng đi theo giá trị đã sửa để
        // kiểm phương trình, không chỉ SnapshotMismatch).
        for delta in [1_u64, u64::MAX] {
            let mut record = complex_ledger().to_record();
            record.generation = record.generation.wrapping_add(delta);
            assert_eq!(
                rehydrate_record(record).err(),
                Some(QuotaLedgerError::InvalidRecord)
            );
        }
        // Generation cực đại pha chưa Deleted bị từ chối.
        let mut record = complex_ledger().to_record();
        record.generation = u64::MAX;
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
    }

    #[test]
    fn rehydrate_policy_lowering_ok_retention_change_on_purge_fingerprint_bricks() {
        // Hạ trần/retention trên sổ chưa mang fingerprint purge:
        // dựng lại được, trần mới chặn đặt chỗ mới.
        let mut record = complex_ledger().to_record();
        record.policy = policy(1, 1);
        let rebuilt = rehydrate_record(record).unwrap();
        assert_eq!(rebuilt.policy(), policy(1, 1));

        // Sổ mang fingerprint purge tại at(500), genesis at(0), mục
        // còn theo dõi giải phóng at(450): cửa sổ retention khả thi
        // là [51, 500]. Hai giá trị dưới đây nằm ngoài cửa sổ nên bất
        // khả thi (di trú giai đoạn giữ retention đã lưu) — kéo dài
        // quá purge_now - created_at phá mốc biên genesis, hạ tới
        // mức mục còn theo dõi hết retention tại purge_now. Trong
        // cửa sổ dựng lại được (qa_retention_*); cùng retention dựng
        // lại được; hạ trần vẫn được.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        release_upload_closed(&mut ledger, 1, 100, 20).unwrap();
        reserve(&mut ledger, 2, 1, owner(), 50, 30).unwrap();
        release_upload_closed(&mut ledger, 2, 50, 450).unwrap();
        ledger.purge_terminal(op(900), at(500)).unwrap();
        assert!(rehydrate_record(ledger.to_record()).is_ok());
        let mut record = ledger.to_record();
        record.policy = policy(1, 100);
        assert!(rehydrate_record(record).is_ok());
        let mut record = ledger.to_record();
        record.policy = policy(1000, 10_000);
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
        let mut record = ledger.to_record();
        record.policy = policy(1000, 1);
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
    }

    #[test]
    fn rehydrate_deleted_generation_max_tombstone() {
        // Tombstone Deleted generation cực đại với bộ đếm thỏa phương
        // trình exact dựng lại được; mọi mutation vẫn fail-closed.
        let mut ledger = new_ledger(owner());
        ledger
            .close(
                VerifiedQuotaCloseAssertion::from_server_verification(owner(), at(10)),
                op(950),
                at(10),
            )
            .unwrap();
        ledger.delete(op(960), at(20)).unwrap();
        let mut record = ledger.to_record();
        let reserve_writes = u64::MAX / 2;
        let purge_writes = u64::MAX - 3 - reserve_writes;
        record.generation = u64::MAX;
        record.counters = QuotaLedgerCounters {
            entries_created: reserve_writes,
            entries_purged: reserve_writes,
            entries_transferred_in: 0,
            entries_transferred_out: 0,
            markers_purged: 0,
            reserve_writes,
            convert_writes: 0,
            release_writes: 0,
            hold_writes: 0,
            migration_release_writes: 0,
            space_release_writes: 0,
            transfer_writes: 0,
            purge_writes,
            close_writes: 1,
            delete_writes: 1,
        };
        if let Some(QuotaOperationFingerprint::Delete {
            resulting_generation,
            ..
        }) = &mut record.last_operation
        {
            *resulting_generation = u64::MAX;
        }
        let mut rebuilt = rehydrate_record(record).unwrap();
        assert_eq!(rebuilt.phase(), QuotaLedgerPhase::Deleted);
        assert_eq!(
            rebuilt.delete(op(960), at(30)).err(),
            Some(QuotaLedgerError::InvalidPhase)
        );
    }

    #[test]
    fn transfer_marker_mismatch_retry_is_conflict() {
        let mut from = new_ledger(owner());
        let mut to = new_ledger(other_owner());
        reserve(&mut from, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut from, 1, 1, 100, 20).unwrap();
        do_transfer(&mut from, &mut to, 1, 1, 800, 30).unwrap();
        // Cùng transfer_id nhưng occurred_at lệch marker cả hai phía.
        assert_eq!(
            AccountQuotaLedger::transfer_space_accounting(
                &mut from,
                &mut to,
                VerifiedQuotaTransferAssertion::from_server_verification(
                    space(1),
                    owner(),
                    other_owner(),
                    transfer(1),
                    at(31),
                ),
                op(801),
                at(40),
            )
            .err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        assert_totals(&from, 0, 0, 0);
        assert_totals(&to, 100, 0, 0);
    }

    #[test]
    fn generation_exhausted_blocks_new_write_but_not_exact_retry() {
        // Sổ Open generation MAX-2 chế qua bản ghi thỏa phương trình
        // bộ đếm: ghi không phải delete lên MAX-1 được, ghi tiếp theo
        // chạm MAX bị GenerationExhausted (bản ghi MAX pha chưa
        // Deleted không rehydrate được), thử lại exact vẫn
        // AlreadyApplied và bản ghi MAX-1 dựng lại được.
        let mut record = new_ledger(owner()).to_record();
        let reserve_writes = u64::MAX / 2;
        let purge_writes = u64::MAX - 3 - reserve_writes;
        record.generation = u64::MAX - 2;
        record.counters = QuotaLedgerCounters {
            entries_created: reserve_writes,
            entries_purged: reserve_writes,
            entries_transferred_in: 0,
            entries_transferred_out: 0,
            markers_purged: 0,
            reserve_writes,
            convert_writes: 0,
            release_writes: 0,
            hold_writes: 0,
            migration_release_writes: 0,
            space_release_writes: 0,
            transfer_writes: 0,
            purge_writes,
            close_writes: 0,
            delete_writes: 0,
        };
        record.last_occurred_at = Some(at(10));
        record.last_operation_at = at(200);
        record.last_operation = Some(QuotaOperationFingerprint::Purge {
            operation_id: op(900),
            purge_now: at(200),
            count: 1,
            entries_purged: 1,
            markers_purged: 0,
            resulting_generation: u64::MAX - 2,
        });
        let mut ledger = rehydrate_record(record).unwrap();
        reserve(&mut ledger, 1, 1, owner(), 100, 210).unwrap();
        assert_eq!(ledger.generation(), u64::MAX - 1);
        assert_eq!(
            convert(&mut ledger, 1, 1, 100, 220).err(),
            Some(QuotaLedgerError::GenerationExhausted)
        );
        assert_eq!(
            reserve(&mut ledger, 2, 1, owner(), 100, 230).err(),
            Some(QuotaLedgerError::GenerationExhausted)
        );
        assert_totals(&ledger, 0, 100, 0);
        let retry = binding(1, 1, owner(), owner(), 100, 210, false);
        assert_eq!(
            reserve_full(&mut ledger, retry, ByteCount::ZERO, None, op(101), 240).unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        let rebuilt = rehydrate_record(ledger.to_record()).unwrap();
        assert_eq!(rebuilt.generation(), u64::MAX - 1);
        assert_eq!(rebuilt.phase(), QuotaLedgerPhase::Open);
        assert_totals(&rebuilt, 0, 100, 0);
    }

    #[test]
    fn generation_close_purge_at_max_minus_one_rejected_delete_to_max_rehydrates() {
        let reserve_writes = u64::MAX / 2;
        // Đóng ở MAX-1: kết quả chạm MAX pha Closed bị từ chối.
        let mut record = new_ledger(owner()).to_record();
        record.generation = u64::MAX - 1;
        record.counters = QuotaLedgerCounters {
            entries_created: reserve_writes,
            entries_purged: reserve_writes,
            entries_transferred_in: 0,
            entries_transferred_out: 0,
            markers_purged: 0,
            reserve_writes,
            convert_writes: 0,
            release_writes: 0,
            hold_writes: 0,
            migration_release_writes: 0,
            space_release_writes: 0,
            transfer_writes: 0,
            purge_writes: u64::MAX - 2 - reserve_writes,
            close_writes: 0,
            delete_writes: 0,
        };
        record.last_occurred_at = Some(at(10));
        record.last_operation_at = at(200);
        record.last_operation = Some(QuotaOperationFingerprint::Purge {
            operation_id: op(900),
            purge_now: at(200),
            count: 1,
            entries_purged: 1,
            markers_purged: 0,
            resulting_generation: u64::MAX - 1,
        });
        let mut ledger = rehydrate_record(record).unwrap();
        assert_eq!(
            ledger
                .close(
                    VerifiedQuotaCloseAssertion::from_server_verification(owner(), at(210)),
                    op(950),
                    at(210),
                )
                .err(),
            Some(QuotaLedgerError::GenerationExhausted)
        );
        assert_eq!(ledger.phase(), QuotaLedgerPhase::Open);
        assert_eq!(ledger.generation(), u64::MAX - 1);

        // Purge có mục đủ tuổi ở MAX-1 cũng bị từ chối, mục giữ lại.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        release_upload_closed(&mut ledger, 1, 100, 20).unwrap();
        let mut record = ledger.to_record();
        record.generation = u64::MAX - 1;
        record.counters = QuotaLedgerCounters {
            entries_created: reserve_writes,
            entries_purged: reserve_writes - 1,
            entries_transferred_in: 0,
            entries_transferred_out: 0,
            markers_purged: 0,
            reserve_writes,
            convert_writes: 0,
            release_writes: 1,
            hold_writes: 0,
            migration_release_writes: 0,
            space_release_writes: 0,
            transfer_writes: 0,
            purge_writes: u64::MAX - 3 - reserve_writes,
            close_writes: 0,
            delete_writes: 0,
        };
        if let Some(QuotaOperationFingerprint::ReleaseItem {
            resulting_generation,
            ..
        }) = &mut record.last_operation
        {
            *resulting_generation = u64::MAX - 1;
        }
        let mut ledger = rehydrate_record(record).unwrap();
        assert_eq!(
            ledger.purge_terminal(op(900), at(120)).err(),
            Some(QuotaLedgerError::GenerationExhausted)
        );
        assert_eq!(ledger.tracked_count(), 1);
        assert_eq!(ledger.generation(), u64::MAX - 1);

        // Xóa từ Closed rỗng ở MAX-1 lên đúng MAX tombstone và bản
        // ghi đó dựng lại được.
        let mut ledger = new_ledger(owner());
        ledger
            .close(
                VerifiedQuotaCloseAssertion::from_server_verification(owner(), at(10)),
                op(950),
                at(10),
            )
            .unwrap();
        let mut record = ledger.to_record();
        record.generation = u64::MAX - 1;
        record.counters = QuotaLedgerCounters {
            entries_created: reserve_writes,
            entries_purged: reserve_writes,
            entries_transferred_in: 0,
            entries_transferred_out: 0,
            markers_purged: 0,
            reserve_writes,
            convert_writes: 0,
            release_writes: 0,
            hold_writes: 0,
            migration_release_writes: 0,
            space_release_writes: 0,
            transfer_writes: 0,
            purge_writes: u64::MAX - 3 - reserve_writes,
            close_writes: 1,
            delete_writes: 0,
        };
        if let Some(QuotaOperationFingerprint::Close {
            resulting_generation,
            ..
        }) = &mut record.last_operation
        {
            *resulting_generation = u64::MAX - 1;
        }
        let mut ledger = rehydrate_record(record).unwrap();
        assert_applied(
            ledger.delete(op(960), at(20)).unwrap(),
            QuotaLedgerEffect::QuotaLedgerDeleted,
        );
        assert_eq!(ledger.generation(), u64::MAX);
        assert_eq!(ledger.phase(), QuotaLedgerPhase::Deleted);
        let rebuilt = rehydrate_record(ledger.to_record()).unwrap();
        assert_eq!(rebuilt.generation(), u64::MAX);
        assert_eq!(rebuilt.phase(), QuotaLedgerPhase::Deleted);
    }

    #[test]
    fn convert_after_space_release_rejected_but_exact_retry_before_marker_applied() {
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut ledger, 1, 1, 100, 20).unwrap();
        reserve(&mut ledger, 2, 1, owner(), 50, 30).unwrap();
        do_release_space(&mut ledger, 1, 40).unwrap();
        assert_totals(&ledger, 0, 50, 0);
        // Thử lại exact convert trước marker: mục Released{SpaceDeleted}
        // giữ converted_at nên vẫn AlreadyApplied.
        assert_eq!(
            ledger
                .convert_item_to_used(
                    VerifiedQuotaConvertAssertion::from_server_verification(
                        owner(),
                        item(1),
                        space(1),
                        ByteCount::new(100),
                        at(20),
                    ),
                    op(201),
                    at(50),
                )
                .unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        // Convert mới mục Reserved còn lại vào space đã Deleted: xung
        // đột generic, không tạo Used kẹt quota, không mutate.
        let generation = ledger.generation();
        let error = convert(&mut ledger, 2, 1, 50, 60).err().unwrap();
        assert_eq!(error, QuotaLedgerError::OperationConflict);
        assert_eq!(error.public_code(), "quota.ledger_not_available");
        assert_eq!(ledger.generation(), generation);
        assert_eq!(
            ledger.item_entry_state(item(2)),
            Some(QuotaItemEntryState::Reserved)
        );
        assert_totals(&ledger, 0, 50, 0);
        // Đường dọn đúng: upload đóng giải phóng đặt chỗ.
        release_upload_closed(&mut ledger, 2, 50, 70).unwrap();
        assert_totals(&ledger, 0, 0, 0);
        assert!(rehydrate_record(ledger.to_record()).is_ok());
    }

    #[test]
    fn migration_hold_transplant_to_other_ledger_rejected() {
        let mut ledger = new_ledger(owner());
        hold(&mut ledger, 1, 1, 100, 10_000, 10).unwrap();
        // Cùng trục khẳng định mang chủ owner trình vào sổ tài khoản
        // khác: gắn kết sai generic, sổ đích không mutate.
        let mut other = new_ledger(other_owner());
        let error = other
            .hold_migration_copy(
                VerifiedQuotaMigrationHoldAssertion::from_server_verification(
                    owner(),
                    migration(1),
                    space(1),
                    destination(1),
                    destination(2),
                    ByteCount::new(100),
                    ByteCount::new(10_000),
                    at(10),
                ),
                op(501),
                at(10),
            )
            .err()
            .unwrap();
        assert_eq!(error, QuotaLedgerError::AssertionMismatch);
        assert_eq!(error.public_code(), "quota.ledger_not_available");
        assert_eq!(other.generation(), 1);
        assert_eq!(other.tracked_count(), 0);
        assert_totals(&other, 0, 0, 0);
        // Chủ đúng của sổ đích thì giữ được.
        hold(&mut other, 2, 1, 100, 10_000, 20).unwrap();
        assert_totals(&other, 0, 0, 100);
        // Dấu vết mục trên sổ gốc: trình lại exact trục nhưng chủ khác
        // là xung đột, không phải AlreadyApplied; chủ đúng mới thử lại
        // exact được.
        assert_eq!(
            ledger
                .hold_migration_copy(
                    VerifiedQuotaMigrationHoldAssertion::from_server_verification(
                        other_owner(),
                        migration(1),
                        space(1),
                        destination(1),
                        destination(2),
                        ByteCount::new(100),
                        ByteCount::new(10_000),
                        at(10),
                    ),
                    op(502),
                    at(20),
                )
                .err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        assert_eq!(
            ledger
                .hold_migration_copy(
                    VerifiedQuotaMigrationHoldAssertion::from_server_verification(
                        owner(),
                        migration(1),
                        space(1),
                        destination(1),
                        destination(2),
                        ByteCount::new(100),
                        ByteCount::new(10_000),
                        at(10),
                    ),
                    op(503),
                    at(20),
                )
                .unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        // Fingerprint HoldMigration mang chủ khác chủ sổ: bản ghi bất
        // khả thi khi dựng lại.
        let mut record = complex_ledger().to_record();
        if let Some(QuotaOperationFingerprint::HoldMigration { owner, .. }) =
            &mut record.last_operation
        {
            *owner = member();
        }
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
    }

    #[test]
    fn transfer_destination_key_collision_rejected_other_space() {
        // Năm va khóa với sổ đích ở space khác: item_id (tombstone
        // Released đích), upload_id, reserve_operation_id, item_id
        // trùng khóa migration_id đích và transfer_id trùng marker
        // đích. Mọi trường hợp xung đột generic trước mutate cả hai
        // phía.
        for case in 0..5 {
            let mut from = new_ledger(owner());
            let mut to = new_ledger(other_owner());
            reserve(&mut from, 1, 1, owner(), 100, 10).unwrap();
            convert(&mut from, 1, 1, 100, 20).unwrap();
            match case {
                0 => {
                    let mut dest = binding(1, 2, other_owner(), other_owner(), 50, 10, false);
                    dest.upload_id = id(777_001, UploadId::from_uuid);
                    dest.reserve_operation_id = id(777_002, UploadOperationId::from_uuid);
                    reserve_full(&mut to, dest, ByteCount::new(10_000), None, op(60), 10).unwrap();
                    release_upload_closed(&mut to, 1, 50, 15).unwrap();
                }
                1 => {
                    let mut dest = binding(2, 2, other_owner(), other_owner(), 50, 10, false);
                    dest.upload_id = id(10_001, UploadId::from_uuid);
                    reserve_full(&mut to, dest, ByteCount::new(10_000), None, op(60), 10).unwrap();
                }
                2 => {
                    let mut dest = binding(3, 2, other_owner(), other_owner(), 50, 10, false);
                    dest.reserve_operation_id = id(20_001, UploadOperationId::from_uuid);
                    reserve_full(&mut to, dest, ByteCount::new(10_000), None, op(60), 10).unwrap();
                }
                3 => {
                    to.hold_migration_copy(
                        VerifiedQuotaMigrationHoldAssertion::from_server_verification(
                            other_owner(),
                            id(1001, SpaceCloudMigrationId::from_uuid),
                            space(2),
                            destination(1),
                            destination(2),
                            ByteCount::new(10),
                            ByteCount::new(10_000),
                            at(10),
                        ),
                        op(60),
                        at(10),
                    )
                    .unwrap();
                }
                _ => {
                    // Đích đã nhận chuyển space khác với cùng
                    // transfer_id sắp dùng.
                    let mut third = new_ledger(member());
                    reserve(&mut third, 7, 2, member(), 10, 10).unwrap();
                    convert(&mut third, 7, 2, 10, 15).unwrap();
                    do_transfer(&mut third, &mut to, 2, 1, 799, 25).unwrap();
                }
            }
            let from_generation = from.generation();
            let to_generation = to.generation();
            let to_totals = to.totals();
            let error = do_transfer(&mut from, &mut to, 1, 1, 800, 30)
                .err()
                .unwrap();
            assert_eq!(error, QuotaLedgerError::OperationConflict, "case={case}");
            assert_eq!(error.public_code(), "quota.ledger_not_available");
            assert_eq!(from.generation(), from_generation, "case={case}");
            assert_eq!(to.generation(), to_generation, "case={case}");
            assert_totals(&from, 100, 0, 0);
            assert_eq!(to.totals(), to_totals, "case={case}");
        }
    }

    #[test]
    fn wrong_path_release_presentation_unified() {
        // UploadClosed đã ghi là thao tác cuối: trình cùng khẳng định/
        // định danh qua đường space/di chuyển vẫn AlreadyApplied, định
        // danh mới sai đường là gắn kết sai generic.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        release_upload_closed(&mut ledger, 1, 100, 20).unwrap();
        let generation = ledger.generation();
        for wrong in 0..2 {
            let assertion = VerifiedQuotaReleaseAssertion::from_server_verification(
                owner(),
                VerifiedQuotaReleaseCause::UploadClosed {
                    item_id: item(1),
                    bytes: ByteCount::new(100),
                },
                at(20),
            );
            let outcome = if wrong == 0 {
                ledger.release_space(assertion, op(301), at(30))
            } else {
                ledger.release_migration_copy(assertion, op(301), at(30))
            };
            assert_eq!(outcome.unwrap(), QuotaLedgerOutcome::AlreadyApplied);
            let assertion = VerifiedQuotaReleaseAssertion::from_server_verification(
                owner(),
                VerifiedQuotaReleaseCause::UploadClosed {
                    item_id: item(1),
                    bytes: ByteCount::new(100),
                },
                at(20),
            );
            let error = if wrong == 0 {
                ledger.release_space(assertion, op(399), at(30))
            } else {
                ledger.release_migration_copy(assertion, op(399), at(30))
            }
            .err()
            .unwrap();
            assert_eq!(error, QuotaLedgerError::AssertionMismatch);
            assert_eq!(error.public_code(), "quota.ledger_not_available");
        }
        assert_eq!(ledger.generation(), generation);

        // SpaceDeleted đã ghi là thao tác cuối: trình qua đường mục/di
        // chuyển cùng định danh exact AlreadyApplied (trước đây đường
        // mục trả gắn kết sai), cùng định danh khác mốc xung đột, định
        // danh mới gắn kết sai.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut ledger, 1, 1, 100, 20).unwrap();
        do_release_space(&mut ledger, 1, 30).unwrap();
        let generation = ledger.generation();
        for wrong in 0..2 {
            let assertion = VerifiedQuotaReleaseAssertion::from_server_verification(
                owner(),
                VerifiedQuotaReleaseCause::SpaceDeleted { space_id: space(1) },
                at(30),
            );
            let outcome = if wrong == 0 {
                ledger.release_item(assertion, op(701), at(40))
            } else {
                ledger.release_migration_copy(assertion, op(701), at(40))
            };
            assert_eq!(outcome.unwrap(), QuotaLedgerOutcome::AlreadyApplied);
        }
        assert_eq!(
            ledger
                .release_item(
                    VerifiedQuotaReleaseAssertion::from_server_verification(
                        owner(),
                        VerifiedQuotaReleaseCause::SpaceDeleted { space_id: space(1) },
                        at(31),
                    ),
                    op(701),
                    at(40),
                )
                .err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        assert_eq!(
            ledger
                .release_item(
                    VerifiedQuotaReleaseAssertion::from_server_verification(
                        owner(),
                        VerifiedQuotaReleaseCause::SpaceDeleted { space_id: space(1) },
                        at(30),
                    ),
                    op(799),
                    at(40),
                )
                .err(),
            Some(QuotaLedgerError::AssertionMismatch)
        );
        assert_eq!(ledger.generation(), generation);
        assert_totals(&ledger, 0, 0, 0);

        // MigrationTerminal đã ghi là thao tác cuối: trình qua đường
        // mục/space cùng định danh exact AlreadyApplied, định danh mới
        // gắn kết sai.
        let mut ledger = new_ledger(owner());
        hold(&mut ledger, 1, 1, 100, 10_000, 10).unwrap();
        release_migration(&mut ledger, 1, 1, 100, 20).unwrap();
        for wrong in 0..2 {
            let assertion = VerifiedQuotaReleaseAssertion::from_server_verification(
                owner(),
                VerifiedQuotaReleaseCause::MigrationTerminal {
                    migration_id: migration(1),
                    space_id: space(1),
                    bytes: ByteCount::new(100),
                },
                at(20),
            );
            let outcome = if wrong == 0 {
                ledger.release_item(assertion, op(601), at(30))
            } else {
                ledger.release_space(assertion, op(601), at(30))
            };
            assert_eq!(outcome.unwrap(), QuotaLedgerOutcome::AlreadyApplied);
            let assertion = VerifiedQuotaReleaseAssertion::from_server_verification(
                owner(),
                VerifiedQuotaReleaseCause::MigrationTerminal {
                    migration_id: migration(1),
                    space_id: space(1),
                    bytes: ByteCount::new(100),
                },
                at(20),
            );
            let error = if wrong == 0 {
                ledger.release_item(assertion, op(699), at(30))
            } else {
                ledger.release_space(assertion, op(699), at(30))
            }
            .err()
            .unwrap();
            assert_eq!(error, QuotaLedgerError::AssertionMismatch);
            assert_eq!(error.public_code(), "quota.ledger_not_available");
        }
    }

    #[test]
    fn rehydrate_marker_and_transfer_cover_holes_rejected() {
        // Mục Used cùng space với marker giải phóng (convert sau marker
        // chế qua bản ghi, fingerprint cuối là hold space khác để chỉ
        // kiểm marker x mục chặn).
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut ledger, 1, 1, 100, 20).unwrap();
        reserve(&mut ledger, 2, 1, owner(), 50, 30).unwrap();
        do_release_space(&mut ledger, 1, 40).unwrap();
        hold(&mut ledger, 1, 2, 10, 100_000, 50).unwrap();
        let mut record = ledger.to_record();
        for entry in &mut record.entries {
            if let QuotaLedgerEntry::Item { binding, state } = entry
                && binding.item_id == item(2)
            {
                *state = QuotaItemEntryState::Used {
                    converted_at: at(35),
                };
            }
        }
        record.counters.convert_writes += 1;
        record.generation += 1;
        if let Some(QuotaOperationFingerprint::HoldMigration {
            resulting_generation,
            ..
        }) = &mut record.last_operation
        {
            *resulting_generation += 1;
        }
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );

        // Released{ItemDeleted} giải phóng sau marker giải phóng cùng
        // space (chế từ mục SpaceDeleted, bộ đếm release tăng tương ứng).
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut ledger, 1, 1, 100, 20).unwrap();
        do_release_space(&mut ledger, 1, 30).unwrap();
        hold(&mut ledger, 1, 2, 10, 100_000, 70).unwrap();
        let mut record = ledger.to_record();
        for entry in &mut record.entries {
            if let QuotaLedgerEntry::Item { binding, state } = entry
                && binding.item_id == item(1)
            {
                *state = QuotaItemEntryState::Released {
                    cause: QuotaReleaseCause::ItemDeleted,
                    converted_at: Some(at(20)),
                    released_at: at(50),
                };
            }
        }
        record.counters.release_writes += 1;
        record.generation += 1;
        if let Some(QuotaOperationFingerprint::HoldMigration {
            resulting_generation,
            ..
        }) = &mut record.last_operation
        {
            *resulting_generation += 1;
        }
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );

        // Hợp lệ quanh marker: ItemDeleted trước marker, SpaceDeleted
        // tại marker, UploadClosed sau marker cùng dựng lại được.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut ledger, 1, 1, 100, 20).unwrap();
        release_item_deleted(&mut ledger, 1, 1, owner(), 100, 30).unwrap();
        reserve(&mut ledger, 2, 1, owner(), 50, 40).unwrap();
        convert(&mut ledger, 2, 1, 50, 50).unwrap();
        reserve(&mut ledger, 3, 1, owner(), 25, 55).unwrap();
        do_release_space(&mut ledger, 1, 60).unwrap();
        release_upload_closed(&mut ledger, 3, 25, 70).unwrap();
        assert!(rehydrate_record(ledger.to_record()).is_ok());

        // Used/Released{ItemDeleted|SpaceDeleted} chủ tại đặt chỗ khác
        // chủ sổ hoặc đặt chỗ trước genesis mà entries_transferred_in
        // không cover: từng lỗ bị từ chối.
        let mut record = complex_ledger().to_record();
        if let QuotaLedgerEntry::Item { binding, .. } = &mut record.entries[0] {
            binding.owner_at_reserve = member();
        }
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
        let mut record = complex_ledger().to_record();
        if let QuotaLedgerEntry::Item { binding, .. } = &mut record.entries[0] {
            binding.reserved_at = at(-10);
        }
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut ledger, 1, 1, 100, 20).unwrap();
        release_item_deleted(&mut ledger, 1, 1, owner(), 100, 30).unwrap();
        let mut record = ledger.to_record();
        if let QuotaLedgerEntry::Item { binding, .. } = &mut record.entries[0] {
            binding.owner_at_reserve = member();
        }
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
        let mut record = complex_ledger().to_record();
        for entry in &mut record.entries {
            if let QuotaLedgerEntry::Item { binding, state } = entry
                && matches!(
                    state,
                    QuotaItemEntryState::Released {
                        cause: QuotaReleaseCause::SpaceDeleted,
                        ..
                    }
                )
            {
                binding.reserved_at = at(-5);
            }
        }
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );

        // Count marker Transfer In/Out còn theo dõi vượt bộ đếm
        // entries_transferred_in/out (thao tác cuối sau chuyển để
        // fingerprint không che kiểm đối chiếu).
        let mut from = new_ledger(owner());
        let mut to = new_ledger(other_owner());
        reserve(&mut from, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut from, 1, 1, 100, 20).unwrap();
        do_transfer(&mut from, &mut to, 1, 1, 800, 30).unwrap();
        reserve(&mut to, 9, 2, other_owner(), 10, 40).unwrap();
        reserve(&mut from, 8, 3, owner(), 10, 40).unwrap();
        let mut record = to.to_record();
        for marker in &mut record.markers {
            if let QuotaLedgerMarker::Transfer(marker) = marker {
                marker.entry_count = 2;
                marker.bytes = 200;
            }
        }
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
        let mut record = from.to_record();
        for marker in &mut record.markers {
            if let QuotaLedgerMarker::Transfer(marker) = marker {
                marker.entry_count = 2;
                marker.bytes = 200;
            }
        }
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
        // Marker chuyển vào trùng (space, hướng) transfer khác.
        let mut record = to.to_record();
        record
            .markers
            .push(QuotaLedgerMarker::Transfer(QuotaTransferMarker {
                space_id: space(1),
                direction: QuotaTransferDirection::In,
                other_owner: owner(),
                transfer_id: transfer(2),
                entry_count: 0,
                bytes: 0,
                at: at(30),
            }));
        record.counters.transfer_writes += 1;
        record.generation += 1;
        if let Some(QuotaOperationFingerprint::Reserve {
            resulting_generation,
            ..
        }) = &mut record.last_operation
        {
            *resulting_generation += 1;
        }
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
        // Bộ đếm chuyển dương mà không lần ghi chuyển nào.
        let mut record = complex_ledger().to_record();
        record.counters.entries_transferred_in = 1;
        record.counters.entries_purged = 1;
        record.counters.purge_writes = 1;
        record.generation += 1;
        if let Some(QuotaOperationFingerprint::HoldMigration {
            resulting_generation,
            ..
        }) = &mut record.last_operation
        {
            *resulting_generation += 1;
        }
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );

        // Mục Released giải phóng sau marker chuyển ra cùng space.
        let mut from = new_ledger(owner());
        let mut to = new_ledger(other_owner());
        reserve(&mut from, 1, 1, owner(), 100, 10).unwrap();
        release_upload_closed(&mut from, 1, 100, 20).unwrap();
        reserve(&mut from, 2, 1, owner(), 50, 30).unwrap();
        convert(&mut from, 2, 1, 50, 40).unwrap();
        do_transfer(&mut from, &mut to, 1, 1, 800, 50).unwrap();
        reserve(&mut from, 3, 2, owner(), 10, 60).unwrap();
        let mut record = from.to_record();
        for entry in &mut record.entries {
            if let QuotaLedgerEntry::Item { binding, state } = entry
                && binding.item_id == item(1)
                && let QuotaItemEntryState::Released { released_at, .. } = state
            {
                *released_at = at(55);
            }
        }
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );

        // Đặt chỗ/giữ sau marker giải phóng cùng space (đặt chỗ/giữ
        // mới vào space đã Deleted bị marker chặn live).
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut ledger, 1, 1, 100, 20).unwrap();
        reserve(&mut ledger, 2, 1, owner(), 50, 25).unwrap();
        do_release_space(&mut ledger, 1, 30).unwrap();
        release_upload_closed(&mut ledger, 2, 50, 70).unwrap();
        let mut record = ledger.to_record();
        for entry in &mut record.entries {
            if let QuotaLedgerEntry::Item { binding, .. } = entry
                && binding.item_id == item(2)
            {
                binding.reserved_at = at(65);
            }
        }
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
        let mut ledger = new_ledger(owner());
        hold(&mut ledger, 1, 1, 100, 100_000, 10).unwrap();
        do_release_space(&mut ledger, 1, 20).unwrap();
        reserve(&mut ledger, 9, 2, owner(), 10, 30).unwrap();
        let mut record = ledger.to_record();
        for entry in &mut record.entries {
            if let QuotaLedgerEntry::MigrationCopy { held_at, .. } = entry {
                *held_at = at(25);
            }
        }
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );

        // Hợp lệ: mục foreign còn lại sau khi marker chuyển vào đã
        // purge (cover bằng entries_transferred_in), và nhận rồi
        // chuyển tiếp cùng space (marker In + Out cùng tồn tại).
        let mut from = new_ledger(owner());
        let mut to = new_ledger(other_owner());
        reserve(&mut from, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut from, 1, 1, 100, 20).unwrap();
        do_transfer(&mut from, &mut to, 1, 1, 800, 30).unwrap();
        assert_applied(
            to.purge_terminal(op(900), at(130)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 1 },
        );
        let rebuilt = rehydrate_record(to.to_record()).unwrap();
        assert_totals(&rebuilt, 100, 0, 0);

        let mut from = new_ledger(owner());
        let mut middle = new_ledger(other_owner());
        let mut third = new_ledger(member());
        reserve(&mut from, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut from, 1, 1, 100, 20).unwrap();
        do_transfer(&mut from, &mut middle, 1, 1, 800, 30).unwrap();
        do_transfer(&mut middle, &mut third, 1, 2, 801, 40).unwrap();
        assert!(rehydrate_record(middle.to_record()).is_ok());
        assert!(rehydrate_record(third.to_record()).is_ok());
    }

    #[test]
    fn long_mixed_sequence_matches_independent_model() {
        // Chuỗi dài trộn nhiều space: model độc lập theo dõi tổng
        // used/reserved/held + generation, đối chiếu sau mỗi thao tác.
        let mut ledger = AccountQuotaLedger::create(owner(), policy(10_000, 50), at(0)).unwrap();
        let mut model_used = 0_u128;
        let mut model_reserved = 0_u128;
        let mut model_held = 0_u128;
        let mut writes = 0_u64;
        let mut t = 0_i64;
        // Mục Used còn sống theo space để giải phóng space định kỳ.
        let mut live_used: Vec<(u128, u128, u64)> = Vec::new();
        for round in 0..60_u128 {
            let space_raw = round % 3 + 1;
            let bytes = 10 + (round as u64 % 7) * 3;
            t += 10;
            reserve(&mut ledger, 100 + round, space_raw, owner(), bytes, t).unwrap();
            model_reserved += u128::from(bytes);
            writes += 1;
            assert_totals(&ledger, model_used, model_reserved, model_held);
            t += 10;
            convert(&mut ledger, 100 + round, space_raw, bytes, t).unwrap();
            model_reserved -= u128::from(bytes);
            model_used += u128::from(bytes);
            writes += 1;
            live_used.push((100 + round, space_raw, bytes));
            // Giữ + giải phóng bản sao di chuyển mỗi vòng, giãn hơn
            // cửa sổ tần suất 3 lần/30 ngày giữa các lần bắt đầu.
            t += crate::cto_policy::MIGRATION_START_WINDOW_SECS + 10;
            hold(&mut ledger, 100 + round, space_raw, 5, 1_000_000, t).unwrap();
            model_held += 5;
            writes += 1;
            assert_totals(&ledger, model_used, model_reserved, model_held);
            t += 10;
            release_migration(&mut ledger, 100 + round, space_raw, 5, t).unwrap();
            model_held -= 5;
            writes += 1;
            // Mỗi 15 vòng giải phóng một space phụ riêng rồi purge.
            if round % 15 == 14 {
                let extra_space = 50 + round;
                t += 10;
                reserve(&mut ledger, 500 + round, extra_space, member(), 40, t).unwrap();
                model_reserved += 40;
                writes += 1;
                t += 10;
                convert(&mut ledger, 500 + round, extra_space, 40, t).unwrap();
                model_reserved -= 40;
                model_used += 40;
                writes += 1;
                t += 10;
                do_release_space(&mut ledger, extra_space, t).unwrap();
                model_used -= 40;
                writes += 1;
                t += 100;
                let outcome = ledger.purge_terminal(op(5000 + round), at(t)).unwrap();
                if matches!(outcome, QuotaLedgerOutcome::Applied { .. }) {
                    writes += 1;
                }
            }
            assert_totals(&ledger, model_used, model_reserved, model_held);
            assert_eq!(ledger.generation(), 1 + writes);
        }
        // Xóa từng mục còn sống: tổng về 0 exact.
        for (raw, space_raw, bytes) in live_used {
            t += 10;
            release_item_deleted(&mut ledger, raw, space_raw, owner(), bytes, t).unwrap();
            model_used -= u128::from(bytes);
            writes += 1;
            assert_totals(&ledger, model_used, model_reserved, model_held);
        }
        assert_totals(&ledger, 0, 0, 0);
        assert_eq!(ledger.generation(), 1 + writes);
        // Dựng lại từ bản ghi giữ nguyên tổng/generation.
        let record = ledger.to_record();
        let expected = expected_for(&record);
        let rebuilt = AccountQuotaLedger::rehydrate(record, expected, at(t + 1000)).unwrap();
        assert_eq!(rebuilt.totals(), ledger.totals());
        assert_eq!(rebuilt.generation(), ledger.generation());
    }
    #[test]
    fn reserve_retry_skewed_axes_rejected_exact_retry_applied() {
        // Thử lại exact cùng định danh thao tác cuối (fingerprint) và
        // theo dấu vết mục sau convert đều AlreadyApplied; lệch riêng
        // từng trục occurred_at/provider_available là xung đột generic
        // không mutate, kể cả trùng định danh thao tác cuối.
        let mut ledger = new_ledger(owner());
        let original = binding(1, 1, owner(), owner(), 100, 10, false);
        reserve_full(
            &mut ledger,
            original,
            ByteCount::new(1000),
            None,
            op(101),
            10,
        )
        .unwrap();
        assert_eq!(
            ledger
                .reserve_item(
                    VerifiedQuotaReserveAssertion::from_server_verification(
                        original,
                        ByteCount::ZERO,
                        None,
                        at(10),
                    ),
                    op(101),
                    at(20),
                )
                .unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        let generation = ledger.generation();
        for (provider_available, occurred_at, operation_raw, now) in [
            (None, at(999), 101, 1000),
            (Some(ByteCount::new(12345)), at(10), 101, 1010),
            (None, at(11), 555, 1020),
            (Some(ByteCount::new(12345)), at(10), 556, 1030),
        ] {
            let error = ledger
                .reserve_item(
                    VerifiedQuotaReserveAssertion::from_server_verification(
                        original,
                        ByteCount::new(1000),
                        provider_available,
                        occurred_at,
                    ),
                    op(operation_raw),
                    at(now),
                )
                .err()
                .unwrap();
            assert_eq!(error, QuotaLedgerError::OperationConflict);
            assert_eq!(error.public_code(), "quota.ledger_not_available");
            assert_eq!(ledger.generation(), generation);
        }
        convert(&mut ledger, 1, 1, 100, 1040).unwrap();
        assert_eq!(
            ledger
                .reserve_item(
                    VerifiedQuotaReserveAssertion::from_server_verification(
                        original,
                        ByteCount::ZERO,
                        None,
                        at(10),
                    ),
                    op(557),
                    at(1050),
                )
                .unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
    }

    #[test]
    fn convert_retry_original_owner_after_transfer_and_item_deleted() {
        // Ghi mới convert vẫn ép owner bằng chủ sổ hiện tại.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        assert_eq!(
            ledger
                .convert_item_to_used(
                    VerifiedQuotaConvertAssertion::from_server_verification(
                        member(),
                        item(1),
                        space(1),
                        ByteCount::new(100),
                        at(20),
                    ),
                    op(201),
                    at(20),
                )
                .err(),
            Some(QuotaLedgerError::AssertionMismatch)
        );
        assert!(convert(&mut ledger, 1, 1, 100, 20).is_ok());

        // Sau chuyển chủ rồi xóa tệp trên sổ chủ mới, thử lại convert
        // trục owner gốc (owner_at_reserve) vẫn AlreadyApplied, trục
        // chủ mới chế bị từ chối ở cả mốc gốc lẫn mốc sau giải phóng.
        let mut from = new_ledger(owner());
        let mut to = new_ledger(other_owner());
        reserve(&mut from, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut from, 1, 1, 100, 20).unwrap();
        do_transfer(&mut from, &mut to, 1, 1, 800, 30).unwrap();
        release_item_deleted(&mut to, 1, 1, owner(), 100, 40).unwrap();
        assert_eq!(
            to.convert_item_to_used(
                VerifiedQuotaConvertAssertion::from_server_verification(
                    owner(),
                    item(1),
                    space(1),
                    ByteCount::new(100),
                    at(20),
                ),
                op(557),
                at(50),
            )
            .unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        let generation = to.generation();
        for (occurred_at, operation_raw) in [(at(20), 558), (at(40), 559)] {
            assert!(
                to.convert_item_to_used(
                    VerifiedQuotaConvertAssertion::from_server_verification(
                        other_owner(),
                        item(1),
                        space(1),
                        ByteCount::new(100),
                        occurred_at,
                    ),
                    op(operation_raw),
                    at(60),
                )
                .is_err()
            );
            assert_eq!(to.generation(), generation);
        }
    }

    #[test]
    fn rehydrate_legit_histories_around_counter_marker_purge_checks() {
        // Mục đã convert tới qua chuyển chủ: convert_writes = 0 trên
        // sổ đích vẫn dựng lại được nhờ entries_transferred_in, xóa
        // tệp trên sổ đích sau genesis cũng vậy.
        let mut from = new_ledger(owner());
        let mut to = new_ledger(other_owner());
        reserve(&mut from, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut from, 1, 1, 100, 20).unwrap();
        do_transfer(&mut from, &mut to, 1, 1, 800, 30).unwrap();
        assert_eq!(to.counters().convert_writes, 0);
        assert!(rehydrate_record(to.to_record()).is_ok());
        release_item_deleted(&mut to, 1, 1, owner(), 100, 40).unwrap();
        assert!(rehydrate_record(to.to_record()).is_ok());

        // Marker giải phóng space exact mục SpaceDeleted foreign,
        // purge xóa marker + mục + marker chuyển vào cùng retention.
        let mut from = new_ledger(owner());
        let mut to = new_ledger(other_owner());
        reserve(&mut from, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut from, 1, 1, 100, 20).unwrap();
        do_transfer(&mut from, &mut to, 1, 1, 800, 30).unwrap();
        do_release_space(&mut to, 1, 40).unwrap();
        assert!(rehydrate_record(to.to_record()).is_ok());
        assert_applied(
            to.purge_terminal(op(900), at(140)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 3 },
        );
        assert_eq!(to.tracked_count(), 0);
        assert!(rehydrate_record(to.to_record()).is_ok());

        // Marker giải phóng space rỗng count/byte 0 exact không mục.
        let mut ledger = new_ledger(owner());
        do_release_space(&mut ledger, 9, 10).unwrap();
        assert!(rehydrate_record(ledger.to_record()).is_ok());
        assert_applied(
            ledger.purge_terminal(op(900), at(110)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 1 },
        );
        assert!(rehydrate_record(ledger.to_record()).is_ok());

        // Fingerprint purge với mục/marker chưa hết retention tại
        // purge_now còn theo dõi: hợp lệ cùng retention.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        release_upload_closed(&mut ledger, 1, 100, 20).unwrap();
        reserve(&mut ledger, 2, 1, owner(), 50, 30).unwrap();
        release_upload_closed(&mut ledger, 2, 50, 450).unwrap();
        reserve(&mut ledger, 3, 2, owner(), 25, 460).unwrap();
        convert(&mut ledger, 3, 2, 25, 470).unwrap();
        do_release_space(&mut ledger, 2, 480).unwrap();
        assert_applied(
            ledger.purge_terminal(op(900), at(500)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 1 },
        );
        assert_eq!(ledger.tracked_count(), 3);
        assert!(rehydrate_record(ledger.to_record()).is_ok());

        // Mục foreign tới sau khi marker giải phóng cùng space đã
        // purge: giải phóng lại marker exact mục foreign mới.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut ledger, 1, 1, 100, 20).unwrap();
        do_release_space(&mut ledger, 1, 30).unwrap();
        assert_applied(
            ledger.purge_terminal(op(900), at(130)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 2 },
        );
        assert!(rehydrate_record(ledger.to_record()).is_ok());
        let mut third = new_ledger(member());
        reserve(&mut third, 2, 1, member(), 60, 10).unwrap();
        convert(&mut third, 2, 1, 60, 20).unwrap();
        do_transfer(&mut third, &mut ledger, 1, 1, 800, 140).unwrap();
        assert_totals(&ledger, 60, 0, 0);
        assert!(rehydrate_record(ledger.to_record()).is_ok());
        do_release_space(&mut ledger, 1, 150).unwrap();
        assert!(rehydrate_record(ledger.to_record()).is_ok());
        assert_applied(
            ledger.purge_terminal(op(901), at(250)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 3 },
        );
        assert_eq!(ledger.tracked_count(), 0);
        assert!(rehydrate_record(ledger.to_record()).is_ok());

        // Mọi trạng thái còn theo dõi cùng lúc được bộ đếm tương ứng
        // chống lưng exact tối thiểu.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut ledger, 1, 1, 100, 20).unwrap();
        release_item_deleted(&mut ledger, 1, 1, owner(), 100, 30).unwrap();
        reserve(&mut ledger, 2, 1, owner(), 50, 40).unwrap();
        reserve(&mut ledger, 3, 1, owner(), 25, 50).unwrap();
        convert(&mut ledger, 3, 1, 25, 60).unwrap();
        hold(&mut ledger, 1, 1, 70, 100_000, 70).unwrap();
        release_migration(&mut ledger, 1, 1, 70, 80).unwrap();
        hold(&mut ledger, 2, 1, 10, 100_000, 90).unwrap();
        assert_totals(&ledger, 25, 50, 10);
        assert!(rehydrate_record(ledger.to_record()).is_ok());
    }

    #[test]
    fn rehydrate_counter_kind_swap_still_rejected() {
        // Reserved + Used mà reserve_writes = 1 bù hold_writes = 1:
        // từng trạng thái qua bất đẳng thức riêng, tổng mục Item
        // vượt reserve_writes + entries_transferred_in.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut ledger, 1, 1, 100, 20).unwrap();
        reserve(&mut ledger, 2, 1, owner(), 50, 30).unwrap();
        let mut record = ledger.to_record();
        record.counters.reserve_writes = 1;
        record.counters.hold_writes = 1;
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );

        // Held + Released{MigrationTerminal} mà hold_writes = 1 bù
        // reserve_writes = 1: tổng mục di chuyển vượt hold_writes.
        let mut ledger = new_ledger(owner());
        hold(&mut ledger, 1, 1, 100, 100_000, 10).unwrap();
        release_migration(&mut ledger, 1, 1, 100, 20).unwrap();
        hold(&mut ledger, 2, 1, 50, 100_000, 30).unwrap();
        let mut record = ledger.to_record();
        record.counters.hold_writes = 1;
        record.counters.reserve_writes = 1;
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );

        // Hai Released{UploadClosed|ItemDeleted} mà release_writes
        // = 1 bù convert_writes thừa.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        release_upload_closed(&mut ledger, 1, 100, 20).unwrap();
        reserve(&mut ledger, 2, 1, owner(), 50, 30).unwrap();
        convert(&mut ledger, 2, 1, 50, 40).unwrap();
        release_item_deleted(&mut ledger, 2, 1, owner(), 50, 50).unwrap();
        let mut record = ledger.to_record();
        record.counters.release_writes = 1;
        record.counters.convert_writes = 2;
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
    }

    // SECURITY POC: thử lại đặt chỗ lệch trục
    // occurred_at/provider_available và transplant khẳng định đặt chỗ
    // sang sổ chủ mới sau chuyển chủ không được nhận AlreadyApplied:
    // AlreadyApplied chỉ khi occurred_at == reserved_at,
    // provider_reserved suy đúng từ provider_available và
    // owner_at_reserve == chủ sổ; còn lại lỗi generic, không mutate.
    #[test]
    fn security_poc_reserve_retry_axis_and_transplant_rejected() {
        let mut ledger = new_ledger(owner());
        let original = binding(1, 1, owner(), owner(), 100, 10, false);
        reserve_full(
            &mut ledger,
            original,
            ByteCount::new(1000),
            None,
            op(101),
            10,
        )
        .unwrap();
        reserve(&mut ledger, 2, 1, owner(), 50, 20).unwrap();
        let generation = ledger.generation();
        let retry = ledger.reserve_item(
            VerifiedQuotaReserveAssertion::from_server_verification(
                original,
                ByteCount::new(1000),
                Some(ByteCount::new(12345)),
                at(999),
            ),
            op(555),
            at(1000),
        );
        assert!(retry.is_err(), "reserve retry lệch trục phải bị từ chối");
        assert_eq!(ledger.generation(), generation);

        // Transplant: mục đã chuyển sang chủ mới, trình khẳng định đặt
        // chỗ gốc (owner_at_reserve = chủ cũ) vào sổ chủ mới.
        let mut from = new_ledger(owner());
        let mut to = new_ledger(other_owner());
        reserve_full(&mut from, original, ByteCount::new(1000), None, op(101), 10).unwrap();
        convert(&mut from, 1, 1, 100, 20).unwrap();
        do_transfer(&mut from, &mut to, 1, 1, 800, 30).unwrap();
        let transplant = to.reserve_item(
            VerifiedQuotaReserveAssertion::from_server_verification(
                original,
                ByteCount::new(1000),
                None,
                at(10),
            ),
            op(556),
            at(40),
        );
        assert!(
            transplant.is_err(),
            "reserve transplant sang sổ chủ mới phải bị từ chối"
        );
    }

    // SECURITY POC: convert chỉ xảy ra khi mục còn
    // Reserved trên sổ owner_at_reserve (Reserved chặn chuyển chủ),
    // nên trục owner của lần convert gốc luôn là owner_at_reserve:
    // nhận diện thử lại convert theo owner_at_reserve, không theo
    // chủ sổ hiện tại sau chuyển chủ.
    #[test]
    fn security_poc_convert_retry_owner_axis_after_transfer() {
        let mut from = new_ledger(owner());
        let mut to = new_ledger(other_owner());
        reserve(&mut from, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut from, 1, 1, 100, 20).unwrap();
        do_transfer(&mut from, &mut to, 1, 1, 800, 30).unwrap();
        let original_axis = to.convert_item_to_used(
            VerifiedQuotaConvertAssertion::from_server_verification(
                owner(),
                item(1),
                space(1),
                ByteCount::new(100),
                at(20),
            ),
            op(557),
            at(40),
        );
        assert_eq!(
            original_axis.unwrap(),
            QuotaLedgerOutcome::AlreadyApplied,
            "convert thử lại trục owner gốc phải AlreadyApplied"
        );
        let forged_axis = to.convert_item_to_used(
            VerifiedQuotaConvertAssertion::from_server_verification(
                other_owner(),
                item(1),
                space(1),
                ByteCount::new(100),
                at(20),
            ),
            op(558),
            at(40),
        );
        assert!(
            forged_axis.is_err(),
            "convert thử lại owner chế (chủ mới) phải bị từ chối"
        );
    }

    // SECURITY POC: rehydrate fail-closed InvalidRecord bản ghi bất
    // khả thi chế bộ đếm/fingerprint/marker/purge mọi trường hợp
    // dưới đây: trạng thái
    // mục còn theo dõi phải được bộ đếm ghi tương ứng chống lưng
    // (Reserved <= reserve_writes, Used/Released đã convert <=
    // convert_writes + transferred_in, ...), fingerprint ReleaseItem
    // exact space/added_by của mục, fingerprint purge không còn mục/
    // marker hết retention tại purge_now, marker giải phóng space
    // count/byte bằng exact mục SpaceDeleted còn theo dõi (cùng mốc
    // hết retention, purge cùng lúc), Released{ItemDeleted} không
    // giải phóng trước genesis.
    #[test]
    fn security_poc_rehydrate_infeasible_records_rejected() {
        // Used mà convert_writes = 0 (bù bộ đếm purge/reserve).
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut ledger, 1, 1, 100, 20).unwrap();
        let mut record = ledger.to_record();
        record.counters.convert_writes = 0;
        record.counters.reserve_writes = 2;
        record.counters.entries_created = 2;
        record.counters.entries_purged = 1;
        record.counters.purge_writes = 1;
        record.generation = 4;
        record.last_operation_at = at(500);
        record.last_operation = Some(QuotaOperationFingerprint::Purge {
            operation_id: op(900),
            purge_now: at(500),
            count: 1,
            entries_purged: 1,
            markers_purged: 0,
            resulting_generation: 4,
        });
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord),
            "Used không convert_writes"
        );

        // Hai mục Reserved mà reserve_writes = 1, hold_writes = 1
        // không mục di chuyển nào.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 2, 1, owner(), 50, 5).unwrap();
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        let mut record = ledger.to_record();
        record.counters.reserve_writes = 1;
        record.counters.hold_writes = 1;
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord),
            "Reserved vượt reserve_writes"
        );

        // Fingerprint ReleaseItem lệch space/added_by của mục.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut ledger, 1, 1, 100, 20).unwrap();
        release_item_deleted(&mut ledger, 1, 1, owner(), 100, 30).unwrap();
        let mut record = ledger.to_record();
        let generation = record.generation;
        record.last_operation = Some(QuotaOperationFingerprint::ReleaseItem {
            operation_id: op(401),
            owner: owner(),
            cause: VerifiedQuotaReleaseCause::ItemDeleted {
                item_id: item(1),
                space_id: space(9),
                added_by: other_owner(),
                bytes: ByteCount::new(100),
            },
            occurred_at: at(30),
            resulting_generation: generation,
        });
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord),
            "fingerprint ReleaseItem lệch space/added_by"
        );

        // Fingerprint purge tại at(500) mà mục Released hết retention
        // (giải phóng at(20), retention 100) vẫn còn theo dõi.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        release_upload_closed(&mut ledger, 1, 100, 20).unwrap();
        reserve(&mut ledger, 2, 1, owner(), 50, 30).unwrap();
        release_upload_closed(&mut ledger, 2, 50, 40).unwrap();
        let mut record = ledger.to_record();
        record.entries.truncate(1);
        record.counters.entries_purged = 1;
        record.counters.purge_writes = 1;
        record.generation += 1;
        let generation = record.generation;
        record.last_operation_at = at(500);
        record.last_operation = Some(QuotaOperationFingerprint::Purge {
            operation_id: op(900),
            purge_now: at(500),
            count: 1,
            entries_purged: 1,
            markers_purged: 0,
            resulting_generation: generation,
        });
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord),
            "purge fingerprint còn mục hết retention"
        );

        // Marker giải phóng space count/byte chế, không mục
        // SpaceDeleted còn theo dõi nào chống lưng.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut ledger, 1, 1, 100, 20).unwrap();
        do_release_space(&mut ledger, 1, 30).unwrap();
        let mut record = ledger.to_record();
        record.entries.clear();
        record.markers = vec![QuotaLedgerMarker::SpaceQuotaRelease(SpaceQuotaRelease {
            space_id: space(1),
            released_entry_count: 7,
            released_bytes: 777,
            at: at(30),
        })];
        record.counters.entries_purged = 1;
        record.counters.purge_writes = 1;
        record.generation += 1;
        let generation = record.generation;
        record.last_operation_at = at(500);
        record.last_operation = Some(QuotaOperationFingerprint::Purge {
            operation_id: op(900),
            purge_now: at(500),
            count: 1,
            entries_purged: 1,
            markers_purged: 0,
            resulting_generation: generation,
        });
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord),
            "marker giải phóng space count/byte không chống lưng"
        );

        // Released{ItemDeleted} giải phóng trước genesis của sổ.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut ledger, 1, 1, 100, 20).unwrap();
        release_item_deleted(&mut ledger, 1, 1, owner(), 100, 30).unwrap();
        let mut record = ledger.to_record();
        if let QuotaLedgerEntry::Item { binding, state } = &mut record.entries[0] {
            binding.owner_at_reserve = other_owner();
            binding.actor = other_owner();
            binding.reserved_at = at(-1000);
            binding.deadline = at(-500);
            *state = QuotaItemEntryState::Released {
                cause: QuotaReleaseCause::ItemDeleted,
                converted_at: Some(at(-900)),
                released_at: at(-800),
            };
        }
        record.counters.entries_transferred_in = 1;
        record.counters.entries_purged = 1;
        record.counters.transfer_writes = 1;
        record.counters.purge_writes = 1;
        record.counters.markers_purged = 1;
        record.generation = 6;
        record.last_operation_at = at(500);
        record.last_operation = Some(QuotaOperationFingerprint::Purge {
            operation_id: op(900),
            purge_now: at(500),
            count: 2,
            entries_purged: 1,
            markers_purged: 1,
            resulting_generation: 6,
        });
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord),
            "ItemDeleted giải phóng trước genesis"
        );
    }

    #[test]
    fn qa_phase_operation_matrix_open_closed_deleted() {
        // Open: xóa sổ (rỗng hay có mục) đều sai trạng thái, các
        // đường ghi thường còn lại xét ở các test qa khác.
        let mut open = new_ledger(owner());
        assert_eq!(
            open.delete(op(960), at(10)).err(),
            Some(QuotaLedgerError::InvalidState)
        );
        reserve(&mut open, 1, 1, owner(), 100, 10).unwrap();
        assert_eq!(
            open.delete(op(961), at(20)).err(),
            Some(QuotaLedgerError::InvalidState)
        );

        // Closed còn dấu vết mọi loại: thử lại exact từng đường là
        // AlreadyApplied, mutation mới từng đường là InvalidPhase
        // (trừ purge/xóa), dấu vết lệch mốc là xung đột.
        let mut closed = new_ledger(owner());
        reserve(&mut closed, 1, 1, owner(), 100, 10).unwrap();
        release_upload_closed(&mut closed, 1, 100, 20).unwrap();
        hold(&mut closed, 1, 1, 50, 10_000, 25).unwrap();
        release_migration(&mut closed, 1, 1, 50, 30).unwrap();
        do_release_space(&mut closed, 9, 40).unwrap();
        closed
            .close(
                VerifiedQuotaCloseAssertion::from_server_verification(owner(), at(50)),
                op(950),
                at(50),
            )
            .unwrap();
        let generation = closed.generation();
        let retry_binding = binding(1, 1, owner(), owner(), 100, 10, false);
        assert_eq!(
            reserve_full(
                &mut closed,
                retry_binding,
                ByteCount::ZERO,
                None,
                op(101),
                60
            )
            .unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        assert_eq!(
            closed
                .release_item(
                    VerifiedQuotaReleaseAssertion::from_server_verification(
                        owner(),
                        VerifiedQuotaReleaseCause::UploadClosed {
                            item_id: item(1),
                            bytes: ByteCount::new(100),
                        },
                        at(20),
                    ),
                    op(301),
                    at(60),
                )
                .unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        assert_eq!(
            closed
                .hold_migration_copy(
                    VerifiedQuotaMigrationHoldAssertion::from_server_verification(
                        owner(),
                        migration(1),
                        space(1),
                        destination(1),
                        destination(2),
                        ByteCount::new(50),
                        ByteCount::ZERO,
                        at(25),
                    ),
                    op(501),
                    at(60),
                )
                .unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        assert_eq!(
            closed
                .release_migration_copy(
                    VerifiedQuotaReleaseAssertion::from_server_verification(
                        owner(),
                        VerifiedQuotaReleaseCause::MigrationTerminal {
                            migration_id: migration(1),
                            space_id: space(1),
                            bytes: ByteCount::new(50),
                        },
                        at(30),
                    ),
                    op(601),
                    at(60),
                )
                .unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        assert_eq!(
            closed
                .release_space(
                    VerifiedQuotaReleaseAssertion::from_server_verification(
                        owner(),
                        VerifiedQuotaReleaseCause::SpaceDeleted { space_id: space(9) },
                        at(40),
                    ),
                    op(709),
                    at(60),
                )
                .unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        assert_eq!(
            closed
                .close(
                    VerifiedQuotaCloseAssertion::from_server_verification(owner(), at(50)),
                    op(951),
                    at(60),
                )
                .unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        assert_eq!(closed.generation(), generation);
        // Mutation mới ở Closed.
        assert_eq!(
            reserve(&mut closed, 2, 1, owner(), 1, 60).err(),
            Some(QuotaLedgerError::InvalidPhase)
        );
        assert_eq!(
            hold(&mut closed, 2, 1, 0, 10_000, 60).err(),
            Some(QuotaLedgerError::InvalidPhase)
        );
        assert_eq!(
            convert(&mut closed, 99, 1, 1, 60).err(),
            Some(QuotaLedgerError::InvalidPhase)
        );
        assert_eq!(
            convert(&mut closed, 1, 1, 100, 60).err(),
            Some(QuotaLedgerError::InvalidPhase)
        );
        assert_eq!(
            release_item_deleted(&mut closed, 1, 1, owner(), 100, 60).err(),
            Some(QuotaLedgerError::InvalidPhase)
        );
        assert_eq!(
            release_migration(&mut closed, 1, 1, 51, 60).err(),
            Some(QuotaLedgerError::InvalidPhase)
        );
        assert_eq!(
            do_release_space(&mut closed, 8, 60).err(),
            Some(QuotaLedgerError::InvalidPhase)
        );
        assert_eq!(
            closed
                .release_space(
                    VerifiedQuotaReleaseAssertion::from_server_verification(
                        owner(),
                        VerifiedQuotaReleaseCause::SpaceDeleted { space_id: space(9) },
                        at(55),
                    ),
                    op(709),
                    at(60),
                )
                .err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        let mut other = new_ledger(other_owner());
        assert_eq!(
            do_transfer(&mut closed, &mut other, 1, 1, 800, 60).err(),
            Some(QuotaLedgerError::InvalidPhase)
        );
        assert_eq!(
            do_transfer(&mut other, &mut closed, 1, 1, 800, 60).err(),
            Some(QuotaLedgerError::InvalidPhase)
        );
        assert_eq!(other.generation(), 1);
        assert_eq!(
            closed
                .close(
                    VerifiedQuotaCloseAssertion::from_server_verification(owner(), at(55)),
                    op(952),
                    at(60),
                )
                .err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        assert_eq!(
            closed
                .close(
                    VerifiedQuotaCloseAssertion::from_server_verification(member(), at(50)),
                    op(953),
                    at(60),
                )
                .err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        // Purge chạy ở Closed (NoChange rồi Applied từng mốc), xóa
        // khi còn mục/marker bị từ chối.
        assert_eq!(
            closed.purge_terminal(op(900), at(119)).unwrap(),
            QuotaLedgerOutcome::NoChange
        );
        assert_applied(
            closed.purge_terminal(op(900), at(120)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 1 },
        );
        assert_eq!(
            closed.delete(op(960), at(121)).err(),
            Some(QuotaLedgerError::InvalidState)
        );

        // Chuyển chủ thử lại exact khi cả hai sổ đã Closed vẫn
        // AlreadyApplied theo marker; chuyển mới thì InvalidPhase.
        let mut from = new_ledger(owner());
        let mut to = new_ledger(other_owner());
        reserve(&mut from, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut from, 1, 1, 100, 20).unwrap();
        do_transfer(&mut from, &mut to, 1, 1, 800, 30).unwrap();
        release_item_deleted(&mut to, 1, 1, owner(), 100, 40).unwrap();
        from.close(
            VerifiedQuotaCloseAssertion::from_server_verification(owner(), at(50)),
            op(950),
            at(50),
        )
        .unwrap();
        to.close(
            VerifiedQuotaCloseAssertion::from_server_verification(other_owner(), at(50)),
            op(950),
            at(50),
        )
        .unwrap();
        let (out, inbound) = AccountQuotaLedger::transfer_space_accounting(
            &mut from,
            &mut to,
            VerifiedQuotaTransferAssertion::from_server_verification(
                space(1),
                owner(),
                other_owner(),
                transfer(1),
                at(30),
            ),
            op(800),
            at(60),
        )
        .unwrap();
        assert_eq!(out, QuotaLedgerOutcome::AlreadyApplied);
        assert_eq!(inbound, QuotaLedgerOutcome::AlreadyApplied);
        assert_eq!(
            do_transfer(&mut from, &mut to, 2, 2, 801, 60).err(),
            Some(QuotaLedgerError::InvalidPhase)
        );

        // Deleted: mọi thao tác, kể cả thử lại exact và chuyển chủ
        // hai chiều, đều InvalidPhase không mutate phía nào.
        let mut deleted = new_ledger(owner());
        deleted
            .close(
                VerifiedQuotaCloseAssertion::from_server_verification(owner(), at(10)),
                op(950),
                at(10),
            )
            .unwrap();
        deleted.delete(op(960), at(20)).unwrap();
        let generation = deleted.generation();
        assert_eq!(
            reserve(&mut deleted, 1, 1, owner(), 1, 30).err(),
            Some(QuotaLedgerError::InvalidPhase)
        );
        assert_eq!(
            convert(&mut deleted, 1, 1, 1, 30).err(),
            Some(QuotaLedgerError::InvalidPhase)
        );
        assert_eq!(
            release_upload_closed(&mut deleted, 1, 1, 30).err(),
            Some(QuotaLedgerError::InvalidPhase)
        );
        assert_eq!(
            hold(&mut deleted, 1, 1, 0, 10_000, 30).err(),
            Some(QuotaLedgerError::InvalidPhase)
        );
        assert_eq!(
            release_migration(&mut deleted, 1, 1, 0, 30).err(),
            Some(QuotaLedgerError::InvalidPhase)
        );
        assert_eq!(
            do_release_space(&mut deleted, 1, 30).err(),
            Some(QuotaLedgerError::InvalidPhase)
        );
        assert_eq!(
            deleted.purge_terminal(op(900), at(30)).err(),
            Some(QuotaLedgerError::InvalidPhase)
        );
        assert_eq!(
            deleted
                .close(
                    VerifiedQuotaCloseAssertion::from_server_verification(owner(), at(10)),
                    op(950),
                    at(30),
                )
                .err(),
            Some(QuotaLedgerError::InvalidPhase)
        );
        assert_eq!(
            deleted.delete(op(960), at(30)).err(),
            Some(QuotaLedgerError::InvalidPhase)
        );
        let mut other = new_ledger(other_owner());
        assert_eq!(
            do_transfer(&mut deleted, &mut other, 1, 1, 800, 30).err(),
            Some(QuotaLedgerError::InvalidPhase)
        );
        assert_eq!(
            do_transfer(&mut other, &mut deleted, 1, 1, 800, 30).err(),
            Some(QuotaLedgerError::InvalidPhase)
        );
        assert_eq!(deleted.generation(), generation);
        assert_eq!(other.generation(), 1);
        assert_totals(&deleted, 0, 0, 0);
    }

    #[test]
    fn qa_admission_byte_boundaries_zero_max_provider_destinations() {
        // Limit 0: đặt chỗ 1 byte chặn; giữ bản sao trên sổ trống qua
        // kể cả total lớn (miễn tính trùng, committed 0 <= limit),
        // giữ thứ hai cùng space bị một-lần-chạy chặn.
        let mut ledger = new_ledger(owner());
        assert_eq!(
            reserve_full(
                &mut ledger,
                binding(1, 1, owner(), owner(), 1, 10, false),
                ByteCount::ZERO,
                None,
                op(1),
                10,
            )
            .err(),
            Some(QuotaLedgerError::AppQuotaExceeded {
                shortfall: ByteCount::new(1)
            })
        );
        assert!(hold(&mut ledger, 1, 1, 0, 0, 10).is_ok());
        assert_eq!(
            hold(&mut ledger, 2, 1, 1, 0, 20).err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        assert!(hold(&mut ledger, 2, 2, u64::MAX, 0, 20).is_ok());
        assert_totals(&ledger, 0, 0, u128::from(u64::MAX));
        assert_eq!(ledger.tracked_count(), 2);

        // Provider Some(0) chặn riêng provider; None là app-only
        // không tính vào provider; Some đúng từng byte qua, thêm
        // 1 byte chặn; cả hai giới hạn cùng chặn mang cả hai
        // shortfall.
        let mut ledger = new_ledger(owner());
        let provider_zero = binding(1, 1, owner(), owner(), 1, 10, true);
        let error = reserve_full(
            &mut ledger,
            provider_zero,
            ByteCount::new(1000),
            Some(ByteCount::ZERO),
            op(1),
            10,
        )
        .err()
        .unwrap();
        assert_eq!(
            error,
            QuotaLedgerError::ProviderCapacityExceeded {
                shortfall: ByteCount::new(1)
            }
        );
        assert_eq!(error.public_code(), "quota.provider_capacity_exceeded");
        reserve_full(
            &mut ledger,
            binding(1, 1, owner(), owner(), 1, 10, false),
            ByteCount::new(1000),
            None,
            op(1),
            10,
        )
        .unwrap();
        assert_eq!(ledger.provider_reserved_bytes(destination(1)), 0);
        reserve_full(
            &mut ledger,
            binding(2, 1, owner(), owner(), 1, 20, true),
            ByteCount::new(1000),
            Some(ByteCount::new(1)),
            op(2),
            20,
        )
        .unwrap();
        assert_eq!(ledger.provider_reserved_bytes(destination(1)), 1);
        assert_eq!(
            reserve_full(
                &mut ledger,
                binding(3, 1, owner(), owner(), 1, 30, true),
                ByteCount::new(1000),
                Some(ByteCount::new(1)),
                op(3),
                30,
            )
            .err(),
            Some(QuotaLedgerError::ProviderCapacityExceeded {
                shortfall: ByteCount::new(1)
            })
        );
        let both = reserve_full(
            &mut ledger,
            binding(3, 1, owner(), owner(), 1, 30, true),
            ByteCount::new(2),
            Some(ByteCount::new(1)),
            op(3),
            30,
        )
        .err()
        .unwrap();
        assert_eq!(
            both,
            QuotaLedgerError::BothQuotaExceeded {
                app_shortfall: ByteCount::new(1),
                provider_shortfall: ByteCount::new(1),
            }
        );
        assert_eq!(both.public_code(), "quota.app_quota_exceeded");

        // Biên u64::MAX từng byte: đặt chỗ MAX vừa limit/provider
        // MAX, giữ 0 qua, mọi 1 byte thêm đều chặn shortfall 1.
        let mut ledger = new_ledger(owner());
        reserve_full(
            &mut ledger,
            binding(1, 1, owner(), owner(), u64::MAX, 10, true),
            ByteCount::new(u64::MAX),
            Some(ByteCount::new(u64::MAX)),
            op(1),
            10,
        )
        .unwrap();
        assert_eq!(
            ledger.provider_reserved_bytes(destination(1)),
            u128::from(u64::MAX)
        );
        assert!(hold(&mut ledger, 1, 1, 0, u64::MAX, 20).is_ok());
        assert_eq!(
            reserve_full(
                &mut ledger,
                binding(2, 1, owner(), owner(), 1, 30, false),
                ByteCount::new(u64::MAX),
                None,
                op(2),
                30,
            )
            .err(),
            Some(QuotaLedgerError::AppQuotaExceeded {
                shortfall: ByteCount::new(1)
            })
        );
        // Committed MAX > limit MAX-1: giữ mới chặn shortfall exact 1
        // dù total của lần giữ không cộng vào admission.
        assert_eq!(
            hold(&mut ledger, 2, 2, 1, u64::MAX - 1, 30).err(),
            Some(QuotaLedgerError::AppQuotaExceeded {
                shortfall: ByteCount::new(1)
            })
        );
        convert(&mut ledger, 1, 1, u64::MAX, 40).unwrap();
        assert_eq!(ledger.provider_reserved_bytes(destination(1)), 0);
        assert_totals(&ledger, u128::from(u64::MAX), 0, 0);
        release_item_deleted(&mut ledger, 1, 1, owner(), u64::MAX, 50).unwrap();
        release_migration(&mut ledger, 1, 1, 0, 60).unwrap();
        assert_totals(&ledger, 0, 0, 0);

        // Cầu thang từng byte quanh limit và provider theo đích:
        // đích này đầy không chặn đích khác, app vẫn tính toàn cục.
        let mut ledger = new_ledger(owner());
        let mut first = binding(1, 1, owner(), owner(), 60, 10, true);
        first.destination = destination(1);
        reserve_full(
            &mut ledger,
            first,
            ByteCount::new(121),
            Some(ByteCount::new(60)),
            op(1),
            10,
        )
        .unwrap();
        let mut second = binding(2, 2, owner(), owner(), 60, 20, true);
        second.destination = destination(2);
        reserve_full(
            &mut ledger,
            second,
            ByteCount::new(121),
            Some(ByteCount::new(60)),
            op(2),
            20,
        )
        .unwrap();
        assert_eq!(ledger.provider_reserved_bytes(destination(1)), 60);
        assert_eq!(ledger.provider_reserved_bytes(destination(2)), 60);
        assert_eq!(ledger.provider_reserved_bytes(destination(3)), 0);
        let mut blocked = binding(3, 1, owner(), owner(), 1, 30, true);
        blocked.destination = destination(1);
        assert_eq!(
            reserve_full(
                &mut ledger,
                blocked,
                ByteCount::new(121),
                Some(ByteCount::new(60)),
                op(3),
                30,
            )
            .err(),
            Some(QuotaLedgerError::ProviderCapacityExceeded {
                shortfall: ByteCount::new(1)
            })
        );
        let mut exact = binding(3, 2, owner(), owner(), 1, 30, true);
        exact.destination = destination(2);
        reserve_full(
            &mut ledger,
            exact,
            ByteCount::new(121),
            Some(ByteCount::new(61)),
            op(3),
            30,
        )
        .unwrap();
        assert_totals(&ledger, 0, 121, 0);
        convert(&mut ledger, 1, 1, 60, 40).unwrap();
        assert_eq!(ledger.provider_reserved_bytes(destination(1)), 0);
        assert_eq!(ledger.provider_reserved_bytes(destination(2)), 61);
        release_upload_closed(&mut ledger, 3, 1, 50).unwrap();
        assert_eq!(ledger.provider_reserved_bytes(destination(2)), 60);
    }

    #[test]
    fn qa_totals_multiple_spaces_destinations_and_over_u64_via_transfer() {
        // Tổng app cộng mọi space, provider chỉ Reserved đúng đích.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut ledger, 1, 1, 100, 20).unwrap();
        let mut provider_item = binding(2, 2, member(), owner(), 40, 30, true);
        provider_item.destination = destination(2);
        reserve_full(
            &mut ledger,
            provider_item,
            ByteCount::new(10_000),
            Some(ByteCount::new(40)),
            op(2),
            30,
        )
        .unwrap();
        reserve(&mut ledger, 3, 3, owner(), 7, 40).unwrap();
        hold(&mut ledger, 1, 2, 13, 10_000, 50).unwrap();
        hold(&mut ledger, 2, 3, 0, 10_000, 60).unwrap();
        assert_totals(&ledger, 100, 47, 13);
        assert_eq!(ledger.totals().committed_bytes(), 160);
        assert_eq!(ledger.provider_reserved_bytes(destination(1)), 0);
        assert_eq!(ledger.provider_reserved_bytes(destination(2)), 40);
        release_migration(&mut ledger, 1, 2, 13, 70).unwrap();
        assert_totals(&ledger, 100, 47, 0);

        // Used vượt u64::MAX qua nhận chuyển chủ hai lần: totals
        // exact u128, admission shortfall kẹp MAX, giải phóng space
        // byte MAX exact, bản ghi dựng lại được.
        let mut main = new_ledger(owner());
        reserve_full(
            &mut main,
            binding(1, 1, owner(), owner(), u64::MAX, 10, false),
            ByteCount::new(u64::MAX),
            None,
            op(1),
            10,
        )
        .unwrap();
        convert(&mut main, 1, 1, u64::MAX, 20).unwrap();
        for (account, space_raw, item_raw, t) in [
            (other_owner(), 2_u128, 2_u128, 30_i64),
            (member(), 3_u128, 3_u128, 50_i64),
        ] {
            let mut source = new_ledger(account);
            let source_binding = binding(item_raw, space_raw, account, account, u64::MAX, t, false);
            reserve_full(
                &mut source,
                source_binding,
                ByteCount::new(u64::MAX),
                None,
                op(item_raw),
                t,
            )
            .unwrap();
            convert(&mut source, item_raw, space_raw, u64::MAX, t + 10).unwrap();
            do_transfer(
                &mut source,
                &mut main,
                space_raw,
                space_raw,
                800 + space_raw,
                t + 20,
            )
            .unwrap();
        }
        assert_totals(&main, 3 * u128::from(u64::MAX), 0, 0);
        assert_eq!(
            reserve_full(
                &mut main,
                binding(9, 9, owner(), owner(), 1, 90, true),
                ByteCount::new(u64::MAX),
                Some(ByteCount::new(u64::MAX)),
                op(9),
                90,
            )
            .err(),
            Some(QuotaLedgerError::AppQuotaExceeded {
                shortfall: ByteCount::new(u64::MAX)
            })
        );
        assert_eq!(
            hold(&mut main, 9, 9, 0, u64::MAX, 90).err(),
            Some(QuotaLedgerError::AppQuotaExceeded {
                shortfall: ByteCount::new(u64::MAX)
            })
        );
        assert_applied(
            do_release_space(&mut main, 2, 100).unwrap(),
            QuotaLedgerEffect::SpaceQuotaReleased {
                space_id: space(2),
                entry_count: 1,
                bytes: u128::from(u64::MAX),
            },
        );
        assert_totals(&main, 2 * u128::from(u64::MAX), 0, 0);
        let rebuilt = rehydrate_record(main.to_record()).unwrap();
        assert_eq!(rebuilt.totals(), main.totals());
        assert_eq!(rebuilt.generation(), main.generation());
    }

    #[test]
    fn qa_reserve_convert_release_all_causes_interleaved_invariants() {
        // Bốn nguyên nhân giải phóng xen kẽ nhau trên bốn space:
        // tổng/generation/tracked đối chiếu sau từng lần ghi, lỗi
        // và thử lại chen giữa không đổi generation.
        let mut ledger = new_ledger(owner());
        let mut writes = 0_u64;
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        writes += 1;
        assert_totals(&ledger, 0, 100, 0);
        reserve(&mut ledger, 2, 2, member(), 50, 20).unwrap();
        writes += 1;
        assert_totals(&ledger, 0, 150, 0);
        hold(&mut ledger, 1, 4, 40, 10_000, 30).unwrap();
        writes += 1;
        assert_totals(&ledger, 0, 150, 40);
        convert(&mut ledger, 1, 1, 100, 40).unwrap();
        writes += 1;
        assert_totals(&ledger, 100, 50, 40);
        reserve(&mut ledger, 3, 3, owner(), 70, 50).unwrap();
        writes += 1;
        assert_totals(&ledger, 100, 120, 40);
        assert_applied(
            release_upload_closed(&mut ledger, 2, 50, 60).unwrap(),
            QuotaLedgerEffect::QuotaReleased {
                item_id: item(2),
                bytes: ByteCount::new(50),
                cause: QuotaReleaseCause::UploadClosed,
            },
        );
        writes += 1;
        assert_totals(&ledger, 100, 70, 40);
        // Convert mục đã giải phóng UploadClosed: sai trạng thái.
        assert_eq!(
            convert(&mut ledger, 2, 2, 50, 65).err(),
            Some(QuotaLedgerError::InvalidState)
        );
        assert_eq!(ledger.generation(), 1 + writes);
        convert(&mut ledger, 3, 3, 70, 70).unwrap();
        writes += 1;
        assert_totals(&ledger, 170, 0, 40);
        reserve(&mut ledger, 4, 3, member(), 30, 80).unwrap();
        writes += 1;
        assert_totals(&ledger, 170, 30, 40);
        assert_applied(
            release_migration(&mut ledger, 1, 4, 40, 90).unwrap(),
            QuotaLedgerEffect::MigrationQuotaReleased {
                migration_id: migration(1),
                bytes: ByteCount::new(40),
            },
        );
        writes += 1;
        assert_totals(&ledger, 170, 30, 0);
        convert(&mut ledger, 4, 3, 30, 100).unwrap();
        writes += 1;
        assert_totals(&ledger, 200, 0, 0);
        assert_applied(
            release_item_deleted(&mut ledger, 1, 1, owner(), 100, 110).unwrap(),
            QuotaLedgerEffect::QuotaReleased {
                item_id: item(1),
                bytes: ByteCount::new(100),
                cause: QuotaReleaseCause::ItemDeleted,
            },
        );
        writes += 1;
        assert_totals(&ledger, 100, 0, 0);
        assert_applied(
            do_release_space(&mut ledger, 3, 120).unwrap(),
            QuotaLedgerEffect::SpaceQuotaReleased {
                space_id: space(3),
                entry_count: 2,
                bytes: 100,
            },
        );
        writes += 1;
        assert_totals(&ledger, 0, 0, 0);
        assert_eq!(ledger.generation(), 1 + writes);
        assert_eq!(ledger.tracked_count(), 6);
        // Giải phóng lại mục SpaceDeleted theo đường từng mục là
        // xung đột; thử lại exact release space là AlreadyApplied.
        assert_eq!(
            release_upload_closed(&mut ledger, 3, 70, 130).err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        assert_eq!(
            ledger
                .release_space(
                    VerifiedQuotaReleaseAssertion::from_server_verification(
                        owner(),
                        VerifiedQuotaReleaseCause::SpaceDeleted { space_id: space(3) },
                        at(120),
                    ),
                    op(703),
                    at(130),
                )
                .unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        assert_eq!(ledger.generation(), 1 + writes);
        assert_eq!(
            ledger.counters(),
            QuotaLedgerCounters {
                entries_created: 5,
                entries_purged: 0,
                entries_transferred_in: 0,
                entries_transferred_out: 0,
                markers_purged: 0,
                reserve_writes: 4,
                convert_writes: 3,
                release_writes: 2,
                hold_writes: 1,
                migration_release_writes: 1,
                space_release_writes: 1,
                transfer_writes: 0,
                purge_writes: 0,
                close_writes: 0,
                delete_writes: 0,
            }
        );
        let rebuilt = rehydrate_record(ledger.to_record()).unwrap();
        assert_eq!(rebuilt.counters(), ledger.counters());
        assert_eq!(rebuilt.tracked_count(), 6);
    }

    #[test]
    fn qa_transfer_many_empty_over_limit_full_cap_and_chain() {
        // Nhiều mục Used chuyển cùng lúc vào sổ đích đã đầy trần và
        // sẽ vượt mọi limit: không xét limit/trần phía nhận,
        // tombstone + space khác ở lại nguồn.
        let mut from = new_ledger(owner());
        let mut t = 0_i64;
        for raw in 1..=5_u128 {
            let bytes = raw as u64 * 10;
            let actor = if raw % 2 == 0 { member() } else { owner() };
            t += 10;
            reserve(&mut from, raw, 1, actor, bytes, t).unwrap();
            t += 10;
            convert(&mut from, raw, 1, bytes, t).unwrap();
        }
        reserve(&mut from, 6, 1, owner(), 60, 110).unwrap();
        convert(&mut from, 6, 1, 60, 120).unwrap();
        release_item_deleted(&mut from, 6, 1, owner(), 60, 130).unwrap();
        reserve(&mut from, 7, 2, owner(), 999, 140).unwrap();
        convert(&mut from, 7, 2, 999, 150).unwrap();
        let mut to = AccountQuotaLedger::create(other_owner(), policy(3, 100), at(0)).unwrap();
        reserve(&mut to, 50, 9, other_owner(), 5, 10).unwrap();
        convert(&mut to, 50, 9, 5, 20).unwrap();
        let (out, inbound) = do_transfer(&mut from, &mut to, 1, 1, 800, 160).unwrap();
        assert_applied(
            out,
            QuotaLedgerEffect::QuotaTransferredOut {
                space_id: space(1),
                entry_count: 5,
                bytes: 150,
            },
        );
        assert_applied(
            inbound,
            QuotaLedgerEffect::QuotaTransferredIn {
                space_id: space(1),
                entry_count: 5,
                bytes: 150,
            },
        );
        assert_totals(&from, 999, 0, 0);
        assert_eq!(from.tracked_count(), 3);
        assert_totals(&to, 155, 0, 0);
        assert_eq!(to.tracked_count(), 7);
        assert!(to.tracked_count() > to.policy().max_tracked_entries);
        assert_eq!(from.counters().entries_transferred_out, 5);
        assert_eq!(to.counters().entries_transferred_in, 5);
        assert_eq!(
            to.expected_item_binding(item(2)).unwrap().classification,
            QuotaItemClassification::MemberAdded
        );
        assert!(rehydrate_record(from.to_record()).is_ok());
        assert!(rehydrate_record(to.to_record()).is_ok());

        // Space rỗng chỉ còn tombstone Item + Migration: chuyển 0
        // mục, đích đặt chỗ mới vào space được, nguồn thì không.
        let mut from = new_ledger(owner());
        reserve(&mut from, 1, 1, owner(), 10, 10).unwrap();
        release_upload_closed(&mut from, 1, 10, 20).unwrap();
        hold(&mut from, 1, 1, 10, 10_000, 30).unwrap();
        release_migration(&mut from, 1, 1, 10, 40).unwrap();
        let mut to = AccountQuotaLedger::create(other_owner(), policy(1, 100), at(0)).unwrap();
        let (out, inbound) = do_transfer(&mut from, &mut to, 1, 1, 800, 50).unwrap();
        assert_applied(
            out,
            QuotaLedgerEffect::QuotaTransferredOut {
                space_id: space(1),
                entry_count: 0,
                bytes: 0,
            },
        );
        assert_applied(
            inbound,
            QuotaLedgerEffect::QuotaTransferredIn {
                space_id: space(1),
                entry_count: 0,
                bytes: 0,
            },
        );
        assert_eq!(
            reserve(&mut from, 2, 1, owner(), 1, 60).err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        // Trần đích 1 đã đầy marker: đặt chỗ mới chặn trần, không
        // phải marker chuyển vào chặn.
        assert_eq!(
            reserve(&mut to, 2, 1, other_owner(), 1, 60).err(),
            Some(QuotaLedgerError::LedgerFull)
        );

        // Chuỗi A -> B -> C: B giữ marker In + Out cùng space, C
        // giải phóng được, chuyển ngược về A/B còn marker đều xung
        // đột, mọi sổ dựng lại được.
        let mut a = new_ledger(owner());
        let mut b = new_ledger(other_owner());
        let mut c = new_ledger(member());
        reserve(&mut a, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut a, 1, 1, 100, 20).unwrap();
        do_transfer(&mut a, &mut b, 1, 1, 800, 30).unwrap();
        reserve(&mut b, 2, 1, other_owner(), 50, 40).unwrap();
        convert(&mut b, 2, 1, 50, 50).unwrap();
        do_transfer(&mut b, &mut c, 1, 2, 801, 60).unwrap();
        assert_totals(&a, 0, 0, 0);
        assert_totals(&b, 0, 0, 0);
        assert_totals(&c, 150, 0, 0);
        assert_eq!(b.tracked_count(), 2);
        assert!(rehydrate_record(a.to_record()).is_ok());
        assert!(rehydrate_record(b.to_record()).is_ok());
        assert!(rehydrate_record(c.to_record()).is_ok());
        assert_eq!(
            do_transfer(&mut c, &mut b, 1, 3, 802, 70).err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        assert_eq!(
            do_transfer(&mut c, &mut a, 1, 4, 803, 70).err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        release_item_deleted(&mut c, 1, 1, owner(), 100, 80).unwrap();
        assert_totals(&c, 50, 0, 0);

        // Nghĩa vụ space khác không chặn chuyển; Reserved/Held cùng
        // space chặn từng loại, giải phóng xong mới chuyển được.
        let mut from = new_ledger(owner());
        let mut to = new_ledger(other_owner());
        reserve(&mut from, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut from, 1, 1, 100, 20).unwrap();
        reserve(&mut from, 2, 2, owner(), 10, 30).unwrap();
        hold(&mut from, 1, 2, 10, 10_000, 40).unwrap();
        do_transfer(&mut from, &mut to, 1, 1, 800, 50).unwrap();
        assert_totals(&from, 0, 10, 10);

        let mut from = new_ledger(owner());
        let mut to = new_ledger(other_owner());
        reserve(&mut from, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut from, 1, 1, 100, 20).unwrap();
        reserve(&mut from, 2, 1, owner(), 10, 30).unwrap();
        assert_eq!(
            do_transfer(&mut from, &mut to, 1, 1, 800, 40).err(),
            Some(QuotaLedgerError::InvalidState)
        );
        release_upload_closed(&mut from, 2, 10, 50).unwrap();
        hold(&mut from, 1, 1, 10, 10_000, 60).unwrap();
        assert_eq!(
            do_transfer(&mut from, &mut to, 1, 1, 800, 70).err(),
            Some(QuotaLedgerError::InvalidState)
        );
        release_migration(&mut from, 1, 1, 10, 80).unwrap();
        do_transfer(&mut from, &mut to, 1, 1, 800, 90).unwrap();
        assert_totals(&to, 100, 0, 0);

        // Đích đã có tombstone/marker của space (dù không mục
        // active) đều chặn nhận chuyển, không mutate hai phía.
        for setup in 0..2 {
            let mut from = new_ledger(owner());
            let mut to = new_ledger(other_owner());
            reserve(&mut from, 1, 1, owner(), 100, 10).unwrap();
            convert(&mut from, 1, 1, 100, 20).unwrap();
            if setup == 0 {
                reserve(&mut to, 9, 1, other_owner(), 10, 10).unwrap();
                release_upload_closed(&mut to, 9, 10, 20).unwrap();
            } else {
                do_release_space(&mut to, 1, 10).unwrap();
            }
            let from_generation = from.generation();
            let to_generation = to.generation();
            assert_eq!(
                do_transfer(&mut from, &mut to, 1, 1, 800, 30).err(),
                Some(QuotaLedgerError::OperationConflict),
                "setup={setup}"
            );
            assert_eq!(from.generation(), from_generation);
            assert_eq!(to.generation(), to_generation);
            assert_totals(&from, 100, 0, 0);
            assert_totals(&to, 0, 0, 0);
        }
    }

    #[test]
    fn qa_migration_hold_release_interleaved_with_reserve_admission() {
        // Bản sao còn TTL miễn tính trùng: đặt chỗ tới đúng limit qua
        // dù bản sao 300 đang Held; thêm 1 byte mới chặn.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 600, 10).unwrap();
        convert(&mut ledger, 1, 1, 600, 20).unwrap();
        hold(&mut ledger, 1, 1, 300, 1000, 30).unwrap();
        reserve_full(
            &mut ledger,
            binding(2, 1, owner(), owner(), 400, 40, false),
            ByteCount::new(1000),
            None,
            op(2),
            40,
        )
        .unwrap();
        assert_totals(&ledger, 600, 400, 300);
        assert_eq!(
            reserve_full(
                &mut ledger,
                binding(3, 1, owner(), owner(), 1, 50, false),
                ByteCount::new(1000),
                None,
                op(3),
                50,
            )
            .err(),
            Some(QuotaLedgerError::AppQuotaExceeded {
                shortfall: ByteCount::new(1)
            })
        );
        // Giữ thứ hai cùng space còn Held bị một-lần-chạy chặn;
        // committed đúng limit thì giữ space khác total lớn vẫn qua
        // (không cộng total lần này) — xét ở test biên riêng.
        assert_eq!(
            hold(&mut ledger, 2, 1, 0, 1000, 50).err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        convert(&mut ledger, 2, 1, 400, 60).unwrap();
        assert_totals(&ledger, 1000, 0, 300);
        release_migration(&mut ledger, 1, 1, 300, 70).unwrap();
        assert_totals(&ledger, 1000, 0, 0);
        assert_eq!(
            reserve_full(
                &mut ledger,
                binding(3, 1, owner(), owner(), 1, 80, false),
                ByteCount::new(1000),
                None,
                op(3),
                80,
            )
            .err(),
            Some(QuotaLedgerError::AppQuotaExceeded {
                shortfall: ByteCount::new(1)
            })
        );

        // Hai lần giữ hai space ngược hướng đích, giải phóng lệch
        // trục từng loại là generic không mutate, exact mới qua.
        let mut ledger = new_ledger(owner());
        hold(&mut ledger, 1, 1, 100, 10_000, 10).unwrap();
        ledger
            .hold_migration_copy(
                VerifiedQuotaMigrationHoldAssertion::from_server_verification(
                    owner(),
                    migration(2),
                    space(2),
                    destination(2),
                    destination(1),
                    ByteCount::new(50),
                    ByteCount::new(10_000),
                    at(20),
                ),
                op(502),
                at(20),
            )
            .unwrap();
        assert_totals(&ledger, 0, 0, 150);
        let generation = ledger.generation();
        for cause in [
            VerifiedQuotaReleaseCause::MigrationTerminal {
                migration_id: migration(1),
                space_id: space(2),
                bytes: ByteCount::new(100),
            },
            VerifiedQuotaReleaseCause::MigrationTerminal {
                migration_id: migration(1),
                space_id: space(1),
                bytes: ByteCount::new(99),
            },
            VerifiedQuotaReleaseCause::MigrationTerminal {
                migration_id: migration(99),
                space_id: space(1),
                bytes: ByteCount::new(100),
            },
        ] {
            assert_eq!(
                ledger
                    .release_migration_copy(
                        VerifiedQuotaReleaseAssertion::from_server_verification(
                            owner(),
                            cause,
                            at(30),
                        ),
                        op(699),
                        at(30),
                    )
                    .err(),
                Some(QuotaLedgerError::AssertionMismatch)
            );
        }
        assert_eq!(
            ledger
                .release_migration_copy(
                    VerifiedQuotaReleaseAssertion::from_server_verification(
                        member(),
                        VerifiedQuotaReleaseCause::MigrationTerminal {
                            migration_id: migration(1),
                            space_id: space(1),
                            bytes: ByteCount::new(100),
                        },
                        at(30),
                    ),
                    op(699),
                    at(30),
                )
                .err(),
            Some(QuotaLedgerError::AssertionMismatch)
        );
        assert_eq!(ledger.generation(), generation);
        assert_totals(&ledger, 0, 0, 150);
        release_migration(&mut ledger, 2, 2, 50, 40).unwrap();
        assert_totals(&ledger, 0, 0, 100);
        release_migration(&mut ledger, 1, 1, 100, 50).unwrap();
        assert_totals(&ledger, 0, 0, 0);

        // Giữ vào space đã giải phóng/chuyển ra là xung đột; giữ ở
        // sổ nhận sau chuyển vào thì được. Giữ không xét provider:
        // đặt chỗ provider đầy vẫn giữ theo app limit.
        let mut ledger = new_ledger(owner());
        do_release_space(&mut ledger, 1, 10).unwrap();
        assert_eq!(
            hold(&mut ledger, 1, 1, 0, 10_000, 20).err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        let mut from = new_ledger(owner());
        let mut to = new_ledger(other_owner());
        reserve(&mut from, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut from, 1, 1, 100, 20).unwrap();
        do_transfer(&mut from, &mut to, 1, 1, 800, 30).unwrap();
        assert_eq!(
            hold(&mut from, 1, 1, 0, 10_000, 40).err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        hold(&mut to, 1, 1, 100, 1000, 40).unwrap();
        assert_totals(&to, 100, 0, 100);

        let mut ledger = new_ledger(owner());
        reserve_full(
            &mut ledger,
            binding(1, 1, owner(), owner(), 400, 10, true),
            ByteCount::new(1000),
            Some(ByteCount::new(400)),
            op(1),
            10,
        )
        .unwrap();
        hold(&mut ledger, 1, 1, 600, 1000, 20).unwrap();
        assert_totals(&ledger, 0, 400, 600);
        assert_eq!(ledger.provider_reserved_bytes(destination(1)), 400);
        assert_eq!(ledger.provider_reserved_bytes(destination(2)), 0);
    }

    #[test]
    fn qa_purge_retention_second_boundaries_marker_entry_together_nochange_reuse() {
        // Retention 1 giây: đúng mốc giải phóng chưa purge được,
        // một giây sau purge được.
        let mut ledger = AccountQuotaLedger::create(owner(), policy(10, 1), at(0)).unwrap();
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        release_upload_closed(&mut ledger, 1, 100, 20).unwrap();
        assert_eq!(
            ledger.purge_terminal(op(900), at(20)).unwrap(),
            QuotaLedgerOutcome::NoChange
        );
        assert_applied(
            ledger.purge_terminal(op(900), at(21)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 1 },
        );

        // Mục Item + marker cùng mốc hết retention purge cùng lúc;
        // mục Migration còn sàn lịch sử held_at + 30 ngày nên ở lại
        // tới đúng mốc đó mới purge.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        hold(&mut ledger, 1, 1, 50, 10_000, 15).unwrap();
        release_upload_closed(&mut ledger, 1, 100, 20).unwrap();
        release_migration(&mut ledger, 1, 1, 50, 20).unwrap();
        do_release_space(&mut ledger, 9, 20).unwrap();
        assert_eq!(ledger.tracked_count(), 3);
        let generation = ledger.generation();
        assert_eq!(
            ledger.purge_terminal(op(900), at(119)).unwrap(),
            QuotaLedgerOutcome::NoChange
        );
        assert_eq!(ledger.generation(), generation);
        assert_applied(
            ledger.purge_terminal(op(900), at(120)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 2 },
        );
        assert_eq!(ledger.tracked_count(), 1);
        assert_eq!(ledger.counters().entries_purged, 1);
        assert_eq!(ledger.counters().markers_purged, 1);
        assert_eq!(
            ledger.purge_terminal(op(900), at(121)).unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        // Purge mới không còn gì đủ tuổi là NoChange và định danh
        // đó dùng lại cho thao tác khác được.
        assert_eq!(
            ledger.purge_terminal(op(901), at(121)).unwrap(),
            QuotaLedgerOutcome::NoChange
        );
        reserve_full(
            &mut ledger,
            binding(2, 1, owner(), owner(), 1, 130, false),
            ByteCount::new(1000),
            None,
            op(901),
            130,
        )
        .unwrap();
        // Mục di chuyển purge đúng held_at (15) + 30 ngày.
        let migration_floor = 15 + crate::cto_policy::MIGRATION_START_WINDOW_SECS;
        assert_eq!(
            ledger
                .purge_terminal(op(902), at(migration_floor - 1))
                .unwrap(),
            QuotaLedgerOutcome::NoChange
        );
        assert_applied(
            ledger.purge_terminal(op(902), at(migration_floor)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 1 },
        );
        assert_eq!(ledger.tracked_count(), 1); // mục Item đặt chỗ ở trên

        // Hết retention so le từng giây: purge từng phần exact,
        // purge lại cùng mốc với định danh mới là NoChange.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 10, 10).unwrap();
        release_upload_closed(&mut ledger, 1, 10, 20).unwrap();
        reserve(&mut ledger, 2, 1, owner(), 10, 21).unwrap();
        release_upload_closed(&mut ledger, 2, 10, 21).unwrap();
        do_release_space(&mut ledger, 9, 22).unwrap();
        assert_eq!(
            ledger.purge_terminal(op(900), at(119)).unwrap(),
            QuotaLedgerOutcome::NoChange
        );
        assert_applied(
            ledger.purge_terminal(op(900), at(120)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 1 },
        );
        assert_eq!(
            ledger.purge_terminal(op(901), at(120)).unwrap(),
            QuotaLedgerOutcome::NoChange
        );
        assert_applied(
            ledger.purge_terminal(op(901), at(121)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 1 },
        );
        assert_applied(
            ledger.purge_terminal(op(902), at(122)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 1 },
        );
        assert_eq!(ledger.tracked_count(), 0);

        // Mục SpaceDeleted và marker của nó cùng mốc: purge cùng
        // lúc, không bao giờ xóa một phía trước.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut ledger, 1, 1, 100, 20).unwrap();
        do_release_space(&mut ledger, 1, 30).unwrap();
        assert_eq!(
            ledger.purge_terminal(op(900), at(129)).unwrap(),
            QuotaLedgerOutcome::NoChange
        );
        assert_eq!(ledger.tracked_count(), 2);
        assert_applied(
            ledger.purge_terminal(op(900), at(130)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 2 },
        );
        assert_eq!(ledger.tracked_count(), 0);

        // Marker chuyển hai phía purge theo retention từng sổ;
        // mục Used phía nhận không bị purge.
        let mut from = new_ledger(owner());
        let mut to = AccountQuotaLedger::create(other_owner(), policy(1000, 50), at(0)).unwrap();
        reserve(&mut from, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut from, 1, 1, 100, 20).unwrap();
        do_transfer(&mut from, &mut to, 1, 1, 800, 30).unwrap();
        assert_eq!(
            to.purge_terminal(op(900), at(79)).unwrap(),
            QuotaLedgerOutcome::NoChange
        );
        assert_applied(
            to.purge_terminal(op(900), at(80)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 1 },
        );
        assert_totals(&to, 100, 0, 0);
        assert_eq!(
            from.purge_terminal(op(900), at(129)).unwrap(),
            QuotaLedgerOutcome::NoChange
        );
        assert_applied(
            from.purge_terminal(op(900), at(130)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 1 },
        );

        // Mục active không bao giờ purge dù purge rất muộn; tổng
        // không đổi khi purge mục terminal.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        reserve(&mut ledger, 2, 1, owner(), 50, 20).unwrap();
        convert(&mut ledger, 2, 1, 50, 30).unwrap();
        hold(&mut ledger, 1, 1, 25, 10_000, 40).unwrap();
        reserve(&mut ledger, 3, 1, owner(), 10, 50).unwrap();
        release_upload_closed(&mut ledger, 3, 10, 60).unwrap();
        assert_totals(&ledger, 50, 100, 25);
        assert_applied(
            ledger.purge_terminal(op(900), at(100_000)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 1 },
        );
        assert_totals(&ledger, 50, 100, 25);
        assert_eq!(ledger.tracked_count(), 3);

        // NoChange/thử lại/lỗi không ghi nên không đẩy đồng hồ thao
        // tác cuối: thao tác thật mốc sớm hơn lần thử đó vẫn qua.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        assert_eq!(
            ledger.purge_terminal(op(900), at(1000)).unwrap(),
            QuotaLedgerOutcome::NoChange
        );
        convert(&mut ledger, 1, 1, 100, 20).unwrap();
        assert_eq!(
            ledger
                .convert_item_to_used(
                    VerifiedQuotaConvertAssertion::from_server_verification(
                        owner(),
                        item(1),
                        space(1),
                        ByteCount::new(100),
                        at(20),
                    ),
                    op(201),
                    at(1000),
                )
                .unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        assert_eq!(
            reserve_full(
                &mut ledger,
                binding(3, 1, owner(), owner(), 1, 1000, false),
                ByteCount::ZERO,
                None,
                op(3),
                1000,
            )
            .err(),
            Some(QuotaLedgerError::AppQuotaExceeded {
                shortfall: ByteCount::new(101)
            })
        );
        release_item_deleted(&mut ledger, 1, 1, owner(), 100, 30).unwrap();
        assert_totals(&ledger, 0, 0, 0);
    }

    #[test]
    fn qa_close_delete_each_obligation_and_terminal_trace() {
        // Từng loại nghĩa vụ, kể cả Held 0 byte, chặn đóng; mục
        // Released/marker không phải nghĩa vụ.
        for setup in 0..4 {
            let mut ledger = new_ledger(owner());
            match setup {
                0 => {
                    reserve(&mut ledger, 1, 1, owner(), 1, 10).unwrap();
                }
                1 => {
                    reserve(&mut ledger, 1, 1, owner(), 1, 10).unwrap();
                    convert(&mut ledger, 1, 1, 1, 20).unwrap();
                }
                2 => {
                    hold(&mut ledger, 1, 1, 0, 10_000, 10).unwrap();
                }
                _ => {
                    hold(&mut ledger, 1, 1, 100, 10_000, 10).unwrap();
                }
            }
            assert_eq!(
                ledger
                    .close(
                        VerifiedQuotaCloseAssertion::from_server_verification(owner(), at(30)),
                        op(950),
                        at(30),
                    )
                    .err(),
                Some(QuotaLedgerError::InvalidState),
                "setup={setup}"
            );
            assert_eq!(ledger.phase(), QuotaLedgerPhase::Open);
        }
        // Giải phóng space xong mà Reserved/Held còn lại vẫn chặn
        // đóng tới khi dọn theo đường riêng.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut ledger, 1, 1, 100, 20).unwrap();
        reserve(&mut ledger, 2, 1, owner(), 50, 30).unwrap();
        hold(&mut ledger, 1, 1, 25, 10_000, 40).unwrap();
        do_release_space(&mut ledger, 1, 50).unwrap();
        assert_eq!(
            ledger
                .close(
                    VerifiedQuotaCloseAssertion::from_server_verification(owner(), at(60)),
                    op(950),
                    at(60),
                )
                .err(),
            Some(QuotaLedgerError::InvalidState)
        );
        release_upload_closed(&mut ledger, 2, 50, 70).unwrap();
        assert_eq!(
            ledger
                .close(
                    VerifiedQuotaCloseAssertion::from_server_verification(owner(), at(80)),
                    op(950),
                    at(80),
                )
                .err(),
            Some(QuotaLedgerError::InvalidState)
        );
        release_migration(&mut ledger, 1, 1, 25, 90).unwrap();
        assert_applied(
            ledger
                .close(
                    VerifiedQuotaCloseAssertion::from_server_verification(owner(), at(100)),
                    op(950),
                    at(100),
                )
                .unwrap(),
            QuotaLedgerEffect::QuotaLedgerClosed,
        );
        assert_eq!(ledger.closed_at(), Some(at(100)));
        assert_eq!(ledger.counters().close_writes, 1);

        // Xóa chỉ từ Closed rỗng: còn mục Released, marker, hay cả
        // hai đều chặn; purge từng phần vẫn chặn, purge hết mới xóa.
        for setup in 0..3 {
            let mut ledger = new_ledger(owner());
            match setup {
                0 => {
                    reserve(&mut ledger, 1, 1, owner(), 10, 10).unwrap();
                    release_upload_closed(&mut ledger, 1, 10, 20).unwrap();
                }
                1 => {
                    do_release_space(&mut ledger, 9, 20).unwrap();
                }
                _ => {
                    reserve(&mut ledger, 1, 1, owner(), 10, 10).unwrap();
                    convert(&mut ledger, 1, 1, 10, 15).unwrap();
                    do_release_space(&mut ledger, 1, 20).unwrap();
                }
            }
            ledger
                .close(
                    VerifiedQuotaCloseAssertion::from_server_verification(owner(), at(30)),
                    op(950),
                    at(30),
                )
                .unwrap();
            assert_eq!(
                ledger.delete(op(960), at(40)).err(),
                Some(QuotaLedgerError::InvalidState),
                "setup={setup}"
            );
            ledger.purge_terminal(op(900), at(120)).unwrap();
            assert_eq!(ledger.tracked_count(), 0, "setup={setup}");
            // Định danh xóa trùng fingerprint purge cuối là xung đột
            // khóa, định danh khác mới xóa được cùng mốc.
            assert_eq!(
                ledger.delete(op(900), at(120)).err(),
                Some(QuotaLedgerError::OperationConflict),
                "setup={setup}"
            );
            assert_applied(
                ledger.delete(op(960), at(120)).unwrap(),
                QuotaLedgerEffect::QuotaLedgerDeleted,
            );
            assert_eq!(ledger.counters().delete_writes, 1);
            assert!(rehydrate_record(ledger.to_record()).is_ok());
        }

        // Đóng genesis rỗng, trục đóng lệch, định danh đóng trùng
        // purge trước, thử lại đóng sau purge, xóa trùng định danh
        // đóng.
        let mut ledger = new_ledger(owner());
        assert_eq!(
            ledger
                .close(
                    VerifiedQuotaCloseAssertion::from_server_verification(member(), at(10)),
                    op(950),
                    at(10),
                )
                .err(),
            Some(QuotaLedgerError::AssertionMismatch)
        );
        assert_eq!(
            ledger
                .close(
                    VerifiedQuotaCloseAssertion::from_server_verification(owner(), at(11)),
                    op(950),
                    at(10),
                )
                .err(),
            Some(QuotaLedgerError::AssertionMismatch)
        );
        ledger
            .close(
                VerifiedQuotaCloseAssertion::from_server_verification(owner(), at(10)),
                op(950),
                at(10),
            )
            .unwrap();
        assert_eq!(
            ledger.delete(op(950), at(20)).err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        assert_eq!(
            ledger.purge_terminal(op(950), at(20)).err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        assert_eq!(
            ledger.purge_terminal(op(900), at(20)).unwrap(),
            QuotaLedgerOutcome::NoChange
        );
        assert_eq!(
            ledger
                .close(
                    VerifiedQuotaCloseAssertion::from_server_verification(owner(), at(10)),
                    op(951),
                    at(20),
                )
                .unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        ledger.delete(op(960), at(20)).unwrap();
        assert_eq!(ledger.phase(), QuotaLedgerPhase::Deleted);
    }

    #[test]
    fn qa_idempotency_interleaved_operation_id_reuse_and_trace_loss() {
        // Thử lại exact chen giữa nhiều thao tác khác, định danh
        // thao tác khác nhau: dấu vết mục/marker vẫn nhận diện,
        // generation không đổi.
        let mut ledger = new_ledger(owner());
        let mut other = new_ledger(other_owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        reserve(&mut ledger, 2, 1, owner(), 50, 20).unwrap();
        let generation = ledger.generation();
        assert_eq!(
            reserve_full(
                &mut ledger,
                binding(1, 1, owner(), owner(), 100, 10, false),
                ByteCount::ZERO,
                None,
                op(999),
                25,
            )
            .unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        assert_eq!(ledger.generation(), generation);
        convert(&mut ledger, 1, 1, 100, 30).unwrap();
        hold(&mut ledger, 1, 2, 10, 10_000, 40).unwrap();
        assert_eq!(
            ledger
                .convert_item_to_used(
                    VerifiedQuotaConvertAssertion::from_server_verification(
                        owner(),
                        item(1),
                        space(1),
                        ByteCount::new(100),
                        at(30),
                    ),
                    op(998),
                    at(50),
                )
                .unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        release_migration(&mut ledger, 1, 2, 10, 60).unwrap();
        assert_eq!(
            ledger
                .hold_migration_copy(
                    VerifiedQuotaMigrationHoldAssertion::from_server_verification(
                        owner(),
                        migration(1),
                        space(2),
                        destination(1),
                        destination(2),
                        ByteCount::new(10),
                        ByteCount::ZERO,
                        at(40),
                    ),
                    op(997),
                    at(70),
                )
                .unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        release_item_deleted(&mut ledger, 1, 1, owner(), 100, 80).unwrap();
        reserve(&mut ledger, 3, 2, owner(), 10, 90).unwrap();
        assert_eq!(
            ledger
                .release_item(
                    VerifiedQuotaReleaseAssertion::from_server_verification(
                        owner(),
                        VerifiedQuotaReleaseCause::ItemDeleted {
                            item_id: item(1),
                            space_id: space(1),
                            added_by: owner(),
                            bytes: ByteCount::new(100),
                        },
                        at(80),
                    ),
                    op(996),
                    at(100),
                )
                .unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        do_release_space(&mut ledger, 9, 110).unwrap();
        reserve(&mut ledger, 4, 3, owner(), 70, 120).unwrap();
        convert(&mut ledger, 4, 3, 70, 130).unwrap();
        assert_eq!(
            ledger
                .release_space(
                    VerifiedQuotaReleaseAssertion::from_server_verification(
                        owner(),
                        VerifiedQuotaReleaseCause::SpaceDeleted { space_id: space(9) },
                        at(110),
                    ),
                    op(995),
                    at(140),
                )
                .unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        do_transfer(&mut ledger, &mut other, 3, 1, 800, 150).unwrap();
        reserve(&mut ledger, 5, 4, owner(), 1, 160).unwrap();
        reserve(&mut other, 6, 4, other_owner(), 1, 160).unwrap();
        let generations = (ledger.generation(), other.generation());
        let (out, inbound) = AccountQuotaLedger::transfer_space_accounting(
            &mut ledger,
            &mut other,
            VerifiedQuotaTransferAssertion::from_server_verification(
                space(3),
                owner(),
                other_owner(),
                transfer(1),
                at(150),
            ),
            op(994),
            at(170),
        )
        .unwrap();
        assert_eq!(out, QuotaLedgerOutcome::AlreadyApplied);
        assert_eq!(inbound, QuotaLedgerOutcome::AlreadyApplied);
        assert_eq!((ledger.generation(), other.generation()), generations);

        // Cùng định danh thao tác cuối khác loại thao tác: xung đột
        // khóa từng cặp, không mutate.
        let mut ledger = new_ledger(owner());
        reserve_full(
            &mut ledger,
            binding(1, 1, owner(), owner(), 100, 10, false),
            ByteCount::new(1000),
            None,
            op(4242),
            10,
        )
        .unwrap();
        assert_eq!(
            ledger
                .convert_item_to_used(
                    VerifiedQuotaConvertAssertion::from_server_verification(
                        owner(),
                        item(1),
                        space(1),
                        ByteCount::new(100),
                        at(20),
                    ),
                    op(4242),
                    at(20),
                )
                .err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        ledger
            .convert_item_to_used(
                VerifiedQuotaConvertAssertion::from_server_verification(
                    owner(),
                    item(1),
                    space(1),
                    ByteCount::new(100),
                    at(20),
                ),
                op(4243),
                at(20),
            )
            .unwrap();
        assert_eq!(
            ledger
                .release_item(
                    VerifiedQuotaReleaseAssertion::from_server_verification(
                        owner(),
                        VerifiedQuotaReleaseCause::ItemDeleted {
                            item_id: item(1),
                            space_id: space(1),
                            added_by: owner(),
                            bytes: ByteCount::new(100),
                        },
                        at(30),
                    ),
                    op(4243),
                    at(30),
                )
                .err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        ledger
            .release_item(
                VerifiedQuotaReleaseAssertion::from_server_verification(
                    owner(),
                    VerifiedQuotaReleaseCause::ItemDeleted {
                        item_id: item(1),
                        space_id: space(1),
                        added_by: owner(),
                        bytes: ByteCount::new(100),
                    },
                    at(30),
                ),
                op(4244),
                at(30),
            )
            .unwrap();
        assert_eq!(
            ledger.purge_terminal(op(4244), at(40)).err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        // Định danh không còn là thao tác cuối dùng lại được ở
        // domain; khử trùng lặp vĩnh viễn là hợp đồng tầng gọi.
        reserve_full(
            &mut ledger,
            binding(2, 1, owner(), owner(), 10, 50, false),
            ByteCount::new(1000),
            None,
            op(4245),
            50,
        )
        .unwrap();
        ledger
            .convert_item_to_used(
                VerifiedQuotaConvertAssertion::from_server_verification(
                    owner(),
                    item(2),
                    space(1),
                    ByteCount::new(10),
                    at(60),
                ),
                op(4242),
                at(60),
            )
            .unwrap();

        // Dấu vết bị purge: convert/release/release-migration cũ
        // thành không tồn tại generic, reserve/hold/release-space
        // cùng khóa ghi mới được (tầng gọi khử trùng lặp A-B-A).
        // Mục di chuyển chỉ mất dấu vết sau sàn held_at + 30 ngày.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut ledger, 1, 1, 100, 20).unwrap();
        release_item_deleted(&mut ledger, 1, 1, owner(), 100, 30).unwrap();
        hold(&mut ledger, 1, 2, 10, 10_000, 40).unwrap();
        release_migration(&mut ledger, 1, 2, 10, 50).unwrap();
        do_release_space(&mut ledger, 9, 60).unwrap();
        assert_applied(
            ledger.purge_terminal(op(900), at(160)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 2 },
        );
        let trace_floor = 40 + crate::cto_policy::MIGRATION_START_WINDOW_SECS;
        assert_applied(
            ledger.purge_terminal(op(901), at(trace_floor)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 1 },
        );
        assert_eq!(
            ledger
                .convert_item_to_used(
                    VerifiedQuotaConvertAssertion::from_server_verification(
                        owner(),
                        item(1),
                        space(1),
                        ByteCount::new(100),
                        at(20),
                    ),
                    op(201),
                    at(trace_floor + 10),
                )
                .err(),
            Some(QuotaLedgerError::AssertionMismatch)
        );
        assert_eq!(
            ledger
                .release_item(
                    VerifiedQuotaReleaseAssertion::from_server_verification(
                        owner(),
                        VerifiedQuotaReleaseCause::ItemDeleted {
                            item_id: item(1),
                            space_id: space(1),
                            added_by: owner(),
                            bytes: ByteCount::new(100),
                        },
                        at(30),
                    ),
                    op(401),
                    at(trace_floor + 10),
                )
                .err(),
            Some(QuotaLedgerError::AssertionMismatch)
        );
        assert_eq!(
            ledger
                .release_migration_copy(
                    VerifiedQuotaReleaseAssertion::from_server_verification(
                        owner(),
                        VerifiedQuotaReleaseCause::MigrationTerminal {
                            migration_id: migration(1),
                            space_id: space(2),
                            bytes: ByteCount::new(10),
                        },
                        at(50),
                    ),
                    op(601),
                    at(trace_floor + 10),
                )
                .err(),
            Some(QuotaLedgerError::AssertionMismatch)
        );
        reserve(&mut ledger, 1, 1, owner(), 100, trace_floor + 20).unwrap();
        hold(&mut ledger, 1, 2, 10, 10_000, trace_floor + 30).unwrap();
        do_release_space(&mut ledger, 9, trace_floor + 40).unwrap();
        assert_totals(&ledger, 0, 100, 10);

        // Marker chuyển purge lệch nhịp hai phía: còn một phía là
        // xung đột thử lại, purge hết cả hai + mục đích thì chuyển
        // rỗng mốc mới ghi được (khử trùng lặp tầng gọi chặn A-B-A).
        let mut from = AccountQuotaLedger::create(owner(), policy(1000, 10), at(0)).unwrap();
        let mut to = new_ledger(other_owner());
        reserve(&mut from, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut from, 1, 1, 100, 20).unwrap();
        do_transfer(&mut from, &mut to, 1, 1, 800, 30).unwrap();
        from.purge_terminal(op(900), at(40)).unwrap();
        release_item_deleted(&mut to, 1, 1, owner(), 100, 40).unwrap();
        assert_eq!(
            AccountQuotaLedger::transfer_space_accounting(
                &mut from,
                &mut to,
                VerifiedQuotaTransferAssertion::from_server_verification(
                    space(1),
                    owner(),
                    other_owner(),
                    transfer(1),
                    at(30),
                ),
                op(800),
                at(50),
            )
            .err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        to.purge_terminal(op(900), at(140)).unwrap();
        assert_eq!(to.tracked_count(), 0);
        let (out, inbound) = do_transfer(&mut from, &mut to, 1, 1, 800, 150).unwrap();
        assert!(matches!(out, QuotaLedgerOutcome::Applied { .. }));
        assert!(matches!(inbound, QuotaLedgerOutcome::Applied { .. }));
    }

    #[test]
    fn qa_clock_equal_and_one_second_rollback_all_paths() {
        // Chuỗi mọi thao tác cùng một giây: occurred_at bằng mốc sự
        // kiện cuối và now bằng mốc thao tác cuối đều qua.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut ledger, 1, 1, 100, 10).unwrap();
        reserve(&mut ledger, 2, 1, owner(), 50, 10).unwrap();
        release_upload_closed(&mut ledger, 2, 50, 10).unwrap();
        hold(&mut ledger, 1, 1, 25, 10_000, 10).unwrap();
        release_migration(&mut ledger, 1, 1, 25, 10).unwrap();
        release_item_deleted(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        do_release_space(&mut ledger, 9, 10).unwrap();
        ledger
            .close(
                VerifiedQuotaCloseAssertion::from_server_verification(owner(), at(10)),
                op(950),
                at(10),
            )
            .unwrap();
        assert_applied(
            ledger.purge_terminal(op(900), at(110)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 3 },
        );
        // Mục di chuyển còn sàn lịch sử 30 ngày: chưa xóa sổ được
        // tới đúng held_at (10) + 30 ngày.
        let delete_floor = 10 + crate::cto_policy::MIGRATION_START_WINDOW_SECS;
        assert_applied(
            ledger.purge_terminal(op(901), at(delete_floor)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 1 },
        );
        ledger.delete(op(960), at(delete_floor)).unwrap();
        assert_eq!(ledger.phase(), QuotaLedgerPhase::Deleted);
        let record = ledger.to_record();
        let expected = expected_for(&record);
        assert!(AccountQuotaLedger::rehydrate(record, expected, at(delete_floor)).is_ok());

        // now lùi đúng 1 giây so mốc thao tác cuối: mọi đường, kể
        // cả thử lại exact, đều ClockRollback không mutate.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 90).unwrap();
        convert(&mut ledger, 1, 1, 100, 100).unwrap();
        let generation = ledger.generation();
        assert_eq!(
            reserve(&mut ledger, 2, 1, owner(), 1, 99).err(),
            Some(QuotaLedgerError::ClockRollback)
        );
        assert_eq!(
            ledger
                .convert_item_to_used(
                    VerifiedQuotaConvertAssertion::from_server_verification(
                        owner(),
                        item(1),
                        space(1),
                        ByteCount::new(100),
                        at(100),
                    ),
                    op(201),
                    at(99),
                )
                .err(),
            Some(QuotaLedgerError::ClockRollback)
        );
        assert_eq!(
            release_item_deleted(&mut ledger, 1, 1, owner(), 100, 99).err(),
            Some(QuotaLedgerError::ClockRollback)
        );
        assert_eq!(
            hold(&mut ledger, 1, 1, 0, 10_000, 99).err(),
            Some(QuotaLedgerError::ClockRollback)
        );
        assert_eq!(
            release_migration(&mut ledger, 1, 1, 0, 99).err(),
            Some(QuotaLedgerError::ClockRollback)
        );
        assert_eq!(
            do_release_space(&mut ledger, 1, 99).err(),
            Some(QuotaLedgerError::ClockRollback)
        );
        assert_eq!(
            ledger.purge_terminal(op(900), at(99)).err(),
            Some(QuotaLedgerError::ClockRollback)
        );
        assert_eq!(
            ledger
                .close(
                    VerifiedQuotaCloseAssertion::from_server_verification(owner(), at(99)),
                    op(950),
                    at(99),
                )
                .err(),
            Some(QuotaLedgerError::ClockRollback)
        );
        assert_eq!(
            ledger.delete(op(960), at(99)).err(),
            Some(QuotaLedgerError::ClockRollback)
        );
        let mut other = new_ledger(other_owner());
        assert_eq!(
            do_transfer(&mut ledger, &mut other, 1, 1, 800, 99).err(),
            Some(QuotaLedgerError::ClockRollback)
        );
        assert_eq!(
            do_transfer(&mut other, &mut ledger, 1, 1, 800, 99).err(),
            Some(QuotaLedgerError::ClockRollback)
        );
        assert_eq!(ledger.generation(), generation);
        assert_eq!(other.generation(), 1);

        // occurred_at biên: bằng mốc sự kiện cuối qua, lùi 1 giây
        // hoặc sau now 1 giây đều lệch gắn kết; now tách khỏi
        // occurred_at không kéo mốc sự kiện theo.
        let mut ledger = new_ledger(owner());
        reserve_full(
            &mut ledger,
            binding(1, 1, owner(), owner(), 100, 10, false),
            ByteCount::new(1000),
            None,
            op(1),
            100,
        )
        .unwrap();
        assert_eq!(ledger.last_occurred_at(), Some(at(10)));
        ledger
            .convert_item_to_used(
                VerifiedQuotaConvertAssertion::from_server_verification(
                    owner(),
                    item(1),
                    space(1),
                    ByteCount::new(100),
                    at(10),
                ),
                op(201),
                at(100),
            )
            .unwrap();
        assert_eq!(
            ledger
                .release_item(
                    VerifiedQuotaReleaseAssertion::from_server_verification(
                        owner(),
                        VerifiedQuotaReleaseCause::ItemDeleted {
                            item_id: item(1),
                            space_id: space(1),
                            added_by: owner(),
                            bytes: ByteCount::new(100),
                        },
                        at(9),
                    ),
                    op(401),
                    at(100),
                )
                .err(),
            Some(QuotaLedgerError::AssertionMismatch)
        );
        assert_eq!(
            ledger
                .release_item(
                    VerifiedQuotaReleaseAssertion::from_server_verification(
                        owner(),
                        VerifiedQuotaReleaseCause::ItemDeleted {
                            item_id: item(1),
                            space_id: space(1),
                            added_by: owner(),
                            bytes: ByteCount::new(100),
                        },
                        at(101),
                    ),
                    op(401),
                    at(100),
                )
                .err(),
            Some(QuotaLedgerError::AssertionMismatch)
        );
        release_item_deleted(&mut ledger, 1, 1, owner(), 100, 100).unwrap();
        assert_eq!(
            reserve_full(
                &mut ledger,
                binding(2, 1, owner(), owner(), 1, 99, false),
                ByteCount::new(1000),
                None,
                op(2),
                100,
            )
            .err(),
            Some(QuotaLedgerError::AssertionMismatch)
        );

        // Genesis tại at(50): sự kiện trước genesis 1 giây lệch,
        // purge trước genesis là lùi đồng hồ, đúng genesis qua.
        let mut ledger = AccountQuotaLedger::create(owner(), policy(10, 100), at(50)).unwrap();
        assert_eq!(
            reserve_full(
                &mut ledger,
                binding(1, 1, owner(), owner(), 1, 49, false),
                ByteCount::new(1000),
                None,
                op(1),
                50,
            )
            .err(),
            Some(QuotaLedgerError::AssertionMismatch)
        );
        assert_eq!(
            ledger
                .hold_migration_copy(
                    VerifiedQuotaMigrationHoldAssertion::from_server_verification(
                        owner(),
                        migration(1),
                        space(1),
                        destination(1),
                        destination(2),
                        ByteCount::ZERO,
                        ByteCount::new(10_000),
                        at(49),
                    ),
                    op(501),
                    at(50),
                )
                .err(),
            Some(QuotaLedgerError::AssertionMismatch)
        );
        assert_eq!(
            ledger.purge_terminal(op(900), at(49)).err(),
            Some(QuotaLedgerError::ClockRollback)
        );
        reserve(&mut ledger, 1, 1, owner(), 1, 50).unwrap();
        // Rehydrate đúng mốc thao tác cuối qua, sớm 1 giây bị từ chối.
        let record = ledger.to_record();
        let expected = expected_for(&record);
        assert!(AccountQuotaLedger::rehydrate(record, expected, at(50)).is_ok());
        let record = ledger.to_record();
        let expected = expected_for(&record);
        assert_eq!(
            AccountQuotaLedger::rehydrate(record, expected, at(49)).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
    }

    #[test]
    fn qa_rehydrate_round_trip_after_every_operation_and_policy_changes() {
        fn round_trip(ledger: AccountQuotaLedger, now: i64) -> AccountQuotaLedger {
            let record = ledger.to_record();
            let expected = expected_for(&record);
            let rebuilt = AccountQuotaLedger::rehydrate(record, expected, at(now)).unwrap();
            assert_eq!(rebuilt.account_id(), ledger.account_id());
            assert_eq!(rebuilt.policy(), ledger.policy());
            assert_eq!(rebuilt.phase(), ledger.phase());
            assert_eq!(rebuilt.generation(), ledger.generation());
            assert_eq!(rebuilt.totals(), ledger.totals());
            assert_eq!(rebuilt.tracked_count(), ledger.tracked_count());
            assert_eq!(rebuilt.counters(), ledger.counters());
            assert_eq!(rebuilt.created_at(), ledger.created_at());
            assert_eq!(rebuilt.closed_at(), ledger.closed_at());
            assert_eq!(rebuilt.last_occurred_at(), ledger.last_occurred_at());
            rebuilt
        }

        // Dựng lại và tiếp tục ghi sau từng loại thao tác, gồm cả
        // hai phía chuyển chủ, purge ở Open/Closed và tombstone.
        let mut ledger = round_trip(new_ledger(owner()), 0);
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        ledger = round_trip(ledger, 10);
        convert(&mut ledger, 1, 1, 100, 20).unwrap();
        ledger = round_trip(ledger, 20);
        reserve(&mut ledger, 2, 2, owner(), 50, 30).unwrap();
        ledger = round_trip(ledger, 30);
        release_upload_closed(&mut ledger, 2, 50, 40).unwrap();
        ledger = round_trip(ledger, 40);
        hold(&mut ledger, 1, 1, 10, 10_000, 50).unwrap();
        ledger = round_trip(ledger, 50);
        release_migration(&mut ledger, 1, 1, 10, 60).unwrap();
        ledger = round_trip(ledger, 60);
        reserve(&mut ledger, 3, 3, owner(), 70, 70).unwrap();
        convert(&mut ledger, 3, 3, 70, 80).unwrap();
        ledger = round_trip(ledger, 80);
        let mut other = new_ledger(other_owner());
        do_transfer(&mut ledger, &mut other, 3, 1, 800, 90).unwrap();
        ledger = round_trip(ledger, 90);
        other = round_trip(other, 90);
        do_release_space(&mut ledger, 1, 100).unwrap();
        ledger = round_trip(ledger, 100);
        release_item_deleted(&mut other, 3, 3, owner(), 70, 100).unwrap();
        other = round_trip(other, 100);
        assert_applied(
            ledger.purge_terminal(op(900), at(200)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 4 },
        );
        ledger = round_trip(ledger, 200);
        assert_applied(
            other.purge_terminal(op(900), at(200)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 2 },
        );
        other = round_trip(other, 200);
        ledger
            .close(
                VerifiedQuotaCloseAssertion::from_server_verification(owner(), at(210)),
                op(950),
                at(210),
            )
            .unwrap();
        ledger = round_trip(ledger, 210);
        assert_eq!(
            ledger.purge_terminal(op(901), at(220)).unwrap(),
            QuotaLedgerOutcome::NoChange
        );
        ledger = round_trip(ledger, 220);
        // Mục di chuyển (held_at 50) purge ở sàn 30 ngày rồi mới
        // xóa sổ được.
        let tombstone_at = 50 + crate::cto_policy::MIGRATION_START_WINDOW_SECS;
        assert_applied(
            ledger.purge_terminal(op(902), at(tombstone_at)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 1 },
        );
        ledger = round_trip(ledger, tombstone_at);
        ledger.delete(op(960), at(tombstone_at)).unwrap();
        ledger = round_trip(ledger, tombstone_at);
        assert_eq!(ledger.phase(), QuotaLedgerPhase::Deleted);
        other
            .close(
                VerifiedQuotaCloseAssertion::from_server_verification(other_owner(), at(210)),
                op(950),
                at(210),
            )
            .unwrap();
        other.delete(op(960), at(220)).unwrap();
        other = round_trip(other, 220);
        assert_eq!(other.phase(), QuotaLedgerPhase::Deleted);

        // Hạ trần dưới số đang theo dõi không brick: reserve/hold
        // mới chặn trần, convert/release/purge/close vẫn chạy.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        reserve(&mut ledger, 2, 1, owner(), 50, 20).unwrap();
        reserve(&mut ledger, 3, 1, owner(), 25, 30).unwrap();
        let mut record = ledger.to_record();
        record.policy = policy(1, 100);
        let mut ledger = rehydrate_record(record).unwrap();
        assert_eq!(ledger.tracked_count(), 3);
        assert_eq!(
            reserve(&mut ledger, 4, 1, owner(), 1, 40).err(),
            Some(QuotaLedgerError::LedgerFull)
        );
        assert_eq!(
            hold(&mut ledger, 1, 1, 0, 10_000, 40).err(),
            Some(QuotaLedgerError::LedgerFull)
        );
        convert(&mut ledger, 1, 1, 100, 40).unwrap();
        release_item_deleted(&mut ledger, 1, 1, owner(), 100, 50).unwrap();
        release_upload_closed(&mut ledger, 2, 50, 60).unwrap();
        release_upload_closed(&mut ledger, 3, 25, 70).unwrap();
        ledger.purge_terminal(op(900), at(170)).unwrap();
        assert_eq!(ledger.tracked_count(), 0);
        ledger
            .close(
                VerifiedQuotaCloseAssertion::from_server_verification(owner(), at(180)),
                op(950),
                at(180),
            )
            .unwrap();

        // Đổi retention trên sổ chưa mang fingerprint purge áp cho
        // purge sau: kéo dài trì hoãn, hạ xuống tăng tốc.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        release_upload_closed(&mut ledger, 1, 100, 20).unwrap();
        let mut record = ledger.to_record();
        record.policy = policy(1000, 1000);
        let mut ledger = rehydrate_record(record).unwrap();
        assert_eq!(
            ledger.purge_terminal(op(900), at(500)).unwrap(),
            QuotaLedgerOutcome::NoChange
        );
        assert_applied(
            ledger.purge_terminal(op(900), at(1020)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 1 },
        );

        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        release_upload_closed(&mut ledger, 1, 100, 20).unwrap();
        let mut record = ledger.to_record();
        record.policy = policy(1000, 1);
        let mut ledger = rehydrate_record(record).unwrap();
        assert_applied(
            ledger.purge_terminal(op(900), at(21)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 1 },
        );

        // Hàng rào kỳ vọng phải mang chính sách đã lưu của chính
        // sổ: giá trị toàn cục khác là SnapshotMismatch, chính sách
        // kỳ vọng không dương là InvalidPolicy generic.
        let mut record = complex_ledger().to_record();
        record.policy = policy(1, 100);
        let mut expected = expected_for(&record);
        expected.policy = policy(1000, 100);
        assert_eq!(
            AccountQuotaLedger::rehydrate(record, expected, at(1000)).err(),
            Some(QuotaLedgerError::SnapshotMismatch)
        );
        let record = complex_ledger().to_record();
        let mut expected = expected_for(&record);
        expected.policy = policy(0, 100);
        assert_eq!(
            AccountQuotaLedger::rehydrate(record, expected, at(1000)).err(),
            Some(QuotaLedgerError::InvalidPolicy)
        );
    }

    #[test]
    fn qa_retention_change_window_on_purge_fingerprint_open_and_closed() {
        // Genesis at(0), purge at(500), mục còn theo dõi giải phóng
        // at(450): cửa sổ retention khả thi [51, 500] gồm hai biên.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        release_upload_closed(&mut ledger, 1, 100, 20).unwrap();
        reserve(&mut ledger, 2, 1, owner(), 50, 30).unwrap();
        release_upload_closed(&mut ledger, 2, 50, 450).unwrap();
        ledger.purge_terminal(op(900), at(500)).unwrap();
        for retention in [51_i64, 100, 499, 500] {
            let mut record = ledger.to_record();
            record.policy = policy(1000, retention);
            assert!(
                rehydrate_record(record).is_ok(),
                "retention={retention} trong cửa sổ phải dựng lại được"
            );
        }
        for retention in [1_i64, 50, 501, 10_000] {
            let mut record = ledger.to_record();
            record.policy = policy(1000, retention);
            assert_eq!(
                rehydrate_record(record).err(),
                Some(QuotaLedgerError::InvalidRecord),
                "retention={retention} ngoài cửa sổ phải brick"
            );
        }
        // Hàng rào kỳ vọng mang giá trị toàn cục mới thay vì chính
        // sách đã lưu của sổ: SnapshotMismatch kể cả trong cửa sổ.
        let mut record = ledger.to_record();
        record.policy = policy(1000, 51);
        let mut expected = expected_for(&record);
        expected.policy = policy(1000, 100);
        assert_eq!(
            AccountQuotaLedger::rehydrate(record, expected, at(1000)).err(),
            Some(QuotaLedgerError::SnapshotMismatch)
        );
        // Lỡ ghi đè ngoài cửa sổ: revert retention đã lưu trong bản
        // ghi + hàng rào kỳ vọng thì dựng lại được nguyên trạng.
        let mut record = ledger.to_record();
        record.policy = policy(1000, 501);
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
        let mut record = ledger.to_record();
        record.policy = policy(1000, 501);
        record.policy = policy(1000, 100);
        let rebuilt = rehydrate_record(record).unwrap();
        assert_eq!(rebuilt.generation(), ledger.generation());
        assert_eq!(rebuilt.tracked_count(), 1);

        // Không ghi đè hàng loạt: cùng giá trị mới áp cho sổ chưa
        // mang fingerprint purge thì được, sổ mang fingerprint
        // ngoài cửa sổ thì brick; di trú từng sổ giữ sổ sau ở
        // retention đã lưu tới khi ghi Applied sau ghi đè fingerprint.
        let mut plain = new_ledger(other_owner());
        reserve(&mut plain, 1, 1, other_owner(), 10, 10).unwrap();
        release_upload_closed(&mut plain, 1, 10, 20).unwrap();
        let mut record = plain.to_record();
        record.policy = policy(1000, 10_000);
        assert!(rehydrate_record(record).is_ok());
        let mut record = ledger.to_record();
        record.policy = policy(1000, 10_000);
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
        reserve(&mut ledger, 3, 1, owner(), 1, 510).unwrap();
        let mut record = ledger.to_record();
        record.policy = policy(1000, 10_000);
        assert!(rehydrate_record(record).is_ok());

        // Marker + mục SpaceDeleted còn theo dõi cùng đặt biên dưới
        // cửa sổ: giải phóng at(480), purge at(500) nên retention
        // tối thiểu 21.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        release_upload_closed(&mut ledger, 1, 100, 20).unwrap();
        reserve(&mut ledger, 2, 2, owner(), 50, 460).unwrap();
        convert(&mut ledger, 2, 2, 50, 470).unwrap();
        do_release_space(&mut ledger, 2, 480).unwrap();
        ledger.purge_terminal(op(900), at(500)).unwrap();
        for (retention, feasible) in [(20_i64, false), (21, true), (500, true), (501, false)] {
            let mut record = ledger.to_record();
            record.policy = policy(1000, retention);
            assert_eq!(
                rehydrate_record(record).is_ok(),
                feasible,
                "retention={retention}"
            );
        }

        // Không mục/marker terminal còn theo dõi: hạ retention tới
        // 1 vẫn khả thi, chỉ biên trên genesis chặn.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        release_upload_closed(&mut ledger, 1, 100, 20).unwrap();
        reserve(&mut ledger, 2, 1, owner(), 50, 460).unwrap();
        convert(&mut ledger, 2, 1, 50, 470).unwrap();
        ledger.purge_terminal(op(900), at(500)).unwrap();
        for (retention, feasible) in [(1_i64, true), (500, true), (501, false)] {
            let mut record = ledger.to_record();
            record.policy = policy(1000, retention);
            assert_eq!(
                rehydrate_record(record).is_ok(),
                feasible,
                "retention={retention}"
            );
        }

        // Closed mang fingerprint purge: cùng cửa sổ [51, 500],
        // không ghi thường nào ghi đè fingerprint, purge NoChange
        // cũng không; retention trong cửa sổ đổi mốc purge/xóa sau.
        let mut closed = new_ledger(owner());
        reserve(&mut closed, 1, 1, owner(), 100, 10).unwrap();
        release_upload_closed(&mut closed, 1, 100, 20).unwrap();
        reserve(&mut closed, 2, 1, owner(), 50, 30).unwrap();
        release_upload_closed(&mut closed, 2, 50, 450).unwrap();
        closed
            .close(
                VerifiedQuotaCloseAssertion::from_server_verification(owner(), at(460)),
                op(950),
                at(460),
            )
            .unwrap();
        closed.purge_terminal(op(900), at(500)).unwrap();
        for (retention, feasible) in [(50_i64, false), (51, true), (500, true), (501, false)] {
            let mut record = closed.to_record();
            record.policy = policy(1000, retention);
            assert_eq!(
                rehydrate_record(record).is_ok(),
                feasible,
                "retention={retention}"
            );
        }
        let mut record = closed.to_record();
        record.policy = policy(1000, 51);
        let mut rebuilt = rehydrate_record(record).unwrap();
        assert_eq!(rebuilt.phase(), QuotaLedgerPhase::Closed);
        assert_eq!(
            rebuilt.delete(op(960), at(500)).err(),
            Some(QuotaLedgerError::InvalidState)
        );
        assert_applied(
            rebuilt.purge_terminal(op(901), at(501)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 1 },
        );
        rebuilt.delete(op(960), at(502)).unwrap();

        let mut record = closed.to_record();
        record.policy = policy(1000, 500);
        let mut rebuilt = rehydrate_record(record).unwrap();
        assert_eq!(
            rebuilt.purge_terminal(op(901), at(949)).unwrap(),
            QuotaLedgerOutcome::NoChange
        );
        assert_applied(
            rebuilt.purge_terminal(op(901), at(950)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 1 },
        );

        // Purge NoChange ở Closed không ghi đè fingerprint nên cửa
        // sổ cũ vẫn áp; purge Applied rỗng rồi xóa thì fingerprint
        // Delete không còn kiểm retention purge.
        let mut rebuilt = rehydrate_record(closed.to_record()).unwrap();
        assert_eq!(
            rebuilt.purge_terminal(op(901), at(549)).unwrap(),
            QuotaLedgerOutcome::NoChange
        );
        let mut record = rebuilt.to_record();
        record.policy = policy(1000, 501);
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
        assert_applied(
            rebuilt.purge_terminal(op(901), at(550)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 1 },
        );
        rebuilt.delete(op(960), at(551)).unwrap();
        let mut record = rebuilt.to_record();
        record.policy = policy(1000, 10_000);
        assert!(rehydrate_record(record).is_ok());
    }

    #[test]
    fn qa_genesis_account_creation_bundle_and_policy_extremes() {
        use crate::account_audit_log::AccountAuditLogPolicy;
        use crate::account_creation::{
            AccountCreationError, AccountCreationPolicy, AccountCreationRequest, RecoverySetup,
            VerifiedAccountEmailOtpAssertion, VerifiedVaultGenesisAssertion, plan_account_creation,
        };
        use crate::email_change::EmailIdentityAvailability;
        use crate::ids::{
            AccountCreationOperationId, DeviceId, EmailIdentityId, VaultBackupOperationId,
        };
        use crate::vault_backup::VaultBackupPolicy;

        fn request(quota_policy: AccountQuotaLedgerPolicy) -> AccountCreationRequest {
            AccountCreationRequest {
                operation_id: id(700_001, AccountCreationOperationId::from_uuid),
                account_id: owner(),
                email_identity: id(700_002, EmailIdentityId::from_uuid),
                device_id: id(700_003, DeviceId::from_uuid),
                backup_operation_id: id(700_004, VaultBackupOperationId::from_uuid),
                availability: EmailIdentityAvailability::Available,
                policy: AccountCreationPolicy {
                    max_assertion_window_seconds: 600,
                },
                backup_policy: VaultBackupPolicy {
                    max_assertion_window_seconds: 300,
                    min_retained_complete: 2,
                    max_tracked_snapshots: 6,
                    restore_pin_ttl_seconds: 3600,
                },
                audit_policy: AccountAuditLogPolicy {
                    max_tracked_entries: 100,
                    retention_seconds: 1000,
                },
                quota_policy,
                operation_ledger_policy: crate::operation_ledger::AccountOperationLedgerPolicy {
                    max_tracked_entries: 10_000,
                },
                operation_ledger_fingerprint:
                    crate::operation_ledger::OperationIntentFingerprint::from_bytes([0x5A; 32]),
                directive_policy: crate::device_directive::DeviceDirectivePolicy {
                    max_tracked_entries: 100,
                    terminal_retention_seconds: 1000,
                    max_assertion_window_seconds: 600,
                },
                now: at(0),
            }
        }
        fn otp() -> VerifiedAccountEmailOtpAssertion {
            VerifiedAccountEmailOtpAssertion::from_server_verification(
                owner(),
                id(700_001, AccountCreationOperationId::from_uuid),
                id(700_002, EmailIdentityId::from_uuid),
                at(-60),
                at(240),
            )
        }
        fn vault() -> VerifiedVaultGenesisAssertion {
            VerifiedVaultGenesisAssertion::from_server_verification(
                owner(),
                id(700_001, AccountCreationOperationId::from_uuid),
                id(700_003, DeviceId::from_uuid),
                RecoverySetup::File,
                at(-60),
                at(240),
            )
        }

        // Genesis trong bundle tạo tài khoản: sổ rỗng generation 1
        // đúng chính sách truyền vào, không cấp limit; trần 1 và
        // retention 1 áp ngay cho thao tác đầu tiên.
        let bundle = plan_account_creation(request(policy(1, 1)), otp(), vault()).unwrap();
        let genesis = bundle.quota_ledger();
        assert_eq!(genesis.account_id(), owner());
        assert_eq!(genesis.policy(), policy(1, 1));
        assert_eq!(genesis.phase(), QuotaLedgerPhase::Open);
        assert_eq!(genesis.generation(), 1);
        assert_eq!(genesis.created_at(), at(0));
        assert_eq!(genesis.closed_at(), None);
        assert_eq!(genesis.last_occurred_at(), None);
        assert_eq!(genesis.tracked_count(), 0);
        assert_totals(genesis, 0, 0, 0);
        assert_eq!(genesis.counters(), QuotaLedgerCounters::ZERO);
        let mut ledger = bundle.into_parts().quota_ledger;
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        assert_eq!(
            reserve(&mut ledger, 2, 1, owner(), 1, 20).err(),
            Some(QuotaLedgerError::LedgerFull)
        );
        release_upload_closed(&mut ledger, 1, 100, 20).unwrap();
        assert_applied(
            ledger.purge_terminal(op(900), at(21)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 1 },
        );
        ledger
            .close(
                VerifiedQuotaCloseAssertion::from_server_verification(owner(), at(22)),
                op(950),
                at(22),
            )
            .unwrap();
        ledger.delete(op(960), at(23)).unwrap();

        // Chính sách quota không dương từng trục làm kế hoạch tạo
        // tài khoản fail-closed generic, không bundle một phần.
        for bad in [policy(0, 1), policy(1, 0), policy(1, -1), policy(0, 0)] {
            let error = plan_account_creation(request(bad), otp(), vault())
                .err()
                .unwrap();
            assert_eq!(error, AccountCreationError::InvalidQuotaPolicy);
            assert_eq!(error.public_code(), "account.creation_not_available");
        }

        // Cực trị chính sách/mốc genesis trực tiếp: trần/retention
        // cực đại tại i64::MIN vẫn ghi/dọn/xóa được; tại i64::MAX
        // đặt chỗ không deadline khả thi, giữ 0 qua nhưng purge tràn
        // cộng retention giữ mục lại.
        let mut ledger = AccountQuotaLedger::create(
            owner(),
            policy(usize::MAX, i64::MAX),
            UnixSeconds::new(i64::MIN),
        )
        .unwrap();
        ledger
            .hold_migration_copy(
                VerifiedQuotaMigrationHoldAssertion::from_server_verification(
                    owner(),
                    migration(1),
                    space(1),
                    destination(1),
                    destination(2),
                    ByteCount::ZERO,
                    ByteCount::ZERO,
                    UnixSeconds::new(i64::MIN),
                ),
                op(501),
                UnixSeconds::new(i64::MIN),
            )
            .unwrap();
        ledger
            .release_migration_copy(
                VerifiedQuotaReleaseAssertion::from_server_verification(
                    owner(),
                    VerifiedQuotaReleaseCause::MigrationTerminal {
                        migration_id: migration(1),
                        space_id: space(1),
                        bytes: ByteCount::ZERO,
                    },
                    UnixSeconds::new(i64::MIN),
                ),
                op(601),
                UnixSeconds::new(i64::MIN),
            )
            .unwrap();
        ledger
            .close(
                VerifiedQuotaCloseAssertion::from_server_verification(
                    owner(),
                    UnixSeconds::new(i64::MIN),
                ),
                op(950),
                UnixSeconds::new(i64::MIN),
            )
            .unwrap();
        assert_applied(
            ledger
                .purge_terminal(op(900), UnixSeconds::new(i64::MAX))
                .unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 1 },
        );
        ledger.delete(op(960), UnixSeconds::new(i64::MAX)).unwrap();
        let record = ledger.to_record();
        let expected = expected_for(&record);
        assert!(
            AccountQuotaLedger::rehydrate(record, expected, UnixSeconds::new(i64::MAX)).is_ok()
        );

        let mut ledger =
            AccountQuotaLedger::create(owner(), policy(1, 1), UnixSeconds::new(i64::MAX)).unwrap();
        let mut max_binding = binding(1, 1, owner(), owner(), 1, 0, false);
        max_binding.reserved_at = UnixSeconds::new(i64::MAX);
        max_binding.deadline = UnixSeconds::new(i64::MAX);
        assert_eq!(
            ledger
                .reserve_item(
                    VerifiedQuotaReserveAssertion::from_server_verification(
                        max_binding,
                        ByteCount::new(1000),
                        None,
                        UnixSeconds::new(i64::MAX),
                    ),
                    op(1),
                    UnixSeconds::new(i64::MAX),
                )
                .err(),
            Some(QuotaLedgerError::AssertionMismatch)
        );
        ledger
            .hold_migration_copy(
                VerifiedQuotaMigrationHoldAssertion::from_server_verification(
                    owner(),
                    migration(1),
                    space(1),
                    destination(1),
                    destination(2),
                    ByteCount::ZERO,
                    ByteCount::ZERO,
                    UnixSeconds::new(i64::MAX),
                ),
                op(501),
                UnixSeconds::new(i64::MAX),
            )
            .unwrap();
        ledger
            .release_migration_copy(
                VerifiedQuotaReleaseAssertion::from_server_verification(
                    owner(),
                    VerifiedQuotaReleaseCause::MigrationTerminal {
                        migration_id: migration(1),
                        space_id: space(1),
                        bytes: ByteCount::ZERO,
                    },
                    UnixSeconds::new(i64::MAX),
                ),
                op(601),
                UnixSeconds::new(i64::MAX),
            )
            .unwrap();
        ledger
            .close(
                VerifiedQuotaCloseAssertion::from_server_verification(
                    owner(),
                    UnixSeconds::new(i64::MAX),
                ),
                op(950),
                UnixSeconds::new(i64::MAX),
            )
            .unwrap();
        assert_eq!(
            ledger
                .purge_terminal(op(900), UnixSeconds::new(i64::MAX))
                .unwrap(),
            QuotaLedgerOutcome::NoChange
        );
        assert_eq!(
            ledger.delete(op(960), UnixSeconds::new(i64::MAX)).err(),
            Some(QuotaLedgerError::InvalidState)
        );
    }

    #[test]
    fn qa_debug_and_public_code_all_variants_redacted() {
        // Mọi biến thể lỗi: public_code đúng ba mã, Display/Debug
        // generic không lộ shortfall.
        let cases = [
            (
                QuotaLedgerError::InvalidPolicy,
                "quota.ledger_not_available",
            ),
            (
                QuotaLedgerError::ClockRollback,
                "quota.ledger_not_available",
            ),
            (QuotaLedgerError::InvalidPhase, "quota.ledger_not_available"),
            (
                QuotaLedgerError::AssertionMismatch,
                "quota.ledger_not_available",
            ),
            (
                QuotaLedgerError::OperationConflict,
                "quota.ledger_not_available",
            ),
            (QuotaLedgerError::InvalidState, "quota.ledger_not_available"),
            (QuotaLedgerError::LedgerFull, "quota.ledger_not_available"),
            (
                QuotaLedgerError::GenerationExhausted,
                "quota.ledger_not_available",
            ),
            (
                QuotaLedgerError::CounterExhausted,
                "quota.ledger_not_available",
            ),
            (
                QuotaLedgerError::SnapshotMismatch,
                "quota.ledger_not_available",
            ),
            (
                QuotaLedgerError::InvalidRecord,
                "quota.ledger_not_available",
            ),
            (
                QuotaLedgerError::AppQuotaExceeded {
                    shortfall: ByteCount::new(123_456_789),
                },
                "quota.app_quota_exceeded",
            ),
            (
                QuotaLedgerError::ProviderCapacityExceeded {
                    shortfall: ByteCount::new(123_456_789),
                },
                "quota.provider_capacity_exceeded",
            ),
            (
                QuotaLedgerError::BothQuotaExceeded {
                    app_shortfall: ByteCount::new(123_456_789),
                    provider_shortfall: ByteCount::new(987_654_321),
                },
                "quota.app_quota_exceeded",
            ),
        ];
        for (error, code) in cases {
            assert_eq!(error.public_code(), code);
            assert_eq!(error.to_string(), "quota ledger not available");
            assert_eq!(format!("{error:?}"), "QuotaLedgerError(..)");
        }

        // Debug mọi kiểu giá trị/khẳng định/hiệu ứng/fingerprint
        // chỉ tên kiểu, không định danh/byte/mốc.
        let distinctive = binding(1, 1, member(), owner(), 123_456_789, 10, true);
        let rendered = [
            format!("{:?}", policy(123_456_789, 987_654_321)),
            format!("{:?}", QuotaLedgerPhase::Closed),
            format!("{:?}", QuotaReleaseCause::SpaceDeleted),
            format!("{:?}", QuotaItemClassification::MemberAdded),
            format!(
                "{:?}",
                QuotaItemEntryState::Released {
                    cause: QuotaReleaseCause::ItemDeleted,
                    converted_at: Some(at(20)),
                    released_at: at(30),
                }
            ),
            format!(
                "{:?}",
                QuotaMigrationEntryState::Released {
                    cause: QuotaReleaseCause::MigrationTerminal,
                    released_at: at(30),
                }
            ),
            format!(
                "{:?}",
                QuotaLedgerEntry::Item {
                    binding: distinctive,
                    state: QuotaItemEntryState::Reserved,
                }
            ),
            format!(
                "{:?}",
                SpaceQuotaRelease {
                    space_id: space(1),
                    released_entry_count: 123_456_789,
                    released_bytes: 987_654_321,
                    at: at(30),
                }
            ),
            format!("{:?}", QuotaTransferDirection::Out),
            format!(
                "{:?}",
                QuotaTransferMarker {
                    space_id: space(1),
                    direction: QuotaTransferDirection::In,
                    other_owner: member(),
                    transfer_id: transfer(1),
                    entry_count: 123_456_789,
                    bytes: 987_654_321,
                    at: at(30),
                }
            ),
            format!(
                "{:?}",
                QuotaLedgerMarker::SpaceQuotaRelease(SpaceQuotaRelease {
                    space_id: space(1),
                    released_entry_count: 1,
                    released_bytes: 123_456_789,
                    at: at(30),
                })
            ),
            format!(
                "{:?}",
                QuotaLedgerTotals {
                    used_bytes: 123_456_789,
                    reserved_bytes: 987_654_321,
                    migration_held_bytes: 111_222_333,
                }
            ),
            format!(
                "{:?}",
                ExpectedItemBinding {
                    item_id: item(1),
                    space_id: space(1),
                    added_by: member(),
                    bytes: ByteCount::new(123_456_789),
                    classification: QuotaItemClassification::MemberAdded,
                }
            ),
            format!("{:?}", QuotaLedgerCounters::ZERO),
            format!(
                "{:?}",
                VerifiedQuotaReserveAssertion::from_server_verification(
                    distinctive,
                    ByteCount::new(123_456_789),
                    Some(ByteCount::new(987_654_321)),
                    at(10),
                )
            ),
            format!(
                "{:?}",
                VerifiedQuotaConvertAssertion::from_server_verification(
                    owner(),
                    item(1),
                    space(1),
                    ByteCount::new(123_456_789),
                    at(20),
                )
            ),
            format!(
                "{:?}",
                VerifiedQuotaReleaseCause::ItemDeleted {
                    item_id: item(1),
                    space_id: space(1),
                    added_by: member(),
                    bytes: ByteCount::new(123_456_789),
                }
            ),
            format!(
                "{:?}",
                VerifiedQuotaReleaseAssertion::from_server_verification(
                    owner(),
                    VerifiedQuotaReleaseCause::SpaceDeleted { space_id: space(1) },
                    at(30),
                )
            ),
            format!(
                "{:?}",
                VerifiedQuotaMigrationHoldAssertion::from_server_verification(
                    owner(),
                    migration(1),
                    space(1),
                    destination(1),
                    destination(2),
                    ByteCount::new(123_456_789),
                    ByteCount::new(987_654_321),
                    at(10),
                )
            ),
            format!(
                "{:?}",
                VerifiedQuotaTransferAssertion::from_server_verification(
                    space(1),
                    owner(),
                    other_owner(),
                    transfer(1),
                    at(30),
                )
            ),
            format!(
                "{:?}",
                VerifiedQuotaCloseAssertion::from_server_verification(owner(), at(30))
            ),
            format!(
                "{:?}",
                QuotaLedgerEffect::SpaceQuotaReleased {
                    space_id: space(1),
                    entry_count: 123_456_789,
                    bytes: 987_654_321,
                }
            ),
            format!(
                "{:?}",
                QuotaLedgerOutcome::Applied {
                    effects: vec![QuotaLedgerEffect::QuotaLedgerClosed],
                }
            ),
            format!(
                "{:?}",
                QuotaOperationFingerprint::Purge {
                    operation_id: op(900),
                    purge_now: at(500),
                    count: 123_456_789,
                    entries_purged: 987_654_321,
                    markers_purged: 111_222_333,
                    resulting_generation: 444_555_666,
                }
            ),
            format!(
                "{:?}",
                ExpectedAccountQuotaLedgerBinding {
                    account_id: owner(),
                    generation: 123_456_789,
                    policy: policy(987_654_321, 111_222_333),
                }
            ),
        ];
        for text in rendered {
            assert!(text.ends_with("(..)"), "{text}");
            assert!(!text.contains("123456789"), "{text}");
            assert!(!text.contains("987654321"), "{text}");
            assert!(!text.contains(&owner().as_uuid().to_string()), "{text}");
            assert!(!text.contains(&item(1).as_uuid().to_string()), "{text}");
        }

        // Aggregate/bản ghi chỉ generation + tên pha, kể cả Closed
        // và Deleted.
        let mut ledger = new_ledger(owner());
        reserve_full(
            &mut ledger,
            binding(1, 1, member(), owner(), 123_456_789, 10, false),
            ByteCount::new(u64::MAX),
            None,
            op(1),
            10,
        )
        .unwrap();
        release_upload_closed(&mut ledger, 1, 123_456_789, 20).unwrap();
        ledger
            .close(
                VerifiedQuotaCloseAssertion::from_server_verification(owner(), at(30)),
                op(950),
                at(30),
            )
            .unwrap();
        let closed_debug = format!("{ledger:?} {:?}", ledger.to_record());
        assert!(closed_debug.contains("generation"));
        assert!(closed_debug.contains("Closed"));
        assert!(!closed_debug.contains("123456789"));
        assert!(!closed_debug.contains(&owner().as_uuid().to_string()));
        ledger.purge_terminal(op(900), at(120)).unwrap();
        ledger.delete(op(960), at(130)).unwrap();
        let deleted_debug = format!("{ledger:?} {:?}", ledger.to_record());
        assert!(deleted_debug.contains("Deleted"));
        assert!(!deleted_debug.contains(&owner().as_uuid().to_string()));
    }

    #[test]
    fn qa_binding_bundle_variants_and_key_collisions() {
        // Bundle optimized-only/preview+optimized/original+preview
        // tổng exact qua; deadline đúng 1 giây sau đặt chỗ và trần
        // cửa sổ 1 đều qua, trục lịch sử giữ nguyên khi truy vấn.
        let mut ledger = new_ledger(owner());
        let mut optimized = binding(1, 1, member(), owner(), 100, 10, false);
        optimized.bundle = UploadBundle {
            original: None,
            optimized: Some(ByteCount::new(100)),
            preview: None,
        };
        optimized.deadline = at(11);
        optimized.max_evidence_window_secs = 1;
        reserve_full(
            &mut ledger,
            optimized,
            ByteCount::new(1000),
            None,
            op(1),
            10,
        )
        .unwrap();
        let mut preview_mix = binding(2, 1, owner(), owner(), 100, 20, false);
        preview_mix.bundle = UploadBundle {
            original: None,
            optimized: Some(ByteCount::new(90)),
            preview: Some(ByteCount::new(10)),
        };
        reserve_full(
            &mut ledger,
            preview_mix,
            ByteCount::new(1000),
            None,
            op(2),
            20,
        )
        .unwrap();
        let mut original_mix = binding(3, 1, other_owner(), owner(), 100, 30, false);
        original_mix.bundle = UploadBundle {
            original: Some(ByteCount::new(90)),
            optimized: None,
            preview: Some(ByteCount::new(10)),
        };
        reserve_full(
            &mut ledger,
            original_mix,
            ByteCount::new(1000),
            None,
            op(3),
            30,
        )
        .unwrap();
        assert_totals(&ledger, 0, 300, 0);
        assert_eq!(
            ledger.expected_upload_binding(item(1)).unwrap().deadline,
            at(11)
        );
        assert_eq!(
            ledger
                .expected_item_binding(item(3))
                .unwrap()
                .classification,
            QuotaItemClassification::MemberAdded
        );
        assert_eq!(ledger.migration_entry_state(migration(1)), None);

        // Tổng bundle tràn u64 bị từ chối; tổng đúng u64::MAX qua.
        let mut ledger = new_ledger(owner());
        let mut overflow = binding(1, 1, owner(), owner(), u64::MAX, 10, false);
        overflow.bundle.optimized = Some(ByteCount::new(1));
        assert_eq!(
            reserve_full(
                &mut ledger,
                overflow,
                ByteCount::new(u64::MAX),
                None,
                op(1),
                10,
            )
            .err(),
            Some(QuotaLedgerError::AssertionMismatch)
        );
        let mut exact = binding(1, 1, owner(), owner(), u64::MAX, 10, false);
        exact.bundle = UploadBundle {
            original: Some(ByteCount::new(u64::MAX - 1)),
            optimized: Some(ByteCount::new(1)),
            preview: None,
        };
        reserve_full(
            &mut ledger,
            exact,
            ByteCount::new(u64::MAX),
            None,
            op(1),
            10,
        )
        .unwrap();
        assert_totals(&ledger, 0, u128::from(u64::MAX), 0);

        // Va khóa từng không gian: upload_id, reserve_operation_id,
        // item_id trùng migration_id và ngược lại đều xung đột
        // không mutate.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        let generation = ledger.generation();
        let mut duplicate_upload = binding(2, 1, owner(), owner(), 10, 20, false);
        duplicate_upload.upload_id = id(10_001, UploadId::from_uuid);
        assert_eq!(
            reserve_full(
                &mut ledger,
                duplicate_upload,
                ByteCount::new(1000),
                None,
                op(2),
                20,
            )
            .err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        let mut duplicate_reserve_op = binding(2, 1, owner(), owner(), 10, 20, false);
        duplicate_reserve_op.reserve_operation_id = id(20_001, UploadOperationId::from_uuid);
        assert_eq!(
            reserve_full(
                &mut ledger,
                duplicate_reserve_op,
                ByteCount::new(1000),
                None,
                op(2),
                20,
            )
            .err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        assert_eq!(
            ledger
                .hold_migration_copy(
                    VerifiedQuotaMigrationHoldAssertion::from_server_verification(
                        owner(),
                        id(1001, SpaceCloudMigrationId::from_uuid),
                        space(1),
                        destination(1),
                        destination(2),
                        ByteCount::new(10),
                        ByteCount::new(1000),
                        at(20),
                    ),
                    op(501),
                    at(20),
                )
                .err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        assert_eq!(ledger.generation(), generation);

        let mut ledger = new_ledger(owner());
        hold(&mut ledger, 1, 1, 100, 10_000, 10).unwrap();
        let generation = ledger.generation();
        let mut colliding_item = binding(1, 1, owner(), owner(), 10, 20, false);
        colliding_item.item_id = id(2001, ItemId::from_uuid);
        assert_eq!(
            reserve_full(
                &mut ledger,
                colliding_item,
                ByteCount::new(1000),
                None,
                op(1),
                20,
            )
            .err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        assert_eq!(ledger.generation(), generation);
        assert_eq!(ledger.expected_upload_binding(item(1)), None);
        assert_eq!(
            ledger.migration_entry_state(migration(1)),
            Some(QuotaMigrationEntryState::Held)
        );
    }

    #[test]
    fn qa_rehydrate_crafted_phase_fingerprint_and_purge_count_boundaries() {
        // Fingerprint lệch pha: đóng/xóa/purge/đặt chỗ chế pha đều
        // InvalidRecord dù bộ đếm/generation đi theo.
        let mut ledger = new_ledger(owner());
        ledger
            .close(
                VerifiedQuotaCloseAssertion::from_server_verification(owner(), at(10)),
                op(950),
                at(10),
            )
            .unwrap();
        let mut record = ledger.to_record();
        record.phase = QuotaLedgerPhase::Open;
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
        ledger.delete(op(960), at(20)).unwrap();
        let mut record = ledger.to_record();
        record.phase = QuotaLedgerPhase::Closed;
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );

        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        release_upload_closed(&mut ledger, 1, 100, 20).unwrap();
        ledger.purge_terminal(op(900), at(120)).unwrap();
        let mut record = ledger.to_record();
        record.phase = QuotaLedgerPhase::Deleted;
        record.closed_at = Some(at(20));
        record.counters.close_writes = 1;
        record.counters.delete_writes = 1;
        record.generation += 2;
        if let Some(QuotaOperationFingerprint::Purge {
            resulting_generation,
            ..
        }) = &mut record.last_operation
        {
            *resulting_generation += 2;
        }
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );

        // Count fingerprint purge biên: 0, vượt bộ đếm từng loại,
        // purge_writes = 1 mà count khác tổng đã purge.
        for mutate in 0..4 {
            let mut ledger = new_ledger(owner());
            reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
            release_upload_closed(&mut ledger, 1, 100, 20).unwrap();
            ledger.purge_terminal(op(900), at(120)).unwrap();
            let mut record = ledger.to_record();
            if let Some(QuotaOperationFingerprint::Purge {
                count,
                entries_purged,
                markers_purged,
                ..
            }) = &mut record.last_operation
            {
                match mutate {
                    0 => {
                        *count = 0;
                        *entries_purged = 0;
                    }
                    1 => {
                        *count = 2;
                        *entries_purged = 2;
                    }
                    2 => {
                        *count = 2;
                        *entries_purged = 1;
                        *markers_purged = 1;
                    }
                    _ => {
                        *count = 1;
                        *entries_purged = 0;
                        *markers_purged = 1;
                    }
                }
            }
            assert_eq!(
                rehydrate_record(record).err(),
                Some(QuotaLedgerError::InvalidRecord),
                "mutate={mutate}"
            );
        }

        // Genesis chế: còn mục, còn fingerprint, mốc thao tác cuối
        // lệch mốc tạo đều bất khả thi; đổi chính sách genesis kèm
        // hàng rào của chính sổ thì được.
        let mut record = new_ledger(owner()).to_record();
        record.policy = policy(1, 1);
        assert!(rehydrate_record(record).is_ok());
        let mut record = new_ledger(owner()).to_record();
        record.last_operation_at = at(1);
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
        let mut record = new_ledger(owner()).to_record();
        record.last_operation = Some(QuotaOperationFingerprint::Purge {
            operation_id: op(900),
            purge_now: at(0),
            count: 1,
            entries_purged: 1,
            markers_purged: 0,
            resulting_generation: 1,
        });
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );

        // Marker chuyển vào + giải phóng space cùng space là lịch
        // sử hợp lệ; thêm marker chuyển ra cùng space chế vào là
        // bất khả thi.
        let mut from = new_ledger(owner());
        let mut to = new_ledger(other_owner());
        reserve(&mut from, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut from, 1, 1, 100, 20).unwrap();
        do_transfer(&mut from, &mut to, 1, 1, 800, 30).unwrap();
        do_release_space(&mut to, 1, 40).unwrap();
        assert!(rehydrate_record(to.to_record()).is_ok());
        let mut record = to.to_record();
        record
            .markers
            .push(QuotaLedgerMarker::Transfer(QuotaTransferMarker {
                space_id: space(1),
                direction: QuotaTransferDirection::Out,
                other_owner: owner(),
                transfer_id: transfer(2),
                entry_count: 0,
                bytes: 0,
                at: at(40),
            }));
        record.counters.transfer_writes += 1;
        record.generation += 1;
        if let Some(QuotaOperationFingerprint::ReleaseSpace {
            resulting_generation,
            ..
        }) = &mut record.last_operation
        {
            *resulting_generation += 1;
        }
        assert_eq!(
            rehydrate_record(record).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
    }

    #[test]
    fn qa_long_mixed_model_three_ledgers_transfers_purges_rehydrate() {
        // Model độc lập ba sổ: mục/di chuyển/marker theo dõi riêng,
        // tổng/generation/tracked/provider đối chiếu sau mỗi vòng,
        // gồm chuyển chủ, mọi nguyên nhân giải phóng, purge theo
        // retention + sàn lịch sử di chuyển 30 ngày, thử lại/lỗi chen
        // giữa và rehydrate định kỳ. Bước thời gian lớn để tần suất
        // bắt đầu di chuyển 3/30 ngày của mỗi sổ luôn hợp lệ.
        #[derive(Clone, Copy)]
        struct QaItem {
            raw: u128,
            space: u128,
            bytes: u64,
            ledger: usize,
            state: u8, // 0 Reserved, 1 Used, 2 Released
            actor: AccountId,
            owner_at_reserve: AccountId,
            provider_reserved: bool,
            reserved_at: i64,
            released_at: Option<i64>,
            purged: bool,
        }
        #[derive(Clone, Copy)]
        struct QaMigration {
            bytes: u64,
            ledger: usize,
            held: bool,
            held_at: i64,
            released_at: Option<i64>,
            purged: bool,
        }
        #[derive(Clone, Copy)]
        struct QaMarker {
            ledger: usize,
            at: i64,
            purged: bool,
        }

        let accounts = [owner(), other_owner(), member()];
        let mut ledgers: Vec<AccountQuotaLedger> = accounts
            .iter()
            .map(|account| AccountQuotaLedger::create(*account, policy(10_000, 50), at(0)).unwrap())
            .collect();
        let mut writes = [0_u64; 3];
        let mut items: Vec<QaItem> = Vec::new();
        let mut migrations: Vec<QaMigration> = Vec::new();
        let mut markers: Vec<QaMarker> = Vec::new();
        let mut t = 0_i64;
        const STEP: i64 = crate::cto_policy::MIGRATION_START_WINDOW_SECS / 10;

        for round in 0..48_u128 {
            let idx = (round % 3) as usize;
            let space_raw = 100 + round;
            let item_raw = 1000 + round;
            let bytes = 10 + (round as u64 % 9) * 7;
            let actor = if round % 2 == 0 {
                accounts[idx]
            } else {
                member()
            };
            let provider_reserved = round % 3 == 0;

            t += STEP;
            let item_binding = binding(
                item_raw,
                space_raw,
                actor,
                accounts[idx],
                bytes,
                t,
                provider_reserved,
            );
            reserve_full(
                &mut ledgers[idx],
                item_binding,
                ByteCount::new(1_000_000),
                provider_reserved.then(|| ByteCount::new(bytes)),
                op(100 + item_raw),
                t,
            )
            .unwrap();
            writes[idx] += 1;
            items.push(QaItem {
                raw: item_raw,
                space: space_raw,
                bytes,
                ledger: idx,
                state: 0,
                actor,
                owner_at_reserve: accounts[idx],
                provider_reserved,
                reserved_at: t,
                released_at: None,
                purged: false,
            });

            // Lỗi convert lệch byte chen giữa không mutate.
            if round % 5 == 4 {
                let generation = ledgers[idx].generation();
                assert_eq!(
                    ledgers[idx]
                        .convert_item_to_used(
                            VerifiedQuotaConvertAssertion::from_server_verification(
                                accounts[idx],
                                item(item_raw),
                                space(space_raw),
                                ByteCount::new(bytes + 1),
                                at(t),
                            ),
                            op(8000 + round),
                            at(t),
                        )
                        .err(),
                    Some(QuotaLedgerError::AssertionMismatch)
                );
                assert_eq!(ledgers[idx].generation(), generation);
            }

            t += STEP;
            convert(&mut ledgers[idx], item_raw, space_raw, bytes, t).unwrap();
            writes[idx] += 1;
            items.last_mut().unwrap().state = 1;

            // Thử lại đặt chỗ exact sau convert là AlreadyApplied.
            if round % 4 == 0 {
                let model = *items.last().unwrap();
                assert_eq!(
                    reserve_full(
                        &mut ledgers[idx],
                        binding(
                            model.raw,
                            model.space,
                            model.actor,
                            model.owner_at_reserve,
                            model.bytes,
                            model.reserved_at,
                            model.provider_reserved,
                        ),
                        ByteCount::ZERO,
                        model.provider_reserved.then(|| ByteCount::new(model.bytes)),
                        op(8100 + round),
                        t,
                    )
                    .unwrap(),
                    QuotaLedgerOutcome::AlreadyApplied
                );
            }

            t += STEP;
            hold(&mut ledgers[idx], item_raw, space_raw, 5, 1_000_000, t).unwrap();
            writes[idx] += 1;
            migrations.push(QaMigration {
                bytes: 5,
                ledger: idx,
                held: true,
                held_at: t,
                released_at: None,
                purged: false,
            });
            // Giữ trùng khóa khác byte là xung đột.
            if round % 6 == 5 {
                assert_eq!(
                    hold(&mut ledgers[idx], item_raw, space_raw, 6, 1_000_000, t).err(),
                    Some(QuotaLedgerError::OperationConflict)
                );
            }
            t += STEP;
            release_migration(&mut ledgers[idx], item_raw, space_raw, 5, t).unwrap();
            writes[idx] += 1;
            migrations.last_mut().unwrap().held = false;
            migrations.last_mut().unwrap().released_at = Some(t);

            t += STEP;
            match round % 4 {
                0 => {
                    // Chuyển chủ sang sổ kế tiếp rồi xóa tệp ở sổ đích.
                    let dest = (idx + 1) % 3;
                    match (idx, dest) {
                        (0, 1) => {
                            let (left, right) = ledgers.split_at_mut(1);
                            do_transfer(
                                &mut left[0],
                                &mut right[0],
                                space_raw,
                                round,
                                9000 + round,
                                t,
                            )
                            .unwrap();
                        }
                        (1, 2) => {
                            let (left, right) = ledgers.split_at_mut(2);
                            do_transfer(
                                &mut left[1],
                                &mut right[0],
                                space_raw,
                                round,
                                9000 + round,
                                t,
                            )
                            .unwrap();
                        }
                        _ => {
                            let (left, right) = ledgers.split_at_mut(2);
                            do_transfer(
                                &mut right[0],
                                &mut left[0],
                                space_raw,
                                round,
                                9000 + round,
                                t,
                            )
                            .unwrap();
                        }
                    }
                    writes[idx] += 1;
                    writes[dest] += 1;
                    items.last_mut().unwrap().ledger = dest;
                    markers.push(QaMarker {
                        ledger: idx,
                        at: t,
                        purged: false,
                    });
                    markers.push(QaMarker {
                        ledger: dest,
                        at: t,
                        purged: false,
                    });
                    t += STEP;
                    release_item_deleted(&mut ledgers[dest], item_raw, space_raw, actor, bytes, t)
                        .unwrap();
                    writes[dest] += 1;
                    items.last_mut().unwrap().state = 2;
                    items.last_mut().unwrap().released_at = Some(t);
                }
                1 => {
                    release_item_deleted(&mut ledgers[idx], item_raw, space_raw, actor, bytes, t)
                        .unwrap();
                    writes[idx] += 1;
                    items.last_mut().unwrap().state = 2;
                    items.last_mut().unwrap().released_at = Some(t);
                }
                2 => {
                    do_release_space(&mut ledgers[idx], space_raw, t).unwrap();
                    writes[idx] += 1;
                    items.last_mut().unwrap().state = 2;
                    items.last_mut().unwrap().released_at = Some(t);
                    markers.push(QaMarker {
                        ledger: idx,
                        at: t,
                        purged: false,
                    });
                }
                _ => {
                    // Để Used sống tới dọn cuối chuỗi.
                }
            }

            // Purge cả ba sổ mỗi 8 vòng theo model retention 50 +
            // sàn mục di chuyển held_at + 30 ngày.
            if round % 8 == 7 {
                for ledger_idx in 0..3 {
                    let mut count = 0_u64;
                    for model in items.iter_mut().filter(|model| {
                        model.ledger == ledger_idx
                            && !model.purged
                            && model.released_at.is_some_and(|released| released + 50 <= t)
                    }) {
                        model.purged = true;
                        count += 1;
                    }
                    for model in migrations.iter_mut().filter(|model| {
                        model.ledger == ledger_idx
                            && !model.purged
                            && model.released_at.is_some_and(|released| released + 50 <= t)
                            && model.held_at + crate::cto_policy::MIGRATION_START_WINDOW_SECS <= t
                    }) {
                        model.purged = true;
                        count += 1;
                    }
                    for model in markers.iter_mut().filter(|model| {
                        model.ledger == ledger_idx && !model.purged && model.at + 50 <= t
                    }) {
                        model.purged = true;
                        count += 1;
                    }
                    let outcome = ledgers[ledger_idx]
                        .purge_terminal(op(9500 + round * 3 + ledger_idx as u128), at(t))
                        .unwrap();
                    if count == 0 {
                        assert_eq!(outcome, QuotaLedgerOutcome::NoChange);
                    } else {
                        assert_applied(outcome, QuotaLedgerEffect::QuotaEntriesPurged { count });
                        writes[ledger_idx] += 1;
                    }
                }
                // Rehydrate cả ba sổ và tiếp tục ghi trên bản dựng lại.
                for ledger in &mut ledgers {
                    let record = ledger.to_record();
                    let expected = expected_for(&record);
                    *ledger = AccountQuotaLedger::rehydrate(record, expected, at(t)).unwrap();
                }
            }

            // Đối chiếu bất biến model sau mỗi vòng.
            for ledger_idx in 0..3 {
                let used: u128 = items
                    .iter()
                    .filter(|model| model.ledger == ledger_idx && model.state == 1)
                    .map(|model| u128::from(model.bytes))
                    .sum();
                let reserved: u128 = items
                    .iter()
                    .filter(|model| model.ledger == ledger_idx && model.state == 0)
                    .map(|model| u128::from(model.bytes))
                    .sum();
                let held: u128 = migrations
                    .iter()
                    .filter(|model| model.ledger == ledger_idx && model.held)
                    .map(|model| u128::from(model.bytes))
                    .sum();
                assert_totals(&ledgers[ledger_idx], used, reserved, held);
                assert_eq!(ledgers[ledger_idx].generation(), 1 + writes[ledger_idx]);
                let tracked = items
                    .iter()
                    .filter(|model| model.ledger == ledger_idx && !model.purged)
                    .count()
                    + migrations
                        .iter()
                        .filter(|model| model.ledger == ledger_idx && !model.purged)
                        .count()
                    + markers
                        .iter()
                        .filter(|model| model.ledger == ledger_idx && !model.purged)
                        .count();
                assert_eq!(ledgers[ledger_idx].tracked_count(), tracked);
                let provider: u128 = items
                    .iter()
                    .filter(|model| {
                        model.ledger == ledger_idx && model.state == 0 && model.provider_reserved
                    })
                    .map(|model| u128::from(model.bytes))
                    .sum();
                assert_eq!(
                    ledgers[ledger_idx].provider_reserved_bytes(destination(1)),
                    provider
                );
            }
        }

        // Dọn mọi Used còn sống, purge xa, đóng và xóa cả ba sổ.
        let live: Vec<QaItem> = items
            .iter()
            .copied()
            .filter(|model| model.state == 1)
            .collect();
        assert!(!live.is_empty());
        for model in live {
            t += STEP;
            release_item_deleted(
                &mut ledgers[model.ledger],
                model.raw,
                model.space,
                model.actor,
                model.bytes,
                t,
            )
            .unwrap();
            writes[model.ledger] += 1;
        }
        for ledger_idx in 0..3 {
            assert_totals(&ledgers[ledger_idx], 0, 0, 0);
            let outcome = ledgers[ledger_idx]
                .purge_terminal(
                    op(9900 + ledger_idx as u128),
                    at(t + crate::cto_policy::MIGRATION_START_WINDOW_SECS + 1000),
                )
                .unwrap();
            if matches!(outcome, QuotaLedgerOutcome::Applied { .. }) {
                writes[ledger_idx] += 1;
            }
            assert_eq!(ledgers[ledger_idx].tracked_count(), 0);
            ledgers[ledger_idx]
                .close(
                    VerifiedQuotaCloseAssertion::from_server_verification(
                        accounts[ledger_idx],
                        at(t + crate::cto_policy::MIGRATION_START_WINDOW_SECS + 1010),
                    ),
                    op(9950 + ledger_idx as u128),
                    at(t + crate::cto_policy::MIGRATION_START_WINDOW_SECS + 1010),
                )
                .unwrap();
            writes[ledger_idx] += 1;
            ledgers[ledger_idx]
                .delete(
                    op(9960 + ledger_idx as u128),
                    at(t + crate::cto_policy::MIGRATION_START_WINDOW_SECS + 1020),
                )
                .unwrap();
            writes[ledger_idx] += 1;
            assert_eq!(ledgers[ledger_idx].phase(), QuotaLedgerPhase::Deleted);
            assert_eq!(ledgers[ledger_idx].generation(), 1 + writes[ledger_idx]);
            let record = ledgers[ledger_idx].to_record();
            let expected = expected_for(&record);
            assert!(
                AccountQuotaLedger::rehydrate(
                    record,
                    expected,
                    at(t + crate::cto_policy::MIGRATION_START_WINDOW_SECS + 1020)
                )
                .is_ok()
            );
        }
    }

    #[test]
    fn qa_cap_marker_overflow_transfer_clock_and_trace_loss_boundaries() {
        // Marker giải phóng space đẩy tracked vượt trần: trần chỉ
        // chặn reserve/hold mới, purge/close/delete vẫn chạy.
        let mut ledger = AccountQuotaLedger::create(owner(), policy(1, 100), at(0)).unwrap();
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut ledger, 1, 1, 100, 20).unwrap();
        do_release_space(&mut ledger, 1, 30).unwrap();
        assert_eq!(ledger.tracked_count(), 2);
        assert_eq!(
            reserve(&mut ledger, 2, 2, owner(), 1, 40).err(),
            Some(QuotaLedgerError::LedgerFull)
        );
        assert_eq!(
            hold(&mut ledger, 1, 2, 0, 10_000, 40).err(),
            Some(QuotaLedgerError::LedgerFull)
        );
        ledger
            .close(
                VerifiedQuotaCloseAssertion::from_server_verification(owner(), at(40)),
                op(950),
                at(40),
            )
            .unwrap();
        assert_applied(
            ledger.purge_terminal(op(900), at(130)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 2 },
        );
        ledger.delete(op(960), at(140)).unwrap();

        // Mục Used không tính vào provider đặt chỗ: convert xong
        // đặt chỗ provider mới đúng dung lượng trống qua được.
        let mut ledger = new_ledger(owner());
        reserve_full(
            &mut ledger,
            binding(1, 1, owner(), owner(), 400, 10, true),
            ByteCount::new(1000),
            Some(ByteCount::new(400)),
            op(1),
            10,
        )
        .unwrap();
        convert(&mut ledger, 1, 1, 400, 20).unwrap();
        reserve_full(
            &mut ledger,
            binding(2, 1, owner(), owner(), 600, 30, true),
            ByteCount::new(1000),
            Some(ByteCount::new(600)),
            op(2),
            30,
        )
        .unwrap();
        assert_eq!(ledger.provider_reserved_bytes(destination(1)), 600);
        assert_totals(&ledger, 400, 600, 0);

        // Chuyển vào sổ genesis muộn hơn mốc đặt chỗ: occurred_at
        // trước genesis đích lệch, đúng genesis qua và dựng lại
        // được nhờ cover chuyển vào; đồng hồ đích lùi/chậm hơn mốc
        // sự kiện đích đều chặn không mutate.
        let mut from = new_ledger(owner());
        reserve(&mut from, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut from, 1, 1, 100, 20).unwrap();
        let mut to = AccountQuotaLedger::create(other_owner(), policy(1000, 100), at(50)).unwrap();
        assert_eq!(
            AccountQuotaLedger::transfer_space_accounting(
                &mut from,
                &mut to,
                VerifiedQuotaTransferAssertion::from_server_verification(
                    space(1),
                    owner(),
                    other_owner(),
                    transfer(1),
                    at(49),
                ),
                op(800),
                at(60),
            )
            .err(),
            Some(QuotaLedgerError::AssertionMismatch)
        );
        do_transfer(&mut from, &mut to, 1, 1, 800, 50).unwrap();
        assert_totals(&to, 100, 0, 0);
        assert!(rehydrate_record(to.to_record()).is_ok());
        // Thử lại exact khi phía nguồn đã Closed, phía đích còn
        // Open: AlreadyApplied theo marker cả hai phía.
        from.close(
            VerifiedQuotaCloseAssertion::from_server_verification(owner(), at(60)),
            op(950),
            at(60),
        )
        .unwrap();
        let (out, inbound) = AccountQuotaLedger::transfer_space_accounting(
            &mut from,
            &mut to,
            VerifiedQuotaTransferAssertion::from_server_verification(
                space(1),
                owner(),
                other_owner(),
                transfer(1),
                at(50),
            ),
            op(801),
            at(70),
        )
        .unwrap();
        assert_eq!(out, QuotaLedgerOutcome::AlreadyApplied);
        assert_eq!(inbound, QuotaLedgerOutcome::AlreadyApplied);
        // Định danh chuyển là thao tác cuối phía đích: đặt chỗ mới
        // trùng định danh đó xung đột khóa phía đích.
        let mut from = new_ledger(owner());
        let mut to = new_ledger(other_owner());
        reserve(&mut from, 1, 1, owner(), 100, 10).unwrap();
        convert(&mut from, 1, 1, 100, 20).unwrap();
        do_transfer(&mut from, &mut to, 1, 1, 800, 30).unwrap();
        assert_eq!(
            reserve_full(
                &mut to,
                binding(2, 2, other_owner(), other_owner(), 1, 40, false),
                ByteCount::new(1000),
                None,
                op(800),
                40,
            )
            .err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        assert_eq!(
            reserve_full(
                &mut from,
                binding(2, 2, owner(), owner(), 1, 40, false),
                ByteCount::new(1000),
                None,
                op(800),
                40,
            )
            .err(),
            Some(QuotaLedgerError::OperationConflict)
        );

        // Purge cùng định danh sau thao tác chen giữa và mục mới
        // hết retention: domain ghi Applied lần hai, khử trùng lặp
        // vĩnh viễn A-B-A thuộc tầng gọi.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        release_upload_closed(&mut ledger, 1, 100, 20).unwrap();
        assert_applied(
            ledger.purge_terminal(op(900), at(120)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 1 },
        );
        reserve(&mut ledger, 2, 1, owner(), 50, 130).unwrap();
        release_upload_closed(&mut ledger, 2, 50, 140).unwrap();
        assert_applied(
            ledger.purge_terminal(op(900), at(240)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 1 },
        );
        assert_eq!(ledger.counters().purge_writes, 2);

        // Closed mang fingerprint Close (chưa purge): đổi retention
        // tự do như sổ chưa mang fingerprint purge, purge sau áp
        // giá trị mới.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
        release_upload_closed(&mut ledger, 1, 100, 20).unwrap();
        ledger
            .close(
                VerifiedQuotaCloseAssertion::from_server_verification(owner(), at(30)),
                op(950),
                at(30),
            )
            .unwrap();
        let mut record = ledger.to_record();
        record.policy = policy(1000, 10_000);
        let mut ledger = rehydrate_record(record).unwrap();
        assert_eq!(
            ledger.purge_terminal(op(900), at(500)).unwrap(),
            QuotaLedgerOutcome::NoChange
        );
        assert_applied(
            ledger.purge_terminal(op(900), at(10_020)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 1 },
        );

        // Fingerprint purge nhiều lần ghi: count lần cuối không
        // vượt tổng đã purge trừ tối thiểu 1 cho mỗi lần purge
        // trước; bằng biên qua, hơn 1 bị từ chối.
        for (count, feasible) in [(8_u64, true), (9, false)] {
            let mut ledger = new_ledger(owner());
            reserve(&mut ledger, 1, 1, owner(), 100, 10).unwrap();
            release_upload_closed(&mut ledger, 1, 100, 20).unwrap();
            ledger.purge_terminal(op(900), at(120)).unwrap();
            let mut record = ledger.to_record();
            record.counters.entries_created = 10;
            record.counters.reserve_writes = 10;
            record.counters.release_writes = 10;
            record.counters.entries_purged = 10;
            record.counters.purge_writes = 3;
            record.generation = 24;
            if let Some(QuotaOperationFingerprint::Purge {
                count: fingerprint_count,
                entries_purged,
                resulting_generation,
                ..
            }) = &mut record.last_operation
            {
                *fingerprint_count = count;
                *entries_purged = count;
                *resulting_generation = 24;
            }
            assert_eq!(rehydrate_record(record).is_ok(), feasible, "count={count}");
        }

        // Debug hai kết cục không hiệu ứng cũng che hoàn toàn.
        assert_eq!(
            format!("{:?}", QuotaLedgerOutcome::AlreadyApplied),
            "QuotaLedgerOutcome(..)"
        );
        assert_eq!(
            format!("{:?}", QuotaLedgerOutcome::NoChange),
            "QuotaLedgerOutcome(..)"
        );
    }
    /// QA độc lập: biên TTL -1/0/+1 tại giữ bản sao space *khác*
    /// (không chỉ reserve): còn TTL bản sao cũ không tính, hết TTL
    /// tính lại và shortfall exact 1 khi committed = limit + 1.
    #[test]
    fn qa_migration_ttl_boundary_other_space_hold_shortfall_exact() {
        let ttl = crate::cto_policy::MIGRATION_COPY_EXEMPTION_TTL_SECS;
        for (offset, exempt) in [(ttl - 1, true), (ttl, false), (ttl + 1, false)] {
            let mut ledger = new_ledger(owner());
            reserve(&mut ledger, 1, 1, owner(), 600, 10).unwrap();
            convert(&mut ledger, 1, 1, 600, 20).unwrap();
            hold(&mut ledger, 1, 1, 400, 1000, 30).unwrap();
            let now = 30 + offset;
            // committed tại now: 600 (miễn) hoặc 1000 (hết TTL);
            // limit 999 nên chỉ phía hết TTL chặn, shortfall đúng 1.
            let result = hold(&mut ledger, 2, 2, 10, 999, now);
            if exempt {
                result.unwrap();
                assert_eq!(ledger.totals_at(at(now)).migration_held_bytes, 0);
            } else {
                assert_eq!(
                    result.err(),
                    Some(QuotaLedgerError::AppQuotaExceeded {
                        shortfall: ByteCount::new(1)
                    }),
                    "offset={offset}"
                );
                assert_eq!(ledger.totals_at(at(now)).migration_held_bytes, 400);
                // Không mutate khi chặn: chưa có mục của lần giữ thứ hai.
                assert_eq!(ledger.migration_entry_state(migration(2)), None);
            }
        }
    }

    /// QA độc lập: tần suất 3/30d khi ba lần bắt đầu cùng một mốc,
    /// và cửa sổ trượt (không phải khối cố định): lần bắt đầu cũ
    /// nhất rời cửa sổ thì một lần mới qua, lần kế tiếp chặn lại.
    #[test]
    fn qa_migration_rate_same_instant_and_sliding_window() {
        let window = crate::cto_policy::MIGRATION_START_WINDOW_SECS;
        // Ba lần bắt đầu cùng mốc 10, lần thứ tư cùng mốc chặn.
        let mut ledger = new_ledger(owner());
        for raw in 1..=3_u128 {
            hold(&mut ledger, raw, raw, 10, 100_000, 10).unwrap();
            release_migration(&mut ledger, raw, raw, 10, 10).unwrap();
        }
        assert_eq!(
            hold(&mut ledger, 4, 4, 10, 100_000, 10).err(),
            Some(QuotaLedgerError::MigrationStartRateLimited)
        );
        assert_eq!(
            hold(&mut ledger, 4, 4, 10, 100_000, 10 + window - 1).err(),
            Some(QuotaLedgerError::MigrationStartRateLimited)
        );
        hold(&mut ledger, 4, 4, 10, 100_000, 10 + window).unwrap();

        // Cửa sổ trượt: bắt đầu tại 10, 10+window-10, 10+window-5.
        // Tại 10+window lần đầu ra khỏi (t-window, t] nên lần thứ
        // tư qua; ngay sau đó cửa sổ lại đủ 3 nên lần thứ năm chặn.
        let mut ledger = new_ledger(owner());
        for (raw, t) in [
            (1_u128, 10_i64),
            (2, 10 + window - 10),
            (3, 10 + window - 5),
        ] {
            hold(&mut ledger, raw, raw, 10, 100_000, t).unwrap();
            release_migration(&mut ledger, raw, raw, 10, t).unwrap();
        }
        hold(&mut ledger, 4, 4, 10, 100_000, 10 + window).unwrap();
        release_migration(&mut ledger, 4, 4, 10, 10 + window).unwrap();
        assert_eq!(
            hold(&mut ledger, 5, 5, 10, 100_000, 10 + window).err(),
            Some(QuotaLedgerError::MigrationStartRateLimited)
        );
        // Khi lần thứ hai (10+window-10) cũng rời cửa sổ thì qua lại.
        hold(&mut ledger, 5, 5, 10, 100_000, 10 + 2 * window - 10).unwrap();
    }

    /// QA độc lập: sàn purge 30d biên -1/0, retention dài hơn sàn
    /// vẫn phải chờ đủ retention, và mục còn `Held` không bao giờ
    /// purge dù qua cả sàn lẫn retention.
    #[test]
    fn qa_migration_purge_floor_boundaries_long_retention_and_held() {
        let window = crate::cto_policy::MIGRATION_START_WINDOW_SECS;
        // Retention ngắn 100s: purge tại held_at+window-1 chưa được,
        // đúng held_at+window thì được (count exact 1).
        let mut ledger = new_ledger(owner());
        hold(&mut ledger, 1, 1, 10, 100_000, 10).unwrap();
        release_migration(&mut ledger, 1, 1, 10, 11).unwrap();
        assert_eq!(
            ledger.purge_terminal(op(900), at(10 + window - 1)).unwrap(),
            QuotaLedgerOutcome::NoChange
        );
        assert_eq!(ledger.tracked_count(), 1);
        assert_applied(
            ledger.purge_terminal(op(901), at(10 + window)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 1 },
        );
        assert_eq!(ledger.tracked_count(), 0);

        // Retention dài hơn sàn: qua sàn 30d vẫn chưa purge tới khi
        // released_at + retention; biên -1/0 của retention.
        let retention = window + 1000;
        let mut ledger =
            AccountQuotaLedger::create(owner(), policy(1000, retention), at(0)).unwrap();
        hold(&mut ledger, 1, 1, 10, 100_000, 10).unwrap();
        release_migration(&mut ledger, 1, 1, 10, 11).unwrap();
        assert_eq!(
            ledger.purge_terminal(op(900), at(10 + window)).unwrap(),
            QuotaLedgerOutcome::NoChange
        );
        assert_eq!(
            ledger
                .purge_terminal(op(901), at(11 + retention - 1))
                .unwrap(),
            QuotaLedgerOutcome::NoChange
        );
        assert_applied(
            ledger.purge_terminal(op(902), at(11 + retention)).unwrap(),
            QuotaLedgerEffect::QuotaEntriesPurged { count: 1 },
        );

        // Còn Held: không purge dù đã qua sàn + retention rất lâu.
        let mut ledger = new_ledger(owner());
        hold(&mut ledger, 1, 1, 10, 100_000, 10).unwrap();
        assert_eq!(
            ledger
                .purge_terminal(op(900), at(10 + window + 100_000))
                .unwrap(),
            QuotaLedgerOutcome::NoChange
        );
        assert_eq!(
            ledger.migration_entry_state(migration(1)),
            Some(QuotaMigrationEntryState::Held)
        );
    }

    /// QA độc lập: bản sao 0 byte còn `Held` vẫn chặn một-lần/space;
    /// thử lại exact hold sau khi đã `Released` là `AlreadyApplied`
    /// không hồi sinh mục; release thử lại exact khác operation là
    /// `AlreadyApplied`, lệch mốc là xung đột.
    #[test]
    fn qa_migration_zero_byte_held_blocks_and_retry_after_release() {
        let mut ledger = new_ledger(owner());
        hold(&mut ledger, 1, 1, 0, 1000, 30).unwrap();
        assert_eq!(
            hold(&mut ledger, 2, 1, 0, 1000, 40).err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        // Space khác đồng thời được giữ (một lần chạy là theo space).
        hold(&mut ledger, 2, 2, 0, 1000, 40).unwrap();
        release_migration(&mut ledger, 1, 1, 0, 50).unwrap();
        let generation = ledger.generation();
        // Thử lại exact hold gốc (operation mới, limit khác) sau
        // release: AlreadyApplied, mục vẫn Released, không ghi mới.
        assert_eq!(
            ledger
                .hold_migration_copy(
                    VerifiedQuotaMigrationHoldAssertion::from_server_verification(
                        owner(),
                        migration(1),
                        space(1),
                        destination(1),
                        destination(2),
                        ByteCount::ZERO,
                        ByteCount::ZERO,
                        at(30),
                    ),
                    op(599),
                    at(60),
                )
                .unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        assert_eq!(ledger.generation(), generation);
        assert!(matches!(
            ledger.migration_entry_state(migration(1)),
            Some(QuotaMigrationEntryState::Released { .. })
        ));
        // Release thử lại exact khác operation: AlreadyApplied;
        // cùng trục nhưng lệch mốc release: xung đột.
        assert_eq!(
            ledger
                .release_migration_copy(
                    VerifiedQuotaReleaseAssertion::from_server_verification(
                        owner(),
                        VerifiedQuotaReleaseCause::MigrationTerminal {
                            migration_id: migration(1),
                            space_id: space(1),
                            bytes: ByteCount::ZERO,
                        },
                        at(50),
                    ),
                    op(699),
                    at(70),
                )
                .unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        assert_eq!(
            release_migration(&mut ledger, 1, 1, 0, 51).err(),
            Some(QuotaLedgerError::OperationConflict)
        );
    }

    /// QA độc lập: mốc cực trị gần `i64::MAX` không tràn TTL/sàn
    /// purge/rehydrate; bản ghi mang bản sao hết TTL còn `Held`
    /// rehydrate được và tiếp tục release + giữ lại cùng space.
    #[test]
    fn qa_migration_extreme_time_and_rehydrate_expired_held_continue() {
        let ttl = crate::cto_policy::MIGRATION_COPY_EXEMPTION_TTL_SECS;
        // Cực trị: sổ tạo gần i64::MAX, giữ + release + purge +
        // rehydrate không panic/tràn; TTL chưa hết tại i64::MAX.
        let base = i64::MAX - 10;
        let mut ledger =
            AccountQuotaLedger::create(owner(), policy(1000, 100), UnixSeconds::new(base)).unwrap();
        ledger
            .hold_migration_copy(
                VerifiedQuotaMigrationHoldAssertion::from_server_verification(
                    owner(),
                    migration(1),
                    space(1),
                    destination(1),
                    destination(2),
                    ByteCount::new(10),
                    ByteCount::new(1000),
                    UnixSeconds::new(base + 5),
                ),
                op(501),
                UnixSeconds::new(base + 5),
            )
            .unwrap();
        assert_eq!(
            ledger
                .totals_at(UnixSeconds::new(i64::MAX))
                .migration_held_bytes,
            0
        );
        let record = ledger.to_record();
        let expected = expected_for(&record);
        let mut ledger =
            AccountQuotaLedger::rehydrate(record, expected, UnixSeconds::new(i64::MAX)).unwrap();
        ledger
            .release_migration_copy(
                VerifiedQuotaReleaseAssertion::from_server_verification(
                    owner(),
                    VerifiedQuotaReleaseCause::MigrationTerminal {
                        migration_id: migration(1),
                        space_id: space(1),
                        bytes: ByteCount::new(10),
                    },
                    UnixSeconds::new(i64::MAX),
                ),
                op(601),
                UnixSeconds::new(i64::MAX),
            )
            .unwrap();
        // Sàn purge/retention nằm ngoài miền thời gian: giữ lại.
        assert_eq!(
            ledger
                .purge_terminal(op(900), UnixSeconds::new(i64::MAX))
                .unwrap(),
            QuotaLedgerOutcome::NoChange
        );
        assert_eq!(ledger.tracked_count(), 1);

        // Rehydrate khi bản sao đã hết TTL còn Held: totals_at tính
        // lại, release sau rehydrate qua, giữ lại cùng space được.
        let mut ledger = new_ledger(owner());
        hold(&mut ledger, 1, 1, 400, 1000, 30).unwrap();
        let expiry = 30 + ttl;
        let record = ledger.to_record();
        let expected = expected_for(&record);
        let mut ledger = AccountQuotaLedger::rehydrate(record, expected, at(expiry)).unwrap();
        assert_eq!(ledger.totals_at(at(expiry)).migration_held_bytes, 400);
        assert_eq!(
            hold(&mut ledger, 2, 1, 10, 100_000, expiry).err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        release_migration(&mut ledger, 1, 1, 400, expiry + 10).unwrap();
        hold(&mut ledger, 2, 1, 10, 1000, expiry + 20).unwrap();
        assert_eq!(ledger.totals_at(at(expiry + 20)).migration_held_bytes, 0);
    }

    /// QA độc lập: rehydrate chặn lịch sử 4 lần bắt đầu trong cửa
    /// sổ 30 ngày ngay cả khi fingerprint cuối là release (không
    /// mang `held_at`): sửa `held_at` mục thứ tư vào trong cửa sổ
    /// chỉ bị kiểm tần suất khi dựng lại chặn.
    #[test]
    fn qa_migration_rehydrate_rate_history_tamper_rejected() {
        let window = crate::cto_policy::MIGRATION_START_WINDOW_SECS;
        let mut ledger = new_ledger(owner());
        for raw in 1..=3_u128 {
            let t = 10 * i64::try_from(raw).unwrap();
            hold(&mut ledger, raw, raw, 10, 100_000, t).unwrap();
            release_migration(&mut ledger, raw, raw, 10, t + 1).unwrap();
        }
        hold(&mut ledger, 4, 4, 10, 100_000, 10 + window).unwrap();
        release_migration(&mut ledger, 4, 4, 10, 10 + window + 1).unwrap();
        // Bản ghi nguyên vẹn rehydrate được tại mốc sau thao tác cuối.
        let record = ledger.to_record();
        let expected = expected_for(&record);
        assert!(AccountQuotaLedger::rehydrate(record, expected, at(10 + window + 2)).is_ok());
        let record = ledger.to_record();
        // Sửa held_at mục thứ tư về 40: 4 lần bắt đầu 10/20/30/40
        // trong một cửa sổ là bất khả thi.
        let mut tampered = record;
        if let QuotaLedgerEntry::MigrationCopy { held_at, .. } = &mut tampered.entries[3] {
            *held_at = at(40);
        }
        let expected = expected_for(&tampered);
        assert_eq!(
            AccountQuotaLedger::rehydrate(tampered, expected, at(10 + window + 2)).err(),
            Some(QuotaLedgerError::InvalidRecord)
        );
    }

    /// Chiếu tới hạn TTL miễn trừ: biên đúng deadline, gồm byte 0,
    /// loại mục đã `Released`/Item, sắp xếp `(deadline,
    /// migration_id)`, thuần (không mutate/nhả quota), mốc cực trị
    /// không tràn, `Debug` che.
    #[test]
    fn expired_migration_copies_at_boundary_sort_zero_and_pure() {
        let ttl = crate::cto_policy::MIGRATION_COPY_EXEMPTION_TTL_SECS;
        let mut ledger = new_ledger(owner());
        let held =
            |raw: u128, space_raw: u128, bytes: u64, t: i64| QuotaLedgerEntry::MigrationCopy {
                migration_id: migration(raw),
                space_id: space(space_raw),
                from: destination(1),
                to: destination(2),
                bytes: ByteCount::new(bytes),
                held_at: at(t),
                state: QuotaMigrationEntryState::Held,
            };
        // Chèn ngược thứ tự sắp xếp kỳ vọng; mục Released/Item không
        // bao giờ xuất hiện dù đã quá hạn.
        ledger.entries.push(held(2, 2, 0, 10));
        ledger.entries.push(held(1, 1, 100, 10));
        ledger.entries.push(held(3, 3, 50, 0));
        ledger.entries.push(QuotaLedgerEntry::MigrationCopy {
            migration_id: migration(4),
            space_id: space(4),
            from: destination(1),
            to: destination(2),
            bytes: ByteCount::new(70),
            held_at: at(0),
            state: QuotaMigrationEntryState::Released {
                cause: QuotaReleaseCause::MigrationTerminal,
                released_at: at(5),
            },
        });
        ledger.entries.push(QuotaLedgerEntry::Item {
            binding: binding(9, 9, owner(), owner(), 10, 0, false),
            state: QuotaItemEntryState::Used {
                converted_at: at(1),
            },
        });
        // Trước deadline sớm nhất 1 giây: chưa mục nào tới hạn.
        assert!(ledger.expired_migration_copies_at(at(ttl - 1)).is_empty());
        // Đúng deadline của mục giữ tại 0: chỉ mục đó.
        let due = ledger.expired_migration_copies_at(at(ttl));
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].migration_id(), migration(3));
        // Đúng deadline chung của hai mục giữ tại 10: sắp xếp theo
        // deadline rồi migration_id, gồm mục byte 0.
        let generation = ledger.generation();
        let totals = ledger.totals();
        let due = ledger.expired_migration_copies_at(at(10 + ttl));
        assert_eq!(
            due.iter()
                .map(|copy| copy.migration_id())
                .collect::<Vec<_>>(),
            vec![migration(3), migration(1), migration(2)]
        );
        assert_eq!(due[1].owner(), owner());
        assert_eq!(due[1].space_id(), space(1));
        assert_eq!(due[1].from(), destination(1));
        assert_eq!(due[1].to(), destination(2));
        assert_eq!(due[1].bytes(), ByteCount::new(100));
        assert_eq!(due[1].held_at(), at(10));
        assert_eq!(due[1].deadline(), i128::from(T0 + 10 + ttl));
        assert_eq!(due[2].bytes(), ByteCount::new(0));
        // Thuần: lặp lại cùng kết quả, sổ/quota/trạng thái không đổi.
        assert_eq!(ledger.expired_migration_copies_at(at(10 + ttl)), due);
        assert_eq!(ledger.generation(), generation);
        assert_eq!(ledger.totals(), totals);
        assert_eq!(
            ledger.migration_entry_state(migration(1)),
            Some(QuotaMigrationEntryState::Held)
        );
        assert_eq!(format!("{:?}", due[0]), "ExpiredMigrationCopy(..)");
        // Mốc cực trị: deadline trên i128, không tràn/không tới hạn
        // giả ở cuối miền, tới hạn đúng mốc ở đầu miền.
        let mut extreme = new_ledger(owner());
        extreme.entries.push(QuotaLedgerEntry::MigrationCopy {
            migration_id: migration(5),
            space_id: space(5),
            from: destination(1),
            to: destination(2),
            bytes: ByteCount::new(1),
            held_at: UnixSeconds::new(i64::MAX - 10),
            state: QuotaMigrationEntryState::Held,
        });
        assert!(
            extreme
                .expired_migration_copies_at(UnixSeconds::new(i64::MAX))
                .is_empty()
        );
        extreme.entries.push(QuotaLedgerEntry::MigrationCopy {
            migration_id: migration(6),
            space_id: space(6),
            from: destination(1),
            to: destination(2),
            bytes: ByteCount::new(1),
            held_at: UnixSeconds::new(i64::MIN),
            state: QuotaMigrationEntryState::Held,
        });
        let due = extreme.expired_migration_copies_at(UnixSeconds::new(i64::MIN + ttl));
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].migration_id(), migration(6));
        assert_eq!(due[0].deadline(), i128::from(i64::MIN) + i128::from(ttl));
    }

    /// Recovery hold space/item đã có: deadline 24 giờ, không khôi
    /// phục tại/sau deadline, quota tính đủ suốt hold/chờ provider
    /// và chỉ nhả ở `Deleted` sau `Complete` đúng một lần (kiểm tích
    /// hợp, không sửa aggregate vòng đời/xóa tệp).
    #[test]
    fn recovery_hold_space_and_item_quota_released_only_at_deleted() {
        use crate::ids::{DeviceId, ItemOperationId, LifecycleOperationId};
        use crate::item_deletion::{
            ExpectedItemBinding as ItemBinding, ItemDeletion, ItemDeletionCause,
            ItemDeletionEffect, ItemDeletionOutcome, ItemDeletionRecord, ItemDeletionState,
            ItemLastOperation, ItemOperationKind, ItemProviderEvidence, ItemProviderOutcome,
            ItemSensitiveEvidence, ItemSensitiveKind,
        };
        use crate::lease::{AccountState, DeviceState, MembershipState};
        use crate::lifecycle::{
            DeleteMode, LifecycleEffect, LifecyclePhase, LifecycleSnapshot,
            ProviderDeletionEvidence, ProviderDeletionOutcome, SensitiveOperationEvidence,
            SensitiveOperationKind, SpaceLifecycle, TransitionOutcome,
        };
        use crate::permission::{DeviceContext, MemberPermissions};
        use crate::space::Role;

        let hold_secs = crate::lifecycle::RECOVERY_HOLD_SECS;
        let deadline = 100 + hold_secs;
        let device = id(50, DeviceId::from_uuid);
        let permissions = MemberPermissions {
            can_view: true,
            can_add: true,
            can_delete_own_items: true,
            can_delete_space: true,
        };
        let snapshot = |space_id: SpaceId, member: Option<AccountId>| LifecycleSnapshot {
            space_id,
            actor: owner(),
            device_id: device,
            account: AccountState::Active,
            membership: MembershipState::Active(Role::Owner),
            member_permissions: permissions,
            device: DeviceState::Active(DeviceContext::Primary),
            expected_owner: owner(),
            expected_member: member,
            epoch: Epoch::INITIAL,
            policy_version: PolicyVersion::new(1),
            restriction: AccountRestriction::None,
        };

        // --- Space: hold -> chờ provider -> Deleted sau Complete.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 300, 10).unwrap();
        convert(&mut ledger, 1, 1, 300, 20).unwrap();
        let mut lifecycle = SpaceLifecycle::new(
            space(1),
            owner(),
            Some(member()),
            DeleteMode::Recovery24h,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            at(0),
        )
        .unwrap();
        let operation = id(7001, LifecycleOperationId::from_uuid);
        let outcome = lifecycle
            .request_delete(
                &snapshot(space(1), Some(member())),
                operation,
                &SensitiveOperationEvidence {
                    actor: owner(),
                    device_id: device,
                    space_id: space(1),
                    operation_id: operation,
                    kind: SensitiveOperationKind::DeleteSpace,
                    observed_at: at(90),
                    valid_until: at(390),
                },
                at(100),
            )
            .unwrap();
        let TransitionOutcome::Applied { effects } = outcome else {
            panic!("request_delete must apply");
        };
        assert!(!effects.contains(&LifecycleEffect::ReleaseQuota));
        assert!(matches!(
            lifecycle.phase(),
            LifecyclePhase::RecoveryHold { deadline: d, .. } if d == at(deadline)
        ));
        assert_totals(&ledger, 300, 0, 0);
        assert_eq!(
            lifecycle.observe_time(at(deadline - 1)).unwrap(),
            TransitionOutcome::NoChange
        );
        // Tại deadline không khôi phục được nữa.
        let operation = id(7002, LifecycleOperationId::from_uuid);
        assert!(
            lifecycle
                .recover(
                    &snapshot(space(1), Some(member())),
                    operation,
                    &SensitiveOperationEvidence {
                        actor: owner(),
                        device_id: device,
                        space_id: space(1),
                        operation_id: operation,
                        kind: SensitiveOperationKind::Recover,
                        observed_at: at(deadline - 10),
                        valid_until: at(deadline + 290),
                    },
                    at(deadline),
                )
                .is_err()
        );
        let outcome = lifecycle.observe_time(at(deadline)).unwrap();
        let TransitionOutcome::Applied { effects } = outcome else {
            panic!("observe_time at deadline must apply");
        };
        assert!(effects.contains(&LifecycleEffect::BeginProviderDeletion));
        assert!(!effects.contains(&LifecycleEffect::ReleaseQuota));
        assert_totals(&ledger, 300, 0, 0);
        // Tiến độ chưa Complete: chưa Deleted, chưa nhả quota.
        let provider =
            |deleted: u64, outcome: ProviderDeletionOutcome, now: i64| ProviderDeletionEvidence {
                space_id: space(1),
                total: ByteCount::new(300),
                deleted: ByteCount::new(deleted),
                outcome,
                observed_at: at(now - 10),
                valid_until: at(now + 290),
            };
        let outcome = lifecycle
            .confirm_provider_deletion(
                &provider(100, ProviderDeletionOutcome::Progress, deadline + 10),
                at(deadline + 10),
            )
            .unwrap();
        let TransitionOutcome::Applied { effects } = outcome else {
            panic!("progress must apply");
        };
        assert!(!effects.contains(&LifecycleEffect::ReleaseQuota));
        assert_totals(&ledger, 300, 0, 0);
        // Complete đủ số: Deleted + ReleaseQuota đúng một lần, chỉ
        // lúc này sổ mới nhả đúng byte một lần.
        let outcome = lifecycle
            .confirm_provider_deletion(
                &provider(300, ProviderDeletionOutcome::Complete, deadline + 20),
                at(deadline + 20),
            )
            .unwrap();
        let TransitionOutcome::Applied { effects } = outcome else {
            panic!("complete must apply");
        };
        assert!(matches!(lifecycle.phase(), LifecyclePhase::Deleted { .. }));
        assert_eq!(
            effects
                .iter()
                .filter(|effect| **effect == LifecycleEffect::ReleaseQuota)
                .count(),
            1
        );
        assert_totals(&ledger, 300, 0, 0);
        assert_applied(
            do_release_space(&mut ledger, 1, deadline + 20).unwrap(),
            QuotaLedgerEffect::SpaceQuotaReleased {
                space_id: space(1),
                entry_count: 1,
                bytes: 300,
            },
        );
        assert_totals(&ledger, 0, 0, 0);
        assert_eq!(
            do_release_space(&mut ledger, 1, deadline + 20).unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );

        // --- Item: hold -> chờ provider -> Deleted sau Complete.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 2, 2, owner(), 200, 10).unwrap();
        convert(&mut ledger, 2, 2, 200, 20).unwrap();
        let request_operation = id(8001, ItemOperationId::from_uuid);
        let mut deletion = ItemDeletion::rehydrate(
            ItemDeletionRecord::from_storage(
                space(2),
                item(2),
                owner(),
                ByteCount::new(200),
                ItemDeletionState::RecoveryHold {
                    requested_by: owner(),
                    cause: ItemDeletionCause::Ordinary,
                    requested_at: at(100),
                    deadline: at(deadline),
                },
                None,
                1,
                at(100),
                Some(ItemLastOperation {
                    id: request_operation,
                    kind: ItemOperationKind::RequestDeletion {
                        cause: ItemDeletionCause::Ordinary,
                    },
                    actor: owner(),
                }),
            ),
            &ItemBinding {
                space_id: space(2),
                item_id: item(2),
                added_by: owner(),
                quota_bytes: ByteCount::new(200),
            },
            at(100),
        )
        .unwrap();
        assert_totals(&ledger, 200, 0, 0);
        assert_eq!(
            deletion.observe_time(at(deadline - 1)).unwrap(),
            ItemDeletionOutcome::NoChange
        );
        // Tại deadline không khôi phục được nữa.
        let mut item_lifecycle = SpaceLifecycle::new(
            space(2),
            owner(),
            None,
            DeleteMode::Recovery24h,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            at(0),
        )
        .unwrap();
        let restore_operation = id(8002, ItemOperationId::from_uuid);
        assert!(
            deletion
                .restore(
                    &item_lifecycle,
                    &snapshot(space(2), None),
                    restore_operation,
                    &ItemSensitiveEvidence {
                        actor: owner(),
                        device_id: device,
                        space_id: space(2),
                        item_id: item(2),
                        operation_id: restore_operation,
                        kind: ItemSensitiveKind::RestoreItem,
                        observed_at: at(deadline - 10),
                        valid_until: at(deadline + 290),
                    },
                    at(deadline),
                )
                .is_err()
        );
        let outcome = deletion.observe_time(at(deadline)).unwrap();
        let ItemDeletionOutcome::Applied { effects } = outcome else {
            panic!("item observe_time at deadline must apply");
        };
        assert!(effects.contains(&ItemDeletionEffect::BeginProviderDeletion { item_id: item(2) }));
        assert!(
            !effects
                .iter()
                .any(|effect| matches!(effect, ItemDeletionEffect::ReleaseItemQuota { .. }))
        );
        assert_totals(&ledger, 200, 0, 0);
        let provider =
            |deleted: u64, outcome: ItemProviderOutcome, now: i64| ItemProviderEvidence {
                space_id: space(2),
                item_id: item(2),
                total: ByteCount::new(200),
                deleted: ByteCount::new(deleted),
                outcome,
                observed_at: at(now - 10),
                valid_until: at(now + 290),
            };
        let outcome = deletion
            .confirm_provider_deletion(
                &provider(50, ItemProviderOutcome::Progress, deadline + 10),
                at(deadline + 10),
            )
            .unwrap();
        let ItemDeletionOutcome::Applied { effects } = outcome else {
            panic!("item progress must apply");
        };
        assert!(
            !effects
                .iter()
                .any(|effect| matches!(effect, ItemDeletionEffect::ReleaseItemQuota { .. }))
        );
        assert_totals(&ledger, 200, 0, 0);
        let outcome = deletion
            .confirm_provider_deletion(
                &provider(200, ItemProviderOutcome::Complete, deadline + 20),
                at(deadline + 20),
            )
            .unwrap();
        let ItemDeletionOutcome::Applied { effects } = outcome else {
            panic!("item complete must apply");
        };
        assert!(matches!(
            deletion.state(),
            ItemDeletionState::Deleted { .. }
        ));
        assert_eq!(
            effects
                .iter()
                .filter(|effect| matches!(effect, ItemDeletionEffect::ReleaseItemQuota { .. }))
                .count(),
            1
        );
        assert_totals(&ledger, 200, 0, 0);
        release_item_deleted(&mut ledger, 2, 2, owner(), 200, deadline + 20).unwrap();
        assert_totals(&ledger, 0, 0, 0);
        assert_eq!(
            release_item_deleted(&mut ledger, 2, 2, owner(), 200, deadline + 20).unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        // Nhả lần hai khác mốc: xung đột, không nhả đôi.
        assert_eq!(
            release_item_deleted(&mut ledger, 2, 2, owner(), 200, deadline + 21).err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        let _ = &mut item_lifecycle;
    }

    /// QA biên: nhiều mục tới hạn theo từng mốc (trước deadline
    /// một giây, đúng deadline, sau deadline một giây ở từng
    /// nhóm), sắp xếp theo deadline rồi `migration_id` kể cả hòa
    /// deadline và byte 0; deadline cực trị hai đầu miền không
    /// tràn; mục 0 byte hết hạn rồi nhả đúng một lần và rời chiếu.
    #[test]
    fn qa_expired_migration_copies_many_sort_stepwise_and_extremes() {
        let ttl = crate::cto_policy::MIGRATION_COPY_EXEMPTION_TTL_SECS;
        let mut ledger = new_ledger(owner());
        // Chèn xáo trộn: (migration, held_at offset, bytes). Nhóm
        // deadline: -10 -> {3, 8}, 0 -> {5, 6}, 20 -> {1, 7, 9},
        // 30 -> {2}; byte 0 nằm trong nhóm hòa deadline.
        for (raw, held_offset, bytes) in [
            (9_u128, 20_i64, 90_u64),
            (3, -10, 30),
            (7, 20, 0),
            (1, 20, 10),
            (5, 0, 50),
            (8, -10, 0),
            (2, 30, 20),
            (6, 0, 60),
        ] {
            ledger.entries.push(QuotaLedgerEntry::MigrationCopy {
                migration_id: migration(raw),
                space_id: space(raw),
                from: destination(1),
                to: destination(2),
                bytes: ByteCount::new(bytes),
                held_at: at(held_offset),
                state: QuotaMigrationEntryState::Held,
            });
        }
        let due_ids = |ledger: &AccountQuotaLedger, offset: i64| {
            ledger
                .expired_migration_copies_at(at(offset))
                .iter()
                .map(|copy| copy.migration_id())
                .collect::<Vec<_>>()
        };
        let generation = ledger.generation();
        // Từng nhóm: trước deadline 1 giây chưa thêm, đúng deadline
        // thêm theo migration_id, deadline + 1 giữ nguyên nhóm.
        assert!(due_ids(&ledger, ttl - 11).is_empty());
        assert_eq!(due_ids(&ledger, ttl - 10), vec![migration(3), migration(8)]);
        assert_eq!(due_ids(&ledger, ttl - 9), vec![migration(3), migration(8)]);
        assert_eq!(due_ids(&ledger, ttl - 1), vec![migration(3), migration(8)]);
        assert_eq!(
            due_ids(&ledger, ttl),
            vec![migration(3), migration(8), migration(5), migration(6)]
        );
        assert_eq!(
            due_ids(&ledger, ttl + 1),
            vec![migration(3), migration(8), migration(5), migration(6)]
        );
        assert_eq!(
            due_ids(&ledger, ttl + 19),
            vec![migration(3), migration(8), migration(5), migration(6)]
        );
        assert_eq!(
            due_ids(&ledger, ttl + 20),
            vec![
                migration(3),
                migration(8),
                migration(5),
                migration(6),
                migration(1),
                migration(7),
                migration(9),
            ]
        );
        assert_eq!(
            due_ids(&ledger, ttl + 30),
            vec![
                migration(3),
                migration(8),
                migration(5),
                migration(6),
                migration(1),
                migration(7),
                migration(9),
                migration(2),
            ]
        );
        // Chiếu thuần: sổ không đổi sau mọi lần chiếu.
        assert_eq!(ledger.generation(), generation);
        assert_eq!(ledger.totals().migration_held_bytes, 260);

        // Cực trị: held_at = MAX - TTL tới hạn đúng MAX;
        // MAX - TTL + 1 và MAX chưa tới hạn tại MAX (deadline trên
        // i128 vượt miền); MIN tới hạn đúng MIN + TTL.
        let mut extreme = new_ledger(owner());
        for (raw, held_at, bytes) in [
            (1_u128, i64::MAX, 1_u64),
            (2, i64::MAX - ttl + 1, 1),
            (3, i64::MAX - ttl, 10),
            (4, i64::MIN, 0),
        ] {
            extreme.entries.push(QuotaLedgerEntry::MigrationCopy {
                migration_id: migration(raw),
                space_id: space(raw),
                from: destination(1),
                to: destination(2),
                bytes: ByteCount::new(bytes),
                held_at: UnixSeconds::new(held_at),
                state: QuotaMigrationEntryState::Held,
            });
        }
        assert!(
            extreme
                .expired_migration_copies_at(UnixSeconds::new(i64::MIN + ttl - 1))
                .is_empty()
        );
        let due = extreme.expired_migration_copies_at(UnixSeconds::new(i64::MIN + ttl));
        assert_eq!(
            due.iter()
                .map(|copy| copy.migration_id())
                .collect::<Vec<_>>(),
            vec![migration(4)]
        );
        assert_eq!(due[0].bytes(), ByteCount::ZERO);
        let due = extreme.expired_migration_copies_at(UnixSeconds::new(i64::MAX));
        assert_eq!(
            due.iter()
                .map(|copy| copy.migration_id())
                .collect::<Vec<_>>(),
            vec![migration(4), migration(3)]
        );
        assert_eq!(due[1].deadline(), i128::from(i64::MAX));
        // totals_at cùng biên: chỉ byte của mục đã tới hạn tính lại.
        assert_eq!(
            extreme
                .totals_at(UnixSeconds::new(i64::MIN + ttl - 1))
                .migration_held_bytes,
            0
        );
        assert_eq!(
            extreme
                .totals_at(UnixSeconds::new(i64::MAX))
                .migration_held_bytes,
            10
        );

        // Mục 0 byte qua đường công khai: hết hạn xuất hiện trong
        // chiếu, nhả terminal một lần thì rời chiếu; thử lại exact
        // AlreadyApplied, lệch mốc xung đột, không nhả đôi.
        let mut ledger = new_ledger(owner());
        hold(&mut ledger, 1, 1, 0, 1000, 30).unwrap();
        assert!(
            ledger
                .expired_migration_copies_at(at(30 + ttl - 1))
                .is_empty()
        );
        assert_eq!(ledger.expired_migration_copies_at(at(30 + ttl)).len(), 1);
        assert_eq!(
            ledger.expired_migration_copies_at(at(30 + ttl + 1)).len(),
            1
        );
        release_migration(&mut ledger, 1, 1, 0, 30 + ttl + 1).unwrap();
        assert!(
            ledger
                .expired_migration_copies_at(at(30 + ttl + 1))
                .is_empty()
        );
        assert_eq!(
            release_migration(&mut ledger, 1, 1, 0, 30 + ttl + 1).unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        assert_eq!(
            release_migration(&mut ledger, 1, 1, 0, 30 + ttl + 2).err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        assert!(matches!(
            ledger.migration_entry_state(migration(1)),
            Some(QuotaMigrationEntryState::Released { .. })
        ));
    }

    /// QA biên recovery hold: scheduler quan sát muộn lần đầu tại
    /// deadline + 1 (space lẫn item) vẫn chuyển chờ provider,
    /// khôi phục tại deadline + 1 bị từ chối, quota chỉ nhả ở
    /// `Deleted` sau `Complete` đúng một lần.
    #[test]
    fn qa_recovery_hold_late_observe_deadline_plus_one_release_once() {
        use crate::ids::{DeviceId, ItemOperationId, LifecycleOperationId};
        use crate::item_deletion::{
            ExpectedItemBinding as ItemBinding, ItemDeletion, ItemDeletionCause,
            ItemDeletionEffect, ItemDeletionOutcome, ItemDeletionRecord, ItemDeletionState,
            ItemLastOperation, ItemOperationKind, ItemProviderEvidence, ItemProviderOutcome,
            ItemSensitiveEvidence, ItemSensitiveKind,
        };
        use crate::lease::{AccountState, DeviceState, MembershipState};
        use crate::lifecycle::{
            DeleteMode, LifecycleEffect, LifecyclePhase, LifecycleSnapshot,
            ProviderDeletionEvidence, ProviderDeletionOutcome, SensitiveOperationEvidence,
            SensitiveOperationKind, SpaceLifecycle, TransitionOutcome,
        };
        use crate::permission::{DeviceContext, MemberPermissions};
        use crate::space::Role;

        let deadline = 100 + crate::lifecycle::RECOVERY_HOLD_SECS;
        let device = id(50, DeviceId::from_uuid);
        let snapshot = |space_id: SpaceId, member: Option<AccountId>| LifecycleSnapshot {
            space_id,
            actor: owner(),
            device_id: device,
            account: AccountState::Active,
            membership: MembershipState::Active(Role::Owner),
            member_permissions: MemberPermissions {
                can_view: true,
                can_add: true,
                can_delete_own_items: true,
                can_delete_space: true,
            },
            device: DeviceState::Active(DeviceContext::Primary),
            expected_owner: owner(),
            expected_member: member,
            epoch: Epoch::INITIAL,
            policy_version: PolicyVersion::new(1),
            restriction: AccountRestriction::None,
        };

        // --- Space: quan sát muộn deadline + 1.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 1, 1, owner(), 300, 10).unwrap();
        convert(&mut ledger, 1, 1, 300, 20).unwrap();
        let mut lifecycle = SpaceLifecycle::new(
            space(1),
            owner(),
            Some(member()),
            DeleteMode::Recovery24h,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            at(0),
        )
        .unwrap();
        let operation = id(7101, LifecycleOperationId::from_uuid);
        lifecycle
            .request_delete(
                &snapshot(space(1), Some(member())),
                operation,
                &SensitiveOperationEvidence {
                    actor: owner(),
                    device_id: device,
                    space_id: space(1),
                    operation_id: operation,
                    kind: SensitiveOperationKind::DeleteSpace,
                    observed_at: at(90),
                    valid_until: at(390),
                },
                at(100),
            )
            .unwrap();
        assert_eq!(
            lifecycle.observe_time(at(deadline - 1)).unwrap(),
            TransitionOutcome::NoChange
        );
        // Khôi phục muộn tại deadline + 1 (chưa quan sát) bị từ chối.
        let operation = id(7102, LifecycleOperationId::from_uuid);
        assert!(
            lifecycle
                .recover(
                    &snapshot(space(1), Some(member())),
                    operation,
                    &SensitiveOperationEvidence {
                        actor: owner(),
                        device_id: device,
                        space_id: space(1),
                        operation_id: operation,
                        kind: SensitiveOperationKind::Recover,
                        observed_at: at(deadline - 10),
                        valid_until: at(deadline + 290),
                    },
                    at(deadline + 1),
                )
                .is_err()
        );
        assert_totals(&ledger, 300, 0, 0);
        // Quan sát lần đầu tại deadline + 1: chuyển chờ provider,
        // chưa nhả quota; quan sát lại không phát hiệu ứng lần hai.
        let outcome = lifecycle.observe_time(at(deadline + 1)).unwrap();
        let TransitionOutcome::Applied { effects } = outcome else {
            panic!("late observe_time must apply");
        };
        assert!(effects.contains(&LifecycleEffect::BeginProviderDeletion));
        assert!(!effects.contains(&LifecycleEffect::ReleaseQuota));
        assert_eq!(
            lifecycle.observe_time(at(deadline + 2)).unwrap(),
            TransitionOutcome::NoChange
        );
        assert_totals(&ledger, 300, 0, 0);
        let outcome = lifecycle
            .confirm_provider_deletion(
                &ProviderDeletionEvidence {
                    space_id: space(1),
                    total: ByteCount::new(300),
                    deleted: ByteCount::new(300),
                    outcome: ProviderDeletionOutcome::Complete,
                    observed_at: at(deadline),
                    valid_until: at(deadline + 300),
                },
                at(deadline + 10),
            )
            .unwrap();
        let TransitionOutcome::Applied { effects } = outcome else {
            panic!("complete must apply");
        };
        assert!(matches!(lifecycle.phase(), LifecyclePhase::Deleted { .. }));
        assert_eq!(
            effects
                .iter()
                .filter(|effect| **effect == LifecycleEffect::ReleaseQuota)
                .count(),
            1
        );
        assert_totals(&ledger, 300, 0, 0);
        do_release_space(&mut ledger, 1, deadline + 10).unwrap();
        assert_totals(&ledger, 0, 0, 0);
        assert_eq!(
            do_release_space(&mut ledger, 1, deadline + 10).unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        // Nhả lần hai khác mốc: xung đột, không nhả đôi.
        assert_eq!(
            do_release_space(&mut ledger, 1, deadline + 11).err(),
            Some(QuotaLedgerError::OperationConflict)
        );
        assert_totals(&ledger, 0, 0, 0);

        // --- Item: quan sát muộn deadline + 1.
        let mut ledger = new_ledger(owner());
        reserve(&mut ledger, 2, 2, owner(), 200, 10).unwrap();
        convert(&mut ledger, 2, 2, 200, 20).unwrap();
        let request_operation = id(8101, ItemOperationId::from_uuid);
        let mut deletion = ItemDeletion::rehydrate(
            ItemDeletionRecord::from_storage(
                space(2),
                item(2),
                owner(),
                ByteCount::new(200),
                ItemDeletionState::RecoveryHold {
                    requested_by: owner(),
                    cause: ItemDeletionCause::Ordinary,
                    requested_at: at(100),
                    deadline: at(deadline),
                },
                None,
                1,
                at(100),
                Some(ItemLastOperation {
                    id: request_operation,
                    kind: ItemOperationKind::RequestDeletion {
                        cause: ItemDeletionCause::Ordinary,
                    },
                    actor: owner(),
                }),
            ),
            &ItemBinding {
                space_id: space(2),
                item_id: item(2),
                added_by: owner(),
                quota_bytes: ByteCount::new(200),
            },
            at(100),
        )
        .unwrap();
        assert_eq!(
            deletion.observe_time(at(deadline - 1)).unwrap(),
            ItemDeletionOutcome::NoChange
        );
        let item_lifecycle = SpaceLifecycle::new(
            space(2),
            owner(),
            None,
            DeleteMode::Recovery24h,
            Epoch::INITIAL,
            PolicyVersion::new(1),
            at(0),
        )
        .unwrap();
        let restore_operation = id(8102, ItemOperationId::from_uuid);
        assert!(
            deletion
                .restore(
                    &item_lifecycle,
                    &snapshot(space(2), None),
                    restore_operation,
                    &ItemSensitiveEvidence {
                        actor: owner(),
                        device_id: device,
                        space_id: space(2),
                        item_id: item(2),
                        operation_id: restore_operation,
                        kind: ItemSensitiveKind::RestoreItem,
                        observed_at: at(deadline - 10),
                        valid_until: at(deadline + 290),
                    },
                    at(deadline + 1),
                )
                .is_err()
        );
        assert_totals(&ledger, 200, 0, 0);
        let outcome = deletion.observe_time(at(deadline + 1)).unwrap();
        let ItemDeletionOutcome::Applied { effects } = outcome else {
            panic!("late item observe_time must apply");
        };
        assert!(effects.contains(&ItemDeletionEffect::BeginProviderDeletion { item_id: item(2) }));
        assert!(
            !effects
                .iter()
                .any(|effect| matches!(effect, ItemDeletionEffect::ReleaseItemQuota { .. }))
        );
        assert_eq!(
            deletion.observe_time(at(deadline + 2)).unwrap(),
            ItemDeletionOutcome::NoChange
        );
        assert_totals(&ledger, 200, 0, 0);
        let outcome = deletion
            .confirm_provider_deletion(
                &ItemProviderEvidence {
                    space_id: space(2),
                    item_id: item(2),
                    total: ByteCount::new(200),
                    deleted: ByteCount::new(200),
                    outcome: ItemProviderOutcome::Complete,
                    observed_at: at(deadline),
                    valid_until: at(deadline + 300),
                },
                at(deadline + 10),
            )
            .unwrap();
        let ItemDeletionOutcome::Applied { effects } = outcome else {
            panic!("item complete must apply");
        };
        assert!(matches!(
            deletion.state(),
            ItemDeletionState::Deleted { .. }
        ));
        assert_eq!(
            effects
                .iter()
                .filter(|effect| matches!(effect, ItemDeletionEffect::ReleaseItemQuota { .. }))
                .count(),
            1
        );
        assert_totals(&ledger, 200, 0, 0);
        release_item_deleted(&mut ledger, 2, 2, owner(), 200, deadline + 10).unwrap();
        assert_totals(&ledger, 0, 0, 0);
        assert_eq!(
            release_item_deleted(&mut ledger, 2, 2, owner(), 200, deadline + 10).unwrap(),
            QuotaLedgerOutcome::AlreadyApplied
        );
        assert_eq!(
            release_item_deleted(&mut ledger, 2, 2, owner(), 200, deadline + 11).err(),
            Some(QuotaLedgerError::OperationConflict)
        );
    }
}

/// Test-DB-only bridge. The caller must independently obtain the ledger fence
/// under the canonical sorted account/quota locks; raw rows never come from a
/// request. This is absent from ordinary domain and server builds.
#[cfg(pg17_tests)]
pub mod pg17_fixture_transfer {
    use super::*;

    pub struct FixtureQuotaStorage {
        pub account_id: AccountId,
        pub policy: AccountQuotaLedgerPolicy,
        pub phase: QuotaLedgerPhase,
        pub entries: Vec<QuotaLedgerEntry>,
        pub markers: Vec<QuotaLedgerMarker>,
        pub counters: QuotaLedgerCounters,
        pub created_at: UnixSeconds,
        pub closed_at: Option<UnixSeconds>,
        pub last_occurred_at: Option<UnixSeconds>,
        pub last_operation_at: UnixSeconds,
        pub generation: u64,
        pub last_operation: Option<QuotaOperationFingerprint>,
    }

    /// # Errors
    /// Rejects inconsistent stored records or independent fences.
    pub fn rehydrate_fixture_ledger(
        rows: FixtureQuotaStorage,
        expected: ExpectedAccountQuotaLedgerBinding,
        now: UnixSeconds,
    ) -> Result<AccountQuotaLedger, QuotaLedgerError> {
        let record = AccountQuotaLedgerRecord::from_storage(
            rows.account_id,
            rows.policy,
            rows.phase,
            rows.entries,
            rows.markers,
            rows.counters,
            rows.created_at,
            rows.closed_at,
            rows.last_occurred_at,
            rows.last_operation_at,
            rows.generation,
            rows.last_operation,
        );
        AccountQuotaLedger::rehydrate(record, expected, now)
    }

    /// Prepare a quota candidate in memory only. Neither resulting record
    /// grants ownership, verifies provider copy, nor authorizes persistence.
    /// A caller must consume the actual Applied ownership transition in the
    /// same database transaction before applying the paired records.
    /// # Errors
    /// Rejects inconsistent ledgers and any transfer domain denial.
    pub fn prepare_fixture_transfer(
        from: &mut AccountQuotaLedger,
        to: &mut AccountQuotaLedger,
        space: SpaceId,
        transfer: TransferId,
        operation: QuotaOperationId,
        now: UnixSeconds,
    ) -> Result<(QuotaLedgerOutcome, QuotaLedgerOutcome), QuotaLedgerError> {
        let assertion = VerifiedQuotaTransferAssertion::from_server_verification(
            space,
            from.account_id(),
            to.account_id(),
            transfer,
            now,
        );
        AccountQuotaLedger::transfer_space_accounting(from, to, assertion, operation, now)
    }
}
