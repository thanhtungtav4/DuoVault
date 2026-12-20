# Checklist các cổng G0–G6

Định nghĩa đầy đủ của từng cổng ở spec §19; thời lượng và đầu ra ở kế hoạch §5. Mỗi cổng là một GitHub Milestone. Cổng chỉ qua khi mọi ô dưới đây được đánh dấu và người ký ghi tên, ngày vào cuối mục.

Một ô không đạt nhưng vẫn muốn đi tiếp → ghi quyết định chấp nhận rủi ro bằng văn bản (ai quyết, vì sao, khi nào xử lý) ngay dưới ô đó. **Ngoại lệ D12:** chấp nhận rủi ro **không** waiver cách ly dữ liệu thật — beta người dùng thật/dữ liệu thật là production, cần máy/compartment riêng trước khi mở; chấp nhận rủi ro đồng vị trí một VPS chỉ áp cho beta kín dữ liệu giả/tài khoản thử (staging) theo [cto-decisions-2026-12-20.md](cto-decisions-2026-12-20.md) mục 2.

**Vai ký mọi cổng G0–G6:** Ember CTO ký phần kỹ thuật; Smith xác nhận phần chi tiền/pháp lý/phát hành. Smith quyết mở beta thật/chi tiền nhưng không waiver cách ly dữ liệu thật (D12).

## Ranh giới thành phần (tóm tắt, không thay ADR)

- **`core` (Rust):** mật mã, định dạng tệp/manifest/sao lưu, cây khóa; dùng chung cho iOS, Android và phía server khi cần đọc trường không mã hóa của manifest. Không chứa logic nghiệp vụ/quyền. Trích: kế hoạch §2–§3.3, [ADR-0002](../adr/0002-rust-core-native-apps.md), [ADR-0006](../adr/0006-crypto-primitives.md), [ADR-0007](../adr/0007-server-never-sees-plaintext.md).
- **Mobile (iOS/Android):** UI, vòng đời app, API hệ điều hành (phát video, chạy nền, sinh trắc học, Keychain/Keystore), gọi `core` qua binding. Kiến trúc app native là chấp nhận có điều kiện (D8), stack chỉ khóa ở G1 sau S8/S9. Trích: [ADR-0008](../adr/0008-mobile-app-architecture.md), [ADR-0002](../adr/0002-rust-core-native-apps.md).
- **`backend`:** app nghiệp vụ giữ mọi quyết định quyền; `token-broker` duy nhất chạm refresh token; `proxy`/`relay` thực thi vé đọc theo bất biến spec §4.4, vé phá hủy phải kiểm online epoch/policy/membership/manifest hoặc CAS fail-closed, không tự quyết quyền; replay cache + bộ đếm byte hậu-thu-hồi là trạng thái dùng chung nguyên tử giữa instance/vùng proxy (hoặc vé gắn một instance/vùng). Kiểu dùng chung ở crate `contracts`. Trích: kế hoạch §3.4, [ADR-0003](../adr/0003-backend-laravel-rust.md), [ADR-0004](../adr/0004-postgres-queue-no-redis.md), [ADR-0005](../adr/0005-oci-singapore-arm.md).
- Ranh giới trên là tóm tắt để đọc checklist; khi mâu thuẫn, ADR/spec/plan gốc thắng và điểm mâu thuẫn ghi thành mục chờ thống nhất, không tự sửa tại đây.

## G0 — Duyệt yêu cầu

- [x] Các mục [Đề xuất] của spec hiện hành và các điểm mở ở spec §18.1 theo hạn chốt có cơ sở quyết định. *(13/12/2026, spec 1.17, D1–D7 đã duyệt nhưng nội dung gốc theo từng mã thất lạc; 20/12/2026 Ember CTO ban hành lại theo nhóm CTO-G0-01, không gán ngược — [cto-decisions-2026-12-20.md](cto-decisions-2026-12-20.md) mục 1, [g0-decisions-needed.md](g0-decisions-needed.md) mục 2. Tick này khẳng định cơ sở quyết định tồn tại, không khẳng định đã khôi phục D1–D7 theo mã.)*
- [x] Có data map sơ bộ và mô hình đe dọa dạng bảng. *([data-map.md](data-map.md), [threat-model.md](threat-model.md) TM-001…TM-009, bản làm lại 19/12/2026)*
- [x] Có danh sách thiết bị thử. *([test-devices.md](test-devices.md), bản làm lại 19/12/2026; còn thiếu máy Android thật theo O9, bổ sung trước S4–S7)*
- [x] ADR-0001, 0005, 0007 Chấp nhận; ADR-0008 (kiến trúc app) chốt. *(13/12/2026: ADR-0008 chấp nhận có điều kiện, quyết định D8)*
  - Rủi ro chấp nhận: nếu spike S9 chọn Flutter, UI viết trong G1 phải bỏ; chỉ viết UI tối thiểu cho spike tới khi G1 khóa stack. Người quyết định: chủ dự án.
- [ ] Monorepo, CI và Docker Compose cục bộ toàn backend chạy được (tiêu chí G0 theo D9, thay tiêu chí VPS cũ).
  - Phạm vi: PostgreSQL, app, token-broker, proxy, relay, reverse proxy; chỉ dữ liệu giả. Bằng chứng đạt: dựng sạch từ đầu, health check xanh, migration chạy, API tối thiểu gọi được, CI xanh ([cto-decisions-2026-12-20.md](cto-decisions-2026-12-20.md) mục 2).
  - **Chưa đánh dấu:** chưa có bằng chứng chạy thật kèm theo quyết định này; không tick khi chưa có bằng chứng. VPS hoãn tới đầu G1 (D10) và kiểm chứng ở G1 dưới đây; domain `duetvault.nttung.dev` (D11; tên công khai DuetVault, DuoVault là codename nội bộ/tên repo).
- [x] Backlog spike S1–S11 có đủ câu hỏi, timebox, tiêu chí đạt/loại. *([spike-backlog.md](spike-backlog.md), bản làm lại 19/12/2026; timebox là đề xuất chờ Ember CTO/Tech Lead duyệt trước khi chạy — tick này chỉ khẳng định backlog tồn tại, chưa phải duyệt timebox/lịch chạy, và **chưa khẳng định tiêu chí bảo mật của các spike đã đủ** cho tới khi danh sách kiểm thử âm tối thiểu B-S4 (S1/S2/S6/S8/S9/S10/S11 trong [spike-backlog.md](spike-backlog.md)) được duyệt cùng timebox)*

### Chưa đủ điều kiện ký G0

**Chưa ký G0.** Còn thiếu: bằng chứng ô monorepo/CI/Docker cục bộ ở trên, và duyệt timebox spike + danh sách kiểm thử âm B-S4 (tick backlog chỉ khẳng định backlog tồn tại, chưa khẳng định tiêu chí bảo mật đủ). Các điểm mở B-S1/B-S3 ghi nhận với hạn chốt G2; chính sách B-S2 đã chốt 20/12/2026 nhưng định dạng/thuật toán chờ ADR G1/thẩm định G2.

Quy tắc ký: khi mọi ô G0 có bằng chứng đạt, **Ember CTO ký phần kỹ thuật**; **Smith xác nhận phần chi tiền/pháp lý/phát hành** (mua VPS, thương hiệu/pháp lý, mốc phát hành — [cto-decisions-2026-12-20.md](cto-decisions-2026-12-20.md) mục 15). Không tick ô chưa có bằng chứng và không ký trước khi bằng chứng đạt.

Ký duyệt kỹ thuật (Ember CTO): ____________________ Ngày: __________ · Xác nhận chi tiền/pháp lý/phát hành (Smith): ____________________ Ngày: __________

## G1 — Prototype kỹ thuật

- [ ] Đầu G1: staging trên VPS dựng xong và smoke test đạt, **trước** khi kết luận S6, S10 hoặc bất kỳ spike server thật nào (D10). Mua VPS do Smith quyết/chi; ADR-0005: một VPS Singapore cho dev/staging/beta kín **dữ liệu giả/tài khoản thử**, không production công khai, không chứa dữ liệu thật (D12).
- [ ] Báo cáo spike S1–S11 nằm trong `docs/spikes/`.
- [ ] Ma trận iOS→iOS, Android→Android, iOS↔Android cho từng provider (spec §19 G1).
- [ ] Đã khóa stack: native hay Flutter (ADR-0002), Laravel Rust hay Axum (ADR-0003) — chuyển trạng thái ADR.
- [ ] [ADR-0004](../adr/0004-postgres-queue-no-redis.md) (PostgreSQL cho queue/workflow, chưa Redis) được xác nhận ở G1 dựa trên kết quả queue/workflow của spike S11 (không mất/lặp job khi deploy/khởi động lại giữa chừng); tải queue đo tiếp ở G3. **Ai xác nhận: Ember CTO xác nhận kỹ thuật** dựa trên bằng chứng S11; Smith chỉ xác nhận nếu phát sinh chi tiền/pháp lý/phát hành.
- [ ] Đã chốt O8, O13 (và O7 nếu đủ dữ liệu).
  - O8: chính sách CTO chốt 20/12/2026 (lease 5 phút, refresh 50%, giờ server, dung sai ±2 phút chỉ hiển thị), chốt kiểm chứng ở G1 dựa trên S10, xem [cto-decisions-2026-12-20.md](cto-decisions-2026-12-20.md) mục 1.
- [ ] Rủi ro R2, R16 có kết luận.
- [ ] Báo cáo spike ghi kết quả từng ca kiểm thử âm đăng ký trước B-S4 (S1/S2/S6/S8/S9/S10/S11); ca âm nào cho truy cập/thao tác được đã ghi thành phát hiện chặn kèm hệ quả, không tính là đạt.
- [ ] B-S2 có ADR ở G1 theo chính sách CTO-BS2-01 (lease 5 phút, vé ≤90 giây một lần dùng, khoảng ≤64 MiB, trần server-enforced 4 vé outstanding/thiết bị/space mọi thao tác + 20 vé/tài khoản + cấp 60 vé/phút/tài khoản với bound 10 thiết bị, byte hậu-thu-hồi ≤256 MiB/thiết bị/space, vé xóa/ghi đè kiểm online epoch/policy/membership/manifest hoặc CAS manifest bắt buộc, fence mọi commit `epoch`/`policy_version`/`membership_version`/`manifest_version`, cách ly epoch cũ TTL ≤7 ngày tính quota chỉ promote sau mã hóa lại DEK mới trên thiết bị tin cậy + xác minh, PoP canonical payload ràng buộc ticket/method/space/object/range/body hash/audience/thời điểm-challenge + replay cache theo thiết bị; định dạng/thuật toán ký và khóa thiết bị chốt trong ADR), thẩm định ở G2; kiểm thử âm theo danh sách ở [cto-decisions-2026-12-20.md](cto-decisions-2026-12-20.md) mục 14 (AC-23, AC-66; [threat-model.md](threat-model.md) mục B-S2).
- [ ] Domain/môi trường theo D11/D12 đã có thiết kế kiểm chứng được: cookie `__Host-` host-only cấm `Domain` cha, RP ID đúng host production tách staging, sender production `mail.duetvault.nttung.dev`/staging `staging-mail.duetvault.nttung.dev` SPF/DKIM/DMARC `aspf=s; adkim=s` kèm policy `p=quarantine/reject` (+`pct` nếu dùng) đã bổ sung trước beta thật (giá trị CTO quyết, hiện chưa chốt), staging RP ID `staging-app.duetvault.nttung.dev`, CAA/DNSSEC/registrar lock, quy trình gỡ DNS trước thả IP; compartment tách cloud account/project + IAM + mạng + backup + CI credential, host/kernel riêng production, DNS/observability/admin riêng, và cổng phát hiện dữ liệu thật trong staging + khóa/di trú (chi tiết [cto-decisions-2026-12-20.md](cto-decisions-2026-12-20.md) mục 2).
- [ ] Broker-side authorization và khả năng xóa của proxy đã chốt thiết kế: broker tự kiểm tra ủy quyền từng thao tác, vé đọc không thành quyền xóa (xem [threat-model.md](threat-model.md) mục điểm không chặn).

Ký duyệt kỹ thuật (Ember CTO): ____________________ Ngày: __________ · Xác nhận chi tiền/pháp lý/phát hành (Smith): ____________________ Ngày: __________

## G2 — Prototype mật mã và khôi phục

- [ ] Đặc tả định dạng v1 (tệp, manifest, sao lưu, gói chuyển két, bọc khóa, ghép cặp) được duyệt.
- [ ] Vector kiểm thử trong `core/test-vectors/` chạy trên Rust, iOS, Android.
- [ ] Mô hình Tamarin/ProVerif cho ghép cặp, cấp khóa space, đổi epoch.
- [ ] Fuzz trình đọc mọi định dạng đã chạy, lỗi tìm được đã sửa.
- [ ] Thẩm định mật mã độc lập lần 1 xong; phát hiện nghiêm trọng/cao đã xử lý.
- [ ] ADR-0006 chuyển sang Chấp nhận.
- [ ] B-S1 đã chốt trong đặc tả/mô hình: neo tin cậy phiên bản manifest cho máy mới/cài lại/khôi phục sao lưu, ràng buộc chữ ký với quyền người ký + epoch + policy-version, xử lý fork/split-view và đầu độc phiên bản, giới hạn rollback còn lại ghi rõ; AC-52 có ca máy mới và ca split-view (xem [threat-model.md](threat-model.md) mục B-S1).
- [ ] Sổ/tombstone theo CTO-LEDGER-01 đã chốt thiết kế: checkpoint/compaction/archival hash-chain trước khi đầy, hạn mức phụ tác nhân/loại sự kiện, trần byte/bản ghi, làn khẩn cấp 5% + archival để nhật ký bảo mật không ngừng ghi sự kiện thật, tombstone HMAC khóa riêng với epoch/checkpoint giữ lâu hơn tombstone 180 ngày; code chưa hỗ trợ thì không nối production (mục 10 tệp quyết định CTO).
- [ ] B-S3 đã chốt: thẻ OTP/mã mời/session dùng HMAC pepper ngoài CSDL + so sánh hằng thời gian, entropy tối thiểu mã mời đã đặt số, và danh mục bí mật vận hành ở [data-map.md](data-map.md) mục 8 (khóa ký app/CI secrets, mTLS app–broker, credential CSDL riêng từng dịch vụ, Object Storage, `APP_KEY`/session framework, webhook cửa hàng) có nơi giữ/người dùng/xoay khóa.

Ký duyệt kỹ thuật (Ember CTO): ____________________ Ngày: __________ · Xác nhận chi tiền/pháp lý/phát hành (Smith): ____________________ Ngày: __________

## G3 — Benchmark

- [ ] Đã chọn máy tầm trung đại diện và các mức mạng.
- [ ] Đo: mở két, lưới ảnh, khung hình đầu, tua, pin/nhiệt/RAM, chuyển két, độ trễ proxy theo vùng (P50/P95).
- [ ] Chốt O9, kích thước khúc mã hóa, tham số Argon2id; đo P50/P95/SLO và kiểm chứng đạt mục tiêu đã chốt O10 (RPO ≤ 15 phút, RTO ≤ 4 giờ — không chốt lại/hoãn sao lưu WAL ở G3).
- [ ] Dự toán chi phí băng thông proxy/relay; quyết định có cần Redis (ADR-0004).

Ký duyệt kỹ thuật (Ember CTO): ____________________ Ngày: __________ · Xác nhận chi tiền/pháp lý/phát hành (Smith): ____________________ Ngày: __________

## G4 — Kiểm thử nghiệp vụ

- [ ] [Ma trận truy vết](ac-traceability.md): AC-01…AC-69 đều có test và đạt.
- [ ] Kiểm thử tải, truy cập đồng thời, retry.
- [ ] Tiêm lỗi: provider 429/503, mất vùng, ngắt mạng, tắt app giữa chừng.
- [ ] Nâng cấp từ bản app cũ.
- [ ] Diễn tập khôi phục CSDL server đạt mục tiêu đã chốt RPO ≤ 15 phút/RTO ≤ 4 giờ (CTO O10).
- [ ] Định nghĩa mức phiên OTP đã chốt và bộ kiểm thử IDOR bao phủ phiên chỉ-OTP, thành viên sai quyền, tài khoản khác truy cập space/đối tượng không thuộc về mình.
- [ ] Kiểm thử âm chính sách CTO mục 3–13 đạt: đặt chỗ TTL 24 giờ, trần phụ thành viên 25% quota space, người được mời tự rút pending giải phóng suất ngay, `DeletePending`/`RecoveryHold` tối đa 30 ngày có đường thoát kiểm toán, vượt suất sau 7 ngày giữ khóa dữ liệu không tự xóa; OTP trần độc lập từng chiều + trần toàn cục email/tài khoản 5 challenge/giờ + challenge mới hủy cũ, assertion/grant ràng buộc account/device/operation/target/audience/nonce một lần dùng và kế thừa reauth; đổi email chặn theo thiết bị/phiên khởi tạo nhưng thiết bị tin cậy khác/email cũ vẫn hủy/thu hồi phòng thủ, cooldown 24 giờ + trần 3 lần/30 ngày, cấm mời/chia sẻ/xác nhận thành viên, thêm/xóa passkey, đổi mật khẩu két/khóa khôi phục, đổi đích sao lưu, upload chỉ space không thành viên khác; thêm thiết bị chỉ máy chính/khôi phục + đối chiếu fingerprint/nền tảng + trần 3 lần/24 giờ cảnh báo gần trần; sao lưu đổi đích reauth + thông báo, sàn miền lỗi độc lập hoặc cảnh báo một miền, pin tuyệt đối ≤30 ngày không gia hạn, purge/mã hóa lại bản cũ khi xoay mật khẩu/khóa/thu hồi thiết bị; chuyển két promote xác thực tươi + thông báo nguồn + cửa sổ hủy 24 giờ (chậm có chủ đích), trần gói theo két, relay ≤3 phiên/24 giờ, lưu tạm ≤3 phiên/30 ngày/tài khoản, tổng cửa sổ đích 7 + 7 ngày; đóng tài khoản tách thả email khỏi hủy token, thông báo/lời mời theo account ID bị hủy khi đóng; cựu thành viên chỉ thông báo nghĩa vụ an toàn/pháp lý cụ thể không ID ổn định tái dùng, nhật ký thành viên chỉ từ lúc tham gia, chứng cứ tối thiểu phía tài khoản bị ảnh hưởng khi space xóa.
- [ ] Kiểm thử race quota/lời mời/máy chính: thao tác đồng thời tranh chấp cho kết quả xác định (một thắng, một bị từ chối rõ ràng), không vượt quota/dùng lại lời mời/hai máy chính cùng lúc.
- [ ] Kiểm thử đầy sổ/làn khẩn cấp/purge/tombstone theo CTO mục 10 đạt trên code thật: cảnh báo 80%, hạn mức phụ tác nhân ≤10%/loại sự kiện thường ≤25% không ăn làn khẩn cấp 5%, trần byte/bản ghi, checkpoint/compaction/archival không đứt hash-chain và không giải phóng trước xác minh checkpoint, không evict bản ghi chưa hết retention; khi sổ/nhật ký đầy, sự kiện thường bị chặn rõ ràng còn thu hồi/xóa/đóng tài khoản/wipe/hủy đổi email/sự kiện bảo mật vẫn ghi được qua làn khẩn cấp/archival (fail-closed thao tác nhạy cảm không khẩn cấp, hành động phòng thủ vẫn thực thi kèm bản ghi khẩn cấp ký số vào hàng đợi bền + cảnh báo, không âm thầm bỏ sự kiện); purge hằng ngày chỉ áp nhật ký/giao thông báo terminal/tombstone hết hạn, không áp operation ledger; tombstone HMAC bằng khóa riêng (không kiểm chứng được bằng khóa cơ sở dữ liệu), epoch/checkpoint giữ ≥365 ngày lâu hơn tombstone 180 ngày. **Chưa nối production trước khi kiểm chứng làn khẩn cấp trên code thật** (code hiện tại chưa hỗ trợ làn khẩn cấp, đầy sổ chặn mọi ghi kể cả khẩn cấp).
- [ ] Kiểm thử retry/backoff/dead-letter email bảo mật theo CTO mục 11 đạt: tối đa 8 lần thử/72 giờ, claim 60 giây, backoff từ 1 phút nhân đôi trần 6 giờ jitter ±20%, hết tuổi chuyển Expired/dead-letter + cảnh báo bảo mật; email bảo mật cốt lõi không tắt được, payload chỉ loại sự kiện + ID nội bộ (cựu thành viên chỉ khi có nghĩa vụ an toàn/pháp lý cụ thể, ID một lần không ổn định tái dùng).

Ký duyệt kỹ thuật (Ember CTO): ____________________ Ngày: __________ · Xác nhận chi tiền/pháp lý/phát hành (Smith): ____________________ Ngày: __________

## G5 — Kiểm toán độc lập

- [ ] Kiểm toán app iOS/Android, backend, token broker, proxy, **relay**, mật mã (lần 2, trên code), chuỗi cung ứng.
- [ ] Kiểm toán đường **cloud/provider và OAuth**: phạm vi quyền, vòng đời refresh/access token (gồm proxy cầm access token nếu chọn đường đó ở G1/G2), xét duyệt OAuth của provider, xóa/thu hồi phía provider.
- [ ] Kiểm toán **metadata**: danh mục metadata thực tế so với [data-map.md](data-map.md), log/analytics/push không lộ nội dung hay quan hệ chia sẻ ngoài mức đã công bố; payload Grafana Cloud/push/email/Sentry đúng allowlist ở [data-map.md](data-map.md) mục 7.
- [ ] Lỗ hổng nghiêm trọng/cao đã sửa và kiểm tra lại, hoặc có quyết định phát hành bằng văn bản của chủ sản phẩm và chuyên gia bảo mật.
- [ ] Kiểm toán domain/compartment: cookie/RP ID/email sender tách môi trường, CAA/DNSSEC/registrar lock, không bản ghi DNS treo tới IP đã thả; credential/CI/IAM staging không chạm production, host/kernel production riêng, DNS/observability/admin riêng; diễn tập phát hiện dữ liệu thật trong staging, khóa và di trú/xóa.
- [ ] SBOM cho bản phát hành.

Ký duyệt kỹ thuật (Ember CTO): ____________________ Ngày: __________ · Xác nhận chi tiền/pháp lý/phát hành (Smith): ____________________ Ngày: __________

## G6 — Phát hành

- [ ] Chính sách riêng tư, điều khoản, tư vấn pháp lý (R15), cơ chế chặn/báo cáo.
- [ ] Chốt O11, O12 (giá, gói).
- [ ] Trang trạng thái chạy trên hạ tầng tách biệt; cơ chế buộc cập nhật; playbook sự cố.
- [ ] Hỗ trợ khách hàng có mẫu trả lời “quên mật khẩu, mất khóa”.
- [ ] Kế hoạch beta kín → phát hành theo tỷ lệ, theo dõi SLO.
- [ ] Trước beta có người dùng thật/dữ liệu thật (= production theo D12): đã **tách compartment riêng** cho production — cloud account/project + IAM + mạng + backup + CI credential riêng, host/kernel riêng (không đồng vị trí một VPS app/broker/proxy/relay/CSDL, TM-006), DNS/observability/admin riêng; cổng phát hiện dữ liệu thật trong staging + khóa/di trú đã diễn tập. Chấp nhận rủi ro đồng vị trí một VPS chỉ áp cho beta kín dữ liệu giả/tài khoản thử (staging) và **không** waiver được điều kiện tách compartment này; Smith quyết mở beta thật/chi tiền nhưng không waiver cách ly dữ liệu thật. Biện pháp chống Sybil/lạm dụng relay đã chốt và kiểm chứng.
- [ ] Tên/domain phát hành: **tra cứu/đăng ký thương hiệu DuetVault chính thức** đã xong (Smith/pháp lý; kiểm nhanh chưa thấy app dùng không thay tra cứu chính thức; DuoVault chỉ là codename nội bộ/tên repo), và quyết định registrable domain production riêng so với `duetvault.nttung.dev` đã ghi trước beta thật (Smith chi tiền/thương hiệu).

Ký duyệt kỹ thuật (Ember CTO): ____________________ Ngày: __________ · Xác nhận chi tiền/pháp lý/phát hành (Smith): ____________________ Ngày: __________
