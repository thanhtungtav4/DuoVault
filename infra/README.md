# infra — hạ tầng

| Thư mục | Nội dung |
|---|---|
| `docker/backend.Dockerfile` | Image cho mỗi dịch vụ backend (`--build-arg PACKAGE=duovault-app`…), chạy distroless, không root. |
| `compose/` | Docker Compose cho một VPS: PostgreSQL, app, token-broker, proxy, relay, Caddy. |
| `compose/docker-compose.dev.yml` | Override DEV cục bộ (D9): project `duetvault-dev`, chỉ publish `127.0.0.1`, thêm Mailpit (hộp thư giả). |
| `compose/postgres/db-roles.sh` | Chạy trong container postgres: tạo role từ bootstrap 0000, đặt mật khẩu login của app. |
| `scripts/db-migrate.sh` | Xem hoặc áp migration cho stack đang chạy (lệnh một lần, mục "Áp migration"). |
| `scripts/dev.sh` | Lệnh dev cục bộ: `up` / `smoke` / `db-roles` / `down` / `clean --yes`. |
| `terraform/` | Hạ tầng OCI (chưa có). |

## Dev cục bộ (D9, chỉ dữ liệu giả)

```bash
infra/scripts/dev.sh up      # sinh infra/compose/.env.dev nếu chưa có, build, chờ healthy
infra/scripts/dev.sh smoke   # health app/proxy/relay, ps healthy, psql SELECT 1, thư giả Mailpit
infra/scripts/dev.sh db-roles # volume cũ thiếu role CSDL (mục "Role CSDL và phân mạng")
infra/scripts/dev.sh down    # dừng, giữ volume
infra/scripts/dev.sh clean --yes   # down -v: xóa volume của project duetvault-dev
```

`dev.sh up`, `db-roles`, `down`, `clean` và `g0_stack_check.py` dùng chung khóa độc quyền
cho project `duetvault-dev`. Khi checker đang chạy, lệnh thay đổi stack khác
bị từ chối rõ ràng; chạy lại sau khi checker kết thúc. Kernel tự nhả khóa khi mọi FD giữ khóa
đóng, kể cả nếu checker bị dừng đột ngột. Checker chỉ tự dọn khi đã giữ khóa từ lúc xác nhận
project trống; nếu lượt trước chết giữa chừng, lượt sau giữ nguyên tài nguyên,
báo chúng còn lại và chỉ cách dọn bằng `infra/scripts/dev.sh clean --yes`
sau khi xác nhận đúng context và không có phiên khác đang dùng stack. Checker ghim đúng daemon
local từ lúc kiểm kê; nếu context đổi thì từ chối thao tác thay vì dọn daemon khác.
Lệnh `docker compose` gọi tay không đi qua khóa; không chạy song song với checker.

- Cổng chỉ trên `127.0.0.1`: Caddy `18080` (app `/v1/health`, proxy
  `/proxy/v1/health`, relay `/relay/v1/health`), Mailpit UI/API `18025`,
  Mailpit SMTP `11025`. Không publish `0.0.0.0`, không `443`/TLS/tên miền
  thật ở dev (`SITE_ADDRESS=:80`). `token-broker` không publish cổng nào —
  nhưng không publish ≠ không tới được: container cùng mạng `broker`
  (app, proxy) gọi được nó, và từ host có thể tới qua IP bridge của container tùy cấu
  hình Docker. Dev chỉ dữ liệu giả nên chấp nhận giới hạn này.
- Mailpit dùng mạng riêng `mail`, chỉ chung với `app`; không chung mạng
  `edge`, `broker` hay `db`. Hộp thư giả vẫn publish UI/API và SMTP trên
  loopback để smoke cục bộ; không cấu hình relay/gửi thư thật. Các mạng
  bridge thường có egress, nên đây không phải ranh giới chống code độc.
- Secret dev nằm ở `infra/compose/.env.dev` (đã gitignore, `chmod 600`),
  `dev.sh` sinh ngẫu nhiên tại máy. Không commit, không in ra log (kể cả
  khi chạy `bash -x`: script tắt xtrace ngay từ đầu). Trước mọi lệnh
  compose, script validate canonical `.env.dev`: chỉ đúng các dòng script
  sinh (`POSTGRES_PASSWORD=` và `DUETVAULT_APP_PASSWORD=`, hai giá trị khác
  nhau, mỗi khóa 64 hex thường, đúng 1 dòng, entropy đủ —
  ≥10 ký tự phân biệt, không lặp chu kỳ ≤16, ≥40/61 4-gram phân biệt;
  năm `DEV_DIGEST_KEY_*` dạng `1:<64 hex thường>` sinh riêng, không trùng
  nhau hay mật khẩu CSDL; `LOGIN_ENABLED=true|false` tùy chọn và mặc định
  tắt, `SITE_ADDRESS=:80`, `RUST_LOG=info` tùy chọn, tối đa 1 dòng mỗi khóa).
  File canonical cũ chưa có khóa digest được bổ sung đủ năm khóa, giữ
  nguyên mật khẩu/giá trị cũ. Thiếu một phần khóa bị từ chối, không tự đổi.
  Khóa và cờ chỉ được truyền vào app ở override dev, không vào bản gốc.
  Byte NUL bất kỳ đâu (kiểm tra ở mức byte trước khi đọc dòng), dòng trùng,
  `export`, khoảng trắng đầu, quote, `${}` expansion, CRLF, khóa lạ, mật
  khẩu yếu/lặp chu kỳ ngắn, giá trị mẫu `.env.example` hay symlink đều bị
  từ chối trước khi gọi compose; file mới sinh bằng `set -C` (O_EXCL) để
  không ghi đè/truncate khi race. Chỉ sau validate đó, `.env.dev` mới là
  nguồn duy nhất: script truyền `--env-file .env.dev` và `-p duetvault-dev`
  cho mọi lệnh compose, đồng thời unset khỏi môi trường shell
  `POSTGRES_PASSWORD`/`DUETVAULT_APP_PASSWORD`/`SITE_ADDRESS`/`RUST_LOG`/`LOGIN_ENABLED`/
  năm `DEV_DIGEST_KEY_*` (biến shell thắng
  `--env-file` khi nội suy), `DOCKER_HOST`/`DOCKER_CONTEXT`/`DOCKER_CONFIG`
  (không nhận daemon/context từ biến môi trường; endpoint lấy từ context
  đang chọn, verify local rồi ghim `-H` — xem mục provider dưới),
  `DOCKER_TLS_VERIFY`/`DOCKER_CERT_PATH`/`DOCKER_TLS`,
  `COMPOSE_PROJECT_NAME`/`COMPOSE_FILE`/`COMPOSE_ENV_FILES`/
  `COMPOSE_DISABLE_ENV_FILE`/`COMPOSE_PROFILES`/`COMPOSE_PATH_SEPARATOR`
  (không để môi trường đổi project/file/env/profile),
  `BUILDX_BUILDER`/`BUILDX_CONFIG`/`BUILDKIT_HOST`/`COMPOSE_BAKE` (không
  chuyển build sang builder từ xa) và `CONTAINER_HOST`/
  `CONTAINER_CONNECTION`/`PODMAN_COMPOSE_PROVIDER` (biến chọn
  daemon/provider của Podman). Unset thôi chưa đủ cho build: bake mặc
  định bật ở compose mới, và builder đã chọn lưu trong `~/.docker/buildx`
  có thể là remote — nó sẽ nhận build context dù `-H` đã ghim daemon
  local. Vì vậy riêng mọi lệnh compose còn được đặt tường minh
  `BUILDX_BUILDER=default` (builder tích hợp của daemon, gắn với endpoint
  `-H`) và `COMPOSE_BAKE=false` (tắt đường bake, buộc build qua BuildKit
  của daemon local; pin builder là lớp dự phòng nếu compose tương lai bỏ
  qua `COMPOSE_BAKE`). Probe/inspect không build nên chỉ unset.
- Mọi lệnh kể cả `down`/`clean` đều sinh `.env.dev` mới nếu file thiếu.
  Mật khẩu mới không khớp volume `pgdata` đã init bằng mật khẩu cũ, nên
  `up` lại sẽ lỗi xác thực DB: khôi phục `.env.dev` cũ, hoặc
  `clean --yes` để xóa volume rồi `up` từ đầu.
- Mailpit chỉ là hộp thư giả. Smoke SMTP/API của hạ tầng không chứng minh
  app gửi OTP. Luồng OTP cục bộ, khi bật cờ rõ ràng, dùng đích cố định
  Mailpit theo mục "Kiểm thử đăng nhập OTP" dưới đây. Ba lớp bằng chứng DB tách riêng:
  (1) `psql SELECT 1` trong smoke chỉ kiểm tra kết nối DB; (2) Mốc code
  `9dc17f5` gồm PR #22 (docs 1.45), #23 (app dùng login CSDL ít quyền), #24
  (app nối PostgreSQL, `GET /v1/ready`) và #26 (kiểm tra G0 bằng Docker
  Compose) trên nền `7001806` (CI push `main` tại `9dc17f5` đạt cả bốn job,
  run 51751593088, và workflow `g0-stack` đạt, run 51751593092; bốn PR vào
  `main` theo ngoại lệ Smith duyệt trực tiếp 25/12/2026, CHƯA cross-review,
  ngoại lệ chỉ cho bốn PR này; ô G0 Monorepo/CI/Docker (D9) đã tick ngày
  25/12/2026 theo quyết định của Smith, bằng chứng ở
  `docs/process/g0-docker-evidence-2026-12-20.md` mục 11); `7001806` gồm
  docs 1.44 `e98066d` (PR #20) và bản sửa chuỗi migration PG17
  (PR #21) trên nền `27f93a5` (CI push `main` tại `7001806` đạt cả bốn job
  Docs/Rust/Android/PostgreSQL 17, run 51739140838; PR #20 và #21 vào `main`
  theo ngoại lệ Smith duyệt trực tiếp 25/12/2026, CHƯA cross-review, ngoại
  lệ chỉ cho hai PR này; chưa tuyên bố Dot cross-review range mới
  `e4cc80e`..`9dc17f5` cùng các range cũ chưa cross-review
  (`ac97ad0`..`1feccf2`, `a487508`..`a885b3c`,
  `590507d`..`91c9ec2`, `f507ecc`..`0984a15`, `ccda72e`..`f0d6fe0`,
  `6dfd57c`..`d64bf0a`, `0e6cef4`..`3c61281`, `9128bab`..`fbe072a`,
  `ad62a0d`..`836cd29`), `a8eabac`..`20eca45`, `eeef797`..`87f0c18`,
  `886023e`..`6b7c80b`, `dda7117`..`3d6714f`, `14049a7`..`47156b3`,
  `ca01e98`..`fe9b444`, `4375dea`..`0d1ec8a`, `9d69b54`..mốc docs 1.37 và
  `6604c30`..`93d5bae`, `23edecd`..`fd3793b`, `fd3793b`..`b4eb721`; không
  ghi CI xanh không bằng chứng; đợt plan 1.45 ghi kết quả PostgreSQL 17:
  `0000–0032` áp sạch trên DB tạm, kết nối lại 0 pending, 258 plant của
  `0025–0032` đều bị chính preflight của file đó từ chối, chạy trên máy Mac
  và trên CI `postgres:17` (`docs/verification/pg17-disposable-apply.md`);
  đã sửa pin/cú pháp của `0025–0032` và quyền mặc định ở `0019` (thu hồi
  `EXECUTE`/`USAGE` của PUBLIC phải ở cấp toàn cục, bản cũ không có tác
  dụng) — qualifier kề claim: chỉ DB tạm với dữ liệu giả, chưa triển khai ở
  đâu, không chứng minh executor production, quyền trên nhà cung cấp đích
  hay nâng cấp DB có dữ liệu, không tick gate, không nâng AC; đợt plan 1.44
  trước đó nối audit domain
  `MemberJoined` vào lần tham gia ở tầng fake (`83480ed`+`27f93a5`):
  composite domain `observe_member_joined_with_audit` lập kế hoạch append
  audit trước, quan sát vòng đời phải `Applied` đúng bốn hiệu ứng rồi mới
  commit đúng một entry actor ứng viên; `complete_join` fake pre-validate
  đích audit trước mutation (pha `Open`, trần, đồng hồ,
  sequence/`generation`/`policy_version` checked, trùng UUID) nên lệch là
  abort generic nguyên trạng, không poison, không tự purge/nới trần;
  exact-retry đối chiếu danh tính audit, entry vắng do purge vẫn ack,
  không heal; kind `AuditMemberJoined` chuyển sang trạng thái đã thực thi
  đồng bộ cùng critical section, journal vẫn bốn bản ghi mỗi lần
  `Joined`/trần 64 — qualifier kề claim: chỉ in-memory một tiến trình,
  không persistence, không API đọc audit production, BLOCK dispatch
  (claim/ack/drain) và bốn điều kiện gỡ giữ nguyên, notify chưa
  enqueue/dispatch; residual: sổ thao tác phía space chưa ghi mục
  `MemberJoined`, nên khi entry audit đã purge, fingerprint cuối bị ghi đè
  và journal mất thì không chặn được dùng lại UUID thao tác cũ; đợt plan
  1.43 trước đó gồm hai phần: (i)
  dọn wording grandfather classifier stale
  comment/doc-only ở đúng 3 file (`backend/app/src/device_registry_bundle.rs`,
  `backend/db/README.md`,
  `docs/design-notes/postgres-schema-device-registry.md`;
  `b6369ce`+`47ab308`): “không có grandfather classifier nào dùng để duyệt;
  preflight SQL/evaluator thuần ở (b) chưa có executor nối dây nên không phải
  đường duyệt/heal” — qualifier kề claim: đây không phải bằng chứng mới, không
  đổi logic/evaluator/adapter; residual grandfather chưa đóng còn mở tới G1 và
  chỉ đóng khi implement + chứng minh trên PostgreSQL thật/quần thể thật,
  adapter grandfather-unsupported fail-closed, exact-retry không
  `AlreadyApplied`/ack, không backfill/heal; qualifier “dùng để duyệt” là bắt
  buộc vì phân biệt grandfather nội bộ để fail-closed/đếm vẫn tồn tại, không
  tuyên bố grandfather/classifier không còn tồn tại; (ii) audit journal
  dispatch fake (`ea61c0d`+`ed0acf9`+`b4eb721`): claim/ack/drain BLOCK, không
  triển khai; đã làm chỉ doc module kho dev với bảng 7 kind
  (`AuditMemberJoined`, `NotifyOwner`, `NotifyMember`,
  `NotifyMemberBeforeNextView`, `CancelInvites`, `InvalidatePendingInvite`,
  `ClearMemberCacheOnNextConnect`) thuộc 4 trạng thái thực thi (chưa thực thi
  chờ đích thật; bằng-chứng-only; đã thực thi đồng bộ cùng critical section;
  đích đã có aggregate tự ack nhưng chưa nối) + 1 test characterization
  `complete_join_journal_reuse_after_depart_retry_at_capacity_and_group_brick`
  + seam `cfg(test)`, không đổi hành vi production — qualifier kề claim: hai
  journal là bằng chứng append-only fake, không phải outbox/audit đã xác thực;
  cấm API đọc/drain production, watermark/ack field và nới trần 64; bốn điều
  kiện gỡ BLOCK dispatch (cả bốn, không điều kiện nào tự đủ): (1) outbox thật
  tách bằng chứng tại điểm ghi (ghi outbox cùng giao dịch phát hiệu ứng,
  journal giữ append-only, cấm drain journal thay outbox); (2) đích tiêu thụ
  thật từng kind (`CancelInvites`/`InvalidatePendingInvite` không vào outbox
  từ journal này; loại trừ `CancelInvites` chỉ áp cho bản ghi journal join
  fake, không suy ra hiệu ứng domain khác); (3) Smith chốt tập/kênh
  `NotifyOwner`/`NotifyMember` + semantics/đích `NotifyMemberBeforeNextView`;
  (4) persistence + worker identity/lease/retry/dead-letter của G1; không
  tuyên bố đã hoàn tất dispatch/notify/audit; qualifier cũ F2/F3, BLOCK
  HTTP/persistence và các cụm dưới giữ nguyên)), spec giữ 1.21, AC
  25/24/20/0, gates 6/52 (thêm ô G0 Docker/CI); PG17 thật Dot áp
  `0000–0024`,
  ledger 24 (PR #19 fixture merge `4c7c2a5`; [bằng
  chứng](../docs/verification/pg17-disposable-apply.md)); schema `0025–0032`
  đã áp sạch trên PG17 tạm từ PR #21 (chi tiết ở đầu trạng thái), chờ
  cross-review, finding Dot chưa đóng. Finding Dot đã sửa phía code/checker,
  chưa đóng tới khi Dot chạy lại PG17 thật + cross-review (Claude và CI đã
  chạy lại đạt, Dot chưa): preflight `0025–0027` derivation
  (`99beda7`+`50ab084`, bổ sung conkey first-reference + simple CASE searched
  theo quan sát PG17 thật `c170fc2` — bản sửa này vẫn bị PG17 từ chối ở
  `0025`, PR #21 mới sửa xong), BLOCK `0024` COMMIT genesis→slice `0029`,
  account-lock
  validator→`0030`, fixture publication admin disposable (`afb125d`/`489836b`),
  legacy pending provenance domain `45af141` (không slice SQL),
  recovery-revoke→`0031`, trục thao tác cuối + begin đầu tiên→`0032`
  (`567844a`…`f9c4d69`, checker 6427/2642 đo lại 24/12/2026). Schema `0020–0032`
  append-after-grants, registry 36 mã công khai. Adapter/endpoint
  fake/in-memory: grant/evidence/token bind phiên presenter fail-closed generic
  (`cfd1521`, `02a9c63`, `aa10d9e`, `e0b6b80`, `155bbe4`), endpoint chuyển két
  chín thao tác đơn `pub` presenter một `public_code` generic
  (`970eef8`…`c4ce8a7`, effectuate `c33a2f4`/`814a942`) + một composite
  `effectuate_promote_complete` presenter generic (`de5dede`, thu hẹp token
  `409caff`/`de1412f`/`a488653`, visibility domain/bundle
  `767c931`/`cfbe0db`/`e9b6637`, đồng bộ plan 1.22) — composite là đường token
  direct duy nhất trong phạm vi hai bề mặt endpoint `pub` (chuyển két + sổ thiết
  bị) + bundle `pub(crate)` app + bề mặt `pub` domain (đơn
  effectuate/complete/promote-token đều nội bộ): qualifier ngay tại claim này —
  đây là least-privilege/API discipline, không phải ranh giới chống code độc,
  không tuyên bố token bị chặn tuyệt đối/không còn đường nào khác/an toàn chống
  code độc; composite domain `pub` với caller có aggregate + snapshot/binding tự
  khai vẫn promote được, visibility `rehydrate`/`from_storage`
  (`f507ecc`+`66830c5`+`35f55c2`): mẫu số 49 chỉ đếm hàm mang tên
  `rehydrate`/`from_storage` (gồm `rehydrate_with_legacy_provenance`) ở
  domain/app, 43/49 đã thu `pub(crate)` kèm tripwire `compile_fail` từng hàm +
  disclaimer blindness ở doc module tương ứng (tripwire chỉ pin đúng
  tên/arity/receiver đã xét, không phân biệt vắng
  mặt/private/`pub(crate)`/`cfg(test)`, không chặn rename/arity/`From`/wrapper
  khác, không chứng minh không còn đường forge khác; mức thu hẹp dựa visibility
  + review + grep inventory); 6 hàm `pub` còn lại trong mẫu số gồm
  `AccountDeviceRegistryRecord::from_storage`,
  `AccountDeviceRegistry::rehydrate`,
  `AccountDeviceRegistry::rehydrate_with_legacy_provenance` (caller bundle app
  sổ thiết bị ngoài crate), `AccountOperationLedger::rehydrate` (caller
  `in_memory_dev_store` app), `VaultTransfer::rehydrate` (caller endpoint app)
  và `VaultTransferRecord::from_storage` (ngoại lệ grandfather tường minh duy
  nhất, giữ `pub` vì fixture app dựng record, không phải tiền lệ mở `pub` vì
  tiện test/fixture); residual `pub` thứ 7 ngoài mẫu số 49
  `SpaceInviteSlot::from_record` ĐÃ ĐÓNG (`2b65695`: thu xuống `pub(crate)` kèm
  tripwire `compile_fail` + disclaimer blindness như trên, mẫu số 43/49 không
  đổi, không cộng vào mẫu số) — kho dev phía app giữ trực tiếp aggregate
  `SpaceInviteSlot` thay bản ghi lời mời nên không còn caller ngoài crate, và
  kho dev không còn exercise record round-trip/corrupt-record poison của lời
  mời; `InviteRecord` cả 6 field + `Invite::to_record` nay cũng đã thu
  `pub(crate)` (`ccda72e`) cùng cặp
  `Invite::rehydrate`/`SpaceInviteSlot::from_record`, kèm tripwire
  `compile_fail` + disclaimer blindness như trên, ngoài mẫu số inventory 49 nên
  mẫu số 43/49 không đổi, không cộng vào mẫu số; kèm ngay residual
    least-privilege còn lại, không claim đóng mọi đường forge: chỉ còn đường
  phát hành tươi phía domain vẫn `pub`
  (`SpaceInviteSlot::new`/`issue_new`/`replace`, `Invite::issue`); wiring
  persistence thật bắt buộc reintroduce rehydrate
  validation + poison và quyết lại visibility của cả bộ bốn
  `InviteRecord`/`Invite::to_record`/`Invite::rehydrate`/`SpaceInviteSlot::from_record`
  trong phần riêng — BLOCK mở lại `pub` bất kỳ thành viên nào của bộ bốn chỉ để
  nối DB hay tiện fixture, re-widen theo protocol dưới (caller hợp lệ ngoài
  crate, ghi rõ caller/lý do, gỡ/điều chỉnh tripwire tương ứng cùng thay đổi,
  giữ bộ bốn cùng mức, cross-review lại); `issue_new` (`b8008c3`+`0984a15`) từ
  chối lời mời vừa dựng đã hết hiệu lực tại `now` bằng `InviteNotActive` (biên
  `expires_at == now` cũng reject, không giết lời mời hiện tại, fence kho dev
  không tăng; precedence: `NotYetValid` khi `created_at > now` thắng
  `InviteNotActive`), residual: `Invite::issue` vẫn dựng được object chết ngoài
  ô (không cài lại được vào ô qua `replace` khi đã hết hiệu lực tại `now`),
  `now`/context ở đường domain-direct vẫn caller-supplied, endpoint fake lời mời
    cấp server-time/context qua bundle server-resolved nhưng mint bundle trong
  crate/`server_now` là kỷ luật call-site nên không claim đã đóng residual
  `now`/context; endpoint lời mời fake/in-memory một tiến trình/Mutex, mất khi
  restart, chưa binary/router/HTTP/DTO/auth/hash/token thật, không bằng chứng
  G1/production/AC, không tick gate/nâng AC/khóa crypto, đúng sáu thao tác
  `generation`/`issue_invite`/`consume_invite`/`cancel_invite`/`reject_join`/`complete_join`
  (`93991a3`+`66a8736`+`2a099f4`+`d883bcb`+`1f73afc`+`f0d6fe0` + reject
  `0e6cef4`+`3dde976`+`f6bb232` + complete `6726895`+`42f62af`+`3c61281`):
  generation/issue dùng bundle server-resolved tiêu hao theo giá trị trên mọi
  đường, cổng cố định `gate()` (`require_fresh` → chủ trong bundle = scope;
  riêng `generation` admission rate-limit đọc fence đúng một lần sau `gate()`
  trước probe và `issue_invite` admission rate-limit phát hành đúng một lần
  trước probe — hai bucket riêng, chi tiết đoạn rate-limit lời mời trong khối
  này) → probe thiết bị presenter `Active` qua bundle sổ thiết bị (chi tiết
  đoạn invite device cross-check trong khối này) → đúng một lần gọi kho; một
  `server_now` duy nhất,
  phát hành `created_at = now = server_now`, endpoint mint `InviteId` sau cổng
  fresh/chủ, admission rate-limit và probe thiết bị presenter `Active`, ngay
  trước lần gọi kho duy nhất,
  `expected_generation` là token CAS caller trình không phải authority, cấm
  auto-retry/tự refresh khi CAS lệch, lời mời cũ còn hiệu lực tự supersede,
  không khóa idempotency (mất phản hồi thử lại mint ID mới, supersede lời mời
  lần trước, fence +1); kho dev build không-test (ngoài cfg(test)) đúng 8 method
  slot-space `pub(crate)` (6 lời mời
  `invite_slot_generation`/`issue_invite`/`consume_invite_bound`/`cancel_invite_bound`/`reject_join_bound`/`complete_join_bound`
  + `create_space_genesis_bound` + `probe_space_creation_exact_retry`, chi tiết
  đoạn genesis tạo space fake trong khối này), wrapper CAS `consume_invite` của
  kho chỉ còn `cfg(test)`, `insert_space_slot` chỉ còn `#[cfg(test)] pub(crate)`
  seed test trong store, ba hàm sổ
  `lookup_account_operation`/`record_account_operation`/`account_operation_ledger_generation`
  chỉ `#[cfg(test)] pub(crate)` không caller production (BLOCK
  `pub`/`pub(crate)` trần; qualifier/tripwire arity 8/4/2/re-widen protocol ở
  đoạn cổng family dưới), phân biệt rõ, chưa có endpoint insert (facade genesis
  fake không phải insert endpoint), consume/cancel/reject/complete production
  duy nhất là bound exact invite qua endpoint, không cancel-current trần;
  consume dùng assertion server-resolved bind space/lời mời exact/người
  nhận/attempt/eligibility/context tiêu hao theo giá trị, recipient = scope
  trước kho, không `expected_generation`, assertion của lời mời đã supersede là
  generic không poison không ăn lời mời mới, fence chỉ tăng khi `Consumed`,
  `Retry` exact cùng tài khoản + cùng attempt giữ fence, `Ok`/`Retry` không đồng
  nghĩa đã là thành viên, chỉ `JoinLimitReached` được phân biệt
  (`invite.join_limit_reached`) còn lại generic `invite.invalid` kể cả chạm trần
  kèm nguyên nhân đứng trước và biên fence `u64::MAX` (exact khớp ở MAX: poison
  + generic, không `Retry`/không phân biệt trần; exact lệch ở MAX: generic không
  poison); cancel dùng assertion bind space/lời mời exact/chủ tiêu hao theo giá
  trị, chủ = scope trước kho, supersede generic không hủy lời mời mới, fence chỉ
  tăng khi `Cancelled`, retry exact
  `AlreadyCancelled`/`AlreadyConsumed`/`AlreadyExpired` giữ fence, `Ok` không
  đồng nghĩa đã hủy (caller bắt buộc match kết cục), biên MAX như consume;
  `reject_join` op thứ năm (fake/in-memory một tiến trình/Mutex, mất khi
  restart, chưa binary/router/HTTP/DTO/auth/hash/token thật, không bằng chứng
  G1/production/AC): chỉ chủ ghi `Rejected` qua assertion server-named tiêu hao
  mọi đường bind exact space+invite+owner+recipient+attempt, `require_fresh` →
  owner = scope → đúng một lần gọi kho hard-code `Owner`+`Rejected`, fence +1
  chỉ khi `Recorded`, exact-retry `AlreadyRejected` fence nguyên, biên fence
  `u64::MAX`/poison: `AlreadyRejected` và mọi lệch giữ nguyên fence không poison
  kể cả ở MAX, chỉ nhánh ghi thật tràn fence mới poison ô + generic, mọi
  lệch/`Accepted`/`VerificationFailed`/chưa consume gộp generic duy nhất
  `invite.invalid` fence nguyên, không `expected_generation`, không
  rate-limit/không đốt quota issue, không đòi thiết bị chính nhưng đòi
  presenter `Active` qua probe (chi tiết đoạn invite device cross-check trong
  khối này), bundle hỏng/đồng hồ lùi trước `last_event_at` fail-closed mất
  đường reject qua endpoint tới khi sửa bundle/đồng hồ, hết hạn lời mời
  không gỡ `Pending` đang chờ, cấm fail-open; residual reject:
  mint assertion trong crate kỷ luật call-site, pending bị reissue supersede mất
  đường
  reject, không audit/notification; `complete_join` op thứ sáu (fake/in-memory
  một tiến trình/Mutex, mất khi restart, chưa
  binary/router/HTTP/DTO/auth/hash/token thật, không bằng chứng
  G1/production/AC): composite một khóa trên space-bundle hợp nhất
  (lifecycle/membership/config/ô lời mời/mốc tham gia cấu hình, một fence chung;
  5 op cũ retarget bundle, hành vi/fence/lỗi giữ nguyên), assertion tiêu hao mọi
  đường bind exact
  space/invite/owner/candidate/attempt/alias/candidate_state/snapshot/lifecycle_op/fingerprint
  kèm key assertion tươi, eligibility đếm current member trong khóa theo trần
  free, chạm trần vẫn generic `invite.invalid` không phân biệt cho chủ, 4
  effects đúng thứ tự
  `RecordInviteAccepted`/`ApplyLifecycleMemberJoined`/`ConsumeJoinedSpaceSlot`/`AssignWatermarkAlias`,
  `Accepted` ghi duy nhất trong composite bởi chủ, fence +1 chỉ khi `Joined`,
  exact-retry `AlreadyJoined` không đổi gì kể cả fence `u64::MAX`, không
  rate-limit; journal hiệu ứng tham gia fake (`eb3f1f9`+`9285a9c`,
  fake/in-memory một tiến trình, restart mất journal): chỉ nhánh `Joined` ghi
  đúng 4 record
  `AuditMemberJoined`/`NotifyOwner`/`NotifyMember`/`CancelInvites` đúng thứ tự
  vào `join_effect_journal` fake app-owned trong cùng critical section với
  composite, record tối thiểu (`lifecycle_operation_id`/kind/`target_account`
  đã resolve (chủ/ứng viên; audit/hủy lời mời không đích)/`occurred_at`),
  `Debug` che, không trả journal ra outcome; trần
  `MAX_JOIN_EFFECT_RECORDS=64` fail-closed — đầy thì abort generic
  `CasConflict` không partial (invite/fence nguyên); exact-retry không
  append/không heal, đối chiếu nhóm journal cuối exact mọi trục — thiếu/lệch
  nhóm cuối thì exact-retry abort không ack (không poison, không append bù),
  tách riêng poison: bất biến chéo/invariant sau mutation lệch thì poison slot
  generic; `lifecycle_operation_id` duy nhất giữa các nhóm, chặn reuse
  nhóm cũ; qualifier kề claim: KHÔNG dispatch, KHÔNG append
  `SpaceAuditLog` (tại mốc đó; từ `83480ed` lần join append đồng bộ một
  entry `MemberJoined`),
  KHÔNG enqueue notification, `CancelInvites` chỉ là record không gọi
  `cancel_current` (record này không hủy lời mời nào), audit domain chưa
  nối tại mốc đó, recipient
  chưa resolve, persistence/outbox chưa có, trần 64 là trần fake,
  journal không phải audit đã xác thực; residual complete: mint
  snapshot/candidate-state/key/alias/fingerprint trong crate kỷ luật call-site,
  đối chiếu device chủ `TrustedPrimary` qua probe bundle (chi tiết đoạn invite
  device cross-check trong khối này; probe không kiểm phiên/device/khóa ứng
  viên), audit/notify domain chưa nối (journal fake ở trên không
  dispatch/append/enqueue, recipient chưa resolve), suất trần free đếm hiện tại, poison/expiry `complete_join` fake
  (`163d853`+`8dc82db`+`8d82c80`+`ee5e967`+`0d1ec8a`): tombstone scan-facts
  `SpaceSlotState::Poisoned(SpacePoisonFacts)` `Known` gồm `members`/`aliases` hoặc `Unknown` trong fake store, members là hợp bảo thủ
  membership∪lifecycle, aliases gồm alias hiện tại và alias `last_departure`,
  một helper poison duy nhất giữ tombstone đầu tiên không hạ cấp, không
  `Default`/constructor facts rỗng (`Known` cả hai tập rỗng chỉ khi trích
  thật từ bundle không thành viên/lần rời); scan dùng tombstone nên space poison không liên quan
  không chặn join mới ở space lành, candidate là member trong tombstone vẫn
  đếm suất `FREE_MAX_JOINED_SPACES`, alias trùng vẫn chặn, exact-retry
  `AlreadyJoined` vẫn ack (ack hẹp: policy tiến/đổi trạng thái device chủ
  mất ack kể cả `AlreadyJoined` khi máy chủ không còn `TrustedPrimary`),
  mọi chặn generic `invite.invalid`; scan bundle
  `Active` đếm hợp bảo thủ membership∪lifecycle như tombstone (`8dc82db`) —
  qualifier kề claim poison: poison `Unknown`-facts và mutex poison vẫn chặn
  toàn cục/toàn kho vĩnh viễn không recovery, không
  heal/unpoison/delete/quarantine, tombstone là fact chưa kiểm chứng và
  alias không nguồn dự phòng (membership bị thay thì alias gốc mất), đếm bảo
  thủ có thể chặn oan vĩnh viễn, scan O(N) dưới khóa
  `bundles`→`inner`→sessions nên contention + timing oracle giữ nguyên, kết cục thành
  công/lỗi generic tự nó vẫn là outcome oracle cho điều kiện chặn (generic
  chỉ gộp mã lỗi, không xoá phân biệt hai kết cục) và `complete_join` chưa
  rate-limit, fake-store không phải
  persistence/audit/index, BLOCK expose HTTP lời mời nguyên; expiry:
  pre-validate join mới trong khóa trước mutation, deadline<=now abort
  generic `invite.invalid` restore nguyên trạng (không
  poison/fence/`Pending`/journal/sổ/`config_member_joined_at`), chủ reject
  tiếp được, biên deadline−1 qua/đúng deadline chặn, mọi config có expiry,
  `FromJoin`/không-expiry qua, overflow giữ abort, exact-retry
  `AlreadyJoined` sau deadline miễn trừ — qualifier kề claim expiry:
  `server_now` lấy mẫu trước khóa (mẫu cũ/đồng hồ lùi nông qua theo mốc mẫu;
  wiring thật lấy mẫu sát giao dịch), `issue_invite` snapshot
  `deadline_mode` không đối chiếu `bundle.config` và `Pending` mồ côi dọn
  bằng reject, không grace/backdate/mã lỗi riêng, `change_configuration` đã wiring fake phía app (fake/in-memory một tiến
  trình/Mutex, mất khi restart, không bằng chứng G1/production/AC; HTTP thật
  vẫn BLOCK, chi tiết + qualifier ở đoạn genesis/wiring dưới), BLOCK expose
  HTTP lời mời nguyên, alias/lifecycle-op
  uniqueness toàn lịch sử dựa resolver, exact-retry ack hẹp (policy tiến/đổi trạng thái device chủ mất
  ack kể cả `AlreadyJoined` khi máy chủ không còn `TrustedPrimary`); composite
  fake không phải composite G1,
  Composite thật G1 chưa có; đổi cấu hình space fake/domain + genesis account_lock + wiring
  endpoint/limiter/journal fake phía app (nền docs 1.39 `a487508`, mới
  `c0a9929`+`72a4814`+`a594964`+`90764ba`+`a885b3c`; composite/restriction
  domain dưới là nền `d9bfade`+`2aa205a`+`fe68d11`+`91c9ec2`): domain
  `SensitiveActionGrant::into_configuration_evidence` tiêu hao grant exact
  `ChangeSpaceConfiguration`/space/device/cửa sổ, operation UUID của grant;
  `SpaceLifecycle::authorize_configuration` chỉ mint khi
  `authorize_action(RevokeOrConfigure)` thật trên snapshot lifecycle hiện tại,
  cửa sổ ≤300s — residual kề claim mint: `proposed` do caller trình, binding
  mờ của grant không chứng minh cấu hình đề xuất là cấu hình đã qua reauth;
  caller phải trình đúng cấu hình đã qua cổng reauth; wiring fake phía app đối
  chiếu binding tại prepare trong bound (chi tiết
  dưới), giao dịch DB thật vẫn là việc G1; `authorize_configuration` nhận
  `operation_id`/`proposed`/cửa sổ do caller trình ở tầng domain, snapshot
  domain là server-asserted và không chứng minh snapshot tươi (wiring fake
  suy-mint snapshot/evidence/fingerprint trong bound, cấm chép
  request/binding — chi tiết + qualifier dưới);
  composite domain năm aggregate
  `SpaceConfiguration::change_configuration_with_lifecycle_audit_and_ledgers`
  (số nhiều `ledgers`; `d9bfade`+`2aa205a`+`fe68d11`+`91c9ec2`, đường `pub`
  duy nhất ngoài crate để đổi cấu hình, composite cũ không còn) nhận `&mut` cả
  năm aggregate cấu hình/vòng đời/sổ audit/sổ khử trùng lặp space/sổ thao tác
  tài khoản (`&mut AccountOperationLedger`), assertion audit/hai sổ mint trong
  domain với mọi trục suy từ aggregate/snapshot/kế hoạch đã kiểm (tầng gọi
  không trình trục đích nào ngoài fingerprint); account-ledger plan/commit
  `pub(crate)` (`AccountOperationRecordPlan`, `plan_record` arity 2,
  `commit_record` arity 1), đường `record` `pub` giữ nguyên hành vi/thứ tự
  kiểm — tripwire `compile_fail` pin plan/commit/kiểu kế hoạch kèm disclaimer
  blindness ngay tại đây: tripwire chỉ pin đúng tên/arity/vị trí/kiểu/receiver
  đã xét, không phân biệt vắng mặt/private/`pub(crate)`/`cfg(test)`, không
  chặn rename/arity khác/wrapper/trait/`From`/free function khác và không
  chứng minh không còn đường ghi/đổi cấu hình khác, mức thu hẹp dựa visibility
  + review + grep; trục account-ledger mint trong domain: họ `Sensitive`/kind
  `ChangeSpaceConfiguration`, `resulting_generation=None`, UUID bằng
  `operation_id`, tài khoản là chủ space; một fingerprint duy nhất dùng chung
  hai sổ, ràng buộc siêu tập trục gồm `account_id` + trục `Sensitive`;
  `Applied` tươi ghi đúng 1 entry audit `Config(ConfigurationChanged)`
  (`changed_fields` tập trường đã đổi) + đúng 1 mục sổ space
  `Change`/`Applied` + đúng 1 mục sổ tài khoản
  `Sensitive`/`ChangeSpaceConfiguration`/`Applied`, advance `policy_version`
  trên vòng đời, rút effect `RecordAudit`/`AdvanceSpacePolicyVersion` khỏi
  outcome để không thực thi hai lần, outcome mang `audit_sequence` +
  `space_ledger_sequence` + `account_ledger_sequence`; `NoChange` tươi ghi
  `NoChangeRecorded` ở cả hai sổ (sổ space `Change`/`NoChangeRecorded`, sổ tài
  khoản `Sensitive`/`ChangeSpaceConfiguration`/`NoChangeRecorded`) + tăng
  `generation` cấu hình, không audit/advance/effect khác;
  `SensitiveRecordedOutcome::NoChangeRecorded` chỉ đúng cặp
  `ChangeSpaceConfiguration` ở cả `record` lẫn rehydrate, ba kind `Sensitive`
  còn lại mang `NoChangeRecorded` và `resulting_generation=Some` đều bị chối;
  nguyên tử năm aggregate: cross-check `space_id` năm aggregate + snapshot
  (gồm `account_id` sổ tài khoản bằng chủ space, cộng chủ/thành viên kỳ vọng/
  epoch/`policy_version` vòng đời ↔ snapshot) fail-closed trước mọi
  lookup/plan, rồi plan cấu hình (thẩm quyền snapshot + hai evidence) xét
  trước lookup hai sổ nên đầy trần/xung đột đích không thắng lỗi thẩm quyền,
  mọi plan
  (audit→sổ space→sổ tài khoản) xong trước mutation đầu tiên, commit tất cả vô
  điều kiện, lỗi là nguyên trạng cả năm aggregate; divergence hai sổ là
  `OperationConflict` cấm heal đích còn thiếu; exact-retry (kể cả retry
  `NoChange`) cả hai sổ phải khớp kết cục đã ghi + `recorded_at` từng sổ bằng
  đúng `recorded_at` thao tác cuối cấu hình + fingerprint exact, riêng sổ
  space thêm `resulting_generation` == `generation` hiện tại, không
  append/record/advance/effect mới, không bị chặn đầy trần/đồng hồ/pha đích,
  nhưng đồng hồ cấu hình vẫn gác (`ClockRollback` nếu `now` <
  `last_event_at`), cửa sổ evidence vẫn gác, vẫn qua thẩm quyền + evidence
  tươi, outcome trả `space_ledger_sequence` + `account_ledger_sequence` đã
  ghi, riêng retry `Applied` kèm `audit_sequence` nếu còn theo dõi (`None` khi
  entry đã purge), danh tính audit entry cùng UUID còn theo dõi phải exact mọi
  trục suy được, vắng do purge được phép ở `Applied`, có entry ở `NoChange` là
  xung đột, lệch bất kỳ trục nào/`Unseen` là xung đột fail-closed; UUID đã ghi
  hai sổ nhưng không còn là thao tác cuối (A-B-A) là `OperationConflict`
  nguyên trạng zero mutation kể cả fingerprint trình lại exact; đầy làn thường
  account-ledger fail-closed cả `Applied` lẫn `NoChange`; mọi đường tươi kể cả
  `NoChange` bị chặn `DestinationUnavailable` khi audit log không `Open`;
  tripwire `compile_fail` trần `change_configuration` arity 6/composite cũ
  `change_configuration_with_lifecycle` arity 7/`plan_change_configuration`
  arity 6/`commit_change_configuration` arity 1/kiểu `SpaceConfigChangePlan`
  đều `pub(crate)` kèm disclaimer blindness như trên;
  `SpaceConfigurationSnapshot` thêm trục `restriction: AccountRestriction`
  (field `pub`, giá trị server-asserted): domain tự re-check restriction tại
  consume ở bước cuối `validate_authorization` theo bảng phân loại
  `ChangeSpaceConfiguration`, presenter là thiết bị gắn exact hai bằng chứng;
  một điểm kiểm duy nhất phủ đường tươi/`NoChange`/exact-retry, không miễn vì
  kết cục đã ghi, trước mọi lookup hai sổ/commit; deny là nguyên trạng năm
  aggregate/audit/hai sổ, `operation_id` không cháy, chỉ hai bằng chứng cháy
  theo giá trị; `Pending` chặn presenter phía khởi tạo (initiator bằng
  presenter hoặc `Unknown`), thiết bị khác/`Known(None)` qua; `Locked`
  (có/không pending) và restriction `Unknown` chặn mọi presenter fail-closed;
  deny gộp `NotAuthorized`, `public_code` generic
  `space.configuration_not_available` không đổi, không variant lỗi mới, không
  oracle; cross-check cấu trúc thắng clock-rollback, trong plan
  clock-rollback thắng retry-identity rồi thẩm quyền, cửa sổ bằng chứng
  thắng restriction
  deny; genesis account_lock (`c0a9929`): bundle tạo tài khoản 9 aggregate,
  `account_lock` genesis-exact
  (`Unlocked`/`lock_epoch=0`/`generation=1`/đúng account/đúng mốc, history
  rỗng, không last_operation/deadline), lệch là `GenesisRejected`
  fail-closed không bundle một phần, `create`/`rehydrate` giữ `pub(crate)`,
  remainder/outcome mang aggregate thật không clone — qualifier kề claim
  genesis: fake/in-memory một tiến trình/Mutex, mất khi restart, không bằng
  chứng G1/production/AC; đây là nguồn trục `Locked` cho derivation wiring,
  caller drop outcome vẫn mất aggregate (genesis nửa vời hai store fake), G1
  thật mới ghi 9 bản ghi một transaction + CAS, thiếu record khóa = từ chối,
  cấm suy `Unlocked`; wiring endpoint/limiter/journal fake
  (`72a4814`+`a594964`+`90764ba`+`a885b3c`): endpoint fake arity 4 mượn bắt
  buộc (dev store, bundle store, limiter kiểu riêng, `max_scope_age_secs`),
  cấm `Default`/`Option`/limiter tự tạo, hai store chung một sổ phiên + một
  sổ grant (split-brain inject hai sổ riêng là kỷ luật wiring, không
  identity check); assertion sealed tiêu hao mọi đường mang
  `space_id`/`operation_id`/`proposed`/grant +
  `&AccountAccountLock`/`&AccountEmailChange` bắt buộc, restriction duy nhất
  `lock.restriction(pending_initiator)` với initiator từ
  `email_change.restriction()`, snapshot/evidence/fingerprint suy-mint trong
  bound, cấm chép request/binding — qualifier kề claim endpoint/assertion:
  fake/in-memory một tiến trình/Mutex, mất khi restart, không bằng chứng
  G1/production/AC, wiring thật KHÔNG thêm slot account vào store (thiết kế
  cũ slot account seed qua genesis không được thực thi, cấm ghi như đã
  thêm); thứ tự `require_fresh` → cổng khớp chủ/khóa/email không đốt quota →
  admission limiter đúng một lần (bucket riêng 10/giờ/account-chủ, cửa sổ
  nửa mở `(now−3_600, now]`) → probe `TrustedPrimary` guard giữ qua bound →
  đúng một lần bound, exact-retry đốt quota không bypass, admission không
  hoàn/reset, probe primary-only (secondary `Active` bị chối generic) —
  qualifier kề claim thứ tự/limiter: fake/in-memory một tiến trình/Mutex,
  mất khi restart, không bằng chứng G1/production/AC; bound một critical
  section khóa bundles→inner→sessions→grant, grant prepare/commit hai pha
  (burn khi lệch/outside-window/binding lệch, domain chối thì grant không
  cháy, exact-retry ack-candidate + verify, cấm commit hai lần), kiểm phiên
  trước take, claim lệch restore không poison, bất biến chéo lệch
  poison+tombstone, account-ledger vắng chối cấm heal, fence/journal/ô lời
  mời tiền-kiểm trước mutation — qualifier kề claim bound/grant:
  fake/in-memory một tiến trình/Mutex, mất khi restart, không bằng chứng
  G1/production/AC, nguyên tử bound ≠ DB transaction/CAS/crash-atomicity;
  journal cấu hình fake trong `SpaceBundle` ghi Notify/Clear/Invalidate trần
  64 tiền-kiểm dedup theo operation, exact-retry/`NoChange` không ghi thêm,
  không trả caller, invalidate hủy lời mời `Active` thật exact `Cancelled`
  cùng critical section, invite `Consumed`/`Pending` chặn đổi cấu hình nguyên
  trạng chủ phải `reject_join` trước (kể cả exact-retry), ô vắng/trạng thái
  cuối là journal no-op không chứng minh đã hủy — qualifier kề claim
  journal/invalidate: fake/in-memory một tiến trình/Mutex, mất khi restart,
  không bằng chứng G1/production/AC, journal fake đã ghi nhưng không
  dispatch thật, không phải outbox/audit đã xác thực, Notify/Clear không
  dispatch thật/không resolve người nhận, wiring thật cấm dedup theo journal
  này thay outbox; outcome đúng `Applied`/`AlreadyApplied`/`NoChange` không
  phơi effects/sequences/generation/policy_version, mọi lỗi generic
  `space.configuration_not_available` không `retry_after`/`source()` —
  qualifier kề claim outcome/lỗi: fake/in-memory một tiến trình/Mutex, mất
  khi restart, không bằng chứng G1/production/AC; residual wiring kề claim:
  BLOCK HTTP/router/DTO/auth thật/resolver mint assertion/main nguyên, cấm
  facade `pub` nhận ID/cấu hình/binding trần mint hộ; aggregate khóa/email
  caller giữ swap/drop/transplant cùng account là kỷ luật caller, không slot
  account đối chiếu generation, G1 thật một transaction + CAS; fingerprint
  mờ deterministic không mật mã, domain không băm, binding mờ không chứng
  minh reauth; ack-loss khi revoke/khóa/phiên chết/`Consumed`/`Pending`, ack
  đòi grant còn cửa sổ + cùng reauth method, cấm nới probe/hạn chế/chặn
  pending cho exact-retry; contention guard bundles + timing oracle probe
  không bị lỗi generic xóa; Sybil, nhỏ giọt 10/giờ không trần ngày, limiter
  tươi mỗi request/đa instance chia quota; snapshot
  `Active`/`Active(Owner)`/`Active(Primary)` suy từ
  genesis+phiên+claim+probe, không đọc hàng tài khoản/đóng tài khoản riêng;
  F2 đóng ở tầng biên crate ngoài (qualifier/residual tại cụm F2 dưới), F3 (Low,
  finding sổ grant từ `aa52192`, phân biệt F3 spec VMK/DEK) đã pin fail-closed ở
  tầng fake/biên hai consumer hiện tại (qualifier/residual tại cụm F3 dưới,
  không tuyên bố đóng toàn hệ thống); qualifier kề claim composite/restriction: composite
  fake/in-memory domain-only, wiring fake/in-memory một tiến trình/Mutex mất
  khi restart không bằng chứng G1/production/AC, nguyên tử năm aggregate
  trong domain một lần gọi
  ≠ DB transaction/CAS/crash-atomicity/G1, account-ledger cấp tài khoản không
  hấp thụ vào `SpaceBundle` nên split-brain hai sổ riêng vẫn còn; giá trị `restriction` ở tầng domain vẫn server-asserted, field snapshot
  `pub` forgeable ngoài crate, snapshot domain không sealed — wiring fake
  suy restriction duy nhất từ `lock.restriction(pending_initiator)`
  (initiator từ `email_change.restriction()`), snapshot/evidence/fingerprint
  suy-mint trong bound, cấm chép request/binding, cấm mặc định
  `None`/`Unlocked` khi thiếu record khóa/đang hạn chế thật (thiếu record
  khóa = từ chối), constructor snapshot ngoài bound hiện còn ở test, không
  tuyên bố đã đóng forge ở tầng domain/HTTP thật; pha vòng đời vẫn không
  re-check tại consume (kiểm tại mint + `policy_version`/epoch) — chỉ
  restriction được re-check; `proposed` do caller trình vào assertion sealed, fingerprint wiring fake
  suy-mint trong bound là mờ deterministic không mật mã, domain không
  băm/chọn thuật toán (chỉ từ chối fingerprint toàn 0 và so bằng), binding
  mờ không chứng minh cấu hình đề xuất là cấu hình đã qua reauth và evidence
  ≠ reauth thật; plan không bind aggregate nên kỷ luật giữ
  `&mut`/không tráo aggregate giữa plan/commit là của composite nội bộ, caller
  ngoài crate không cầm plan; `changed_fields` exact-retry không exact (cấu
  hình trước lần đổi không lưu, đối chiếu chỉ phủ kind `ConfigurationChanged`
  tập trường không rỗng + các trục còn lại); oracle biến thể lỗi nội bộ chỉ
  được map `public_code` generic duy nhất ra ngoài, cấm đưa `Display`/`Debug`
  lỗi/aggregate ra API/log; audit aggregate fake ≠ journal cấu hình fake đã ghi trong `SpaceBundle`,
  journal fake không phải outbox/audit đã xác thực, Notify/Clear không
  dispatch thật, không resolve người nhận, wiring thật cấm dedup theo
  journal này thay outbox; phía app `AtomicGrantLedger` handle `Clone`
  `Arc<Mutex>` inject cùng một handle vào bundle store + kho dev, bỏ field
  limit grant khỏi bundle (không suy ra trần grant biến mất), consumer grant phía kho dev đã nối ở bound `change_configuration` dùng chung
  một sổ grant với bundle store (inject hai sổ riêng là split-brain kỷ luật
  wiring);
  token/F1 (`b0de7ff`+`60f600b`+`398eeb5`): `PreparedGrantConsumption` bind
  ledger identity của sổ đã `prepare` bằng `Weak` tới chính allocation của sổ,
  cả `commit_burn` lẫn `commit_applied` kiểm `Weak::ptr_eq` trước mọi kiểm
  khác (kind/poison/trùng khóa/đầy/tràn generation), lệch sổ là
  `LedgerMismatch` generic (`public_code` chung), không ghi sổ nguồn lẫn sổ
  nhận, token tiêu hao theo move, grant không cháy (prepare tươi trên sổ đúng
  vẫn áp dụng được), caller fail-closed không swap hiệu ứng/ack/auto-retry che
  lỗi; đường ack `AlreadyApplied` không commit nên cả enroll lẫn revoke ở
  bundle đều gọi `verify_prepared` verify identity trước khi ack theo token
  ack-candidate; clone cùng handle khớp identity (prepare/commit chéo clone
  qua), `new`/`rehydrate` là identity mới dù nội dung giống hệt, identity
  không persist/export — qualifier kề claim F1: F1 đóng chỉ ở tầng
  fake/in-memory một tiến trình, split-brain inject hai ledger riêng cho hai
  store không bị chặn (mỗi store prepare+commit nhất quán trên sổ của mình,
  token không bao giờ chéo — kỷ luật wiring + test chéo một handle vẫn là
  hàng rào duy nhất), F2 retained-handle export oracle đóng ở tầng biên
  crate ngoài (`320b73a`+`39990e8`+`1feccf2`:
  `export_snapshot`/`len`/`is_empty` của `AtomicGrantLedger` thu
  `#[cfg(test)] pub(crate)`, không caller production, BLOCK
  `pub`/`pub(crate)` trần, 12 field `ConsumedGrantRecord` +
  `ExpectedAtomicGrantBinding::last_generation` thu `pub(crate)`,
  `Clone`/`new`/type/re-export giữ `pub`, retained clone ngoài crate trơ về
  đọc, `Debug` che, 18 tripwire `compile_fail` riêng; qualifier kề claim:
  chỉ đóng tầng biên crate ngoài, in-crate trusted, retained clone vẫn
  wiring authority transplant/split-brain, tripwire blindness + re-widen
  protocol, asymmetry export `cfg(test)` vs `rehydrate` `pub(crate)`,
  persistence thật reintroduce export trong lib crate + checkpoint tách +
  access control, cấm tuple records+checkpoint chung blob, rollback không
  phát hiện — chi tiết đầy đủ tại cụm SEAL/F2 dưới), verify ở bundle là
  defense-in-depth unreachable-fail trong wiring hiện tại (token vừa prepare
  từ chính sổ của store nên verify không thể lệch trừ lỗi lắp ráp
  tương lai), identity vô nghĩa qua restart/đa tiến trình, G1 vẫn cần giao
  dịch CSDL thật (chiếm khóa + đối chiếu + hiệu ứng aggregate cùng một giao
  dịch, ràng buộc duy nhất `(account_id, operation_id)`), F1 đóng không tự mở
  wiring/consumer mới; `SpaceBundle` giữ `audit_log`+`space_operation_ledger`
  non-`Option` từ genesis, remainder/outcome chỉ còn cloud storage +
  fingerprint, bất biến `space_id` khớp bundle, seed `cfg(test)` đi qua
  `plan_space_creation`; drop remainder/bundle là mất, không genesis nguyên
  tử/persistence, journal cấu hình fake đã ghi trong bundle nhưng không dispatch thật
  (directive/notify/clear là bản ghi fake, không phải outbox); hằng CTO
  `SPACE_CONFIGURATION_CHANGE_MAX_PER_ACCOUNT_PER_HOUR=10`/`SPACE_CONFIGURATION_CHANGE_WINDOW_SECS=3600`
  cửa sổ nửa mở `(now−3_600, now]`, một trục account-chủ, không alias hằng
  tạo space/phát hành lời mời, chạm trần không phải lockout,
  limiter/endpoint fake phía app đã tiêu thụ hằng — qualifier kề claim
  hằng/limiter: fake/in-memory một tiến trình/Mutex, mất khi restart, không
  bằng chứng G1/production/AC; thứ tự khóa bound
  bundles→inner→sessions→grant (kho dev inner→sổ phiên→sổ grant), cấm khóa
  ngược/thả inner giữa prepare/commit — chân sổ grant đã nối thật ở consumer
  grant phía kho dev trong bound `change_configuration`; F3 mutex poison sổ grant dùng chung (`7c67a3c`+`7064580` trên nền docs 1.41
  `23edecd`; F3 Low, finding sổ grant từ `aa52192`, phân biệt F3 spec VMK/DEK)
  đã pin fail-closed ở tầng fake/biên hai consumer hiện tại, không tuyên bố đóng
  toàn hệ thống, không nâng/hạ severity: sổ dùng chung mutex poison thì mọi
  đường grant hai consumer hiện tại (bundle enroll phê duyệt/revoke+ack, kho dev
  `change_configuration`+ack) bắt đầu/chưa qua gate sổ sau poison đều
  fail-closed generic, không ack/hiệu ứng mới; logic duy nhất đổi là
  `verify_prepared` kiểm identity trước poison (đúng sổ `Poisoned` không ack
  `AlreadyApplied`; sai sổ `LedgerMismatch` không probe trạng thái sổ nhận), còn
  lại pin test `lock()` sẵn có đủ 8 đường+gọi lặp/clone vẫn `Poisoned`, helper
  `poison_for_test` `cfg(test)` `pub(crate)`, không biến thể
  lỗi/`public_code`/API công khai mới ngoài helper; qualifier kề claim: thao tác in-flight đã qua
  peek/verify trước poison có thể hoàn tất/ack theo linearization của chính thao
  tác đã authorize, không hiệu ứng ngoài thao tác đó; không recovery
  `into_inner`/`clear_poison`/swap handle, brick tới restart là đánh đổi
  availability Low; ba peek `contains` enroll
  recovery-key/`promote_primary`/`prepare_effectuate_promote_complete` cũng
  brick; chỉ `register_session`+`generation` bundle và `insert_space_slot` kho
  dev đã pin không brick, cấm generalize đường non-grant không brick;
  `commit_burn` kho dev nuốt lỗi generic nhưng race-poison khóa có thể chưa
  cháy, retry vẫn bị chặn; admission limiter trước bound vẫn đốt quota; brick
  phụ sổ tài khoản/space khi `commit_applied` lỗi sau restore; chỉ cùng một
  handle dùng chung, split-brain/retained clone là kỷ luật wiring; poison chỉ
  sinh từ panic khi giữ lock; consumer grant tương lai bắt buộc qua
  prepare/verify/commit kèm test poison riêng; fake/in-memory một tiến
  trình/Mutex mất khi restart, G1 thay bằng giao dịch CSDL thật, không
  production/HTTP/persistence; residual giữ
  nguyên: BLOCK HTTP/router/DTO/auth thật/resolver mint assertion/main
  nguyên (endpoint/limiter/journal chỉ là fake phía app, journal fake đã ghi
  nhưng không dispatch thật), PG17 `0025–0032` đã áp sạch trên DB tạm (chi
  tiết ở đầu trạng thái), chờ cross-review, Docker D9 đã đạt (chi tiết ở đầu
  trạng thái), Dependabot
  #8 HOLD/#18 chưa verdict,
  F2 đóng ở tầng biên crate ngoài (qualifier/residual tại cụm F2 dưới), F3 (Low,
  finding sổ grant từ `aa52192`, phân biệt F3 spec VMK/DEK) đã pin fail-closed ở
  tầng fake/biên hai consumer hiện tại (qualifier/residual tại cụm F3 dưới,
  không tuyên bố đóng toàn hệ thống) — cấm suy ra đã có HTTP/router/DTO/auth thật, dispatch
  thật, forge đã đóng ở tầng domain, atomic production/DB, genesis nguyên
  tử/persistence hay evidence chứng minh reauth;   rate-limit phát hành lời
  mời fake
  (`6dfd57c`+`9574eb6`) chỉ gác `issue_invite` đúng một trục account-chủ
  ≤10/giờ, cửa sổ trượt nửa mở `(now−3_600, now]`, hằng riêng
  `INVITE_ISSUE_MAX_PER_ACCOUNT_PER_HOUR`/`INVITE_ISSUE_WINDOW_SECS` không
  alias: thứ tự `require_fresh` → chủ trong bundle = scope → admission đúng một
  lần (khóa suy trong endpoint từ scope, caller không trình khóa/digest) trước
  probe presenter nên mọi probe-fail sau admission (không chỉ presenter
  `Revoked`) đốt đúng một quota (residual quota-burn ghi tại claim này) → probe presenter `Active` → mint `InviteId` →
  đúng một lần gọi kho; stale/lệch scope-bundle không đốt quota, tiêu hao
  không hoàn kể cả probe/store từ chối, thành công không reset, chối không ghi
  mốc/không kéo dài, không bypass exact-retry, cấm retry mù, lỗi chạm trần gộp
  generic `invite.invalid` duy nhất không mã/variant/`retry_after` riêng;
  rate-limit đọc fence `generation` fake (`2ac9fc7`+`47156b3`, fake/in-memory
  một tiến trình, restart mất bộ đếm, đa instance chia quota): hằng CTO riêng
  `INVITE_GENERATION_MAX_PER_ACCOUNT_PER_HOUR=60` (CTO-AUTH-01 bổ sung
  25/12/2026), cửa sổ trượt nửa mở `(now−3_600, now]`, không trần ngày, bucket
  riêng không alias hằng issue 10/giờ, bounded/prune/watermark fail-closed
  không evict, poison generic, `InviteGenerationRateLimiterLimits` chối 0, cấm
  `Default`, admission
  `pub(crate)`; chỉ nối `generation`, `InviteEndpoint::new` arity 5 inject đủ
  `&InMemoryDevStore` + `&DeviceRegistryBundleStore` +
  `&InviteIssueRateLimiter` + `&InviteGenerationRateLimiter` +
  `max_scope_age_secs` tường minh, các tham chiếu bắt buộc không
  `Option`/`Default`; thứ tự
  `gate()` (stale/lệch scope-bundle không đốt, không probe) → admission đúng
  một lần khóa suy từ `scope.account_id()` → probe presenter `Active` → đúng
  một lần `invite_slot_generation`; tiêu hao không hoàn kể cả probe/store
  chối, thành công không reset, chối không ghi mốc/không kéo dài, không bypass
  exact-retry, lỗi chạm trần gộp generic `invite.invalid` duy nhất không
  mã/variant/`retry_after` riêng, 60/giờ là trần đọc fence chống spam/polling
  không phải ngân sách đoán mã; `cancel_invite` BLOCK gác mọi hình thức quota
  (quota cạn không được khóa đường thu hồi khẩn của chủ); trình mã/link qua
  composite fake dưới đây đã gác, nhưng gọi thẳng `consume_invite` trong crate
  bypass admission và `cancel_invite`/`reject_join`/`complete_join` chưa gác
  limiter nào (reject/complete bind exact assertion đã mint; gác consume ở
  endpoint theo người nhận không chặn đoán mã/link mà chỉ khóa exact-retry hợp
  lệ), bucket generation tách issue hai chiều (cạn generation vẫn issue khi đã
  biết fence + cancel/`AlreadyCancelled` qua; cạn issue vẫn đọc generation đủ
  60; poison không lan sang cancel) — nên cấm viết rate-limit lời mời đã
  đóng/đầy đủ và cấm viết cancel đã gác; rate-limit trình mã/link mời fake đã
  nối composite (`edf6b59`+`fe9b444`): composite fake
  `InvitePresentationEndpoint` mượn bắt buộc `&InviteConsumeRateLimiter` +
  `&InviteEndpoint` + `max_scope_age_secs` tường minh (cấm
  `Option`/`Default`/limiter tươi mỗi request), thứ tự `require_fresh` (stale
  không đốt quota) → admission đúng một lần hai trục digest mờ thiết bị
  ≤10/giờ + IP ≤30/giờ (hằng `INVITE_CONSUME_*` riêng không alias, cửa sổ
  trượt nửa mở `(now−3_600, now]`, không trần ngày) → closure resolve đúng một
  lần khi khóa limiter đã nhả → `consume_invite` nguyên trạng đúng một lần;
  exact-retry không bypass, mỗi lần trình đếm một mốc, cạn quota generic
  `invite.invalid` che cả `Retry` lẫn `JoinLimitReached`; quota outcome-blind
  không hoàn/reset ở mọi kết cục sau admission gồm resolve `None`, recipient
  lệch, `Revoked`, store từ chối, thành công và closure panic, chối không ghi
  mốc/không kéo dài; `JoinLimitReached` chỉ pass-through sau admission +
  resolve + bind exact + eligibility; limiter trình mã không gác
  `cancel_invite`/`reject_join`/`complete_join`, `cancel_invite` BLOCK gác mọi
  quota; qualifier kề claim: seam closure fake không chứng minh caller không
  resolve eager/mint assertion sẵn/batch nhiều ứng viên (một admission = một
  ứng viên là kỷ luật wiring), closure chỉ resolve cấm side-effect/đệ quy,
  attempt ổn định theo join intent cho `Retry`, timing các nhánh đã qua
  admission chưa xử lý, gọi thẳng `consume_invite` trong crate bypass
  admission, khóa thiết bị không đối chiếu `scope.device_id` (đốt quota thiết
  bị nạn nhân, xoay định danh còn trục IP), `max_scope_age_secs` nhận riêng có
  thể lệch cấu hình endpoint, chưa resolver thật/hash/format mã/router/HTTP,
  đây là trần nguồn chống lạm dụng không phải ngân sách đoán theo lời mời — mã
  ngắn entropy thấp phải chốt lại entropy/ngân sách đoán theo đích trước nối
  dây thật/mở HTTP, BLOCK expose HTTP lời mời vẫn nguyên; residual rate-limit
  còn nguyên: spam `cancel_invite`/`reject_join`/`complete_join` + direct
  `consume_invite` bypass admission + contention/starvation khóa `bundles`
  chưa đóng (cancel cố ý không gác, cần
  meter tầng HTTP/fairness trước expose HTTP), tiêu hao qua assertion đã mint,
  đốt quota generation (phiên bị chiếm/`Revoked`) chặn issue mới khi chưa biết
  fence tới hết cửa sổ, Sybil nhiều account/xoay IP-thiết bị nhân trần,
  NAT/CGNAT dùng chung trần IP, phiên chết/bị chiếm đốt quota account-chủ của
  chính mình, nhỏ giọt bền vững 60/giờ không trần ngày, timing/sweep oracle,
  trần số khóa bounded fail-closed không evict, cấm polling fence >60/giờ (chủ
  hợp lệ nhiều space/UI polling bị chối generic),
  cancel-retry đọc fence vòng qua trần generation (đòi assertion exact +
  presenter `Active`); cả ba limiter fake/in-memory một tiến trình, restart
  mất đếm, đa instance chia quota, persistence/sizing là việc G1, không phải
  bằng chứng G1/production/AC; mọi lỗi phía chủ gộp generic `invite.invalid`
  duy nhất,
  `InviteId` không phải secret/mã mời, cấm trả/log/serialize ra client; BLOCK
  còn lại thu hẹp đúng: `Accepted` trần, `VerificationFailed`, `System`,
  `Pending`, record tổng quát (tham số `JoinOutcome`/`JoinOutcomeRecorder`),
  endpoint `replace` nhận `Invite` dựng sẵn (`issue_invite` đã supersede đúng
  nghĩa sản phẩm; domain `replace` `pub` vẫn là residual phát hành tươi ở trên,
  phân biệt rõ), insert endpoint, HTTP/router/DTO, mã/link/token mời thật, hash
  mã mời; `insert_space_slot` chỉ còn `#[cfg(test)] pub(crate)` seed test trong
  store, phân biệt rõ với insert endpoint còn BLOCK và facade genesis fake không
  phải insert endpoint; BLOCK expose HTTP tạo space nguyên tới auth thật + DTO +
  meter probe tầng HTTP + persistence limiter (chi tiết đoạn genesis/rate-limit
  tạo space fake trong khối này); rate-limit lời mời mới gác một phần ở tầng
  fake (phát hành một trục account-chủ 10/giờ + đọc fence `generation` một
  trục account-chủ 60/giờ bucket riêng + trình mã/link qua composite fake hai
  trục thiết bị 10/giờ + IP 30/giờ nhưng direct `consume_invite` bypass
  admission, chi tiết đoạn rate-limit lời mời trong khối này) nên không tuyên
  bố rate-limit lời mời đã đóng/đầy đủ — hủy spam (`cancel_invite`, cố ý không
  gác)/tiêu hao qua assertion đã mint/direct `consume_invite`
  bypass/`reject_join`/`complete_join` + contention khóa `bundles` vẫn chưa
  hàng rào tần suất, BLOCK expose HTTP sáu
  thao tác nguyên tới auth
  thật + DTO + mã/link/token thật + hash + resolver nối consume limiter trước
    lookup/hash-compare/mint assertion; mint scope/bundle/assertion trong crate
  là kỷ luật call-site (constructor đã thu `pub(crate)`, crate phụ thuộc không
  mint trực tiếp được; chi tiết đoạn mint/seal visibility trong khối này),
  endpoint không
  chứng minh xác thực thật/resolve đúng, `server_now` cũng kỷ luật call-site;
    oracle còn lại: bundle mint sai trong crate đọc được fence ô người khác ở
  `generation`, assertion consume mint sai trong crate tiêu hao được lời mời
  người khác, cancel (khi scope
  trung thực) không residual tương tự vì domain từ chối actor không phải chủ ô;
  resolver thật tương lai bắt buộc đi qua composite trình mã/link fake đã nối
  (chi tiết đoạn rate-limit lời mời trong khối này) trước
  lookup/hash-compare/mint assertion trong crate, gọi thẳng `consume_invite`
  bypass admission và so hash constant-time,
  eligibility/context snapshot có thể stale nên phải đọc + tiêu hao cùng giao
  dịch thật, `attempt` ổn định theo join intent và resolve được cả lời mời đã
  consumed cho exact-retry; thiết bị `Revoked` mà phiên còn sống không còn qua
  sáu thao tác lời mời (probe bundle đối chiếu presenter, chi tiết đoạn invite
  device cross-check trong khối này; residual ack-loss sau revoke/bundle hỏng,
  contention khóa `bundles` toàn cục không fairness, timing oracle sáu op),
  timing quét phiên tuyến tính chưa xử lý, mất dữ liệu khi restart; facade
  genesis tạo space fake một thao tác
  riêng `create_space` (fake/in-memory một tiến trình/Mutex, mất khi restart,
  chưa binary/router/HTTP/DTO/auth thật, không bằng chứng G1/production/AC;
  endpoint lời mời vẫn đúng sáu thao tác ở trên, facade này không phải insert
  endpoint còn BLOCK): assertion `ServerResolvedSpaceCreationAssertion` private
  field, không Clone/Copy/Default/Serialize/getter, Debug che, cháy mọi đường,
  authority theo tham chiếu (không đốt aggregate sống), owner/device lấy từ
  scope, `require_fresh` trước mọi lần chạm kho; kho
  `create_space_genesis_bound` `pub(crate)` một critical section: dedupe trục sổ
  hard-code trước plan (exact-retry ack `AlreadyCreated` fence hiện tại, không
  remainder/effects, không xét lại authority/limit/capacity/clock, không heal),
  owned đếm mọi slot của chủ mọi trạng thái kể cả poison (định nghĩa fake chờ
  Smith chốt theo trạng thái/primary-only/paid, tension AC-47 còn nguyên), plan
  trong khóa chỉ `space.owned_limit_reached` được phân biệt, lỗi khác generic
  `space.creation_not_available`, plan-reject operation chưa cháy,
  exists/capacity xét sau plan, pre-validate đuôi sổ reserve 5%, mint record
  assertion chỉ tại commit trên trục hard-code, `Applied` đúng sequence mới
  insert slot fence 0 cuối cùng; `Created` trả remainder cloud storage +
  fingerprint (bundle giữ `audit_log`+`space_operation_ledger` từ genesis,
  đoạn tiền điều kiện đổi cấu hình ở trên), drop là mất vĩnh viễn, không
  genesis nguyên tử/persistence; residual genesis: TOCTOU authority snapshot với store khác,
  `ledger_fingerprint`/retry lệch policy-fingerprint là kỷ luật resolver,
  `space_id` chiếm trước, timing; cổng chặn family tại câu lệnh đầu
  `record_account_operation` (nay chỉ `#[cfg(test)] pub(crate)`, không caller
  production; qualifier operation visibility ngay dưới): family `SpaceCreation`
  → `InvalidMatrix`/generic `operation.ledger_not_available` trước mutex, thắng
  NotFound/phiên chết/CAS/fence MAX/corrupt/poison, không mutation/fence/poison,
  operation không cháy, domain chỉ thêm `family()`, genesis mint +
  `ledger.record` trực tiếp cùng critical section, exact-retry mục thật không
  ack qua record trần, ack duy nhất facade `AlreadyCreated`, cấm
  lookup-trước-chặn (probe trong kho, summary lookup không phải ack); residual
  cổng family/operation visibility (`ad62a0d`+`53942b4`+`9ec0b5a`+`836cd29`): ba
  hàm sổ kho dev
  `lookup_account_operation`/`record_account_operation`/`account_operation_ledger_generation`
  đều chỉ `#[cfg(test)] pub(crate)`, không caller production, BLOCK giữ/mở lại
  `pub`/`pub(crate)` trần — re-widen protocol: chỉ mở lại khi wiring thật có
  caller hợp lệ, ghi rõ caller/lý do ở residual, gỡ/điều chỉnh tripwire tương
  ứng trong cùng thay đổi và cross-review lại, không mở vì tiện test/fixture;
  tripwire `compile_fail` arity 8/4/2 tương ứng chỉ pin đúng tên/arity đã xét
  gọi được từ ngoài crate, disclaimer: không pin `cfg(test)`/visibility nội bộ
  (vắng mặt/private/`pub(crate)`/`#[cfg(test)] pub(crate)` xanh như nhau), không
    chặn rename/arity khác/wrapper/free function/trait khác; residual mint
  scope/assertion trong crate là kỷ luật call-site (constructor `pub(crate)`,
  cấm mint scope trước xác thực phiên thật; chi tiết đoạn mint/seal visibility
  trong khối này), domain
  `lookup`/`record`/`rehydrate` vẫn `pub` trên aggregate/ledger caller tự giữ
  không sink vào store, không claim đóng forge (caller gọi thẳng domain trên
  aggregate tự giữ vẫn qua); summary lookup ≠ ack, ack duy nhất là facade
  `AlreadyCreated`; toàn bộ fake/in-memory một tiến trình/Mutex, mất khi
  restart, BLOCK expose HTTP nguyên (tạo space/lời mời/genesis/login tới auth
  thật + DTO + meter probe tầng HTTP + persistence limiter như các đoạn dưới),
  PG17 `0025–0032` đã áp sạch trên DB tạm (chi tiết ở đầu trạng thái), chờ
  cross-review, Docker D9 đã đạt (chi tiết ở đầu trạng thái), G0 chưa ký,
  crypto chưa khóa, family khác là kỷ
  luật mint trong crate; mint/seal visibility app
  (`8275667`+`368709c`+`d812db6`+`7fa4fdf`+`5a394f0`+`20eca45`; enumeration
  ngoại lệ không kiểm presenter của `a8eabac` nêu tên production `pub(crate)`
  `prepare_account_operation_ledger_genesis` + `PreparedLedgerGenesis::commit`
  không nhận scope và `#[cfg(test)] pub(crate)`
  `insert_account_operation_ledger_genesis` nhận `&AuthenticatedScope` chỉ lấy
  `account_id`): `AuthenticatedScope::from_server_verification` +
  `VerifiedSpaceOwnershipAssertion::from_server_verification` đã thu
  `pub(crate)` — mint scope production duy nhất là facade login fake trong
  crate, ownership chưa có caller production, getter scope vẫn `pub` (đọc được,
  không remint trực tiếp ngoài crate); 24 mint còn lại của app cũng đã thu
  `pub(crate)` (14 assertion/bundle server-resolved,
  `AuthSessionId::from_server_issued`, 9 khóa rate-limit digest), đếm 2+24 mint
  và không đếm seal dưới đây thành mint; wiring tương lai phải nằm trong lib
  crate (`main.rs` chỉ `build_router`), cấm nới `pub`/shim/wrapper/`pub
  use`/facade mint hộ ID/digest trần; SEAL: `ViewingContext::new`, cả 13
  field `ExpectedPresentation`, cả 6 field `ExpectedGrantUse` và
  `AtomicGrantLedger::consume` đã thu `pub(crate)`, trong khi
  type/getter/derive của ngữ cảnh/kỳ vọng cùng `new` của sổ grant giữ `pub`,
  `Clone`/`Copy` của kỳ vọng giữ nguyên; F2 (Low, retained-handle export
  oracle) đóng ở tầng biên crate ngoài (`320b73a`+`39990e8`+`1feccf2`):
  `export_snapshot`/`len`/`is_empty` của `AtomicGrantLedger` thu
  `#[cfg(test)] pub(crate)` (không caller production; BLOCK
  `pub`/`pub(crate)` trần — production build không còn code path
  `export_snapshot`/`len`/`is_empty` (count = `len`/`is_empty`; `contains`
  `pub(crate)` in-crate vẫn còn trong production), cả 12 field `ConsumedGrantRecord` +
  `ExpectedAtomicGrantBinding::last_generation` thu `pub(crate)`;
  `Clone`/`new`/type/re-export giữ `pub` để inject/nameable, retained clone
  ngoài crate trơ về đọc (không records/checkpoint/count, `Debug` che), kèm
  18 tripwire `compile_fail` riêng (3 hàm + struct-literal đủ 12 field + 12
  per-field + literal 1 field + 1 per-field); qualifier kề claim F2: chỉ
  đóng tầng biên crate ngoài, không phải hết oracle toàn hệ thống — code
  trong lib crate vẫn trusted (`contains`/`prepare`/`consume`/`commit_burn`/
  `commit_applied`/`verify_prepared` `pub(crate)` theo thiết kế, `commit`
  private nội bộ module, test trong crate dùng export, code tương lai re-add
  export/getter nếu review sót), retained clone vẫn là wiring authority
  (transplant sang store khác/split-brain bằng `new` sổ riêng không bị type
  system chặn; drop clone thừa sau inject là defense-in-depth, cấm phát tán
  clone, cấm đưa handle/snapshot ra endpoint/DTO/API/log, cấm API `pub`
  tương lai trả `ConsumedGrantRecord`/`ExpectedAtomicGrantBinding` theo giá
  trị mà không review vì `Clone`/`Copy` còn), tripwire blindness (doctest
  ngoài crate không phân biệt vắng mặt/private/`pub(crate)`/`#[cfg(test)]
  pub(crate)`, không pin `cfg(test)`/visibility nội bộ, không chặn
  rename/arity/wrapper/free function/trait/facade trả snapshot/count/record
  khác; thêm/đổi tên field phải thêm/sửa block per-field cùng thay đổi) +
  re-widen protocol (chỉ mở lại, kể cả gỡ `cfg(test)` thành `pub(crate)`
  trần, khi có caller production hợp lệ trong lib crate, ghi rõ caller/lý do
  residual, gỡ/sửa tripwire tương ứng cùng thay đổi, cross-review lại; không
  mở vì tiện test/fixture), asymmetry có chủ đích export `cfg(test)` vs
  `rehydrate` `pub(crate)` production (chưa caller) — persistence thật phải
  reintroduce production export trong lib crate kèm checkpoint lưu tách khỏi
  records + cập nhật cùng lúc mỗi lần chiếm khóa + access control, cấm tuple
  records+checkpoint chung một blob, BLOCK persistence/HTTP nguyên, rollback
  cả records+checkpoint hay thay nội dung giữ nguyên số lượng không phát
  hiện được ở tầng này, chờ G1 DB thật; mẫu số 43/49 + 24 mint không đổi,
  không cộng gộp; residual/qualifier kề claim này: mint trong crate vẫn là
  kỷ luật call-site (remint qua getter + constructor `pub(crate)`; dựng ngữ
  cảnh/kỳ vọng từ trạng thái server, không chép từ request/grant; PoP chạy
  trước đối chiếu; registry phải nhất quán mạnh khi wiring thật), cấm API
  `pub` tương lai trả `ExpectedPresentation`/`ExpectedGrantUse` theo giá trị
  mà không review (vì `Clone`/`Copy` còn), domain mint visibility
  (`2655fd4`+`11c5cf7`+`3087ba0`+`87f0c18`): 48 fn domain `pub`→`pub(crate)` ở
  `2655fd4` — Tier A 10 bypass composite/genesis (3 audit/lookup assertion mint
  hợp lệ duy nhất trong genesis plan, `Invite::record_join_outcome` bypass fence
  slot, 5 `create` genesis + `VaultBackupSnapshot::new`), Tier B 34
  `from_server*` domain-test-only chưa wiring, Tier C 4 evidence/forge
  (`ConfigureAuthorizationEvidence::new`,
  `ConfigurationReauthenticationEvidence::new`, `ChangedFields::from_bits`,
  `SpaceCloudDestination::from_ids`); seal đợt 48 fn này KHÔNG giảm forge ngay
  tại claim: các mint còn `pub` trong registry dưới đây vẫn forge được từ ngoài
  crate, giá trị là forcing-function compile + registry caller-class, không
  tuyên bố đóng forge/sealed/toàn hệ thống; tiếp đó 9 plain
  `from_server_verification` `pub`→`pub(crate)` ở `3087ba0` — 6
  `device_registry` (`VerifiedPendingDeviceRequestAssertion`,
  `VerifiedPendingDeviceCancellationAssertion`,
  `VerifiedPrimaryDeviceApprovalAssertion`,
  `VerifiedRecoveryKeyEnrollmentAssertion`,
  `VerifiedBackupRestorePromotionAssertion`, `VerifiedVaultReceiptAssertion`) +
  3 `vault_transfer` (`VerifiedVaultPairingAssertion`,
  `VerifiedRelayStoredAssertion`, `VerifiedVaultReceiptIntegrityAssertion`),
  không đổi chữ ký/body, `Option<GrantSessionBinding>` ở 9 `_with_session` này
  vẫn giữ nguyên; 13 app-test negative chuyển sang `_with_session` bind phiên
  khác scope, assertion không đổi, coverage `None` thật giữ ở domain test trong
  crate; seal plain KHÔNG giảm forge ngay tại claim: 9 `_with_session` còn `pub`
  + `GrantSessionBinding::from_server_session` chỉ chặn nil nên caller ngoài
  crate mint bind phiên tùy ý được (PoC forge thành công), giá trị là
  forcing-function compile (wiring tương lai không chọn nhầm biến thể yếu) +
  registry, và claim không còn đường mint không-bind chỉ đúng cho 9 khẳng định
  plain này, cấm mở rộng thành đóng forge/sealed/toàn hệ thống; registry
  `from_server*` còn `pub` 65→28→19 = 9 `_with_session` (chỉ app test dùng,
  production app chưa wiring — cấm claim production dùng biến thể mạnh) +
  `VerifiedReauthentication::from_server_verification_with_binding_and_session`/`GrantSessionBinding::from_server_session`
  + 8 singleton (`access_ticket` 2, `account_creation` 2,
  `VerifiedCloudConnectAssertion`, `VerifiedMemberKeyProvisionAssertion`,
  `VerifiedOperationRecordAssertion`, `VerifiedRelayCleanupAssertion`), unseal
  từng fn là phần riêng nêu guard xác minh thật + caller + gỡ tripwire +
  cross-review, BLOCK unseal vì tiện test/feature `test-util`/shim/wrapper/`pub
  use`; seal `with_binding` cũng không giảm forge — lý do hiện hành: mint
  `_and_session` còn `pub` và `GrantSessionBinding::from_server_session` chỉ
  chặn nil nên forge bind phiên tùy ý được; session binding/enforce
  (`35327b9`+`6ec6a64`+`f415773`+`6b7c80b`):
  `VerifiedReauthentication::from_server_verification_with_binding_and_session`
  (`pub`) tham số `GrantSessionBinding` non-`Option` bắt buộc, field nội bộ giữ
  `Option`, plain `pub(crate)` vẫn mint unbound trong crate, ngoài crate không
  mint không-bind qua đường này, doctest fn-pointer ghim chữ ký — qualifier kề
  claim: không giảm forge (mint còn `pub`,
  `GrantSessionBinding::from_server_session` chỉ chặn nil, forge bind phiên tùy
  ý được, PoC), giá trị là forcing-function + fail-closed lệch phiên ở endpoint
  bắt buộc bind, endpoint không bắt buộc bind vẫn nhận grant bind bất kỳ, caller
  toàn test chưa production wiring, coverage unbound thật chỉ domain test nội
  bộ; `AccountDeviceRegistry` thêm `expected_session_binding` non-`Option` vào
  đúng 5 method mutate `pub` (begin/cancel/enroll/revoke/promote_primary) +
  `promote_primary_internal`, không biến thể `*_with_session`, strict-check mọi
  component (`None` fail như lệch phiên) sau clock/preamble tùy method trước retry/ack
  `AlreadyPending`/`AlreadyApplied`/mutate, lỗi enum sẵn có; caller production 6
  chỗ (bundle `scope_session_id.session_binding()` ×5, composite
  `vault_transfer` `presenter_session_binding`), pre-check giữ nguyên —
  qualifier kề claim: aggregate chỉ đối chiếu binding với `expected` caller
  khai, không thẩm định phiên sống/thuộc presenter, check token composite
  tautological, enforce không giảm forge, fake/in-memory, không claim đóng
  mint/production/HTTP-auth;
  `GrantSessionBinding::duplicate_for_internal_check()` `pub(crate)` chỉ sao
  chép binding đang cầm, không getter UUID, không `Clone`/`Copy` `pub`, ngoài
  crate compile-fail; registry `from_server*` `pub` 19 không đổi (9
  `_with_session` chỉ app test); 6 test `session_enforce_*`, mutation 10/10,
  residual coverage: token chưa case exact-retry chéo phiên riêng, exact-retry
  cancel thiếu expected-other; residual caller-trusted Low còn nguyên:
  `ChangedFields` const singleton, `SpaceCloudDestination::of_connection`/getter
  `Copy`, `Invite::issue`/`consume`/`cancel` + field `pub` của
  `SpaceJoinContext`, mint trong crate vẫn kỷ luật call-site, end-state bind bắt
  buộc mới xong đúng 1 mint + aggregate sổ thiết bị, 9 `_with_session` vẫn
  `Option<GrantSessionBinding>`, không claim toàn hệ thống; tripwire 61 doctest
  `compile_fail` path-expression (48+9+4 seal constructor aggregate, đếm lại
  25/12/2026 theo định nghĩa cũ: diff mốc `dda7117`..`3d6714f` thêm đúng 4
  block `compile_fail` và gỡ 0, mẫu số `rehydrate`/`from_storage` 43/49 và
  `from_server*` `pub` 19 không đổi, không cộng gộp) chỉ pin
  tên/arity/truy cập ngoài crate đúng fn đã liệt kê và bắt partial re-widen đúng
  fn đó, blindness kề claim: không pin nội bộ/`cfg(test)`, không chặn
  rename/wrapper/`From`/free fn/trait/API `pub` mới/re-export; constructor
  aggregate visibility (`33eb544`+`86c12ae`): seal đúng 4 hàm
  `pub`→`pub(crate)` — `NotificationDelivery::create`,
  `AccountRecoveryKeyAttempts::create`, `AccountAccountLock::create`,
  `SpaceItemUpload::reserve` (0 caller ngoài crate, mỗi hàm 1 doctest
  `compile_fail` path-expression + re-widen protocol, cấm mở vì tiện fixture);
  registry giữ `pub` 21 hàm K1–K4 = 6/1/1/13 (K1 caller app non-test
  cross-crate, K2 `VaultTransfer::create`, K3 grandfather
  `VaultTransferRecord::from_storage`, K4 genesis plan-nội-bộ caller chỉ
  app-test/`cfg(test)` seed/spike là nợ fixture nguyên, K3 grandfather nguyên),
  nhãn “non-test” = biên dịch ở build thường crate app fake/in-memory chưa
  binary/router/DB/auth thật, không phải wiring production/bằng chứng G1;
  qualifier kề claim: seal không giảm forge (`from_server*` 19 còn `pub`,
  field `Expected*Binding` phía domain còn `pub` (riêng
  `ExpectedAtomicGrantBinding::last_generation` phía app đã thu `pub(crate)`
  ở F2 trên), 21 constructor còn lại dựng genesis/trạng thái validated từ
  giá trị caller tự khai, `rehydrate` không thẩm định phiên,
  `AccountDeviceRegistry::create` vẫn bypass assertion/quota/bundle của
  `plan_account_creation`), không claim sealed/đóng forge, mẫu số 43/49 và 19
  không đổi không cộng gộp; invite device cross-check complete_join
  (`a796f93`+`485a4e1`+`d79da9f`): `InviteEndpoint::new` arity 5 inject đủ
  `&InMemoryDevStore` + `&DeviceRegistryBundleStore` +
  `&InviteIssueRateLimiter` + `&InviteGenerationRateLimiter` +
  `max_scope_age_secs` tường minh, các tham chiếu bắt buộc không
  `Option`/`Default`,
  `probe_owner_primary_device` `pub(crate)` đòi chủ `TrustedPrimary` (Active +
  đúng primary; Secondary/`Revoked`/unknown/vắng/corrupt/grandfather
  fail-closed), guard khóa `bundles` giữ qua đúng một `complete_join_bound`,
  thứ tự khóa `bundles`→dev inner→sessions, mọi lỗi bundle gộp
  `invite.invalid`, exact-retry `AlreadyJoined` cũng chặn khi máy chủ đổi trạng
  thái; qualifier kề claim: probe không kiểm phiên/device/khóa ứng viên,
  snapshot/membership/restriction/candidate state vẫn mint discipline,
  miswiring instance bundle/session-ledger là kỷ luật wiring không identity
  check, contention khóa `bundles` toàn cục không fairness + timing oracle;
  invite năm op còn lại (`262ab5e`+`3d6714f`):
  `generation`/`issue_invite`/`consume_invite`/`cancel_invite`/`reject_join`
  qua `probe_active_presenter_device` `pub(crate)` đòi presenter `Active`
  (`TrustedPrimary`/`TrustedSecondary`) không đòi primary (máy phụ hợp lệ qua,
  `complete_join` giữ probe primary riêng không nới),
  `Revoked`/`Unknown`/`Untrusted`/bundle vắng/corrupt/grandfather/poison
  fail-closed generic, guard giữ qua đúng một lần gọi kho dev cùng thứ tự khóa
  trên; `consume_invite` kiểm máy người nhận/presenter không kiểm máy chủ (chủ
  `Revoked` + người nhận `Active` vẫn qua probe, lần đầu chỉ tạo `Pending`;
  exact-retry có thể trả kết cục hiện tại/`Rejected`, vẫn có thể
  `JoinLimitReached`; probe chối `Invalid` không `JoinLimitReached`);
  `issue_invite` admission rate-limit trước probe nên mọi probe-fail sau
  admission (không chỉ presenter `Revoked`) đốt đúng một quota;
  `cancel_invite`/`reject_join` fail-closed kể cả bundle hỏng/đồng hồ lùi trước
  `last_event_at` (cấm fail-open; `cancel_invite`: mất thu hồi khẩn qua
  endpoint tới khi sửa bundle/đồng hồ, lời mời tự hết hạn; `reject_join`: hết
  hạn lời mời không gỡ `Pending` đang chờ, mất đường reject qua endpoint tới
  khi sửa bundle/đồng hồ); probe trước phân loại ở cả sáu op; ack exact-retry
  của bốn op có ack (`consume_invite` `Retry`/`cancel_invite`
  `AlreadyCancelled`/`reject_join` `AlreadyRejected`/`complete_join`
  `AlreadyJoined`) chỉ khi presenter còn đạt probe,
  `generation`/`issue_invite` không có exact-retry ack (retry mù
  `issue_invite` mint `InviteId` mới/supersede/fence+1/đốt quota; residual
  ack-loss sau revoke/bundle hỏng); residual kề claim: `generation` đã gác đọc
  fence 60/giờ bucket riêng (chi tiết đoạn rate-limit lời mời trong khối này;
  cấm polling fence >60/giờ, đốt quota generation chặn
  issue-khi-chưa-biết-fence, cancel-retry đọc fence vòng qua trần),
  trình mã qua composite fake đã gác nhưng direct `consume_invite` bypass
  admission, `cancel_invite`/`reject_join`/`complete_join` chưa rate-limit
  (cancel BLOCK gác mọi quota) + contention khóa `bundles`,
  guard-lifetime chỉ pin trực tiếp cancel/complete_join,
  miswiring + mint discipline nguyên, BLOCK HTTP/auth thật nguyên; domain
  `lookup`/`record`/`rehydrate` vẫn `pub` trên aggregate caller tự giữ, không
  sink vào store; `PresentationClaim` giữ `pub` có rationale: dữ liệu máy khách
  trình, không mang thẩm quyền, account/device là
  khai báo đối chiếu exact với kỳ vọng đã seal, seal claim sẽ ép facade mint hộ;
  BLOCK HTTP/auth thật nguyên trước khi thu facade login fake; không tuyên bố
  app sealed/đóng forge/visibility toàn hệ thống; tripwire `compile_fail` từng
  type/field chỉ pin tên/arity/field đã liệt kê gọi/truy cập được từ ngoài crate
  và bắt partial re-widen đúng field đó, blindness kề claim: không pin
  visibility nội bộ/`cfg(test)`, không chặn rename/wrapper/free
  function/trait/API `pub` mới — mức thu hẹp dựa visibility + review + grep; ba
  hàm sổ `cfg(test)` ở trên, summary lookup ≠ ack, fake/in-memory một tiến
  trình/Mutex/mất khi restart, Docker D9 đã đạt (chi tiết ở đầu trạng thái),
  G0 chưa ký,
  crypto chưa khóa, Dependabot #8 HOLD/#18 chưa verdict vẫn nguyên như các đoạn
  kề;
  rate-limit tạo space fake (fake/in-memory một tiến trình/Mutex, mất khi
  restart, chưa binary/router/HTTP/DTO/auth thật, không bằng chứng
  G1/production/AC) đúng một trục account-chủ ≤10/giờ, cửa sổ trượt nửa mở
  3.600s, hằng
  `SPACE_CREATION_MAX_PER_ACCOUNT_PER_HOUR`/`SPACE_CREATION_WINDOW_SECS` (hàng
  CTO-AUTH-01 đã vào `bc6ad5c`), không trục
  device/IP/session/space/operation/toàn cục; endpoint mượn `&limiter` tường
  minh cấm Default/Option, admission `pub(crate)` khóa `scope.account_id()`; thứ
  tự `require_fresh` (stale không đốt) → probe exact-retry read-only trong kho →
  exact ack `AlreadyCreated` bypass admission kể cả quota đầy/limiter poison →
  admission đúng một lần → create đúng một lần; admission đốt mốc không
  hoàn/reset kể cả conflict/owned-limit/plan-reject/phiên chết, chối không ghi
  mốc/không gọi create/operation không cháy, lỗi generic
  `space.creation_not_available` che cả `space.owned_limit_reached`,
  bounded/prune/poison fail-closed; residual rate-limit tạo space fake: F1 probe
  exact-retry không gác CPU/mutex toàn kho nên tầng HTTP phải meter probe, F2
  cấm mint scope trước xác thực phiên thật, F3 ack exact-retry bind fingerprint,
  Sybil/nhỏ giọt không trần ngày, race cùng intent đốt 2 mốc, timing, restart/đa
  instance chia quota, limiter tươi mỗi request = không bảo vệ; BLOCK expose
  HTTP tạo space nguyên tới auth thật + DTO + meter probe tầng HTTP +
  persistence limiter, consume limiter lời mời đã nối composite fake trình
  mã/link (direct `consume_invite` trong crate bypass admission), BLOCK
  expose HTTP sáu thao tác lời mời nguyên như trên, cấm viết rate-limit
  lời mời/tạo space đã đóng/đầy đủ, Composite thật G1 chưa có; relay admission (`ab2be75`):
  `RelayAdmissionLedger::rehydrate`/`SessionByteMeter::rehydrate` đã thu
  `pub(crate)` kèm tripwire + disclaimer blindness, ngoài mẫu số 49 domain/app
  (không đổi 43/49), nhưng field bản ghi/`Expected*Binding` cùng `new`/`admit`
  vẫn `pub`, code ngoài crate vẫn tự dựng binding/record và admit phiên mới,
  nặng hơn bỏ sổ cũ dựng sổ rỗng bằng `new` rồi admit lại cùng `transfer_id`
  reset ngân sách byte/trần phiên/slot lưu tạm đã tính ở sổ cũ — kỷ luật tầng
  gọi (sổ bền hóa/đồng bộ nhất quán, `new` chỉ genesis lần đầu), module thuần
  không tự chặn, binary relay là crate riêng cũng không gọi được `pub(crate)`;
  re-widen protocol: chỉ mở lại `pub` khi adapter wiring thật có caller hợp lệ
  ngoài crate, ghi rõ caller/lý do ở residual, gỡ/điều chỉnh tripwire tương ứng
  trong cùng thay đổi, giữ cặp record/aggregate cùng mức và review lại, không mở
    vì tiện test/fixture (grandfather trên là ngoại lệ duy nhất đã ghi);
  assertion constructor phía domain vẫn `pub` forge được `Completed` record tự
  khai cùng 6 hàm `pub` ở trên (`from_record` cùng
  `InviteRecord`/`Invite::to_record` đã thu
  `pub(crate)`, không còn trong danh sách forge ngoài crate) (G1 không nhận
  record/expected từ request), không claim đóng mọi đường forge/không còn đường
  `rehydrate` ngoài crate/inventory đầy đủ/an toàn chống code độc, kiểu
  token/`PromoteReady` `pub` nameable chỉ không construct/obtain/nộp được ngoài
  domain, `initiate_promotion` vẫn `pub`; domain-direct: `PromotionEvidence`
  `pub` hai đường `BackupRestore`/`ExactRetry`, đường token vào
  `InternalPromotionEvidence` `pub(crate)`, `promote_primary` `pub` convert vào
  `promote_primary_internal` `pub(crate)`, `effectuate_promotion` domain
  `pub(crate)`, composite domain `pub` `effectuate_promote_complete` hardcode
  policy CTO hai aggregate, không tham số policy/binding-dummy/`Option`, enforce
  actor `= Some(destination)`, account khớp transfer/registry/hai snapshot,
  primary của snapshot + registry = nguồn, cross-snapshot khớp
  `account_state`/`restriction`, ba operation id pairwise khác nhau, token mint
  + tiêu hao nội bộ không escape, `AlreadyApplied` ở mọi pha đều `Err` riêng
  không heal/ack/re-mint, hợp đồng staged/discard cả hai aggregate khi `Err`,
  thành công transfer +2 generation `Completed`, registry +1 primary = đích,
  effects tách ba pha; bundle `prepare_effectuate_promote_complete` `pub(crate)`
  đúng thứ tự lock đã báo cáo (phiên sống → account/destination khớp transfer →
  snapshot account → CAS nguyên caller → derivation → scope device `Active` →
  reuse A-B-A → burned-grant peek → capacity pre-check → composite domain
  binding suy scope session → bundle/self-check/append ref), prepared giữ lock
  tới commit infallible, abort không đốt ba operation id, reuse/burned/capacity
  kiểm trước effectuate là đổi thứ tự quan sát duy nhất; đơn `#[cfg(test)]`
  effectuate ở endpoint đã xóa, `complete_promotion` domain từ `pub` thu hẹp
  thành `fn` private nội bộ module `vault_transfer` (caller production duy nhất
  là composite cùng module, không `pub(crate)`), đơn `#[cfg(test)] pub(crate)`
  complete ở endpoint xóa hẳn, bề mặt presenter còn chín đơn `pub` + một
  composite, không wrapper/trait/re-export/feature/duplicate; bốn system singles
  `pub`
  `fail`/`invalidate_destination_revoked`/`observe_time`/`confirm_relay_cleanup`
  vẫn actor `None` sessionless qua worker assertion ở system endpoint, còn actor
  `None` của đơn effectuate/complete chỉ ở đường private/`pub(crate)` nội bộ và
  composite enforce actor đích; effectuate (composite nội bộ) chỉ presenter máy
  đích phiên sống trong critical section, binding suy từ scope, chữ ký composite
  không tham số binding/`Option`/policy, cấm giữ token qua request ở đường
  wiring endpoint, exact-retry composite `AlreadyApplied` là `Err` không
  ack/heal, outcome không token, `promote_primary` `ExactRetry` vẫn còn ở
  endpoint/domain/bundle hai đường; đường effectuate sessionless cho scheduler
  cố ý không tồn tại theo thiết kế (dummy binding = brick lần chuyển; scheduler
  chỉ observe/expire + fail/invalidate/cleanup), residual cũ đóng bằng quyết
  định thiết kế, không phải việc còn thiếu, không tuyên bố đã hỗ trợ
  sessionless; composite fake `effectuate_promote_complete` một-lần-gọi
  presenter máy đích, staged transfer + prepared promote, một commit point, lỗi
  generic `vault.transfer_not_available`, abort giữ nguyên hai aggregate + ba
  operation id không cháy, exact-retry `AlreadyApplied` mọi pha là `Err` không
  ack partial, không heal, outcome không token, sổ grant nguyên tử thêm trục
  phiên presenter + nối revoke/enroll phê duyệt hai pha mô phỏng CAS (`b373971`,
  `053e796`, `6c1e8d6`; không phải transaction DB), kho dev bind phiên bảy thao
  tác (`59dd569`) hợp nhất một `SessionLedger` dùng chung bundle+kho dev
  (`52080ec`; chỉ chung khi inject cùng handle, register qua kho dev không kiểm
  `Revoked`), facade login fake qua bundle kiểm `Revoked`, register một sổ rồi
  mới mint scope (`ed4bc6a`; không tự xác thực, chưa policy TTL phiên), logout
  presenter bind bộ ba generic/idempotent (`96e450d`), rate-limit phát hành OTP
  fake ba trục email/thiết bị/IP nối issuance, exact-retry bypass limiter,
  generic `otp.not_available` (`4f26a78`…`542f2c6`; chưa mail/mã/HMAC/lookup,
  chạm trần không phải lockout), retention sổ phiên prune bản ghi hết hạn kèm
  register chống brick fail-closed (`e3aaf46`…`1b162e8`; chỉ prune kèm register,
  tombstone chưa hết hạn vẫn chiếm trần tới `expires_at`, đồng hồ lùi có thể hồi
  sinh bản ghi chưa prune, chưa hết brick tuyệt đối, chưa policy TTL phiên
  thật), facade genesis fake hai store prepare/commit chỉ
  `plan_account_creation` mint phía app (`c2fad5c`, `bb06282`), sealed wrapper
  ledger-from-plan bind account+operation (`088482e`), exact-retry genesis ack
  receipt bind ceremony hai phía generic (`7fb4605`, `8896a7d`), bundle bind
  operation genesis không ack transplant khác operation (`2254616`; nguyên tử
  chỉ ở hai store, caller drop outcome là genesis nửa vời, không duy nhất toàn
  cục email/thiết bị/operation, transplant cùng operation khác intent còn
  residual, khẳng định ceremony/OTP/vault là kỷ luật call-site), rate-limit
  genesis fake hai trục thiết bị/IP (≤5/≤20 mỗi giờ, cửa sổ trượt nửa mở `(now −
  3_600, now]`, không trục email/toàn cục tránh khóa-nạn-nhân/tự DoS) đứng trước
  facade, admission đầu tiên, tiêu hao không hoàn/không reset khi thành công,
  exact-retry bypass limiter, generic `account.creation_not_available`
  (`0ab6dc4`; chạm trần không phải lockout), rate-limit login attempt fake đã
  nối composite tiền-xác-thực (`4838122`+`a794cc0`): composite fake
  `LoginAttemptEndpoint` mượn bắt buộc `&LoginAttemptRateLimiter` (cấm
  `Option`/`Default`/limiter tươi mỗi request), `attempt_login` admission hai
  trục thiết bị ≤20/giờ + IP ≤60/giờ đúng một lần, việc đầu tiên trước seam
  verify; limiter chối không gọi verify/không chạm store; quota outcome-blind
  không hoàn/reset/bypass ở mọi kết cục gồm panic của seam verify; một
  admission = đúng một lần kiểm credential, cấm batch/vòng lặp nhiều ứng viên
  trong một closure; seam trả `None` generic không register, `Some` register
  đúng một lần cùng `server_now`; mọi lỗi generic `auth.not_available`, không
  trục email/tài khoản (tránh khóa-nạn-nhân/oracle liệt kê), không đếm
  OTP/khóa khôi phục, chạm trần không phải lockout; qualifier kề claim: seam
  closure fake không chứng minh caller không verify eager/mint assertion sẵn
  rồi capture (một admission = một lần kiểm credential là kỷ luật wiring:
  quota đếm lần gọi closure, không đếm số lần kiểm bên trong closure), khóa digest không đối chiếu `device_id` trong assertion (khóa
  lệch tự chọn trục quota/đốt quota thiết bị nạn nhân), gọi thẳng
  `register_login_session` trong crate bypass admission và register
  hậu-xác-thực không tự gác, chưa router/HTTP/credential thật/HMAC/suy
  digest/proxy/định danh tiền-xác-thực/persistence/đa instance, trần nguồn
  không phải ngân sách đoán theo đích (thêm mật khẩu phía server phải chốt lại
  ngân sách theo đích), BLOCK expose HTTP genesis/login vẫn nguyên tới khi có
  xác thực thật + persistence/đa tiến trình/suy digest-proxy/chống lạm dụng
  tầng HTTP,
  grandfather fail-closed không API backfill (`fd2893c`/`8830056`: exact-retry
  không ack, slot pending không chữa đầu sổ cũ; residual grandfather CÒN MỞ tới
  G1, quần thể >0 là quyết định Smith + slice provenance riêng, không tuyên bố
  quần thể thật = 0), preflight G1 grandfather (`875ad97`..`f67c27d`:
  `GRANDFATHER_PREFLIGHT_COUNT_SQL` read-only một SELECT hai count + evaluator
  fail-closed chỉ (0,0) qua + hợp đồng executor; CHƯA chạy PG17 thật/quần thể
  thật, chưa executor thật, residual còn mở, preflight = 0 không chứng minh mọi
  đầu sổ load được), endpoint hệ thống sessionless fake/in-memory bốn thao tác
  chuyển két (`bb5126f`/`313ffce` confirm relay cleanup hai khẳng định tươi
  riêng; `0f8f01c`/`bd88e66` observe/fail/invalidate assertion worker riêng
  không hoán đổi compile-time; actor snapshot đúng `None`, cửa sổ 900s, sàn
  `observed_at >= last_event_at`, generic `vault.transfer_not_available`,
  exact-retry cần assertion tươi; không phải auth worker thật, không suy ra
  HTTP/router) — BLOCK sub-scope worker còn lại chưa đóng (auth worker/scheduler
  thật G1, xác minh xoá relay vật lý thật), effectuate sessionless không còn là
    mục chờ mở (đóng bằng quyết định thiết kế ở trên), mint assertion trong
  crate là kỷ luật call-site, caller gọi thẳng domain vẫn qua, fail cause là
  khai báo worker
  không phải bằng chứng độc lập, invalidate dựa snapshot server-asserted,
  CAS/audit/outbox là nghĩa vụ caller, NoChange/AlreadyApplied nội bộ cấm
  expose HTTP, timing/rate-limit worker chưa xử lý, workspace 3.808 test
  (đọc từ log job Rust của CI push tại `27f93a5`, `cargo test --workspace
  --locked`, cộng `passed` mọi suite gồm 2.901 test thường + 907 doctest;
  +8 test so 3.800 của plan 1.43, 0 failed). Composite thật G1 chưa có (PostgreSQL CAS hai
  hàng/audit/outbox/operation ledger/ack
  mất-response chưa có; fake chỉ là atomicity một tiến trình dưới Mutex);
  presenter nguồn + actor `None` composite chưa expose, còn BLOCK chờ quyết định
  riêng; thu hẹp visibility đã xong ở hai endpoint `pub` + bundle `pub(crate)` +
  bề mặt `pub` domain như trên (đơn effectuate/complete/promote-token nội bộ),
  nhưng qualifier kề claim đầu vẫn nguyên: least-privilege/API discipline, không
  ranh giới chống code độc, composite domain `pub` caller
    aggregate+snapshot/binding tự khai vẫn promote, 6 hàm
  `rehydrate`/`from_storage` `pub` còn lại + assertion constructor phía domain
  `pub` vẫn forge được `Completed` record tự khai như residual rehydrate
  visibility ở trên
  (residual thứ 7 `SpaceInviteSlot::from_record` ngoài mẫu số đã đóng, mẫu số
  43/49 không đổi; residual least-privilege chỉ còn đường phát hành tươi `pub`
  kèm ngay ở trên (`InviteRecord` 6 field + `Invite::to_record` đã thu
  `pub(crate)` cùng cặp `rehydrate`/`from_record`, ngoài mẫu số, 43/49 không
  đổi), không claim đóng mọi đường forge), G1 không nhận record/expected từ
  request, token/`PromoteReady` `pub` nameable chỉ không construct/obtain/nộp
  ngoài domain, `initiate_promotion` vẫn `pub`; exact-retry: composite
  `AlreadyApplied` `Err` không ack/heal, outcome không token, `promote_primary`
  `ExactRetry` vẫn endpoint/domain/bundle hai đường, partial không heal/ack và
  không complete đơn thủ công — recovery là việc G1; operation id chỉ pairwise
  ba id composite, chưa kiểm reuse so lịch sử/chéo họ; trục policy lưu trong
    aggregate không revalidate CTO khi trộn aggregate domain-direct; effects
  đúng một lần + mint assertion/scope trong crate là kỷ luật call-site, snapshot
  server-asserted,
  panic/OOM + mutex poison fail-closed, không crash-atomicity, timing
  side-channel chưa xử lý; tripwire `compile_fail` inventory thật: domain
  `effectuate_promotion` arity 5, `complete_promotion` arity 4, variant
  `PromotionEvidence::CompletedDirectTransfer`, `promote_primary_internal` arity
  6, kiểu `InternalPromotionEvidence`, token construct/`Clone`; app đơn
  effectuate/complete arity 5 method đã xóa, raw-binding/`Option` fail vì method
  không tồn tại (gác tái-expose), composite `Option` arity 9/tham số 10 kiểu đã
  pin/`outcome.completion`, endpoint `promote_primary` nhận domain
  `PromotionEvidence` arity 7 + variant
  `DeviceRegistryPromotionEvidence::CompletedDirectTransfer`, kiểu prepared
  promote/composite của bundle — disclaimer ngay tại đây: tripwire chỉ pin đúng
  tên/arity/vị trí/kiểu/receiver đã xét, không chặn
  rename/tên/arity/variant/constructor/`From`/`TryFrom`/free
  function/trait/impl/receiver/type/wrapper khác, không phân biệt method vắng
  mặt/private/`pub(crate)`/`cfg(test)`, visibility nội bộ dựa review, tripwire
  không chứng minh không còn đường token khác; không suy ra HTTP/router/DB
  thật. (3) Toàn bộ fake/in-memory một tiến trình/Mutex, mất khi restart:
  app đã nối PostgreSQL nhưng chưa có route nghiệp vụ nào dùng, `dev.sh`
  smoke không tự áp schema, chưa
  HTTP/DTO/credential/token/cookie thật, executor production chưa có, crypto
  chưa khóa, G0 chưa ký, không tick gate. PR #17 đã merge (`6f96c50`; chỉ
  ghi nhận đã merge, không suy ra CI xanh/kết quả thiết bị); Dependabot #8 đang
  HOLD và #18 (Gradle) chưa có verdict; fix P0 Docker/P1
  `dev.sh`/planner/closure-audit purge/CI PG17 đã vào main, chờ Dot
  cross-review; residual G1/G2 còn nguyên.
  Docker Compose toàn backend đã chạy thật 25/12/2026 trên Mac và GitHub
  Actions, D9 đã đạt; G0 chưa ký.
  Smoke không in raw
  body health (body từ mạng có thể chứa ký tự điều khiển/newline giả mạo
  log): validate `status`/`service` trước, chỉ in dạng canonical tự dựng,
  body không khớp chỉ báo FAIL chung không kèm nội dung.
- Stack đã chạy thật 25/12/2026 với Docker Desktop trên Mac arm64 và Docker
  Engine trên runner `ubuntu-24.04-arm` (evidence mục 11). OrbStack/Colima
  và binary `docker-compose` standalone chưa chạy thật.
  Podman/podman-compose chưa
  được hỗ trợ: `dev.sh` không tự dò chúng và từ chối dạng
  `DUETVAULT_COMPOSE` trỏ tới chúng.
- Endpoint local là bắt buộc. Trước mọi lệnh compose chạm daemon — và
  trước cả khi sinh `.env.dev` — `dev.sh` đọc endpoint của docker context
  đang chọn (`docker context inspect`) và chỉ chấp nhận
  `unix:///<path tuyệt đối>` hoặc `npipe:////./pipe/<name>`. Context
  `ssh://`, `tcp://` (kể cả `tcp://127.0.0.1`), `https://`, `fd://` hay
  endpoint rỗng/lỗi đều bị từ chối; cách sửa là chuyển sang context local:
  `docker context use <context-local>` rồi chạy lại. Endpoint đã verify
  được ghim bằng `-H` vào mọi lệnh compose, nên đổi context giữa chừng
  cũng không đổi daemon mà stack chạm tới. Residual: unix socket có thể
  là socket forward (ssh `-L`/socat) hoặc symlink trỏ tới socket nơi
  khác — script chỉ thấy path, không phân biệt được daemon ở đầu kia
  thật sự local hay được forward từ xa. Dev chỉ dữ liệu giả nên chấp
  nhận; context local thật là trách nhiệm của người chạy.
- `DUETVAULT_COMPOSE` chỉ nhận đúng `docker compose`,
  `<path>/docker compose` hoặc một token duy nhất có basename
  `docker-compose*` (standalone). Dạng khác (`docker --context <remote>
  compose`, wrapper, standalone kèm đối số lạ…) bị từ chối mà không gọi
  lệnh nào. Standalone vẫn cần docker CLI trên `PATH` để verify endpoint
  local; thiếu docker CLI thì script từ chối chạy.
- Build context (`.dockerignore`) gồm cả `spikes/`: mọi workspace member
  phải có mặt vì Cargo nạp toàn bộ workspace khi đọc `Cargo.toml` gốc, kể
  cả spike không được build thành image. Spike chỉ nằm ở build stage;
  image cuối chỉ chứa binary dịch vụ. Sau các negation re-include cả cây
  `core/`/`backend/`/`spikes/`, `.dockerignore` loại trừ tiếp secret/
  artifact ở mọi độ sâu trong các cây đó: env (`**/.[Ee][Nn][Vv]*` —
  kể cả `.env.example`/`.envrc`/`.env-backup`, build không cần file env
  nào — và `**/*.[Ee][Nn][Vv]` như `prod.env`), credentials
  (`**/*credentials`, `**/credentials.json`), rc chứa token
  (`**/.npmrc`, `**/.netrc`, `**/.pypirc`), khóa/chứng chỉ/keystore
  (`**/*.[Kk][Ee][Yy]`, `**/*.[Pp][Ee][Mm]`, `**/*.p12`, `**/*.pfx`,
  `**/*.jks`, `**/*.keystore`, `**/*.ppk`, `**/*.kdbx`), khóa SSH
  (`**/[Ii][Dd]_[Rr][Ss][Aa]*`, `**/id_ed25519*`, `**/id_ecdsa*`,
  `**/id_dsa*`), dump DB (`**/[Dd][Uu][Mm][Pp]*.[Ss][Qq][Ll]`) và
  artifact (`**/[Tt][Aa][Rr][Gg][Ee][Tt]`); pattern sau thắng nên thứ
  tự này là bắt buộc. Khớp pattern của Docker phân biệt hoa/thường nên
  env/key/pem/id_rsa/dump/target dùng character class để chặn cả
  `.ENV`, `SERVER.KEY`, `CA.PEM`, `ID_RSA`, `Dump.sql`, `TARGET/`.
  Pattern cố ý hẹp để không loại nhầm mã nguồn: migrations `*.sql`,
  `src/target.rs`, `src/key.rs`, `src/env.rs`, `src/credentials.rs`
  vẫn vào context. Residual: không thể liệt kê mọi tên file secret —
  file secret đặt tên lạ hoặc biến thể ngoài danh sách trên (vd
  `credentials.txt`, `mysecret.bak`) trong cây mã nguồn vẫn vào
  context, nên không để secret thật trong `core/`/`backend/`/`spikes/`.
- Giới hạn chấp nhận ở dev-only (chỉ dữ liệu giả, localhost): image ghim
  tag chính xác nhưng chưa ghim digest; chưa hardening `cap_drop`/
  `read_only`; app nhận `DATABASE_URL` dù chưa nối DB; Mailpit UI không
  đặt `MP_UI_AUTH` (chỉ bind `127.0.0.1`). Điều kiện trước staging/prod/CI
  ghi trong evidence.
- Bằng chứng chạy thử và blocker còn lại:
  [docs/process/g0-docker-evidence-2026-12-20.md](../docs/process/g0-docker-evidence-2026-12-20.md).

## Compose gốc (VPS/staging)

```bash
cd infra/compose
cp .env.example .env   # đặt POSTGRES_PASSWORD và DUETVAULT_APP_PASSWORD (hai giá trị khác nhau)
docker compose up --build
curl http://localhost/v1/health          # app
curl http://localhost/proxy/v1/health    # proxy
```

Bản gốc publish `80`/`443` và dùng cho VPS/staging; **không** dùng bản gốc
làm dev cục bộ — dev luôn qua `scripts/dev.sh` với override ở trên. Trên VPS,
image sẽ build sẵn trong CI cho `linux/arm64` thay vì build tại chỗ.

## Role CSDL và phân mạng

Áp dụng cho cả bản gốc và bản dev.

| Tài khoản | Dùng cho | Mật khẩu |
|---|---|---|
| `duovault` (`POSTGRES_USER`, superuser) | Chỉ quản trị trong container postgres | `POSTGRES_PASSWORD` |
| `duetvault_app` | `DATABASE_URL` của app | `DUETVAULT_APP_PASSWORD` |
| `duetvault_migrator` | Chỉ `scripts/db-migrate.sh`, qua socket trong container postgres | Không đặt, nên không đăng nhập được qua mạng |
| `duetvault_worker` | Chưa service nào dùng | Không đặt, như trên |
| `duetvault_owner` | Sở hữu schema, `NOLOGIN` | Không có |

Sinh từng mật khẩu bằng `openssl rand -hex 32`. Thiếu hoặc để trống một trong
hai thì Compose dừng trước khi tạo container. `compose/postgres/db-roles.sh`
từ chối mật khẩu app ngắn hơn 32 ký tự, có ký tự ngoài `[A-Za-z0-9_-]`, hoặc
trùng mật khẩu admin.

**Volume mới:** image postgres tự chạy `db-roles.sh` một lần: chạy
`backend/db/bootstrap/0000_roles.sql` rồi đặt mật khẩu `duetvault_app`.
Healthcheck đăng nhập thật bằng `duetvault_app`, nên thiếu role hay sai mật
khẩu thì postgres `unhealthy` và app không khởi động.

**Volume có từ trước khi tách role:** image không chạy lại script khởi tạo.
Không cần xóa volume; sao lưu, thêm `DUETVAULT_APP_PASSWORD` vào `.env` (giữ
nguyên `POSTGRES_PASSWORD`), rồi:

```bash
cd infra/compose
docker compose up -d postgres
docker compose exec postgres bash /docker-entrypoint-initdb.d/10-db-roles.sh --wait
docker compose up --build -d
```

Bản dev: `infra/scripts/dev.sh db-roles` rồi `up`; `dev.sh` tự thêm
`DUETVAULT_APP_PASSWORD` vào `.env.dev` cũ. Nếu bootstrap báo `preflight
failed` thì database không còn trống (ví dụ đã có schema `app`): transaction
đã rollback, dữ liệu còn nguyên, admin đối soát tay chứ không sửa bootstrap.
Nếu volume cũ được tạo bằng mật khẩu mẫu `change-me`, đổi luôn mật khẩu
admin bằng `\password duovault` trong `psql` rồi cập nhật `.env`.

**Kết nối dev và healthcheck:** URL app khai rõ `sslmode=disable` cho mạng DB nội bộ của stack dev; không có fallback TLS → plaintext. Healthcheck và `dev.sh smoke` dùng cùng script `postgres/db-healthcheck.sh`, xác thực login app thật qua mạng; mật khẩu chỉ truyền nội bộ qua môi trường tiến trình `psql`, không nằm trong argv/command healthcheck, không in log. Môi trường dev vẫn có bí mật `.env`/container env, tiến trình có quyền đọc môi trường có thể truy cập; secret store và TLS thật cho môi trường khác vẫn cần hoàn tất.

**Xoay mật khẩu app:** đổi `DUETVAULT_APP_PASSWORD` trong `.env` rồi chạy lại
đúng ba lệnh trên. Lần khởi tạo volume mới bị dừng vì mật khẩu không đạt cũng
sửa theo cách này. Bốn role tồn tại ở cluster **không** chứng minh DB đang
kết nối đã bootstrap. Trước đổi password, script chỉ đọc và đối soát exact
thuộc tính/membership/search_path của bốn role, ACL DB, schema public/app/
migration theo giai đoạn migration (app+worker USAGE chỉ sau 0019).
DB thứ hai chưa bootstrap hoặc bất kỳ drift nào bị từ chối trước ALTER ROLE,
không tự cấp/thu quyền hay bootstrap lại; admin phải đối soát DB mục tiêu.
Kiểm thử disposable PG17: `python3 tools/db/test_pg17.py --db-roles-only`.

**Migration:** `up` không áp migration và app không được tự áp:
`duetvault_app` không có quyền tạo schema. Volume mới vì vậy chưa có schema
`app` cho tới khi chạy lệnh ở mục "Áp migration".

**Mạng:** hai service chỉ gọi được nhau khi chung ít nhất một mạng.

| Mạng | Service | Ra Internet |
|---|---|---|
| `edge` | caddy, app, proxy, relay | Có |
| `broker` | app, proxy, token-broker | Có (token-broker cần gọi provider và OCI Vault) |
| `db` | app, postgres | Không (`internal: true`) |

Mạng `internal` chung trước đây không còn dùng. Sau khi mọi container đã được
tạo lại, xóa nó bằng `docker network rm duovault_internal` (bản dev:
`duetvault-dev_internal`); lệnh này không chạm volume.

`infra/scripts/test_infra_guards.py` render cả hai bản bằng `docker compose
config` và báo lỗi nếu app quay lại superuser hoặc phân mạng bị nới.

## Áp migration

Lệnh một lần, chạy tay trên máy chứa stack (cần Docker và `python3`), sau khi
postgres `healthy`:

```bash
infra/scripts/db-migrate.sh duetvault-dev         # chỉ xem: đã áp gì, còn gì
infra/scripts/db-migrate.sh duetvault-dev apply   # áp mọi file đang chờ
```

Stack của bản compose gốc thì thay `duetvault-dev` bằng `duovault`; sao lưu
database trước khi `apply`. Chạy lại khi không còn gì để áp là vô hại. Không
có tùy chọn ép, bỏ qua, baseline, sửa sổ hay lùi. Đừng chạy tay từng file bằng
`psql`: 0019 cố ý từ chối.

Script chạy `backend/db/migration_executor.py`: `psql` trong container
postgres, qua socket, đăng nhập `duetvault_migrator`. Không cần mật khẩu nào vì
login này không có mật khẩu và image chỉ `trust` socket; ai chạy được lệnh này
thì đã có quyền Docker, tức đã có quyền cao hơn. Không container nào khác nhận
thêm quyền.

| Mã thoát | Nghĩa | Việc cần làm |
|---|---|---|
| 0 | Xong, hoặc chỉ xem | |
| 2, 4, 5 | Sai cú pháp lệnh / không đọc được thư mục / file migration sai dạng | Sửa rồi chạy lại |
| 3 | Sổ migration hoặc catalog lệch với file | Dừng, tìm nguyên nhân; không sửa sổ bằng tay |
| 6 | PostgreSQL hoặc một kiểm tra từ chối; file lỗi đã rollback, file trước đó giữ nguyên | Đọc thông báo và log postgres |
| 7 | Mất kết nối; thông báo cho biết sổ đang ở đâu, hoặc `UNKNOWN` nếu không đọc lại được | Xem lại bằng lệnh không có `apply` trước |

`advisory lock is held` nghĩa là một lượt khác đang chạy. Lỗi có thể chứa dữ
liệu trong hàng thì chỉ in mã SQLSTATE; chi tiết nằm ở log postgres.
Mã 6 kèm `is committed, but its warnings differ` là ngoại lệ: file đó đã commit,
chỉ các file sau bị dừng để người xem cảnh báo.

### Tạo tài khoản giả cho lát dọc đăng nhập (chỉ dev)

Sau khi stack dev đã lên, migration đã áp và .env.dev canonical có
`LOGIN_ENABLED=true`, chạy:

```sh
infra/scripts/dev.sh seed tester@example.test
```

Lệnh này thêm riêng override seed, build binary có feature dev-seed và chạy
one-shot trên mạng DB nội bộ, không publish cổng, chỉ role duetvault_app.
Không tự lên stack, không tự bật login, không sửa mật khẩu hoặc xóa volume.
Chỉ nhận email giả @example.test; trùng danh tính thì từ chối, không sửa
tài khoản. Binary không có trong image app bình thường. Seed đi qua
plan_account_creation với chứng thực giả chỉ trong feature dev-seed, lưu
đủ các đầu sổ trong một giao dịch; không phải luồng tạo tài khoản thật hay
bằng chứng G2. Không dùng với staging, production hoặc dữ liệu thật.


### Kiểm thử đăng nhập OTP (chỉ dev cục bộ)

Route mặc định không đăng ký. Để kiểm thủ công bằng dữ liệu giả trên stack
dev riêng, sau khi `dev.sh up` sinh file canonical `.env.dev`, áp migration
bằng `infra/scripts/db-migrate.sh duetvault-dev apply`. Thêm hoặc sửa **một**
dòng `LOGIN_ENABLED=true` trong file này (không đổi/in khóa), chạy lại
`infra/scripts/dev.sh up`, rồi `infra/scripts/dev.sh seed tester@example.test`.
Không bật cờ trên staging/production: binary phải từ chối khởi động trước khi
kết nối CSDL. Khi kiểm xong, đặt `LOGIN_ENABLED=false` và chạy lại `dev.sh up`
hoặc `dev.sh down`.

- API qua Caddy cục bộ `http://127.0.0.1:18080`: POST
  `/v1/auth/otp/requests` nhận email giả + installation UUID, trả ref mờ
  và thời gian chờ 60 giây; POST `/v1/auth/otp/verifications` nhận ref,
  mã sáu chữ số và installation UUID. Đọc mã từ Mailpit UI
  `http://127.0.0.1:18025`. Không gửi thư thật.
- GET/DELETE `/v1/session` dùng một bearer token, không body; trạng thái
  chỉ `otp_only`, không nâng quyền. Chạm trần IP/token: 503 chung, không
  Retry-After, không giả thành công logout. Không ghi mã, email hoặc token
  vào báo cáo, lịch sử terminal hay log.
- Caddy dùng mạng login riêng với app; nguồn Caddy cố định
  `172.30.254.2`, app `172.30.254.3`, ghi đè client-IP header. Nếu subnet
  xung đột, stack từ chối chạy; không tin header trực tiếp thay thế.
  Đây là ranh giới dev local, không phải cấu hình proxy production.

Để chạy **E2E tự động** thay vì dùng stack đang phát triển:

```sh
python3 -Bu infra/scripts/dev_login_check.py
```

Chỉ chạy ở worktree sạch chưa có `infra/compose/.env.dev`, project
`duetvault-dev` trống, daemon local. Checker giữ khóa, dựng/áp schema/smoke
mới, bật cờ trong file giả của chính lượt chạy, seed giả, kiểm HTTP và
Mailpit thật kể cả thời hạn mã 600 giây; mất ít nhất 10 phút. Không chạy
song song dev.sh hoặc Docker Compose thủ công. Checker chỉ tự dọn tài
nguyên và file env do nó tạo; không xóa project/volume có sẵn. Kết quả chỉ
chứng minh dev local fake data, không tuyên bố G2/G5, AC hay phát hành thật.
