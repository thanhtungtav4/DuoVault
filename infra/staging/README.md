# DuetVault staging ARM64: handoff for Smith

**Status:** local preparation, fake data only. This is not a staging deployment, a public launch, or evidence that G0–G6/any AC passed. Follow ADR-0005 and ADR-0009; production and real users/data remain separate and unauthorized. Do not copy production data, logs, keys, mail recipients or secrets into this stack.

## Tóm tắt thao tác cho Smith

1. Duyệt phương án registry riêng tư GHCR, VM Ubuntu 24.04 ARM64 2 CPU/4 GB, NSG và domain staging (chưa thực hiện).
2. Chạy bootstrap ở chế độ dry-run, xác nhận SSH bằng key và mở đúng 80/443 công khai; chỉ áp dụng trên VPS staging đã duyệt.
3. Build image ARM64 từ CI, xác minh manifest/digest và xuất bốn image backend; sau khi được duyệt mới publish private registry. Ghim cả PostgreSQL/Caddy bằng digest; tạo file config bên ngoài repo, không dùng chung bí mật giữa môi trường.
4. `staging.py validate` → `pull` → `up` → `plan` → `smoke`; kiểm TLS thật và readiness. Giữ mail/login/relay thử nghiệm tắt. Giữ backup trước nâng cấp và không biên dịch trên VPS.
5. Tạo backup vật lý PG17 mã hóa GPG, lưu SHA ciphertext trong sổ tin cậy riêng; diễn tập restore chỉ trên volume/container mới, không mạng. So fingerprint, ACL, ledger và dữ liệu giả trước quyết định cutover.
6. Xem [bằng chứng local](LOCAL-EVIDENCE.md) và các giới hạn bên dưới; chưa có bằng chứng VPS/DNS/ACME, registry pull, tải thật, PITR vùng khác hoặc gate/G2/G5.

## Temporary ordinary AMD64 staging candidate (Work12A)

This is a distinct, proposed **fake-data-only** Ubuntu 24.04 x86_64 / 2 GiB profile. The OCI ARM64 procedure below remains unchanged and is the default. Do not run OCI bootstrap on the ordinary host, alter SSH/firewall, push an image or invoke CI without approval. Use `--architecture amd64` explicitly with `staging.py` and the archive/physical-backup tools. `staging.py ... preflight` is read-only and refuses uncertain OS, architecture, Docker/Compose, UFW/SSH, free memory/disk or occupied TCP 80/443; operator needs read-only access to the relevant status commands. Docker publication is still restricted to Caddy by the Compose guard, not by assuming UFW protects published container ports. Initial `up` also requires the preflight and locally verified exact name@manifest digest references of the exact selected architecture. AMD64 backend registry `pull` is refused; see [AMD64 artifact delivery, deploy and rollback runbook](AMD64-RUNBOOK.md).

Manual `staging-amd64-artifacts.yml` uses one native AMD64 runner and one reusable buildx builder for four packages, exports only verified OCI archives, manifest/config digests, build metadata and archive SHA-256 as artifacts. No registry publish or deployment. The ARM workflow remains unchanged. Candidate caps: PG 576 MiB, app 256 MiB, broker/proxy/relay/Caddy 128 MiB each = **1344 MiB** (ceiling 1400 MiB); PG shared buffers/shm 128 MiB, maintenance work memory 32 MiB, unchanged CPU/network/feature/security gates. This is sizing arithmetic, **not an OOM/load measurement**. Before use, native AMD64 startup, readiness, bounded fake-load/peak RSS/OOM, backup/restore and host headroom must be measured by the authorized operator. No native AMD64 run performed here. `physical_backup.py save --architecture amd64` records source architecture with ciphertext digest; use explicit `--architecture amd64 --backup-architecture amd64` from the independent trusted backup inventory when restoring. Cross-architecture restore is refused. No migration or crypto policy change.

## 1. Decisions and prerequisites (Smith)

- Dedicated OCI Singapore ARM64 VM: **Ubuntu 24.04, 2 vCPU/4 GiB**. Separate tenancy/compartment/network/disk/identity from production as agreed, with dedicated management key. Confirm available disk, OS/patch state and free space for both DB and encrypted backup. Do not select or buy anything automatically.
- OCI provider preflight (official documentation checked 28/12/2026): confirm exact region code **Singapore `ap-singapore-1` vs Singapore West `ap-singapore-2`**, tenancy home region, A1 capacity, actual tenancy plan/usage and disk budget before provisioning. If selecting Always Free, compute must be in the tenancy's fixed home region; Oracle publishes 1,500 A1 OCPU-hours/month, 9,000 GB-hours/month and a total 2-OCPU A1 allocation for Always Free tenancies. One 2-OCPU/4-GiB VM running 31 days uses 1,488 OCPU-hours and 2,976 GB-hours (12 OCPU-hours margin before other usage); that arithmetic does **not** authorize a simultaneous second 2-OCPU VM, which may exceed the allocation limit. Oracle may reclaim low-use free instances. Plan encrypted recovery copies separately from the VPS; confirm second-region subscription/backup cost and recovery capacity with Smith. Do not provision a paid fallback, extra host or region without approval. Sources: [OCI regions](https://docs.oracle.com/en-us/iaas/Content/General/Concepts/regions.htm), [home region](https://docs.oracle.com/en-us/iaas/Content/Identity/regions/managingregions.htm), [Always Free](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm), [A1 OCPU/vCPU](https://docs.oracle.com/en-us/iaas/Content/Compute/References/computeshapes.htm).
- OCI NSG/firewall ingress: TCP **80/443** public only; TCP 22 only from the narrow approved management CIDR, never Internet-wide. Ensure IPv6 rules cover any IPv6 address; otherwise leave AAAA absent. No database, worker, broker, admin or Docker API ports exposed. Keep outbound DNS, HTTPS/ACME and updates available on the host. Docker-published ports can bypass host INPUT filtering; NSG and exact Compose publications are essential.
- Approve DNS `staging-api.duetvault.nttung.dev` and `staging-app.duetvault.nttung.dev` pointing only to this staging VM. Confirm both hosts and TLS independently. Do not alter production DNS, wildcard records or mail records in this task.
- **Proposal for registry: private GitHub Container Registry (GHCR)**, one package for each app, broker, proxy and relay. Existing GitHub repo/CI simplifies source-to-artifact traceability. Smith approves private visibility, access and cost before enabling publishing; CI publish with repository-scoped `GITHUB_TOKEN` and least `packages: write` for that dedicated job only, no broad personal token. Dedicated staging identity read-only `read:packages` with access only to these packages and no repo/write privileges. Use approved credential storage and `docker login --password-stdin`, never in repo or argv. No registry has been created and no image pushed. See [GitHub registry documentation](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry) and [package permissions](https://docs.github.com/en/packages/learn-github-packages/about-permissions-for-github-packages).

## 2. Prepare host (do not run on Mac or another server)

Keep the original key-authenticated SSH session open, have OCI console/recovery access ready, and use the approved non-root admin with sudo. From the finalized release checkout:

```sh
bash infra/staging/bootstrap-host.sh --admin YOUR_EXISTING_ADMIN --ssh-cidr YOUR_APPROVED_CIDR
# DRY RUN: review output and verify the cloud NSG before applying.
# Only on the dedicated staging VPS, after explicit approval:
sudo --preserve-env=SSH_CONNECTION bash infra/staging/bootstrap-host.sh \
  --admin YOUR_EXISTING_ADMIN --ssh-cidr YOUR_APPROVED_CIDR --apply
```

**Do not use UFW on OCI.** Oracle documents an Ubuntu reboot failure when UFW removes the essential storage-network rules; see [known issue](https://docs.oracle.com/en-us/iaas/Content/Compute/known-issues.htm) and [essential firewall rules](https://docs.oracle.com/en-us/iaas/Content/Compute/References/bestpracticescompute.htm). In particular preserve the boot/block-volume iSCSI permissions in the `169.254.0.0/16` region; never flush, reset, reload a whole running firewall or save a live Docker-modified ruleset. Before apply, confirm original OCI `/etc/iptables/rules.v4` **and** `rules.v6` are regular root-owned vendor files with terminal INPUT reject/drop and `netfilter-persistent.service` enabled. The script refuses missing/unsupported families, missing IPv4 storage endpoints, active UFW or preexisting conflicting tagged/Docker persisted rules. If the image lacks expected IPv6 rules, stop and reconcile from the OCI console; never invent vendor rules or enable IPv6 DNS in this state.

The bootstrap installs distro Docker/Compose and security-update tooling, confirms existing key and current approved SSH peer, and validates effective key-only/no password/no root login. `oci_firewall.py` preserves all vendor lines, including any broad default SSH accept, which is shadowed by a narrow tagged allow and tagged reject ahead of it. It inserts tagged 80/443 accepts before the final INPUT reject in both families; SSH in the opposite family is denied. NSG remains the primary ingress gate. It checks both the proposed persistent files and live candidate tables with `iptables-restore`/`ip6tables-restore --test` before changes, then inserts only tagged INPUT rules live. It does **not** restore an entire live table or persist Docker-generated chains. The original persistent files and previous SSH configuration are backed up in root-only `/var/lib/duetvault-staging-firewall`.

**Confirm within 180 seconds in a NEW key-authenticated connection** (not another shell on the same connection; turn off SSH multiplexing):

```sh
ssh -o ControlMaster=no -o ControlPath=none -o IdentitiesOnly=yes YOUR_EXISTING_ADMIN@YOUR_STAGING_HOST
# From that second SSH connection, same finalized checkout, same CIDR:
sudo --preserve-env=SSH_CONNECTION bash infra/staging/bootstrap-host.sh \
  --admin YOUR_EXISTING_ADMIN --ssh-cidr YOUR_APPROVED_CIDR --confirm-firewall
```

A systemd transient timer is armed before live SSH/firewall changes. Same-connection or late confirmation is refused; without successful confirmation, rollback removes only the exact newly tagged rules and restores the previous SSH configuration and any partially persisted vendor files. Original rule files remain unchanged until successful second-session confirmation. If the host or timer fails, use the OCI console and inspect the root-only backup; do not reboot during the trial, don't force a second trial while pending, and do not expose any data. Confirm both families and original storage rules with `iptables -S`, `ip6tables -S`, and the saved files; confirm `apt-daily-upgrade.timer`, `unattended-upgrades`, `sshd -T`, network security groups and actual negative password/root login tests. An exact rerun checks placement without duplicating live/persistent rules; changing the approved CIDR or encountering drift requires operator reconciliation. After confirming, **reboot the empty VPS with no staging data** and verify key-only SSH, network, boot/block storage, both firewall families and Docker publishing before proceeding. Ubuntu's [ARM64 Compose package](https://packages.ubuntu.com/noble-updates/arm64/docker-compose-v2) exists; installation, real timer/SSH/reboot and kernel firewall behavior still need verification on the actual VPS. Do not remove existing SSH access or change networking on other hosts.

## 3. Prebuild images in CI, never compile on VPS

Manual workflow `staging-arm64-artifacts.yml` builds the four backend images with `linux/arm64`, produces OCI tar archives, digest metadata and archive SHA-256, verifies manifest/config/layers and architecture. It does **not** publish to a registry, trigger deployment or add credentials. Run only after Smith approves CI use; once a registry is approved, add a separate approved publishing step bound to exact source SHA and artifact. The registry manifest digest may differ after copy; record and validate the **actual registry digest** and architecture, not a mutable `latest` tag or a local Docker image ID. Pin official PostgreSQL 17 (tested local 17.12) and Caddy (tested local 2.11.9) ARM64 registry digest as well, reevaluate security versions before release. Never infer a digest from a tag.

On an approved staging host, obtain a clean release checkout for the same SHA as the images (migration files/bootstrap scripts are part of that release). Keep `.env.example` in source as placeholders. Smith provisions a **private regular file outside the repository**, e.g. `/etc/duetvault-staging/staging.env`, owned by the operator who runs the script and mode `0600`. Fill all six distinct `NAME@sha256:...` references and the two separate independently generated 32+ URL-safe password values. No copied production secret, no plaintext credential in shell history/argv, no `docker compose config` output in logs. The script explicitly refuses tags, unsafe environment overrides, nonlocal Docker contexts and permissive config files. Root/Docker operators remain trusted; container runtime env is visible to privileged operators. Do not grant Docker access to untrusted users.

```sh
python3 infra/staging/staging.py --config /etc/duetvault-staging/staging.env validate
# After registry approval, explicit pull only:
python3 infra/staging/staging.py --config /etc/duetvault-staging/staging.env pull
# First clean volume only:
python3 infra/staging/staging.py --config /etc/duetvault-staging/staging.env up
python3 infra/staging/staging.py --config /etc/duetvault-staging/staging.env plan
python3 infra/staging/staging.py --config /etc/duetvault-staging/staging.env smoke
```

`up` from an existing database volume requires `--confirm-backup` **only after** the operator verifies an encrypted backup and planned downtime; it stops the public/old services before applying migrations, never compiles/pulls implicitly, and starts the app only after PostgreSQL and schema are ready. `plan` must show no pending migration. `down` preserves data volumes. Inspect service status/health and aggregate resource use, not secrets or full environment. External smoke uses normal verified TLS (no `-k`), app/proxy/relay health, `/v1/ready`, denied OTP/session and nonpublic broker. If cert acquisition fails check DNS/NSG/time and Caddy, never switch to plaintext or skip validation. The app hostname currently exposes the app API under a distinct RP origin; there is no separate deployed web frontend yet.

## 4. Resource envelope and mail disabled

| Service | RAM cap MiB | CPU quota |
|---|---:|---:|
| PostgreSQL | 1024 | 0.65 |
| app | 512 | 0.35 |
| token-broker | 256 | 0.20 |
| proxy | 384 | 0.25 |
| relay | 384 | 0.25 |
| Caddy | 192 | 0.15 |
| **Total** | **2752** | **1.85** |

Leaves nominal 1344 MiB beyond container caps for OS, Docker and operational overhead, not a performance guarantee. PostgreSQL shared buffers 256 MiB/max connections 40, bounded 10 MiB × 3 container logs, no compilation on VPS. Backup `pg_basebackup` runs inside the existing PG cap; host GPG uses part of OS reserve; avoid peak workloads and restore drills concurrently with all services. Confirm actual memory, CPU, disk use, disk margin for PG, and load before selecting relay disk quota or sizing; no global storage number is claimed.

Only Caddy publishes ports and joins WAN. App/proxy/relay/broker/PG share only necessary internal networks; PG has no published port. `APP_ENV=staging`, `LOGIN_ENABLED=false`, `RELAY_ENABLED=false`; no Mailpit/sender provider, actual email credentials, or real recipients. No mail sending by default; do not enable dev OTP or relay fixture in staging. Database transport uses explicit `sslmode=disable` **only across the private local Docker DB network**, because current PostgreSQL client does not yet support TLS in this slice. This is not authorization for plaintext external DB or production. Caddy HTTPS is separate.

## 5. Encrypted PostgreSQL physical backup and isolated restore drill

**Use a physical backup, not logical `pg_restore`, for staging recovery.** The local logical experiment preserved data and migration ledger but PostgreSQL re-parsed CHECK expressions and changed their exact catalog representation. The unchanged DuetVault readiness fingerprint rejects such a schema. Do not waive fingerprints or promote a logical restore. See [PostgreSQL 17 base backup](https://www.postgresql.org/docs/17/app-pgbasebackup.html) and [backup manifest format](https://www.postgresql.org/docs/17/backup-manifest-format.html).

Smith/operator supplies a verified full GPG encryption-recipient fingerprint and transfers only the public key to a private staging keyring (operator-owned directory `0700`). Keep the private key offline/separate from staging. No keys generated for deployment by Dot. The backup directory must also be outside the checkout, `0700`, on the approved dedicated disk. Recommended starting procedure: one scheduled backup per day and before any change, off-peak (base backups/checkpoints/WAL and GPG consume resources), with monitoring; retention and RPO/RTO require Smith decision; do not auto-delete. Use a protected schedule (systemd timer or operator procedure) and alert on failure; no remote object storage credentials yet.

```sh
python3 infra/staging/physical_backup.py save \
  --config /etc/duetvault-staging/staging.env \
  --out /var/backups/duetvault-staging \
  --keyring /etc/duetvault-staging/backup-public-keyring \
  --recipient VERIFIED_FULL_FINGERPRINT
```

The script streams `pg_basebackup -Ft -D - -X fetch` with SHA-256 manifest directly to GPG; no plaintext archive is written. Requires PG17 and no additional tablespaces; backup includes entire cluster, configuration, role hashes and required WAL, so treat ciphertext as sensitive. Failed WAL collection, sender or encryption exits refuse publication. Private ciphertext is fsynced and atomically published without replacing an earlier backup; directory synced. Backup keyring containing a private key is refused. Record the printed **ciphertext SHA-256** in a separately trusted offline/operator-controlled backup inventory, tied to source release, image digest and timestamp. GPG encryption checks ciphertext integrity but alone does not authenticate sender; a checksum stored next to an untrusted archive is not an independent origin record. Copy only encrypted backups to separately approved storage. An operational signing/immutable offsite inventory is still an external trust decision.

Restore on a dedicated isolated ARM64 machine, with the same PostgreSQL 17 image digest or explicitly verified compatible PG17 build. Do not restore to any already-existing database. Copy ciphertext into a private directory and import recovery key into a separate protected temporary/offline keyring only where restoration is authorized:

```sh
python3 infra/staging/physical_backup.py restore-drill \
  --archive /private/restore/duetvault-staging-TIMESTAMP.pgbase.tar.gpg \
  --keyring /private/restore/recovery-keyring \
  --image postgres@sha256:VERIFIED_PG17_ARM64_DIGEST \
  --sha256 EXPECTED_CIPHERTEXT_SHA_FROM_TRUSTED_INVENTORY
```

Reject wrong digest/key, corruption, unsafe tar members (absolute/traversal, links, special files, duplicates), missing physical manifest/label, non-PG17/ARM64. Preauthenticate ciphertext and verify the same private open file did not change; extract as unprivileged PostgreSQL user with read-only root filesystem into a new random owned volume, run `pg_verifybackup` **before** starting recovery. Restore targets use no network or published ports and are never pre-existing caller-supplied containers/volumes. Recovery writes plaintext database files only into that authorized isolated restore volume (necessary to verify database, never a plaintext backup archive); protect/remove that disposable volume appropriately. Verify startup, `migration_executor.py plan` exact and pending zero, schema/ACL/owners, role state, fake sentinel and unchanged compiled readiness catalog fingerprint. If any failure, discard only the restore-owned container/volume; never make it live. On a successful drill, record the printed container ID/owned volume, and after verification explicitly remove those exact fixture resources (`docker rm -f <DRILL_ID>`, then `docker volume rm <DRILL_VOLUME>`). Only Smith may approve a separately validated cutover.

Physical backup is a standalone base snapshot with required WAL, **not** ADR-0005 cross-region Object Storage/WAL-G or pgBackRest continuous archiving/PITR, provider identity, immutability, actual offsite restore time or production recovery. Those require approved provider/credentials, storage sizing, RPO/RTO and independent drill; keep as explicit residual. No automated backup retention/promotion or migration downgrade.

## 6. Local reproducibility and handoff limits

From clean checkout, build the four backend images on the local ARM64 Docker daemon (CI does this before VPS, never VPS compilation), tagging `duetvault-staging-local-<sha>-<svc>:local` with `svc=app token-broker proxy relay`. Then:

```sh
python3 -Bu -m unittest discover -s infra/staging -p 'test_*.py' -v
python3 -Bu infra/staging/local_drill.py --image-prefix duetvault-staging-local-<sha>
```

The local drill uses a random disposable project, loopback-only ports and a test-only Caddy internal CA, verifies cert trust via `--cacert`; local prebuilt image IDs are not registry digests. It migrates real PG17, checks six container identities/memory/membership/ports, fake row, encrypted physical backup with temporary fake key/public-only keyring, wrong key/truncated/digest cases, verified fresh restoration and canonical readiness fingerprint. Deletes only the owned fixture containers/volumes/keyring. No DNS or ACME calls, no registry push, no real data or credentials. Actual VPS hosting, TLS public certificate and DNS, package publishing/pulling, cross-region backup/PITR, external network exposure, load, mail, real PoP and all independent G2/G5 work remain unproven.

Rollback: record old image digest set and migration state before upgrade. Stop public traffic, never downgrade schema blindly. Only roll back binaries when old schema compatibility is established; otherwise restore verified encrypted backup on a fresh isolated VM/DB and have Smith approve cutover. No automatic live destructive restore or volume deletion.
