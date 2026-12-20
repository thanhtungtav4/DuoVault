# Spike S10 — harness giả lập lease + sai lệch đồng hồ (logic thuần)

Crate `duovault-spike-s10` là harness **giả lập xác định** cho spike S10
(lease và sai lệch đồng hồ cho Cùng online, O8/B-S2 — xem
`docs/spikes/s10-lease-clock.md`). Đồng hồ giả, dữ liệu giả, không mạng.

## Phạm vi

- Dùng lại aggregate hiện có, **không viết lại lease/vé**:
  `backend/domain` (`lease.rs`, `access_ticket.rs`) và
  `backend/proxy` (`transfer_guard.rs`).
- Hằng số chính sách đã chốt chỉ lấy từ `backend/domain/src/cto_policy.rs`
  (CTO-BS2-01: lease 300 giây, làm mới khi còn 150 giây, vé 90 giây,
  range ≤ 64 MiB, outstanding ≤ 4/thiết bị/space và ≤ 20/tài khoản,
  cấp ≤ 60 vé/phút/tài khoản, byte hậu-thu-hồi ≤ 256
  MiB/thiết bị/space và ≤ 20 × 64 MiB/tài khoản).
- Hai tham số kịch bản là đầu vào tường minh (`ScenarioInputs`), mặc
  định trùng hằng CTO bổ sung 20/12/2026 đóng residual F2 trong
  `cto_policy.rs`: thời lượng phiên tối đa 3.600 giây
  (`MAX_SESSION_SECS`) và dung sai đồng hồ máy ±120 giây
  (`CLOCK_SKEW_TOLERANCE_SECS`, chỉ hiển thị/cảnh báo).
- Proof-of-possession chỉ là trait + fake khớp exact từng trường
  canonical; không chọn thuật toán ký vé/PoP, không khóa crypto G2.
- Không staging VPS, thiết bị thật, mạng thật, provider hay Docker.
  Mọi con số là số **giả lập** trên logic thuần.

## Cách chạy

```bash
cargo test -p duovault-spike-s10
cargo clippy -p duovault-spike-s10 --all-targets -- -D warnings
```

63 test trong ba tệp: `tests/s10_scenarios.rs` (42 test, năm nhóm
ca: (1) timeline thu hồi xấu nhất, (2) lệch đồng hồ máy
−10/−2/0/+2/+10 phút, (3) ca âm B-S4 mức logic, (4) slow-stream qua
deadline vé, (5) Cùng online mất hiện diện),
`tests/s10_security_hunt.rs` (17 test vòng Security Bug Hunter: 12
khóa biên B-S4 gồm trần 20 vé/tài khoản, cấp 60/phút/tài khoản, thu
hồi thiết bị; 5 ghi nhận residual F6–F10) và
`tests/s10_qa_boundaries.rs` (4 test biên vòng Tester/QA).

## Lệch quy trình đã biết

Backlog yêu cầu code spike ở nhánh `spike/…` không merge vào `main`;
harness này nằm trên `main` như tiền lệ S11. Đây là sai lệch chờ CTO
quyết (giữ, chuyển nhánh, hay hoàn tác), ghi tường minh trong báo cáo
`docs/spikes/s10-lease-clock.md`.
