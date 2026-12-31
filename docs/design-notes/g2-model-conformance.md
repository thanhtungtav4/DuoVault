# G2 — V2 model conformance, không phải refinement proof

Base V0 `5b9654c`; oracle tay commit trước runner `47c87a3`, checkpoint `8acf15b`. W `6f892b2` nằm nhánh riêng, không được tự gộp; bảng receipt dưới đây đối chiếu đúng base V0, không claim W đã có ở V2. Tất cả synthetic local. Không sửa công thức Tamarin, không đổi Cargo/runtime/wire, không tick G2. "Mã thật" trong bảng là API Rust chạy thật **của prototype**; `core/vault-crypto/tests/boundary.rs:13` chứng minh crate chưa nối production mobile/backend. Receipt v2 còn là `#[cfg(test)]` bên trong prototype (`manifest.rs:571`). Không ghi KHỚP cho model-only receipt.

## 1. Phạm vi, cách chạy và giới hạn

- KHỚP = có test thực trên một predicate/edge/local interface đã ghi, trong phạm vi hữu hạn. Không phải tương đương công thức với mọi thực thi. LỆCH = thiếu giả định, predicate khác, hoặc adapter chưa ràng buộc; CHƯA CÓ MÃ = không có implementation tương ứng, dù prototype/model có test.
- Model tiên nghiệm `core/vault-crypto/src/pairing_conformance_model.rs`, runner `pairing_conformance.rs`. Hai DeviceIdentity thật, hai offer/transfer đồng thời, adversarial packet copies; compare outcomes và toàn bộ slot/packet projection từng bước; confirm còn mở package và kiểm receipt đích. Same transfer ID khác transcript cũng thử. Block = không chuyển, attacker giữ bản copy; lặp deliver = replay. Offer/state consumed ngay cả khi nhận sai. Code comparison do harness đọc màn hình mô phỏng, không tuyên bố app enforce consent.
- Daily: 5 tiền tố có độ dài 0/2/4/8/10, mọi từ dài 2 trên SMALL 8 hành động và mọi đơn trên ALPHABET 18; hai happy + replay/block traces; 32 schedule seeded (xorshift `0x613b_9d72_aa31_f410`, 24 bước bổ sung, 5 tiền tố). 444 schedule, 3644 bước, 26 actual accept ở lượt 14s. CSPRNG thật vẫn không seed; nếu SAS collision sẽ báo mismatch chứ không bỏ.
- Dài: 4 tiền tố 0/4/8/10, mọi từ dài 3 trên LONG 12 hành động = 6.912 lịch, 58.752 bước; 4 shard 1.728 lịch/14.688 bước, 2 worker, 91.53s; 395 actual accept (69/69/188/69 theo shard 0/1/2/3), tất cả xanh ở checkpoint. Không bao phủ lịch dài vô hạn, multi-device/account backend, ngẫu nhiên cryptography, timing, app crash trước SAS, proof refinement.

```sh
cargo test --offline --locked -j 3 -p duovault-vault-crypto --lib v2_pairing_conformance_daily -- --nocapture
cargo test --offline --locked -j 3 -p duovault-vault-crypto --lib v2_pairing_long_shard -- --ignored --test-threads=2 --nocapture
cargo test --offline --locked -j 3 -p duovault-vault-crypto --lib conformance_controls -- --nocapture
```

Đối chứng sao chép tại `pairing_conformance_controls.rs`, `grant_conformance_controls.rs`, `transfer_conformance_controls.rs`; chỉ cfg(test), giữ các phép crypto khác. 14 test thực, nhiều trục trong một test. Có trường hợp không có cổng thật hoặc không thể sửa nội bộ dependency, không dùng stub để tuyên bố proof.

## 2. Bảng từng luật, restriction và giả định

Kiểm inventory từ 23 theory gốc: 96 rules, 16 restrictions; 52 nhóm giả định được giải trình rõ (KHỚP 4, LỆCH 36, CHƯA CÓ MÃ 12). Trạng thái rule/restriction: KHỚP 44, LỆCH 31, CHƯA CÓ MÃ 37.

Tên ngắn của tệp (đường dẫn từ repo, số dòng theo V0 base; thêm module cfg(test) không đổi dòng code thật):

- P = `core/vault-crypto/src/pairing.rs`; G = `core/vault-crypto/src/grant.rs`; T = `core/vault-crypto/src/transfer.rs`; K = `core/vault-crypto/src/keys.rs`; F = `core/vault-crypto/src/file.rs`; M = `core/vault-crypto/src/manifest.rs`; RV = `core/vault-crypto/src/manifest_receipt_v2.rs` (cfg(test)).
- B = `backend/domain/src/device_registry.rs`; S = `core/vault-store/src/store.rs`; SRot = `core/vault-store/src/store/rotation.rs`. Tên test `v2_*` ở cfg(test) mới; tên test khác ở `core/vault-crypto/tests/{sharing,transfer}.rs`, `core/vault-store/tests/{store,rotation,restore}.rs` hoặc RV như ghi.

Tên ngắn **test** (chỉ ở cột Test/đối chiếu, không phải ký hiệu tệp trong cột Hàm):
- D = `v2_pairing_conformance_daily` + `v2_pairing_long_shard_0`–`_3`; X = `v2_replay_with_broken_linear_state_copy`.
- O = `v2_offer_qr_binding_real_and_copy`; C = `v2_precommit_open_real_and_copy` + `v2_precommit_two_independent_scans`; F = `v2_final_context_and_origin_real_and_copies`.
- S = `v2_copied_qr_external_consent_boundary`; Q = `v2_qr_factor_real_and_copy`; E = `v2_late_psk_and_retained_responder_ephemeral`; PKEY = `v2_package_key_transport_real_and_leaking_copy`; DL = `v2_deadline_real_and_copy`.
- G = `v2_grant_gates_real_and_copies`; GI = `v2_grant_origin_and_device_real_and_copies`; GR = `v2_grant_fresh_material_and_wrong_recipient_control`; T = `v2_terms_scope_real_and_copy`.

### pairing-final-signature

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `restriction Equality` :12 | P:287 signature, P:292–296 context checks | F; no selected source token claim | KHỚP |
| `rule Register_Source` :15 | G:127 generate; P:333 confirm account provided | S: other account device also accepted; caller supplies verified source list | LỆCH |
| `rule New_Receiver_Session` :21 | P:115 create, P:180 respond | D; X | KHỚP |
| `rule Source_Sign` :27 | P:509 send, P:596 source_message | F cross-session copy, PKEY actual send | KHỚP |
| `rule Receive` :35 | P:262 receive, P:292 transfer/session/destination | F real vs copy; D | KHỚP |
| `rule Reveal_Source_Key` :44 | G:116 DeviceIdentity | No observed source key reveal event; ideal compromise only | CHƯA CÓ MÃ |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Chosen-message source signing oracle and verified source supplied independently; model signatures public stronger than encrypted wire | P:509 send signs actual checked VaultSource; G:187 sign private primitive. Receiver P:262 obtains claimed key then P:333 checks account list; verified source selection external. | LỆCH |
| Actual session transcript independent; other comparison/transport gates separate | P:262/294; F tests signed wrong transfer/session/destination/signature; D real channel. | KHỚP |
| Source key leak event gives origin exception; no implementation key-leak tracker | G:116 DeviceIdentity private fields; no leak instrumentation. | CHƯA CÓ MÃ |

### pairing-hybrid-components

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `rule Offer` :11 | P:115 create, 128 with_material; G:343 derive_kem | O; D good pairing; ideal split not exposed | LỆCH |
| `rule Encapsulate` :21 | P:412 send_export; P:559 handshake | D honest; HPKE exports combined shared secret only | LỆCH |
| `rule Decapsulate` :32 | P:199 receiver_export; P:559 handshake | D; Q; no partial component observer | LỆCH |
| `rule Leak_Classical_Component` :41 | G:372 hpke opaque combined output | No isolated DH shared-secret disclosure API/test | CHƯA CÓ MÃ |
| `rule Leak_PQ_Component` :45 | G:372 hpke opaque combined output | No isolated PQ shared-secret disclosure API/test | CHƯA CÓ MÃ |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Ideal DH/PQ independent, one component exposed not both; sender coins and one-time secret do not leak | No partial X-Wing secrets export; G:343 derive_kem, G:372 hpke; no computational leakage proof. | CHƯA CÓ MÃ |
| QR copied/public; expected scan is authenticated independent local fact | P:160 qr / P:379 QR hash comparison; O tests copied secret + substituted signed offer; physical scan provenance external. | LỆCH |
| Symbolic hash/Fr and Receiver linear | P:128 with_material/180 respond consumes state; D, X finite. Freshness entropy is an assumption. | LỆCH |

### pairing-hybrid-key-leak

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `rule Offer` :10 | P:128 with_material; G:343 derive_kem | C two scans; no split private key access | LỆCH |
| `rule Encapsulate` :20 | P:412 send_export; P:559 handshake | D honest; combined exporter | LỆCH |
| `rule Decapsulate` :31 | P:199 receiver_export; P:559 handshake | D; combined exporter | LỆCH |
| `rule Leak_Classical_Private` :40 | G:343 derive_kem / P:99 PairingOffer.kem opaque | Absent partial private component extraction | CHƯA CÓ MÃ |
| `rule Leak_PQ_Private` :44 | G:343 derive_kem / P:99 PairingOffer.kem opaque | Absent partial private component extraction | CHƯA CÓ MÃ |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| QR public, all honest scans observed; one entire one-time receiver private component exposed, never both | P:180 linear offer, C two hostile cloned offers; HPKE private component export absent. | CHƯA CÓ MÃ |
| Independent ideal PQ/DH, fresh names, no computational X-Wing claim | G:343/372; no proof/copy of dependency. | LỆCH |

### pairing-noise-late-psk

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `rule Established_Honest_Session` :12 | P:559 handshake + P:224/457 Noise transport | E actual honest handshake/transport; finite example only | KHỚP |
| `rule Reveal_Late` :25 | P:559 handshake accepts known PSK inputs; no reveal rule API | E known QR+exporter, retained responder ephemeral contrast; identity leak event not instrumented | LỆCH |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Established honest matched session from previous partition; transcript, identity keys and PSK disclosed only after establishment | E assumes known actual QR+exporter after handshake and captured transcript; no long-term key disclosure instrumentation. | LỆCH |
| ee exponents remain secret; no active session after PSK compromise; authentication premise | P:559 Snow DH internal; E wrong ephemeral denied, deliberate responder ephemeral copy opens; initiator role not raw split. | LỆCH |

### pairing-noise-psk

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `restriction Equality` :11 | P:379 QR hash; 461 precommit; Noise read_message P:224,457 | O; C; D. Local equality/tag checks only | KHỚP |
| `rule Honest_Offer_Context` :14 | P:115 create, 128 with_material, 160 qr | D honest create/scan, O exact QR binding; no entropy proof | KHỚP |
| `rule Source_First` :22 | P:368 scan; P:412–443 send_export/Noise write | D first, C two scans | KHỚP |
| `rule Destination_Reply` :32 | P:180 respond, 224/228 read/write Noise | D cross/edited/replay; X duplicate private state | KHỚP |
| `rule Source_Read_Reply` :44 | P:447 read_reply, 461 commit | D reply/corrupt; C precommit; X duplicate private state | KHỚP |
| `rule Reveal_Long_Term_After_Session` :54 | P:559 handshake does not expose key; no runtime disclosure event | E simulates late PSK input, not exact long-term identity leak/erasure | CHƯA CÓ MÃ |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Symbolic NNpsk0 message AEAD and DH ee, not Snow implementation proof | P:559 handshake; D actual library sends/receives; E transport; no theorem about primitive. | LỆCH |
| Honest combined export PSK context, source scans multiple times, receiver offer linear | P:128/180/368/559; C scans; X duplicate state; D replay exactly bounded. | KHỚP |
| Long-term signing/KEM keys not inputs into Noise; long-term disclosure after session external | P:559 consumes secret/export/prologue; E known PSK inputs, not real memory erasure or leak-event monitor. | LỆCH |

### pairing-offer-signature

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `restriction Equality` :10 | P:379 hash, P:386 transfer, G:92 signature | O and a_phone_cannot_offer_under_another_identity | KHỚP |
| `rule Display_Offer` :13 | P:115/128/160 create/sign/qr | O; D | KHỚP |
| `rule Scan_Offer` :22 | P:368 scan_with; P:379 QR binding, P:392 verify | O real reject/copy accepts; a_phone_cannot_offer_under_another_identity | KHỚP |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Network sees signed offer; attacker can sign self-issued offers; expected independent complete QR hash + transfer trusted local | P:128 signed offer, P:160 qr; O shows valid swapped offer denied. Physical source of expected QR external. | LỆCH |
| Ideal signature/hash, no proof of entropy/cryptographic security | G:92 verify, P:379; existing a_phone_cannot_offer_under_another_identity; O finite. | LỆCH |

### pairing-qr-factor

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `rule Offer` :10 | P:128 with_material; P:160 qr | Q exported-shared threat partition only; no KEM raw disclosure events | LỆCH |
| `rule Encapsulate` :20 | P:412 send_export; P:559 handshake | Q actual shared secret assumption, no component extraction | LỆCH |
| `rule Decapsulate` :30 | P:559 handshake HKDF salt + Snow; P:180 respond | Q wrong QR denied, omitted-salt copy succeeds; D honest; local gate only | KHỚP |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Both KEM private components exposed before encapsulation; QR remains private to intended devices | Q represents attacker knowing whole exporter shared secret, not raw private components or QR capture resistance. | LỆCH |
| Ideal salted hash; QR entropy and HKDF security external | P:559 actual HKDF salt; Q actual salt vs copy; finite, not secrecy proof. | LỆCH |

### pairing-sas-consent

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `restriction Equality` :13 | P:78 modulo 100_000_000; P:461 commit | D actual equality finite; collisions not injective symbolic equality | LỆCH |
| `rule Offer` :16 | P:115/160 create/qr | D; S copied QR | KHỚP |
| `rule Selected_Source_First` :25 | P:368 scan | D; C | KHỚP |
| `rule Other_Device_First` :31 | P:368 scan with copied QR | S actual independent first | KHỚP |
| `rule Destination_Show` :37 | P:180/239 respond/code | D; S | KHỚP |
| `rule Source_Show` :46 | P:447/466 read_reply/code | D; C | KHỚP |
| `rule Compare_Actual_Screens` :53 | Caller premise; P:509 + P:333 doc, no internal token | D simulates actual screens; S direct API accepts other source without comparison | LỆCH |
| `rule Send_Selected` :58 | P:509 send checks destination account/expiry, not SAS token | D caller-gated; S omitted actual comparison reaches core | LỆCH |
| `rule Send_Other` :63 | P:509 send from other verified device | S receives other actual source; not endorsement of UI bypass | KHỚP |
| `rule Receive_Unconfirmed` :68 | P:262 receive, P:312 UnconfirmedTransfer | S; F; D | KHỚP |
| `rule Confirm_After_Comparison` :73 | P:333 confirm account, expiry; no internal comparison token | S shows exact gap; X linearity, DL deadline | LỆCH |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| First/channel authentication assumed from honest PSK Noise; copied QR can initiate as other verified device | P:180/368; S copied QR proven, D cross-session network blocked. | KHỚP |
| User physically compares selected old screen and actual new screen; other screen cannot substitute | External caller: P:509 send / P:333 confirm documentation; S accepts other verified source when premise omitted. No app gate in this crate. | LỆCH |
| SAS ideal symbolic hash, real 8 decimal digits; collision/grinding probability not formal | P:78 ConfirmationCode::new; C precommit, the_code_depends_on_every_input; model equality vs 10^8 code space. | LỆCH |
| Linear per-session capability, no global persistence/restart-before-SAS proof | P:180/447/509/262/333 self move; X and D; after process restart no caller registry tested. | LỆCH |

### pairing-sas-precommit

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `restriction Equality` :11 | P:461 hash(COMMIT_LABEL,nonce) equality | C actual vs copy | KHỚP |
| `rule Commit_Offer` :14 | P:128 with_material, commit field | C | KHỚP |
| `rule Source_First` :19 | P:368 scan, first stored P:436 | C two distinct firsts; D | KHỚP |
| `rule Open_Reply` :24 | P:447 read_reply, P:461 commit | C wrong opening denied and copy accepts | KHỚP |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Adversarial destination chooses commitment and reply; multiple independent legitimate scans | P:128 with_material, P:368 scan; C two independently fresh DVP1 with same signed commitment. | KHỚP |
| First fixed before nonce opening; model hash ideal, no numerical SAS probability | P:78/447/461; C actual commit check; first owned by SourcePairing, no proof of hash collision resistance. | LỆCH |

### modular-epoch-advance

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `restriction Equality` :9 | G:259 header.scope == expected_scope | G old scope/epoch denied; skip Scope copy accepts | KHỚP |
| `rule Start` :12 | G:200 accepts ContainerKey(scope), no authoritative history | No Space epoch lifecycle integration | CHƯA CÓ MÃ |
| `rule Advance` :16 | SRot:61 rotate personal Vault; G:245 caller passes epoch | rotation_has_new_credentials_ids_and_rejects_mixed_ciphertext_and_old_backup; not Space history | LỆCH |
| `rule Gate` :20 | G:245/259 accept_grant exact scope | G scope and epoch replay cases; independent floor only | KHỚP |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Arbitrary fresh epoch advances for one scope, previous published epoch replay possible; no freshness origin check | G:245 scope supplied by caller; SRot:61 rotates personal Vault, not authoritative Space history. G tests stale epoch only. | LỆCH |
| Observe chooses one gate; erased other stutters do not impose quota | Symbolic abstraction, no runtime one-observation token; no proof of unbounded history. | LỆCH |

### modular-epoch-revoke

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `restriction Equality` :9 | G:259 checks ID, not active/revoked status | No direct local active guard | CHƯA CÓ MÃ |
| `rule Start` :12 | B:3165 trust_state; G:245 not connected | No grant authority integration | CHƯA CÓ MÃ |
| `rule Revoke` :15 | B:4165 revoke_device; G:200 not connected | No real cryptographic grant revocation hook | CHƯA CÓ MÃ |
| `rule Gate` :19 | G:200 grant takes chosen public recipient, G:245 has no active field | GR demonstrates issuing to former succeeds if caller chooses them; no false claim of revocation enforcement | LỆCH |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| One observed (scope,device), active then revoked, no ID re-add; independent exact-identity authority | B:3165/4165 trust and revoke, actual grant accepts externally provided key without device status. No proof of fresh re-add nor adapter. | CHƯA CÓ MÃ |
| Observe selects one gate, other stutters erased, no protocol quota | No runtime observable token; grant caller policy missing. | LỆCH |

### modular-epoch

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `restriction Equality` :7 | G:259 scope/device equality, membership < minimum | G demonstrates higher version allowed; active missing | LỆCH |
| `rule Snapshot_Active` :10 | B:3165 trust_state domain, no input to G:245 | No active snapshot integrated into actual grant API | CHƯA CÓ MÃ |
| `rule Snapshot_Revoked` :14 | B:4165 revoke_device domain, no input to G:245 | No revoked snapshot integrated into actual grant API | CHƯA CÓ MÃ |
| `rule Grant_Gate` :20 | G:200 grant / 245 accept_grant | G/GI exact scope/device and lower membership deny; active and exact membership missing/different | LỆCH |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Public arbitrary local request, independent current snapshot origin/freshness not proven | G:245 expects scope and floor, caller supplies verified granter. No integrated authoritative Space grant gate; B:trust/revoke not linked. | LỆCH |
| Exact domain-separated scope/epoch/member/device equality; active/revoked is independent fact | G:259 compares Scope/device/fingerprint; membership is floor (not equality); no active bit. | LỆCH |
| One observed invocation, no history/cryptographic origin/secrecy claim | G:245 local primitive, G/GI synthetic tests; no proof of caller composition. | LỆCH |

### modular-fork-gate

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `restriction Equality` :9 | RV:850 classify_pair, 806 provenance | q_provenance_signature_scope_and_key_history model only | CHƯA CÓ MÃ |
| `restriction Inequality` :11 | RV:850 content vs digest, model only | q_reconciliation_receipt_pair_approval_bound; no runtime receipt fork | CHƯA CÓ MÃ |
| `rule Receipt_Verified` :14 | RV:755 raw_verify | q_provenance_signature_scope_and_key_history model only | CHƯA CÓ MÃ |
| `rule Proposal_Verified` :18 | M:182 SignedHead::verify exists, no runtime receipt-vs-proposal reporting tag | server_cannot_roll_back_fork_or_skip adjacent only | CHƯA CÓ MÃ |
| `rule Unverified_Input` :22 | RV:755 raw_verify rejects; no runtime status registry | q_provenance_signature_scope_and_key_history model only | CHƯA CÓ MÃ |
| `rule Context` :26 | RV:806 provenance expected chain, no live context issuer | q_bootstrap_scope_and_signed_shape model only | CHƯA CÓ MÃ |
| `rule Report_Conflict` :29 | RV:850 classify_pair; M:251 returns Forked but no durable receipt freeze | q_reconciliation_explicit_read_only_and_hold model only | CHƯA CÓ MÃ |
| `rule Same_Content` :44 | RV:850 IssuanceMismatch, model only | q_middle_issuance_mismatch_holds_even_previously_minted_base | CHƯA CÓ MÃ |
| `rule Proposal_Report` :48 | M:182 signed proposal exists; no receipt proposal report | No runtime report classifier | CHƯA CÓ MÃ |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Ideal receipt/proposal provenance tag set by producer, not network; arbitrary verified equivocation possible | RV:850 classify_pair and M:251 Manifest anchor distinguish forks; no runtime typed server receipt monitor. | CHƯA CÓ MÃ |
| Independently authorized historical scope/sequence/key for both, different content vs issuance metadata | RV:755/806/850 model; source scope+key context not live registry. | CHƯA CÓ MÃ |

### modular-fork-lifecycle

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `rule Start` :9 | S:512 create, S:132 LockedVault::open | files_come_back_after_reopening_by_every_way_in; no global fork Active token | LỆCH |
| `rule Independent_Anchor` :13 | S:915 ready / 944 prepare / 953 settle; S:1176 restore_preflight | without_an_anchor_the_vault_is_read_only; a_restore_rejects_a_changed_marker_before_publication; local Store only | KHỚP |
| `rule Freeze` :16 | RV:850 classify_pair; 1864 reconciliation test-only; M:251 Forked | No actual receipt freeze transition | CHƯA CÓ MÃ |
| `rule Commit` :19 | S:1004 commit checks signer and anchor; no server receipt Frozen state | without_an_anchor_the_vault_is_read_only; no post-fork receipt test | LỆCH |
| `rule Observe` :23 | No receipt observation gate in runtime; RV:1821 advance test-only | No post-fork observe control | CHƯA CÓ MÃ |
| `rule Destroy` :27 | S:695 remove requires ready and settled; S:915 ready | without_an_anchor_the_vault_is_read_only; no persisted receipt freeze guard | LỆCH |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Freeze unconditionally at any instant, stronger than valid conflict report; no recovery/emergency/liveness/persistence claim | No runtime persisted fork freeze; RV local model hold and Store guard not linked. | CHƯA CÓ MÃ |
| One observation token selects ordinary action, stutters erase without affecting authority or anchor | No actual observation token; independent anchor Store guard exists only for local vault. | LỆCH |

### modular-grant-origin

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `restriction Equality` :10 | G:259 header.granter/device and G:270 verify signature | GI issuer alias and signature variants | KHỚP |
| `rule Owner` :13 | G:127 DeviceIdentity::generate; G:187 sign | GI; public_keys_round_trip_and_reject_weak_points | KHỚP |
| `rule Recipient` :16 | G:127/343 key generation; G:62 parse | a_member_receives_exactly_the_granted_key; GI | KHỚP |
| `rule Issue` :20 | G:200 grant HPKE + signature | G/GI actual grant; eligibility not tested here | KHỚP |
| `rule Accept` :29 | G:245 accept_grant origin/scope/device checks + HPKE | GI exact issuer/signature copy | KHỚP |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Issuer chosen-message oracle stronger than real honest issuer; keys reused across scopes/versions | G:200 grant signs exact encoded header+ciphertext; GI actual synthetic issuer variants. | LỆCH |
| Current snapshot and identity independent from caller; no secrecy claim | G:245 granter param; no proof of caller registry. | LỆCH |

### modular-grant-secrecy

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `rule Setup` :11 | K:92 ContainerKey::generate; G:127 devices | GR creates old key/DEK + former; no actual membership lifecycle | LỆCH |
| `rule Rotate` :16 | F:388 create generates DEK; SRot:61 rotate personal Vault | GR reused material copy; rotation_has_new_credentials_ids_and_rejects_mixed_ciphertext_and_old_backup; not authoritative Space workflow | LỆCH |
| `rule Grant` :23 | G:200 grant recipient from caller | GR actual former chosen by wrong caller succeeds; no revocation distribution gate | LỆCH |
| `rule Receive` :27 | G:245 accept_grant; K:123 unwrap_file_key; F:579 open | GR actual key/DEK/data correct vs wrong/old material; finite primitive only | KHỚP |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Former retains old raw keys, honest remaining device key not leaked, fresh post-revoke material arbitrarily often | GR real old raw material and fresh positive control; no actual revoke→rotate→distribute orchestration. | LỆCH |
| Ideal wrap/encryption only, no signature/authorization/secrecy after compromise proof | G:200/245 HPKE, K:117 wrap, F:388 create; GR finite not computational proof. | LỆCH |

### modular-pair-gate

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `restriction Equality` :7 | P:292 transfer/session/destination; T:89 scope; P:333 account | F/T exact local; selected source and comparison external | LỆCH |
| `rule Pending` :10 | P:262/312 unconfirmed, no independent compared snapshot | D and S caller state; no runtime comparison bit | LỆCH |
| `rule Compared` :14 | P:333/509 require documented caller action | D simulated actual screens; S shows omitted premise accepts | LỆCH |
| `rule Gate` :18 | P:262 receive; P:333 confirm; T:89 Terms | F exact transfer/session/dest, T scope; S no exact selected source/UI token | LỆCH |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Arbitrary wire fields, trusted UI comparison flag and exact context from independent snapshot | P:262 receive verifies context; P:333/509 no UI token; S external premise. | LỆCH |
| No origin/secrecy claim; separate temporal lifecycle model | F actual signed/context test, D actual network; composition not proved. | LỆCH |

### modular-pair-lifecycle

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `rule Setup` :7 | P:115 create/368 scan | D | KHỚP |
| `rule Compare` :10 | P:333/509 caller premise | D simulated UI; S no comparison token | LỆCH |
| `rule Expire` :13 | P:180/262/333/447/509 now >= expires_at | DL; an_offer_expires_on_both_phones | KHỚP |
| `rule Send` :16 | P:509 send consumes and checks expiry/account, not UI permit | D; S | LỆCH |
| `rule Accept` :20 | P:262 receive + P:333 confirm consume and verify account/expiry | D/X/DL actual once/deadline; S no UI token, sent-capability inferred from authenticated transport not separate flag | LỆCH |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Fresh session has linear capabilities; adversarial message at every enabled gate | P:180/447/509/262/333 owned self; D/X schedules, no durable registry for pre-SAS restart. | LỆCH |
| Compare trusted exact user action; no crypto/auth assumptions in symbolic state gate | P:333/509 documented caller premise; S measured missing API token; D external guard. | LỆCH |
| Expiration uses monotone trusted time | P:180/262/333/447/509 take now; DL verifies boundary; real trusted server clock not implemented in this crate. | LỆCH |

### modular-pair-origin

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `restriction Equality` :9 | P:287 signature verify/G:92 | F skipped signature copy succeeds, actual rejects | KHỚP |
| `rule Setup` :12 | G:127 generate, G:62 from_bytes | public_keys_round_trip_and_reject_weak_points; F | KHỚP |
| `rule Signed` :15 | P:509/596 sign transcript+body | F cross-session; PKEY | KHỚP |
| `rule Accept` :19 | P:262/287 receive verify signature | F signature variant; cryptographic origin only | KHỚP |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Ideal signature origin only, chosen-message oracle stronger than honest source | P:509 signs actual package/terms; G:187 private signer; F test forged signature. Actual KEM/SAS separate. | LỆCH |
| Independent verified source context, no confidentiality claim | P:262 parses and verifies source then P:333 supplied account; S selected source external. | LỆCH |

### modular-pair-secrecy

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `rule Setup` :9 | P:115/368/180/447 pairing + Snow transport | D; E actual handshake | KHỚP |
| `rule Copy_QR` :13 | P:160 qr copy; S QR copied | S actual other first; not proof secret channel | KHỚP |
| `rule Send` :16 | P:509 package key generated, transport sealed | PKEY local copy leaks key; real wrong key denied | KHỚP |
| `rule Receive` :21 | P:262 receives actual Noise final; T:267 open_package | D; PKEY; X linearity | KHỚP |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Ideal channel secret even if QR copied; not proof of Noise/KEM/PSK/SAS composition | P:559 handshake, P:509 transport; Q/E actual negative attempts; full computational secrecy not proven. | LỆCH |
| Fresh package secret, one send/receive; copied QR later separate event | P:509 Secret::generate/262 receive; X linear copies; PKEY wrong key denied; later QR copying is simulated. | LỆCH |

### modular-receipt-gate

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `restriction Equality` :8 | M:571 cfg(test) mod receipt_probe; RV test-only; RV:742/806/1400/1947 | q_every_live_row_axis_and_cas_binding; model only | CHƯA CÓ MÃ |
| `rule Anchored` :11 | RV:1801 checkpoint / 1441 bootstrap; M:403 actual manifest anchor is distinct | q_legacy_continuation_preserves_ordinal_and_reopens_only_after_manifest; model only | CHƯA CÓ MÃ |
| `rule FirstSeen` :17 | RV:1441 bootstrap rejects LegacyUnanchored; M:403 actual FirstSeen unrelated receipt | q_genesis_one_time_legacy_upgrade_is_not_write_base; model only | CHƯA CÓ MÃ |
| `rule Advance_Gate` :23 | RV:1821 advance; 806 provenance; 1400 transition; 1947 write_base | q_every_live_row_axis_and_cas_binding; q_provenance_signature_scope_and_key_history; V0 test chain, not runtime | CHƯA CÓ MÃ |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Trusted independent anchor/live snapshot/key context, all candidate fields arbitrary | RV:742 snapshot_matches / 806 provenance / 1400 transition / 1947 write_base are model only; actual receipt caller absent. | CHƯA CÓ MÃ |
| Opaque compound scope, position, fence exact all axes | RV q_every_live_row_axis_and_cas_binding/q_actor_id_scope_and_snapshot_are_exact; not actual server API. | CHƯA CÓ MÃ |

### modular-receipt-origin

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `restriction Equality` :9 | RV:755/806 raw_verify/provenance | q_provenance_signature_scope_and_key_history test-only | CHƯA CÓ MÃ |
| `rule Server` :12 | No receipt issuer; RV signed_receipt fixture | No production server key or signer | CHƯA CÓ MÃ |
| `rule Scope` :15 | RV ChainIdentity fixture / 806 provenance | q_bootstrap_scope_and_signed_shape model only | CHƯA CÓ MÃ |
| `rule Position` :20 | RV:755 raw_verify; ManifestPosition model | q_each_transition_discriminator_and_signed_scope model only | CHƯA CÓ MÃ |
| `rule Commit` :24 | RV:1400 check_transition models row; no durable receipt-producing DB transaction | No actual commit-before-sign witness | CHƯA CÓ MÃ |
| `rule Sign` :28 | RV signed_receipt and resign_v2 synthetic key | No production signing gate | CHƯA CÓ MÃ |
| `rule Verify` :34 | RV:755 raw_verify, 806 provenance | q_provenance_signature_scope_and_key_history model only | CHƯA CÓ MÃ |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Server signer secret, can commit arbitrary chosen content, commit-before-sign enforced | No issuer runtime; RV: signed_receipt/f fixture signs arbitrary synthetic snapshot; model cannot establish server commit provenance. | CHƯA CÓ MÃ |
| Sequence local to scope, key reuse and independent historical authority | RV:806 provenance / 755 raw_verify; historical authority modeled, no production key registry. | CHƯA CÓ MÃ |

### modular-receipt-replay

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `restriction Equality` :7 | RV:806 provenance spacing | q_legacy_continuation_preserves_ordinal_and_reopens_only_after_manifest model only | CHƯA CÓ MÃ |
| `rule Setup` :10 | RV:1441 bootstrap | q_genesis_one_time_legacy_upgrade_is_not_write_base model only | CHƯA CÓ MÃ |
| `rule Accept` :14 | RV:1821 advance / 806 provenance | q_legacy_continuation_preserves_ordinal_and_reopens_only_after_manifest model only; no live replay/CAS ledger | CHƯA CÓ MÃ |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| All earlier positions available for replay, no authenticity gate; fresh successor per scope without observation bound | RV:806 provenance checked +1, model fixture only; actual receipt ordinal/replay storage absent. | CHƯA CÓ MÃ |

## 3. Inventory toàn bộ control Tamarin đăng ký

96 control đăng ký: 37 pairing + 59 modular; inventory bao phủ cả control chưa chứng minh falsified, không khẳng định 96/96 có trace Tamarin. CHƯA DỰNG: 43, MỘT PHẦN: 17, ĐỐI CHỨNG: 24, LỆCH: 12. Không đếm witness no-trace như attack, không gộp control symbolic thành chứng minh mã. ĐỐI CHỨNG = actual deny vs bản sao guard thiếu đạt hành vi sai (phạm vi ghi trong hàng); MỘT PHẦN = real test có nhưng không dựng exact mutant; LỆCH = real API khác/giả định external; CHƯA DỰNG = không có mã/công cụ quan sát thích hợp. Các mutant Tamarin giữ nguyên; chỉ ánh xạ, không chạy lại prover.

| Model/control → lemma | Test Rust / evidence | Giới hạn / kết quả | Trạng thái |
|---|---|---|---|
| `pairing-hybrid-components/hybrid_disagree` → `hybrid_agreement_reachable` | v2_pairing_conformance_daily; v2_pairing_long_shard_0–3 | HPKE exports only combined X-Wing secret; no isolated component/leak identity or omitted component variant without modifying dependency; ideal witness not executable. | CHƯA DỰNG |
| `pairing-hybrid-components/hybrid_classical_wrong_identity` → `hybrid_classical_leak_reachable` | v2_pairing_conformance_daily; v2_pairing_long_shard_0–3 | HPKE exports only combined X-Wing secret; no isolated component/leak identity or omitted component variant without modifying dependency; ideal witness not executable. | CHƯA DỰNG |
| `pairing-hybrid-components/hybrid_pq_wrong_identity` → `hybrid_pq_leak_reachable` | v2_pairing_conformance_daily; v2_pairing_long_shard_0–3 | HPKE exports only combined X-Wing secret; no isolated component/leak identity or omitted component variant without modifying dependency; ideal witness not executable. | CHƯA DỰNG |
| `pairing-hybrid-components/hybrid_omit_classical` → `hybrid_one_component_secrecy` | v2_pairing_conformance_daily; v2_pairing_long_shard_0–3 | HPKE exports only combined X-Wing secret; no isolated component/leak identity or omitted component variant without modifying dependency; ideal witness not executable. | CHƯA DỰNG |
| `pairing-hybrid-components/hybrid_omit_pq` → `hybrid_one_component_secrecy` | v2_pairing_conformance_daily; v2_pairing_long_shard_0–3 | HPKE exports only combined X-Wing secret; no isolated component/leak identity or omitted component variant without modifying dependency; ideal witness not executable. | CHƯA DỰNG |
| `pairing-hybrid-key-leak/hybrid_private_disagree` → `hybrid_private_agreement_reachable` | v2_pairing_conformance_daily; v2_pairing_long_shard_0–3 | HPKE exports only combined X-Wing secret; no isolated component/leak identity or omitted component variant without modifying dependency; ideal witness not executable. | CHƯA DỰNG |
| `pairing-hybrid-key-leak/hybrid_private_classical_wrong_identity` → `hybrid_classical_private_leak_reachable` | v2_pairing_conformance_daily; v2_pairing_long_shard_0–3 | HPKE exports only combined X-Wing secret; no isolated component/leak identity or omitted component variant without modifying dependency; ideal witness not executable. | CHƯA DỰNG |
| `pairing-hybrid-key-leak/hybrid_private_pq_wrong_identity` → `hybrid_pq_private_leak_reachable` | v2_pairing_conformance_daily; v2_pairing_long_shard_0–3 | HPKE exports only combined X-Wing secret; no isolated component/leak identity or omitted component variant without modifying dependency; ideal witness not executable. | CHƯA DỰNG |
| `pairing-hybrid-key-leak/hybrid_private_omit_classical` → `hybrid_one_private_component_secrecy` | v2_pairing_conformance_daily; v2_pairing_long_shard_0–3 | HPKE exports only combined X-Wing secret; no isolated component/leak identity or omitted component variant without modifying dependency; ideal witness not executable. | CHƯA DỰNG |
| `pairing-hybrid-key-leak/hybrid_private_omit_pq` → `hybrid_one_private_component_secrecy` | v2_pairing_conformance_daily; v2_pairing_long_shard_0–3 | HPKE exports only combined X-Wing secret; no isolated component/leak identity or omitted component variant without modifying dependency; ideal witness not executable. | CHƯA DỰNG |
| `pairing-qr-factor/qr_factor_disagree` → `qr_factor_agreement_reachable` | v2_qr_factor_real_and_copy | Wrong salt/context denies actual Noise; no exact symbolic domain-separator mutant of internal hybrid exporter. | MỘT PHẦN |
| `pairing-qr-factor/qr_factor_salt_omitted` → `qr_factor_secrecy` | v2_qr_factor_real_and_copy | Actual known exporter + wrong QR fails; test-copy HKDF removes QR salt and genuine Snow accepts. | ĐỐI CHỨNG |
| `pairing-noise-psk/noise_wrong_split_key` → `noise_honest_complete` | v2_pairing_conformance_daily; v2_pairing_long_shard_0–3; v2_late_psk_and_retained_responder_ephemeral | Actual altered/mixed DVP1/DVP2 and wrong ephemeral deny; cannot omit internal Snow AEAD/DH/split without changing dependency. No exact symbolic mutant lift. | MỘT PHẦN |
| `pairing-noise-psk/noise_first_tag_ignored` → `noise_dest_authenticates_initiator` | v2_pairing_conformance_daily; v2_pairing_long_shard_0–3; v2_late_psk_and_retained_responder_ephemeral | Actual altered/mixed DVP1/DVP2 and wrong ephemeral deny; cannot omit internal Snow AEAD/DH/split without changing dependency. No exact symbolic mutant lift. | MỘT PHẦN |
| `pairing-noise-psk/noise_reply_plain` → `noise_initiator_authenticates_dest` | v2_pairing_conformance_daily; v2_pairing_long_shard_0–3; v2_late_psk_and_retained_responder_ephemeral | Actual altered/mixed DVP1/DVP2 and wrong ephemeral deny; cannot omit internal Snow AEAD/DH/split without changing dependency. No exact symbolic mutant lift. | MỘT PHẦN |
| `pairing-noise-psk/noise_public_key_derivation` → `noise_session_secret` | v2_pairing_conformance_daily; v2_pairing_long_shard_0–3; v2_late_psk_and_retained_responder_ephemeral | Actual altered/mixed DVP1/DVP2 and wrong ephemeral deny; cannot omit internal Snow AEAD/DH/split without changing dependency. No exact symbolic mutant lift. | MỘT PHẦN |
| `pairing-noise-psk/noise_wrong_late_leak_identity` → `noise_late_lt_reachable` | v2_late_psk_and_retained_responder_ephemeral | No runtime leak identity event or key disclosure tracker; witness bookkeeping does not have code counterpart. | CHƯA DỰNG |
| `pairing-noise-psk/noise_session_retained_with_identity` → `noise_late_lt_secrecy` | v2_late_psk_and_retained_responder_ephemeral; v2_package_key_transport_real_and_leaking_copy | Retained responder state/explicit package material opens; no actual late identity-memory leak of raw transport key; not same mutant. | MỘT PHẦN |
| `pairing-noise-psk/noise_offer_cached_replay` → `noise_receiver_once` | v2_pairing_conformance_daily; v2_pairing_long_shard_0–3; v2_replay_with_broken_linear_state_copy | Actual linear offer/source consumed; duplicated private test state yields two successful responses/completions. Cache semantics not a production claim. | ĐỐI CHỨNG |
| `pairing-noise-psk/noise_pending_cached_replay` → `noise_initiator_once` | v2_pairing_conformance_daily; v2_pairing_long_shard_0–3; v2_replay_with_broken_linear_state_copy | Actual linear offer/source consumed; duplicated private test state yields two successful responses/completions. Cache semantics not a production claim. | ĐỐI CHỨNG |
| `pairing-noise-late-psk/late_psk_wrong_disclosure_identity` → `late_psk_joint_disclosure_reachable` | v2_late_psk_and_retained_responder_ephemeral | No late disclosure identity event; only modeled leak inputs. | CHƯA DỰNG |
| `pairing-noise-late-psk/late_psk_omit_ee` → `late_psk_ee_secrecy` | v2_late_psk_and_retained_responder_ephemeral | Actual different ephemeral fails with same known PSK. Snow DH omission not available. | MỘT PHẦN |
| `pairing-noise-late-psk/late_psk_ephemeral_retained` → `late_psk_ee_secrecy` | v2_late_psk_and_retained_responder_ephemeral | Actual retained RESPONDER ephemeral recovers transport, symbolic control specifically initiator; no raw Snow split export. | MỘT PHẦN |
| `pairing-sas-consent/sas_different_display` → `sas_honest_reachable` | v2_pairing_conformance_daily; v2_pairing_long_shard_0–3; v2_copied_qr_external_consent_boundary | Different/mixed displays and cross-session packets denied by actual runner; witness wrong symbolic constructor/channel no exact code copy. | MỘT PHẦN |
| `pairing-sas-consent/sas_wrong_other_channel` → `sas_copied_qr_unconfirmed_reachable` | v2_pairing_conformance_daily; v2_pairing_long_shard_0–3; v2_copied_qr_external_consent_boundary | Different/mixed displays and cross-session packets denied by actual runner; witness wrong symbolic constructor/channel no exact code copy. | MỘT PHẦN |
| `pairing-sas-consent/sas_no_comparison_identity` → `sas_selected_source_auth` | v2_copied_qr_external_consent_boundary | Comparison external user premise; omitting caller gate makes genuine core send/confirm accept other verified device. No internal guard to remove. | LỆCH |
| `pairing-sas-consent/sas_send_without_comparison` → `sas_source_consent_before_send` | v2_copied_qr_external_consent_boundary | Comparison external user premise; omitting caller gate makes genuine core send/confirm accept other verified device. No internal guard to remove. | LỆCH |
| `pairing-sas-consent/sas_no_comparison_consent` → `sas_destination_consent_before_accept` | v2_copied_qr_external_consent_boundary | Comparison external user premise; omitting caller gate makes genuine core send/confirm accept other verified device. No internal guard to remove. | LỆCH |
| `pairing-sas-consent/sas_confirm_reused` → `sas_accept_once` | v2_pairing_conformance_daily; v2_pairing_long_shard_0–3; v2_replay_with_broken_linear_state_copy | One actual typed state consumed; broken duplicate private destination accepts final and confirm twice. | ĐỐI CHỨNG |
| `pairing-sas-precommit/precommit_wrong_open` → `precommit_two_scans` | v2_precommit_open_real_and_copy; v2_precommit_two_independent_scans | Actual wrong opening rejected and two honest scans accepted. Symbolic double-hash breaking witness not exact production mutant. | MỘT PHẦN |
| `pairing-sas-precommit/precommit_open_ignored` → `precommit_one_nonce_for_offer` | v2_precommit_open_real_and_copy; v2_precommit_two_independent_scans | Actual wrong nonce rejected; copied read_reply without comparison accepts genuine reply. | ĐỐI CHỨNG |
| `pairing-sas-precommit/precommit_first_bypassed` → `precommit_order_before_open` | v2_pairing_conformance_daily; v2_pairing_long_shard_0–3; v2_precommit_open_real_and_copy; v2_precommit_two_independent_scans | Missing first/source capability denies; no API to construct read_reply without initialization; no exact code copy of bypassed Noise temporal state. | MỘT PHẦN |
| `pairing-offer-signature/offer_wrong_hash` → `offer_honest_reachable` | v2_offer_qr_binding_real_and_copy | Wrong expected hash and valid swapped offer deny; witness mutant double-hash not exact removal. | MỘT PHẦN |
| `pairing-offer-signature/offer_qr_unbound` → `offer_scanned_actual_destination` | v2_offer_qr_binding_real_and_copy | Actual QR hash denial, copied scan accepts signed substitute with copied QR secret. | ĐỐI CHỨNG |
| `pairing-final-signature/final_terms_wrong` → `final_signature_reachable` | v2_final_context_and_origin_real_and_copies | Wrong actual terms/session denied. Symbolic wrong tuple witness not exact guard-removal mutant. | MỘT PHẦN |
| `pairing-final-signature/final_cross_session` → `final_signature_transcript_authentication` | v2_final_context_and_origin_real_and_copies | Copied sender/verifier omit transcript signature binding and Terms.session check; actual authentic transport denies, copy accepts. | ĐỐI CHỨNG |
| `pairing-final-signature/final_receive_reused` → `final_signature_receive_once` | v2_pairing_conformance_daily; v2_pairing_long_shard_0–3; v2_replay_with_broken_linear_state_copy | Actual linear receive; broken private-state copy receives and confirms identical final twice. | ĐỐI CHỨNG |
| `modular-epoch/active_ignored` → `gate_active` | v2_grant_fresh_material_and_wrong_recipient_control | Grant primitive has no active input; wrong caller can issue to former. Cannot claim actual blocks revocation. | LỆCH |
| `modular-epoch/scope_ignored` → `gate_scope` | v2_grant_gates_real_and_copies | Actual exact Scope incl epoch rejects mismatch; copied check omission accepts old key. | ĐỐI CHỨNG |
| `modular-epoch/epoch_ignored` → `gate_epoch` | v2_grant_gates_real_and_copies | Actual exact Scope incl epoch rejects mismatch; copied check omission accepts old key. | ĐỐI CHỨNG |
| `modular-epoch/membership_ignored` → `gate_membership` | v2_grant_gates_real_and_copies | Below-floor rejected vs copy accepts; above-floor accepted by actual contract, while symbolic equality denies. | LỆCH |
| `modular-epoch/device_ignored` → `gate_device` | v2_grant_origin_and_device_real_and_copies | Exact recipient ID/fingerprint jointly omitted in copy; same raw private material under different ID opens; actual denies. | ĐỐI CHỨNG |
| `modular-epoch-revoke/revoked_gate` → `no_gate_after_device_revoke` | v2_grant_fresh_material_and_wrong_recipient_control | No linked issue/accept revocation gate; real former recipient succeeds with wrong caller selection. | LỆCH |
| `modular-epoch-advance/stale_epoch` → `no_gate_at_old_epoch` | v2_grant_gates_real_and_copies | Actual old scope/epoch rejected vs copied Scope guard; independent epoch source external, history not proven. | ĐỐI CHỨNG |
| `modular-pair-gate/compare_ignored` → `pair_compared` | v2_copied_qr_external_consent_boundary | Selected source and actual screen comparison supplied by caller; core confirms another verified source if caller omits them. | LỆCH |
| `modular-pair-gate/session_ignored` → `pair_session` | v2_final_context_and_origin_real_and_copies | Actual receive context mismatch; individual copied transfer/session/destination checks accept authentic wrong-context final. | ĐỐI CHỨNG |
| `modular-pair-gate/source_ignored` → `pair_source` | v2_copied_qr_external_consent_boundary | Selected source and actual screen comparison supplied by caller; core confirms another verified source if caller omits them. | LỆCH |
| `modular-pair-gate/dest_ignored` → `pair_dest` | v2_final_context_and_origin_real_and_copies | Actual receive context mismatch; individual copied transfer/session/destination checks accept authentic wrong-context final. | ĐỐI CHỨNG |
| `modular-pair-gate/transcript_ignored` → `pair_transcript` | v2_final_context_and_origin_real_and_copies | Actual receive context mismatch; individual copied transfer/session/destination checks accept authentic wrong-context final. | ĐỐI CHỨNG |
| `modular-pair-gate/scope_ignored` → `pair_scope` | v2_terms_scope_real_and_copy | Actual Terms parser rejects Space, copied parser accepts; other Vault checks remain; parser-level counterpart only. | ĐỐI CHỨNG |
| `modular-pair-lifecycle/comparison_bypassed` → `pair_compare_precedes_send` | v2_copied_qr_external_consent_boundary | Actual send has no internal consent token; UI gate omitted permits actual send. | LỆCH |
| `modular-pair-lifecycle/send_bypassed` → `pair_sent_precedes_accept` | v2_pairing_conformance_daily; v2_pairing_long_shard_0–3 | Missing sent packet/transport denies actual receive. No independent SentCapability field to omit without fabricating valid ciphertext. | MỘT PHẦN |
| `modular-pair-lifecycle/session_reusable` → `pair_accept_once` | v2_pairing_conformance_daily; v2_pairing_long_shard_0–3; v2_replay_with_broken_linear_state_copy | Real typed consumption denies replay, copy duplicated private state accepts twice. | ĐỐI CHỨNG |
| `modular-pair-lifecycle/deadline_ignored` → `pair_expiry_blocks_accept` | v2_deadline_real_and_copy | Actual deadline fail at equality; confirm copy without expiry check accepts. | ĐỐI CHỨNG |
| `modular-pair-origin/signature_ignored` → `pair_terms_origin` | v2_final_context_and_origin_real_and_copies | Wrong signing key authentic transport denied by real verification, copy accepts claimed source. | ĐỐI CHỨNG |
| `modular-pair-secrecy/channel_exposed` → `pair_package_secret` | v2_late_psk_and_retained_responder_ephemeral; v2_replay_with_broken_linear_state_copy | Retained real responder/private state can recover transport; no raw channel secret export or exact ideal channel leak copy. | MỘT PHẦN |
| `modular-pair-secrecy/package_plaintext` → `pair_package_secret` | v2_package_key_transport_real_and_leaking_copy | Copied real send exposes package key; actual package decrypts from leaked key, unrelated raw key denied. No proof of absence of other channel leaks. | ĐỐI CHỨNG |
| `modular-receipt-gate/anchor_ignored` → `receipt_anchor` | RV q_* / r_* / u_*; V0 receipt tests (model-only) | Server receipt verifier/issuer/fork reporter are cfg(test) only; no runtime code to copy. Existing model mutant results do not satisfy actual-code conformance. | CHƯA DỰNG |
| `modular-receipt-gate/scope_ignored` → `receipt_scope` | RV q_* / r_* / u_*; V0 receipt tests (model-only) | Server receipt verifier/issuer/fork reporter are cfg(test) only; no runtime code to copy. Existing model mutant results do not satisfy actual-code conformance. | CHƯA DỰNG |
| `modular-receipt-gate/sequence_ignored` → `receipt_sequence` | RV q_* / r_* / u_*; V0 receipt tests (model-only) | Server receipt verifier/issuer/fork reporter are cfg(test) only; no runtime code to copy. Existing model mutant results do not satisfy actual-code conformance. | CHƯA DỰNG |
| `modular-receipt-gate/content_link_ignored` → `receipt_content_link` | RV q_* / r_* / u_*; V0 receipt tests (model-only) | Server receipt verifier/issuer/fork reporter are cfg(test) only; no runtime code to copy. Existing model mutant results do not satisfy actual-code conformance. | CHƯA DỰNG |
| `modular-receipt-gate/receipt_link_ignored` → `receipt_issuance_link` | RV q_* / r_* / u_*; V0 receipt tests (model-only) | Server receipt verifier/issuer/fork reporter are cfg(test) only; no runtime code to copy. Existing model mutant results do not satisfy actual-code conformance. | CHƯA DỰNG |
| `modular-receipt-gate/position_ignored` → `receipt_position` | RV q_* / r_* / u_*; V0 receipt tests (model-only) | Server receipt verifier/issuer/fork reporter are cfg(test) only; no runtime code to copy. Existing model mutant results do not satisfy actual-code conformance. | CHƯA DỰNG |
| `modular-receipt-gate/fence_ignored` → `receipt_fence` | RV q_* / r_* / u_*; V0 receipt tests (model-only) | Server receipt verifier/issuer/fork reporter are cfg(test) only; no runtime code to copy. Existing model mutant results do not satisfy actual-code conformance. | CHƯA DỰNG |
| `modular-receipt-gate/content_ignored` → `receipt_content` | RV q_* / r_* / u_*; V0 receipt tests (model-only) | Server receipt verifier/issuer/fork reporter are cfg(test) only; no runtime code to copy. Existing model mutant results do not satisfy actual-code conformance. | CHƯA DỰNG |
| `modular-receipt-gate/key_ignored` → `receipt_key` | RV q_* / r_* / u_*; V0 receipt tests (model-only) | Server receipt verifier/issuer/fork reporter are cfg(test) only; no runtime code to copy. Existing model mutant results do not satisfy actual-code conformance. | CHƯA DỰNG |
| `modular-receipt-replay/next_ignored` → `receipt_sequence_once` | RV q_* / r_* / u_*; V0 receipt tests (model-only) | Server receipt verifier/issuer/fork reporter are cfg(test) only; no runtime code to copy. Existing model mutant results do not satisfy actual-code conformance. | CHƯA DỰNG |
| `modular-receipt-origin/scope_ignored` → `receipt_origin` | RV q_* / r_* / u_*; V0 receipt tests (model-only) | Server receipt verifier/issuer/fork reporter are cfg(test) only; no runtime code to copy. Existing model mutant results do not satisfy actual-code conformance. | CHƯA DỰNG |
| `modular-receipt-origin/sequence_ignored` → `receipt_origin` | RV q_* / r_* / u_*; V0 receipt tests (model-only) | Server receipt verifier/issuer/fork reporter are cfg(test) only; no runtime code to copy. Existing model mutant results do not satisfy actual-code conformance. | CHƯA DỰNG |
| `modular-receipt-origin/key_ignored` → `receipt_origin` | RV q_* / r_* / u_*; V0 receipt tests (model-only) | Server receipt verifier/issuer/fork reporter are cfg(test) only; no runtime code to copy. Existing model mutant results do not satisfy actual-code conformance. | CHƯA DỰNG |
| `modular-receipt-origin/signature_ignored` → `receipt_origin` | RV q_* / r_* / u_*; V0 receipt tests (model-only) | Server receipt verifier/issuer/fork reporter are cfg(test) only; no runtime code to copy. Existing model mutant results do not satisfy actual-code conformance. | CHƯA DỰNG |
| `modular-receipt-origin/commit_bypassed` → `receipt_origin` | RV q_* / r_* / u_*; V0 receipt tests (model-only) | Server receipt verifier/issuer/fork reporter are cfg(test) only; no runtime code to copy. Existing model mutant results do not satisfy actual-code conformance. | CHƯA DỰNG |
| `modular-fork-gate/receipt_a_ignored` → `fork_receipt_a` | RV q_* / r_* / u_*; V0 receipt tests (model-only) | Server receipt verifier/issuer/fork reporter are cfg(test) only; no runtime code to copy. Existing model mutant results do not satisfy actual-code conformance. | CHƯA DỰNG |
| `modular-fork-gate/receipt_b_ignored` → `fork_receipt_b` | RV q_* / r_* / u_*; V0 receipt tests (model-only) | Server receipt verifier/issuer/fork reporter are cfg(test) only; no runtime code to copy. Existing model mutant results do not satisfy actual-code conformance. | CHƯA DỰNG |
| `modular-fork-gate/scope_a_ignored` → `fork_scope_a` | RV q_* / r_* / u_*; V0 receipt tests (model-only) | Server receipt verifier/issuer/fork reporter are cfg(test) only; no runtime code to copy. Existing model mutant results do not satisfy actual-code conformance. | CHƯA DỰNG |
| `modular-fork-gate/scope_b_ignored` → `fork_scope_b` | RV q_* / r_* / u_*; V0 receipt tests (model-only) | Server receipt verifier/issuer/fork reporter are cfg(test) only; no runtime code to copy. Existing model mutant results do not satisfy actual-code conformance. | CHƯA DỰNG |
| `modular-fork-gate/sequence_a_ignored` → `fork_sequence_a` | RV q_* / r_* / u_*; V0 receipt tests (model-only) | Server receipt verifier/issuer/fork reporter are cfg(test) only; no runtime code to copy. Existing model mutant results do not satisfy actual-code conformance. | CHƯA DỰNG |
| `modular-fork-gate/sequence_b_ignored` → `fork_sequence_b` | RV q_* / r_* / u_*; V0 receipt tests (model-only) | Server receipt verifier/issuer/fork reporter are cfg(test) only; no runtime code to copy. Existing model mutant results do not satisfy actual-code conformance. | CHƯA DỰNG |
| `modular-fork-gate/key_a_ignored` → `fork_key_a` | RV q_* / r_* / u_*; V0 receipt tests (model-only) | Server receipt verifier/issuer/fork reporter are cfg(test) only; no runtime code to copy. Existing model mutant results do not satisfy actual-code conformance. | CHƯA DỰNG |
| `modular-fork-gate/key_b_ignored` → `fork_key_b` | RV q_* / r_* / u_*; V0 receipt tests (model-only) | Server receipt verifier/issuer/fork reporter are cfg(test) only; no runtime code to copy. Existing model mutant results do not satisfy actual-code conformance. | CHƯA DỰNG |
| `modular-fork-gate/same_content_freezes` → `fork_different_content` | RV q_* / r_* / u_*; V0 receipt tests (model-only) | Server receipt verifier/issuer/fork reporter are cfg(test) only; no runtime code to copy. Existing model mutant results do not satisfy actual-code conformance. | CHƯA DỰNG |
| `modular-fork-gate/report_not_frozen` → `fork_report_freezes` | RV q_* / r_* / u_*; V0 receipt tests (model-only) | Server receipt verifier/issuer/fork reporter are cfg(test) only; no runtime code to copy. Existing model mutant results do not satisfy actual-code conformance. | CHƯA DỰNG |
| `modular-fork-lifecycle/active_retained_commit` → `fork_no_commit_after` | RV test-only, adjacent local Store tests | No runtime persisted receipt-fork freeze/commit/observe/destroy gate. Cannot remove absent guard. | CHƯA DỰNG |
| `modular-fork-lifecycle/active_retained_observe` → `fork_no_observe_after` | RV test-only, adjacent local Store tests | No runtime persisted receipt-fork freeze/commit/observe/destroy gate. Cannot remove absent guard. | CHƯA DỰNG |
| `modular-fork-lifecycle/active_retained_destroy` → `fork_no_destroy_after` | RV test-only, adjacent local Store tests | No runtime persisted receipt-fork freeze/commit/observe/destroy gate. Cannot remove absent guard. | CHƯA DỰNG |
| `modular-fork-lifecycle/commit_bypasses_active` → `fork_no_commit_after` | RV test-only, adjacent local Store tests | No runtime persisted receipt-fork freeze/commit/observe/destroy gate. Cannot remove absent guard. | CHƯA DỰNG |
| `modular-fork-lifecycle/observe_bypasses_active` → `fork_no_observe_after` | RV test-only, adjacent local Store tests | No runtime persisted receipt-fork freeze/commit/observe/destroy gate. Cannot remove absent guard. | CHƯA DỰNG |
| `modular-fork-lifecycle/destroy_bypasses_active` → `fork_no_destroy_after` | RV test-only, adjacent local Store tests | No runtime persisted receipt-fork freeze/commit/observe/destroy gate. Cannot remove absent guard. | CHƯA DỰNG |
| `modular-fork-lifecycle/anchor_ignored` → `fork_destroy_requires_anchor` | without_an_anchor_the_vault_is_read_only | Actual local Store denies removal without independent anchor; no exact test copy of server fork/destroy authority; not bypassing CAS/production. | MỘT PHẦN |
| `modular-grant-origin/issuer_ignored` → `grant_origin` | v2_grant_origin_and_device_real_and_copies | Same raw signing key with different issuer ID / signature tamper; actual rejects and copy accepts. | ĐỐI CHỨNG |
| `modular-grant-origin/signature_ignored` → `grant_origin` | v2_grant_origin_and_device_real_and_copies | Same raw signing key with different issuer ID / signature tamper; actual rejects and copy accepts. | ĐỐI CHỨNG |
| `modular-grant-secrecy/former_key` → `epoch_key_secret` | v2_grant_fresh_material_and_wrong_recipient_control | Actual grant to correct recipient denies former; wrong caller can issue to former and real key/DEK/data opens. No revocation/rotation adapter gate. | LỆCH |
| `modular-grant-secrecy/former_dek` → `epoch_dek_secret` | v2_grant_fresh_material_and_wrong_recipient_control | Actual grant to correct recipient denies former; wrong caller can issue to former and real key/DEK/data opens. No revocation/rotation adapter gate. | LỆCH |
| `modular-grant-secrecy/former_data` → `epoch_data_secret` | v2_grant_fresh_material_and_wrong_recipient_control | Actual grant to correct recipient denies former; wrong caller can issue to former and real key/DEK/data opens. No revocation/rotation adapter gate. | LỆCH |
| `modular-grant-secrecy/old_key_reused` → `epoch_key_secret` | v2_grant_fresh_material_and_wrong_recipient_control | Fresh real key/DEK blocks old raw material; test-copy reused key/DEK with genuine wrap/encrypt opens. Primitive only; no Space rotation workflow. | ĐỐI CHỨNG |
| `modular-grant-secrecy/old_dek_reused` → `epoch_dek_secret` | v2_grant_fresh_material_and_wrong_recipient_control | Fresh real key/DEK blocks old raw material; test-copy reused key/DEK with genuine wrap/encrypt opens. Primitive only; no Space rotation workflow. | ĐỐI CHỨNG |

## 4. Lệch cần quyết định trước G2

- **Consent**: actual `VerifiedDestination::send` và `UnconfirmedTransfer::confirm` không nhận một permit so màn hình; `v2_copied_qr_external_consent_boundary` tái hiện accept từ verified device khác nếu caller bỏ qua thao tác. Đây là premise đã ghi trong P, không kết luận remote bypass hay UI thực đang thiếu. App/caller phải gắn consent và selected source với đúng session và transcript.
- **Membership**: `DeviceIdentity::accept_grant` dùng minimum version, chấp nhận giá trị cao hơn; model local dùng equality. `grant` không biết trạng thái revoked hoặc current membership. Điều này là boundary yêu cầu adapter authority đã xác thực, không được sửa ở V2. Fixture real chứng minh cấp nhầm former sẽ cho raw key/DEK/data; cần chính sách issuer và key rotation/distribution thực.
- **Receipt/fork**: V0 là test-only prototype, không có signer/verifier/canonical persisted registry hoặc durable freeze trong runtime. Manifest local `Forked` không phải receipt fork classifier và Store local anchor không phải freeze toàn Space. Không thay bằng giả lập rồi đánh KHỚP.
- **Secrecy**: partial X-Wing compromise không có export/trace interface; Noise raw transport derivation không có copy DH/AEAD omission, late responder ephemeral control chỉ đối chứng role đối xứng; không suy từ vài ciphertext thất bại thành computational secrecy hay PFS theorem.
- Bảng trên đối chiếu tại base V0 `5b9654c`. Khi ghép vào main, V1 (ràng buộc transfer ID, PR 130) và W (thời hạn FromJoin) đã có trong cùng cây; bảng chưa được lập lại cho hai phần đó, số dòng tính theo base V0.
