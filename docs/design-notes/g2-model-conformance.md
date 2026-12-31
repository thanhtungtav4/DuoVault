# G2 — V2 model conformance, không phải refinement proof

Base V0 `5b9654c`; oracle tay commit trước runner `47c87a3`, checkpoint `8acf15b`. W `6f892b2` nằm nhánh riêng, không được tự gộp; bảng receipt dưới đây đối chiếu đúng base V0, không claim W đã có ở V2. Tất cả synthetic local. Không sửa công thức Tamarin, không đổi Cargo/runtime/wire, không tick G2. "Mã thật" trong bảng là API Rust chạy thật **của prototype**; `core/vault-crypto/tests/boundary.rs:13` chứng minh crate chưa nối production mobile/backend. Receipt v2 còn là `#[cfg(test)]` bên trong prototype (`manifest.rs:571`). Không ghi KHỚP cho model-only receipt. V7 bổ sung code prototype classifier và SpaceHistory riêng ở mục V7; không đụng wire/G2.

## 1. Phạm vi, cách chạy và giới hạn

- KHỚP = có test thực trên một predicate/edge/local interface đã ghi, trong phạm vi hữu hạn. Không phải tương đương công thức với mọi thực thi. LỆCH = thiếu giả định, predicate khác, hoặc adapter chưa ràng buộc; CHƯA CÓ MÃ = không có implementation tương ứng, dù prototype/model có test.
- Model tiên nghiệm `core/vault-crypto/src/pairing_conformance_model.rs`, runner `pairing_conformance.rs`. Hai DeviceIdentity thật, hai offer/transfer đồng thời, adversarial packet copies; compare outcomes và toàn bộ slot/packet projection từng bước; confirm còn mở package và kiểm receipt đích. Same transfer ID khác transcript cũng thử. Block = không chuyển, attacker giữ bản copy; lặp deliver = replay. Offer/state consumed ngay cả khi nhận sai. Code comparison do harness đọc màn hình mô phỏng, không tuyên bố app enforce consent. V6 tách hai lần confirm_screen. Thiếu token thì runner từ chối tại slot (API không biên dịch nếu thiếu đối số). Sai ngữ cảnh được đưa vào API thật.
- Daily gồm 8 tiền tố chẵn 0–14, từ dài 2 trên SMALL 8 và từng hành động ALPHABET 33, hai lịch thành công kèm replay/block và 32 lịch seeded 24 bước. Lượt chạy 810 lịch có 7.748 bước và 227 lần chấp nhận. V6 thêm v6_pairing_independent_screen_actions với hai chế độ ID.
- Dài gồm 4 tiền tố 0/4/8/10 và mọi từ dài 3 trên LONG 15, tổng 13.500 lịch, 114.750 bước chia 4 shard (11, 11, 9, 11 lần chấp nhận). Phạm vi hữu hạn, không suy ra hành vi UI hay chứng minh refinement.

```sh
cargo test --offline --locked -j 3 -p duovault-vault-crypto --lib v2_pairing_conformance_daily -- --nocapture
cargo test --offline --locked -j 3 -p duovault-vault-crypto --lib v2_pairing_long_shard -- --ignored --test-threads=3 --nocapture
cargo test --offline --locked -j 3 -p duovault-vault-crypto --lib conformance_controls -- --nocapture
```

Đối chứng sao chép tại `pairing_conformance_controls.rs`, `grant_conformance_controls.rs`, `transfer_conformance_controls.rs`; chỉ cfg(test), giữ các phép crypto khác. 14 test thực, nhiều trục trong một test. Có trường hợp không có cổng thật hoặc không thể sửa nội bộ dependency, không dùng stub để tuyên bố proof.

## V7 — prototype classifier + Space history marker (chưa chốt receipt wire)

- Oracle riêng `bae936e`: 2.304 cặp provenance/context/equality; 93.312 lịch hữu hạn theo anchor premise. Classifier chạy thật nhận `VerifiedReceipt` và phát `ConflictEvidence` kín; `VerifiedAnchor` là checkpoint độc lập, không phải chữ ký server đơn thuần. Producer duy nhất test-only dùng V2 raw signature/history + checkpoint peer witness. 4 ca classifier/producer thực với token đó, 4 oracle; không có production factory, parser, network/FFI, signer hoặc key-list adapter. 4 compile-fail crypto và 3 compile-fail Store cho ranh giới kín/no-unfreeze.
- `SpaceHistory` là module **mới**, đúng một deployment/genesis account/Space, không sửa `Store` két cá nhân. Cổng commit/observe/destroy/first freeze nằm trên cùng lease và durable exact CAS; kiểm lại marker có dữ liệu hợp lệ, không trả capability ghi để dùng sau. Tiến điểm thông thường chỉ đúng next sequence + cả hai prior digest, observe exact replay cũng CAS; V7b bổ sung tự freeze conflict cùng context bên dưới; destroy thường đòi checkpoint độc lập đúng current point và lưu tombstone. Freeze giữ proof đầu, không tự chọn nhánh; missing state chỉ đọc và bootstrap có checkpoint độc lập; valid conflict trên missing marker vẫn lưu Frozen không bịa anchor, bootstrap không thể ghi đè. Không có đường mở băng.
- Marker cục bộ **DVFH tạm thời**, 359 byte cố định, magic + prototype version + trạng thái/chain + tùy chọn checkpoint + proof hash/sequence/key identity + SHA-256 kiểm hỏng byte. Không thay DVMF/DVTR, không phải receipt wire hay chứng thực chống kẻ kiểm soát trusted store. Caller phải cấp đúng một slot AnchorStore độc lập/bền cho chain; mọi cập nhật là một CAS đúng snapshot. Sau CAS mất response chỉ exact reread mới báo settled; nếu không rõ thì handle yêu cầu reopen. Crash trước atomic CAS có thể giữ trạng thái cũ, không được báo freeze đã bền; sau durable CAS hoặc đã xác nhận phải giữ Frozen. Marker không có data file/khóa nội dung, chỉ đọc last accepted point cho đối chiếu; không tuyên bố nó là mốc neo chung của nhánh fork hay cấp quyền đọc plaintext.
- 7 test Store chạy actual private mutator transitions (cùng thân với public sealed-token facade), 30 cross-product action/cut points + 6 freeze faults, 359 vị trí byte bị lật, race commit/observe/replay/destroy vs freeze theo cả thứ tự, actual StdDisk exclusive lease. Do producer `cfg(test)` chỉ trong crypto crate, test store không tạo token qua dependency; không dựng helper công khai và không claim end-to-end public token ingress. AnchorStore fault fixture mô phỏng hợp đồng CAS nguyên tử bền, chưa chứng minh Keychain/Keystore/native power loss. Không chạm server emergency/ordinary authorization; local tombstone không phải xóa object vật lý.
- 37 mutation controls trên mã classifier/store thực đã thất bại bằng test assertion (16 classifier, 21 store; gồm race thiếu CAS được phát hiện bởi bounded wait). Khôi phục byte-exact trước rerun. Đây là đối chứng code hữu hạn, không chạy Tamarin prover và không chứng minh các lemma ngoài phạm vi.

### V7b — thống nhất phân loại và đóng băng trong mutator

- Theo review trên `da674d6`, hai lỗi được tái hiện bằng commit test đỏ `67accf8`: 4 ca fail trước sửa, 1 negative control pass. `Conflict::valid` chỉ đòi content khác nhau, không đòi issuance khác nhau. Digest là giá trị opaque; không cấm digest zero trong marker/đóng băng. Checkpoint vắng vẫn có mã canonical riêng (sequence zero + toàn bộ fields zero, chỉ trong Frozen). Không đổi kích thước/version DVFH hay định dạng receipt.
- `commit` và `observe` đối chiếu toàn Context (deployment/genesis account/Space, commit sequence, historical key identity) của incoming verified point với điểm đã lưu. Cùng context khác content: giữ cặp chứng cứ và chuyển Frozen bằng chính exact CAS so với snapshot vừa kiểm, giữ điểm đã nhận, chỉ trả Frozen khi durable marker được xác nhận. Cùng content khác issuance vẫn Mismatch (không tự hòa giải hoặc freeze); cùng sequence khác key, hoặc next sequence lệch prior content/issuance, cũng chỉ Mismatch vì chưa có hai chứng cứ khác content cùng context. Không coi một gap/rollback/link lệch đơn lẻ là bằng chứng fork.
- CAS miss xác định không ghi: tối đa ba lần exact CAS với cặp chứng cứ đã có và snapshot mới, không ghi đè điểm đã tiến khi đua. Nếu marker khác đã Frozen/Destroyed thì giữ nguyên proof/tombstone; I/O mơ hồ chỉ được xác nhận bằng exact authoritative reread, nếu không rõ hoặc contention hết mức thì ReopenRequired, không báo đã freeze. Không chốt liveness hay secure-store implementation.
- 6 regression test V7b, gồm equal issuance, zero digest tại point/proof, commit/observe tự freeze và negative contexts, 10 cutpoint (2 thao tác × 5 lỗi), hai thứ tự race và terminal marker preservation. Rerun 37 control V7 + 16 control V7b: 53/53 mutant thật đỏ bằng test assertion, khôi phục byte-exact trước final suite. Các test store vẫn là private transition dùng bởi sealed facade, không có producer production hay live cross-crate ingress mới. Không nâng KHỚP/G2.


### V8 — replay oracle trên gate CAS cục bộ

- `v8_receipt_replay_bounded_real_gate`: 17.576 lịch, 52.728 bước qua chính thân `SpaceHistory::advance`, reopen marker sau từng bước. 3.752 advance, 1.876 exact observe không tiến điểm, 39.396 reject, 3.752 first freeze, 3.952 frozen deny; 8 witness lịch advance 2→3→4, mọi cách commit/observe. Các vị trí cũ đều có trong tập replay; oracle theo số thứ tự riêng và trạng thái dự kiến, không dùng classifier để tính đáp án. `v8_receipt_replay_max_position_no_wrap` kiểm u64 boundary; `v8_receipt_replay_one_successor_cas_two_handles` kiểm cả commit/observe đua cùng successor, chỉ một CAS advance. Exact observe có thể Ok nhiều lần nhưng không được đếm là `Accepted` mới của model.
- 9/9 đối chứng trên mã gate thật đỏ bằng assertion; khôi phục byte-exact. Scope compound, hai prior link, next sequence, replay và atomic CAS có bằng chứng cục bộ. Không bổ sung producer/token constructor ngoài cfg(test), không chứng minh independent key history, live snapshot position/fence/content hoặc native anchor custody. `HistoryPoint` giả chỉ đi vào thân gate test-only (facade token thật không thể dựng từ Store crate). Không chạy prover, không đổi theory, không nâng KHỚP/G2.

## 2. Bảng từng luật, restriction và giả định

Trước V6, kiểm inventory từ 23 theory gốc: 96 rules, 16 restrictions; 52 nhóm giả định được giải trình rõ (KHỚP 4, LỆCH 36, CHƯA CÓ MÃ 12). Trạng thái rule/restriction: KHỚP 44, LỆCH 31, CHƯA CÓ MÃ 37.

Sau V6 có 57 KHỚP, 21 LỆCH, 34 CHƯA CÓ MÃ cho luật và restriction. Giả định có 4 KHỚP, 37 LỆCH, 11 CHƯA CÓ MÃ.

Các dòng P/G cập nhật theo V6. V7 cập nhật riêng hai theory fork; sau V7: 56 KHỚP, 33 LỆCH, 23 CHƯA CÓ MÃ; 4 KHỚP, 40 LỆCH, 8 CHƯA CÓ MÃ ở nhóm giả định. Tham chiếu khác giữ theo V0. V8 cập nhật giới hạn gate/replay: 56 KHỚP, 40 LỆCH, 16 CHƯA CÓ MÃ; giả định 4 KHỚP, 43 LỆCH, 5 CHƯA CÓ MÃ. Không coi gate chưa đầy đủ là KHỚP.

- P = `core/vault-crypto/src/pairing.rs`; G = `core/vault-crypto/src/grant.rs`; T = `core/vault-crypto/src/transfer.rs`; K = `core/vault-crypto/src/keys.rs`; F = `core/vault-crypto/src/file.rs`; M = `core/vault-crypto/src/manifest.rs`; RV = `core/vault-crypto/src/manifest_receipt_v2.rs` (cfg(test)).
- RF = `core/vault-crypto/src/receipt_fork.rs`; SH = `core/vault-store/src/space_history.rs`; oracle/test producer = `core/vault-crypto/src/receipt_fork_oracle.rs` (chỉ cfg(test)).
- B = `backend/domain/src/device_registry.rs`; S = `core/vault-store/src/store.rs`; SRot = `core/vault-store/src/store/rotation.rs`. Tên test `v2_*` ở cfg(test) mới; tên test khác ở `core/vault-crypto/tests/{sharing,transfer}.rs`, `core/vault-store/tests/{store,rotation,restore}.rs` hoặc RV như ghi.

Tên ngắn **test** (chỉ ở cột Test/đối chiếu, không phải ký hiệu tệp trong cột Hàm):
- D = `v2_pairing_conformance_daily` + `v2_pairing_long_shard_0`–`_3`; X = `v2_replay_with_broken_linear_state_copy`. V = v6_pairing_independent_screen_actions, state_requires_its_own_explicit_confirmation_even_with_matching_binding, every_screen_binding_axis_is_independently_checked. M4 = v4_grant_checks_current_member_snapshot_before_signing.
- O = `v2_offer_qr_binding_real_and_copy`; C = `v2_precommit_open_real_and_copy` + `v2_precommit_two_independent_scans`; F = `v2_final_context_and_origin_real_and_copies`.
- S = `v2_copied_qr_external_consent_boundary`; Q = `v2_qr_factor_real_and_copy`; E = `v2_late_psk_and_retained_responder_ephemeral`; PKEY = `v2_package_key_transport_real_and_leaking_copy`; DL = `v2_deadline_real_and_copy`.
- G = `v2_grant_gates_real_and_copies`; GI = `v2_grant_origin_and_device_real_and_copies`; GR = `v2_grant_fresh_material_and_wrong_recipient_control`; T = `v2_terms_scope_real_and_copy`.

### pairing-final-signature

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `restriction Equality` :12 | P:363 signature, P:368–372 context checks | F; no selected source token claim | KHỚP |
| `rule Register_Source` :15 | G:170, P:420 selected source | S rejects other source, registration authority external | LỆCH |
| `rule New_Receiver_Session` :21 | P:191 create, P:256 respond | D; X | KHỚP |
| `rule Source_Sign` :27 | P:686 send, P:781 source_message | F cross-session copy, PKEY actual send | KHỚP |
| `rule Receive` :35 | P:338 receive, P:368 transfer/session/destination | F real vs copy; D | KHỚP |
| `rule Reveal_Source_Key` :44 | G:159 DeviceIdentity | No observed source key reveal event; ideal compromise only | CHƯA CÓ MÃ |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Chosen-message source signing oracle and verified source supplied independently; model signatures public stronger than encrypted wire | P:686 send signs actual checked VaultSource; G:230 sign private primitive. Receiver P:338 obtains claimed key then P:458 checks account list; verified source selection external. | LỆCH |
| Actual session transcript independent; other comparison/transport gates separate | P:338/370; F tests signed wrong transfer/session/destination/signature; D real channel. | KHỚP |
| Source key leak event gives origin exception; no implementation key-leak tracker | G:159 DeviceIdentity private fields; no leak instrumentation. | CHƯA CÓ MÃ |

### pairing-hybrid-components

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `rule Offer` :11 | P:191 create, 128 with_material; G:401 derive_kem | O; D good pairing; ideal split not exposed | LỆCH |
| `rule Encapsulate` :21 | P:541 send_export; P:744 handshake | D honest; HPKE exports combined shared secret only | LỆCH |
| `rule Decapsulate` :32 | P:275 receiver_export; P:744 handshake | D; Q; no partial component observer | LỆCH |
| `rule Leak_Classical_Component` :41 | G:430 hpke opaque combined output | No isolated DH shared-secret disclosure API/test | CHƯA CÓ MÃ |
| `rule Leak_PQ_Component` :45 | G:430 hpke opaque combined output | No isolated PQ shared-secret disclosure API/test | CHƯA CÓ MÃ |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Ideal DH/PQ independent, one component exposed not both; sender coins and one-time secret do not leak | No partial X-Wing secrets export; G:401 derive_kem, G:430 hpke; no computational leakage proof. | CHƯA CÓ MÃ |
| QR copied/public; expected scan is authenticated independent local fact | P:236 qr / P:508 QR hash comparison; O tests copied secret + substituted signed offer; physical scan provenance external. | LỆCH |
| Symbolic hash/Fr and Receiver linear | P:204 with_material/180 respond consumes state; D, X finite. Freshness entropy is an assumption. | LỆCH |

### pairing-hybrid-key-leak

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `rule Offer` :10 | P:204 with_material; G:401 derive_kem | C two scans; no split private key access | LỆCH |
| `rule Encapsulate` :20 | P:541 send_export; P:744 handshake | D honest; combined exporter | LỆCH |
| `rule Decapsulate` :31 | P:275 receiver_export; P:744 handshake | D; combined exporter | LỆCH |
| `rule Leak_Classical_Private` :40 | G:401 derive_kem / P:175 PairingOffer.kem opaque | Absent partial private component extraction | CHƯA CÓ MÃ |
| `rule Leak_PQ_Private` :44 | G:401 derive_kem / P:175 PairingOffer.kem opaque | Absent partial private component extraction | CHƯA CÓ MÃ |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| QR public, all honest scans observed; one entire one-time receiver private component exposed, never both | P:256 linear offer, C two hostile cloned offers; HPKE private component export absent. | CHƯA CÓ MÃ |
| Independent ideal PQ/DH, fresh names, no computational X-Wing claim | G:401/430; no proof/copy of dependency. | LỆCH |

### pairing-noise-late-psk

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `rule Established_Honest_Session` :12 | P:744 handshake + P:300/586 Noise transport | E actual honest handshake/transport; finite example only | KHỚP |
| `rule Reveal_Late` :25 | P:744 handshake accepts known PSK inputs; no reveal rule API | E known QR+exporter, retained responder ephemeral contrast; identity leak event not instrumented | LỆCH |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Established honest matched session from previous partition; transcript, identity keys and PSK disclosed only after establishment | E assumes known actual QR+exporter after handshake and captured transcript; no long-term key disclosure instrumentation. | LỆCH |
| ee exponents remain secret; no active session after PSK compromise; authentication premise | P:744 Snow DH internal; E wrong ephemeral denied, deliberate responder ephemeral copy opens; initiator role not raw split. | LỆCH |

### pairing-noise-psk

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `restriction Equality` :11 | P:508 QR hash; 461 precommit; Noise read_message P:300,457 | O; C; D. Local equality/tag checks only | KHỚP |
| `rule Honest_Offer_Context` :14 | P:191 create, 128 with_material, 160 qr | D honest create/scan, O exact QR binding; no entropy proof | KHỚP |
| `rule Source_First` :22 | P:497 scan; P:541–572 send_export/Noise write | D first, C two scans | KHỚP |
| `rule Destination_Reply` :32 | P:256 respond, 224/228 read/write Noise | D cross/edited/replay; X duplicate private state | KHỚP |
| `rule Source_Read_Reply` :44 | P:576 read_reply, 461 commit | D reply/corrupt; C precommit; X duplicate private state | KHỚP |
| `rule Reveal_Long_Term_After_Session` :54 | P:744 handshake does not expose key; no runtime disclosure event | E simulates late PSK input, not exact long-term identity leak/erasure | CHƯA CÓ MÃ |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Symbolic NNpsk0 message AEAD and DH ee, not Snow implementation proof | P:744 handshake; D actual library sends/receives; E transport; no theorem about primitive. | LỆCH |
| Honest combined export PSK context, source scans multiple times, receiver offer linear | P:204/256/497/744; C scans; X duplicate state; D replay exactly bounded. | KHỚP |
| Long-term signing/KEM keys not inputs into Noise; long-term disclosure after session external | P:744 consumes secret/export/prologue; E known PSK inputs, not real memory erasure or leak-event monitor. | LỆCH |

### pairing-offer-signature

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `restriction Equality` :10 | P:508 hash, P:386 transfer, G:92 signature | O and a_phone_cannot_offer_under_another_identity | KHỚP |
| `rule Display_Offer` :13 | P:191/204/236 create/sign/qr | O; D | KHỚP |
| `rule Scan_Offer` :22 | P:497 scan_with; P:508 QR binding, P:521 verify | O real reject/copy accepts; a_phone_cannot_offer_under_another_identity | KHỚP |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Network sees signed offer; attacker can sign self-issued offers; expected independent complete QR hash + transfer trusted local | P:204 signed offer, P:236 qr; O shows valid swapped offer denied. Physical source of expected QR external. | LỆCH |
| Ideal signature/hash, no proof of entropy/cryptographic security | G:92 verify, P:508; existing a_phone_cannot_offer_under_another_identity; O finite. | LỆCH |

### pairing-qr-factor

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `rule Offer` :10 | P:204 with_material; P:236 qr | Q exported-shared threat partition only; no KEM raw disclosure events | LỆCH |
| `rule Encapsulate` :20 | P:541 send_export; P:744 handshake | Q actual shared secret assumption, no component extraction | LỆCH |
| `rule Decapsulate` :30 | P:744 handshake HKDF salt + Snow; P:256 respond | Q wrong QR denied, omitted-salt copy succeeds; D honest; local gate only | KHỚP |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Both KEM private components exposed before encapsulation; QR remains private to intended devices | Q represents attacker knowing whole exporter shared secret, not raw private components or QR capture resistance. | LỆCH |
| Ideal salted hash; QR entropy and HKDF security external | P:744 actual HKDF salt; Q actual salt vs copy; finite, not secrecy proof. | LỆCH |

### pairing-sas-consent

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `restriction Equality` :13 | P:78 modulo 100_000_000; P:590 commit | D actual equality finite; collisions not injective symbolic equality | LỆCH |
| `rule Offer` :16 | P:191/236 create/qr | D; S copied QR | KHỚP |
| `rule Selected_Source_First` :25 | P:497 scan | D; C | KHỚP |
| `rule Other_Device_First` :31 | P:497 scan with copied QR | S actual independent first | KHỚP |
| `rule Destination_Show` :37 | P:256/315 respond/code | D; S | KHỚP |
| `rule Source_Show` :46 | P:576/595 read_reply/code | D; C | KHỚP |
| `rule Compare_Actual_Screens` :53 | P:420/646 independent confirm_screen | V, S check inputs, physical comparison external | LỆCH |
| `rule Send_Selected` :58 | P:646/686 source consent consumed | V, S, D wrong source and reused state | KHỚP |
| `rule Send_Other` :63 | P:686 send from other verified device | S receives other actual source; not endorsement of UI bypass | KHỚP |
| `rule Receive_Unconfirmed` :68 | P:338 receive, P:390 UnconfirmedTransfer | S; F; D | KHỚP |
| `rule Confirm_After_Comparison` :73 | P:420/458 receive consent consumed | V, S, DL wrong code/source, expiry and reuse | KHỚP |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| First/channel authentication assumed from honest PSK Noise; copied QR can initiate as other verified device | P:256/497; S copied QR proven, D cross-session network blocked. | KHỚP |
| User physically compares selected old screen and actual new screen; other screen cannot substitute | P:420/646 enforce supplied selection and code. Physical comparison remains external. | LỆCH |
| SAS ideal symbolic hash, real 8 decimal digits; collision/grinding probability not formal | P:78 ConfirmationCode::new; C precommit, the_code_depends_on_every_input; model equality vs 10^8 code space. | LỆCH |
| Linear per-session capability, no global persistence/restart-before-SAS proof | P:256/576/686/338/458 self move; X and D; after process restart no caller registry tested. | LỆCH |

### pairing-sas-precommit

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `restriction Equality` :11 | P:590 hash(COMMIT_LABEL,nonce) equality | C actual vs copy | KHỚP |
| `rule Commit_Offer` :14 | P:204 with_material, commit field | C | KHỚP |
| `rule Source_First` :19 | P:497 scan, first stored P:565 | C two distinct firsts; D | KHỚP |
| `rule Open_Reply` :24 | P:576 read_reply, P:590 commit | C wrong opening denied and copy accepts | KHỚP |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Adversarial destination chooses commitment and reply; multiple independent legitimate scans | P:204 with_material, P:497 scan; C two independently fresh DVP1 with same signed commitment. | KHỚP |
| First fixed before nonce opening; model hash ideal, no numerical SAS probability | P:78/576/590; C actual commit check; first owned by SourcePairing, no proof of hash collision resistance. | LỆCH |

### modular-epoch-advance

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `restriction Equality` :9 | G:317 header.scope == expected_scope | G old scope/epoch denied; skip Scope copy accepts | KHỚP |
| `rule Start` :12 | G:250 accepts ContainerKey(scope), no authoritative history | No Space epoch lifecycle integration | CHƯA CÓ MÃ |
| `rule Advance` :16 | SRot:61 rotate personal Vault; G:303 caller passes epoch | rotation_has_new_credentials_ids_and_rejects_mixed_ciphertext_and_old_backup; not Space history | LỆCH |
| `rule Gate` :20 | G:303/317 accept_grant exact scope | G scope and epoch replay cases; independent floor only | KHỚP |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Arbitrary fresh epoch advances for one scope, previous published epoch replay possible; no freshness origin check | G:303 scope supplied by caller; SRot:61 rotates personal Vault, not authoritative Space history. G tests stale epoch only. | LỆCH |
| Observe chooses one gate; erased other stutters do not impose quota | Symbolic abstraction, no runtime one-observation token; no proof of unbounded history. | LỆCH |

### modular-epoch-revoke

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `restriction Equality` :9 | G:250 recipient fingerprint and status | M4, GR local equality only | KHỚP |
| `rule Start` :12 | B:3165 trust_state; G:250 expects local view | No grant authority integration | CHƯA CÓ MÃ |
| `rule Revoke` :15 | B:4165 revoke_device; G:250 has no history adapter | No real cryptographic grant revocation hook | CHƯA CÓ MÃ |
| `rule Gate` :19 | G:250 local active snapshot | GR denies revoked, no history binding | LỆCH |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| One observed (scope,device), active then revoked, no ID re-add; independent exact-identity authority | G:138 owner view supplied by caller. No authority for freshness or re-add. | LỆCH |
| Observe selects one gate, other stutters erased, no protocol quota | G:250 checks one snapshot, no history adapter. | LỆCH |

### modular-epoch

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `restriction Equality` :7 | G:138/250 Exact scope, version and fingerprints | M4, GR, G at issuance only | KHỚP |
| `rule Snapshot_Active` :10 | G:138/250 Active snapshot issues | M4, GR, G at issuance only | KHỚP |
| `rule Snapshot_Revoked` :14 | G:138/250 Revoked and Unknown denied | M4, GR, G at issuance only | KHỚP |
| `rule Grant_Gate` :20 | G:138/250 Only matching Active snapshot signs | M4, GR, G at issuance only | KHỚP |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Public arbitrary local request, independent current snapshot origin/freshness not proven | G:138 caller supplies owner view. Freshness external. | LỆCH |
| Exact domain-separated scope/epoch/member/device equality; active/revoked is independent fact | G:250 exact on issuance. G:303 acceptance uses minimum membership version. | LỆCH |
| One observed invocation, no history/cryptographic origin/secrecy claim | M4 covers one issuance, caller composition external. | LỆCH |

### modular-fork-gate

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `restriction Equality` :9 | RF:202 classify, exact Context on both receipt tokens | v7_real_classifier_v2_verified_tokens; independent source still V2 fixture | LỆCH |
| `restriction Inequality` :11 | RF:216–229 content vs issuance digest | v7_real_classifier_v2_verified_tokens + v7_oracle_complete_gate_table; digest binding depends on producer | LỆCH |
| `rule Receipt_Verified` :14 | RF:88 sealed VerifiedReceipt, RF:99 model_verified only cfg(test); RV:820 raw_verify | v7_real_token_producer_rejects_wrong_expected_history, v7_oracle_receipt_v2_signature_scope_history; no production receipt producer | LỆCH |
| `rule Proposal_Verified` :18 | M:182 SignedHead::verify + RF:183 Evidence::Proposal | v7_real_foreign_proposal_never_reports_for_expected_space, v7_oracle_signed_proposal_is_not_receipt; proposal authority/history not server receipt provenance | LỆCH |
| `rule Unverified_Input` :22 | RF:183 Evidence::Unverified, RF:202 rejects it | v7_real_classifier_v2_verified_tokens, both sides; no complete production input pipeline | LỆCH |
| `rule Context` :26 | RF:47 Context, RF:202 equality on chain/commit-sequence/key identity | v7_real_token_producer_rejects_wrong_expected_history, both sides; no independently authenticated production history provider | LỆCH |
| `rule Report_Conflict` :29 | RF:162 ConflictEvidence / RF:202 classify; SH:455 report_conflict -> freeze + SH:92 content-only -> exact CAS | v7_real_classifier_v2_verified_tokens + v7b_conflict_content_only_including_equal_issuance; separately tested sealed gate/store, no cross-crate production receipt producer | LỆCH |
| `rule Same_Content` :44 | RF:202 classify separates replay, issuance mismatch and content conflict; SH:352 advance refuses metadata-only overwrite | v7_real_classifier_v2_verified_tokens + v7b_nonconflict_mismatches_do_not_freeze; metadata-only mismatch never freezes, live receipt provenance pending | LỆCH |
| `rule Proposal_Report` :48 | RF:202 ProposalReport, checks Space ID only for SignedHead, not commit ordinal | v7_real_foreign_proposal_never_reports_for_expected_space; no mapping from proposal ordinal to commit sequence or trusted history | LỆCH |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Ideal receipt/proposal provenance tag set by producer, not network; arbitrary verified equivocation possible | RF sealed token and actual classifier, real SignedHead; only V2 model verifies server receipt before mint. No live receipt signer/verifier. | LỆCH |
| Independently authorized historical scope/sequence/key for both, different content vs issuance metadata | RF checks exact key identity/context and digest split; expected history and authenticated key selection are fixture premises. | LỆCH |

### modular-fork-lifecycle

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `rule Start` :9 | SH:269 open / SH:308 bootstrap, missing marker read-only | v7_space_missing_and_destroyed_cannot_rebootstrap_over_freeze; no live verified-anchor producer | LỆCH |
| `rule Independent_Anchor` :13 | RF:142 VerifiedAnchor; SH:308 bootstrap / SH:435 destroy exact current checkpoint | v7_real_anchor_token_needs_independent_checkpoint and v7_space_active_and_frozen_gate_real_mutators; V2 checkpoint producer cfg(test) only, external anchor backend assumed | LỆCH |
| `rule Freeze` :16 | SH:455/458 report_conflict/freeze, SH:395 auto_freeze, SH:530 exact CAS | v7b_conflict_content_only_including_equal_issuance, v7b_auto_freeze_atomic_cutpoints, v7_space_every_transition_atomic_cutpoints; actual local transition, no live receipt producer or real secure-store qualification | LỆCH |
| `rule Commit` :19 | SH:330 commit -> SH:352 advance -> SH:395 auto_freeze/SH:508 active and exact CAS | v7b_commit_observe_auto_freeze_same_context, v7b_nonconflict_mismatches_do_not_freeze, v7b_auto_freeze_races_both_orders, v7_space_lease_and_cas_races; same sequence other key or next prior link mismatch remains Mismatch; no live producer | LỆCH |
| `rule Observe` :23 | SH:344 observe -> SH:352 advance -> SH:395 auto_freeze/exact CAS even for replay | v7b_commit_observe_auto_freeze_same_context, v7b_auto_freeze_preserves_competing_terminal_marker, v7b_nonconflict_mismatches_do_not_freeze; same-content alternate issuance stays Mismatch; no live producer | LỆCH |
| `rule Destroy` :27 | SH:435 destroy -> destroy_point -> active/exact checkpoint CAS tombstone | v7_space_active_and_frozen_gate_real_mutators and v7_space_missing_and_destroyed_cannot_rebootstrap_over_freeze; ordinary local history only, no live checkpoint producer or object deletion | LỆCH |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Freeze unconditionally at any instant, stronger than valid conflict report; no recovery/emergency/liveness/persistence claim | SH durable local freeze in one trusted CAS, bounded retry only after definite CAS miss retaining identical verified proof; actual fault/race tests under AnchorStore contract; no unfreeze, no production proof ingress or server lifecycle. | LỆCH |
| One observation token selects ordinary action, stutters erase without affecting authority or anchor | SH mutators check Active and exact lineage/checkpoint inside one lease and exact CAS, rather than single symbolic token; producer and platform CAS adapter integration pending. | LỆCH |

### modular-grant-origin

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `restriction Equality` :10 | G:317 header.granter/device and G:328 verify signature | GI issuer alias and signature variants | KHỚP |
| `rule Owner` :13 | G:170 DeviceIdentity::generate; G:230 sign | GI; public_keys_round_trip_and_reject_weak_points | KHỚP |
| `rule Recipient` :16 | G:170/401 key generation; G:62 parse | a_member_receives_exactly_the_granted_key; GI | KHỚP |
| `rule Issue` :20 | G:250 grant HPKE + signature | G/GI actual grant; eligibility not tested here | KHỚP |
| `rule Accept` :29 | G:303 accept_grant origin/scope/device checks + HPKE | GI exact issuer/signature copy | KHỚP |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Issuer chosen-message oracle stronger than real honest issuer; keys reused across scopes/versions | G:250 grant signs exact encoded header+ciphertext; GI actual synthetic issuer variants. | LỆCH |
| Current snapshot and identity independent from caller; no secrecy claim | G:303 granter param; no proof of caller registry. | LỆCH |

### modular-grant-secrecy

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `rule Setup` :11 | K:92 ContainerKey::generate; G:170 devices | GR creates old key/DEK + former; no actual membership lifecycle | LỆCH |
| `rule Rotate` :16 | F:388 create generates DEK; SRot:61 rotate personal Vault | GR reused material copy; rotation_has_new_credentials_ids_and_rejects_mixed_ciphertext_and_old_backup; not authoritative Space workflow | LỆCH |
| `rule Grant` :23 | G:250 grant checks owner view | GR rejects former, no distribution history | LỆCH |
| `rule Receive` :27 | G:303 accept_grant; K:123 unwrap_file_key; F:579 open | GR actual key/DEK/data correct vs wrong/old material; finite primitive only | KHỚP |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Former retains old raw keys, honest remaining device key not leaked, fresh post-revoke material arbitrarily often | GR real old raw material and fresh positive control; no actual revoke→rotate→distribute orchestration. | LỆCH |
| Ideal wrap/encryption only, no signature/authorization/secrecy after compromise proof | G:250/303 HPKE, K:117 wrap, F:388 create; GR finite not computational proof. | LỆCH |

### modular-pair-gate

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `restriction Equality` :7 | P:386/420/458/646/686 Exact binding and Vault scope | V, D, S, F, T local checks | KHỚP |
| `rule Pending` :10 | P:386/420/458/646/686 Unconfirmed state | V, D, S, F, T local checks | KHỚP |
| `rule Compared` :14 | P:386/420/458/646/686 State and typed consent | V, D, S, F, T local checks | KHỚP |
| `rule Gate` :18 | P:386/420/458/646/686 Context and confirmation required | V, D, S, F, T local checks | KHỚP |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Arbitrary wire fields, trusted UI comparison flag and exact context from independent snapshot | V checks supplied context, UI and snapshot authenticity external. | LỆCH |
| No origin/secrecy claim; separate temporal lifecycle model | F actual signed/context test, D actual network; composition not proved. | LỆCH |

### modular-pair-lifecycle

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `rule Setup` :7 | P:191 create/368 scan | D | KHỚP |
| `rule Compare` :10 | P:646 explicit source action | V, D before send, local action only | KHỚP |
| `rule Expire` :13 | P:256/338/458/576/686 now >= expires_at | DL; an_offer_expires_on_both_phones | KHỚP |
| `rule Send` :16 | P:686 consumes SendConsent | V, D, S one-shot and expiry | KHỚP |
| `rule Accept` :20 | P:458 consumes ReceiveConsent | D, V, DL, X. No separate SentCapability in transport | LỆCH |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Fresh session has linear capabilities; adversarial message at every enabled gate | P:256/576/686/338/458 owned self; D/X schedules, no durable registry for pre-SAS restart. | LỆCH |
| Compare trusted exact user action; no crypto/auth assumptions in symbolic state gate | P:646 action enforced, human attention external. | LỆCH |
| Expiration uses monotone trusted time | P:256/338/458/576/686 take now; DL verifies boundary; real trusted server clock not implemented in this crate. | LỆCH |

### modular-pair-origin

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `restriction Equality` :9 | P:363 signature verify/G:92 | F skipped signature copy succeeds, actual rejects | KHỚP |
| `rule Setup` :12 | G:170 generate, G:62 from_bytes | public_keys_round_trip_and_reject_weak_points; F | KHỚP |
| `rule Signed` :15 | P:686/781 sign transcript+body | F cross-session; PKEY | KHỚP |
| `rule Accept` :19 | P:338/363 receive verify signature | F signature variant; cryptographic origin only | KHỚP |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Ideal signature origin only, chosen-message oracle stronger than honest source | P:686 signs actual package/terms; G:230 private signer; F test forged signature. Actual KEM/SAS separate. | LỆCH |
| Independent verified source context, no confidentiality claim | P:420 checks supplied selection. Its origin remains external. | LỆCH |

### modular-pair-secrecy

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `rule Setup` :9 | P:191/497/256/576 pairing + Snow transport | D; E actual handshake | KHỚP |
| `rule Copy_QR` :13 | P:236 qr copy; S QR copied | S actual other first; not proof secret channel | KHỚP |
| `rule Send` :16 | P:686 package key generated, transport sealed | PKEY local copy leaks key; real wrong key denied | KHỚP |
| `rule Receive` :21 | P:338 receives actual Noise final; T:267 open_package | D; PKEY; X linearity | KHỚP |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Ideal channel secret even if QR copied; not proof of Noise/KEM/PSK/SAS composition | P:744 handshake, P:686 transport; Q/E actual negative attempts; full computational secrecy not proven. | LỆCH |
| Fresh package secret, one send/receive; copied QR later separate event | P:686 Secret::generate/262 receive; X linear copies; PKEY wrong key denied; later QR copying is simulated. | LỆCH |

### modular-receipt-gate

| Luật/restriction (dòng theory) | Hàm/tệp:dòng thật | Test & giới hạn | Trạng thái |
|---|---|---|---|
| `restriction Equality` :8 | SH:352 advance / 501 check_point; RV:742/806/1400/1947 model | V8 actual compound chain, next and both links only; not full signed snapshot equality | LỆCH |
| `rule Anchored` :11 | SH:308 bootstrap, RF VerifiedAnchor; RV:1801 checkpoint / 1441 bootstrap | v7_space_missing_and_destroyed_cannot_rebootstrap_over_freeze; independent producer and trusted slot custody absent | LỆCH |
| `rule FirstSeen` :17 | SH:269 open / 290 status / 308 bootstrap, missing not writable; M:403 actual FirstSeen unrelated receipt | v7_space_missing_and_destroyed_cannot_rebootstrap_over_freeze; no production verified-anchor source | LỆCH |
| `rule Advance_Gate` :23 | SH:330/344/352/517 local CAS; RV:1821/806/1400/1947 model | v8_receipt_replay_bounded_real_gate; local scope/sequence/both links actual, position/fence/content/key from independent server snapshot still not implemented | LỆCH |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| Trusted independent anchor/live snapshot/key context, all candidate fields arbitrary | SH marker and sealed point facade exist; RV:742/806/1400/1947 model only; no actual producer or live server snapshot authority. | LỆCH |
| Opaque compound scope, position, fence exact all axes | SH:501 chain includes deployment/genesis account/Space; V8 independently varies all three. Position/fence and live content are not checked by this local gate. | LỆCH |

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
| `restriction Equality` :7 | SH:352 advance, checked_add + prior links | v8_receipt_replay_bounded_real_gate / v8_receipt_replay_max_position_no_wrap; actual local gate under verified-point premise | LỆCH |
| `rule Setup` :10 | SH:308 bootstrap / 517 exact CAS; RF sealed VerifiedAnchor | v7_space_missing_and_destroyed_cannot_rebootstrap_over_freeze; no production independent checkpoint producer | LỆCH |
| `rule Accept` :14 | SH:330/344/352/517 advance and exact CAS | v8_receipt_replay_bounded_real_gate / v8_receipt_replay_one_successor_cas_two_handles; observation replay is not an Accepted advance; no actual wire verifier | LỆCH |

| Giả định / abstraction | Đối chiếu boundary | Trạng thái |
|---|---|---|
| All earlier positions available for replay, no authenticity gate; fresh successor per scope without observation bound | V8 enumerates 17.576 schedules against actual local gate with synthetic checked points, reopen every step, max/race controls. Authenticity premise and bounded test are not the unbounded symbolic theorem; no producer. | LỆCH |

## 3. Inventory toàn bộ control Tamarin đăng ký

Sau V6 có 43 CHƯA DỰNG, 25 MỘT PHẦN, 24 ĐỐI CHỨNG, 4 LỆCH. Hai thử nghiệm bỏ lưu token trong runner bị bắt ở assertion trạng thái, không tính là bản bỏ cổng core.

Sau V8: 22 CHƯA DỰNG, 46 MỘT PHẦN, 24 ĐỐI CHỨNG, 4 LỆCH; chỉ 5 control liên quan scope/sequence/link/replay được nâng MỘT PHẦN.

Trước V6, 96 control đăng ký: 37 pairing + 59 modular; inventory bao phủ cả control chưa chứng minh falsified, không khẳng định 96/96 có trace Tamarin. CHƯA DỰNG: 43, MỘT PHẦN: 17, ĐỐI CHỨNG: 24, LỆCH: 12. Không đếm witness no-trace như attack, không gộp control symbolic thành chứng minh mã. ĐỐI CHỨNG = actual deny vs bản sao guard thiếu đạt hành vi sai (phạm vi ghi trong hàng); MỘT PHẦN = real test có nhưng không dựng exact mutant; LỆCH = real API khác/giả định external; CHƯA DỰNG = không có mã/công cụ quan sát thích hợp. Các mutant Tamarin giữ nguyên; chỉ ánh xạ, không chạy lại prover.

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
| `pairing-sas-consent/sas_no_comparison_identity` → `sas_selected_source_auth` | v6_pairing_independent_screen_actions, v2_copied_qr_external_consent_boundary | Real selected source, comparison and state checks. No exact mutant. | MỘT PHẦN |
| `pairing-sas-consent/sas_send_without_comparison` → `sas_source_consent_before_send` | v6_pairing_independent_screen_actions, v2_copied_qr_external_consent_boundary | Real selected source, comparison and state checks. No exact mutant. | MỘT PHẦN |
| `pairing-sas-consent/sas_no_comparison_consent` → `sas_destination_consent_before_accept` | v6_pairing_independent_screen_actions, v2_copied_qr_external_consent_boundary | Real selected source, comparison and state checks. No exact mutant. | MỘT PHẦN |
| `pairing-sas-consent/sas_confirm_reused` → `sas_accept_once` | v2_pairing_conformance_daily; v2_pairing_long_shard_0–3; v2_replay_with_broken_linear_state_copy | One actual typed state consumed; broken duplicate private destination accepts final and confirm twice. | ĐỐI CHỨNG |
| `pairing-sas-precommit/precommit_wrong_open` → `precommit_two_scans` | v2_precommit_open_real_and_copy; v2_precommit_two_independent_scans | Actual wrong opening rejected and two honest scans accepted. Symbolic double-hash breaking witness not exact production mutant. | MỘT PHẦN |
| `pairing-sas-precommit/precommit_open_ignored` → `precommit_one_nonce_for_offer` | v2_precommit_open_real_and_copy; v2_precommit_two_independent_scans | Actual wrong nonce rejected; copied read_reply without comparison accepts genuine reply. | ĐỐI CHỨNG |
| `pairing-sas-precommit/precommit_first_bypassed` → `precommit_order_before_open` | v2_pairing_conformance_daily; v2_pairing_long_shard_0–3; v2_precommit_open_real_and_copy; v2_precommit_two_independent_scans | Missing first/source capability denies; no API to construct read_reply without initialization; no exact code copy of bypassed Noise temporal state. | MỘT PHẦN |
| `pairing-offer-signature/offer_wrong_hash` → `offer_honest_reachable` | v2_offer_qr_binding_real_and_copy | Wrong expected hash and valid swapped offer deny; witness mutant double-hash not exact removal. | MỘT PHẦN |
| `pairing-offer-signature/offer_qr_unbound` → `offer_scanned_actual_destination` | v2_offer_qr_binding_real_and_copy | Actual QR hash denial, copied scan accepts signed substitute with copied QR secret. | ĐỐI CHỨNG |
| `pairing-final-signature/final_terms_wrong` → `final_signature_reachable` | v2_final_context_and_origin_real_and_copies | Wrong actual terms/session denied. Symbolic wrong tuple witness not exact guard-removal mutant. | MỘT PHẦN |
| `pairing-final-signature/final_cross_session` → `final_signature_transcript_authentication` | v2_final_context_and_origin_real_and_copies | Copied sender/verifier omit transcript signature binding and Terms.session check; actual authentic transport denies, copy accepts. | ĐỐI CHỨNG |
| `pairing-final-signature/final_receive_reused` → `final_signature_receive_once` | v2_pairing_conformance_daily; v2_pairing_long_shard_0–3; v2_replay_with_broken_linear_state_copy | Actual linear receive; broken private-state copy receives and confirms identical final twice. | ĐỐI CHỨNG |
| `modular-epoch/active_ignored` → `gate_active` | v4_grant_checks_current_member_snapshot_before_signing, v2_grant_fresh_material_and_wrong_recipient_control | Exact active view enforced at issuance. No freshness, revocation history or distribution guarantee. | MỘT PHẦN |
| `modular-epoch/scope_ignored` → `gate_scope` | v2_grant_gates_real_and_copies | Actual exact Scope incl epoch rejects mismatch; copied check omission accepts old key. | ĐỐI CHỨNG |
| `modular-epoch/epoch_ignored` → `gate_epoch` | v2_grant_gates_real_and_copies | Actual exact Scope incl epoch rejects mismatch; copied check omission accepts old key. | ĐỐI CHỨNG |
| `modular-epoch/membership_ignored` → `gate_membership` | v4_grant_checks_current_member_snapshot_before_signing, v2_grant_fresh_material_and_wrong_recipient_control | Exact active view enforced at issuance. No freshness, revocation history or distribution guarantee. | MỘT PHẦN |
| `modular-epoch/device_ignored` → `gate_device` | v2_grant_origin_and_device_real_and_copies | Exact recipient ID/fingerprint jointly omitted in copy; same raw private material under different ID opens; actual denies. | ĐỐI CHỨNG |
| `modular-epoch-revoke/revoked_gate` → `no_gate_after_device_revoke` | v4_grant_checks_current_member_snapshot_before_signing, v2_grant_fresh_material_and_wrong_recipient_control | Exact active view enforced at issuance. No freshness, revocation history or distribution guarantee. | LỆCH |
| `modular-epoch-advance/stale_epoch` → `no_gate_at_old_epoch` | v2_grant_gates_real_and_copies | Actual old scope/epoch rejected vs copied Scope guard; independent epoch source external, history not proven. | ĐỐI CHỨNG |
| `modular-pair-gate/compare_ignored` → `pair_compared` | v6_pairing_independent_screen_actions, v2_copied_qr_external_consent_boundary | Real selected source, comparison and state checks. No exact mutant. | MỘT PHẦN |
| `modular-pair-gate/session_ignored` → `pair_session` | v2_final_context_and_origin_real_and_copies | Actual receive context mismatch; individual copied transfer/session/destination checks accept authentic wrong-context final. | ĐỐI CHỨNG |
| `modular-pair-gate/source_ignored` → `pair_source` | v6_pairing_independent_screen_actions, v2_copied_qr_external_consent_boundary | Real selected source, comparison and state checks. No exact mutant. | MỘT PHẦN |
| `modular-pair-gate/dest_ignored` → `pair_dest` | v2_final_context_and_origin_real_and_copies | Actual receive context mismatch; individual copied transfer/session/destination checks accept authentic wrong-context final. | ĐỐI CHỨNG |
| `modular-pair-gate/transcript_ignored` → `pair_transcript` | v2_final_context_and_origin_real_and_copies | Actual receive context mismatch; individual copied transfer/session/destination checks accept authentic wrong-context final. | ĐỐI CHỨNG |
| `modular-pair-gate/scope_ignored` → `pair_scope` | v2_terms_scope_real_and_copy | Actual Terms parser rejects Space, copied parser accepts; other Vault checks remain; parser-level counterpart only. | ĐỐI CHỨNG |
| `modular-pair-lifecycle/comparison_bypassed` → `pair_compare_precedes_send` | v6_pairing_independent_screen_actions, v2_copied_qr_external_consent_boundary | Real selected source, comparison and state checks. No exact mutant. | MỘT PHẦN |
| `modular-pair-lifecycle/send_bypassed` → `pair_sent_precedes_accept` | v2_pairing_conformance_daily; v2_pairing_long_shard_0–3 | Missing sent packet/transport denies actual receive. No independent SentCapability field to omit without fabricating valid ciphertext. | MỘT PHẦN |
| `modular-pair-lifecycle/session_reusable` → `pair_accept_once` | v2_pairing_conformance_daily; v2_pairing_long_shard_0–3; v2_replay_with_broken_linear_state_copy | Real typed consumption denies replay, copy duplicated private state accepts twice. | ĐỐI CHỨNG |
| `modular-pair-lifecycle/deadline_ignored` → `pair_expiry_blocks_accept` | v2_deadline_real_and_copy | Actual deadline fail at equality; confirm copy without expiry check accepts. | ĐỐI CHỨNG |
| `modular-pair-origin/signature_ignored` → `pair_terms_origin` | v2_final_context_and_origin_real_and_copies | Wrong signing key authentic transport denied by real verification, copy accepts claimed source. | ĐỐI CHỨNG |
| `modular-pair-secrecy/channel_exposed` → `pair_package_secret` | v2_late_psk_and_retained_responder_ephemeral; v2_replay_with_broken_linear_state_copy | Retained real responder/private state can recover transport; no raw channel secret export or exact ideal channel leak copy. | MỘT PHẦN |
| `modular-pair-secrecy/package_plaintext` → `pair_package_secret` | v2_package_key_transport_real_and_leaking_copy | Copied real send exposes package key; actual package decrypts from leaked key, unrelated raw key denied. No proof of absence of other channel leaks. | ĐỐI CHỨNG |
| `modular-receipt-gate/anchor_ignored` → `receipt_anchor` | RV q_* / r_* / u_*; V0 receipt tests (model-only) | Server receipt verifier/issuer/fork reporter are cfg(test) only; no runtime code to copy. Existing model mutant results do not satisfy actual-code conformance. | CHƯA DỰNG |
| `modular-receipt-gate/scope_ignored` → `receipt_scope` | v8_receipt_replay_bounded_real_gate | V8 actual compound-chain controls: each deployment/account/Space independently varied and opposed; full independent snapshot and producer absent. | MỘT PHẦN |
| `modular-receipt-gate/sequence_ignored` → `receipt_sequence` | v8_receipt_replay_bounded_real_gate | V8 exact next-position control opposed on actual local gate; signed sequence origin absent. | MỘT PHẦN |
| `modular-receipt-gate/content_link_ignored` → `receipt_content_link` | v8_receipt_replay_bounded_real_gate | V8 exact prior-content local check opposed; not signed content provenance. | MỘT PHẦN |
| `modular-receipt-gate/receipt_link_ignored` → `receipt_issuance_link` | v8_receipt_replay_bounded_real_gate | V8 exact prior-issuance local check opposed; not signed receipt provenance. | MỘT PHẦN |
| `modular-receipt-gate/position_ignored` → `receipt_position` | RV q_* / r_* / u_*; V0 receipt tests (model-only) | Server receipt verifier/issuer/fork reporter are cfg(test) only; no runtime code to copy. Existing model mutant results do not satisfy actual-code conformance. | CHƯA DỰNG |
| `modular-receipt-gate/fence_ignored` → `receipt_fence` | RV q_* / r_* / u_*; V0 receipt tests (model-only) | Server receipt verifier/issuer/fork reporter are cfg(test) only; no runtime code to copy. Existing model mutant results do not satisfy actual-code conformance. | CHƯA DỰNG |
| `modular-receipt-gate/content_ignored` → `receipt_content` | RV q_* / r_* / u_*; V0 receipt tests (model-only) | Server receipt verifier/issuer/fork reporter are cfg(test) only; no runtime code to copy. Existing model mutant results do not satisfy actual-code conformance. | CHƯA DỰNG |
| `modular-receipt-gate/key_ignored` → `receipt_key` | RV q_* / r_* / u_*; V0 receipt tests (model-only) | Server receipt verifier/issuer/fork reporter are cfg(test) only; no runtime code to copy. Existing model mutant results do not satisfy actual-code conformance. | CHƯA DỰNG |
| `modular-receipt-replay/next_ignored` → `receipt_sequence_once` | v8_receipt_replay_bounded_real_gate; v8_receipt_replay_one_successor_cas_two_handles | Actual successor check sensitivity red, durable exact-CAS fixture and replay semantics; no authenticated runtime ingress or unbounded proof. | MỘT PHẦN |
| `modular-receipt-origin/scope_ignored` → `receipt_origin` | RV q_* / r_* / u_*; V0 receipt tests (model-only) | Server receipt verifier/issuer/fork reporter are cfg(test) only; no runtime code to copy. Existing model mutant results do not satisfy actual-code conformance. | CHƯA DỰNG |
| `modular-receipt-origin/sequence_ignored` → `receipt_origin` | RV q_* / r_* / u_*; V0 receipt tests (model-only) | Server receipt verifier/issuer/fork reporter are cfg(test) only; no runtime code to copy. Existing model mutant results do not satisfy actual-code conformance. | CHƯA DỰNG |
| `modular-receipt-origin/key_ignored` → `receipt_origin` | RV q_* / r_* / u_*; V0 receipt tests (model-only) | Server receipt verifier/issuer/fork reporter are cfg(test) only; no runtime code to copy. Existing model mutant results do not satisfy actual-code conformance. | CHƯA DỰNG |
| `modular-receipt-origin/signature_ignored` → `receipt_origin` | RV q_* / r_* / u_*; V0 receipt tests (model-only) | Server receipt verifier/issuer/fork reporter are cfg(test) only; no runtime code to copy. Existing model mutant results do not satisfy actual-code conformance. | CHƯA DỰNG |
| `modular-receipt-origin/commit_bypassed` → `receipt_origin` | RV q_* / r_* / u_*; V0 receipt tests (model-only) | Server receipt verifier/issuer/fork reporter are cfg(test) only; no runtime code to copy. Existing model mutant results do not satisfy actual-code conformance. | CHƯA DỰNG |
| `modular-fork-gate/receipt_a_ignored` → `fork_receipt_a` | v7_real_classifier_v2_verified_tokens; sealed compile-fail | Both provenance sides independently opposed by actual classifier controls; test-only V2 token producer. | MỘT PHẦN |
| `modular-fork-gate/receipt_b_ignored` → `fork_receipt_b` | v7_real_classifier_v2_verified_tokens; sealed compile-fail | Both provenance sides independently opposed by actual classifier controls; test-only V2 token producer. | MỘT PHẦN |
| `modular-fork-gate/scope_a_ignored` → `fork_scope_a` | v7_real_classifier_v2_verified_tokens | Actual classifier context/content negative control red; production history/receipt producer absent. | MỘT PHẦN |
| `modular-fork-gate/scope_b_ignored` → `fork_scope_b` | v7_real_classifier_v2_verified_tokens | Actual classifier context/content negative control red; production history/receipt producer absent. | MỘT PHẦN |
| `modular-fork-gate/sequence_a_ignored` → `fork_sequence_a` | v7_real_classifier_v2_verified_tokens | Actual classifier context/content negative control red; production history/receipt producer absent. | MỘT PHẦN |
| `modular-fork-gate/sequence_b_ignored` → `fork_sequence_b` | v7_real_classifier_v2_verified_tokens | Actual classifier context/content negative control red; production history/receipt producer absent. | MỘT PHẦN |
| `modular-fork-gate/key_a_ignored` → `fork_key_a` | v7_real_classifier_v2_verified_tokens | Actual classifier context/content negative control red; production history/receipt producer absent. | MỘT PHẦN |
| `modular-fork-gate/key_b_ignored` → `fork_key_b` | v7_real_classifier_v2_verified_tokens | Actual classifier context/content negative control red; production history/receipt producer absent. | MỘT PHẦN |
| `modular-fork-gate/same_content_freezes` → `fork_different_content` | v7_real_classifier_v2_verified_tokens | Actual classifier context/content negative control red; production history/receipt producer absent. | MỘT PHẦN |
| `modular-fork-gate/report_not_frozen` → `fork_report_freezes` | v7_space_freeze_atomic_cas_cutpoints, v7_space_active_and_frozen_gate_real_mutators | Actual local freeze persistence control red; no production producer or cross-crate live report pipeline. | MỘT PHẦN |
| `modular-fork-lifecycle/active_retained_commit` → `fork_no_commit_after` | v7_space_active_and_frozen_gate_real_mutators, v7_space_lease_and_cas_races | Actual ordinary local-history gate controls red under atomic AnchorStore contract; test-only checkpoint/receipt producer, no server or object destruction integration. | MỘT PHẦN |
| `modular-fork-lifecycle/active_retained_observe` → `fork_no_observe_after` | v7_space_active_and_frozen_gate_real_mutators, v7_space_lease_and_cas_races | Actual ordinary local-history gate controls red under atomic AnchorStore contract; test-only checkpoint/receipt producer, no server or object destruction integration. | MỘT PHẦN |
| `modular-fork-lifecycle/active_retained_destroy` → `fork_no_destroy_after` | v7_space_active_and_frozen_gate_real_mutators, v7_space_lease_and_cas_races | Actual ordinary local-history gate controls red under atomic AnchorStore contract; test-only checkpoint/receipt producer, no server or object destruction integration. | MỘT PHẦN |
| `modular-fork-lifecycle/commit_bypasses_active` → `fork_no_commit_after` | v7_space_active_and_frozen_gate_real_mutators, v7_space_lease_and_cas_races | Actual ordinary local-history gate controls red under atomic AnchorStore contract; test-only checkpoint/receipt producer, no server or object destruction integration. | MỘT PHẦN |
| `modular-fork-lifecycle/observe_bypasses_active` → `fork_no_observe_after` | v7_space_active_and_frozen_gate_real_mutators, v7_space_lease_and_cas_races | Actual ordinary local-history gate controls red under atomic AnchorStore contract; test-only checkpoint/receipt producer, no server or object destruction integration. | MỘT PHẦN |
| `modular-fork-lifecycle/destroy_bypasses_active` → `fork_no_destroy_after` | v7_space_active_and_frozen_gate_real_mutators, v7_space_lease_and_cas_races | Actual ordinary local-history gate controls red under atomic AnchorStore contract; test-only checkpoint/receipt producer, no server or object destruction integration. | MỘT PHẦN |
| `modular-fork-lifecycle/anchor_ignored` → `fork_destroy_requires_anchor` | v7_space_active_and_frozen_gate_real_mutators, v7_space_lease_and_cas_races | Actual ordinary local-history gate controls red under atomic AnchorStore contract; test-only checkpoint/receipt producer, no server or object destruction integration. | MỘT PHẦN |
| `modular-grant-origin/issuer_ignored` → `grant_origin` | v2_grant_origin_and_device_real_and_copies | Same raw signing key with different issuer ID / signature tamper; actual rejects and copy accepts. | ĐỐI CHỨNG |
| `modular-grant-origin/signature_ignored` → `grant_origin` | v2_grant_origin_and_device_real_and_copies | Same raw signing key with different issuer ID / signature tamper; actual rejects and copy accepts. | ĐỐI CHỨNG |
| `modular-grant-secrecy/former_key` → `epoch_key_secret` | v4_grant_checks_current_member_snapshot_before_signing, v2_grant_fresh_material_and_wrong_recipient_control | Exact active view enforced at issuance. No freshness, revocation history or distribution guarantee. | LỆCH |
| `modular-grant-secrecy/former_dek` → `epoch_dek_secret` | v4_grant_checks_current_member_snapshot_before_signing, v2_grant_fresh_material_and_wrong_recipient_control | Exact active view enforced at issuance. No freshness, revocation history or distribution guarantee. | LỆCH |
| `modular-grant-secrecy/former_data` → `epoch_data_secret` | v4_grant_checks_current_member_snapshot_before_signing, v2_grant_fresh_material_and_wrong_recipient_control | Exact active view enforced at issuance. No freshness, revocation history or distribution guarantee. | LỆCH |
| `modular-grant-secrecy/old_key_reused` → `epoch_key_secret` | v2_grant_fresh_material_and_wrong_recipient_control | Fresh real key/DEK blocks old raw material; test-copy reused key/DEK with genuine wrap/encrypt opens. Primitive only; no Space rotation workflow. | ĐỐI CHỨNG |
| `modular-grant-secrecy/old_dek_reused` → `epoch_dek_secret` | v2_grant_fresh_material_and_wrong_recipient_control | Fresh real key/DEK blocks old raw material; test-copy reused key/DEK with genuine wrap/encrypt opens. Primitive only; no Space rotation workflow. | ĐỐI CHỨNG |

## 4. Lệch cần quyết định trước G2

- **Consent**. V6 kiểm tra token riêng từng phía, ràng buộc màn hình và trạng thái dùng một lần. Việc người dùng thực sự nhìn đúng màn hình vẫn bên ngoài core.
- **Membership**. G:250 buộc Active và đúng phiên bản khi cấp. G:303 vẫn kiểm tra ngưỡng dưới khi nhận. Chưa xác minh nguồn và độ mới của danh sách.
- **Receipt/fork**: V7 có classifier thật và local Space history freeze thật trong prototype, nhưng signer/canonical receipt verifier và independent authenticated history producer vẫn chỉ có V2 model. Store giữ marker bằng CAS theo contract, chưa có adapter Space/mạng/FFI hoặc native secure-store qualification. Không nâng KHỚP/G2. Manifest local `Forked` và Store két cá nhân vẫn không phải receipt fork.
- **Secrecy**: partial X-Wing compromise không có export/trace interface; Noise raw transport derivation không có copy DH/AEAD omission, late responder ephemeral control chỉ đối chứng role đối xứng; không suy từ vài ciphertext thất bại thành computational secrecy hay PFS theorem.
- V6 cập nhật cổng cục bộ trên ba253d1; V7 hai theory fork; V8 thêm đối chiếu gate/replay hẹp. Các phần còn lại giữ phạm vi V0, không nâng G2.
