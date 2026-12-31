# G4 — đối chiếu trước khi bổ sung kiểm thử

Mốc `c086004`. Thứ tự theo [G4](../process/gates.md#g4--kiểm-thử-nghiệp-vụ).
§ trỏ [quyết định CTO](../process/cto-decisions-2026-12-20.md), AC trỏ
[ma trận](../process/ac-traceability.md). Tệp tương đối với backend/domain/src
hoặc crate/src ghi rõ. ĐỦ chỉ áp cho mệnh đề hẹp có kết quả chính xác và
kiểm tra trạng thái (hoặc hàm thuần). YẾU gồm cả trường hợp chỉ có bằng
chứng một tầng. THIẾU là chưa xác nhận được test trong phạm vi Y.

| G4 | Luật | Test có trước Y | Mức và giới hạn |
|---|---|---|---|
| 1. AC-01…69 | §17 spec, tất cả phải đạt | Ma trận có 25 dòng domain chính, 24 một phần, 20 trống | THIẾU kiểm chứng liên tầng |
| 1. Khôi phục | §4 sai 5/6/7/8/≥9 chờ 900/3600/14400/43200/86400 s, mở đúng hạn | recovery_key_attempts.rs::cooldown_half_open_boundary_and_rejection_no_mutate | YẾU cần cả ba mốc từng bậc |
| 1. Pending | §6, spec dòng 161/567, chỉ tạo mới, (t−3600,t] ≤5 và (t−86400,t] ≤10 | device_registry.rs::pending_begin_rate_limit_hour_day_boundaries_and_prune_ac28 | YẾU so cả record, +1 độc lập |
| 1. Đích | §11 Active trừ chủ thể hoặc cặp cũ/mới, một email hiện tại | device_registry.rs::enrollment_notification_recipients_table_ac28, device_registry.rs::revoked_notification_recipients_table, device_registry.rs::primary_transferred_notification_recipients_table | YẾU thiếu dispatch thật |
| 1. Registry | [Spec dòng 531](../../spec/spec-ung-dung-ket-anh-video.md#L531), mã lạ opaque, không retry, không ánh xạ HTTP | contracts/src/transport.rs::wire_unknown_code_has_no_transport_and_known_code_uses_registry | ĐỦ tra cứu thuần, chưa tính endpoint |
| 1. Relay | §8/17/19 khai báo 1…5368709120 byte, digest 32 byte khác 0, realtime 3/24h, lưu tạm 3/30 ngày và một slot | relay/src/admission.rs::security_poc_declared_over_relay_max_and_zero_digest_rejected_fail_closed, relay/src/admission.rs::channels_count_separately_and_cancelled_sessions_still_count | YẾU cần so toàn sổ ở cùng giờ, digest thiếu thuộc decoder |
| 1. Grant | §4 B4 cùng giao dịch DB đúng một lần | — | THIẾU DB ngoài Y |
| 2. Tải, đồng thời, retry | AC-13/53/54, ghi lại cùng phần không tính đôi | token-broker/src/fake_provider_client.rs::fake_provider_real_tcp_part_replay_concurrent | YẾU thiếu tải thật |
| 3. Lỗi | AC-54/55/53, 429/503, mất vùng, đứt mạng, chết giữa ghi | proxy/src/dev_read_proxy.rs::actual_client_disconnect_after_last_authorized_frame_is_abort_not_complete, token-broker/tests/dev_transfer_worker.rs::actual_child_kill_after_copy_verify_and_restart_same_destination | YẾU thiếu chuỗi lỗi và mất vùng |
| 4–5. Nâng cấp, khôi phục | AC-56/58, O10 RPO ≤15 phút, RTO ≤4 giờ | — | THIẾU app và diễn tập DB ngoài Y |
| 6. OTP và IDOR | §4 phiên OTP giới hạn, đúng actor và space | sensitive_action.rs::interim_matrix_export_change_email_defensive_promote | YẾU thiếu API |
| 7. Quota | §3 đặt chỗ 24h tính ngay, thành viên ≤25%, hết hạn không commit, không đếm đôi | upload.rs::cto_policy_bounds_reservation_ttl_plus_minus_one_extremes, quota_ledger.rs::reserve_convert_release_lifecycle_and_totals_exact | YẾU thiếu giao dịch xuyên sổ |
| 7. Vòng đời | §3/12 rút pending nhả suất ngay, quá 7 ngày khóa, hold/delete 30 ngày phải có đường thoát kiểm toán | quota_ledger.rs::qa_recovery_hold_late_observe_deadline_plus_one_release_once | YẾU lifecycle/invite ngoài Y |
| 7. OTP | §4 trần từng chiều và 5/giờ toàn cục, thay challenge, kế thừa reauth và binding một lần | otp_passkey_defence.rs::one_in_flight_admission_and_stale_admission_counts_one_failure | YẾU chưa đủ giao dịch |
| 7. Đổi email | §5 chặn theo phiên/máy, giữ hủy phòng thủ, 24h sau hủy, 3/30 ngày, chỉ upload space riêng, cấm chia sẻ và đổi vật liệu/đích | email_change.rs::reinitiation_cooldown_boundary_both_paths_ac47, email_change.rs::initiation_rate_limit_fourth_and_window_expiry_ac47 | YẾU chưa đủ mọi consumer |
| 7. Thiết bị | §6 máy chính hoặc khôi phục, đối chiếu fingerprint/nền tảng, cảnh báo 2, tối đa 3/24h | device_registry.rs::enrollment_rate_limit_sliding_window_warning_and_rehydrate_span, device_registry.rs::pending_device_happy_consume_once_exact_fingerprint_platform_ac28 | YẾU thiếu UI và dispatch |
| 7. Sao lưu | §7 reauth đổi đích, thông báo, cảnh báo một miền, pin ≤30 ngày, purge/mã hóa lại khi xoay | vault_backup.rs::qa_pin_ttl_finish_observe_symmetric_matrix | YẾU thiếu provider |
| 7. Chuyển | §8 promote tươi, báo nguồn, hủy 24h, đích 7+7 ngày, trần theo két | device_registry.rs::cto_d5_promote_transplant_each_axis_and_deadline_boundaries, relay/src/admission.rs::package_cap_small_large_zero_and_overflow | YẾU thiếu tích hợp |
| 7. Đóng và log | §9/11/13 thả email tách hủy token, hủy lời mời/thông báo theo account, log từ joined_at, giữ chứng cứ tối thiểu | account_closure.rs::revoked_one_and_two_connections | YẾU thiếu liên kết |
| 8. H1 F1/F10 B3 | §14 tối đa 4 vé/thiết bị/space và 20/tài khoản, cấp ≤60/phút/tài khoản, ≤64 MiB/vé, giữ slot tới kết thúc/abort/hạn ≤90s. Sau commit thu hồi tính phần còn lại (thiếu số đo tính cả khoảng) ≤256 MiB/thiết bị/space và 1,25 GiB/tài khoản | access_ticket.rs::mark_grace_inflight_served_partial_zero_full_missing_and_invalid, proxy/src/dev_read_proxy.rs::real_deadline_truncates_slow_stream_after_exactly_one_chunk | YẾU thiếu bốn stream qua thu hồi |
| H2 F9 | §14 ticket ID, nonce PoP, byte và in-flight cùng giao dịch. Khớp account, membership_version, audience, phiên bản, hash, epoch, policy, không tái dùng ID, hai instance/vùng và restart không dùng lại | access_ticket.rs::ttl_boundaries_consume_observe_finish_deadline | YẾU thiếu kho dùng chung |
| H3 F1/F2 B4 | §14 kiểm thiết bị, tài khoản, phiên, membership, policy, epoch, phiên bản membership/manifest tại commit, hai thứ tự thu hồi và xóa, cách ly, quét orphan | upload.rs::historical_binding_rehydrate_after_revocation_cancel_abort_expire_cleanup_once | YẾU thiếu race DB |
| H4 F5 B2 | §11/13 cựu thành viên mặc định không nhận, ngoại lệ ID một lần, chủ máy chính + reauth hoặc ops tươi, hai người khác nhau, claim một lần kiểm lại fence/membership_version cả khi gửi. Rời space hủy subscription và pending, giữ token thiết bị | notification_delivery.rs::former_recipient_closed_table_enqueue_and_rehydrate | YẾU thiếu dispatch |
| H5 F3 B6 | §7/14 áp dòng chặt nhất, xoay epoch/DEK và mã hóa lại, Locked hoặc feed mất không cấp byte mới, cắt kid | proxy/src/dev_read_proxy.rs::provider_bytes_suppressed_if_lock_commits_before_egress | YẾU thiếu G2 và vận hành |
| H6 F4 B1/B5 | §10/14 đối chiếu sequence/hash/fence độc lập, hai receipt server ký mâu thuẫn cùng sequence mới Frozen và tăng fence. Giới hạn báo sai, chỉ đọc neo chung, chặn ghi, giữ phòng thủ, mở sau B1 và chọn nhánh có kiểm toán | — | THIẾU bằng chứng liên tầng |
| H7 F6 B4 | §4 enum máy chính và reauth, bind phiên bản/hash/fence, promote tươi, email cũ đơn độc không đủ | sensitive_action.rs::interim_matrix_export_change_email_defensive_promote | YẾU thiếu commit nguyên tử |
| H8 F7/F8 | §2 DMARC reject 100%, sp/np reject, psd=n, kiểm domain cha/con, DKIM d= và envelope đúng, SPF -all, staging allowlist còn hạn và trong trần, không forward/shared/OTP thật, tiền tố [STAGING], credential giới hạn | — | THIẾU vận hành ngoài Y |
| F11 | AC-37/52/61 cần đủ B3/B5/B2 | xem H1/H6/H4 | THIẾU liên tầng |
| 9. Tranh chấp | §3/6/12 một thắng một lỗi rõ, không hai máy chính, dùng lại lời mời hay vượt quota | upload.rs::security_poc_two_reserves_on_stale_snapshot_need_caller_cas | YẾU cần hai thứ tự, CAS ngoài Y |
| 10. Đầy sổ | §10 200000 mục, làn 5%, không evict, chạm cap chặn ghi mới | operation_ledger.rs::emergency_lane_cap100_ordinary95_emergency100_retry_conflict_and_small_cap, space_operation_ledger.rs::qa_emergency_lane_cap_matrix_19_20_21_99_100_101_entry_point | YẾU cần kiểm tiếp tục sau khôi phục |
| 10. Lưu trữ | §10 cảnh báo 80%, phụ 10/25%, 4/2 KiB, checkpoint trước nhả, archival và hàng đợi bền, purge hằng ngày trừ operation, tombstone 180 ngày khóa riêng, epoch ≥365 ngày | notification_delivery.rs::purge_terminal_retention_boundary_tombstone_no_revive | THIẾU các cơ chế vận hành |
| 11. Email | §11 tối đa 8 lần/72h, claim 60s, nhân đôi từ 60s trần 6h ±20%, hết tuổi cảnh báo, không tắt, payload loại + ID nội bộ | notification_delivery.rs::qa_boundary_seconds_ttl_age_backoff_jitter_retry_after, notification_delivery.rs::qa_long_chain_alternating_reclaim_retry_rehydrate_exact_symmetry | YẾU cần chuỗi chính sách chuẩn và worker |

### Đối chiếu chi tiết theo tầng trước Y

| Mục | Điều kiện | Test có trước Y | Mức |
|---|---|---|---|
| AC-28 | §11 kênh và đích hợp lệ khi enqueue và dựng lại | notification_delivery.rs::pending_device_matrix_negative_enqueue_and_rehydrate_ac28, notification_delivery.rs::revoked_primary_transferred_matrix_negative_enqueue_and_rehydrate | YẾU chưa kiểm worker |
| AC-53 | §3 hạn 86400 giây, commit đúng hạn bị chặn | upload.rs::commit_deadline_boundaries_and_state | YẾU fixture 3600 giây |
| AC-54/55 | §3 ghi lại sau mất ACK không tính đôi | quota_ledger.rs::idempotency_every_operation_exact_retry_and_conflicts, relay/src/disk_store.rs::process_kill_reopens_owner_and_recovers_part | YẾU chưa có quota và provider trong một giao dịch |
| §4 | 5 challenge/giờ chung, hủy challenge cũ cùng mục đích | otp_passkey_defence.rs::account_hourly_cap_shared_across_purposes_and_identities, otp_passkey_defence.rs::new_challenge_supersedes_old_same_purpose_other_identity | YẾU thiếu giới hạn IP/email endpoint |
| §5/7 | Giữ quyền hủy phòng thủ, kiểm hạn chế khi cấu hình đích | email_change.rs::qa_cancel_trust_session_matrix_and_exact_error_order, sensitive_action.rs::email_change_wait_initiator_axis_matrix_30_enums, vault_backup.rs::configure_rejects_unknown_kind_secondary_and_pending | YẾU thiếu thông báo và kiểm miền lỗi |
| §8/19 | Lưu tạm ghép cặp 900 giây, tải lên 86400 giây, giữ 7 ngày, lease ≤60 giây và không quá hạn giữ | vault_transfer.rs::cto_relay02_checked_limits_floor_and_maximum, relay/src/egress_plan.rs::exact_grid_count_and_lease_limits | YẾU thiếu giao dịch và đồng hồ DB |
| §9/13 | Tách token/email, log từ lần tham gia hiện tại | account_closure.rs::qa_effects_exact_every_terminal_path_token_email_once, space_audit_log.rs::entries_visible_only_for_current_owner_and_member | YẾU kiểm tư cách hiện tại chưa đủ cho joined_at |
| H1/H2 | §14 các giới hạn 4, 20 và 60 độc lập | access_ticket.rs::outstanding_device_space_4_5_inflight_holds_slot, access_ticket.rs::outstanding_account_20_21_inflight_holds_slot, access_ticket.rs::issue_rate_60_61_window_edge_and_rejections_not_counted | YẾU thiếu CAS qua vùng |
| H5 | §14 B3 Locked cắt ngay, không ân hạn | access_ticket.rs::mark_immediate_account_and_space_locked_cut_issued_inflight | YẾU thiếu feed thật |
| H7 | §4 ma trận thao tác × vai trò × phương thức | sensitive_action.rs::exhaustive_action_trust_method_matrix | YẾU thiếu giao dịch DB |
| §10 | Nhật ký account 365 ngày, space 90 ngày, trần 50000, đầy không ghi đè | account_audit_log.rs::cap_log_full_and_closing_kinds_exceed_by_at_most_two, account_audit_log.rs::qa_retention_second_boundaries_prefix, space_audit_log.rs::qa_retention_stepwise_exact_plus_minus_one_second, space_audit_log.rs::log_full_fail_closed_no_overwrite_retry_still_recognized | YẾU retention account thử ở 60 giây, chưa có archival |
| §11 | Retry-after là sàn, jitter ±floor(20% backoff), không hẹn lại thì jitter 0 | notification_delivery.rs::jitter_signed_floor_bounds_retry_after_floor_and_exact_retry_sign, notification_delivery.rs::qa_extreme_policy_overflow_matrix_no_mutation_no_consume | YẾU chưa có chuỗi email chuẩn |

### Khác biệt tài liệu

CTO dòng 475 ghi 34 mã ở mốc 22/12. Spec dòng 531 ghi 36 mã.
contracts/src/lib.rs::registry_is_exactly_32_domain_plus_1_app_plus_4_transport_codes
kiểm 37 mã. Điều kiện chung là mã lạ không có transport. Không dùng số lượng
ở mốc này để phán tính đúng của mốc khác.

§17 mô tả ngân sách lưu tạm của slice 0024 bằng trần gói. §19 ghi
trần gói cộng max(16 MiB, floor(10%)) và nêu cần migration mới. Không
dùng một công thức làm bằng chứng cho cả hai phiên bản.

## Y2 — kết quả sau mốc 7729ae0

Hai test từng đỏ giữ nguyên toàn bộ thân hàm. Phạm vi dưới đây là domain
với dữ liệu giả. G4 và kiểm chứng liên tầng vẫn mở.

| Luật | Test | Kết quả và giới hạn |
|---|---|---|
| AC-12, §3, spec 431 | quota_ledger.rs — g4_member_contribution_counts_committed_and_reserved_together, g4_member_isolation_rounding_and_retry | Used + Reserved của cùng actor trong cùng space không vượt floor(limit/4). Gói free cho 1.342.177.280 byte. Vượt trả AppQuotaExceeded kèm số byte thiếu. Exact retry sau dựng lại không cộng đôi. |
| Hoàn phần đóng góp | g4_member_credit_requires_confirmed_release | Hủy hoặc quá hạn chỉ hoàn sau UploadClosed. Mục đang giữ xóa vẫn tính qua 24 giờ cho tới ItemDeleted. Kiểm thời hạn và chứng cứ dọn thuộc nguồn xác nhận. |
| Vai trò và chuyển chủ | g4_member_transfer_preserves_excess_and_changes_exemption | Giữ dữ liệu của chủ cũ vượt trần, chặn ghi thêm, miễn chủ mới. Dựng lại từ sổ đã chuyển. |
| Số học và cạnh tranh | g4_member_large_limit, g4_member_contenders_share_one_byte | Tổng u128, giới hạn u64::MAX, hai luồng trên một sổ có khóa. Chưa chứng thực cạnh tranh trong PostgreSQL. |
| §11, spec 462 | notification_delivery.rs — g4_security_email_expiry_alert, g4_expiry_from_wait_retry_and_abandoned_claim | Quan sát hoặc claim quá tuổi từ Pending, RetryScheduled và Claimed đã hết TTL. NotificationExpired đi trước đúng một AlertOperations. Retry sau dựng lại trả AlreadyApplied. |
| Ranh giới và dữ liệu khôi phục | g4_expiry_respects_live_claim_and_retry_deadline, g4_expiry_rejects_infeasible_claim_history, g4_expiry_excludes_standard_email_and_security_push | Claim còn sống được giữ tới hết TTL. Backoff hoặc Retry-After vượt tuổi cũng phát cảnh báo. Chặn fingerprint bất khả thi và lớp cảnh báo trình như lỗi provider. Push bảo mật và email thường giữ hành vi cũ. |

Cảnh báo hết tuổi chỉ dành cho email Security. Loại SecurityEmailExpired và
delivery_id dùng cho hàng đợi nội bộ. Số lần thử thuộc metadata hiệu ứng,
không đưa vào nội dung gửi. Không có địa chỉ email. Bảo đảm đúng một lần
ở đây áp dụng cho hiệu ứng domain khi ghi, còn việc phát ra ngoài cần
outbox bền vững cùng giao dịch.

PostgreSQL đã theo cùng quy tắc từ migration 0073 và 0074:

- 0073 tính trần 25% theo tài khoản, space và người góp ngay lúc giữ chỗ.
  Fixture chỉ có gói miễn phí nên SQL từ chối mọi hạn mức trên 5 GiB, chặt hơn
  mô hình domain. Gói trả phí cần migration mới và nguồn hạn mức đã xác minh.
  Trần là điều kiện lúc giữ chỗ, không sửa dữ liệu vượt trần có từ trước.
- 0074 ghi đúng một biên nhận khi email bảo mật hết hạn. Worker có adapter
  `publish_security_email_expiry_alert`: đọc biên nhận đã commit, nhả khóa DB,
  gửi thông báo đã rút gọn bằng khóa SHA-256 theo miền phiên bản riêng và ID
  biên nhận bất biến, rồi chỉ xác nhận đúng hàng sau khi sink trả lại đúng khóa.
  Lỗi, phản hồi không khớp, timeout và restart không được coi là đã gửi; lần
  thử lại giữ nguyên khóa. Cạnh tranh có thể gửi lặp nhưng DB chỉ ACK một lần.
  Sink tin cậy phải xác thực phản hồi và loại trùng bền theo khóa trong namespace
  của deployment; chưa có provider, người nhận hay vòng lặp production, nên
  không khẳng định cảnh báo đã tới người trực. 0074 không bù cảnh báo cho dòng
  đã hết hạn từ trước.

Kiểm độ nhạy trên bản sao tạm với thư mục build riêng. Bản nền xanh.
Mỗi lần chỉ đổi một điều kiện và cả 18 biến thể đều làm assertion đỏ.

- Quota gồm 8 biến thể về space, actor, miễn chủ, trạng thái còn tính,
  dấu so sánh tại trần, bỏ trần, bỏ tổng đã có và số byte thiếu.
- Email gồm 10 biến thể về kênh, ưu tiên, phát cảnh báo, hai đường claim,
  số lượt, thời điểm quan sát, thời điểm thao tác, hạn tuổi và tính khả thi
  của lịch sử trước khi hết hạn.
