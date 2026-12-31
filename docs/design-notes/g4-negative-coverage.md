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
| 1. Pending | §6 chỉ tạo mới, (t−3600,t] ≤5 và (t−86400,t] ≤10 | device_registry.rs::pending_begin_rate_limit_hour_day_boundaries_and_prune_ac28 | YẾU so cả record, +1 độc lập |
| 1. Đích | §11 Active trừ chủ thể hoặc cặp cũ/mới, một email hiện tại | device_registry.rs::enrollment_notification_recipients_table_ac28, device_registry.rs::revoked_notification_recipients_table, device_registry.rs::primary_transferred_notification_recipients_table | YẾU thiếu dispatch thật |
| 1. Registry | §16, mã lạ opaque, không retry, không ánh xạ HTTP | contracts/src/transport.rs::wire_unknown_code_has_no_transport_and_known_code_uses_registry | ĐỦ tra cứu thuần, chưa tính endpoint |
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
| 8. H1 F1/F10 B3 | §14 4/20/60, giữ slot tới kết thúc, hạn ≤90s, tính phần còn lại ≤256 MiB và 1,25 GiB | access_ticket.rs::mark_grace_inflight_served_partial_zero_full_missing_and_invalid, proxy/src/dev_read_proxy.rs::real_deadline_truncates_slow_stream_after_exactly_one_chunk | YẾU thiếu bốn stream qua thu hồi |
| H2 F9 | §14 tiêu thụ nguyên tử, PoP và binding, hai instance/vùng và restart không dùng lại | access_ticket.rs::ttl_boundaries_consume_observe_finish_deadline | YẾU thiếu kho dùng chung |
| H3 F1/F2 B4 | §14 kiểm actor/fence tại commit, hai thứ tự thu hồi và xóa, cách ly, quét orphan | upload.rs::historical_binding_rehydrate_after_revocation_cancel_abort_expire_cleanup_once | YẾU thiếu race DB |
| H4 F5 B2 | §11/13 mặc định không gửi cựu thành viên, hai người duyệt, claim một lần kiểm lại membership, tách subscription/token | notification_delivery.rs::former_recipient_closed_table_enqueue_and_rehydrate | YẾU thiếu dispatch |
| H5 F3 B6 | §7/14 áp dòng chặt nhất, xoay epoch/DEK và mã hóa lại, Locked hoặc feed mất không cấp byte mới, cắt kid | proxy/src/dev_read_proxy.rs::provider_bytes_suppressed_if_lock_commits_before_egress | YẾU thiếu G2 và vận hành |
| H6 F4 B1/B5 | §10/14 đối chiếu neo, hai receipt mâu thuẫn cùng sequence mới Frozen, chặn ghi, giữ phòng thủ | — | THIẾU bằng chứng liên tầng |
| H7 F6 B4 | §4 enum máy chính và reauth, bind phiên bản/hash/fence, promote tươi, email cũ đơn độc không đủ | sensitive_action.rs::interim_matrix_export_change_email_defensive_promote | YẾU thiếu commit nguyên tử |
| H8 F7/F8 | §2 DMARC reject 100%, sp/np reject, psd=n, DKIM/SPF, staging allowlist còn hạn, không forward/OTP thật, tiền tố [STAGING] | — | THIẾU vận hành ngoài Y |
| F11 | AC-37/52/61 cần đủ B3/B5/B2 | xem H1/H6/H4 | THIẾU liên tầng |
| 9. Tranh chấp | §3/6/12 một thắng một lỗi rõ, không hai máy chính, dùng lại lời mời hay vượt quota | upload.rs::security_poc_two_reserves_on_stale_snapshot_need_caller_cas | YẾU cần hai thứ tự, CAS ngoài Y |
| 10. Đầy sổ | §10 200000 mục, làn 5%, không evict, chạm cap chặn ghi mới | operation_ledger.rs::emergency_lane_cap100_ordinary95_emergency100_retry_conflict_and_small_cap, space_operation_ledger.rs::qa_emergency_lane_cap_matrix_19_20_21_99_100_101_entry_point | YẾU cần kiểm tiếp tục sau khôi phục |
| 10. Lưu trữ | §10 cảnh báo 80%, phụ 10/25%, 4/2 KiB, checkpoint trước nhả, archival và hàng đợi bền, purge hằng ngày trừ operation, tombstone 180 ngày khóa riêng, epoch ≥365 ngày | notification_delivery.rs::purge_terminal_retention_boundary_tombstone_no_revive | THIẾU các cơ chế vận hành |
| 11. Email | §11 tối đa 8 lần/72h, claim 60s, nhân đôi từ 60s trần 6h ±20%, hết tuổi cảnh báo, không tắt, payload loại + ID nội bộ | notification_delivery.rs::qa_boundary_seconds_ttl_age_backoff_jitter_retry_after, notification_delivery.rs::qa_long_chain_alternating_reclaim_retry_rehydrate_exact_symmetry | YẾU cần chuỗi chính sách chuẩn và worker |

§17 mô tả ngân sách lưu tạm của slice 0024 bằng trần gói. §19 ghi
trần gói cộng max(16 MiB, floor(10%)) và nêu cần migration mới. Không
dùng một công thức làm bằng chứng cho cả hai phiên bản.
