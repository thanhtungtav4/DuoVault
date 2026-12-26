//! Tiêu thụ grant nhạy cảm nguyên tử (residual #22): một
//! [`SensitiveActionGrant`] dùng đúng một lần cho đúng
//! action/param/fence/audience/actor, ở tầng app dev-store.
//!
//! # Hợp đồng
//!
//! - Khóa tiêu thụ là `(account_id, operation_id)`: `operation_id` là
//!   nonce dùng một lần của grant §4.4. Lần trình đầu tiên **chiếm**
//!   khóa vĩnh viễn trong sổ, kể cả khi bị từ chối vì lệch
//!   action/param/fence/audience/actor, cờ thử lại, binding không hợp
//!   lệ hay ngoài cửa sổ — bằng chứng đã trình bị cháy, đúng ngữ nghĩa
//!   cổng nhạy cảm. Lần trình sau với cùng khóa, kể cả exact-retry
//!   trùng mọi trục hay A-B-A quay lại tuple cũ, đều
//!   [`AtomicGrantError::AlreadyConsumed`]: exact-retry không dùng lại
//!   grant, muốn thử lại phải xác thực lại và mint grant mới với
//!   `operation_id` mới (trừ ngoại lệ thử lại đổi email đang chờ ở
//!   domain, vẫn mint grant mới). Ngoại lệ phía store sổ thiết bị:
//!   ack `AlreadyApplied` exact-retry với grant tươi khi bản ghi
//!   `Applied` chứng minh + fingerprint domain exact (không hiệu
//!   ứng mới, không ghi sổ); `consume` standalone không ack.
//! - Tuple exact đối chiếu: tài khoản, thiết bị actor (`Option`, máy
//!   lạ `None` không khớp thiết bị nào), phiên đăng nhập presenter
//!   ([`AuthSessionId`] non-`Option`: grant không bind phiên hoặc
//!   bind phiên khác đều lệch, fail-closed — grant mint trong phiên
//!   này không tiêu thụ được ở phiên khác dù cùng tài khoản/thiết
//!   bị), action (gồm đích trong enum),
//!   [`SensitiveGrantBinding`] nguyên khối (param/fence/audience
//!   digest + phiên bản) và cờ `pending_email_change_retry`. Kỳ vọng
//!   ([`ExpectedGrantUse`]) do aggregate đích suy từ trạng thái server
//!   trong cùng giao dịch, **không** chép từ request/grant trình lên:
//!   chép từ grant thì đối chiếu tự khớp và vô nghĩa.
//! - Nguyên tử trong một tiến trình: hai pha prepare/commit, mỗi
//!   pha một lần khóa [`Mutex`], commit kiểm lại trùng khóa/đầy/
//!   tràn generation (mô phỏng CAS `INSERT ... ON CONFLICT DO
//!   NOTHING` trên ràng buộc duy nhất của CSDL); store sổ thiết bị
//!   giữ khóa store suốt prepare → domain → commit nên nguyên tử
//!   phía store. `generation` tăng đơn điệu cho mỗi lần chiếm
//!   khóa. Hai thread trình cùng khóa đồng thời: đúng một lần
//!   chiếm được, còn lại `AlreadyConsumed`.
//! - Rehydrate fail-closed toàn phần: bất kỳ bản ghi nào trùng khóa,
//!   trùng/hở `generation` (phải liên tục `1..=n`, hở số là bản ghi đã
//!   bị xóa), binding lạ/digest 0, cửa sổ grant không hợp
//!   lệ hay `consumed_at` mâu thuẫn kết cục đều từ chối **toàn bộ**
//!   sổ, không nạp một phần. Sổ đầy/tràn generation/mutex poison đều
//!   fail-closed, không ghi đè bản ghi cũ.
//! - Snapshot rehydrate còn phải khớp checkpoint độc lập
//!   [`ExpectedAtomicGrantBinding`]: số bản ghi phải đúng bằng
//!   `last_generation` kỳ vọng, lệch bất kỳ chiều nào (cắt đuôi sổ,
//!   rollback về snapshot cũ, sổ rỗng mà checkpoint dương) đều
//!   [`AtomicGrantError::SnapshotMismatch`]. Tầng gọi **phải** lưu
//!   `last_generation` độc lập với records và cập nhật nó cùng lúc
//!   với mỗi lần `consume` chiếm khóa; lưu checkpoint chung một blob
//!   với records thì kẻ cắt/rollback blob sửa cả hai cùng lúc và đối
//!   chiếu vô tác dụng.
//!
//! # Giới hạn trung thực / residual G1
//!
//! - Đây là sổ dev trong bộ nhớ một tiến trình, handle clone
//!   inject tường minh vào cả store sổ thiết bị fake lẫn kho dev
//!   fake lúc dựng (cùng một handle, như sổ phiên): phía bundle
//!   đã nối revoke + enroll phê duyệt máy chính, hai pha
//!   prepare/commit trong cùng critical section store; phía kho
//!   dev đã nối consumer `change_configuration` fake
//!   (endpoint/limiter/journal cấu hình + composite domain năm
//!   aggregate, prepare/commit cùng critical section kho dev,
//!   BLOCK HTTP/G1 còn nguyên, residual ở doc endpoint/kho). Miswiring
//!   hai ledger riêng cho hai store (mỗi store một
//!   `AtomicGrantLedger::new`) là split-brain replay: khóa cháy/
//!   áp dụng phía bundle không nhìn thấy phía kho dev và ngược
//!   lại, type system không chặn được vì cả hai đều là handle hợp
//!   lệ — kỷ luật wiring + test chéo một handle là hàng rào duy
//!   nhất ở tầng fake này. Cổng trước `prepare` từ chối thì
//!   không cháy khóa, domain/prep
//!   từ chối sau `prepare` exact thì không ghi sổ — lệch có chủ
//!   đích so với `consume` standalone ở trên, khớp transaction
//!   DB thật rollback staging), chưa nối router/binary/persistence
//!   (restart mất sổ cùng store), không phải bằng chứng
//!   G1/production/AC.
//!   G1 phải thay bằng giao dịch CSDL thật: chiếm khóa, đối chiếu
//!   hash/fence/actor và hiệu ứng aggregate trong **cùng một giao
//!   dịch** (ràng buộc duy nhất `(account_id, operation_id)`), nếu
//!   không crash giữa tiêu thụ và hiệu ứng sẽ cháy grant không hiệu
//!   ứng hoặc hiệu ứng không tiêu thụ. Sổ này chỉ khóa hợp đồng và
//!   thứ tự kiểm.
//! - **F1 (Medium) đã đóng ở tầng fake:** token
//!   `PreparedGrantConsumption` bind ledger identity của sổ đã
//!   `prepare` bằng `Weak` tới chính allocation của sổ (clone
//!   cùng handle khớp, `new`/`rehydrate` là identity mới dù nội
//!   dung giống hệt, identity không persist/export). Cả
//!   `commit_burn` lẫn `commit_applied` kiểm identity **trước
//!   mọi kiểm khác** (kind/poison/trùng khóa/đầy/tràn
//!   generation): token commit vào sổ khác instance bị
//!   [`AtomicGrantError::LedgerMismatch`], không ghi sổ nguồn
//!   lẫn sổ nhận, token tiêu hao theo move, grant không cháy
//!   (prepare tươi trên sổ đúng vẫn áp dụng được). Đây là lỗi
//!   lắp ráp nội bộ: caller phải fail-closed, không swap hiệu
//!   ứng/ack/auto-retry che lỗi. Đường ack `AlreadyApplied`
//!   không commit nên caller phải gọi `verify_prepared` trên
//!   sổ của mình trước khi ack theo token ack-candidate —
//!   token là bearer-proof phân loại của sổ đã prepare, ack
//!   trong ngữ cảnh sổ khác bị `LedgerMismatch` fail-closed.
//!   F1 đóng **không** tự mở wiring
//!   consumer mới nào ngoài consumer `change_configuration`
//!   fake đã nối theo hợp đồng verify-ack này (BLOCK HTTP/G1
//!   còn nguyên) và không chặn split-brain inject hai ledger
//!   riêng cho hai store (mỗi store prepare+commit nhất quán
//!   trên sổ của mình, token không bao giờ chéo — kỷ luật
//!   wiring + test chéo một handle vẫn là hàng rào duy nhất).
//! - **F2 (Low, retained-handle export oracle) đóng ở tầng
//!   biên crate ngoài:** `export_snapshot`/`len`/`is_empty`
//!   thu `#[cfg(test)] pub(crate)` (không caller production,
//!   không `pub(crate)` trần), cả 12 field của
//!   [`ConsumedGrantRecord`] và
//!   [`ExpectedAtomicGrantBinding::last_generation`] thu
//!   `pub(crate)`; `Clone` + `new` và các type
//!   `AtomicGrantLedger`/`ConsumedGrantRecord`/
//!   `ExpectedAtomicGrantBinding`/`GrantConsumptionOutcome`
//!   (kèm re-export ở `lib.rs`) giữ `pub` để inject/nameable.
//!   Ngoài crate, clone giữ lại sau inject không còn đọc được
//!   records/checkpoint/số khóa qua các hàm/field trên —
//!   qualifier: đây không phải tuyên bố hết oracle toàn hệ
//!   thống. Cấm API `pub` tương lai trả
//!   `ConsumedGrantRecord`/`ExpectedAtomicGrantBinding` theo
//!   giá trị mà không review lại: cầm được giá trị kèm
//!   `Clone`/`Copy` là sao chép được ngoài crate dù field
//!   `pub(crate)`. Residual: code trong lib crate vẫn trusted
//!   (`contains`/`prepare`/`commit` `pub(crate)` theo thiết
//!   kế, test trong crate dùng export), code tương lai có thể
//!   re-add export/getter nếu review sót; clone giữ lại vẫn là
//!   wiring authority (transplant handle sang store khác,
//!   split-brain bằng `new` sổ riêng) nên drop clone thừa sau
//!   inject vẫn nên làm như defense-in-depth, chỉ là không còn
//!   load-bearing cho read-oracle ngoài crate; cấm phát tán
//!   clone và cấm đưa handle/snapshot ra endpoint/DTO/API/log.
//!   Asymmetry có chủ đích: export chỉ `cfg(test)` trong khi
//!   `rehydrate` là `pub(crate)` production (chưa caller) —
//!   persistence thật phải reintroduce production export
//!   trong lib crate này kèm access control, lưu checkpoint
//!   tách khỏi records và cập nhật cùng lúc với mỗi lần chiếm
//!   khóa, không dùng tuple records+checkpoint chung một
//!   blob. BLOCK persistence/HTTP còn nguyên; rollback cả
//!   records lẫn checkpoint hay thay nội dung giữ nguyên số
//!   lượng vẫn không phát hiện được ở tầng này, chờ G1 DB thật.
//! - **F3 (Low, finding sổ grant từ aa52192; phân biệt F3 của
//!   spec VMK/DEK) đã pin fail-closed ở tầng fake/biên hai
//!   consumer hiện tại:** sổ grant dùng chung bị mutex poison
//!   thì mọi đường grant của hai consumer hiện tại — bundle
//!   enroll phê duyệt/revoke kèm ack exact-retry, kho dev
//!   `change_configuration` kèm ack exact-retry — bắt đầu
//!   hoặc chưa qua gate sổ sau poison đều fail-closed
//!   generic, không ack, không hiệu ứng mới. Thao tác
//!   in-flight đã qua peek/verify của sổ trước poison có thể
//!   hoàn tất/ack theo linearization của chính thao tác đã
//!   authorize đó (một số đường không recheck ở đuôi), nhưng
//!   không sinh hiệu ứng mới ngoài thao tác ấy. Không
//!   recovery: cấm `into_inner`/`clear_poison`/swap handle để
//!   hồi phục; sổ brick vĩnh viễn tới restart, đánh đổi
//!   availability có chủ đích, severity Low giữ nguyên. Ba
//!   đường non-grant peek `contains` (enroll recovery-key,
//!   `promote_primary`, `prepare_effectuate_promote_complete`)
//!   cũng brick theo cùng cơ chế khi bắt đầu/chưa qua peek
//!   sau poison (in-flight đã qua peek trước poison như
//!   trên); đường không chạm sổ đã pin
//!   bằng test — `register_session` + `generation` phía
//!   bundle, `insert_space_slot` phía kho dev — không brick
//!   theo cơ chế này. Residual: `commit_burn` phía kho dev
//!   nuốt lỗi nên trong cửa sổ race-poison kết cục vẫn
//!   generic/không hiệu ứng nhưng khóa có thể chưa cháy;
//!   admission limiter của endpoint chạy trước bound nên lần
//!   gọi gặp poison/exact-retry vẫn đốt quota; poison chỉ
//!   sinh từ panic khi giữ lock, không tuyên bố điều đó không
//!   thể xảy ra; consumer grant tương lai bắt buộc đi qua
//!   prepare/verify/commit kèm test poison riêng; G1 thay
//!   bằng giao dịch CSDL thật.
//! - Domain không tính lại digest: `param_digest`/`fence_digest`/
//!   `audience_digest` do server tính (bảng chuẩn hóa CTO-AUTH-01 mục
//!   4); sổ chỉ đối chiếu exact và kiểm phiên bản/digest khác 0.
//!   Thuật toán digest khóa ở G2, module này không khóa crypto.
//! - Bản ghi tiêu thụ giữ vĩnh viễn theo khóa (chống replay/A-B-A);
//!   chính sách lưu trữ/xóa tombstone là quyết định G1/G6, sổ dev chỉ
//!   có trần số bản ghi fail-closed khi đầy.
//! - Checkpoint `last_generation` chỉ phát hiện lệch **số lượng** bản
//!   ghi so với mốc tầng gọi lưu độc lập. Residual G1: rollback cả
//!   records lẫn checkpoint về cùng một mốc cũ, hoặc thay nội dung
//!   bản ghi mà giữ nguyên số lượng, đều không phát hiện được ở tầng
//!   này; chống các ca đó thuộc giao dịch/ràng buộc CSDL thật ở G1,
//!   module này không dựng hash-chain và không khóa crypto.
//! - Lỗi phân biệt lý do chỉ cho nội bộ server; ra ngoài chỉ trả
//!   [`AtomicGrantError::public_code`] generic duy nhất, cấm đưa
//!   `Debug` của lỗi/bản ghi/grant ra API hay log (oracle trạng thái).
//!
//! [`Mutex`]: std::sync::Mutex
//!
//! # Tripwire visibility `rehydrate`/`from_storage` đã thu hẹp
//!
//! `AtomicGrantLedger::rehydrate` (arity 3)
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
//! use duovault_app::atomic_grant::AtomicGrantLedger;
//! let _ = AtomicGrantLedger::rehydrate(todo!(), todo!(), todo!());
//! ```
//!
//! Tripwire mint `compile_fail` dưới đây: mỗi type một block
//! riêng gọi đúng constructor mint với đối số hợp lệ về kiểu
//! (`todo!()` cho kiểu phức tạp) từ crate ngoài, để chỉ
//! privacy chặn — không gộp mint với clone. Disclaimer
//! blindness: block xanh chỉ chứng minh ngoài crate không
//! mint **trực tiếp** được hôm nay; không chứng minh kỷ luật
//! call-site trong crate, facade tương lai không mint hộ từ
//! ID/digest trần, không remint qua getter, và không chặn
//! bypass qua endpoint/store/bundle-field `pub` hay
//! constructor mint domain `pub`. `todo!()` cũng mù kiểu đối
//! số: đổi kiểu tham số mà vẫn `pub(crate)` thì block vẫn
//! xanh, chỉ pin tên + arity + privacy hôm nay. Wiring tương
//! lai (router/facade/resolver/worker/suy digest HMAC/cấp
//! phiên) phải nằm trong lib crate này, `main.rs` chỉ
//! `build_router`; cấm nới lại `pub`, cấm shim/wrapper/
//! `pub use` lách, cấm facade `pub` nhận ID/digest trần rồi
//! mint hộ.
//!
//! ```compile_fail
//! use duovault_app::atomic_grant::ServerExpectedGrantBinding;
//! let _minted = ServerExpectedGrantBinding::from_server_computation(todo!());
//! ```
//!
//! Tripwire visibility `ExpectedGrantUse`/`consume` dưới
//! đây: cả 6 field của [`ExpectedGrantUse`] và
//! `AtomicGrantLedger::consume` (arity 3) đã thu xuống
//! `pub(crate)` — ngoài crate không tự khai kỳ vọng rồi gọi
//! tiêu thụ standalone được nữa (`new` giữ `pub`;
//! `export_snapshot`/`len`/`is_empty` nay `#[cfg(test)]
//! pub(crate)`, F2 ở tripwire cuối doc này). Mỗi block `compile_fail` là
//! một block riêng dựng struct-literal đủ 6 field, truy cập
//! từng field của [`ExpectedGrantUse`], hoặc gọi đúng tên +
//! arity + receiver đó từ crate ngoài bằng `todo!()` hợp lệ
//! về kiểu; nó chỉ đỏ (doctest fail) khi đúng
//! field/tên/arity/receiver đó tái xuất hiện dựng/đọc/gọi
//! được từ ngoài crate. Disclaimer blindness: block xanh chỉ
//! chứng minh ngoài crate không mint/dựng/gọi **trực tiếp**
//! được hôm nay; không chứng minh kỷ luật call-site trong
//! crate, facade tương lai không mint hộ từ ID/digest trần,
//! không remint qua getter, và không chặn bypass qua
//! endpoint/store/bundle-field `pub` hay constructor mint
//! domain `pub`. `todo!()` cũng mù kiểu đối số: đổi kiểu
//! tham số/field mà vẫn `pub(crate)` thì block vẫn xanh, chỉ
//! pin tên + arity/field + privacy hôm nay. Tripwire từng
//! field bắt partial re-widen: nới riêng một field lên `pub`
//! thì block truy cập field đó biên dịch được và doctest đỏ,
//! dù block struct-literal vẫn bị các field `pub(crate)` còn
//! lại chặn. Điểm mù thêm/đổi tên field: thêm/đổi tên field
//! làm block struct-literal (và block truy cập tên cũ khi đổi
//! tên) đỏ vì lý do khác (thiếu/thừa/tên field lạ) mà
//! doctest vẫn xanh như khi privacy chặn; field mới/đổi tên
//! chưa có block riêng thì không bị bắt, nên thêm/đổi tên
//! field phải thêm/sửa block từng field tương ứng trong cùng
//! thay đổi; tripwire không chặn facade/`From`/getter-remint
//! hay kỷ luật trong crate. Wiring tương lai (router/facade/
//! resolver/worker/suy digest HMAC/cấp phiên) phải nằm trong
//! lib crate này, `main.rs` chỉ `build_router`; cấm nới lại
//! `pub`, cấm shim/wrapper/`pub use` lách, cấm facade `pub`
//! nhận ID/digest trần rồi mint hộ. Re-widen protocol: chỉ
//! mở lại `pub` khi có caller hợp lệ ngoài crate do adapter
//! wiring thật, ghi rõ caller/lý do trong residual doc,
//! gỡ/điều chỉnh tripwire tương ứng trong cùng thay đổi, giữ
//! cặp record/aggregate cùng mức và review lại; không mở vì
//! tiện test/fixture.
//!
//! ```compile_fail
//! use duovault_app::atomic_grant::ExpectedGrantUse;
//! let _ = ExpectedGrantUse {
//!     account_id: todo!(),
//!     device_id: todo!(),
//!     session_id: todo!(),
//!     action: todo!(),
//!     binding: todo!(),
//!     pending_email_change_retry: todo!(),
//! };
//! ```
//!
//! ```compile_fail
//! use duovault_app::atomic_grant::ExpectedGrantUse;
//! let v: ExpectedGrantUse = todo!();
//! let _ = v.account_id;
//! ```
//!
//! ```compile_fail
//! use duovault_app::atomic_grant::ExpectedGrantUse;
//! let v: ExpectedGrantUse = todo!();
//! let _ = v.device_id;
//! ```
//!
//! ```compile_fail
//! use duovault_app::atomic_grant::ExpectedGrantUse;
//! let v: ExpectedGrantUse = todo!();
//! let _ = v.session_id;
//! ```
//!
//! ```compile_fail
//! use duovault_app::atomic_grant::ExpectedGrantUse;
//! let v: ExpectedGrantUse = todo!();
//! let _ = v.action;
//! ```
//!
//! ```compile_fail
//! use duovault_app::atomic_grant::ExpectedGrantUse;
//! let v: ExpectedGrantUse = todo!();
//! let _ = v.binding;
//! ```
//!
//! ```compile_fail
//! use duovault_app::atomic_grant::ExpectedGrantUse;
//! let v: ExpectedGrantUse = todo!();
//! let _ = v.pending_email_change_retry;
//! ```
//!
//! ```compile_fail
//! use duovault_app::atomic_grant::AtomicGrantLedger;
//! let ledger: AtomicGrantLedger = todo!();
//! let _ = ledger.consume(todo!(), todo!(), todo!());
//! ```
//!
//! Tripwire visibility F2 export oracle dưới đây: 18 block
//! `compile_fail` riêng, không gộp — 3 block receiver gọi
//! `export_snapshot`/`len`/`is_empty` trên
//! `let ledger: AtomicGrantLedger = todo!();`, 1 block
//! struct-literal đủ 12 field [`ConsumedGrantRecord`] + 12
//! block truy cập từng field, 1 block struct-literal 1 field
//! [`ExpectedAtomicGrantBinding`] + 1 block truy cập
//! `last_generation`, tất cả từ crate ngoài bằng `todo!()`.
//! Disclaimer blindness tường minh: doctest từ crate ngoài
//! không phân biệt hàm/field vắng mặt, private, `pub(crate)`
//! hay `#[cfg(test)] pub(crate)` — mọi dạng đều không gọi/
//! dựng/đọc được từ ngoài nên xanh như nhau; tripwire không
//! tự pin `cfg(test)`, mức thu hẹp dựa vào visibility +
//! review + grep inventory, không dựa riêng doctest. Block
//! chỉ pin tên + arity + receiver/field hôm nay, `todo!()`
//! mù kiểu đối số/field: đổi kiểu mà vẫn kín ngoài crate thì
//! vẫn xanh. Tripwire không chặn rename/tên khác, arity
//! khác, free function, trait method/impl, wrapper/getter-
//! remint hay facade `pub` trả snapshot/count/record ở nơi
//! khác, và không chứng minh kỷ luật call-site trong crate
//! hay không còn oracle/đường đọc nào khác. Thêm/đổi tên
//! field của hai type trên phải thêm/sửa block per-field
//! tương ứng trong cùng thay đổi, nếu không field mới/đổi
//! tên không bị bắt (block struct-literal cũ đỏ vì thiếu/
//! thừa/tên lạ mà doctest vẫn xanh như khi privacy chặn).
//! Re-widen protocol: chỉ mở lại (kể cả gỡ `cfg(test)` thành
//! `pub(crate)` trần) khi có caller production hợp lệ trong
//! lib crate này — persistence checkpoint lưu tách + cập
//! nhật cùng lúc với mỗi lần chiếm khóa + access control,
//! hoặc metrics `len` riêng — ghi rõ caller/lý do residual
//! trong doc, gỡ/sửa tripwire tương ứng trong cùng thay
//! đổi, giữ cặp export/`rehydrate`/record/binding cùng mức
//! và Security cross-review; cấm mở vì tiện test/fixture,
//! composition root ngoài crate, endpoint/DTO/log; cấm
//! shim/wrapper/`pub use`/getter sổ trên hai store lách qua.
//!
//! ```compile_fail
//! use duovault_app::atomic_grant::AtomicGrantLedger;
//! let ledger: AtomicGrantLedger = todo!();
//! let _ = ledger.export_snapshot();
//! ```
//!
//! ```compile_fail
//! use duovault_app::atomic_grant::AtomicGrantLedger;
//! let ledger: AtomicGrantLedger = todo!();
//! let _ = ledger.len();
//! ```
//!
//! ```compile_fail
//! use duovault_app::atomic_grant::AtomicGrantLedger;
//! let ledger: AtomicGrantLedger = todo!();
//! let _ = ledger.is_empty();
//! ```
//!
//! ```compile_fail
//! use duovault_app::atomic_grant::ConsumedGrantRecord;
//! let _ = ConsumedGrantRecord {
//!     account_id: todo!(),
//!     device_id: todo!(),
//!     operation_id: todo!(),
//!     action: todo!(),
//!     method: todo!(),
//!     binding: todo!(),
//!     pending_email_change_retry: todo!(),
//!     observed_at: todo!(),
//!     valid_until: todo!(),
//!     consumed_at: todo!(),
//!     outcome: todo!(),
//!     generation: todo!(),
//! };
//! ```
//!
//! ```compile_fail
//! use duovault_app::atomic_grant::ConsumedGrantRecord;
//! let v: ConsumedGrantRecord = todo!();
//! let _ = v.account_id;
//! ```
//!
//! ```compile_fail
//! use duovault_app::atomic_grant::ConsumedGrantRecord;
//! let v: ConsumedGrantRecord = todo!();
//! let _ = v.device_id;
//! ```
//!
//! ```compile_fail
//! use duovault_app::atomic_grant::ConsumedGrantRecord;
//! let v: ConsumedGrantRecord = todo!();
//! let _ = v.operation_id;
//! ```
//!
//! ```compile_fail
//! use duovault_app::atomic_grant::ConsumedGrantRecord;
//! let v: ConsumedGrantRecord = todo!();
//! let _ = v.action;
//! ```
//!
//! ```compile_fail
//! use duovault_app::atomic_grant::ConsumedGrantRecord;
//! let v: ConsumedGrantRecord = todo!();
//! let _ = v.method;
//! ```
//!
//! ```compile_fail
//! use duovault_app::atomic_grant::ConsumedGrantRecord;
//! let v: ConsumedGrantRecord = todo!();
//! let _ = v.binding;
//! ```
//!
//! ```compile_fail
//! use duovault_app::atomic_grant::ConsumedGrantRecord;
//! let v: ConsumedGrantRecord = todo!();
//! let _ = v.pending_email_change_retry;
//! ```
//!
//! ```compile_fail
//! use duovault_app::atomic_grant::ConsumedGrantRecord;
//! let v: ConsumedGrantRecord = todo!();
//! let _ = v.observed_at;
//! ```
//!
//! ```compile_fail
//! use duovault_app::atomic_grant::ConsumedGrantRecord;
//! let v: ConsumedGrantRecord = todo!();
//! let _ = v.valid_until;
//! ```
//!
//! ```compile_fail
//! use duovault_app::atomic_grant::ConsumedGrantRecord;
//! let v: ConsumedGrantRecord = todo!();
//! let _ = v.consumed_at;
//! ```
//!
//! ```compile_fail
//! use duovault_app::atomic_grant::ConsumedGrantRecord;
//! let v: ConsumedGrantRecord = todo!();
//! let _ = v.outcome;
//! ```
//!
//! ```compile_fail
//! use duovault_app::atomic_grant::ConsumedGrantRecord;
//! let v: ConsumedGrantRecord = todo!();
//! let _ = v.generation;
//! ```
//!
//! ```compile_fail
//! use duovault_app::atomic_grant::ExpectedAtomicGrantBinding;
//! let _ = ExpectedAtomicGrantBinding {
//!     last_generation: todo!(),
//! };
//! ```
//!
//! ```compile_fail
//! use duovault_app::atomic_grant::ExpectedAtomicGrantBinding;
//! let v: ExpectedAtomicGrantBinding = todo!();
//! let _ = v.last_generation;
//! ```

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use duovault_domain::ids::{AccountId, DeviceId, SensitiveOperationId};
use duovault_domain::invite::UnixSeconds;
use duovault_domain::sensitive_action::{
    EmailChangeVariant, ReauthenticationMethod, SensitiveAction, SensitiveActionGrant,
    SensitiveGrantBinding,
};

use crate::auth_scope::AuthSessionId;

/// Trần độ dài cửa sổ grant (CTO-AUTH-01): bản ghi rehydrate có cửa sổ
/// dài hơn là bất khả thi từ cổng thật, từ chối toàn sổ.
const MAX_GRANT_WINDOW_SECS: i64 = duovault_domain::cto_policy::REAUTHENTICATION_WINDOW_SECS;

/// Kỳ vọng exact của aggregate đích cho lần tiêu thụ này, suy từ trạng
/// thái server trong cùng giao dịch. Field `pub(crate)`: chỉ dựng
/// trong lib crate này từ trạng thái server, ngoài crate không tự
/// khai kỳ vọng được. Giữ `Clone`/`Copy` cho dùng trong crate —
/// cấm API `pub` trả giá trị này theo giá trị trong tương lai mà
/// không review lại, vì cầm được giá trị là sao chép/remint được
/// ngoài crate. Không `Default`; `Debug` che.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExpectedGrantUse {
    pub(crate) account_id: AccountId,
    /// Thiết bị actor kỳ vọng; `None` chỉ khớp grant máy lạ.
    pub(crate) device_id: Option<DeviceId>,
    /// Phiên đăng nhập presenter kỳ vọng, suy từ
    /// `AuthenticatedScope` đã xác thực của request trình grant
    /// (không chép từ request/grant): grant phải bind exact phiên
    /// này; trong cửa sổ grant, không bind/lệch phiên đều
    /// `Mismatch` và cháy khóa (ngoài cửa sổ kết cục
    /// `OutsideWindow` thắng, khóa vẫn cháy).
    /// Non-`Option` cố ý: không có đường tiêu thụ không phiên.
    pub(crate) session_id: AuthSessionId,
    pub(crate) action: SensitiveAction,
    pub(crate) binding: SensitiveGrantBinding,
    pub(crate) pending_email_change_retry: bool,
}

impl fmt::Debug for ExpectedGrantUse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExpectedGrantUse(..)")
    }
}

/// Binding kỳ vọng do server tính độc lập tại lúc tiêu thụ: wrapper
/// để call-site không truyền binding trần chép từ grant/request.
/// Orchestrator server tính binding từ tham số chuẩn hóa + trạng
/// thái fence + audience trong cùng giao dịch, độc lập đường mint;
/// **cấm** dựng từ `grant.binding()`, request hay hằng trong
/// endpoint/store (chép từ grant thì đối chiếu tự khớp và vô
/// nghĩa). Thuật toán digest khóa ở G2; fake không chứng minh được
/// tính độc lập: constructor `pub(crate)` sealed ngoài crate,
/// nhưng trong crate vẫn kỷ luật call-site phía server cùng lớp
/// `server_snapshot` (orchestrator tương lai tính binding +
/// mint trong lib crate này). `Debug` che.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ServerExpectedGrantBinding(SensitiveGrantBinding);

impl ServerExpectedGrantBinding {
    /// Dựng từ binding server tự tính (xem hợp đồng ở doc kiểu).
    #[must_use]
    // Chỉ fixture test mint hôm nay; orchestrator tính binding tương lai mint
    // trong lib crate (`main.rs` chỉ `build_router`).
    // Allow scoped đúng constructor này, không module/crate.
    #[allow(dead_code)]
    pub(crate) const fn from_server_computation(binding: SensitiveGrantBinding) -> Self {
        Self(binding)
    }

    pub(crate) const fn binding(self) -> SensitiveGrantBinding {
        self.0
    }
}

impl fmt::Debug for ServerExpectedGrantBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServerExpectedGrantBinding(..)")
    }
}

/// Phân loại pha chuẩn bị tiêu thụ hai pha (nội bộ crate): token
/// chụp axes của grant trình lên, chưa ghi sổ. Store giữ critical
/// section của mình suốt prepare → domain → commit; commit kiểm
/// lại trùng khóa/đầy/tràn generation dưới khóa sổ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PreparedGrantKind {
    /// Tuple exact + trong cửa sổ + binding hợp lệ: domain chạy,
    /// chỉ commit `Applied` sau khi mọi prep hiệu ứng xanh.
    WouldApply,
    /// Lệch tuple/binding: commit bản ghi cháy, domain không chạy.
    BurnMismatch,
    /// Ngoài cửa sổ (thắng mismatch): commit bản ghi cháy.
    BurnOutsideWindow,
    /// Khóa đã có: `ack_candidate` đúng khi bản ghi cũ `Applied`
    /// khớp account/device/action/method với grant tươi, tuple
    /// trình khớp kỳ vọng hiện tại và trong cửa sổ (binding bản
    /// ghi cũ không so với grant tươi). Ack cuối cùng còn cần
    /// domain fingerprint exact trên clone; không commit gì.
    AlreadyConsumed { ack_candidate: bool },
}

/// Token pha chuẩn bị: trường riêng tư, không `Clone`/`Copy`,
/// `Debug` che. Bỏ token không commit = không ghi sổ (rollback
/// staging khi domain/prep từ chối). Token bind ledger identity
/// của sổ đã `prepare` (F1, doc module): `ledger` là `Weak` tới
/// allocation của sổ, chỉ so `ptr_eq` khi commit, không
/// `upgrade`/lock qua token, không getter, không giữ records
/// sống khi token bị stash.
#[must_use]
pub(crate) struct PreparedGrantConsumption {
    ledger: Weak<Mutex<Inner>>,
    kind: PreparedGrantKind,
    account_id: AccountId,
    device_id: Option<DeviceId>,
    presenter_session_id: AuthSessionId,
    operation_id: SensitiveOperationId,
    action: SensitiveAction,
    method: ReauthenticationMethod,
    binding: SensitiveGrantBinding,
    pending_email_change_retry: bool,
    observed_at: UnixSeconds,
    valid_until: UnixSeconds,
    consumed_at: UnixSeconds,
}

impl PreparedGrantConsumption {
    pub(crate) const fn kind(&self) -> PreparedGrantKind {
        self.kind
    }
}

/// Reservation giữ sổ grant trong toàn giao dịch join. Thứ tự khóa
/// bundle -> dev -> session -> grant. Drop không ghi bản ghi.
#[must_use]
pub(crate) struct LockedGrantPreparation<'a> {
    inner: MutexGuard<'a, Inner>,
    kind: PreparedGrantKind,
    record: Option<(ConsumedGrantRecord, u64)>,
}

impl LockedGrantPreparation<'_> {
    pub(crate) const fn kind(&self) -> PreparedGrantKind {
        self.kind
    }

    /// Commit bản ghi đã tiền kiểm, no-op nếu khóa đã tiêu hao.
    pub(crate) fn commit(mut self) {
        if let Some((record, next_generation)) = self.record.take() {
            self.inner
                .records
                .insert((record.account_id, record.operation_id), record);
            self.inner.next_generation = next_generation;
        }
    }
}

impl fmt::Debug for PreparedGrantConsumption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PreparedGrantConsumption(..)")
    }
}

/// Kết cục lần chiếm khóa đầu tiên. Mọi kết cục đều cháy khóa vĩnh
/// viễn; chỉ `Applied` cấp biên nhận cho hiệu ứng aggregate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GrantConsumptionOutcome {
    Applied,
    /// Lệch action/param/fence/audience/actor/phiên presenter/cờ thử
    /// lại, hoặc binding không hợp lệ, trong cửa sổ grant.
    BurnedMismatch,
    /// Trình ngoài cửa sổ `observed_at <= now < valid_until`.
    BurnedOutsideWindow,
}

/// Bản ghi tiêu thụ đã chiếm khóa, để export/rehydrate sổ dev. Cả
/// 12 field `pub(crate)` (F2, doc module): type giữ `pub` +
/// `Clone`/`Copy` cho nameable/dùng trong crate, ngoài crate
/// không dựng/đọc field được; cấm API `pub` tương lai trả giá
/// trị này theo giá trị mà không review lại, cấm đưa ra API/log.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ConsumedGrantRecord {
    pub(crate) account_id: AccountId,
    pub(crate) device_id: Option<DeviceId>,
    // Cố ý không lưu định danh phiên presenter: snapshot kèm bộ
    // ba tài khoản/thiết bị/phiên là đủ vật liệu dựng scope giả
    // nếu phiên còn sống. `Applied` chỉ suy ra grant đã bind
    // exact phiên presenter lúc tiêu thụ; attribution phiên thuộc
    // persistence G1 có kiểm soát truy cập riêng.
    pub(crate) operation_id: SensitiveOperationId,
    pub(crate) action: SensitiveAction,
    pub(crate) method: ReauthenticationMethod,
    pub(crate) binding: SensitiveGrantBinding,
    pub(crate) pending_email_change_retry: bool,
    pub(crate) observed_at: UnixSeconds,
    pub(crate) valid_until: UnixSeconds,
    pub(crate) consumed_at: UnixSeconds,
    pub(crate) outcome: GrantConsumptionOutcome,
    /// Thứ tự chiếm khóa, bắt đầu từ 1, tăng đơn điệu, không tái dùng.
    pub(crate) generation: u64,
}

impl fmt::Debug for ConsumedGrantRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConsumedGrantRecord(..)")
    }
}

/// Checkpoint độc lập tầng gọi kỳ vọng khi rehydrate: `generation`
/// cuối cùng đã chiếm khóa (`0` khi sổ chưa chiếm khóa nào), suy từ
/// nơi lưu **tách khỏi** records và cập nhật cùng lúc với mỗi lần
/// `consume`, không chép từ chính records đem nạp (chép từ records
/// thì đối chiếu tự khớp và vô nghĩa; lưu chung một blob với records
/// cũng vô tác dụng vì cắt/rollback blob sửa cả hai). Số bản ghi
/// nạp lại phải đúng bằng `last_generation`, lệch bất kỳ chiều nào
/// đều [`AtomicGrantError::SnapshotMismatch`]. Field
/// `last_generation` `pub(crate)` (F2, doc module): type giữ
/// `pub` + `Clone`/`Copy`, ngoài crate không dựng/đọc field
/// được; cấm API `pub` tương lai trả giá trị này theo giá trị
/// mà không review lại. `Debug` che.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExpectedAtomicGrantBinding {
    pub(crate) last_generation: u64,
}

impl fmt::Debug for ExpectedAtomicGrantBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExpectedAtomicGrantBinding(..)")
    }
}

/// Biên nhận tiêu thụ thành công: aggregate chỉ áp hiệu ứng khi cầm
/// biên nhận này trong cùng giao dịch. Trường riêng tư, không
/// `Clone`/`Copy`/`Serialize`, `Debug` che.
pub struct GrantConsumptionReceipt {
    account_id: AccountId,
    device_id: Option<DeviceId>,
    presenter_session_id: AuthSessionId,
    operation_id: SensitiveOperationId,
    action: SensitiveAction,
    binding: SensitiveGrantBinding,
    generation: u64,
}

impl GrantConsumptionReceipt {
    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    #[must_use]
    pub const fn device_id(&self) -> Option<DeviceId> {
        self.device_id
    }

    /// Biên nhận có thuộc exact phiên presenter này không:
    /// aggregate đối chiếu với phiên của scope trước hiệu ứng.
    /// Chỉ đối chiếu, không trích xuất định danh phiên.
    #[must_use]
    pub fn is_bound_to_session(&self, session_id: AuthSessionId) -> bool {
        self.presenter_session_id == session_id
    }

    #[must_use]
    pub const fn operation_id(&self) -> SensitiveOperationId {
        self.operation_id
    }

    /// Action exact đã tiêu thụ: aggregate đối chiếu trước hiệu ứng,
    /// biên nhận không dùng cho action/đích khác được.
    #[must_use]
    pub const fn action(&self) -> SensitiveAction {
        self.action
    }

    /// Binding exact đã tiêu thụ (param/fence/audience).
    #[must_use]
    pub const fn binding(&self) -> SensitiveGrantBinding {
        self.binding
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }
}

impl fmt::Debug for GrantConsumptionReceipt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GrantConsumptionReceipt(..)")
    }
}

/// Lý do từ chối nội bộ. Ra ngoài chỉ [`Self::public_code`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtomicGrantError {
    /// Trần sổ bằng 0 khi dựng/rehydrate.
    InvalidLimit,
    /// Bản ghi rehydrate bất khả thi/mâu thuẫn: từ chối toàn sổ.
    InvalidRecord,
    /// Số bản ghi rehydrate lệch `last_generation` của checkpoint
    /// độc lập (cắt đuôi, rollback snapshot cũ, sổ rỗng mà
    /// checkpoint dương, hay ngược lại): từ chối toàn sổ.
    SnapshotMismatch,
    /// Khóa đã bị chiếm (exact-retry, replay hay A-B-A).
    AlreadyConsumed,
    /// Lệch tuple exact (gồm phiên presenter: grant không bind/lệch
    /// phiên) hoặc binding không hợp lệ; khóa đã cháy.
    Mismatch,
    /// Ngoài cửa sổ grant; khóa đã cháy.
    OutsideWindow,
    /// Sổ đầy: không chiếm khóa được, fail-closed (grant đã tiêu hao
    /// theo giá trị; tầng gọi không được mint lại cùng `operation_id`).
    LedgerFull,
    /// `generation` tràn: fail-closed, không tái dùng số cũ.
    GenerationExhausted,
    /// Mutex poison: fail-closed toàn sổ.
    Poisoned,
    /// Token prepare từ sổ khác instance đem commit vào sổ này
    /// (F1): lỗi lắp ráp nội bộ, không ghi sổ nào, grant không
    /// cháy. Caller fail-closed, không ack/swap/auto-retry.
    LedgerMismatch,
}

impl AtomicGrantError {
    /// Mã công khai generic duy nhất, giống hệt mã của cổng nhạy cảm
    /// để không phân biệt được tầng từ chối từ ngoài.
    #[must_use]
    pub const fn public_code(self) -> &'static str {
        "sensitive_action.not_available"
    }
}

#[derive(Default)]
struct Inner {
    records: HashMap<(AccountId, SensitiveOperationId), ConsumedGrantRecord>,
    next_generation: u64,
}

/// Sổ tiêu thụ grant nguyên tử trong bộ nhớ (dev). Xem doc module về
/// hợp đồng và residual G1 CSDL. Handle clone được như
/// [`crate::session_registry::SessionLedger`]: clone là cùng một
/// sổ (cùng `Arc<Mutex<Inner>>` + cùng trần), hai store phải nhận
/// clone của **cùng** một handle lúc dựng, cấm tự tạo sổ riêng cho
/// mỗi store (hai sổ trá hình: burn/applied phía bundle không nhìn
/// thấy phía kho dev, replay chéo store không bị chặn). Không
/// `Default`, không getter sổ công khai — bề mặt công khai chỉ
/// dựng (`new`) + clone để inject; `export_snapshot`/`len`/
/// `is_empty` là `#[cfg(test)] pub(crate)` chỉ cho test trong
/// crate, không caller production (F2, doc module); `Debug`
/// che toàn bộ.
#[derive(Clone)]
pub struct AtomicGrantLedger {
    limit: usize,
    inner: Arc<Mutex<Inner>>,
}

impl fmt::Debug for AtomicGrantLedger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AtomicGrantLedger(..)")
    }
}

impl AtomicGrantLedger {
    /// Sổ rỗng với trần số bản ghi; trần 0 bị từ chối.
    ///
    /// # Errors
    /// [`AtomicGrantError::InvalidLimit`] nếu `limit == 0`.
    pub fn new(limit: usize) -> Result<Self, AtomicGrantError> {
        if limit == 0 {
            return Err(AtomicGrantError::InvalidLimit);
        }
        Ok(Self {
            limit,
            inner: Arc::new(Mutex::new(Inner {
                records: HashMap::new(),
                next_generation: 1,
            })),
        })
    }

    /// Nạp lại sổ từ bản ghi đã export, fail-closed toàn phần: trùng
    /// khóa/`generation`, binding lạ, cửa sổ bất khả thi hay
    /// `consumed_at` mâu thuẫn kết cục đều từ chối toàn bộ. Số bản
    /// ghi phải đúng bằng `expected.last_generation` của checkpoint
    /// tầng gọi lưu độc lập (sổ rỗng chỉ hợp lệ khi checkpoint bằng
    /// 0); xem doc module về nghĩa vụ lưu/cập nhật checkpoint và
    /// residual rollback cả hai/thay nội dung cùng số lượng.
    ///
    /// Thứ tự kiểm: trần trước, rồi checkpoint, rồi mới validate
    /// từng bản ghi như cũ.
    ///
    /// # Errors
    /// [`AtomicGrantError::InvalidLimit`] nếu trần 0 hoặc số bản ghi
    /// vượt trần; [`AtomicGrantError::SnapshotMismatch`] nếu số bản
    /// ghi lệch `expected.last_generation` bất kỳ chiều nào;
    /// [`AtomicGrantError::InvalidRecord`] nếu bất kỳ bản ghi nào
    /// không hợp lệ.
    #[allow(dead_code)] // chưa wiring adapter ngoài crate; re-widen khi có caller hợp lệ, xem tripwire doc module
    pub(crate) fn rehydrate(
        limit: usize,
        records: Vec<ConsumedGrantRecord>,
        expected: ExpectedAtomicGrantBinding,
    ) -> Result<Self, AtomicGrantError> {
        if limit == 0 || records.len() > limit {
            return Err(AtomicGrantError::InvalidLimit);
        }
        if records.len() as u64 != expected.last_generation {
            return Err(AtomicGrantError::SnapshotMismatch);
        }
        let mut by_key: HashMap<(AccountId, SensitiveOperationId), ConsumedGrantRecord> =
            HashMap::with_capacity(records.len());
        let mut generations: HashSet<u64> = HashSet::with_capacity(records.len());
        let mut max_generation = 0_u64;
        for record in records {
            validate_record(&record)?;
            if by_key
                .insert((record.account_id, record.operation_id), record)
                .is_some()
                || !generations.insert(record.generation)
            {
                return Err(AtomicGrantError::InvalidRecord);
            }
            max_generation = max_generation.max(record.generation);
        }
        // Generation phải liên tục 1..=n: hở số nghĩa bản ghi đã bị
        // xóa, nạp lại sẽ mở replay cho khóa đã cháy.
        if max_generation != by_key.len() as u64 {
            return Err(AtomicGrantError::InvalidRecord);
        }
        let next_generation = max_generation
            .checked_add(1)
            .ok_or(AtomicGrantError::InvalidRecord)?;
        Ok(Self {
            limit,
            inner: Arc::new(Mutex::new(Inner {
                records: by_key,
                next_generation,
            })),
        })
    }

    /// Pha chuẩn bị tiêu thụ hai pha (nội bộ crate, cho store giữ
    /// critical section của mình suốt prepare → domain → commit):
    /// mượn `grant`, phân loại theo thứ tự đã có khóa → đầy → tràn
    /// generation → ngoài cửa sổ → mismatch → would-apply, **chưa
    /// ghi sổ**. Bỏ token là rollback staging.
    ///
    /// # Errors
    /// [`AtomicGrantError::LedgerFull`],
    /// [`AtomicGrantError::GenerationExhausted`] hoặc
    /// [`AtomicGrantError::Poisoned`]; các ca còn lại nằm trong
    /// [`PreparedGrantKind`] của token.
    pub(crate) fn prepare(
        &self,
        grant: &SensitiveActionGrant,
        expected: ExpectedGrantUse,
        now: UnixSeconds,
    ) -> Result<PreparedGrantConsumption, AtomicGrantError> {
        let inner = self.lock()?;
        self.prepare_in(&inner, grant, expected, now)
    }

    fn prepare_in(
        &self,
        inner: &Inner,
        grant: &SensitiveActionGrant,
        expected: ExpectedGrantUse,
        now: UnixSeconds,
    ) -> Result<PreparedGrantConsumption, AtomicGrantError> {
        let key = (grant.account_id(), grant.operation_id());
        let binding = grant.binding();
        let in_window = grant.observed_at() <= now && now < grant.valid_until();
        let exact = grant.account_id() == expected.account_id
            && grant.device_id() == expected.device_id
            && grant.is_bound_to_session(expected.session_id.session_binding())
            && grant.action() == expected.action
            && binding == expected.binding
            && grant.is_pending_email_change_retry() == expected.pending_email_change_retry;
        let kind = if let Some(existing) = inner.records.get(&key) {
            PreparedGrantKind::AlreadyConsumed {
                ack_candidate: existing.outcome == GrantConsumptionOutcome::Applied
                    && existing.device_id == grant.device_id()
                    && existing.action == grant.action()
                    && existing.method == grant.method()
                    && in_window
                    && binding_valid(binding)
                    && exact,
            }
        } else if inner.records.len() >= self.limit {
            return Err(AtomicGrantError::LedgerFull);
        } else if inner.next_generation.checked_add(1).is_none() {
            return Err(AtomicGrantError::GenerationExhausted);
        } else if !in_window {
            PreparedGrantKind::BurnOutsideWindow
        } else if !binding_valid(binding) || !exact {
            PreparedGrantKind::BurnMismatch
        } else {
            PreparedGrantKind::WouldApply
        };
        Ok(PreparedGrantConsumption {
            ledger: Arc::downgrade(&self.inner),
            kind,
            account_id: grant.account_id(),
            device_id: grant.device_id(),
            presenter_session_id: expected.session_id,
            operation_id: grant.operation_id(),
            action: grant.action(),
            method: grant.method(),
            binding,
            pending_email_change_retry: grant.is_pending_email_change_retry(),
            observed_at: grant.observed_at(),
            valid_until: grant.valid_until(),
            consumed_at: now,
        })
    }

    /// Phân loại grant, tiền kiểm capacity/generation và giữ khóa sổ.
    /// Caller không gọi lại sổ grant khi reservation sống.
    pub(crate) fn prepare_locked(
        &self,
        grant: &SensitiveActionGrant,
        expected_operation: SensitiveOperationId,
        expected: ExpectedGrantUse,
        now: UnixSeconds,
    ) -> Result<LockedGrantPreparation<'_>, AtomicGrantError> {
        let mut inner = self.lock()?;
        let prepared = self.prepare_in(&inner, grant, expected, now)?;
        let kind = match prepared.kind {
            PreparedGrantKind::AlreadyConsumed { ack_candidate } => {
                PreparedGrantKind::AlreadyConsumed {
                    ack_candidate: ack_candidate
                        && prepared.operation_id == expected_operation
                        && inner
                            .records
                            .get(&(prepared.account_id, prepared.operation_id))
                            .is_some_and(|record| {
                                record.binding == prepared.binding
                                    && record.pending_email_change_retry
                                        == prepared.pending_email_change_retry
                            }),
                }
            }
            PreparedGrantKind::WouldApply if prepared.operation_id != expected_operation => {
                PreparedGrantKind::BurnMismatch
            }
            kind => kind,
        };
        let record_outcome = match kind {
            PreparedGrantKind::WouldApply => Some(GrantConsumptionOutcome::Applied),
            PreparedGrantKind::BurnMismatch => Some(GrantConsumptionOutcome::BurnedMismatch),
            PreparedGrantKind::BurnOutsideWindow => {
                Some(GrantConsumptionOutcome::BurnedOutsideWindow)
            }
            PreparedGrantKind::AlreadyConsumed { .. } => None,
        };
        let record = if let Some(outcome) = record_outcome {
            inner
                .records
                .try_reserve(1)
                .map_err(|_| AtomicGrantError::LedgerFull)?;
            let generation = inner.next_generation;
            let next_generation = generation
                .checked_add(1)
                .ok_or(AtomicGrantError::GenerationExhausted)?;
            Some((
                ConsumedGrantRecord {
                    account_id: prepared.account_id,
                    device_id: prepared.device_id,
                    operation_id: prepared.operation_id,
                    action: prepared.action,
                    method: prepared.method,
                    binding: prepared.binding,
                    pending_email_change_retry: prepared.pending_email_change_retry,
                    observed_at: prepared.observed_at,
                    valid_until: prepared.valid_until,
                    consumed_at: prepared.consumed_at,
                    outcome,
                    generation,
                },
                next_generation,
            ))
        } else {
            None
        };
        Ok(LockedGrantPreparation {
            inner,
            kind,
            record,
        })
    }

    /// Commit bản ghi cháy từ token `BurnMismatch`/
    /// `BurnOutsideWindow`, kiểm lại trùng khóa/đầy/tràn generation
    /// dưới khóa sổ. Token loại khác là lỗi nội bộ fail-closed
    /// ([`AtomicGrantError::Mismatch`], không ghi).
    ///
    /// # Errors
    /// [`AtomicGrantError`] phân biệt lý do cho nội bộ.
    pub(crate) fn commit_burn(
        &self,
        prepared: PreparedGrantConsumption,
    ) -> Result<(), AtomicGrantError> {
        self.check_ledger_identity(&prepared)?;
        let outcome = match prepared.kind {
            PreparedGrantKind::BurnMismatch => GrantConsumptionOutcome::BurnedMismatch,
            PreparedGrantKind::BurnOutsideWindow => GrantConsumptionOutcome::BurnedOutsideWindow,
            PreparedGrantKind::WouldApply | PreparedGrantKind::AlreadyConsumed { .. } => {
                return Err(AtomicGrantError::Mismatch);
            }
        };
        self.commit(prepared, outcome).map(|_| ())
    }

    /// Commit bản ghi `Applied` từ token `WouldApply` và trả biên
    /// nhận; bước fallible cuối cùng trước swap hiệu ứng của
    /// store, kiểm lại trùng khóa/đầy/tràn generation. Token loại
    /// khác là lỗi nội bộ fail-closed, không ghi.
    ///
    /// # Errors
    /// [`AtomicGrantError`] phân biệt lý do cho nội bộ.
    pub(crate) fn commit_applied(
        &self,
        prepared: PreparedGrantConsumption,
    ) -> Result<GrantConsumptionReceipt, AtomicGrantError> {
        self.check_ledger_identity(&prepared)?;
        if prepared.kind != PreparedGrantKind::WouldApply {
            return Err(AtomicGrantError::Mismatch);
        }
        let receipt = GrantConsumptionReceipt {
            account_id: prepared.account_id,
            device_id: prepared.device_id,
            presenter_session_id: prepared.presenter_session_id,
            operation_id: prepared.operation_id,
            action: prepared.action,
            binding: prepared.binding,
            generation: 0,
        };
        let generation = self.commit(prepared, GrantConsumptionOutcome::Applied)?;
        Ok(GrantConsumptionReceipt {
            generation,
            ..receipt
        })
    }

    /// F1 đường ack: token ack-candidate không đi qua commit,
    /// nên caller ack `AlreadyApplied` phải verify token thuộc
    /// sổ của mình trước khi ack (xem doc module). F3: sau
    /// identity, sổ poison cũng fail-closed không ack —
    /// identity kiểm trước poison nên token sai sổ trên sổ
    /// poison vẫn `LedgerMismatch`, không probe được trạng
    /// thái sổ nhận. Không ghi sổ, không tiêu hao token.
    ///
    /// # Errors
    /// [`AtomicGrantError::LedgerMismatch`] nếu token prepare
    /// từ sổ khác instance; [`AtomicGrantError::Poisoned`] nếu
    /// mutex sổ poison.
    pub(crate) fn verify_prepared(
        &self,
        prepared: &PreparedGrantConsumption,
    ) -> Result<(), AtomicGrantError> {
        self.check_ledger_identity(prepared)?;
        drop(self.lock()?);
        Ok(())
    }

    /// F1: token phải thuộc exact allocation của sổ này (clone
    /// cùng handle khớp; `new`/`rehydrate` khác). Kiểm trước
    /// kind/poison/trùng khóa để token sai sổ không probe được
    /// trạng thái sổ nhận và không bị mask thành lỗi khác.
    fn check_ledger_identity(
        &self,
        prepared: &PreparedGrantConsumption,
    ) -> Result<(), AtomicGrantError> {
        if Weak::ptr_eq(&prepared.ledger, &Arc::downgrade(&self.inner)) {
            Ok(())
        } else {
            Err(AtomicGrantError::LedgerMismatch)
        }
    }

    fn commit(
        &self,
        prepared: PreparedGrantConsumption,
        outcome: GrantConsumptionOutcome,
    ) -> Result<u64, AtomicGrantError> {
        let mut inner = self.lock()?;
        let key = (prepared.account_id, prepared.operation_id);
        if inner.records.contains_key(&key) {
            return Err(AtomicGrantError::AlreadyConsumed);
        }
        if inner.records.len() >= self.limit {
            return Err(AtomicGrantError::LedgerFull);
        }
        let generation = inner.next_generation;
        let next_generation = generation
            .checked_add(1)
            .ok_or(AtomicGrantError::GenerationExhausted)?;
        inner.records.insert(
            key,
            ConsumedGrantRecord {
                account_id: prepared.account_id,
                device_id: prepared.device_id,
                operation_id: prepared.operation_id,
                action: prepared.action,
                method: prepared.method,
                binding: prepared.binding,
                pending_email_change_retry: prepared.pending_email_change_retry,
                observed_at: prepared.observed_at,
                valid_until: prepared.valid_until,
                consumed_at: prepared.consumed_at,
                outcome,
                generation,
            },
        );
        inner.next_generation = next_generation;
        Ok(generation)
    }

    /// Tiêu thụ `grant` nguyên tử đối chiếu `expected` tại `now`
    /// (`pub(crate)`: chỉ gọi trong lib crate này với kỳ vọng suy
    /// từ trạng thái server, ngoài crate không tự khai kỳ vọng rồi
    /// tiêu thụ standalone được). Grant tiêu hao theo giá trị kể
    /// cả khi bị từ chối; lần trình đầu chiếm khóa vĩnh viễn (xem
    /// doc module).
    ///
    /// # Errors
    /// [`AtomicGrantError`] phân biệt lý do cho nội bộ; ra ngoài chỉ
    /// trả `public_code`.
    // Chỉ fixture test gọi hôm nay; wiring thật gọi trong lib crate
    // (`main.rs` chỉ `build_router`).
    // Allow scoped đúng hàm này, không module/crate.
    #[allow(dead_code)]
    pub(crate) fn consume(
        &self,
        grant: SensitiveActionGrant,
        expected: ExpectedGrantUse,
        now: UnixSeconds,
    ) -> Result<GrantConsumptionReceipt, AtomicGrantError> {
        let prepared = self.prepare(&grant, expected, now)?;
        match prepared.kind() {
            PreparedGrantKind::WouldApply => self.commit_applied(prepared),
            PreparedGrantKind::BurnMismatch => {
                self.commit_burn(prepared)?;
                Err(AtomicGrantError::Mismatch)
            }
            PreparedGrantKind::BurnOutsideWindow => {
                self.commit_burn(prepared)?;
                Err(AtomicGrantError::OutsideWindow)
            }
            PreparedGrantKind::AlreadyConsumed { .. } => Err(AtomicGrantError::AlreadyConsumed),
        }
    }

    /// Khóa đã có bản ghi chưa (peek không ghi, nội bộ crate):
    /// đường không grant (enroll recovery/promote) chối
    /// operation_id đã cháy/áp dụng qua sổ, giữ invariant dùng
    /// một lần chéo-kind.
    ///
    /// # Errors
    /// [`AtomicGrantError::Poisoned`] nếu mutex poison.
    pub(crate) fn contains(
        &self,
        account_id: AccountId,
        operation_id: SensitiveOperationId,
    ) -> Result<bool, AtomicGrantError> {
        Ok(self
            .lock()?
            .records
            .contains_key(&(account_id, operation_id)))
    }

    /// Export snapshot cho test trong crate (`#[cfg(test)]
    /// pub(crate)`, F2 doc module — không phải đường persistence
    /// production, không caller production): bản ghi theo thứ tự
    /// `generation` kèm checkpoint `last_generation` tương ứng, lấy
    /// trong **một** lần khóa để hai phía không lệch nhau giữa chừng.
    /// Persistence thật phải reintroduce production export trong
    /// lib crate này kèm access control, lưu checkpoint độc lập
    /// với records và cập nhật nó cùng lúc với mỗi lần chiếm
    /// khóa; không dùng tuple records+checkpoint chung một blob
    /// (lưu chung thì đối chiếu khi rehydrate vô tác dụng, doc
    /// module). Cấm đưa handle/snapshot ra endpoint/DTO/API/log.
    ///
    /// # Errors
    /// [`AtomicGrantError::Poisoned`] nếu mutex poison.
    #[cfg(test)]
    pub(crate) fn export_snapshot(
        &self,
    ) -> Result<(Vec<ConsumedGrantRecord>, ExpectedAtomicGrantBinding), AtomicGrantError> {
        let inner = self.lock()?;
        let mut records: Vec<ConsumedGrantRecord> = inner.records.values().copied().collect();
        records.sort_by_key(|record| record.generation);
        let last_generation = records.last().map_or(0, |record| record.generation);
        Ok((records, ExpectedAtomicGrantBinding { last_generation }))
    }

    /// Số khóa đã chiếm (`#[cfg(test)] pub(crate)` chỉ cho test
    /// trong crate, F2 doc module; metrics production tương lai
    /// đi qua re-widen protocol ở doc module).
    ///
    /// # Errors
    /// [`AtomicGrantError::Poisoned`] nếu mutex poison.
    #[cfg(test)]
    pub(crate) fn len(&self) -> Result<usize, AtomicGrantError> {
        Ok(self.lock()?.records.len())
    }

    /// Sổ chưa chiếm khóa nào (`#[cfg(test)] pub(crate)` chỉ cho
    /// test trong crate, F2 doc module).
    ///
    /// # Errors
    /// [`AtomicGrantError::Poisoned`] nếu mutex poison.
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> Result<bool, AtomicGrantError> {
        Ok(self.lock()?.records.is_empty())
    }

    /// Poison mutex sổ cho test F3 (`#[cfg(test)]` duy nhất,
    /// không caller production): thread panic khi giữ guard
    /// nội bộ, join phải lỗi. Không trả guard, không mở
    /// `lock` ra ngoài.
    #[cfg(test)]
    pub(crate) fn poison_for_test(&self) {
        let inner = Arc::clone(&self.inner);
        let joined = std::thread::spawn(move || {
            let _guard = inner.lock().unwrap();
            panic!("poison grant ledger for test");
        })
        .join();
        assert!(joined.is_err());
    }

    fn lock(&self) -> Result<MutexGuard<'_, Inner>, AtomicGrantError> {
        // Mutex poison: fail-closed toàn sổ, không lấy lại dữ liệu.
        self.inner.lock().map_err(|_| AtomicGrantError::Poisoned)
    }
}

fn binding_valid(binding: SensitiveGrantBinding) -> bool {
    binding.digest_version == SensitiveGrantBinding::SUPPORTED_DIGEST_VERSION
        && binding.param_digest != [0; 32]
        && binding.fence_digest != [0; 32]
        && binding.audience_digest != [0; 32]
}

fn validate_record(record: &ConsumedGrantRecord) -> Result<(), AtomicGrantError> {
    let window = record
        .valid_until
        .get()
        .checked_sub(record.observed_at.get())
        .ok_or(AtomicGrantError::InvalidRecord)?;
    if record.generation == 0
        || !binding_valid(record.binding)
        || window <= 0
        || window > MAX_GRANT_WINDOW_SECS
        || record.method == ReauthenticationMethod::Unknown
        || (record.pending_email_change_retry
            && !matches!(
                record.action,
                SensitiveAction::ChangeEmail {
                    variant: EmailChangeVariant::WithoutOldEmailAccess,
                    ..
                }
            ))
    {
        return Err(AtomicGrantError::InvalidRecord);
    }
    let in_window =
        record.observed_at <= record.consumed_at && record.consumed_at < record.valid_until;
    let consistent = match record.outcome {
        GrantConsumptionOutcome::Applied | GrantConsumptionOutcome::BurnedMismatch => in_window,
        GrantConsumptionOutcome::BurnedOutsideWindow => !in_window,
    };
    if consistent {
        Ok(())
    } else {
        Err(AtomicGrantError::InvalidRecord)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use duovault_domain::ids::SpaceId;
    use duovault_domain::lease::AccountState;
    use duovault_domain::sensitive_action::{
        AccountRestriction, DeviceTrustState, SensitiveActionContext, SensitiveActionPolicy,
        SessionAuthentication, VerifiedReauthentication, authorize_sensitive_action,
    };
    use std::sync::Arc;
    use uuid::Uuid;

    fn id<T>(n: u128, f: fn(Uuid) -> Option<T>) -> T {
        f(Uuid::from_u128(n)).unwrap()
    }

    fn account() -> AccountId {
        id(1, AccountId::from_uuid)
    }
    fn device() -> DeviceId {
        id(2, DeviceId::from_uuid)
    }
    fn other_device() -> DeviceId {
        id(3, DeviceId::from_uuid)
    }
    fn session() -> AuthSessionId {
        AuthSessionId::from_server_issued(Uuid::from_u128(4)).unwrap()
    }
    fn other_session() -> AuthSessionId {
        AuthSessionId::from_server_issued(Uuid::from_u128(44)).unwrap()
    }
    fn operation(n: u128) -> SensitiveOperationId {
        id(100 + n, SensitiveOperationId::from_uuid)
    }
    fn binding() -> SensitiveGrantBinding {
        SensitiveGrantBinding {
            param_digest: [1; 32],
            fence_digest: [2; 32],
            audience_digest: [3; 32],
            digest_version: 1,
        }
    }
    fn action() -> SensitiveAction {
        SensitiveAction::UnlockSuspectedExposure {
            space: id(9, SpaceId::from_uuid),
        }
    }

    fn grant(op: u128) -> SensitiveActionGrant {
        grant_with(op, account(), Some(device()), action(), binding())
    }

    fn grant_with(
        op: u128,
        acct: AccountId,
        dev: Option<DeviceId>,
        act: SensitiveAction,
        bind: SensitiveGrantBinding,
    ) -> SensitiveActionGrant {
        grant_with_session(op, acct, dev, act, bind, Some(session()))
    }

    fn grant_with_session(
        op: u128,
        acct: AccountId,
        dev: Option<DeviceId>,
        act: SensitiveAction,
        bind: SensitiveGrantBinding,
        sess: Option<AuthSessionId>,
    ) -> SensitiveActionGrant {
        let context = SensitiveActionContext {
            account_id: acct,
            account_state: AccountState::Active,
            device_id: dev,
            device_trust: DeviceTrustState::TrustedPrimary,
            session_authentication: SessionAuthentication::TrustedDevice,
            restriction: AccountRestriction::None,
        };
        let evidence = VerifiedReauthentication::from_server_verification_with_binding_and_session(
            acct,
            dev,
            operation(op),
            act,
            ReauthenticationMethod::VaultPassword,
            UnixSeconds::new(1_000),
            UnixSeconds::new(1_300),
            bind,
            // `None` = bind phiên tươi khác hẳn scope kỳ vọng
            // (ngoài crate không còn mint không-bind).
            sess.map(AuthSessionId::session_binding).unwrap_or_else(|| {
                AuthSessionId::from_server_issued(Uuid::new_v4())
                    .unwrap()
                    .session_binding()
            }),
        );
        authorize_sensitive_action(
            context,
            act,
            Some(evidence),
            SensitiveActionPolicy::cto(),
            UnixSeconds::new(1_100),
        )
        .unwrap()
    }

    fn expected() -> ExpectedGrantUse {
        ExpectedGrantUse {
            account_id: account(),
            device_id: Some(device()),
            session_id: session(),
            action: action(),
            binding: binding(),
            pending_email_change_retry: false,
        }
    }

    fn now() -> UnixSeconds {
        UnixSeconds::new(1_100)
    }

    fn checkpoint(last_generation: u64) -> ExpectedAtomicGrantBinding {
        ExpectedAtomicGrantBinding { last_generation }
    }

    #[test]
    fn exact_consume_applies_once_and_exact_retry_is_rejected() {
        let ledger = AtomicGrantLedger::new(10).unwrap();
        let receipt = ledger.consume(grant(1), expected(), now()).unwrap();
        assert_eq!(receipt.generation(), 1);
        assert_eq!(receipt.operation_id(), operation(1));
        assert_eq!(receipt.account_id(), account());
        assert_eq!(receipt.device_id(), Some(device()));
        assert!(receipt.is_bound_to_session(session()));
        assert!(!receipt.is_bound_to_session(other_session()));
        assert_eq!(receipt.action(), action());
        assert_eq!(receipt.binding(), binding());
        // Exact-retry: grant mới mint cùng operation_id, trùng mọi trục.
        assert_eq!(
            ledger.consume(grant(1), expected(), now()).unwrap_err(),
            AtomicGrantError::AlreadyConsumed
        );
        assert_eq!(ledger.len().unwrap(), 1);
    }

    #[test]
    fn every_axis_mismatch_burns_the_key() {
        let mut cases: Vec<ExpectedGrantUse> = Vec::new();
        let mut e = expected();
        e.account_id = id(7, AccountId::from_uuid);
        cases.push(e);
        let mut e = expected();
        e.device_id = Some(other_device());
        cases.push(e);
        let mut e = expected();
        e.device_id = None;
        cases.push(e);
        let mut e = expected();
        e.session_id = other_session();
        cases.push(e);
        let mut e = expected();
        e.action = SensitiveAction::ExportVault;
        cases.push(e);
        let mut e = expected();
        e.binding.param_digest = [9; 32];
        cases.push(e);
        let mut e = expected();
        e.binding.fence_digest = [9; 32];
        cases.push(e);
        let mut e = expected();
        e.binding.audience_digest = [9; 32];
        cases.push(e);
        let mut e = expected();
        e.binding.digest_version = 2;
        cases.push(e);
        let mut e = expected();
        e.pending_email_change_retry = true;
        cases.push(e);

        for (i, exp) in cases.into_iter().enumerate() {
            let ledger = AtomicGrantLedger::new(10).unwrap();
            assert_eq!(
                ledger.consume(grant(1), exp, now()).unwrap_err(),
                AtomicGrantError::Mismatch,
                "case {i}"
            );
            // Khóa đã cháy: trình lại exact cũng không dùng được.
            assert_eq!(
                ledger.consume(grant(1), expected(), now()).unwrap_err(),
                AtomicGrantError::AlreadyConsumed,
                "case {i}"
            );
        }
    }

    #[test]
    fn other_session_grant_burns_fail_closed() {
        // Grant bind phiên tươi khác hẳn scope (fixture `None`:
        // ngoài crate không còn mint không-bind): lệch trục phiên
        // và cháy khóa.
        let ledger = AtomicGrantLedger::new(10).unwrap();
        let other = grant_with_session(1, account(), Some(device()), action(), binding(), None);
        assert_eq!(
            ledger.consume(other, expected(), now()).unwrap_err(),
            AtomicGrantError::Mismatch
        );
        assert_eq!(
            ledger.consume(grant(1), expected(), now()).unwrap_err(),
            AtomicGrantError::AlreadyConsumed
        );
        // Grant bind phiên khác trình ở phiên kỳ vọng: transplant
        // giữa hai phiên cùng tài khoản/thiết bị bị chặn + cháy.
        let ledger = AtomicGrantLedger::new(10).unwrap();
        let transplanted = grant_with_session(
            1,
            account(),
            Some(device()),
            action(),
            binding(),
            Some(other_session()),
        );
        assert_eq!(
            ledger.consume(transplanted, expected(), now()).unwrap_err(),
            AtomicGrantError::Mismatch
        );
        assert_eq!(
            ledger.consume(grant(1), expected(), now()).unwrap_err(),
            AtomicGrantError::AlreadyConsumed
        );
        let (records, _) = ledger.export_snapshot().unwrap();
        assert_eq!(records[0].outcome, GrantConsumptionOutcome::BurnedMismatch);
        // Ngoài cửa sổ + lệch phiên: OutsideWindow thắng, vẫn cháy.
        let ledger = AtomicGrantLedger::new(10).unwrap();
        let mut wrong_session = expected();
        wrong_session.session_id = other_session();
        assert_eq!(
            ledger
                .consume(grant(1), wrong_session, UnixSeconds::new(1_300))
                .unwrap_err(),
            AtomicGrantError::OutsideWindow
        );
        assert_eq!(
            ledger.consume(grant(1), expected(), now()).unwrap_err(),
            AtomicGrantError::AlreadyConsumed
        );
    }

    #[test]
    fn outside_window_burns_and_window_is_half_open() {
        for at in [999, 1_300, 5_000] {
            let ledger = AtomicGrantLedger::new(10).unwrap();
            assert_eq!(
                ledger
                    .consume(grant(1), expected(), UnixSeconds::new(at))
                    .unwrap_err(),
                AtomicGrantError::OutsideWindow
            );
            assert_eq!(
                ledger.consume(grant(1), expected(), now()).unwrap_err(),
                AtomicGrantError::AlreadyConsumed
            );
        }
        let ledger = AtomicGrantLedger::new(10).unwrap();
        assert!(
            ledger
                .consume(grant(1), expected(), UnixSeconds::new(1_000))
                .is_ok()
        );
        assert!(
            ledger
                .consume(grant(2), expected(), UnixSeconds::new(1_299))
                .is_ok()
        );
    }

    #[test]
    fn aba_and_cross_account_same_operation_are_distinct_keys() {
        let ledger = AtomicGrantLedger::new(10).unwrap();
        ledger.consume(grant(1), expected(), now()).unwrap();
        // B: operation khác; quay lại A vẫn bị chặn.
        ledger.consume(grant(2), expected(), now()).unwrap();
        assert_eq!(
            ledger.consume(grant(1), expected(), now()).unwrap_err(),
            AtomicGrantError::AlreadyConsumed
        );
        // Cùng operation_id nhưng tài khoản khác là khóa khác.
        let other_account = id(7, AccountId::from_uuid);
        let mut exp = expected();
        exp.account_id = other_account;
        let g = grant_with(1, other_account, Some(device()), action(), binding());
        assert!(ledger.consume(g, exp, now()).is_ok());
    }

    #[test]
    fn concurrent_same_key_exactly_one_wins() {
        let ledger = Arc::new(AtomicGrantLedger::new(100).unwrap());
        let handles: Vec<_> = (0..16)
            .map(|_| {
                let ledger = Arc::clone(&ledger);
                std::thread::spawn(move || ledger.consume(grant(1), expected(), now()))
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|r| matches!(r, Err(AtomicGrantError::AlreadyConsumed)))
                .count(),
            15
        );
        assert_eq!(ledger.len().unwrap(), 1);
    }

    #[test]
    fn qa_concurrent_exact_vs_mismatch_only_first_presentation_counts() {
        let ledger = Arc::new(AtomicGrantLedger::new(100).unwrap());
        let mut bad = expected();
        bad.binding.fence_digest = [9; 32];
        let l1 = Arc::clone(&ledger);
        let exact_thread = std::thread::spawn(move || {
            l1.consume(grant(1), expected(), now())
                .map(|r| r.generation())
        });
        let l2 = Arc::clone(&ledger);
        let mismatch_thread =
            std::thread::spawn(move || l2.consume(grant(1), bad, now()).map(|r| r.generation()));
        let results = [
            exact_thread.join().unwrap(),
            mismatch_thread.join().unwrap(),
        ];
        // Đúng một lần trình chiếm khóa; lần còn lại AlreadyConsumed.
        // Nếu mismatch thắng, exact cũng cháy theo (fail-closed).
        assert_eq!(
            results
                .iter()
                .filter(|r| matches!(r, Err(AtomicGrantError::AlreadyConsumed)))
                .count(),
            1
        );
        assert_eq!(ledger.len().unwrap(), 1);
        // Generation tăng cả sau lần cháy: khóa mới nhận số tiếp theo.
        let receipt = ledger.consume(grant(2), expected(), now()).unwrap();
        assert_eq!(receipt.generation(), 2);
    }

    #[test]
    fn ledger_full_fails_closed_without_overwriting() {
        assert_eq!(
            AtomicGrantLedger::new(0).unwrap_err(),
            AtomicGrantError::InvalidLimit
        );
        let ledger = AtomicGrantLedger::new(1).unwrap();
        ledger.consume(grant(1), expected(), now()).unwrap();
        assert_eq!(
            ledger.consume(grant(2), expected(), now()).unwrap_err(),
            AtomicGrantError::LedgerFull
        );
        // Bản ghi cũ nguyên vẹn: khóa 1 vẫn AlreadyConsumed, không bị ghi đè.
        assert_eq!(
            ledger.consume(grant(1), expected(), now()).unwrap_err(),
            AtomicGrantError::AlreadyConsumed
        );
    }

    #[test]
    fn rehydrate_roundtrip_preserves_burned_keys_and_generation() {
        let ledger = AtomicGrantLedger::new(10).unwrap();
        ledger.consume(grant(1), expected(), now()).unwrap();
        let mut bad = expected();
        bad.binding.fence_digest = [9; 32];
        assert!(ledger.consume(grant(2), bad, now()).is_err());
        let (records, binding) = ledger.export_snapshot().unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(binding, checkpoint(2));
        assert_eq!(records[0].generation, 1);
        assert_eq!(records[1].outcome, GrantConsumptionOutcome::BurnedMismatch);

        let restored = AtomicGrantLedger::rehydrate(10, records, binding).unwrap();
        assert_eq!(
            restored.consume(grant(1), expected(), now()).unwrap_err(),
            AtomicGrantError::AlreadyConsumed
        );
        assert_eq!(
            restored.consume(grant(2), expected(), now()).unwrap_err(),
            AtomicGrantError::AlreadyConsumed
        );
        let receipt = restored.consume(grant(3), expected(), now()).unwrap();
        assert_eq!(receipt.generation(), binding.last_generation + 1);
    }

    #[test]
    fn rehydrate_rejects_impossible_records_wholesale() {
        let ledger = AtomicGrantLedger::new(10).unwrap();
        ledger.consume(grant(1), expected(), now()).unwrap();
        let good = ledger.export_snapshot().unwrap().0.remove(0);

        let mut dup_key = good;
        dup_key.generation = 2;
        assert_eq!(
            AtomicGrantLedger::rehydrate(10, vec![good, dup_key], checkpoint(2)).unwrap_err(),
            AtomicGrantError::InvalidRecord
        );
        let mut dup_gen = good;
        dup_gen.operation_id = operation(2);
        assert_eq!(
            AtomicGrantLedger::rehydrate(10, vec![good, dup_gen], checkpoint(2)).unwrap_err(),
            AtomicGrantError::InvalidRecord
        );
        for mutate in [
            (|r: &mut ConsumedGrantRecord| r.generation = 0) as fn(&mut ConsumedGrantRecord),
            |r| r.binding.param_digest = [0; 32],
            |r| r.binding.digest_version = 2,
            |r| r.valid_until = UnixSeconds::new(1_301),
            |r| r.valid_until = r.observed_at,
            |r| r.consumed_at = UnixSeconds::new(1_300),
            |r| r.outcome = GrantConsumptionOutcome::BurnedOutsideWindow,
            |r| r.method = ReauthenticationMethod::Unknown,
            |r| r.pending_email_change_retry = true,
            // Generation hở: bản ghi bị xóa, nạp lại mở replay.
            |r| r.generation = 2,
        ] {
            let mut record = good;
            mutate(&mut record);
            assert_eq!(
                AtomicGrantLedger::rehydrate(10, vec![record], checkpoint(1)).unwrap_err(),
                AtomicGrantError::InvalidRecord
            );
        }
        assert_eq!(
            AtomicGrantLedger::rehydrate(0, vec![], checkpoint(0)).unwrap_err(),
            AtomicGrantError::InvalidLimit
        );
        assert_eq!(
            AtomicGrantLedger::rehydrate(1, vec![good, dup_key], checkpoint(2)).unwrap_err(),
            AtomicGrantError::InvalidLimit
        );
        // Generation chạm trần: next không dựng được, từ chối toàn sổ.
        let mut maxed = good;
        maxed.generation = u64::MAX;
        assert_eq!(
            AtomicGrantLedger::rehydrate(10, vec![maxed], checkpoint(1)).unwrap_err(),
            AtomicGrantError::InvalidRecord
        );
    }

    #[test]
    fn rehydrate_snapshot_mismatch_on_truncated_tail_and_rollback() {
        let ledger = AtomicGrantLedger::new(10).unwrap();
        ledger.consume(grant(1), expected(), now()).unwrap();
        let (old_records, old_binding) = ledger.export_snapshot().unwrap();
        assert_eq!(old_binding, checkpoint(1));
        ledger.consume(grant(2), expected(), now()).unwrap();
        ledger.consume(grant(3), expected(), now()).unwrap();
        let (records, binding) = ledger.export_snapshot().unwrap();
        assert_eq!(binding, checkpoint(3));

        // Cắt đuôi records nhưng checkpoint lưu độc lập vẫn giữ mốc
        // mới (3): phần còn lại tự nó liên tục 1..=2, chỉ checkpoint
        // mới phát hiện khóa thứ ba đã bị cắt mất.
        let truncated = records[..2].to_vec();
        assert_eq!(
            AtomicGrantLedger::rehydrate(10, truncated, binding).unwrap_err(),
            AtomicGrantError::SnapshotMismatch
        );
        // Rollback records về snapshot cũ trong khi checkpoint độc
        // lập đã tiến tới mốc mới: cũng lệch, từ chối toàn sổ.
        assert_eq!(
            AtomicGrantLedger::rehydrate(10, old_records, binding).unwrap_err(),
            AtomicGrantError::SnapshotMismatch
        );
    }

    #[test]
    fn rehydrate_snapshot_mismatch_both_directions_and_empty() {
        let ledger = AtomicGrantLedger::new(10).unwrap();
        ledger.consume(grant(1), expected(), now()).unwrap();
        ledger.consume(grant(2), expected(), now()).unwrap();
        let (records, binding) = ledger.export_snapshot().unwrap();
        assert_eq!(binding, checkpoint(2));

        // Checkpoint lớn hơn số bản ghi và nhỏ hơn số bản ghi đều
        // lệch: đối chiếu hai chiều, không chỉ chặn cắt đuôi.
        for last_generation in [3, 1, 0] {
            assert_eq!(
                AtomicGrantLedger::rehydrate(10, records.clone(), checkpoint(last_generation))
                    .unwrap_err(),
                AtomicGrantError::SnapshotMismatch,
                "last_generation {last_generation}"
            );
        }
        // Sổ rỗng chỉ hợp lệ với checkpoint 0.
        assert_eq!(
            AtomicGrantLedger::rehydrate(10, vec![], checkpoint(1)).unwrap_err(),
            AtomicGrantError::SnapshotMismatch
        );
        let empty = AtomicGrantLedger::rehydrate(10, vec![], checkpoint(0)).unwrap();
        assert!(empty.is_empty().unwrap());
        let receipt = empty.consume(grant(1), expected(), now()).unwrap();
        assert_eq!(receipt.generation(), 1);
        // Checkpoint vượt trần nhưng số bản ghi trong trần: vẫn là
        // lệch snapshot, không phải lỗi trần.
        assert_eq!(
            AtomicGrantLedger::rehydrate(2, records.clone(), checkpoint(3)).unwrap_err(),
            AtomicGrantError::SnapshotMismatch
        );
        // Trần kiểm trước checkpoint: bản ghi vượt trần thì
        // InvalidLimit dù checkpoint cũng lệch.
        assert_eq!(
            AtomicGrantLedger::rehydrate(1, records, checkpoint(99)).unwrap_err(),
            AtomicGrantError::InvalidLimit
        );
    }

    #[test]
    fn export_snapshot_empty_checkpoint_zero_and_mismatch_precedes_record_validation() {
        // Sổ chưa chiếm khóa nào: snapshot rỗng kèm checkpoint 0,
        // nạp lại đúng cặp đó được sổ rỗng dùng tiếp từ generation 1.
        let ledger = AtomicGrantLedger::new(10).unwrap();
        let (records, binding) = ledger.export_snapshot().unwrap();
        assert!(records.is_empty());
        assert_eq!(binding, checkpoint(0));
        let restored = AtomicGrantLedger::rehydrate(10, records, binding).unwrap();
        assert!(restored.is_empty().unwrap());
        let receipt = restored.consume(grant(1), expected(), now()).unwrap();
        assert_eq!(receipt.generation(), 1);

        // Doubly-invalid: bản ghi tự nó bất hợp lệ (digest 0) và số
        // bản ghi cũng lệch checkpoint. Thứ tự đã ghi trong doc
        // rehydrate là checkpoint trước validate từng bản ghi, nên
        // lỗi phải là SnapshotMismatch, không phải InvalidRecord.
        ledger.consume(grant(1), expected(), now()).unwrap();
        let mut invalid = ledger.export_snapshot().unwrap().0.remove(0);
        invalid.binding.param_digest = [0; 32];
        assert_eq!(
            AtomicGrantLedger::rehydrate(10, vec![invalid], checkpoint(2)).unwrap_err(),
            AtomicGrantError::SnapshotMismatch
        );
        // Cùng bản ghi hỏng đó với checkpoint khớp số lượng thì mới
        // tới validate và ra InvalidRecord (chứng tỏ ca trên thật sự
        // doubly-invalid, không phải bản ghi vốn hợp lệ).
        assert_eq!(
            AtomicGrantLedger::rehydrate(10, vec![invalid], checkpoint(1)).unwrap_err(),
            AtomicGrantError::InvalidRecord
        );
    }

    #[test]
    fn cross_ledger_commit_applied_fails_closed_and_grant_not_burned() {
        // F1: token WouldApply của sổ A commit vào sổ B khác
        // instance -> LedgerMismatch, không ghi sổ nào; grant
        // không cháy nên prepare tươi trên sổ đúng vẫn áp dụng.
        let a = AtomicGrantLedger::new(10).unwrap();
        let b = AtomicGrantLedger::new(10).unwrap();
        let prepared = a.prepare(&grant(1), expected(), now()).unwrap();
        assert_eq!(prepared.kind(), PreparedGrantKind::WouldApply);
        assert_eq!(
            b.commit_applied(prepared).unwrap_err(),
            AtomicGrantError::LedgerMismatch
        );
        assert_eq!(a.len().unwrap(), 0);
        assert_eq!(b.len().unwrap(), 0);
        let receipt = a.consume(grant(1), expected(), now()).unwrap();
        assert_eq!(receipt.generation(), 1);
        assert_eq!(b.len().unwrap(), 0);
    }

    #[test]
    fn cross_ledger_commit_burn_fails_closed_both_kinds() {
        let a = AtomicGrantLedger::new(10).unwrap();
        let b = AtomicGrantLedger::new(10).unwrap();
        // BurnMismatch: kỳ vọng lệch phiên presenter.
        let mut wrong = expected();
        wrong.session_id = other_session();
        let prepared = a.prepare(&grant(1), wrong, now()).unwrap();
        assert_eq!(prepared.kind(), PreparedGrantKind::BurnMismatch);
        assert_eq!(
            b.commit_burn(prepared).unwrap_err(),
            AtomicGrantError::LedgerMismatch
        );
        // BurnOutsideWindow: trình sau valid_until.
        let prepared = a
            .prepare(&grant(2), expected(), UnixSeconds::new(1_400))
            .unwrap();
        assert_eq!(prepared.kind(), PreparedGrantKind::BurnOutsideWindow);
        assert_eq!(
            b.commit_burn(prepared).unwrap_err(),
            AtomicGrantError::LedgerMismatch
        );
        assert_eq!(a.len().unwrap(), 0);
        assert_eq!(b.len().unwrap(), 0);
    }

    #[test]
    fn cross_ledger_identity_check_precedes_kind_and_existing_key() {
        // Token AlreadyConsumed của A commit chéo sang B (cả hai
        // đường) -> LedgerMismatch, không bị mask thành Mismatch
        // kind; sổ B đã chiếm cùng khóa cũng không mask thành
        // AlreadyConsumed và bản ghi B nguyên vẹn.
        let a = AtomicGrantLedger::new(10).unwrap();
        let b = AtomicGrantLedger::new(10).unwrap();
        a.consume(grant(1), expected(), now()).unwrap();
        b.consume(grant(1), expected(), now()).unwrap();
        let prepared = a.prepare(&grant(1), expected(), now()).unwrap();
        assert!(matches!(
            prepared.kind(),
            PreparedGrantKind::AlreadyConsumed { .. }
        ));
        assert_eq!(
            b.commit_applied(prepared).unwrap_err(),
            AtomicGrantError::LedgerMismatch
        );
        let prepared = a.prepare(&grant(1), expected(), now()).unwrap();
        assert_eq!(
            b.commit_burn(prepared).unwrap_err(),
            AtomicGrantError::LedgerMismatch
        );
        assert_eq!(a.len().unwrap(), 1);
        assert_eq!(b.len().unwrap(), 1);
        // WouldApply của A khi B đã có cùng khóa: identity thắng
        // trùng khóa.
        let c = AtomicGrantLedger::new(10).unwrap();
        let prepared = c.prepare(&grant(1), expected(), now()).unwrap();
        assert_eq!(prepared.kind(), PreparedGrantKind::WouldApply);
        assert_eq!(
            b.commit_applied(prepared).unwrap_err(),
            AtomicGrantError::LedgerMismatch
        );
        assert_eq!(b.len().unwrap(), 1);
        assert_eq!(c.len().unwrap(), 0);
    }

    #[test]
    fn clone_of_same_handle_commits_across_clones() {
        // Đường inject hợp lệ: clone cùng handle là cùng sổ,
        // prepare/commit chéo clone qua cả hai chiều.
        let a = AtomicGrantLedger::new(10).unwrap();
        let clone = a.clone();
        let prepared = a.prepare(&grant(1), expected(), now()).unwrap();
        let receipt = clone.commit_applied(prepared).unwrap();
        assert_eq!(receipt.generation(), 1);
        let mut wrong = expected();
        wrong.session_id = other_session();
        let prepared = clone.prepare(&grant(2), wrong, now()).unwrap();
        a.commit_burn(prepared).unwrap();
        assert_eq!(a.len().unwrap(), 2);
        assert_eq!(clone.len().unwrap(), 2);
    }

    #[test]
    fn rehydrated_ledger_is_a_new_identity() {
        // Rehydrate giống hệt nội dung vẫn là identity mới: token
        // của sổ gốc không commit vào sổ nạp lại và ngược lại.
        let a = AtomicGrantLedger::new(10).unwrap();
        a.consume(grant(1), expected(), now()).unwrap();
        let (records, binding) = a.export_snapshot().unwrap();
        let restored = AtomicGrantLedger::rehydrate(10, records, binding).unwrap();
        let prepared = a.prepare(&grant(2), expected(), now()).unwrap();
        assert_eq!(
            restored.commit_applied(prepared).unwrap_err(),
            AtomicGrantError::LedgerMismatch
        );
        let prepared = restored.prepare(&grant(2), expected(), now()).unwrap();
        assert_eq!(
            a.commit_applied(prepared).unwrap_err(),
            AtomicGrantError::LedgerMismatch
        );
        assert_eq!(a.len().unwrap(), 1);
        assert_eq!(restored.len().unwrap(), 1);
    }

    #[test]
    fn cross_ledger_ack_candidate_verify_fails_closed() {
        // Đường ack không commit: verify_prepared là cổng
        // identity cho token ack-candidate của sổ A khi ack
        // trong ngữ cảnh sổ B.
        let a = AtomicGrantLedger::new(10).unwrap();
        let b = AtomicGrantLedger::new(10).unwrap();
        a.consume(grant(1), expected(), now()).unwrap();
        let prepared = a.prepare(&grant(1), expected(), now()).unwrap();
        assert_eq!(
            prepared.kind(),
            PreparedGrantKind::AlreadyConsumed {
                ack_candidate: true
            }
        );
        assert_eq!(
            b.verify_prepared(&prepared).unwrap_err(),
            AtomicGrantError::LedgerMismatch
        );
        // Cùng sổ và clone cùng handle verify qua, không ghi sổ.
        a.verify_prepared(&prepared).unwrap();
        a.clone().verify_prepared(&prepared).unwrap();
        assert_eq!(a.len().unwrap(), 1);
        assert_eq!(b.len().unwrap(), 0);
    }

    #[test]
    fn cross_ledger_identity_precedes_full_and_poison() {
        // Refactor pin Low Reviewer: identity thắng cả sổ nhận
        // đầy lẫn mutex poison (check trước lock).
        let a = AtomicGrantLedger::new(10).unwrap();
        let full = AtomicGrantLedger::new(1).unwrap();
        full.consume(grant(9), expected(), now()).unwrap();
        let prepared = a.prepare(&grant(1), expected(), now()).unwrap();
        assert_eq!(
            full.commit_applied(prepared).unwrap_err(),
            AtomicGrantError::LedgerMismatch
        );
        let poisoned = AtomicGrantLedger::new(10).unwrap();
        let inner = poisoned.inner.clone();
        let _ = std::thread::spawn(move || {
            let _guard = inner.lock().unwrap();
            panic!("poison fake");
        })
        .join();
        let prepared = a.prepare(&grant(2), expected(), now()).unwrap();
        assert_eq!(
            poisoned.commit_applied(prepared).unwrap_err(),
            AtomicGrantError::LedgerMismatch
        );
        assert_eq!(a.len().unwrap(), 0);
    }

    #[test]
    fn cross_ledger_burn_does_not_burn_grant_on_source() {
        // Burn chéo sổ bị chối không ghi sổ nguồn: prepare tươi
        // trên sổ đúng vẫn commit cháy đúng một bản ghi.
        let a = AtomicGrantLedger::new(10).unwrap();
        let b = AtomicGrantLedger::new(10).unwrap();
        let mut wrong = expected();
        wrong.session_id = other_session();
        let prepared = a.prepare(&grant(1), wrong, now()).unwrap();
        assert_eq!(
            b.commit_burn(prepared).unwrap_err(),
            AtomicGrantError::LedgerMismatch
        );
        let prepared = a.prepare(&grant(1), wrong, now()).unwrap();
        a.commit_burn(prepared).unwrap();
        assert_eq!(a.len().unwrap(), 1);
        assert_eq!(b.len().unwrap(), 0);
    }

    #[test]
    fn poisoned_ledger_every_path_fails_closed_clone_no_recovery() {
        // F3: chuẩn bị mọi loại token trước poison, rồi một sự
        // kiện poison duy nhất brick toàn sổ: prepare/commit
        // hai loại/consume/contains/export/len/is_empty đều
        // Poisoned generic, gọi lặp và clone cùng handle vẫn
        // Poisoned (không recovery).
        let ledger = AtomicGrantLedger::new(10).unwrap();
        ledger.consume(grant(1), expected(), now()).unwrap();
        let would_apply = ledger.prepare(&grant(2), expected(), now()).unwrap();
        assert_eq!(would_apply.kind(), PreparedGrantKind::WouldApply);
        let mut wrong = expected();
        wrong.session_id = other_session();
        let burn = ledger.prepare(&grant(3), wrong, now()).unwrap();
        assert_eq!(burn.kind(), PreparedGrantKind::BurnMismatch);
        let clone = ledger.clone();
        ledger.poison_for_test();

        let errors = [
            ledger.prepare(&grant(4), expected(), now()).unwrap_err(),
            ledger.commit_burn(burn).unwrap_err(),
            ledger.commit_applied(would_apply).unwrap_err(),
            ledger.consume(grant(5), expected(), now()).unwrap_err(),
            ledger.contains(account(), operation(1)).unwrap_err(),
            ledger.export_snapshot().unwrap_err(),
            ledger.len().unwrap_err(),
            ledger.is_empty().unwrap_err(),
        ];
        for error in errors {
            assert_eq!(error, AtomicGrantError::Poisoned);
            assert_eq!(error.public_code(), "sensitive_action.not_available");
        }
        // Không recovery: gọi lặp trên cả handle gốc lẫn clone
        // cùng sổ vẫn Poisoned, không heal theo lần gọi.
        for _ in 0..2 {
            assert_eq!(
                ledger.prepare(&grant(6), expected(), now()).unwrap_err(),
                AtomicGrantError::Poisoned
            );
            assert_eq!(
                clone.contains(account(), operation(1)).unwrap_err(),
                AtomicGrantError::Poisoned
            );
            assert_eq!(clone.len().unwrap_err(), AtomicGrantError::Poisoned);
            assert_eq!(
                clone.consume(grant(7), expected(), now()).unwrap_err(),
                AtomicGrantError::Poisoned
            );
        }
    }

    #[test]
    fn verify_prepared_poison_after_identity_no_ack() {
        // F3 đường ack: token ack-candidate prepare trước
        // poison, verify sau poison là Poisoned (không ack);
        // token sổ khác verify trên sổ poison vẫn
        // LedgerMismatch vì identity kiểm trước poison.
        let ledger = AtomicGrantLedger::new(10).unwrap();
        ledger.consume(grant(1), expected(), now()).unwrap();
        let ack_candidate = ledger.prepare(&grant(1), expected(), now()).unwrap();
        assert_eq!(
            ack_candidate.kind(),
            PreparedGrantKind::AlreadyConsumed {
                ack_candidate: true
            }
        );
        ledger.verify_prepared(&ack_candidate).unwrap();
        let other = AtomicGrantLedger::new(10).unwrap();
        let foreign = other.prepare(&grant(2), expected(), now()).unwrap();
        ledger.poison_for_test();
        let error = ledger.verify_prepared(&ack_candidate).unwrap_err();
        assert_eq!(error, AtomicGrantError::Poisoned);
        assert_eq!(error.public_code(), "sensitive_action.not_available");
        // Gọi lặp/clone vẫn Poisoned; token sai sổ không bị
        // mask thành Poisoned.
        assert_eq!(
            ledger.clone().verify_prepared(&ack_candidate).unwrap_err(),
            AtomicGrantError::Poisoned
        );
        assert_eq!(
            ledger.verify_prepared(&foreign).unwrap_err(),
            AtomicGrantError::LedgerMismatch
        );
    }

    #[test]
    fn public_code_is_generic_and_debug_redacted() {
        for error in [
            AtomicGrantError::AlreadyConsumed,
            AtomicGrantError::Mismatch,
            AtomicGrantError::OutsideWindow,
            AtomicGrantError::LedgerFull,
            AtomicGrantError::Poisoned,
            AtomicGrantError::SnapshotMismatch,
            AtomicGrantError::InvalidLimit,
            AtomicGrantError::InvalidRecord,
            AtomicGrantError::GenerationExhausted,
            AtomicGrantError::LedgerMismatch,
        ] {
            assert_eq!(error.public_code(), "sensitive_action.not_available");
        }
        assert_eq!(format!("{:?}", expected()), "ExpectedGrantUse(..)");
        let ledger = AtomicGrantLedger::new(10).unwrap();
        let receipt = ledger.consume(grant(1), expected(), now()).unwrap();
        assert_eq!(format!("{receipt:?}"), "GrantConsumptionReceipt(..)");
        let record = ledger.export_snapshot().unwrap().0.remove(0);
        assert_eq!(format!("{record:?}"), "ConsumedGrantRecord(..)");
        assert_eq!(
            format!("{:?}", checkpoint(2)),
            "ExpectedAtomicGrantBinding(..)"
        );
    }
}
