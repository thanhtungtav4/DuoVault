//! Sổ phiên đăng nhập fake/in-memory ở tầng app: kiểu bản ghi +
//! hàm thuần register/revoke/check trên `&mut Vec` của một tài
//! khoản. Vec thật nằm ở **hai nơi song song**: giá trị lưu trữ của
//! [`crate::device_registry_bundle::DeviceRegistryBundleStore`]
//! (cùng `Mutex`, cùng lần swap với bundle sổ thiết bị) và slot sổ
//! của [`crate::in_memory_dev_store::InMemoryDevStore`] (cùng
//! `Mutex` kho dev, ngoài trạng thái poison của bản ghi sổ); module
//! này không giữ trạng thái, không khóa, không I/O. Hai Vec là hai
//! bản ghi độc lập: register/revoke ở một sổ không lan sang sổ kia
//! (residual dual-revoke/hợp nhất, BLOCK nối endpoint thật).
//!
//! # Hợp đồng
//!
//! - Bản ghi bind `session_id` với đúng một `device_id` trong
//!   phạm vi một tài khoản (tài khoản là khóa map của store, không
//!   nằm trong bản ghi): đối chiếu bộ ba (tài khoản của map,
//!   `session_id`, thiết bị trình diện), không quét toàn cục
//!   chéo tài khoản. Trường private, `Debug` che toàn bộ, không
//!   getter/lookup công khai (oracle tồn tại phiên).
//! - `expires_at` theo từng bản ghi do server cấp lúc register
//!   (chính sách tuổi phiên là quyết định của tầng cấp phiên,
//!   module này không đặt hằng policy nào). Register chối
//!   `expires_at <= issued_at` và chối `session_id` đã tồn tại ở
//!   bất kỳ trạng thái nào (sống/đã thu hồi/hết hạn): định danh
//!   phiên không bao giờ tái dùng trong một tài khoản.
//! - Check hợp lệ đúng khi bản ghi tồn tại, đúng thiết bị,
//!   `issued_at <= now < expires_at` và chưa thu hồi; so sánh
//!   mốc trực tiếp, không phép trừ (không tràn số ở cực trị).
//!   Không đối chiếu `verified_at` của scope: tươi scope là cổng
//!   riêng của endpoint.
//! - Quét tuyến tính theo `session_id`, cố ý không `Hash` cho
//!   [`AuthSessionId`] (xem doc kiểu đó: `Hash` là kênh trích
//!   byte). Trần số bản ghi do store truyền vào; đầy là chối,
//!   không evict/prune (retention là residual, xem doc
//!   [`crate::device_registry_bundle`]). Residual timing: `check`/
//!   `register`/`revoke` dừng sớm ở bản ghi trùng `session_id`, nên
//!   thời gian chạy phụ thuộc vị trí bản ghi, tồn tại hay không và
//!   độ dài sổ — không constant-time, và ánh xạ lỗi generic ở
//!   endpoint không xóa kênh này; trần mỗi tài khoản chỉ chặn độ
//!   lớn của kênh. Khi nối thật phải đo/đánh giá kênh timing này
//!   (trần nhỏ, cấu trúc tra cứu không qua `Hash` trích byte, hoặc
//!   quét không dừng sớm) thay vì tuyên bố đã kín.
//! - Revoke idempotent: thu hồi phiên không tồn tại/đã thu hồi
//!   là no-op ở tầng hàm thuần này; store quyết lỗi tài khoản
//!   không tồn tại.
//!
//! # Giới hạn trung thực / residual G1
//!
//! - Fake/in-memory một tiến trình: chưa xác thực thật, chưa có
//!   call-site register thật (login), chưa logout endpoint, chưa
//!   persistence; mất khi restart. Session được kiểm ở sáu
//!   thao tác sổ thiết bị, mười thao tác chuyển két và bảy thao
//!   tác kho dev (genesis kho dev bootstrap miễn kiểm, seed rỗng,
//!   BLOCK expose endpoint genesis khi chưa có luồng tạo tài
//!   khoản/xác thực thật). Hai sổ phiên song song chưa
//!   dual-revoke/hợp nhất là BLOCK nối endpoint thật; trần phiên
//!   đầy là brick register mới tới khi có retention/prune. Không
//!   phải bằng chứng G1/production/AC, không khóa crypto.
//! - Checklist hợp nhất hai sổ: (a) `session_id` hiện chỉ duy nhất
//!   trong `Vec` của một tài khoản (cùng `session_id` register
//!   được dưới tài khoản khác/sổ kia), nên sổ hợp nhất hoặc ép
//!   `session_id` duy nhất toàn cục, hoặc mọi check/revoke khóa
//!   theo cặp (`account_id`, `session_id`) — không bao giờ
//!   check/revoke theo `session_id` trần, kẻo thu hồi nhầm phiên
//!   của tài khoản khác trùng định danh. (b) Dual-register (và
//!   dual-revoke) qua hai kho/hai `Mutex` không nguyên tử: lỗi
//!   hoặc crash giữa hai lần ghi để lại một sổ có phiên còn sổ kia
//!   không, retry cũng không tự biết phía nào đã ghi. Vì vậy hợp
//!   nhất về một sổ phiên duy nhất, ghi trong cùng transaction với
//!   thao tác nghiệp vụ, được ưu tiên hơn dual-register/
//!   dual-revoke như giải pháp lâu dài; dual-revoke chỉ là chặn
//!   tạm trong lúc chưa hợp nhất.

use std::fmt;

use duovault_domain::ids::DeviceId;
use duovault_domain::invite::UnixSeconds;

use crate::auth_scope::AuthSessionId;

/// Một bản ghi phiên đăng nhập của một tài khoản: bind phiên với
/// thiết bị, cửa sổ hiệu lực `[issued_at, expires_at)` do server
/// cấp lúc register, cờ thu hồi. Trường private, `Debug` che
/// toàn bộ định danh/mốc.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct StoredAuthSession {
    session_id: AuthSessionId,
    device_id: DeviceId,
    issued_at: UnixSeconds,
    expires_at: UnixSeconds,
    revoked: bool,
}

impl fmt::Debug for StoredAuthSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StoredAuthSession(..)")
    }
}

/// Lý do register bị chối ở tầng hàm thuần; store ánh xạ sang lỗi
/// nội bộ của nó, ra ngoài chỉ mã generic. `Debug` chỉ nhãn.
#[derive(Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // qua API store chưa có call-site thật, xem doc module
pub(crate) enum RegisterSessionError {
    /// `expires_at <= issued_at`: cửa sổ hiệu lực rỗng/âm.
    InvalidWindow,
    /// `session_id` đã tồn tại (bất kỳ trạng thái): không tái dùng.
    DuplicateSessionId,
    /// Đã chạm trần số bản ghi của tài khoản: không evict/prune.
    CapacityFull,
}

impl fmt::Debug for RegisterSessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidWindow => "InvalidWindow",
            Self::DuplicateSessionId => "DuplicateSessionId",
            Self::CapacityFull => "CapacityFull",
        })
    }
}

/// Đăng ký một phiên mới vào sổ của một tài khoản. Thứ tự cố
/// định: cửa sổ hiệu lực → trùng định danh → trần. Mọi từ chối
/// giữ `sessions` nguyên vẹn.
///
/// # Errors
/// [`RegisterSessionError`] theo thứ tự trên.
#[allow(dead_code)] // qua API store chưa có call-site thật, xem doc module
pub(crate) fn register(
    sessions: &mut Vec<StoredAuthSession>,
    session_id: AuthSessionId,
    device_id: DeviceId,
    issued_at: UnixSeconds,
    expires_at: UnixSeconds,
    max_sessions: usize,
) -> Result<(), RegisterSessionError> {
    if expires_at <= issued_at {
        return Err(RegisterSessionError::InvalidWindow);
    }
    if sessions
        .iter()
        .any(|session| session.session_id == session_id)
    {
        return Err(RegisterSessionError::DuplicateSessionId);
    }
    if sessions.len() >= max_sessions {
        return Err(RegisterSessionError::CapacityFull);
    }
    sessions.push(StoredAuthSession {
        session_id,
        device_id,
        issued_at,
        expires_at,
        revoked: false,
    });
    Ok(())
}

/// Đối chiếu phiên trình diện trong sổ của một tài khoản: hợp lệ
/// đúng khi bản ghi tồn tại, bind đúng `device_id`, chưa thu hồi
/// và `issued_at <= now < expires_at`. Quét tuyến tính, dừng ở
/// bản ghi trùng định danh (định danh duy nhất nên không quét
/// tiếp khi lệch thiết bị).
#[must_use]
pub(crate) fn check(
    sessions: &[StoredAuthSession],
    session_id: AuthSessionId,
    device_id: DeviceId,
    now: UnixSeconds,
) -> bool {
    sessions
        .iter()
        .find(|session| session.session_id == session_id)
        .is_some_and(|session| {
            session.device_id == device_id
                && !session.revoked
                && session.issued_at <= now
                && now < session.expires_at
        })
}

/// Thu hồi một phiên theo định danh, idempotent: không tồn tại
/// hoặc đã thu hồi là no-op.
#[allow(dead_code)] // qua API store chưa có call-site thật, xem doc module
pub(crate) fn revoke(sessions: &mut [StoredAuthSession], session_id: AuthSessionId) {
    if let Some(session) = sessions
        .iter_mut()
        .find(|session| session.session_id == session_id)
    {
        session.revoked = true;
    }
}

/// Thu hồi mọi phiên của tài khoản, idempotent.
#[allow(dead_code)] // qua API store chưa có call-site thật, xem doc module
pub(crate) fn revoke_all(sessions: &mut [StoredAuthSession]) {
    for session in sessions {
        session.revoked = true;
    }
}

/// Thu hồi mọi phiên bind với một thiết bị, idempotent; phiên
/// của thiết bị khác không đổi.
pub(crate) fn revoke_for_device(sessions: &mut [StoredAuthSession], device_id: DeviceId) {
    for session in sessions
        .iter_mut()
        .filter(|session| session.device_id == device_id)
    {
        session.revoked = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn session_id() -> AuthSessionId {
        AuthSessionId::from_server_issued(Uuid::new_v4()).unwrap()
    }

    fn at(offset: i64) -> UnixSeconds {
        UnixSeconds::new(1_700_000_000 + offset)
    }

    #[test]
    fn register_check_window_boundaries_and_device_binding() {
        let device = DeviceId::new();
        let other = DeviceId::new();
        let id = session_id();
        let mut sessions = Vec::new();
        register(&mut sessions, id, device, at(100), at(200), 4).unwrap();
        // Biên nửa mở [issued_at, expires_at): issued qua,
        // expires - 1 qua, expires chối, trước issued chối.
        assert!(check(&sessions, id, device, at(100)));
        assert!(check(&sessions, id, device, at(199)));
        assert!(!check(&sessions, id, device, at(200)));
        assert!(!check(&sessions, id, device, at(99)));
        // Đúng phiên sai thiết bị và phiên chưa register đều chối.
        assert!(!check(&sessions, id, other, at(150)));
        assert!(!check(&sessions, session_id(), device, at(150)));
        // Cực trị mốc: so sánh trực tiếp, không tràn/panic.
        let edge = session_id();
        register(
            &mut sessions,
            edge,
            device,
            UnixSeconds::new(i64::MIN),
            UnixSeconds::new(i64::MAX),
            4,
        )
        .unwrap();
        assert!(check(&sessions, edge, device, UnixSeconds::new(i64::MIN)));
        assert!(!check(&sessions, edge, device, UnixSeconds::new(i64::MAX)));
    }

    #[test]
    fn register_rejects_invalid_window_duplicate_any_state_and_capacity() {
        let device = DeviceId::new();
        let id = session_id();
        let mut sessions = Vec::new();
        // expires == issued và expires < issued đều chối, sổ rỗng.
        assert_eq!(
            register(&mut sessions, id, device, at(100), at(100), 4),
            Err(RegisterSessionError::InvalidWindow)
        );
        assert_eq!(
            register(&mut sessions, id, device, at(100), at(99), 4),
            Err(RegisterSessionError::InvalidWindow)
        );
        assert!(sessions.is_empty());

        register(&mut sessions, id, device, at(0), at(100), 2).unwrap();
        // Trùng định danh khi đang sống, khi đã thu hồi và khi đã
        // hết hạn đều chối vĩnh viễn, kể cả bind thiết bị khác.
        assert_eq!(
            register(&mut sessions, id, DeviceId::new(), at(0), at(100), 2),
            Err(RegisterSessionError::DuplicateSessionId)
        );
        revoke(&mut sessions, id);
        assert_eq!(
            register(&mut sessions, id, device, at(200), at(300), 2),
            Err(RegisterSessionError::DuplicateSessionId)
        );
        assert_eq!(sessions.len(), 1);

        // Đầy trần: CapacityFull, phiên cũ nguyên vẹn không evict.
        let second = session_id();
        register(&mut sessions, second, device, at(0), at(100), 2).unwrap();
        assert_eq!(
            register(&mut sessions, session_id(), device, at(0), at(100), 2),
            Err(RegisterSessionError::CapacityFull)
        );
        assert_eq!(sessions.len(), 2);
        assert!(check(&sessions, second, device, at(50)));
    }

    #[test]
    fn revoke_variants_idempotent_and_debug_redacted() {
        let device = DeviceId::new();
        let other = DeviceId::new();
        let (a, b, c) = (session_id(), session_id(), session_id());
        let mut sessions = Vec::new();
        for (id, owner) in [(a, device), (b, device), (c, other)] {
            register(&mut sessions, id, owner, at(0), at(1_000), 8).unwrap();
        }
        // Revoke một phiên: lặp lại và phiên không tồn tại no-op.
        revoke(&mut sessions, a);
        revoke(&mut sessions, a);
        revoke(&mut sessions, session_id());
        assert!(!check(&sessions, a, device, at(10)));
        assert!(check(&sessions, b, device, at(10)));
        // Revoke theo thiết bị: chỉ phiên của thiết bị đó chết.
        revoke_for_device(&mut sessions, device);
        revoke_for_device(&mut sessions, device);
        assert!(!check(&sessions, b, device, at(10)));
        assert!(check(&sessions, c, other, at(10)));
        // Revoke tất cả: lặp lại vẫn no-op.
        revoke_all(&mut sessions);
        revoke_all(&mut sessions);
        assert!(!check(&sessions, c, other, at(10)));

        // Debug che toàn bộ: không định danh/mốc nào lộ.
        for rendered in [format!("{:?}", sessions[0]), format!("{:#?}", sessions[0])] {
            assert_eq!(rendered, "StoredAuthSession(..)");
            assert!(!rendered.contains(&device.to_string()));
            assert!(!rendered.contains("1700000000"));
        }
        assert_eq!(
            format!("{:?}", RegisterSessionError::DuplicateSessionId),
            "DuplicateSessionId"
        );
    }
}
