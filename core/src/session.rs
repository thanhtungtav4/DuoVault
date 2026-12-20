//! Trạng thái khóa khung: luôn `Locked`, không có đường mở khóa trước G2.

use std::sync::Mutex;

use crate::error::CoreError;

/// Trạng thái khóa của két. `Unlocked` là biến thể dự trữ tương thích:
/// không có đường nào tới được trước G2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum VaultLockState {
    Locked,
    Unlocked,
}

/// Phiên lõi do app sở hữu instance. App phải giữ một session duy nhất;
/// khóa một session không khóa session khác (hành vi đã ghi, không phải
/// cam kết bảo mật). Không lưu bền trạng thái.
#[derive(uniffi::Object)]
pub struct CoreSession {
    state: Mutex<VaultLockState>,
}

impl std::fmt::Debug for CoreSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoreSession")
            .field("lock_state", &self.lock_state())
            .finish_non_exhaustive()
    }
}

#[uniffi::export]
impl CoreSession {
    #[uniffi::constructor]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Mutex::new(VaultLockState::Locked),
        }
    }

    #[must_use]
    pub fn lock_state(&self) -> VaultLockState {
        // Poison/bất nhất nội bộ → Locked, không bao giờ Unlocked.
        match self.state.lock() {
            Ok(guard) => *guard,
            Err(_) => VaultLockState::Locked,
        }
    }

    /// Khóa két; idempotent, khóa khi đã khóa vẫn `Ok`.
    ///
    /// # Errors
    /// `Internal` khi trạng thái nội bộ bất nhất (vẫn coi như đã khóa).
    pub fn lock(&self) -> Result<(), CoreError> {
        match self.state.lock() {
            Ok(mut guard) => {
                *guard = VaultLockState::Locked;
                Ok(())
            }
            Err(poisoned) => {
                // Khôi phục poison và ghi Locked thật, vẫn báo Internal lần này.
                *poisoned.into_inner() = VaultLockState::Locked;
                self.state.clear_poison();
                Err(CoreError::Internal)
            }
        }
    }

    /// Cổng fail-closed cho thao tác cần két mở. Trước G2 luôn lỗi.
    ///
    /// # Errors
    /// Luôn `VaultLocked` trước G2.
    pub fn require_unlocked(&self) -> Result<(), CoreError> {
        match self.lock_state() {
            VaultLockState::Unlocked => Ok(()),
            VaultLockState::Locked => Err(CoreError::VaultLocked),
        }
    }
}

impl Default for CoreSession {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn new_session_is_locked_and_require_unlocked_fails() {
        let s = CoreSession::new();
        assert_eq!(s.lock_state(), VaultLockState::Locked);
        assert_eq!(s.require_unlocked(), Err(CoreError::VaultLocked));
    }

    #[test]
    fn lock_is_idempotent() {
        let s = CoreSession::new();
        assert_eq!(s.lock(), Ok(()));
        assert_eq!(s.lock(), Ok(()));
        assert_eq!(s.lock_state(), VaultLockState::Locked);
        assert_eq!(s.require_unlocked(), Err(CoreError::VaultLocked));
    }

    #[test]
    fn sessions_are_independent() {
        let a = CoreSession::new();
        let b = CoreSession::new();
        assert_eq!(a.lock(), Ok(()));
        assert_eq!(b.lock_state(), VaultLockState::Locked);
    }

    #[test]
    fn concurrent_lock_never_unlocks() {
        let s = Arc::new(CoreSession::new());
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let s = Arc::clone(&s);
                std::thread::spawn(move || {
                    for _ in 0..100 {
                        assert_eq!(s.lock(), Ok(()));
                        assert_eq!(s.require_unlocked(), Err(CoreError::VaultLocked));
                        assert_eq!(s.lock_state(), VaultLockState::Locked);
                    }
                })
            })
            .collect();
        for t in threads {
            assert!(t.join().is_ok());
        }
    }

    #[test]
    fn qa_poisoned_state_fails_closed_and_lock_recovers() {
        let s = Arc::new(CoreSession::new());
        let s2 = Arc::clone(&s);
        // Poison the mutex by panicking while holding the guard.
        let h = std::thread::spawn(move || {
            let _guard = s2.state.lock().expect("lock");
            panic!("qa poison");
        });
        assert!(h.join().is_err());
        assert_eq!(s.lock_state(), VaultLockState::Locked);
        assert_eq!(s.require_unlocked(), Err(CoreError::VaultLocked));
        // lock() recovers poison, writes Locked, still reports Internal.
        assert_eq!(s.lock(), Err(CoreError::Internal));
        assert_eq!(s.lock_state(), VaultLockState::Locked);
        assert_eq!(s.require_unlocked(), Err(CoreError::VaultLocked));
        // Poison cleared after recovery: lock() is idempotent Ok again.
        assert_eq!(s.lock(), Ok(()));
        assert_eq!(s.lock_state(), VaultLockState::Locked);
    }

    #[test]
    fn qa_default_session_locked_and_debug_has_no_unlocked() {
        let s = CoreSession::default();
        assert_eq!(s.lock_state(), VaultLockState::Locked);
        let dbg = format!("{s:?}");
        assert!(dbg.contains("Locked"), "{dbg}");
        assert!(!dbg.contains("Unlocked"), "{dbg}");
    }
}
