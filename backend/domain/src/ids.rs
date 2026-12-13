//! Định danh có kiểu: không truyền `Uuid` hay `String` trần giữa các module.

use std::fmt;

use uuid::Uuid;

macro_rules! id_type {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(Uuid);

        impl $name {
            /// Sinh định danh ngẫu nhiên mới.
            #[must_use]
            pub fn new() -> Self {
                Self(Uuid::new_v4())
            }

            /// Bọc một UUID đã có (ví dụ đọc từ CSDL).
            #[must_use]
            pub const fn from_uuid(id: Uuid) -> Self {
                Self(id)
            }

            #[must_use]
            pub const fn as_uuid(self) -> Uuid {
                self.0
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }
    };
}

id_type!(
    /// Tài khoản người dùng.
    AccountId
);
id_type!(
    /// Thiết bị đã đăng ký của một tài khoản.
    DeviceId
);
id_type!(
    /// Space chia sẻ giữa hai người.
    SpaceId
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_ids_are_distinct() {
        assert_ne!(SpaceId::new(), SpaceId::new());
    }

    #[test]
    fn round_trips_uuid() {
        let raw = Uuid::new_v4();
        assert_eq!(AccountId::from_uuid(raw).as_uuid(), raw);
    }
}
