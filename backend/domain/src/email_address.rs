//! Chuẩn hóa địa chỉ email để đăng nhập (ADR-0014 mục 5).
//!
//! Hai cách viết của cùng một địa chỉ phải cho cùng một thẻ tra cứu, nên quy
//! tắc này không đổi được sau khi có tài khoản thật. Phép biến đổi duy nhất là
//! đổi chữ hoa ASCII sang chữ thường; dấu chấm và phần `+tag` giữ nguyên. Mọi
//! thứ khác hoặc hợp lệ sẵn, hoặc bị **từ chối**, không sửa hộ: kể cả khoảng
//! trắng đầu/cuối và dấu chấm cuối tên miền.
//!
//! Địa chỉ có ký tự ngoài ASCII bị từ chối ở cả hai phía `@`. Đổi chúng sang
//! chữ thường hay sang IDNA phụ thuộc phiên bản bảng Unicode, và chữ trông
//! giống nhau có thể thành hai tài khoản khác nhau. Tên miền quốc tế vẫn dùng
//! được ở dạng `xn--…`; dạng đó không được giải mã hay kiểm ở đây.
//!
//! Hẹp hơn RFC 5321: không nhận phần tên trong ngoặc kép, địa chỉ IP, hay tên
//! miền một nhãn. Hợp lệ ở đây không có nghĩa là hộp thư tồn tại.

use std::fmt;

use thiserror::Error;

/// Trần cả địa chỉ (RFC 5321 §4.5.3.1.3, trừ `<>`).
const MAX_ADDRESS_BYTES: usize = 254;
/// Trần phần trước `@` (RFC 5321 §4.5.3.1.1).
const MAX_LOCAL_BYTES: usize = 64;
/// Trần một nhãn tên miền (RFC 1035 §2.3.4).
const MAX_LABEL_BYTES: usize = 63;

/// Địa chỉ không nhận được. Không nói vì sao và không lặp lại đầu vào.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the email address is not acceptable")]
pub struct InvalidEmail;

/// Địa chỉ đã kiểm và đổi sang chữ thường; `Debug` không in giá trị.
#[derive(Clone, PartialEq, Eq)]
pub struct NormalizedEmail(String);

impl fmt::Debug for NormalizedEmail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NormalizedEmail(<redacted>)")
    }
}

impl NormalizedEmail {
    /// # Errors
    ///
    /// [`InvalidEmail`] khi địa chỉ không đúng tập hẹp mô tả ở đầu module.
    pub fn parse(input: &str) -> Result<Self, InvalidEmail> {
        if input.len() > MAX_ADDRESS_BYTES {
            return Err(InvalidEmail);
        }
        // Phần tên không chứa được `@` nên chỉ có một dấu là hợp lệ.
        let (local, domain) = input.split_once('@').ok_or(InvalidEmail)?;
        if is_valid_local(local) && is_valid_domain(domain) {
            Ok(Self(input.to_ascii_lowercase()))
        } else {
            Err(InvalidEmail)
        }
    }

    /// Dạng chuẩn, để băm và để gửi mã. Cấm ghi log.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// `dot-atom` của RFC 5322 §3.2.3.
fn is_valid_local(local: &str) -> bool {
    local.len() <= MAX_LOCAL_BYTES
        && local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
}

fn is_valid_domain(domain: &str) -> bool {
    let Some((_, top_level)) = domain.rsplit_once('.') else {
        return false;
    };
    // Nhãn cuối toàn số nghĩa là địa chỉ IPv4, không phải tên miền.
    !top_level.bytes().all(|b| b.is_ascii_digit()) && domain.split('.').all(is_valid_label)
}

fn is_valid_label(label: &str) -> bool {
    (1..=MAX_LABEL_BYTES).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn normalized(input: &str) -> String {
        NormalizedEmail::parse(input).unwrap().as_str().to_owned()
    }

    #[test]
    fn only_ascii_case_is_changed() {
        assert_eq!(
            normalized("An.Nguyen+Tag@Example.TEST"),
            "an.nguyen+tag@example.test"
        );
        assert_eq!(
            normalized("a!#$%&'*+-/=?^_`{|}~9@b-c.test"),
            "a!#$%&'*+-/=?^_`{|}~9@b-c.test"
        );
        assert_eq!(normalized("a@XN--BCHER-KVA.test"), "a@xn--bcher-kva.test");
        // Dấu chấm và +tag là một phần của danh tính.
        assert_ne!(
            normalized("a.b@example.test"),
            normalized("ab@example.test")
        );
        assert_ne!(normalized("a+x@example.test"), normalized("a@example.test"));
        let once = normalized("A.B+C@Example.test");
        assert_eq!(normalized(&once), once);
    }

    #[test]
    fn rejects_instead_of_repairing() {
        for input in [
            "",
            "@",
            "plain",
            "@example.test",
            "a@",
            "a@@example.test",
            "a@b@example.test",
            " a@example.test",
            "a@example.test ",
            "a@example.test\n",
            "a b@example.test",
            "a\0@example.test",
            ".a@example.test",
            "a.@example.test",
            "a..b@example.test",
            "\"a b\"@example.test",
            "a(note)@example.test",
            "<a@example.test>",
            "a@example.test,b@example.test",
            "a@localhost",
            "a@example.test.",
            "a@.example.test",
            "a@example..test",
            "a@-example.test",
            "a@example-.test",
            "a@exa_mple.test",
            "a@192.0.2.1",
            "a@[192.0.2.1]",
            "a@example.test:25",
        ] {
            assert_eq!(
                NormalizedEmail::parse(input),
                Err(InvalidEmail),
                "{input:?}"
            );
        }
    }

    #[test]
    fn rejects_every_non_ascii_address() {
        for input in [
            "điệp@example.test",
            "a@bücher.test",
            "a@example。test",        // dấu chấm toàn chiều rộng kiểu CJK
            "a＠example.test",        // @ toàn chiều rộng
            "\u{430}@example.test",   // chữ а Kirin
            "\u{212a}@example.test",  // ký hiệu Kelvin, chữ thường Unicode là k
            "a\u{200b}@example.test", // khoảng trắng độ rộng không
            "a@example.test\u{a0}",
            "\u{feff}a@example.test",
        ] {
            assert_eq!(
                NormalizedEmail::parse(input),
                Err(InvalidEmail),
                "{input:?}"
            );
        }
    }

    #[test]
    fn length_limits_are_exact() {
        let address = |local: usize, label: usize| {
            format!("{}@{}.test", "a".repeat(local), "b".repeat(label))
        };
        assert!(NormalizedEmail::parse(&address(64, 63)).is_ok());
        assert!(NormalizedEmail::parse(&address(65, 63)).is_err());
        assert!(NormalizedEmail::parse(&address(64, 64)).is_err());
        let label = "b".repeat(61);
        let longest = format!("{}@{label}.{label}.{label}.ccc", "a".repeat(64));
        assert_eq!(longest.len(), MAX_ADDRESS_BYTES);
        assert!(NormalizedEmail::parse(&longest).is_ok());
        assert!(NormalizedEmail::parse(&(longest + "c")).is_err());
    }

    #[test]
    fn debug_and_error_do_not_reveal_the_address() {
        let email = NormalizedEmail::parse("canary@example.test").unwrap();
        assert_eq!(format!("{email:?}"), "NormalizedEmail(<redacted>)");
        let error = NormalizedEmail::parse("canary example").unwrap_err();
        assert!(!format!("{error} {error:?}").contains("canary"));
    }
}
