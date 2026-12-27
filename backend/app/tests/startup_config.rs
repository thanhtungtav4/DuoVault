//! Chạy binary thật để chứng minh cấu hình sai thì process không khởi động và
//! không in giá trị đã đọc. Không cần CSDL: cấu hình được kiểm trước
//! `DATABASE_URL`, nên lỗi thiếu biến đó nghĩa là cấu hình đã qua.

use std::process::Command;

const KEY_VARS: [&str; 5] = [
    "DEV_DIGEST_KEY_EMAIL_LOOKUP",
    "DEV_DIGEST_KEY_OTP_CODE",
    "DEV_DIGEST_KEY_SESSION_TOKEN",
    "DEV_DIGEST_KEY_LOGIN_REQUEST",
    "DEV_DIGEST_KEY_RATE_LIMIT",
];
const CONFIG_ACCEPTED: &str = "app: DATABASE_URL is not set\n";

fn start(vars: &[(&str, &str)]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_duovault-app"))
        .env_clear()
        .envs(vars.iter().copied())
        .output()
        .expect("the app binary runs");
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    String::from_utf8(output.stderr).expect("stderr is UTF-8")
}

#[test]
fn refuses_a_missing_or_unknown_environment() {
    assert_eq!(start(&[]), "app: APP_ENV is not set\n");
    assert_eq!(
        start(&[("APP_ENV", "canary-env")]),
        "app: APP_ENV must be dev, staging or production\n"
    );
}

#[test]
fn every_environment_starts_with_login_off() {
    for env in ["dev", "staging", "production"] {
        assert_eq!(start(&[("APP_ENV", env)]), CONFIG_ACCEPTED, "{env}");
    }
}

#[test]
fn login_starts_only_in_dev_with_five_distinct_keys() {
    let values: Vec<String> = (0..5)
        .map(|i| format!("1:{}", format!("c{i}").repeat(32)))
        .collect();
    let keys: Vec<(&'static str, &str)> = KEY_VARS
        .into_iter()
        .zip(values.iter().map(String::as_str))
        .collect();
    let with = |env, keys: &[(&'static str, &str)]| {
        start(&[&[("APP_ENV", env), ("LOGIN_ENABLED", "true")], keys].concat())
    };

    assert_eq!(with("dev", &keys), CONFIG_ACCEPTED);
    for env in ["staging", "production"] {
        assert_eq!(
            with(env, &keys),
            format!("app: LOGIN_ENABLED must not be true when APP_ENV is {env}\n")
        );
    }
    assert_eq!(
        with("dev", &keys[1..]),
        "app: DEV_DIGEST_KEY_EMAIL_LOOKUP is not set\n"
    );

    for address in ["mailpit:1025", "other.example.test:1025"] {
        let result = start(
            &[
                &[
                    ("APP_ENV", "dev"),
                    ("LOGIN_ENABLED", "true"),
                    ("DEV_MAILPIT_ADDRESS", address),
                ],
                keys.as_slice(),
            ]
            .concat(),
        );
        if address == "mailpit:1025" {
            assert_eq!(result, CONFIG_ACCEPTED);
        } else {
            assert_eq!(
                result,
                "app: DEV_MAILPIT_ADDRESS must be the fixed dev Mailpit destination\n"
            );
            assert!(!result.contains(address));
        }
    }

    let mut short = keys.clone();
    short[4].1 = "1:c4c4c4";
    let mut repeated = keys.clone();
    repeated[4].1 = &values[0];
    for (bad, expected) in [
        (short, "RATE_LIMIT must be"),
        (repeated, "hold the same key"),
    ] {
        let message = with("dev", &bad);
        assert!(message.contains(expected), "{message}");
        for canary in ["c0c0", "c4c4"] {
            assert!(!message.contains(canary), "{message}");
        }
    }
}
