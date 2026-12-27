//! Standalone fake account seed. Excluded unless feature dev-seed is selected;
//! the normal service image copies only duovault-app, never this binary.
#![forbid(unsafe_code)]

use std::process::ExitCode;

use duovault_app::config::{AppConfig, AppEnv};
use duovault_domain::{
    email_address::NormalizedEmail, operation_ledger::OperationIntentFingerprint,
};
use duovault_postgres::{DatabaseConfig, PgStore};
use duovault_server_digest::random_256;

#[tokio::main]
async fn main() -> ExitCode {
    match seed().await {
        Ok(()) => {
            println!("dev seed: one fake account created");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("dev seed: {message}");
            ExitCode::FAILURE
        }
    }
}

async fn seed() -> Result<(), &'static str> {
    let config = AppConfig::from_env().map_err(|_| "invalid dev login configuration")?;
    if config.env != AppEnv::Dev {
        return Err("dev only");
    }
    let keys = config.login.as_ref().ok_or("LOGIN_ENABLED must be true")?;
    let email = std::env::var("DEV_SEED_EMAIL").map_err(|_| "DEV_SEED_EMAIL required")?;
    let email = NormalizedEmail::parse(&email).map_err(|_| "invalid fake email")?;
    if !email.as_str().ends_with("@example.test") {
        return Err("fake email required");
    }
    let db = DatabaseConfig::from_env().map_err(|_| "invalid database configuration")?;
    if !db.is_dev_seed_target() {
        return Err("fixed disposable Compose database required");
    }
    let store = PgStore::connect(&db)
        .await
        .map_err(|_| "database unavailable")?;
    let tag = keys.email_lookup.digest(&[email.as_str().as_bytes()]);
    // One-shot unique fake operation; not a production intent hash or retry
    // policy. Duplicate email never heals or overwrites an existing account.
    let fingerprint =
        OperationIntentFingerprint::from_bytes(*random_256().map_err(|_| "random unavailable")?);
    let result = store
        .seed_dev_account(&email, tag.as_bytes(), fingerprint)
        .await;
    store.close().await;
    result.map_err(|_| "fake account not created")?;
    Ok(())
}
