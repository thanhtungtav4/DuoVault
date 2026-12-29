//! Candidate-only local microbenchmark: fake entries, no OS key store,
//! network, disk writes, or real photos. Not a G3 device benchmark.
use std::time::Instant;

use duovault_vault_crypto::file::{
    ChunkSize, ContentKind, ContentSuite, FileContext, FileEncryptor,
};
use duovault_vault_crypto::grant::DeviceIdentity;
use duovault_vault_crypto::keys::ContainerKey;
use duovault_vault_crypto::manifest::{Change, MAX_ENTRIES, Manifest};
use duovault_vault_crypto::{ContainerId, ContainerKind, DeviceId, Error, FileId, Scope};

fn measure(count: usize) -> Result<(), Error> {
    let scope = Scope::new(ContainerKind::Vault, ContainerId::new([7; 16])?, 1)?;
    let owner = DeviceIdentity::generate(DeviceId::new([8; 16])?)?;
    let container = ContainerKey::generate(scope)?;
    let (metadata, _) = container.create_metadata_key()?;

    let start = Instant::now();
    let mut entries = Vec::with_capacity(count);
    for index in 1..=count {
        let file = FileContext {
            scope,
            file: FileId::new((index as u128).to_be_bytes())?,
            object_version: 1,
            kind: ContentKind::Original,
        };
        let (mut writer, key) = FileEncryptor::create(
            file,
            ContentSuite::Aes256Gcm,
            ChunkSize::KiB64,
            1,
            Vec::new(),
        )?;
        writer.write(b"x")?;
        let (digest, _) = writer.finish()?;
        entries.push(duovault_vault_crypto::manifest::Entry {
            file,
            digest,
            wrapped_key: container.wrap_file_key(&key, &file)?,
            sealed_metadata: metadata.seal(&file, b"fake.jpg")?,
        });
    }
    let generated = start.elapsed();
    let start = Instant::now();
    let bytes = Manifest::sign(
        &owner,
        None,
        Change {
            scope,
            policy_version: 1,
            membership_version: 1,
            created_at: 1,
        },
        entries,
    )?;
    let signed = start.elapsed();
    let start = Instant::now();
    let (parsed, _, _) = Manifest::open(&bytes, &scope, None, &[], |_| Some(owner.public()))?;
    let opened = start.elapsed();
    assert_eq!(parsed.entries().len(), count);
    println!(
        "entries={count} bytes={} generate_ms={} sign_ms={} open_ms={}",
        bytes.len(),
        generated.as_millis(),
        signed.as_millis(),
        opened.as_millis()
    );
    Ok(())
}

fn main() -> Result<(), Error> {
    eprintln!("Fake-data manifest microbenchmark only; no disk fsync, mobile or G3 proof.");
    measure(10_000)?;
    measure(MAX_ENTRIES)?;
    Ok(())
}
