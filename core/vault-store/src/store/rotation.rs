//! Personal-vault generation transformation. Authentication/reauthentication,
//! acquisition of new credentials and metadata schema validation belong to the
//! trusted caller; the core never publishes mixed generations.

use super::{CommitStatus, Error, Store, load_candidate, sync_moved, verify_generation};
use crate::disk::{Dir, Disk};
use crate::files::{CATALOG, KEYS, clear_generation, object_name, part_name, scoped_name};
use crate::import::KEEP_FREE;
use crate::ring::KeyRing;
use crate::{AnchorStore, Secrets, Signing, TrustState};
use duovault_vault_crypto::file::{
    ChunkSize, ContentSuite, FileContext, Layout,
    rotation::{RotationDestination, reencrypt, verify_exact},
};
use duovault_vault_crypto::keys::{ContainerKey, MetadataKey};
use duovault_vault_crypto::manifest::{Anchor, Change, Entry, Manifest};
use duovault_vault_crypto::slots::open_with_password;
use duovault_vault_crypto::{ContainerKind, Error as CryptoError, FileId, Scope};
use std::collections::{BTreeMap, HashSet};
use zeroize::Zeroizing;

/// Rotation status does not claim physical flash erasure or revocation of
/// external copies. Old backups remain decryptable by their old credentials;
/// the app must warn and arrange replacement through its backup policy.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RotationReport {
    pub status: CommitStatus,
    pub old_backups_need_replacement: bool,
}

fn reject_reused(result: Result<ContainerKey, CryptoError>) -> Result<(), Error> {
    match result {
        Ok(key) => {
            drop(key);
            Err(CryptoError::ContextMismatch.into())
        }
        Err(CryptoError::Authentication) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

impl<D: Disk, A: AnchorStore> Store<D, A> {
    /// Reencrypt every object and metadata field with fresh independent keys.
    /// Caller must authenticate the user and provide a new password and
    /// recovery kit; an optional hardware key must be freshly provisioned by
    /// the platform, and absence disables that slot. A core check rejects
    /// credentials that actually open the existing slots; it cannot prove a
    /// device with a different ID has independent hardware material.
    ///
    /// `remap` must interpret the app's complete metadata schema and translate
    /// every referenced ID using the supplied total map. Core rejects any old
    /// raw 16-byte IDs that remain; this is not a proof about text, encoded IDs,
    /// or schema-specific relationships. The caller must fail on all unknown
    /// references or fields.
    ///
    /// # Errors
    /// Unanchored, unsettled or unauthorized source, bad or reused credentials,
    /// invalid/incomplete metadata, tampered source, capacity or I/O failure.
    /// After a prepared or ambiguous marker, retain both generations for reopen.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn rotate(
        &mut self,
        new_secrets: &Secrets<'_>,
        signing: Signing<'_>,
        suite: ContentSuite,
        chunk: ChunkSize,
        mut remap: impl FnMut(
            &FileContext,
            &[u8],
            &BTreeMap<FileId, FileId>,
        ) -> Result<Zeroizing<Vec<u8>>, Error>,
    ) -> Result<RotationReport, Error> {
        self.ready()?;
        if !self.signers.contains(signing.identity.public()) {
            return Err(CryptoError::UnauthorizedSigner.into());
        }
        let old = self.key.scope();
        if old.kind() != ContainerKind::Vault {
            return Err(CryptoError::ContextMismatch.into());
        }
        // Ensure the outgoing generation is not silently lost, including
        // independent credentials and every referenced object.
        let old_password = &self.ring.password;
        reject_reused(open_with_password(
            &old_password.sealed,
            new_secrets.password,
            old,
            old_password.version,
        ))?;
        let old_recovery = &self.ring.recovery;
        reject_reused(new_secrets.recovery.open_vault_key(
            &old_recovery.sealed,
            old,
            old_recovery.version,
        ))?;
        if !self.ring.device.sealed.is_empty()
            && let Some(device) = new_secrets.device
        {
            match device.open_vault_key(&self.ring.device.sealed, old) {
                Err(CryptoError::ContextMismatch) => {}
                result => reject_reused(result)?,
            }
        }
        let epoch = old
            .epoch()
            .checked_add(1)
            .ok_or(CryptoError::LimitExceeded)?;
        let target = Scope::new(ContainerKind::Vault, old.id(), epoch)?;
        let mut needed = KEEP_FREE;
        let old_ids: HashSet<_> = self
            .catalog
            .entries()
            .iter()
            .map(|entry| entry.file.file)
            .collect();
        let mut assigned = HashSet::new();
        let mut map = BTreeMap::new();
        for entry in self.catalog.entries() {
            let length = self.open(&entry.file.file)?.layout().content_len();
            needed = needed
                .checked_add(Layout::new(length, chunk)?.encrypted_len())
                .ok_or(Error::StorageFull)?;
            let mut id = None;
            for _ in 0..16 {
                let candidate = FileId::generate()?;
                if !old_ids.contains(&candidate) && assigned.insert(candidate) {
                    id = Some(candidate);
                    break;
                }
            }
            map.insert(entry.file.file, id.ok_or(CryptoError::Random)?);
        }
        // Any unfinished target from a prior unprepared attempt is not
        // authorized by the committed old record. Remove only that namespace.
        clear_generation(&self.disk, |candidate| candidate == epoch)?;
        if self.disk.available().is_some_and(|free| free < needed) {
            return Err(Error::StorageFull);
        }
        let key = ContainerKey::generate(target)?;
        let (metadata_key, wrapped) = key.create_metadata_key()?;
        let mut ring = KeyRing::new(target, wrapped);
        ring.set_password(&key, new_secrets.password, new_secrets.cost)?;
        ring.set_recovery(&key, new_secrets.recovery)?;
        if new_secrets.device.is_some() {
            ring.set_device(&key, new_secrets.device)?;
        }
        let staged = self.stage_rotation(
            &key,
            &metadata_key,
            &ring,
            signing,
            suite,
            chunk,
            &map,
            &old_ids,
            &mut remap,
        );
        let (catalog, anchor, signed) = match staged {
            Ok(staged) => staged,
            Err(error) => {
                // The marker is still the old committed state; never delete it.
                let _ = clear_generation(&self.disk, |candidate| candidate == epoch);
                return Err(error);
            }
        };
        let generation = self
            .selected
            .ok_or(Error::Unanchored)?
            .key_generation()
            .checked_add(1)
            .ok_or(CryptoError::LimitExceeded)?;
        let next = TrustState::new(anchor, generation, &ring.encode())?;
        // Recheck durable candidate before preparing its trusted successor.
        // If prepare fails or its outcome is unknown, keep staging intact.
        if let Err(error) = self.prepare(next) {
            if !self.uncertain {
                let _ = clear_generation(&self.disk, |candidate| candidate == epoch);
            }
            return Err(error);
        }
        self.key = key;
        self.metadata_key = metadata_key;
        self.ring = ring;
        self.catalog = catalog;
        self.anchor = anchor;
        self.signed = signed;
        self.selected = Some(next);
        self.catalog_written = true;
        self.ring_written = true;
        self.cleanup_pending = true;
        let _ = self.settle();
        if self.uncertain {
            return Err(Error::ReopenRequired);
        }
        Ok(RotationReport {
            status: self.commit_status(),
            old_backups_need_replacement: true,
        })
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn stage_rotation(
        &self,
        key: &ContainerKey,
        metadata_key: &MetadataKey,
        ring: &KeyRing,
        signing: Signing<'_>,
        suite: ContentSuite,
        chunk: ChunkSize,
        map: &BTreeMap<FileId, FileId>,
        old_ids: &HashSet<FileId>,
        remap: &mut impl FnMut(
            &FileContext,
            &[u8],
            &BTreeMap<FileId, FileId>,
        ) -> Result<Zeroizing<Vec<u8>>, Error>,
    ) -> Result<(Manifest, Anchor, Vec<u8>), Error> {
        let old_epoch = self.key.scope().epoch();
        let scope = key.scope();
        let epoch = scope.epoch();
        let mut entries = Vec::with_capacity(self.catalog.entries().len());
        for entry in self.catalog.entries() {
            let file = FileContext {
                scope,
                file: *map
                    .get(&entry.file.file)
                    .ok_or(CryptoError::ContextMismatch)?,
                object_version: 1,
                kind: entry.file.kind,
            };
            let old_meta = self
                .metadata_key
                .open(&entry.file, &entry.sealed_metadata)?;
            let new_meta = remap(&entry.file, &old_meta, map)?;
            for window in new_meta.windows(16) {
                let id: [u8; 16] = window.try_into().map_err(|_| CryptoError::Malformed)?;
                if FileId::new(id).is_ok_and(|id| old_ids.contains(&id)) {
                    return Err(CryptoError::ContextMismatch.into());
                }
            }
            let sealed_metadata = metadata_key.seal(&file, &new_meta)?;
            let old_file_key = self.key.unwrap_file_key(&entry.wrapped_key, &entry.file)?;
            let source = self.disk.open(
                Dir::Objects,
                &scoped_name(old_epoch, &object_name(&entry.file.file)),
            )?;
            let part = scoped_name(epoch, &part_name(&file.file));
            let output = self.disk.create(Dir::Incoming, &part)?;
            let staged = reencrypt(
                source,
                entry.digest,
                &entry.file,
                &old_file_key,
                &RotationDestination {
                    context: file,
                    suite,
                    chunk,
                },
                output,
            )?;
            let mut writer = staged.writer;
            self.disk.sync(&mut writer)?;
            drop(writer);
            let readback = self.disk.open(Dir::Incoming, &part)?;
            verify_exact(readback, staged.digest, &file, &staged.key)?;
            let wrapped_key = key.wrap_file_key(&staged.key, &file)?;
            self.disk.rename(
                (Dir::Incoming, &part),
                (Dir::Objects, &scoped_name(epoch, &object_name(&file.file))),
            )?;
            entries.push(Entry {
                file,
                wrapped_key,
                sealed_metadata,
                digest: staged.digest,
            });
        }
        sync_moved(&self.disk)?;
        let old = self.catalog.head();
        let change = Change {
            scope,
            policy_version: old.policy_version,
            membership_version: old.membership_version,
            created_at: signing.now,
        };
        let signed = Manifest::sign(signing.identity, Some(&self.anchor), change, entries)?;
        let (catalog, anchor, _) =
            Manifest::open(&signed, &scope, Some(&self.anchor), &[], |_| {
                Some(signing.identity.public())
            })?;
        verify_generation(&self.disk, key, metadata_key, &catalog)?;
        KEYS.at(epoch).replace(&self.disk, &ring.encode())?;
        CATALOG.at(epoch).replace(&self.disk, &signed)?;
        // Verify exactly the same persisted bytes, not just in-memory data.
        let state = TrustState::new(
            anchor,
            self.selected
                .ok_or(Error::Unanchored)?
                .key_generation()
                .checked_add(1)
                .ok_or(CryptoError::LimitExceeded)?,
            &ring.encode(),
        )?;
        let (stored_ring, stored_catalog) = load_candidate(
            &self.disk,
            Some(state),
            Some(self.anchor),
            epoch,
            &self.signers,
        )?;
        if !stored_ring.same || !stored_catalog.same {
            return Err(Error::Damaged);
        }
        Ok((catalog, anchor, signed))
    }
}
