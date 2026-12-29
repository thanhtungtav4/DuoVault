# Personal vault rotation and trusted local record (candidate)

Status: synthetic-data prototype; independent approval, native persistence
and crash recovery evidence remain required. The existing format of encrypted
objects, key rings, catalogs, and anchors stays unchanged.

The local secure store owns a versioned, canonical `DVTR` transaction record.
It names exactly one current catalog anchor and key-ring generation/hash and
at most one monotonic successor. Compare-and-swap replaces the whole record
durably; a lost reply is reconciled against the authoritative store. A disk
rename is not authority. Before credential derivation the reader checks
the exact candidate ring and signed catalog. A complete pending next state
can be repaired and committed; otherwise a complete current state can be
retained. A final marker never authorizes a lower generation. An unavailable
store is not a missing marker. Unknown or legacy marker bytes allow only
read-only access, not automatic trust or cleanup.

Every new epoch uses disjoint qualified names in the existing root, incoming
and object directories. Epoch one retains the existing names. Rotation pins
the existing committed inventory, checks capacity, transforms each object's
authenticated contents through bounded zeroizing buffers into a new ID and
fresh independent DEK, seals metadata under a new metadata key, and wraps keys
only under a freshly generated VMK. Caller supplies independently acquired
new credentials. The core can reject credentials that open the old slots;
a new hardware identity alone is not proof of independent hardware material.
Platform reauthentication, fresh hardware provisioning and recovery-kit
authorization remain caller responsibilities.

Before publication the candidate's complete files and both catalog/key-ring
copies must be durable and verified, with the manifest chained from the
previous trusted anchor. Old namespace cleanup follows the committed marker
and must sync before the rotation is reported settled. No physical flash
erasure is promised, and copies outside this directory (including previous
backups) require separate policy and replacement. Failed cleanup is pending,
not success.

The metadata schema is app-owned. The core supplies a complete old-to-new ID
map, requires a remapper to validate references and rejects remaining raw
old 16-byte IDs. This does not detect encoded/string references or prove
schema completeness; the app must reject unknown fields and references.
A backup without a matching independent trust record remains read-only;
explicit cross-check of the head hash must use an authenticated independent
channel. Pairing requires typed authenticated provenance rather than a bare
restored vault. This note does not approve a production secure-store adapter,
algorithm, or G2 gate.
