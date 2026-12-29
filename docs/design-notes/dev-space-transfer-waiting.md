# Ownership transfer — fixture waiting slice

This is a partial Work8 adapter, not production release evidence and not AC-27/AC-50 completion.

## Implemented

- A currently bound, trusted primary owner authorizes exactly the current member, space, transfer identifier, operation ID, device-registry generation, epoch/policy fence and current session. A relational hint is checked before multi-account locks; locked domain rehydration and the native lifecycle `request_transfer` decide the transition.
- Voluntary transfer waiting has no timeout and changes neither owner, membership, epoch nor policy. Existing lease/ticket and fresh reads remain available. No write permission is widened: the fixture upload ticket issue guard still fails closed outside `open`.
- The current owner on the primary device can cancel the waiting operation (no owner reauth required per domain); cancellation cannot target a different transfer or cancel a copy whose destination cleanup is not implemented. Applicant cannot cancel. The immutable transfer-ref rows bind historical operations and prevent reusing a request transfer ID even if its lifecycle disappears. Journal and audit use the native domain and notification is addressed only to the exact current member.
- Recipient can inspect a currently connected cloud connection only for the exact current waiting transfer and bound trusted primary session. Connection presence is **not** free-space evidence. Result is NotConnected or ConnectedCapacityUnknown, never Ready. Neither this observation nor requesting transfer can mint copy/commit rights.

## Local verification

Disposable PG17 17.12 migration 53 candidate fingerprint `532a5e7b1cb445d9dc5e924d8be604c0bc147593f52a28494a0c196ce240a4ec` before subsequent coordinated Work8 schema edits: native transfer tests 2/2 (0 failed, 0 ignored, 0.81 seconds). Tests cover two racing requests (one winner), duplicate cancel (idempotent), role/recipient rejection, exact request retry, stale request after cancel, member's existing view lease -> real ticket -> consume -> permit -> serve -> egress, new owner-role lease issuance while waiting, unchanged owner/fences, durable ref and audit counts, and denied worker role access. This is native fixture evidence, not actual networked copy/transfer provider proof.

## Explicit residuals: copy and commit

The native domain ownership commit removes the old owner, leaves the new owner's member slot empty, rotates epoch, and applies a seven-day over-limit lock without rejecting the transfer or deleting data. That behavior wins over the draft prose which suggests the old owner continues as a member. Native domain tests already cover happy-path transfer and over-limit retention; no database adapter success is claimed here.

Do not expose a begin/commit route until the adapter can atomically compose all of the following:

1. Recipient's own fresh reauthentication and independently measured provider capacity; pin the required manifest/object set under exact policy, membership, epoch, manifest and lifecycle fences. Begin copy must durably register the destination object IDs/versions before sending bytes, and must freeze writes.
2. Actual fake provider transfer using only source read and destination write capabilities bound to those object IDs. Verify every destination ciphertext length/digest, durable copy coverage, and current destination connection after restart. Cancellation must fence the copy and enqueue only its uncommitted destination objects for verified purge.
3. Do not repoint or overwrite `space_upload_object_registry`: 0051 binds immutable committed rows to the original upload and storage connection (including UNIQUE(upload_id,kind)). New destination-version registry and read/purge resolver are required. No fabricated Complete proof, even for an apparently empty Space, without independent provider evidence and full owner-change transaction.
4. Compose `commit_transfer_with_invite` with membership system departure, configuration/invite owner and cloud-storage binding, manifest mapping, typed quota transfer-out/in markers, over-limit facts, both actors' audit/notification and source-deletion obligation. Commit only when all checks pass. Only after commit may the former source be purged via verified deletion; failed source cleanup cannot undo ownership. No source deletion was attempted by this waiting slice.
5. Test both commit orders for cancellation/copy, changed membership/fence, connection loss, quota and slot-limit facts, old tickets, worker crash/restart, and copy/delete failures before any claim of AC coverage.

Later isolated PG17.12 final schema53 waiting suite: 3/3 passed, 1.33s, fingerprint `6ce57cfeb120632ff2da1525494c8be8a6c4bf4751e66744e9226fab4752f777`; additionally verified device revocation in both commit orders. The additive 0054 copy/commit candidate and later tests are tracked separately in `dev-space-transfer-copy-candidate.md`.
